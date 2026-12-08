package compaction

import (
	"bytes"
	"context"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type countingReaderAt struct {
	r     io.ReaderAt
	calls atomic.Int64
	bytes atomic.Int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.calls.Add(1)
	c.bytes.Add(int64(n))
	return n, err
}

type benchPackSlot struct {
	idx  *pack.Idx
	f    *os.File
	size int64
	cr   *countingReaderAt
}

func openBenchPackSlots(t testing.TB, store *fakePackObjectStore, rk tenant.RepoKey, packIDs []string) ([]benchPackSlot, func()) {
	t.Helper()
	dir := t.TempDir()
	slots := make([]benchPackSlot, 0, len(packIDs))
	for _, id := range packIDs {
		pBytes, err := store.GetPack(context.Background(), rk, id)
		if err != nil {
			t.Fatalf("GetPack(%s): %v", id, err)
		}
		iBytes, err := store.GetIndex(context.Background(), rk, id)
		if err != nil {
			t.Fatalf("GetIndex(%s): %v", id, err)
		}
		pPath := filepath.Join(dir, "pack-"+id+".pack")
		if err := os.WriteFile(pPath, pBytes, 0o600); err != nil {
			t.Fatalf("write pack: %v", err)
		}
		idx, err := pack.ParseIdx(iBytes)
		if err != nil {
			t.Fatalf("ParseIdx: %v", err)
		}
		f, err := os.Open(pPath) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatalf("open pack: %v", err)
		}
		slots = append(slots, benchPackSlot{
			idx:  idx,
			f:    f,
			size: int64(len(pBytes)),
			cr:   &countingReaderAt{r: f},
		})
	}
	cleanup := func() {
		for _, s := range slots {
			_ = s.f.Close()
		}
	}
	return slots, cleanup
}

// readColdObjectFromSlots simulates a cold random-access CAS read (fresh
// PackFile with empty delta base cache, as in a new GitData RPC).
func readColdObjectFromSlots(slots []benchPackSlot, oid pack.OID) (pack.ObjectType, []byte, error) {
	limits := pack.DefaultLimits()
	for i := range slots {
		off, _, ok := slots[i].idx.Lookup(oid)
		if !ok {
			continue
		}
		pf := pack.NewPackFile(slots[i].cr, slots[i].size, slots[i].idx, limits)
		return pf.ReadAt(off, 0, nil)
	}
	return 0, nil, pack.ErrObjectNotFound
}

// BenchmarkPackModes_CompactionAndRandomReads compares standard Tier-1 compaction
// against opt-in bounded-depth and separated tree-only pack modes on compaction
// duration, total pack size, max delta chain depth, and cold random tree/blob
// read latency and read amplification (preads/op).
func BenchmarkPackModes_CompactionAndRandomReads(b *testing.B) {
	if _, err := exec.LookPath("git"); err != nil {
		b.Skip("git binary not found in PATH")
	}

	const commitCount = 80
	allPack, _, _, treeOIDs, blobOIDs, tipCommit := buildDeepDeltaRepoPack(b, commitCount)

	// Split into 2 input packs so standard `git repack -a -d` computes full delta chains.
	parsedAll, err := pack.Parse(bytes.NewReader(allPack), pack.ParseOptions{})
	if err != nil {
		b.Fatalf("pack.Parse: %v", err)
	}
	half1 := make(map[pack.OID]*pack.Object)
	half2 := make(map[pack.OID]*pack.Object)
	idx := 0
	for oid, obj := range parsedAll.Objects {
		if idx%2 == 0 {
			half1[oid] = obj
		} else {
			half2[oid] = obj
		}
		idx++
	}
	p1, _ := buildConsolidatedPack(half1, pack.SHA1)
	pm1, _ := pack.Parse(bytes.NewReader(p1), pack.ParseOptions{})
	i1, _ := pack.BuildIdx(pm1)
	s1 := sha256Hex(p1)

	p2, _ := buildConsolidatedPack(half2, pack.SHA1)
	pm2, _ := pack.Parse(bytes.NewReader(p2), pack.ParseOptions{})
	i2, _ := pack.BuildIdx(pm2)
	s2 := sha256Hex(p2)

	modes := []struct {
		name   string
		policy PackPolicy
	}{
		{name: "standard", policy: PackPolicy{}},
		{name: "shallow_depth_2", policy: PackPolicy{MaxDeltaDepth: IntPtr(2)}},
		{name: "shallow_depth_0", policy: PackPolicy{MaxDeltaDepth: IntPtr(0)}},
		{name: "separate_tree_shallow_2", policy: PackPolicy{MaxDeltaDepth: IntPtr(2), SeparateTreePack: true}},
	}

	clk := newStaticClock(time.Date(2026, 12, 7, 19, 30, 0, 0, time.UTC))
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 60 * time.Second})
	ctx := context.Background()

	rng := rand.New(rand.NewSource(42)) //nolint:gosec // deterministic benchmark order
	treeOrder := make([]pack.OID, len(treeOIDs))
	copy(treeOrder, treeOIDs)
	rng.Shuffle(len(treeOrder), func(i, j int) { treeOrder[i], treeOrder[j] = treeOrder[j], treeOrder[i] })

	blobOrder := make([]pack.OID, len(blobOIDs))
	copy(blobOrder, blobOIDs)
	rng.Shuffle(len(blobOrder), func(i, j int) { blobOrder[i], blobOrder[j] = blobOrder[j], blobOrder[i] })

	for _, mode := range modes {
		mode := mode
		b.Run(mode.name, func(b *testing.B) {
			rk, _ := tenant.NewRepoKey("bench", mode.name)
			objects := newFakePackObjectStore(clk)
			_ = objects.PutPack(ctx, rk, s1, p1, i1)
			_ = objects.PutPack(ctx, rk, s2, p2, i2)

			tier1, err := NewTier1Strategy(objects, gitExec, Tier1Config{
				WorkDir: b.TempDir(),
				Timeout: 60 * time.Second,
			})
			if err != nil {
				b.Fatalf("NewTier1Strategy: %v", err)
			}

			compactStart := time.Now()
			res, err := tier1.Compact(ctx, StrategyRequest{
				Repo:          rk,
				Shard:         0,
				Epoch:         "bench",
				OriginRegion:  "us-east-1",
				HashAlgorithm: pack.SHA1,
				Policy:        mode.policy,
				Inputs: []ddb.PackManifest{
					{Repo: rk, ULID: "01J00000000000000000000001", PackID: s1, SizeBytes: int64(len(p1)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive},
					{Repo: rk, ULID: "01J00000000000000000000002", PackID: s2, SizeBytes: int64(len(p2)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive},
				},
				Refs: []ddb.RefState{{Repo: rk, RefName: "refs/heads/main", OID: tipCommit.String()}},
			})
			if err != nil {
				b.Fatalf("tier1.Compact(%s): %v", mode.name, err)
			}
			compactDur := time.Since(compactStart)

			var outIDs []string
			if len(res.OutputPacks) > 0 {
				for _, op := range res.OutputPacks {
					outIDs = append(outIDs, op.PackID)
				}
			} else {
				outIDs = []string{res.OutputPackID}
			}

			bareDir := materializeAndFsckPacks(b, objects, rk, outIDs, nil, tipCommit)
			overallMaxDepth, treeMaxDepth := 0, 0
			for _, id := range outIDs {
				om, tm := verifyPackMaxDeltaDepth(b, bareDir, filepath.Join(bareDir, "objects", "pack", "pack-"+id+".idx"))
				if om > overallMaxDepth {
					overallMaxDepth = om
				}
				if tm > treeMaxDepth {
					treeMaxDepth = tm
				}
			}

			slots, cleanup := openBenchPackSlots(b, objects, rk, outIDs)
			defer cleanup()

			resetCounters := func() {
				for i := range slots {
					slots[i].cr.calls.Store(0)
					slots[i].cr.bytes.Store(0)
				}
			}
			sumCounters := func() (calls, nbytes int64) {
				for i := range slots {
					calls += slots[i].cr.calls.Load()
					nbytes += slots[i].cr.bytes.Load()
				}
				return calls, nbytes
			}

			b.Run("cold_random_tree_read", func(b *testing.B) {
				resetCounters()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					oid := treeOrder[i%len(treeOrder)]
					typ, data, err := readColdObjectFromSlots(slots, oid)
					if err != nil || typ != pack.ObjTree || len(data) == 0 {
						b.Fatalf("read tree %s: typ=%v len=%d err=%v", oid, typ, len(data), err)
					}
				}
				b.StopTimer()
				calls, _ := sumCounters()
				b.ReportMetric(float64(calls)/float64(b.N), "preads/op")
				b.ReportMetric(float64(compactDur.Milliseconds()), "compact_ms")
				b.ReportMetric(float64(res.OutputSize), "pack_bytes")
				b.ReportMetric(float64(treeMaxDepth), "tree_depth")
			})

			b.Run("cold_random_blob_read", func(b *testing.B) {
				resetCounters()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					oid := blobOrder[i%len(blobOrder)]
					typ, data, err := readColdObjectFromSlots(slots, oid)
					if err != nil || typ != pack.ObjBlob || len(data) == 0 {
						b.Fatalf("read blob %s: typ=%v len=%d err=%v", oid, typ, len(data), err)
					}
				}
				b.StopTimer()
				calls, _ := sumCounters()
				b.ReportMetric(float64(calls)/float64(b.N), "preads/op")
				b.ReportMetric(float64(overallMaxDepth), "max_depth")
			})
		})
	}
}
