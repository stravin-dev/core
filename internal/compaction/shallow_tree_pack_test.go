package compaction

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

// buildDeepDeltaRepoPack creates a realistic multi-commit packfile whose objects
// (both trees and blobs) form deep delta chains when repacked with default Git
// settings. Returns the pack bytes, idx bytes, pack SHA256, commit/tree/blob OIDs,
// and the tip commit OID.
func buildDeepDeltaRepoPack(t testing.TB, commitCount int) (packBytes, idxBytes []byte, packSHA string, treeOIDs, blobOIDs []pack.OID, tipCommit pack.OID) {
	t.Helper()

	objs := make(map[pack.OID]*pack.Object)
	// Base large content (~8 KiB) modified slightly on each commit to produce deep delta chains.
	baseLines := make([]string, 160)
	for i := range baseLines {
		baseLines[i] = fmt.Sprintf("line-%04d: stravin core random-access CAS benchmark payload content data\n", i)
	}
	// Static sibling blobs so the directory tree is non-trivial (~30 entries) and deltas cleanly across commits.
	staticEntries := make([]struct {
		name string
		oid  pack.OID
	}, 24)
	for i := range staticEntries {
		data := []byte(fmt.Sprintf("static-file-%02d content %s\n", i, strings.Repeat("x", 64)))
		oid := pack.ComputeOID(pack.ObjBlob, data)
		objs[oid] = &pack.Object{OID: oid, Type: pack.ObjBlob, Data: data}
		staticEntries[i].name = fmt.Sprintf("file_%02d.txt", i)
		staticEntries[i].oid = oid
	}

	var parent *pack.OID
	curLines := make([]string, len(baseLines))
	copy(curLines, baseLines)
	curTreeEntries := make([]struct {
		name string
		oid  pack.OID
	}, len(staticEntries))
	copy(curTreeEntries, staticEntries)

	for c := 0; c < commitCount; c++ {
		// Cumulatively mutate and grow the blob on each commit so blob[c] is
		// closest to blob[c-1], forming a deep delta chain under default git repack.
		curLines[c%len(curLines)] = fmt.Sprintf("line-%04d: commit-%04d cumulative mutation payload data\n", c%len(curLines), c)
		curLines = append(curLines, fmt.Sprintf("appended-%04d: commit-%04d sequential history line payload\n", c, c))
		blobData := []byte(strings.Join(curLines, ""))
		blobOID := pack.ComputeOID(pack.ObjBlob, blobData)
		objs[blobOID] = &pack.Object{OID: blobOID, Type: pack.ObjBlob, Data: blobData}
		blobOIDs = append(blobOIDs, blobOID)

		// Cumulatively grow the directory tree so tree[c] is closest to tree[c-1].
		curTreeEntries = append(curTreeEntries, struct {
			name string
			oid  pack.OID
		}{name: fmt.Sprintf("z_gen_%04d.txt", c), oid: blobOID})

		var treeBuf bytes.Buffer
		for _, se := range curTreeEntries {
			fmt.Fprintf(&treeBuf, "100644 %s\x00", se.name)
			treeBuf.Write(se.oid.Bytes())
		}
		treeData := treeBuf.Bytes()
		treeOID := pack.ComputeOID(pack.ObjTree, treeData)
		objs[treeOID] = &pack.Object{OID: treeOID, Type: pack.ObjTree, Data: treeData}
		treeOIDs = append(treeOIDs, treeOID)

		var commitBuf bytes.Buffer
		fmt.Fprintf(&commitBuf, "tree %s\n", treeOID.String())
		if parent != nil {
			fmt.Fprintf(&commitBuf, "parent %s\n", parent.String())
		}
		fmt.Fprintf(&commitBuf, "author Stravin Bench <bench@stravin.dev> %d +0000\n", 1700000000+c*60)
		fmt.Fprintf(&commitBuf, "committer Stravin Bench <bench@stravin.dev> %d +0000\n\n", 1700000000+c*60)
		fmt.Fprintf(&commitBuf, "commit %d\n", c)
		commitData := commitBuf.Bytes()
		commitOID := pack.ComputeOID(pack.ObjCommit, commitData)
		objs[commitOID] = &pack.Object{OID: commitOID, Type: pack.ObjCommit, Data: commitData}
		p := commitOID
		parent = &p
		tipCommit = commitOID
	}

	var err error
	packBytes, err = buildConsolidatedPack(objs, pack.SHA1)
	if err != nil {
		t.Fatalf("buildConsolidatedPack: %v", err)
	}
	parsed, err := pack.Parse(bytes.NewReader(packBytes), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse: %v", err)
	}
	idxBytes, err = pack.BuildIdx(parsed)
	if err != nil {
		t.Fatalf("pack.BuildIdx: %v", err)
	}
	packSHA = sha256Hex(packBytes)
	return packBytes, idxBytes, packSHA, treeOIDs, blobOIDs, tipCommit
}

func verifyPackMaxDeltaDepth(t testing.TB, bareDir, idxPath string) (overallMax, treeMax int) {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", bareDir, "verify-pack", "-v", idxPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git verify-pack -v %s: %v\n%s", idxPath, err, string(out))
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 7 && (fields[1] == "commit" || fields[1] == "tree" || fields[1] == "blob" || fields[1] == "tag") {
			depth, parseErr := strconv.Atoi(fields[5])
			if parseErr != nil {
				continue
			}
			if depth > overallMax {
				overallMax = depth
			}
			if fields[1] == "tree" && depth > treeMax {
				treeMax = depth
			}
		}
	}
	return overallMax, treeMax
}

func materializeAndFsckPacks(t testing.TB, store *fakePackObjectStore, rk tenant.RepoKey, packIDs []string, midxBytes []byte, tipCommit pack.OID) string {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}
	runGit("init", "--bare", "--quiet", dir)
	packDir := filepath.Join(dir, "objects", "pack")
	for _, id := range packIDs {
		pBytes, err := store.GetPack(context.Background(), rk, id)
		if err != nil {
			t.Fatalf("GetPack(%s): %v", id, err)
		}
		iBytes, err := store.GetIndex(context.Background(), rk, id)
		if err != nil {
			t.Fatalf("GetIndex(%s): %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "pack-"+id+".pack"), pBytes, 0o600); err != nil {
			t.Fatalf("write pack: %v", err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "pack-"+id+".idx"), iBytes, 0o600); err != nil {
			t.Fatalf("write idx: %v", err)
		}
	}
	runGit("--git-dir", dir, "update-ref", "refs/heads/main", tipCommit.String())
	if len(midxBytes) > 0 {
		// Rebuild MIDX against local pack names to mirror stravin-node's Materializer.
		runGit("--git-dir", dir, "multi-pack-index", "write")
		runGit("--git-dir", dir, "multi-pack-index", "verify")
	}
	runGit("--git-dir", dir, "fsck", "--full")
	return dir
}

func TestTier1_OptInDefaultOffAndBoundedDeltaDepth(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH")
	}

	clk := newStaticClock(time.Date(2026, 12, 7, 19, 0, 0, 0, time.UTC))
	rkDefault := mustTestRepoKey(t, "acme", "default-repo")
	rkShallow := mustTestRepoKey(t, "acme", "shallow-repo")
	const manifestShards = 1

	packBytes, idxBytes, packSHA, _, _, tipCommit := buildDeepDeltaRepoPack(t, 40)

	leaseStore := newFakeLeaseStore()
	manifests := newFakeManifestStore(manifestShards)
	objects := newFakePackObjectStore(clk)
	ctx := context.Background()

	// Split objects across 2 input packs (matching real multi-push Tier-1 compaction)
	// so default `git repack -a -d` performs full delta compression rather than
	// single-pack verbatim reuse.
	parsedAll, err := pack.Parse(bytes.NewReader(packBytes), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse: %v", err)
	}
	half1 := make(map[pack.OID]*pack.Object)
	half2 := make(map[pack.OID]*pack.Object)
	i := 0
	for oid, obj := range parsedAll.Objects {
		if i%2 == 0 {
			half1[oid] = obj
		} else {
			half2[oid] = obj
		}
		i++
	}
	p1, err := buildConsolidatedPack(half1, pack.SHA1)
	if err != nil {
		t.Fatalf("buildConsolidatedPack(1): %v", err)
	}
	pm1, _ := pack.Parse(bytes.NewReader(p1), pack.ParseOptions{})
	idx1, _ := pack.BuildIdx(pm1)
	sha1 := sha256Hex(p1)

	p2, err := buildConsolidatedPack(half2, pack.SHA1)
	if err != nil {
		t.Fatalf("buildConsolidatedPack(2): %v", err)
	}
	pm2, _ := pack.Parse(bytes.NewReader(p2), pack.ParseOptions{})
	idx2, _ := pack.BuildIdx(pm2)
	sha2 := sha256Hex(p2)
	_ = idxBytes
	_ = packSHA

	for _, rk := range []tenant.RepoKey{rkDefault, rkShallow} {
		if err := objects.PutPack(ctx, rk, sha1, p1, idx1); err != nil {
			t.Fatalf("PutPack(%s,1): %v", rk, err)
		}
		if err := objects.PutPack(ctx, rk, sha2, p2, idx2); err != nil {
			t.Fatalf("PutPack(%s,2): %v", rk, err)
		}
		manifests.put(ddb.PackManifest{
			Repo: rk, ULID: "01J00000000000000000000001", PackID: sha1,
			SizeBytes: int64(len(p1)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive, CreatedAt: clk.Now(),
		})
		manifests.put(ddb.PackManifest{
			Repo: rk, ULID: "01J00000000000000000000002", PackID: sha2,
			SizeBytes: int64(len(p2)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive, CreatedAt: clk.Now(),
		})
	}

	resolver, err := NewStaticPolicyResolver(map[tenant.RepoKey]PackPolicy{
		rkShallow: {MaxDeltaDepth: IntPtr(2)},
	})
	if err != nil {
		t.Fatalf("NewStaticPolicyResolver: %v", err)
	}

	leaseMgr, err := NewLeaseManager(leaseStore, LeaseManagerConfig{OwnerID: "w-depth", TTL: 10 * time.Second})
	if err != nil {
		t.Fatalf("NewLeaseManager: %v", err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 30 * time.Second})
	tier1, err := NewTier1Strategy(objects, gitExec, Tier1Config{WorkDir: t.TempDir(), Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("NewTier1Strategy: %v", err)
	}
	refs := &fakeRefLister{refs: []ddb.RefState{{RefName: "refs/heads/main", OID: tipCommit.String()}}}
	engine, err := NewEngine(EngineConfig{
		Leases:         leaseMgr,
		Manifests:      manifests,
		ManifestGC:     manifests,
		Refs:           refs,
		PolicyResolver: resolver,
		Clock:          clk,
		Strategies:     map[Tier]CompactionStrategy{Tier1: tier1},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Default repo must stay single-pack with deep deltas untouched.
	resDef, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rkDefault, Shard: 0, ManifestShards: manifestShards, RefShards: 1,
		OriginRegion: "us-east-1", Tier: Tier1, Epoch: "ep-def",
	})
	if err != nil {
		t.Fatalf("CompactShard(default): %v", err)
	}
	if len(resDef.OutputPacks) != 0 {
		t.Fatalf("default repo must not emit OutputPacks slice, got %+v", resDef.OutputPacks)
	}
	defDir := materializeAndFsckPacks(t, objects, rkDefault, []string{resDef.OutputPackID}, nil, tipCommit)
	defMax, _ := verifyPackMaxDeltaDepth(t, defDir, filepath.Join(defDir, "objects", "pack", "pack-"+resDef.OutputPackID+".idx"))
	if defMax <= 2 {
		t.Fatalf("expected default repack to build delta chains > 2, got max=%d", defMax)
	}

	// Opt-in shallow repo must bound delta depth <= 2.
	resShallow, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rkShallow, Shard: 0, ManifestShards: manifestShards, RefShards: 1,
		OriginRegion: "us-east-1", Tier: Tier1, Epoch: "ep-shallow",
	})
	if err != nil {
		t.Fatalf("CompactShard(shallow): %v", err)
	}
	shallowDir := materializeAndFsckPacks(t, objects, rkShallow, []string{resShallow.OutputPackID}, nil, tipCommit)
	shallowMax, _ := verifyPackMaxDeltaDepth(t, shallowDir, filepath.Join(shallowDir, "objects", "pack", "pack-"+resShallow.OutputPackID+".idx"))
	if shallowMax > 2 {
		t.Fatalf("shallow repack max delta depth = %d, want <= 2", shallowMax)
	}
}

func TestTier1_SeparatedTreePack_And_MIDX(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH")
	}

	clk := newStaticClock(time.Date(2026, 12, 7, 19, 10, 0, 0, time.UTC))
	rk := mustTestRepoKey(t, "acme", "abfs-monorepo")
	const manifestShards = 1

	packBytes, idxBytes, packSHA, treeOIDs, blobOIDs, tipCommit := buildDeepDeltaRepoPack(t, 25)

	leaseStore := newFakeLeaseStore()
	manifests := newFakeManifestStore(manifestShards)
	objects := newFakePackObjectStore(clk)
	ctx := context.Background()

	if err := objects.PutPack(ctx, rk, packSHA, packBytes, idxBytes); err != nil {
		t.Fatalf("PutPack: %v", err)
	}
	manifests.put(ddb.PackManifest{
		Repo: rk, ULID: "01J00000000000000000000001", PackID: packSHA,
		SizeBytes: int64(len(packBytes)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive, CreatedAt: clk.Now(),
	})

	leaseMgr, err := NewLeaseManager(leaseStore, LeaseManagerConfig{OwnerID: "w-tree", TTL: 10 * time.Second})
	if err != nil {
		t.Fatalf("NewLeaseManager: %v", err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 30 * time.Second})
	tier1, err := NewTier1Strategy(objects, gitExec, Tier1Config{WorkDir: t.TempDir(), Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("NewTier1Strategy: %v", err)
	}
	refs := &fakeRefLister{refs: []ddb.RefState{{RefName: "refs/heads/main", OID: tipCommit.String()}}}
	engine, err := NewEngine(EngineConfig{
		Leases:     leaseMgr,
		Manifests:  manifests,
		ManifestGC: manifests,
		Refs:       refs,
		Clock:      clk,
		Strategies: map[Tier]CompactionStrategy{Tier1: tier1},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rk, Shard: 0, ManifestShards: manifestShards, RefShards: 1,
		OriginRegion: "us-east-1", Tier: Tier1, Epoch: "ep-tree-1",
		Policy: PackPolicy{
			MaxDeltaDepth:    IntPtr(2),
			SeparateTreePack: true,
		},
	})
	if err != nil {
		t.Fatalf("CompactShard(separated tree): %v", err)
	}
	if len(res.OutputPacks) != 2 {
		t.Fatalf("expected 2 output packs (tree + main), got %d: %+v", len(res.OutputPacks), res.OutputPacks)
	}
	if res.AuxMIDXKey == "" || res.AuxGraphKey == "" {
		t.Fatalf("expected AuxMIDXKey and AuxGraphKey, got midx=%q graph=%q", res.AuxMIDXKey, res.AuxGraphKey)
	}

	var treePackID, mainPackID string
	for _, op := range res.OutputPacks {
		switch op.Kind {
		case PackKindTree:
			treePackID = op.PackID
		case PackKindMain:
			mainPackID = op.PackID
		}
	}
	if treePackID == "" || mainPackID == "" {
		t.Fatalf("missing tree or main pack in OutputPacks: %+v", res.OutputPacks)
	}

	// Verify DynamoDB manifest published both packs ACTIVE and superseded the input pack.
	active, err := manifests.QueryManifestShard(ctx, rk, 0, "", true)
	if err != nil {
		t.Fatalf("QueryManifestShard: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("expected 2 ACTIVE manifests, got %d", len(active))
	}

	// Parse tree pack: must contain ONLY tree objects (all of them).
	treeRaw, err := objects.GetPack(ctx, rk, treePackID)
	if err != nil {
		t.Fatalf("GetPack(tree): %v", err)
	}
	parsedTree, err := pack.Parse(bytes.NewReader(treeRaw), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse(tree): %v", err)
	}
	for oid, obj := range parsedTree.Objects {
		if obj.Type != pack.ObjTree {
			t.Fatalf("non-tree object %s (%v) found in tree-only pack", oid, obj.Type)
		}
	}
	for _, toid := range treeOIDs {
		if _, ok := parsedTree.Objects[toid]; !ok {
			t.Fatalf("tree %s missing from tree-only pack", toid)
		}
	}

	// Parse main pack: must contain ZERO tree objects and ALL blobs.
	mainRaw, err := objects.GetPack(ctx, rk, mainPackID)
	if err != nil {
		t.Fatalf("GetPack(main): %v", err)
	}
	parsedMain, err := pack.Parse(bytes.NewReader(mainRaw), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse(main): %v", err)
	}
	for oid, obj := range parsedMain.Objects {
		if obj.Type == pack.ObjTree {
			t.Fatalf("tree object %s found in main pack", oid)
		}
	}
	for _, boid := range blobOIDs {
		if _, ok := parsedMain.Objects[boid]; !ok {
			t.Fatalf("blob %s missing from main pack", boid)
		}
	}

	// Materialize both packs into a bare repo, verify git fsck --full, MIDX, and delta depth bounds.
	midxRaw := objects.objects[res.AuxMIDXKey].data
	if !bytes.HasPrefix(midxRaw, []byte("MIDX")) {
		t.Fatalf("expected MIDX header in %s", res.AuxMIDXKey)
	}
	bareDir := materializeAndFsckPacks(t, objects, rk, []string{treePackID, mainPackID}, midxRaw, tipCommit)

	treeOverallMax, _ := verifyPackMaxDeltaDepth(t, bareDir, filepath.Join(bareDir, "objects", "pack", "pack-"+treePackID+".idx"))
	if treeOverallMax != 0 {
		t.Fatalf("tree-only pack max delta depth = %d, want 0", treeOverallMax)
	}
	mainOverallMax, _ := verifyPackMaxDeltaDepth(t, bareDir, filepath.Join(bareDir, "objects", "pack", "pack-"+mainPackID+".idx"))
	if mainOverallMax > 2 {
		t.Fatalf("main pack max delta depth = %d, want <= 2", mainOverallMax)
	}
}

func TestTier0_SeparatedTreePack(t *testing.T) {
	clk := newStaticClock(time.Date(2026, 12, 7, 19, 15, 0, 0, time.UTC))
	rk := mustTestRepoKey(t, "acme", "tier0-tree")
	const manifestShards = 1

	leaseStore := newFakeLeaseStore()
	manifests := newFakeManifestStore(manifestShards)
	objects := newFakePackObjectStore(clk)
	ctx := context.Background()

	objs1, commit1 := buildCommitTreeBlob(t, "a.txt", "alpha\n", "c1", nil)
	pack1, idx1, sha1 := buildTestGitPack(t, objs1...)
	objs2, _ := buildCommitTreeBlob(t, "b.txt", "beta\n", "c2", &commit1)
	pack2, idx2, sha2 := buildTestGitPack(t, objs2...)

	_ = objects.PutPack(ctx, rk, sha1, pack1, idx1)
	_ = objects.PutPack(ctx, rk, sha2, pack2, idx2)
	manifests.put(ddb.PackManifest{Repo: rk, ULID: "01J00000000000000000000001", PackID: sha1, SizeBytes: int64(len(pack1)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive, CreatedAt: clk.Now()})
	manifests.put(ddb.PackManifest{Repo: rk, ULID: "01J00000000000000000000002", PackID: sha2, SizeBytes: int64(len(pack2)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive, CreatedAt: clk.Now()})

	leaseMgr, _ := NewLeaseManager(leaseStore, LeaseManagerConfig{OwnerID: "w-t0-tree", TTL: 5 * time.Second})
	tier0, _ := NewTier0Strategy(objects, pack.DefaultLimits())
	engine, _ := NewEngine(EngineConfig{
		Leases:     leaseMgr,
		Manifests:  manifests,
		ManifestGC: manifests,
		Clock:      clk,
		Strategies: map[Tier]CompactionStrategy{Tier0: tier0},
	})

	res, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rk, Shard: 0, ManifestShards: manifestShards,
		OriginRegion: "us-east-1", Tier: Tier0,
		Policy: PackPolicy{SeparateTreePack: true},
	})
	if err != nil {
		t.Fatalf("CompactShard(Tier0 SeparateTreePack): %v", err)
	}
	if len(res.OutputPacks) != 2 {
		t.Fatalf("expected 2 output packs from Tier0 SeparateTreePack, got %d", len(res.OutputPacks))
	}
	for _, op := range res.OutputPacks {
		raw, err := objects.GetPack(ctx, rk, op.PackID)
		if err != nil {
			t.Fatalf("GetPack(%s): %v", op.PackID, err)
		}
		parsed, err := pack.Parse(bytes.NewReader(raw), pack.ParseOptions{})
		if err != nil {
			t.Fatalf("pack.Parse(%s): %v", op.PackID, err)
		}
		for _, obj := range parsed.Objects {
			if op.Kind == PackKindTree && obj.Type != pack.ObjTree {
				t.Fatalf("non-tree object in Tier0 tree pack")
			}
			if op.Kind == PackKindMain && obj.Type == pack.ObjTree {
				t.Fatalf("tree object in Tier0 main pack")
			}
		}
	}
}
