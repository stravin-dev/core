package pack

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCompleteThinPack(t *testing.T) {
	base := []byte("base content that lives in an existing repository pack\n")
	baseOID := ComputeOID(ObjBlob, base)
	delta := buildDeltaCopyInsert(len(base), len(base), []byte("appended line\n"))
	derived := append(append([]byte(nil), base...), []byte("appended line\n")...)
	derivedOID := ComputeOID(ObjBlob, derived)

	thinPack := buildRawPack(t, 2, []rawPackEntry{
		{typ: ObjRefDelta, refBase: baseOID, data: delta},
	})

	// Parsing thin pack without a BaseResolver must fail with ErrMissingBase.
	if _, err := Parse(bytes.NewReader(thinPack), ParseOptions{}); !errors.Is(err, ErrMissingBase) {
		t.Fatalf("Parse thin without resolver: got %v, want ErrMissingBase", err)
	}

	resolver := MapBaseResolver{
		baseOID: {OID: baseOID, Type: ObjBlob, Data: base},
	}
	completer := NewPureGoThinCompleter(DefaultLimits())
	completed, err := completer.Complete(context.Background(), thinPack, resolver)
	if err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// Completed pack must be completely self-contained (BaseResolver == nil).
	parsed, err := Parse(bytes.NewReader(completed), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse completed pack failed: %v", err)
	}
	if len(parsed.Entries) != 2 {
		t.Fatalf("got %d entries, want 2 (delta + appended base)", len(parsed.Entries))
	}
	if got := parsed.Objects[derivedOID].Data; !bytes.Equal(got, derived) {
		t.Fatalf("derived mismatch: got %q, want %q", got, derived)
	}
	if got := parsed.Objects[baseOID].Data; !bytes.Equal(got, base) {
		t.Fatalf("base mismatch: got %q, want %q", got, base)
	}

	// Cross-check completed pack + generated .idx with real git verify-pack when available.
	if _, err := exec.LookPath("git"); err == nil {
		idxBytes, err := BuildIdx(parsed)
		if err != nil {
			t.Fatalf("BuildIdx failed: %v", err)
		}
		dir := t.TempDir()
		packPath := filepath.Join(dir, "pack-test.pack")
		idxPath := filepath.Join(dir, "pack-test.idx")
		if err := os.WriteFile(packPath, completed, 0o600); err != nil {
			t.Fatalf("write pack: %v", err)
		}
		if err := os.WriteFile(idxPath, idxBytes, 0o600); err != nil {
			t.Fatalf("write idx: %v", err)
		}
		cmd := exec.Command("git", "verify-pack", "-v", idxPath)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git verify-pack failed: %v\n%s", err, string(out))
		}
	}
}

func TestCompleteThinPackNonThinPassthrough(t *testing.T) {
	blob := []byte("standalone blob")
	packBytes := buildRawPack(t, 2, []rawPackEntry{
		{typ: ObjBlob, data: blob},
	})

	completed, err := CompleteThinPack(packBytes, nil, DefaultLimits())
	if err != nil {
		t.Fatalf("CompleteThinPack on non-thin pack failed: %v", err)
	}
	if !bytes.Equal(completed, packBytes) {
		t.Fatal("non-thin pack should be returned unchanged")
	}
}

func TestCompleteThinPackErrors(t *testing.T) {
	base := []byte("missing base")
	baseOID := ComputeOID(ObjBlob, base)
	delta := buildDeltaCopyInsert(len(base), len(base), []byte("!"))
	thinPack := buildRawPack(t, 2, []rawPackEntry{
		{typ: ObjRefDelta, refBase: baseOID, data: delta},
	})

	t.Run("nil resolver", func(t *testing.T) {
		_, err := CompleteThinPack(thinPack, nil, DefaultLimits())
		if !errors.Is(err, ErrMissingBase) {
			t.Fatalf("got %v, want ErrMissingBase", err)
		}
	})

	t.Run("corrupt resolved base checksum", func(t *testing.T) {
		badResolver := MapBaseResolver{
			baseOID: {OID: baseOID, Type: ObjBlob, Data: []byte("wrong bytes")},
		}
		_, err := CompleteThinPack(thinPack, badResolver, DefaultLimits())
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("got %v, want ErrChecksumMismatch", err)
		}
	})
}

func TestCompleteThinPackRealGitThinPack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	repoDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Stravin Test",
			"GIT_AUTHOR_EMAIL=test@stravin.dev",
			"GIT_COMMITTER_NAME=Stravin Test",
			"GIT_COMMITTER_EMAIL=test@stravin.dev",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-q")
	largeContent := strings.Repeat("stravin core packfile engine line\n", 200)
	filePath := filepath.Join(repoDir, "big.txt")
	if err := os.WriteFile(filePath, []byte(largeContent), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	runGit("add", "big.txt")
	runGit("commit", "-q", "-m", "commit 1")
	c1 := runGit("rev-parse", "HEAD")

	// Append a small line so git pack-objects --thin produces a REF_DELTA referencing commit 1's blob.
	if err := os.WriteFile(filePath, []byte(largeContent+"incremental push change\n"), 0o600); err != nil {
		t.Fatalf("write file v2: %v", err)
	}
	runGit("add", "big.txt")
	runGit("commit", "-q", "-m", "commit 2")
	c2 := runGit("rev-parse", "HEAD")

	// Generate a real thin pack for c2 excluding c1.
	packCmd := exec.Command("git", "-C", repoDir, "pack-objects", "--stdout", "--revs", "--thin", "--delta-base-offset")
	packCmd.Stdin = strings.NewReader(c2 + "\n^" + c1 + "\n")
	thinPack, err := packCmd.Output()
	if err != nil {
		t.Fatalf("git pack-objects --thin: %v", err)
	}

	// Build a BaseResolver backed by `git cat-file` against the repo.
	gitResolver := FuncBaseResolver(func(oid OID) (ObjectType, []byte, error) {
		typStr := runGit("cat-file", "-t", oid.String())
		var typ ObjectType
		switch typStr {
		case "commit":
			typ = ObjCommit
		case "tree":
			typ = ObjTree
		case "blob":
			typ = ObjBlob
		case "tag":
			typ = ObjTag
		default:
			return 0, nil, ErrInvalidObjectType
		}
		cmd := exec.Command("git", "-C", repoDir, "cat-file", typStr, oid.String())
		data, err := cmd.Output()
		if err != nil {
			return 0, nil, err
		}
		return typ, data, nil
	})

	completed, err := CompleteThinPack(thinPack, gitResolver, DefaultLimits())
	if err != nil {
		t.Fatalf("CompleteThinPack on real git thin pack failed: %v", err)
	}

	parsed, err := Parse(bytes.NewReader(completed), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse completed real git pack failed: %v", err)
	}
	idxBytes, err := BuildIdx(parsed)
	if err != nil {
		t.Fatalf("BuildIdx failed: %v", err)
	}

	outDir := t.TempDir()
	packPath := filepath.Join(outDir, "pack-real.pack")
	idxPath := filepath.Join(outDir, "pack-real.idx")
	if err := os.WriteFile(packPath, completed, 0o600); err != nil {
		t.Fatalf("write pack: %v", err)
	}
	if err := os.WriteFile(idxPath, idxBytes, 0o600); err != nil {
		t.Fatalf("write idx: %v", err)
	}

	verifyCmd := exec.Command("git", "verify-pack", "-v", idxPath)
	verifyCmd.Dir = outDir
	if out, err := verifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("git verify-pack failed on completed real thin pack: %v\n%s", err, string(out))
	}
}

func TestCompleteThinPackExternalBaseMaxTotalUncompressed(t *testing.T) {
	t.Run("distinct external bases with tiny deltas exceed cap fail-closed", func(t *testing.T) {
		base1 := bytes.Repeat([]byte("a"), 600)
		base2 := bytes.Repeat([]byte("b"), 600)
		base3 := bytes.Repeat([]byte("c"), 600)
		oid1 := ComputeOID(ObjBlob, base1)
		oid2 := ComputeOID(ObjBlob, base2)
		oid3 := ComputeOID(ObjBlob, base3)

		thinPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjRefDelta, refBase: oid1, data: buildDeltaCopyInsert(len(base1), 0, []byte("1"))},
			{typ: ObjRefDelta, refBase: oid2, data: buildDeltaCopyInsert(len(base2), 0, []byte("2"))},
			{typ: ObjRefDelta, refBase: oid3, data: buildDeltaCopyInsert(len(base3), 0, []byte("3"))},
		})

		store := MapBaseResolver{
			oid1: {OID: oid1, Type: ObjBlob, Data: base1},
			oid2: {OID: oid2, Type: ObjBlob, Data: base2},
			oid3: {OID: oid3, Type: ObjBlob, Data: base3},
		}
		var calls atomic.Int32
		resolver := FuncBaseResolver(func(oid OID) (ObjectType, []byte, error) {
			calls.Add(1)
			return store.ResolveBase(oid)
		})

		limits := Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 1000,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		}

		_, err := CompleteThinPackWithAlgorithm(thinPack, resolver, limits, SHA1)
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("got err=%v, want ErrLimitExceeded", err)
		}
		if errors.Is(err, ErrMissingBase) {
			t.Fatalf("limit error must not be wrapped as ErrMissingBase: %v", err)
		}
		// Must stop immediately on base2 (600 + 1 + 600 > 1000) without resolving base3.
		if got := calls.Load(); got != 2 {
			t.Fatalf("ResolveBase called %d times, want 2 (fail-fast before base3)", got)
		}
	})

	t.Run("in-pack base plus external base combined exceed cap", func(t *testing.T) {
		inPackBase := bytes.Repeat([]byte("i"), 400)
		extBase := bytes.Repeat([]byte("e"), 650)
		extOID := ComputeOID(ObjBlob, extBase)

		thinPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjBlob, data: inPackBase},
			{typ: ObjRefDelta, refBase: extOID, data: buildDeltaCopyInsert(len(extBase), 0, []byte("x"))},
		})
		resolver := MapBaseResolver{
			extOID: {OID: extOID, Type: ObjBlob, Data: extBase},
		}
		limits := Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 1000,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		}

		_, err := CompleteThinPack(thinPack, resolver, limits)
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("got err=%v, want ErrLimitExceeded", err)
		}
	})

	t.Run("external base plus expanded delta target combined exceed cap", func(t *testing.T) {
		extBase := bytes.Repeat([]byte("b"), 600)
		extOID := ComputeOID(ObjBlob, extBase)
		// Delta produces a 500-byte target (600 + 500 = 1100 > 1000).
		delta := buildDeltaCopyInsert(len(extBase), 500, nil)

		thinPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjRefDelta, refBase: extOID, data: delta},
		})
		resolver := MapBaseResolver{
			extOID: {OID: extOID, Type: ObjBlob, Data: extBase},
		}
		limits := Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 1000,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		}

		_, err := CompleteThinPack(thinPack, resolver, limits)
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("got err=%v, want ErrLimitExceeded", err)
		}
	})

	t.Run("repeated external base OID charged once and exact boundary enforced", func(t *testing.T) {
		extBase := bytes.Repeat([]byte("r"), 600)
		extOID := ComputeOID(ObjBlob, extBase)
		// Two REF_DELTA entries referencing the same base: total = 600 (base once) + 100 + 100 = 800.
		d1 := buildDeltaCopyInsert(len(extBase), 99, []byte("1"))
		d2 := buildDeltaCopyInsert(len(extBase), 99, []byte("2"))

		thinPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjRefDelta, refBase: extOID, data: d1},
			{typ: ObjRefDelta, refBase: extOID, data: d2},
		})
		resolver := MapBaseResolver{
			extOID: {OID: extOID, Type: ObjBlob, Data: extBase},
		}

		exactLimits := Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 800,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		}
		completed, err := CompleteThinPack(thinPack, resolver, exactLimits)
		if err != nil {
			t.Fatalf("exact boundary 800 should succeed, got %v", err)
		}
		if _, err := Parse(bytes.NewReader(completed), ParseOptions{Limits: exactLimits}); err != nil {
			t.Fatalf("Parse completed pack at exact boundary failed: %v", err)
		}

		oneUnder := exactLimits
		oneUnder.MaxTotalUncompressed = 799
		if _, err := CompleteThinPack(thinPack, resolver, oneUnder); !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("cap 799 for 800 total: got err=%v, want ErrLimitExceeded", err)
		}
	})

	t.Run("sha256 thin pack enforces external base cap", func(t *testing.T) {
		extBase := bytes.Repeat([]byte("s"), 700)
		extOID := ComputeOIDWith(SHA256, ObjBlob, extBase)
		thinPack := buildPackWithAlgo(t, SHA256, []dualPackEntry{
			{typ: ObjRefDelta, refBase: extOID, data: buildDeltaCopyInsert(len(extBase), 0, []byte("z"))},
		})
		resolver := MapBaseResolver{
			extOID: {OID: extOID, Type: ObjBlob, Data: extBase},
		}
		limits := Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 600,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		}

		completer := NewPureGoThinCompleterWithAlgorithm(limits, SHA256)
		_, err := completer.CompleteWithAlgorithm(context.Background(), thinPack, resolver, SHA256)
		if !errors.Is(err, ErrLimitExceeded) {
			t.Fatalf("sha256 got err=%v, want ErrLimitExceeded", err)
		}
	})

	t.Run("concurrent PureGoThinCompleter calls are race-free", func(t *testing.T) {
		smallBase := bytes.Repeat([]byte("ok"), 100) // 200 bytes
		smallOID := ComputeOID(ObjBlob, smallBase)
		okPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjRefDelta, refBase: smallOID, data: buildDeltaCopyInsert(len(smallBase), 0, []byte("1"))},
		})

		bigBase := bytes.Repeat([]byte("no"), 250) // 500 bytes
		bigOID := ComputeOID(ObjBlob, bigBase)
		overPack := buildRawPack(t, 2, []rawPackEntry{
			{typ: ObjRefDelta, refBase: bigOID, data: buildDeltaCopyInsert(len(bigBase), 0, []byte("2"))},
		})

		resolver := MapBaseResolver{
			smallOID: {OID: smallOID, Type: ObjBlob, Data: smallBase},
			bigOID:   {OID: bigOID, Type: ObjBlob, Data: bigBase},
		}
		completer := NewPureGoThinCompleter(Limits{
			MaxObjects:           10,
			MaxObjectSize:        4096,
			MaxTotalUncompressed: 400,
			MaxDeltaDepth:        10,
			MaxPackSize:          64 << 10,
		})

		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if idx%2 == 0 {
					if _, err := completer.Complete(context.Background(), okPack, resolver); err != nil {
						t.Errorf("worker %d expected ok, got %v", idx, err)
					}
				} else {
					if _, err := completer.Complete(context.Background(), overPack, resolver); !errors.Is(err, ErrLimitExceeded) {
						t.Errorf("worker %d expected ErrLimitExceeded, got %v", idx, err)
					}
				}
			}(i)
		}
		wg.Wait()
	})
}
