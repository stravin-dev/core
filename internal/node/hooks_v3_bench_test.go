package node

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
)

func buildBenchTreeBytes(entries []pack.TreeEntry) []byte {
	var buf bytes.Buffer
	for _, e := range entries {
		fmt.Fprintf(&buf, "%o %s\x00", e.Mode, e.Name)
		buf.Write(e.OID.Bytes())
	}
	return buf.Bytes()
}

func makeBenchObj(typ pack.ObjectType, data []byte) *pack.Object {
	oid := pack.ComputeOID(typ, data)
	return &pack.Object{OID: oid, Type: typ, Data: data}
}

func makeBenchCommit(treeOID pack.OID, parents []pack.OID, msg string) *pack.Object {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "tree %s\n", treeOID.String())
	for _, p := range parents {
		fmt.Fprintf(&buf, "parent %s\n", p.String())
	}
	buf.WriteString("author Bench <bench@example.com> 1000 +0000\n")
	buf.WriteString("committer Bench <bench@example.com> 1000 +0000\n\n")
	buf.WriteString(msg)
	return makeBenchObj(pack.ObjCommit, buf.Bytes())
}

// build200kRepoBranchCreatePack builds a realistic 200,000-file repo topology
// (200 top-level dirs x 100 subdirs x 10 files = 200,000 existing files in the repo,
// represented by 200 existing top-level subtree OIDs not in the incoming pack)
// and an incoming push pack creating a new branch with numCommits new commits.
func build200kRepoBranchCreatePack(numCommits int) (*pack.ParsedPack, pack.BaseResolver) {
	// 199 unchanged top-level subtrees (representing 199,000 existing files in repo storage)
	// plus 1 modified top-level dir with 99 unchanged subdirs (990 existing files)
	// and 1 modified subdir with 9 unchanged blobs + 1 new blob per commit.
	existingFallback := make(pack.MapBaseResolver)
	rootEntries := make([]pack.TreeEntry, 0, 200)
	for i := 0; i < 199; i++ {
		dummyTree := makeBenchObj(pack.ObjTree, []byte(fmt.Sprintf("existing-top-dir-%d", i)))
		existingFallback[dummyTree.OID] = *dummyTree
		rootEntries = append(rootEntries, pack.TreeEntry{
			Mode: 0o040000,
			Name: fmt.Sprintf("top-%03d", i),
			OID:  dummyTree.OID,
		})
	}

	dirEntriesBase := make([]pack.TreeEntry, 0, 100)
	for j := 0; j < 99; j++ {
		dummySub := makeBenchObj(pack.ObjTree, []byte(fmt.Sprintf("existing-sub-dir-%d", j)))
		existingFallback[dummySub.OID] = *dummySub
		dirEntriesBase = append(dirEntriesBase, pack.TreeEntry{
			Mode: 0o040000,
			Name: fmt.Sprintf("sub-%03d", j),
			OID:  dummySub.OID,
		})
	}

	leafEntriesBase := make([]pack.TreeEntry, 0, 10)
	for k := 0; k < 9; k++ {
		existingBlob := makeBenchObj(pack.ObjBlob, []byte(fmt.Sprintf("existing-blob-%d", k)))
		existingFallback[existingBlob.OID] = *existingBlob
		leafEntriesBase = append(leafEntriesBase, pack.TreeEntry{
			Mode: 0o100644,
			Name: fmt.Sprintf("file-%02d.go", k),
			OID:  existingBlob.OID,
		})
	}

	objs := make(map[pack.OID]*pack.Object, numCommits*4)
	var entries []pack.Entry
	addObj := func(o *pack.Object) {
		objs[o.OID] = o
		entries = append(entries, pack.Entry{OID: o.OID, Type: o.Type, Size: int64(len(o.Data))})
	}

	var prevCommitOID pack.OID
	for c := 0; c < numCommits; c++ {
		newBlob := makeBenchObj(pack.ObjBlob, []byte(fmt.Sprintf("package p\n// commit %d payload\n", c)))
		addObj(newBlob)

		leafEntries := append(append([]pack.TreeEntry(nil), leafEntriesBase...), pack.TreeEntry{
			Mode: 0o100644,
			Name: fmt.Sprintf("new_%03d.go", c),
			OID:  newBlob.OID,
		})
		leafTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(leafEntries))
		addObj(leafTree)

		dirEntries := append(append([]pack.TreeEntry(nil), dirEntriesBase...), pack.TreeEntry{
			Mode: 0o040000,
			Name: "sub-099",
			OID:  leafTree.OID,
		})
		dirTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(dirEntries))
		addObj(dirTree)

		curRoot := append(append([]pack.TreeEntry(nil), rootEntries...), pack.TreeEntry{
			Mode: 0o040000,
			Name: "top-199",
			OID:  dirTree.OID,
		})
		rootTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(curRoot))
		addObj(rootTree)

		var parents []pack.OID
		if !prevCommitOID.IsZero() {
			parents = []pack.OID{prevCommitOID}
		}
		commit := makeBenchCommit(rootTree.OID, parents, fmt.Sprintf("commit %d\n", c))
		addObj(commit)
		prevCommitOID = commit.OID
	}

	return &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects:       objs,
		Entries:       entries,
	}, existingFallback
}

func build100RulesDescriptor() wasm.ContentRuleDescriptor {
	rules := make([]wasm.ContentRule, 0, 100)
	for i := 0; i < 40; i++ {
		rules = append(rules, wasm.ContentRule{
			RuleID:   fmt.Sprintf("prefix-rule-%02d", i),
			Type:     wasm.ContentRuleFilePathRestriction,
			Patterns: []string{fmt.Sprintf("secrets/svc-%02d/**", i)},
		})
	}
	for i := 0; i < 30; i++ {
		rules = append(rules, wasm.ContentRule{
			RuleID:     fmt.Sprintf("ext-rule-%02d", i),
			Type:       wasm.ContentRuleFileExtensionRestriction,
			Extensions: []string{fmt.Sprintf(".badext%02d", i), ".pem", ".key"},
		})
	}
	for i := 0; i < 20; i++ {
		rules = append(rules, wasm.ContentRule{
			RuleID:   fmt.Sprintf("glob-rule-%02d", i),
			Type:     wasm.ContentRuleFilePathRestriction,
			Patterns: []string{fmt.Sprintf("**/restricted_%02d/*.yaml", i)},
		})
	}
	for i := 0; i < 5; i++ {
		rules = append(rules, wasm.ContentRule{
			RuleID:        fmt.Sprintf("len-rule-%02d", i),
			Type:          wasm.ContentRuleMaxFilePathLength,
			MaxPathLength: 256,
		})
	}
	for i := 0; i < 5; i++ {
		rules = append(rules, wasm.ContentRule{
			RuleID:           fmt.Sprintf("size-rule-%02d", i),
			Type:             wasm.ContentRuleMaxFileSize,
			MaxFileSizeBytes: 10 << 20,
		})
	}
	return wasm.ContentRuleDescriptor{Rules: rules}
}

func build50KBPack() *pack.ParsedPack {
	objs := make(map[pack.OID]*pack.Object, 25)
	var entries []pack.Entry
	var treeEntries []pack.TreeEntry
	payload := bytes.Repeat([]byte("a"), 2560) // 20 x 2.5 KiB = 50 KiB

	for i := 0; i < 20; i++ {
		b := makeBenchObj(pack.ObjBlob, append([]byte(fmt.Sprintf("// file %d\n", i)), payload...))
		objs[b.OID] = b
		entries = append(entries, pack.Entry{OID: b.OID, Type: pack.ObjBlob, Size: int64(len(b.Data))})
		treeEntries = append(treeEntries, pack.TreeEntry{
			Mode: 0o100644,
			Name: fmt.Sprintf("module_%02d.go", i),
			OID:  b.OID,
		})
	}
	tree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(treeEntries))
	objs[tree.OID] = tree
	entries = append(entries, pack.Entry{OID: tree.OID, Type: pack.ObjTree, Size: int64(len(tree.Data))})

	commit := makeBenchCommit(tree.OID, nil, "50KB pack push\n")
	objs[commit.OID] = commit
	entries = append(entries, pack.Entry{OID: commit.OID, Type: pack.ObjCommit, Size: int64(len(commit.Data))})

	return &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects:       objs,
		Entries:       entries,
	}
}

// BenchmarkContentPass200kRepoBranchCreation verifies ADR-0007 §8.2 Benchmark 2a:
// receive-pack branch creation with 1 new commit on a 200k-file repo completes content pass in < 10 ms.
func BenchmarkContentPass200kRepoBranchCreation(b *testing.B) {
	parsed, fallback := build200kRepoBranchCreatePack(1)
	compiled, err := wasm.CompileContentRules(build100RulesDescriptor())
	if err != nil {
		b.Fatal(err)
	}
	adapter := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, fallback)).(wasm.NewObjectReader)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := compiled.EvaluateStream(ctx, adapter.WalkNewObjects)
		if err != nil || !res.Passed {
			b.Fatalf("EvaluateStream failed: res=%+v err=%v", res, err)
		}
	}
}

// BenchmarkContentPass200kRepo100Commits100Rules verifies ADR-0007 §8.2 Benchmark 2b:
// 100-commit push against 100 path/extension rules on a 200k-file repo completes in < 50 ms.
func BenchmarkContentPass200kRepo100Commits100Rules(b *testing.B) {
	parsed, fallback := build200kRepoBranchCreatePack(100)
	compiled, err := wasm.CompileContentRules(build100RulesDescriptor())
	if err != nil {
		b.Fatal(err)
	}
	adapter := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, fallback)).(wasm.NewObjectReader)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := compiled.EvaluateStream(ctx, adapter.WalkNewObjects)
		if err != nil || !res.Passed {
			b.Fatalf("EvaluateStream failed: res=%+v err=%v", res, err)
		}
	}
}

// BenchmarkContentPass50KBPack verifies ADR-0007 §8.1:
// native Push content pass on 10-100 KB pack meets < 2 ms p50, < 10 ms p99.
func BenchmarkContentPass50KBPack(b *testing.B) {
	parsed := build50KBPack()
	compiled, err := wasm.CompileContentRules(build100RulesDescriptor())
	if err != nil {
		b.Fatal(err)
	}
	adapter := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, nil)).(wasm.NewObjectReader)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := compiled.EvaluateStream(ctx, adapter.WalkNewObjects)
		if err != nil || !res.Passed {
			b.Fatalf("EvaluateStream failed: res=%+v err=%v", res, err)
		}
	}
}

// BenchmarkChangedPathsStream10K verifies zero-hunk streaming parser speed on 10,000 changed paths.
func BenchmarkChangedPathsStream10K(b *testing.B) {
	var raw bytes.Buffer
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)
	for i := 0; i < 10_000; i++ {
		fmt.Fprintf(&raw, ":100644 100644 %s %s M\x00src/pkg%d/file_%d.go\x00", oidA, oidB, i%100, i)
	}
	data := raw.Bytes()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		count := 0
		w := newChangedPathsStreamWriter(defaultMaxChangedPaths, func(_ *rpc.ChangedPath) error {
			count++
			return nil
		}, nil)
		if _, err := w.Write(data); err != nil {
			b.Fatal(err)
		}
		if err := w.Flush(); err != nil {
			b.Fatal(err)
		}
		if count != 10_000 {
			b.Fatalf("count = %d, want 10000", count)
		}
	}
}

func TestADR0007ContentPassLatencyBudgets(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping latency budget assertion in short mode")
	}

	// 1. Branch creation on 200k-file repo < 10 ms.
	parsed200k, fallback := build200kRepoBranchCreatePack(1)
	compiled, err := wasm.CompileContentRules(build100RulesDescriptor())
	if err != nil {
		t.Fatal(err)
	}
	adapter200k := NewPackObjectReaderAdapter(pack.NewPackReader(parsed200k, fallback)).(wasm.NewObjectReader)
	start := time.Now()
	res, err := compiled.EvaluateStream(context.Background(), adapter200k.WalkNewObjects)
	elapsed200k := time.Since(start)
	if err != nil || !res.Passed {
		t.Fatalf("200k repo content pass failed: res=%+v err=%v", res, err)
	}
	if elapsed200k > 10*time.Millisecond {
		t.Fatalf("200k-file branch creation content pass took %v, budget < 10ms", elapsed200k)
	}

	// 2. 50 KB pack p50 < 2 ms, p99 < 10 ms.
	parsed50k := build50KBPack()
	adapter50k := NewPackObjectReaderAdapter(pack.NewPackReader(parsed50k, nil)).(wasm.NewObjectReader)
	const samples = 100
	durations := make([]time.Duration, samples)
	for i := 0; i < samples; i++ {
		t0 := time.Now()
		r, evalErr := compiled.EvaluateStream(context.Background(), adapter50k.WalkNewObjects)
		durations[i] = time.Since(t0)
		if evalErr != nil || !r.Passed {
			t.Fatalf("50KB pack content pass failed: res=%+v err=%v", r, evalErr)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p50 := durations[samples/2]
	p99 := durations[samples-1]
	if p50 > 2*time.Millisecond || p99 > 10*time.Millisecond {
		t.Fatalf("50KB pack latency p50=%v p99=%v exceeds ADR-0007 §8.1 budget (<2ms p50, <10ms p99)", p50, p99)
	}
}
