package pack

import (
	"bytes"
	"context"
	"fmt"
	"testing"
)

func buildTestTreeBytes(entries []TreeEntry) []byte {
	var buf bytes.Buffer
	for _, e := range entries {
		fmt.Fprintf(&buf, "%o %s\x00", e.Mode, e.Name)
		buf.Write(e.OID.Bytes())
	}
	return buf.Bytes()
}

func makeTestObject(typ ObjectType, data []byte) *Object {
	oid := ComputeOID(typ, data)
	return &Object{OID: oid, Type: typ, Data: data}
}

func makeTestCommit(treeOID OID, parents []OID, msg string) *Object {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "tree %s\n", treeOID.String())
	for _, p := range parents {
		fmt.Fprintf(&buf, "parent %s\n", p.String())
	}
	buf.WriteString("author Alice <alice@example.com> 1700000000 +0000\n")
	buf.WriteString("committer Alice <alice@example.com> 1700000000 +0000\n\n")
	buf.WriteString(msg)
	return makeTestObject(ObjCommit, buf.Bytes())
}

func TestPackReaderWalkNewObjectsSkipsExistingAndVisitedTrees(t *testing.T) {
	// Existing repo has 200 subtrees that are NOT in the incoming pack.
	existingFallback := make(MapBaseResolver)
	rootEntries := make([]TreeEntry, 0, 201)
	for i := 0; i < 200; i++ {
		blob := makeTestObject(ObjBlob, []byte(fmt.Sprintf("old-content-%d", i)))
		existingFallback[blob.OID] = *blob
		subTree := makeTestObject(ObjTree, buildTestTreeBytes([]TreeEntry{
			{Mode: 0o100644, Name: "file.txt", OID: blob.OID},
		}))
		existingFallback[subTree.OID] = *subTree
		rootEntries = append(rootEntries, TreeEntry{
			Mode: 0o040000,
			Name: fmt.Sprintf("dir-%03d", i),
			OID:  subTree.OID,
		})
	}

	// Incoming pack adds 1 new blob inside a new subtree, plus a second commit referencing
	// the same new subtree to verify visited-tree-OID memoization.
	newBlob := makeTestObject(ObjBlob, []byte("brand new secret payload"))
	sharedNewSubTree := makeTestObject(ObjTree, buildTestTreeBytes([]TreeEntry{
		{Mode: 0o100644, Name: "new.key", OID: newBlob.OID},
	}))
	rootEntries = append(rootEntries, TreeEntry{
		Mode: 0o040000,
		Name: "new-dir",
		OID:  sharedNewSubTree.OID,
	})
	newRootTree := makeTestObject(ObjTree, buildTestTreeBytes(rootEntries))
	commit1 := makeTestCommit(newRootTree.OID, nil, "commit 1\n")

	// Second commit has a different root tree pointing to the same sharedNewSubTree.
	rootEntries2 := append([]TreeEntry(nil), rootEntries...)
	secondBlob := makeTestObject(ObjBlob, []byte("second file"))
	rootEntries2 = append(rootEntries2, TreeEntry{
		Mode: 0o100644,
		Name: "README.md",
		OID:  secondBlob.OID,
	})
	newRootTree2 := makeTestObject(ObjTree, buildTestTreeBytes(rootEntries2))
	commit2 := makeTestCommit(newRootTree2.OID, []OID{commit1.OID}, "commit 2\n")

	parsed := &ParsedPack{
		HashAlgorithm: SHA1,
		Objects: map[OID]*Object{
			newBlob.OID:          newBlob,
			secondBlob.OID:       secondBlob,
			sharedNewSubTree.OID: sharedNewSubTree,
			newRootTree.OID:      newRootTree,
			newRootTree2.OID:     newRootTree2,
			commit1.OID:          commit1,
			commit2.OID:          commit2,
		},
		Entries: []Entry{
			{OID: newBlob.OID, Type: ObjBlob, Size: int64(len(newBlob.Data))},
			{OID: secondBlob.OID, Type: ObjBlob, Size: int64(len(secondBlob.Data))},
			{OID: sharedNewSubTree.OID, Type: ObjTree, Size: int64(len(sharedNewSubTree.Data))},
			{OID: newRootTree.OID, Type: ObjTree, Size: int64(len(newRootTree.Data))},
			{OID: newRootTree2.OID, Type: ObjTree, Size: int64(len(newRootTree2.Data))},
			{OID: commit1.OID, Type: ObjCommit, Size: int64(len(commit1.Data))},
			{OID: commit2.OID, Type: ObjCommit, Size: int64(len(commit2.Data))},
		},
	}

	// Fallback counts how many times ResolveBase is called; it MUST be 0 because
	// WalkNewObjects skips trees not in the incoming pack.
	fallbackCalls := 0
	countingFallback := FuncBaseResolver(func(oid OID) (ObjectType, []byte, error) {
		fallbackCalls++
		return existingFallback.ResolveBase(oid)
	})

	reader := NewPackReader(parsed, countingFallback)
	var got []NewObjectEntry
	err := reader.WalkNewObjects(context.Background(), func(entry NewObjectEntry) error {
		got = append(got, entry)
		return nil
	})
	if err != nil {
		t.Fatalf("WalkNewObjects() error = %v", err)
	}
	if fallbackCalls != 0 {
		t.Fatalf("fallback ResolveBase called %d times, want 0 (existing trees must be skipped)", fallbackCalls)
	}

	byPath := make(map[string]NewObjectEntry, len(got))
	for _, e := range got {
		byPath[e.Path] = e
	}
	if len(got) != 2 {
		t.Fatalf("got %d new objects (%+v), want 2 (visited-tree memo must prevent duplicate emission)", len(got), got)
	}
	if e, ok := byPath["new-dir/new.key"]; !ok || e.SizeBytes != int64(len(newBlob.Data)) || e.Mode != 0o100644 || e.OID != newBlob.OID {
		t.Fatalf("unexpected entry for new-dir/new.key: %+v", e)
	}
	if e, ok := byPath["README.md"]; !ok || e.SizeBytes != int64(len(secondBlob.Data)) || e.OID != secondBlob.OID {
		t.Fatalf("unexpected entry for README.md: %+v", e)
	}
}

func TestPackReaderListNewObjectsPaging(t *testing.T) {
	objs := make(map[OID]*Object)
	var entries []Entry
	var treeEntries []TreeEntry

	for i := 0; i < 5; i++ {
		b := makeTestObject(ObjBlob, []byte(fmt.Sprintf("blob-%d", i)))
		objs[b.OID] = b
		entries = append(entries, Entry{OID: b.OID, Type: ObjBlob, Size: int64(len(b.Data))})
		treeEntries = append(treeEntries, TreeEntry{Mode: 0o100644, Name: fmt.Sprintf("f%d.txt", i), OID: b.OID})
	}
	tree := makeTestObject(ObjTree, buildTestTreeBytes(treeEntries))
	objs[tree.OID] = tree
	entries = append(entries, Entry{OID: tree.OID, Type: ObjTree, Size: int64(len(tree.Data))})

	commit := makeTestCommit(tree.OID, nil, "add 5 files\n")
	objs[commit.OID] = commit
	entries = append(entries, Entry{OID: commit.OID, Type: ObjCommit, Size: int64(len(commit.Data))})

	reader := NewPackReader(&ParsedPack{HashAlgorithm: SHA1, Objects: objs, Entries: entries}, nil)

	var all []NewObjectEntry
	cursor := ""
	for {
		page, err := reader.ListNewObjects(context.Background(), cursor, 2)
		if err != nil {
			t.Fatalf("ListNewObjects(cursor=%q) error = %v", cursor, err)
		}
		all = append(all, page.Objects...)
		if !page.HasMore {
			break
		}
		cursor = page.NextCursor
	}
	if len(all) != 5 {
		t.Fatalf("paged total = %d, want 5", len(all))
	}
}

func TestPackReaderListNewCommitsPagedBeyond1000(t *testing.T) {
	const totalCommits = 1250
	objs := make(map[OID]*Object, totalCommits+1)
	tree := makeTestObject(ObjTree, nil)
	objs[tree.OID] = tree

	baseCommit := makeTestCommit(tree.OID, nil, "base\n")
	objs[baseCommit.OID] = baseCommit

	prev := baseCommit.OID
	for i := 0; i < totalCommits; i++ {
		c := makeTestCommit(tree.OID, []OID{prev}, fmt.Sprintf("commit %d\n", i))
		objs[c.OID] = c
		prev = c.OID
	}

	reader := NewPackReader(&ParsedPack{HashAlgorithm: SHA1, Objects: objs}, nil)

	var collected []CommitMeta
	cursor := ""
	pages := 0
	for {
		page, err := reader.ListNewCommitsPaged(context.Background(), baseCommit.OID, prev, cursor, 300)
		if err != nil {
			t.Fatalf("ListNewCommitsPaged(cursor=%q) error = %v", cursor, err)
		}
		collected = append(collected, page.Commits...)
		pages++
		if !page.HasMore {
			break
		}
		cursor = page.NextCursor
	}
	if len(collected) != totalCommits {
		t.Fatalf("collected %d commits across %d pages, want %d", len(collected), pages, totalCommits)
	}
	if pages != 5 {
		t.Fatalf("pages = %d, want 5", pages)
	}
}

func TestPackReaderBlobSizeUsesPackEntriesWithoutReadingFallbackBlob(t *testing.T) {
	b1 := makeTestObject(ObjBlob, []byte("hello world"))
	t1 := makeTestObject(ObjTree, buildTestTreeBytes([]TreeEntry{
		{Mode: 0o100644, Name: "a.txt", OID: b1.OID},
	}))

	// Pack has entry size metadata even if we verify entrySize lookup works directly.
	parsed := &ParsedPack{
		HashAlgorithm: SHA1,
		Objects: map[OID]*Object{
			t1.OID: t1,
			b1.OID: b1,
		},
		Entries: []Entry{
			{OID: b1.OID, Type: ObjBlob, Size: 987654321}, // simulated pack index size
		},
	}

	reader := NewPackReader(parsed, nil)
	changes, err := reader.DiffTreeContext(context.Background(), OID{}, t1.OID, 10)
	if err != nil {
		t.Fatalf("DiffTreeContext error = %v", err)
	}
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want 1", len(changes))
	}
	if changes[0].NewSize != 987654321 {
		t.Fatalf("NewSize = %d, want 987654321 (from pack entry metadata)", changes[0].NewSize)
	}
}

type sizeOnlyFallbackResolver struct {
	t            *testing.T
	sizes        map[OID]int64
	resolveCalls int
	sizeCalls    int
}

func (r *sizeOnlyFallbackResolver) ResolveBase(oid OID) (ObjectType, []byte, error) {
	r.resolveCalls++
	r.t.Errorf("ResolveBase(%s) called; expected metadata-only size resolution with 0 blob reads", oid)
	return 0, nil, ErrObjectNotFound
}

func (r *sizeOnlyFallbackResolver) ResolveSize(oid OID) (ObjectType, int64, error) {
	r.sizeCalls++
	if sz, ok := r.sizes[oid]; ok {
		return ObjBlob, sz, nil
	}
	return 0, 0, ErrObjectNotFound
}

func TestPackReaderDiffTreeBlobSizeUsesObjectSizeResolverWithoutResolveBase(t *testing.T) {
	const fiftyMiB = 50 << 20
	blobOID := ComputeOID(ObjBlob, []byte("fallback-50mib-placeholder"))
	tree := makeTestObject(ObjTree, buildTestTreeBytes([]TreeEntry{
		{Mode: 0o100644, Name: "weights.bin", OID: blobOID},
	}))

	fb := &sizeOnlyFallbackResolver{
		t:     t,
		sizes: map[OID]int64{blobOID: fiftyMiB},
	}
	parsed := &ParsedPack{
		HashAlgorithm: SHA1,
		Objects:       map[OID]*Object{tree.OID: tree},
	}

	reader := NewPackReader(parsed, fb)
	changes, err := reader.DiffTreeContext(context.Background(), OID{}, tree.OID, 10)
	if err != nil {
		t.Fatalf("DiffTreeContext error = %v", err)
	}
	if len(changes) != 1 {
		t.Fatalf("got %d changes, want 1", len(changes))
	}
	if changes[0].NewSize != fiftyMiB {
		t.Fatalf("NewSize = %d, want %d (50 MiB)", changes[0].NewSize, fiftyMiB)
	}
	if fb.resolveCalls != 0 {
		t.Fatalf("ResolveBase calls = %d, want 0", fb.resolveCalls)
	}
	if fb.sizeCalls != 1 {
		t.Fatalf("ResolveSize calls = %d, want 1", fb.sizeCalls)
	}
}
