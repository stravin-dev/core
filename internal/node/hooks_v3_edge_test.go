package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync/atomic"
	"testing"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/pack"
)

type memWasmLoaderV3 struct {
	modules map[string][]byte
}

func (l *memWasmLoaderV3) Put(raw []byte) string {
	sum := sha256.Sum256(raw)
	key := hex.EncodeToString(sum[:])
	if l.modules == nil {
		l.modules = make(map[string][]byte)
	}
	l.modules[key] = raw
	return key
}

func (l *memWasmLoaderV3) LoadWasm(_ context.Context, sha256Hex string) ([]byte, error) {
	b, ok := l.modules[sha256Hex]
	if !ok {
		return nil, wasm.ErrMissingArtifact
	}
	return b, nil
}

type staticHookStoreV3 struct {
	hooks []wasm.HookConfig
}

func (s *staticHookStoreV3) ListHooks(_ context.Context, _, _, _ string) ([]wasm.HookConfig, error) {
	return s.hooks, nil
}

// buildEvaluateContentRulesV3Wasm emits a minimal Wasm module that calls
// stravin.evaluate_content_rules_v3 with descJSON and returns the host's JSON output
// via stravin.set_verdict(ALLOW, outPtr, n).
func buildEvaluateContentRulesV3Wasm(descJSON []byte) []byte {
	encULEB := func(v uint32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if v != 0 {
				b |= 0x80
			}
			out = append(out, b)
			if v == 0 {
				break
			}
		}
		return out
	}
	encSLEB := func(v int32) []byte {
		var out []byte
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
				out = append(out, b)
				break
			}
			out = append(out, b|0x80)
		}
		return out
	}
	i32Const := func(v int32) []byte { return append([]byte{0x41}, encSLEB(v)...) }
	encName := func(s string) []byte { return append(encULEB(uint32(len(s))), []byte(s)...) }
	encSec := func(id byte, payload []byte) []byte {
		out := []byte{id}
		out = append(out, encULEB(uint32(len(payload)))...)
		return append(out, payload...)
	}

	var out []byte
	out = append(out, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Type section:
	// 0: (i32, i32, i32, i32) -> i32  [evaluate_content_rules_v3]
	// 1: (i32, i32, i32) -> i32       [set_verdict]
	// 2: () -> ()                     [run]
	var typeSec []byte
	typeSec = append(typeSec, 0x03)
	typeSec = append(typeSec, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f)
	typeSec = append(typeSec, 0x60, 0x03, 0x7f, 0x7f, 0x7f, 0x01, 0x7f)
	typeSec = append(typeSec, 0x60, 0x00, 0x00)
	out = append(out, encSec(1, typeSec)...)

	// Import section:
	var impSec []byte
	impSec = append(impSec, 0x02)
	impSec = append(impSec, encName("stravin")...)
	impSec = append(impSec, encName("evaluate_content_rules_v3")...)
	impSec = append(impSec, 0x00, 0x00)
	impSec = append(impSec, encName("stravin")...)
	impSec = append(impSec, encName("set_verdict")...)
	impSec = append(impSec, 0x00, 0x01)
	out = append(out, encSec(2, impSec)...)

	// Function section: func 2 uses type 2.
	out = append(out, encSec(3, []byte{0x01, 0x02})...)
	// Memory section: 1 page (64 KiB).
	out = append(out, encSec(5, []byte{0x01, 0x00, 0x01})...)

	// Export section: run (func 2), memory (mem 0).
	var expSec []byte
	expSec = append(expSec, 0x02)
	expSec = append(expSec, encName("run")...)
	expSec = append(expSec, 0x00, 0x02)
	expSec = append(expSec, encName("memory")...)
	expSec = append(expSec, 0x02, 0x00)
	out = append(out, encSec(7, expSec)...)

	// Code section: call evaluate_content_rules_v3(1024, len, 4096, 8192), pass result to set_verdict.
	var body []byte
	body = append(body, 0x01, 0x01, 0x7f) // 1 i32 local
	body = append(body, i32Const(1024)...)
	body = append(body, i32Const(int32(len(descJSON)))...)
	body = append(body, i32Const(4096)...)
	body = append(body, i32Const(8192)...)
	body = append(body, 0x10, 0x00) // call 0 (evaluate_content_rules_v3)
	body = append(body, 0x21, 0x00) // local.set 0
	body = append(body, i32Const(0)...)
	body = append(body, i32Const(4096)...)
	body = append(body, 0x20, 0x00) // local.get 0
	body = append(body, 0x10, 0x01) // call 1 (set_verdict)
	body = append(body, 0x1a, 0x0b) // drop, end

	var codeSec []byte
	codeSec = append(codeSec, 0x01)
	codeSec = append(codeSec, encULEB(uint32(len(body)))...)
	codeSec = append(codeSec, body...)
	out = append(out, encSec(10, codeSec)...)

	// Data section: descJSON at offset 1024.
	var dataSec []byte
	dataSec = append(dataSec, 0x01, 0x00)
	dataSec = append(dataSec, i32Const(1024)...)
	dataSec = append(dataSec, 0x0b)
	dataSec = append(dataSec, encULEB(uint32(len(descJSON)))...)
	dataSec = append(dataSec, descJSON...)
	out = append(out, encSec(11, dataSec)...)

	return out
}

func runEvaluateContentRulesV3Guest(
	t *testing.T,
	desc wasm.ContentRuleDescriptor,
	reader wasm.ObjectReader,
	oldOIDHex, newOIDHex string,
) wasm.ContentEvalResult {
	t.Helper()
	descBytes, err := json.Marshal(desc)
	if err != nil {
		t.Fatalf("marshal descriptor: %v", err)
	}
	loader := &memWasmLoaderV3{}
	sha := loader.Put(buildEvaluateContentRulesV3Wasm(descBytes))
	store := &staticHookStoreV3{
		hooks: []wasm.HookConfig{{
			HookID:     "content-v3-edge",
			WasmSHA256: sha,
			RefGlob:    "refs/heads/*",
			FailMode:   wasm.FailModeClosed,
		}},
	}
	eng := wasm.NewEngine(loader, store, wasm.EngineConfig{MaxConcurrency: 2})
	defer func() { _ = eng.Close(context.Background()) }()

	res, err := eng.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme",
		RepoID:   "repo",
		Updates: []wasm.RefUpdate{{
			Ref:       "refs/heads/main",
			OldOIDHex: oldOIDHex,
			NewOIDHex: newOIDHex,
		}},
	}, reader)
	if err != nil {
		t.Fatalf("EvaluatePush error = %v", err)
	}
	if !res.Allowed || len(res.HookOutcomes) != 1 {
		t.Fatalf("unexpected pipeline result: %+v", res)
	}
	var evalRes wasm.ContentEvalResult
	if err := json.Unmarshal([]byte(res.HookOutcomes[0].Message), &evalRes); err != nil {
		t.Fatalf("unmarshal ContentEvalResult %q: %v", res.HookOutcomes[0].Message, err)
	}
	return evalRes
}

// TestEvaluateContentRulesV3CatchesSecretAddedThenDeletedInSamePush verifies ADR-0007 §2.3:
// a secret file added in commit 1 and deleted in commit 2 of the same push is absent from
// the tip tree diff, yet WalkNewObjects + evaluate_content_rules_v3 still catches it.
func TestEvaluateContentRulesV3CatchesSecretAddedThenDeletedInSamePush(t *testing.T) {
	readmeBlob := makeBenchObj(pack.ObjBlob, []byte("# repo\n"))
	baseTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readmeBlob.OID},
	}))
	baseCommit := makeBenchCommit(baseTree.OID, nil, "initial\n")

	existingFallback := pack.MapBaseResolver{
		readmeBlob.OID: *readmeBlob,
		baseTree.OID:   *baseTree,
		baseCommit.OID: *baseCommit,
	}

	// Commit 1 adds secrets/api.key.
	secretBlob := makeBenchObj(pack.ObjBlob, []byte("sk_live_super_secret_token"))
	secretsSubTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "api.key", OID: secretBlob.OID},
	}))
	tree1 := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readmeBlob.OID},
		{Mode: 0o040000, Name: "secrets", OID: secretsSubTree.OID},
	}))
	commit1 := makeBenchCommit(tree1.OID, []pack.OID{baseCommit.OID}, "commit 1: accidentally add secret\n")

	// Commit 2 removes secrets/api.key so tip tree only has README.md (updated).
	readme2Blob := makeBenchObj(pack.ObjBlob, []byte("# repo\nupdated\n"))
	tree2 := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readme2Blob.OID},
	}))
	commit2 := makeBenchCommit(tree2.OID, []pack.OID{commit1.OID}, "commit 2: remove secret\n")

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			secretBlob.OID:     secretBlob,
			secretsSubTree.OID: secretsSubTree,
			tree1.OID:          tree1,
			commit1.OID:        commit1,
			readme2Blob.OID:    readme2Blob,
			tree2.OID:          tree2,
			commit2.OID:        commit2,
		},
		Entries: []pack.Entry{
			{OID: secretBlob.OID, Type: pack.ObjBlob, Size: int64(len(secretBlob.Data))},
			{OID: secretsSubTree.OID, Type: pack.ObjTree, Size: int64(len(secretsSubTree.Data))},
			{OID: tree1.OID, Type: pack.ObjTree, Size: int64(len(tree1.Data))},
			{OID: commit1.OID, Type: pack.ObjCommit, Size: int64(len(commit1.Data))},
			{OID: readme2Blob.OID, Type: pack.ObjBlob, Size: int64(len(readme2Blob.Data))},
			{OID: tree2.OID, Type: pack.ObjTree, Size: int64(len(tree2.Data))},
			{OID: commit2.OID, Type: pack.ObjCommit, Size: int64(len(commit2.Data))},
		},
	}

	packReader := pack.NewPackReader(parsed, existingFallback)

	// Confirm tip-only diff does NOT contain secrets/api.key.
	tipDiff, err := packReader.DiffTreeContext(context.Background(), baseTree.OID, tree2.OID, 100)
	if err != nil {
		t.Fatalf("DiffTreeContext: %v", err)
	}
	for _, ch := range tipDiff {
		if ch.Path == "secrets/api.key" {
			t.Fatalf("tip diff unexpectedly contains deleted secret path: %+v", ch)
		}
	}

	// Evaluate content rules via Wasm guest calling evaluate_content_rules_v3.
	evalRes := runEvaluateContentRulesV3Guest(
		t,
		wasm.ContentRuleDescriptor{
			Rules: []wasm.ContentRule{
				{RuleID: "no-key-ext", Type: wasm.ContentRuleFileExtensionRestriction, Extensions: []string{".key"}},
				{RuleID: "no-secrets-dir", Type: wasm.ContentRuleFilePathRestriction, Patterns: []string{"secrets/**"}},
			},
		},
		NewPackObjectReaderAdapter(packReader),
		baseCommit.OID.String(),
		commit2.OID.String(),
	)

	if evalRes.Passed {
		t.Fatalf("expected Passed=false (secret added in commit 1 and deleted in commit 2 must be caught), got %+v", evalRes)
	}
	gotRules := make(map[string]bool)
	for _, v := range evalRes.Violations {
		if v.Path == "secrets/api.key" {
			gotRules[v.RuleID] = true
		}
	}
	if !gotRules["no-key-ext"] || !gotRules["no-secrets-dir"] {
		t.Fatalf("expected both no-key-ext and no-secrets-dir violations on secrets/api.key, got %+v", evalRes.Violations)
	}
}

type noBlobReadPackReader struct {
	*pack.PackReader
	t                  *testing.T
	forbiddenBlobOID   pack.OID
	readObjectCalls    atomic.Int32
	readBlobChunkCalls atomic.Int32
}

func (r *noBlobReadPackReader) ReadObject(oid pack.OID) (pack.ObjectType, []byte, error) {
	if oid == r.forbiddenBlobOID {
		r.readObjectCalls.Add(1)
		r.t.Errorf("ReadObject called for 50 MiB blob %s; expected 0 blob reads", oid)
	}
	return r.PackReader.ReadObject(oid)
}

func (r *noBlobReadPackReader) ReadBlobChunk(blobOID pack.OID, offset uint64, maxBytes uint32) ([]byte, error) {
	if blobOID == r.forbiddenBlobOID {
		r.readBlobChunkCalls.Add(1)
		r.t.Errorf("ReadBlobChunk called for 50 MiB blob %s; expected 0 blob reads", blobOID)
	}
	return r.PackReader.ReadBlobChunk(blobOID, offset, maxBytes)
}

// TestEvaluateContentRulesV3Rejects50MiBBlobWithoutBlobRead verifies that a 50 MiB blob
// is rejected by evaluate_content_rules_v3 (max_file_size) using pack entry metadata alone,
// with zero ReadObject / ReadBlobChunk / fallback ResolveBase calls.
func TestEvaluateContentRulesV3Rejects50MiBBlobWithoutBlobRead(t *testing.T) {
	const (
		fiftyMiB = 50 << 20
		tenMiB   = 10 << 20
	)

	hugeOID := pack.ComputeOID(pack.ObjBlob, []byte("50-mib-metadata-only-placeholder"))
	// Store a metadata-only entry (Data: nil) in Objects so any accidental read of Data would yield 0 bytes,
	// while pack.Entries carries the true 50 MiB uncompressed object size from the pack header.
	hugePlaceholder := &pack.Object{OID: hugeOID, Type: pack.ObjBlob, Data: nil}

	assetsTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "huge-model.bin", OID: hugeOID},
	}))
	rootTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o040000, Name: "assets", OID: assetsTree.OID},
	}))
	commit := makeBenchCommit(rootTree.OID, nil, "add 50 MiB blob\n")

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			hugeOID:        hugePlaceholder,
			assetsTree.OID: assetsTree,
			rootTree.OID:   rootTree,
			commit.OID:     commit,
		},
		Entries: []pack.Entry{
			{OID: hugeOID, Type: pack.ObjBlob, Size: fiftyMiB},
			{OID: assetsTree.OID, Type: pack.ObjTree, Size: int64(len(assetsTree.Data))},
			{OID: rootTree.OID, Type: pack.ObjTree, Size: int64(len(rootTree.Data))},
			{OID: commit.OID, Type: pack.ObjCommit, Size: int64(len(commit.Data))},
		},
	}

	var resolveBaseCalls atomic.Int32
	forbidFallback := pack.FuncBaseResolver(func(oid pack.OID) (pack.ObjectType, []byte, error) {
		resolveBaseCalls.Add(1)
		t.Errorf("fallback ResolveBase(%s) called; expected 0 fallback reads", oid)
		return 0, nil, pack.ErrObjectNotFound
	})

	guarded := &noBlobReadPackReader{
		PackReader:       pack.NewPackReader(parsed, forbidFallback),
		t:                t,
		forbiddenBlobOID: hugeOID,
	}

	evalRes := runEvaluateContentRulesV3Guest(
		t,
		wasm.ContentRuleDescriptor{
			Rules: []wasm.ContentRule{{
				RuleID:           "max-file-size",
				Type:             wasm.ContentRuleMaxFileSize,
				MaxFileSizeBytes: tenMiB,
			}},
		},
		NewPackObjectReaderAdapter(guarded),
		"0000000000000000000000000000000000000000",
		commit.OID.String(),
	)

	if evalRes.Passed {
		t.Fatalf("expected Passed=false for 50 MiB blob against 10 MiB limit, got %+v", evalRes)
	}
	if len(evalRes.Violations) != 1 {
		t.Fatalf("expected 1 violation, got %+v", evalRes.Violations)
	}
	v := evalRes.Violations[0]
	if v.RuleID != "max-file-size" || v.Path != "assets/huge-model.bin" || v.SizeBytes != fiftyMiB {
		t.Fatalf("unexpected violation: %+v", v)
	}
	if guarded.readObjectCalls.Load() != 0 || guarded.readBlobChunkCalls.Load() != 0 || resolveBaseCalls.Load() != 0 {
		t.Fatalf("unexpected blob reads: ReadObject=%d ReadBlobChunk=%d ResolveBase=%d",
			guarded.readObjectCalls.Load(), guarded.readBlobChunkCalls.Load(), resolveBaseCalls.Load())
	}
}
