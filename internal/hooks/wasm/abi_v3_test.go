package wasm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type stubV3ObjectReader struct {
	stubObjectReader
	newObjects []NewObjectEntry
	sigResults map[string]SignatureResult
}

func (r *stubV3ObjectReader) WalkNewObjects(_ context.Context, fn func(NewObjectEntry) error) error {
	for _, o := range r.newObjects {
		if err := fn(o); err != nil {
			return err
		}
	}
	return nil
}

func (r *stubV3ObjectReader) ListNewObjects(_ context.Context, _ string, limit uint32) (NewObjectPage, error) {
	objs := r.newObjects
	hasMore := false
	nextCursor := ""
	if limit > 0 && int(limit) < len(objs) {
		objs = objs[:limit]
		hasMore = true
		nextCursor = "1"
	}
	return NewObjectPage{Objects: objs, NextCursor: nextCursor, HasMore: hasMore}, nil
}

func (r *stubV3ObjectReader) ListNewCommitsPaged(_ context.Context, _, _, _ string, limit uint32) (CommitPage, error) {
	commits := r.commits
	hasMore := false
	nextCursor := ""
	if limit > 0 && int(limit) < len(commits) {
		commits = commits[:limit]
		hasMore = true
		nextCursor = "1"
	}
	return CommitPage{Commits: commits, NextCursor: nextCursor, HasMore: hasMore}, nil
}

func (r *stubV3ObjectReader) GetSignatureStatus(_ context.Context, commitOIDHex string) (SignatureResult, error) {
	if res, ok := r.sigResults[commitOIDHex]; ok {
		return res, nil
	}
	return SignatureResult{CommitOID: commitOIDHex, Status: SignatureUnverified}, nil
}

// buildWasmABIV3ProbeModule emits a Wasm module that calls one ABI v3 host function,
// writes its JSON output into linear memory at outPtr=4096, and passes that JSON payload
// back to the host via set_verdict(ALLOW, 4096, n) so tests can inspect the exact wire JSON.
func buildWasmABIV3ListNewObjectsModule() []byte {
	var body []byte
	body = append(body, i32Const(0)...)    // cursorPtr
	body = append(body, i32Const(0)...)    // cursorLen
	body = append(body, i32Const(10)...)   // limit
	body = append(body, i32Const(4096)...) // outPtr
	body = append(body, i32Const(8192)...) // outCap
	body = append(body, callOp(0)...)      // list_new_objects_v3 -> n
	body = append(body, 0x21, 0x00)        // local.set 0 (n)
	body = append(body, i32Const(0)...)    // ALLOW
	body = append(body, i32Const(4096)...) // msgPtr
	body = append(body, 0x20, 0x00)        // local.get 0 (n)
	body = append(body, callOp(1)...)      // set_verdict
	body = append(body, 0x1a)              // drop

	return buildWasmModuleWithLocal(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "list_new_objects_v3", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
	})
}

func buildWasmABIV3EvaluateContentModule(descJSON []byte) []byte {
	var body []byte
	body = append(body, i32Const(1024)...)                 // descPtr
	body = append(body, i32Const(int32(len(descJSON)))...) // descLen
	body = append(body, i32Const(4096)...)                 // outPtr
	body = append(body, i32Const(8192)...)                 // outCap
	body = append(body, callOp(0)...)                      // evaluate_content_rules_v3 -> n
	body = append(body, 0x21, 0x00)                        // local.set 0
	body = append(body, i32Const(0)...)                    // ALLOW
	body = append(body, i32Const(4096)...)                 // msgPtr
	body = append(body, 0x20, 0x00)                        // local.get 0
	body = append(body, callOp(1)...)                      // set_verdict
	body = append(body, 0x1a)                              // drop

	return buildWasmModuleWithLocal(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "evaluate_content_rules_v3", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
		dataSegs:   []wasmDataSeg{{offset: 1024, data: descJSON}},
	})
}

func buildWasmABIV3DiffTreeModule(oldHex, newHex string) []byte {
	var body []byte
	body = append(body, i32Const(1024)...)               // oldTreePtr
	body = append(body, i32Const(int32(len(oldHex)))...) // oldTreeLen
	body = append(body, i32Const(1152)...)               // newTreePtr
	body = append(body, i32Const(int32(len(newHex)))...) // newTreeLen
	body = append(body, i32Const(10)...)                 // limit
	body = append(body, i32Const(4096)...)               // outPtr
	body = append(body, i32Const(8192)...)               // outCap
	body = append(body, callOp(0)...)                    // diff_tree_v3 -> n
	body = append(body, 0x21, 0x00)                      // local.set 0
	body = append(body, i32Const(0)...)                  // ALLOW
	body = append(body, i32Const(4096)...)               // msgPtr
	body = append(body, 0x20, 0x00)                      // local.get 0
	body = append(body, callOp(1)...)                    // set_verdict
	body = append(body, 0x1a)                            // drop

	return buildWasmModuleWithLocal(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "diff_tree_v3", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
		dataSegs: []wasmDataSeg{
			{offset: 1024, data: []byte(oldHex)},
			{offset: 1152, data: []byte(newHex)},
		},
	})
}

func buildWasmABIV3ListCommitsModule(oldHex, newHex string) []byte {
	var body []byte
	body = append(body, i32Const(1024)...)               // oldOIDPtr
	body = append(body, i32Const(int32(len(oldHex)))...) // oldOIDLen
	body = append(body, i32Const(1152)...)               // newOIDPtr
	body = append(body, i32Const(int32(len(newHex)))...) // newOIDLen
	body = append(body, i32Const(0)...)                  // cursorPtr
	body = append(body, i32Const(0)...)                  // cursorLen
	body = append(body, i32Const(1)...)                  // limit
	body = append(body, i32Const(4096)...)               // outPtr
	body = append(body, i32Const(8192)...)               // outCap
	body = append(body, callOp(0)...)                    // list_new_commits_v3 -> n
	body = append(body, 0x21, 0x00)                      // local.set 0
	body = append(body, i32Const(0)...)                  // ALLOW
	body = append(body, i32Const(4096)...)               // msgPtr
	body = append(body, 0x20, 0x00)                      // local.get 0
	body = append(body, callOp(1)...)                    // set_verdict
	body = append(body, 0x1a)                            // drop

	return buildWasmModuleWithLocal(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "list_new_commits_v3", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
		dataSegs: []wasmDataSeg{
			{offset: 1024, data: []byte(oldHex)},
			{offset: 1152, data: []byte(newHex)},
		},
	})
}

func buildWasmABIV3SignatureStatusModule(commitHex string) []byte {
	var body []byte
	body = append(body, i32Const(1024)...)                  // commitOIDPtr
	body = append(body, i32Const(int32(len(commitHex)))...) // commitOIDLen
	body = append(body, i32Const(4096)...)                  // outPtr
	body = append(body, i32Const(8192)...)                  // outCap
	body = append(body, callOp(0)...)                       // get_signature_status_v3 -> n
	body = append(body, 0x21, 0x00)                         // local.set 0
	body = append(body, i32Const(0)...)                     // ALLOW
	body = append(body, i32Const(4096)...)                  // msgPtr
	body = append(body, 0x20, 0x00)                         // local.get 0
	body = append(body, callOp(1)...)                       // set_verdict
	body = append(body, 0x1a)                               // drop

	return buildWasmModuleWithLocal(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "get_signature_status_v3", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
		dataSegs:   []wasmDataSeg{{offset: 1024, data: []byte(commitHex)}},
	})
}

// buildWasmModuleWithLocal encodes a single-function module with 1 i32 local variable.
func buildWasmModuleWithLocal(spec wasmModuleSpec) []byte {
	raw := buildWasmModule(spec)
	// Replace the 0-local declaration in the code section with 1 i32 local (0x01, 0x01, 0x7f).
	// Instead of patching, encode directly using a tiny helper:
	var out []byte
	out = append(out, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)

	// Type section
	var sec []byte
	sec = append(sec, encodeULEB128(uint32(len(spec.types)))...)
	for _, ft := range spec.types {
		sec = append(sec, 0x60)
		sec = append(sec, encodeULEB128(uint32(len(ft.params)))...)
		sec = append(sec, ft.params...)
		sec = append(sec, encodeULEB128(uint32(len(ft.results)))...)
		sec = append(sec, ft.results...)
	}
	out = append(out, encodeSection(wasmSecType, sec)...)

	// Import section
	sec = nil
	sec = append(sec, encodeULEB128(uint32(len(spec.imports)))...)
	for _, imp := range spec.imports {
		sec = append(sec, encodeName(imp.module)...)
		sec = append(sec, encodeName(imp.name)...)
		sec = append(sec, 0x00)
		sec = append(sec, encodeULEB128(imp.typeIdx)...)
	}
	out = append(out, encodeSection(wasmSecImport, sec)...)

	// Function section
	sec = nil
	sec = append(sec, encodeULEB128(uint32(len(spec.funcTypes)))...)
	for _, ft := range spec.funcTypes {
		sec = append(sec, encodeULEB128(ft)...)
	}
	out = append(out, encodeSection(wasmSecFunc, sec)...)

	// Memory section
	sec = []byte{0x01, 0x00}
	sec = append(sec, encodeULEB128(spec.memMin)...)
	out = append(out, encodeSection(wasmSecMemory, sec)...)

	// Export section
	sec = []byte{0x02}
	sec = append(sec, encodeName(spec.exportName)...)
	sec = append(sec, 0x00)
	sec = append(sec, encodeULEB128(spec.exportIdx)...)
	sec = append(sec, encodeName("memory")...)
	sec = append(sec, 0x02, 0x00)
	out = append(out, encodeSection(wasmSecExport, sec)...)

	// Code section (with 1 i32 local)
	sec = nil
	sec = append(sec, encodeULEB128(uint32(len(spec.bodies)))...)
	for _, b := range spec.bodies {
		var fb []byte
		fb = append(fb, 0x01, 0x01, wasmValI32) // 1 local of type i32
		fb = append(fb, b...)
		fb = append(fb, 0x0b)
		sec = append(sec, encodeULEB128(uint32(len(fb)))...)
		sec = append(sec, fb...)
	}
	out = append(out, encodeSection(wasmSecCode, sec)...)

	// Data section
	if len(spec.dataSegs) > 0 {
		sec = nil
		sec = append(sec, encodeULEB128(uint32(len(spec.dataSegs)))...)
		for _, ds := range spec.dataSegs {
			sec = append(sec, 0x00)
			sec = append(sec, i32Const(int32(ds.offset))...)
			sec = append(sec, 0x0b)
			sec = append(sec, encodeULEB128(uint32(len(ds.data)))...)
			sec = append(sec, ds.data...)
		}
		out = append(out, encodeSection(wasmSecData, sec)...)
	}

	_ = raw
	return out
}

func TestHostABIV3AllCapabilitiesFromWasmGuest(t *testing.T) {
	oldHex := strings.Repeat("0", 40)
	newHex := strings.Repeat("a", 40)

	reader := &stubV3ObjectReader{
		stubObjectReader: stubObjectReader{
			commits: []CommitMeta{
				{OIDHex: newHex, TreeOIDHex: strings.Repeat("b", 40), Message: "c1\n"},
				{OIDHex: strings.Repeat("c", 40), TreeOIDHex: strings.Repeat("b", 40), Message: "c2\n"},
			},
			changes: []TreeChange{
				{Path: "big.bin", Kind: ChangeAdd, NewMode: 0o100644, NewOIDHex: strings.Repeat("d", 40), NewSize: 4096},
			},
		},
		newObjects: []NewObjectEntry{
			{OIDHex: strings.Repeat("d", 40), Path: "secrets/prod.key", Type: "blob", Mode: 0o100644, SizeBytes: 4096},
		},
		sigResults: map[string]SignatureResult{
			newHex: {CommitOID: newHex, Status: SignatureVerified, KeyFingerprint: "SHA256:test", KeyType: "ssh", PrincipalID: "usr_alice"},
		},
	}

	runProbe := func(t *testing.T, wasmBytes []byte) string {
		t.Helper()
		loader := newMemWasmLoader()
		sha := loader.Put(wasmBytes)
		store := &staticConfigStore{
			hooks: []HookConfig{{HookID: "v3-probe", WasmSHA256: sha, RefGlob: "refs/heads/*", FailMode: FailModeClosed}},
		}
		eng := NewEngine(loader, store, EngineConfig{MaxConcurrency: 2})
		defer func() { _ = eng.Close(context.Background()) }()

		res, err := eng.EvaluatePush(context.Background(), PushContext{
			TenantID: "acme",
			RepoID:   "repo",
			Updates:  []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oldHex, NewOIDHex: newHex}},
		}, reader)
		if err != nil {
			t.Fatalf("EvaluatePush error = %v", err)
		}
		if !res.Allowed || len(res.HookOutcomes) != 1 {
			t.Fatalf("unexpected pipeline result: %+v", res)
		}
		return res.HookOutcomes[0].Message
	}

	t.Run("list_new_objects_v3", func(t *testing.T) {
		msg := runProbe(t, buildWasmABIV3ListNewObjectsModule())
		var page NewObjectPage
		if err := json.Unmarshal([]byte(msg), &page); err != nil {
			t.Fatalf("unmarshal NewObjectPage %q: %v", msg, err)
		}
		if len(page.Objects) != 1 || page.Objects[0].Path != "secrets/prod.key" || page.Objects[0].SizeBytes != 4096 {
			t.Fatalf("unexpected page: %+v", page)
		}
	})

	t.Run("evaluate_content_rules_v3", func(t *testing.T) {
		descBytes, _ := json.Marshal(ContentRuleDescriptor{
			Rules: []ContentRule{
				{RuleID: "no-keys", Type: ContentRuleFileExtensionRestriction, Extensions: []string{".key"}},
				{RuleID: "max-1k", Type: ContentRuleMaxFileSize, MaxFileSizeBytes: 1024},
			},
		})
		msg := runProbe(t, buildWasmABIV3EvaluateContentModule(descBytes))
		var evalRes ContentEvalResult
		if err := json.Unmarshal([]byte(msg), &evalRes); err != nil {
			t.Fatalf("unmarshal ContentEvalResult %q: %v", msg, err)
		}
		if evalRes.Passed || len(evalRes.Violations) != 2 {
			t.Fatalf("expected 2 violations, got %+v", evalRes)
		}
	})

	t.Run("diff_tree_v3_with_size_bytes", func(t *testing.T) {
		msg := runProbe(t, buildWasmABIV3DiffTreeModule(oldHex, newHex))
		var changes []wireTreeChangeV3
		if err := json.Unmarshal([]byte(msg), &changes); err != nil {
			t.Fatalf("unmarshal wireTreeChangeV3 %q: %v", msg, err)
		}
		if len(changes) != 1 || changes[0].SizeBytes != 4096 || changes[0].Path != "big.bin" {
			t.Fatalf("unexpected diff_tree_v3 result: %+v", changes)
		}
	})

	t.Run("list_new_commits_v3_paged", func(t *testing.T) {
		msg := runProbe(t, buildWasmABIV3ListCommitsModule(oldHex, newHex))
		var page wireCommitPageV3
		if err := json.Unmarshal([]byte(msg), &page); err != nil {
			t.Fatalf("unmarshal wireCommitPageV3 %q: %v", msg, err)
		}
		if len(page.Commits) != 1 || !page.HasMore || page.NextCursor != "1" {
			t.Fatalf("unexpected list_new_commits_v3 page: %+v", page)
		}
	})

	t.Run("get_signature_status_v3", func(t *testing.T) {
		msg := runProbe(t, buildWasmABIV3SignatureStatusModule(newHex))
		var sigRes SignatureResult
		if err := json.Unmarshal([]byte(msg), &sigRes); err != nil {
			t.Fatalf("unmarshal SignatureResult %q: %v", msg, err)
		}
		if sigRes.Status != SignatureVerified || sigRes.PrincipalID != "usr_alice" {
			t.Fatalf("unexpected signature status: %+v", sigRes)
		}
	})
}
