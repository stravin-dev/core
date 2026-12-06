package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

type chainConfigStore struct {
	orgHooks  map[string][]HookConfig
	repoHooks []HookConfig
	failOrg   string
	gotChain  []string
}

func (s *chainConfigStore) ListHooks(ctx context.Context, tenantID, repoID, orgID string) ([]HookConfig, error) {
	if orgID == "" {
		return s.ListHooksForChain(ctx, tenantID, repoID, nil)
	}
	return s.ListHooksForChain(ctx, tenantID, repoID, []string{orgID})
}

func (s *chainConfigStore) ListHooksForChain(_ context.Context, _, _ string, ancestorOrgIDs []string) ([]HookConfig, error) {
	s.gotChain = append([]string(nil), ancestorOrgIDs...)
	var out []HookConfig
	for _, orgID := range ancestorOrgIDs {
		if s.failOrg != "" && orgID == s.failOrg {
			return nil, errors.New("chain metadata unavailable")
		}
		out = append(out, s.orgHooks[orgID]...)
	}
	out = append(out, s.repoHooks...)
	return out, nil
}

func TestEngine_AncestorChainAllMustAllow(t *testing.T) {
	loader := newMemWasmLoader()
	allowSHA := loader.Put(wasmVerdictFixture(0, ""))
	rejectRootSHA := loader.Put(wasmVerdictFixture(1, "blocked by root org"))
	rejectParentSHA := loader.Put(wasmVerdictFixture(1, "blocked by parent org"))
	rejectDirectSHA := loader.Put(wasmVerdictFixture(1, "blocked by direct org"))
	rejectRepoSHA := loader.Put(wasmVerdictFixture(1, "blocked by repo"))

	mkHook := func(id, sha string) HookConfig {
		return HookConfig{
			HookID:        id,
			WasmSHA256:    sha,
			RefGlob:       "*",
			TimeoutMS:     50,
			MemoryLimitMB: 16,
			FailMode:      FailModeClosed,
		}
	}

	chain := []string{"org_root", "org_parent", "org_direct"}
	pushCtx := PushContext{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: chain,
		ActorID:        "usr_alice",
		Operation:      OperationMergeRefs,
		Updates: []RefUpdate{{
			Ref:    "refs/heads/main",
			OldOID: oidByte(1),
			NewOID: oidByte(2),
		}},
	}

	t.Run("all scopes allow in ancestor-to-repo order", func(t *testing.T) {
		store := &chainConfigStore{
			orgHooks: map[string][]HookConfig{
				"org_root":   {mkHook("root-allow", allowSHA)},
				"org_parent": {mkHook("parent-allow", allowSHA)},
				"org_direct": {mkHook("direct-allow", allowSHA)},
			},
			repoHooks: []HookConfig{mkHook("repo-allow", allowSHA)},
		}
		eng := NewEngine(loader, store, EngineConfig{RequireAncestorChain: true})
		defer func() { _ = eng.Close(context.Background()) }()

		res, err := eng.EvaluatePush(context.Background(), pushCtx, nil)
		if err != nil {
			t.Fatalf("EvaluatePush: %v", err)
		}
		if !res.Allowed {
			t.Fatalf("expected Allowed=true, got %+v", res)
		}
		if !reflect.DeepEqual(store.gotChain, chain) {
			t.Fatalf("gotChain = %v, want %v", store.gotChain, chain)
		}
		gotOrder := make([]string, 0, len(res.HookOutcomes))
		for _, o := range res.HookOutcomes {
			gotOrder = append(gotOrder, o.HookID)
		}
		wantOrder := []string{"root-allow", "parent-allow", "direct-allow", "repo-allow"}
		if !reflect.DeepEqual(gotOrder, wantOrder) {
			t.Fatalf("execution order = %v, want %v", gotOrder, wantOrder)
		}
	})

	rejectCases := []struct {
		name      string
		orgHooks  map[string][]HookConfig
		repoHooks []HookConfig
		wantBy    string
	}{
		{
			name: "root org rejects",
			orgHooks: map[string][]HookConfig{
				"org_root":   {mkHook("root-deny", rejectRootSHA)},
				"org_parent": {mkHook("parent-allow", allowSHA)},
				"org_direct": {mkHook("direct-allow", allowSHA)},
			},
			repoHooks: []HookConfig{mkHook("repo-allow", allowSHA)},
			wantBy:    "root-deny",
		},
		{
			name: "parent org rejects",
			orgHooks: map[string][]HookConfig{
				"org_root":   {mkHook("root-allow", allowSHA)},
				"org_parent": {mkHook("parent-deny", rejectParentSHA)},
				"org_direct": {mkHook("direct-allow", allowSHA)},
			},
			repoHooks: []HookConfig{mkHook("repo-allow", allowSHA)},
			wantBy:    "parent-deny",
		},
		{
			name: "direct org rejects",
			orgHooks: map[string][]HookConfig{
				"org_root":   {mkHook("root-allow", allowSHA)},
				"org_parent": {mkHook("parent-allow", allowSHA)},
				"org_direct": {mkHook("direct-deny", rejectDirectSHA)},
			},
			repoHooks: []HookConfig{mkHook("repo-allow", allowSHA)},
			wantBy:    "direct-deny",
		},
		{
			name: "repo rejects",
			orgHooks: map[string][]HookConfig{
				"org_root":   {mkHook("root-allow", allowSHA)},
				"org_parent": {mkHook("parent-allow", allowSHA)},
				"org_direct": {mkHook("direct-allow", allowSHA)},
			},
			repoHooks: []HookConfig{mkHook("repo-deny", rejectRepoSHA)},
			wantBy:    "repo-deny",
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &chainConfigStore{orgHooks: tc.orgHooks, repoHooks: tc.repoHooks}
			eng := NewEngine(loader, store, EngineConfig{RequireAncestorChain: true})
			defer func() { _ = eng.Close(context.Background()) }()

			res, err := eng.EvaluatePush(context.Background(), pushCtx, nil)
			if err != nil {
				t.Fatalf("EvaluatePush: %v", err)
			}
			if res.Allowed || res.RejectedBy != tc.wantBy {
				t.Fatalf("got Allowed=%v RejectedBy=%q, want false / %q", res.Allowed, res.RejectedBy, tc.wantBy)
			}
		})
	}
}

func TestEngine_AncestorChainFailClosed(t *testing.T) {
	loader := newMemWasmLoader()
	store := &chainConfigStore{}
	eng := NewEngine(loader, store, EngineConfig{RequireAncestorChain: true})
	defer func() { _ = eng.Close(context.Background()) }()

	base := PushContext{
		TenantID:  "acme",
		RepoID:    "payments",
		Operation: OperationReceivePack,
		Updates: []RefUpdate{{
			Ref:    "refs/heads/main",
			OldOID: oidByte(1),
			NewOID: oidByte(2),
		}},
	}

	// Missing ancestor chain when RequireAncestorChain is enabled must fail closed.
	if res, err := eng.EvaluatePush(context.Background(), base, nil); !errors.Is(err, ErrMissingAncestorChain) || res.Allowed {
		t.Fatalf("missing chain = (%+v, %v), want ErrMissingAncestorChain & Allowed=false", res, err)
	}

	// Invalid empty org ID in chain always fails closed.
	invalid := base
	invalid.AncestorOrgIDs = []string{"org_root", ""}
	if res, err := eng.EvaluatePush(context.Background(), invalid, nil); !errors.Is(err, ErrInvalidConfig) || res.Allowed {
		t.Fatalf("invalid chain = (%+v, %v), want ErrInvalidConfig & Allowed=false", res, err)
	}

	// Storage error loading any ancestor scope fails closed.
	store.failOrg = "org_parent"
	withChain := base
	withChain.AncestorOrgIDs = []string{"org_root", "org_parent"}
	if res, err := eng.EvaluatePush(context.Background(), withChain, nil); err == nil || res.Allowed {
		t.Fatalf("load failure = (%+v, %v), want error & Allowed=false", res, err)
	}
}

func wasmEchoPushContextFixture() []byte {
	const (
		bufPtr = int32(1024)
		bufCap = int32(8192)
	)
	var body []byte
	body = append(body, i32Const(0)...)      // decision = 0 (ALLOW)
	body = append(body, i32Const(bufPtr)...) // msgPtr
	body = append(body, i32Const(bufPtr)...) // outPtr
	body = append(body, i32Const(bufCap)...) // outCap
	body = append(body, callOp(0)...)        // get_push_context -> msgLen on stack
	body = append(body, callOp(1)...)        // set_verdict(0, bufPtr, msgLen)
	body = append(body, 0x1a)                // drop

	return buildWasmModule(wasmModuleSpec{
		types: []wasmFuncType{
			{params: []byte{wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: []byte{wasmValI32, wasmValI32, wasmValI32}, results: []byte{wasmValI32}},
			{params: nil, results: nil},
		},
		imports: []wasmImport{
			{module: "stravin", name: "get_push_context", typeIdx: 0},
			{module: "stravin", name: "set_verdict", typeIdx: 1},
		},
		funcTypes:  []uint32{2},
		memMin:     1,
		exportName: "run",
		exportIdx:  2,
		bodies:     [][]byte{body},
	})
}

func TestWirePushContext_CarriesOperationAndAncestorChain(t *testing.T) {
	loader := newMemWasmLoader()
	echoSHA := loader.Put(wasmEchoPushContextFixture())
	store := &staticConfigStore{
		hooks: []HookConfig{{
			HookID:        "echo-ctx",
			WasmSHA256:    echoSHA,
			RefGlob:       "*",
			TimeoutMS:     50,
			MemoryLimitMB: 16,
			FailMode:      FailModeClosed,
		}},
	}
	eng := NewEngine(loader, store, EngineConfig{})
	defer func() { _ = eng.Close(context.Background()) }()

	res, err := eng.EvaluatePush(context.Background(), PushContext{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_eng"},
		ActorID:        "usr_bob",
		Operation:      OperationWebCommit,
		GateAuthorization: &GateAuthorization{
			Verified:   false,
			DecisionID: "",
			TargetRef:  "refs/heads/main",
		},
		Updates: []RefUpdate{{
			Ref:    "refs/heads/main",
			OldOID: oidByte(1),
			NewOID: oidByte(2),
		}},
	}, nil)
	if err != nil {
		t.Fatalf("EvaluatePush: %v", err)
	}
	if len(res.HookOutcomes) != 1 {
		t.Fatalf("expected 1 outcome, got %d", len(res.HookOutcomes))
	}
	var got wirePushContext
	if err := json.Unmarshal([]byte(res.HookOutcomes[0].Message), &got); err != nil {
		t.Fatalf("unmarshal echoed wirePushContext (%q): %v", res.HookOutcomes[0].Message, err)
	}
	if got.Operation != OperationWebCommit {
		t.Fatalf("operation = %q, want %q", got.Operation, OperationWebCommit)
	}
	if got.OrgID != "org_eng" {
		t.Fatalf("org_id = %q, want org_eng", got.OrgID)
	}
	if !reflect.DeepEqual(got.AncestorOrgIDs, []string{"org_root", "org_eng"}) {
		t.Fatalf("ancestor_org_ids = %v, want [org_root org_eng]", got.AncestorOrgIDs)
	}
	if got.ActorID != "usr_bob" {
		t.Fatalf("actor_id = %q, want usr_bob", got.ActorID)
	}
}
