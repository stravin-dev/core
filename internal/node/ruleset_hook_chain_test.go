package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stravin.dev/core/internal/admin"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type staticNodeKeys map[string]jwks.JWK

func (s staticNodeKeys) ResolveKey(_ context.Context, kid string) (jwks.JWK, error) {
	k, ok := s[kid]
	if !ok {
		return jwks.JWK{}, jwks.ErrKeyNotFound
	}
	return k, nil
}

type integrationPolicyStore struct {
	mu         sync.RWMutex
	pointers   map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer
	docs       map[string][]byte
	getCalls   atomic.Int64
	batchCalls atomic.Int64
	getDelay   time.Duration
}

func newIntegrationPolicyStore() *integrationPolicyStore {
	return &integrationPolicyStore{
		pointers: make(map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer),
		docs:     make(map[string][]byte),
	}
}

// admin.RepoStore + admin.RulesetPolicyStore
func (s *integrationPolicyStore) CreateMeta(_ context.Context, _ ddb.RepoMeta) error { return nil }
func (s *integrationPolicyStore) GetRepoHooks(_ context.Context, _ tenant.RepoKey) ([]ddb.HookConfig, error) {
	return nil, ddb.ErrNotFound
}
func (s *integrationPolicyStore) PutRepoHooks(_ context.Context, _ tenant.RepoKey, _ []ddb.HookConfig) error {
	return nil
}
func (s *integrationPolicyStore) GetWebhooks(_ context.Context, _ tenant.RepoKey) ([]ddb.WebhookConfig, error) {
	return nil, ddb.ErrNotFound
}
func (s *integrationPolicyStore) PutWebhooks(_ context.Context, _ tenant.RepoKey, _ []ddb.WebhookConfig) error {
	return nil
}
func (s *integrationPolicyStore) PutRulesetPolicy(_ context.Context, ptr ddb.RulesetPolicyPointer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc := ddb.RulesetPolicyScope{TenantID: ptr.TenantID, ScopeType: ptr.ScopeType, ScopeID: ptr.ScopeID}
	s.pointers[sc] = ptr
	return nil
}
func (s *integrationPolicyStore) GetRulesetPolicy(ctx context.Context, scope ddb.RulesetPolicyScope) (ddb.RulesetPolicyPointer, error) {
	s.getCalls.Add(1)
	if s.getDelay > 0 {
		select {
		case <-time.After(s.getDelay):
		case <-ctx.Done():
			return ddb.RulesetPolicyPointer{}, ctx.Err()
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ptr, ok := s.pointers[scope]
	if !ok {
		return ddb.RulesetPolicyPointer{}, ddb.ErrNotFound
	}
	return ptr, nil
}
func (s *integrationPolicyStore) BatchGetRulesetPolicies(_ context.Context, scopes []ddb.RulesetPolicyScope) (map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer, error) {
	s.batchCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer, len(scopes))
	for _, sc := range scopes {
		if ptr, ok := s.pointers[sc]; ok {
			out[sc] = ptr
		}
	}
	return out, nil
}

type integrationS3Store struct {
	s *integrationPolicyStore
}

func (a integrationS3Store) PutWasmHook(_ context.Context, _ string, _ []byte) error { return nil }
func (a integrationS3Store) PutRulesetPolicy(_ context.Context, bundleSHA256 string, policyDoc []byte) error {
	a.s.mu.Lock()
	defer a.s.mu.Unlock()
	a.s.docs[bundleSHA256] = append([]byte(nil), policyDoc...)
	return nil
}
func (a integrationS3Store) GetRulesetPolicy(_ context.Context, bundleSHA256 string) ([]byte, error) {
	a.s.mu.RLock()
	defer a.s.mu.RUnlock()
	doc, ok := a.s.docs[bundleSHA256]
	if !ok {
		return nil, errors.New("not found")
	}
	return doc, nil
}

type spyWasmEvaluator struct {
	calls atomic.Int64
}

func (s *spyWasmEvaluator) EvaluatePush(_ context.Context, _ wasm.PushContext, _ wasm.ObjectReader) (wasm.PipelineResult, error) {
	s.calls.Add(1)
	return wasm.PipelineResult{Allowed: true}, nil
}

// TestIntegration_ConfigureRulesetPolicyRefreshesActiveNodeAndSkipsWasmOnReject
// proves end-to-end:
//   - ConfigureRulesetPolicy updates active nodes via the refresh loop (< 5s)
//   - 0 DynamoDB reads on warm pushes
//   - singleflight deduplication on cold bursts
//   - native RulesetEvaluator runs before custom Wasm hooks and never touches Wasm on reject
func TestIntegration_ConfigureRulesetPolicyRefreshesActiveNodeAndSkipsWasmOnReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := ruleset.NewEnvelopeVerifier(staticNodeKeys{
		"gate-e2e-1": {Kid: "gate-e2e-1", Alg: "EdDSA", PublicKey: pub},
	}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	stores := newIntegrationPolicyStore()
	stores.getDelay = 15 * time.Millisecond
	s3Adapter := integrationS3Store{s: stores}

	adminSvc, err := admin.NewService(stores, s3Adapter, nil, admin.WithPolicyVerifier(verifier))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}

	policyCache, err := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:        NewDDBRulesetPointerAdapter(stores),
		Documents:       NewS3RulesetDocumentAdapter(s3Adapter),
		Verifier:        verifier,
		RefreshInterval: 30 * time.Millisecond,
		RefreshJitter:   5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := ruleset.NewEvaluator(ruleset.EvaluatorConfig{Cache: policyCache})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	spyWasm := &spyWasmEvaluator{}
	composite := NewCompositeHookEvaluator(eval, spyWasm, func(_ context.Context, _ tenant.RepoKey) string {
		return "refs/heads/main"
	})

	deleteMainCtx := wasm.PushContext{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root"},
		ActorID:        "usr_dev",
		Operation:      wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{
			{Ref: "refs/heads/main", OldOIDHex: "1111111111111111111111111111111111111111", NewOIDHex: ddb.ZeroOID},
		},
	}

	// 1. Cold burst (16 concurrent pushes) before any policy exists -> singleflight collapses
	//    to 2 DDB GetItem calls total (1 for org_root, 1 for repo payments) and allows push.
	const coldBurst = 16
	var wg sync.WaitGroup
	for range coldBurst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, evalErr := composite.EvaluatePush(context.Background(), deleteMainCtx, nil)
			if evalErr != nil || !res.Allowed {
				t.Errorf("cold burst push unexpectedly failed: allowed=%v err=%v", res.Allowed, evalErr)
			}
		}()
	}
	wg.Wait()
	if got := stores.getCalls.Load(); got != 2 {
		t.Fatalf("cold burst DDB GetItem calls = %d, want 2 (1 org + 1 repo via singleflight)", got)
	}
	if spyWasm.calls.Load() != coldBurst {
		t.Fatalf("expected custom Wasm hooks to run after native allow (%d calls), got %d", coldBurst, spyWasm.calls.Load())
	}

	// 2. Warm pushes perform 0 DynamoDB reads.
	for range 25 {
		res, evalErr := composite.EvaluatePush(context.Background(), deleteMainCtx, nil)
		if evalErr != nil || !res.Allowed {
			t.Fatalf("warm push failed: allowed=%v err=%v", res.Allowed, evalErr)
		}
	}
	if got := stores.getCalls.Load(); got != 2 {
		t.Fatalf("warm pushes triggered DDB GetItem: calls = %d, want 2", got)
	}

	// 3. Start background refresh loop and publish an org ~ALL policy via ConfigureRulesetPolicy.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	policyCache.Start(ctx)
	defer func() { _ = policyCache.Close() }()

	orgPolicy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-no-delete-default",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
				Rules:          []ruleset.Rule{{RuleID: "r-del", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone}},
			},
		},
	}
	rawEnv, _, err := ruleset.SignPolicyEnvelopeEd25519(orgPolicy, "gate-e2e-1", priv)
	if err != nil {
		t.Fatalf("sign org policy: %v", err)
	}
	if _, err := adminSvc.ConfigureRulesetPolicy(context.Background(), admin.ConfigureRulesetPolicyInput{
		TenantID:       "acme",
		ScopeType:      ruleset.ScopeTypeOrg,
		ScopeID:        "org_root",
		PolicyEnvelope: rawEnv,
	}); err != nil {
		t.Fatalf("ConfigureRulesetPolicy: %v", err)
	}

	// Wait for refresh loop (< 5s, here ~30ms) to pick up the new policy.
	wasmCallsBeforeReject := spyWasm.calls.Load()
	deadline := time.Now().Add(2 * time.Second)
	var rejected bool
	for time.Now().Before(deadline) {
		res, evalErr := composite.EvaluatePush(context.Background(), deleteMainCtx, nil)
		if evalErr != nil {
			t.Fatalf("EvaluatePush during refresh wait: %v", evalErr)
		}
		if !res.Allowed {
			rejected = true
			if res.RejectedBy != "rs-no-delete-default/r-del" {
				t.Fatalf("RejectedBy = %q, want rs-no-delete-default/r-del", res.RejectedBy)
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !rejected {
		t.Fatal("expected active node to pick up ConfigureRulesetPolicy update within refresh window")
	}

	// Verify 0 additional DDB GetItem calls happened during warm rejections, and Wasm was NOT called on reject.
	wasmBefore := spyWasm.calls.Load()
	ddbBefore := stores.getCalls.Load()
	for range 10 {
		res, evalErr := composite.EvaluatePush(context.Background(), deleteMainCtx, nil)
		if evalErr != nil || res.Allowed {
			t.Fatalf("expected warm rejection, got allowed=%v err=%v", res.Allowed, evalErr)
		}
	}
	if stores.getCalls.Load() != ddbBefore {
		t.Fatalf("warm rejections performed DDB GetItem calls: before=%d after=%d", ddbBefore, stores.getCalls.Load())
	}
	if spyWasm.calls.Load() != wasmBefore || wasmBefore < wasmCallsBeforeReject {
		t.Fatalf("custom Wasm engine must not be invoked when native RulesetEvaluator rejects")
	}
}

func TestCompositeHookEvaluator_DefaultBranchFromPushContextZeroDDBReads(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := ruleset.NewEnvelopeVerifier(staticNodeKeys{
		"gate-default-branch-1": {Kid: "gate-default-branch-1", Alg: "EdDSA", PublicKey: pub},
	}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	stores := newIntegrationPolicyStore()
	s3Adapter := integrationS3Store{s: stores}
	adminSvc, err := admin.NewService(stores, s3Adapter, nil, admin.WithPolicyVerifier(verifier))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}

	repoPolicy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "payments",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-no-delete-default",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
				Rules:          []ruleset.Rule{{RuleID: "r-del", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone}},
			},
		},
	}
	rawEnv, _, err := ruleset.SignPolicyEnvelopeEd25519(repoPolicy, "gate-default-branch-1", priv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	if _, err := adminSvc.ConfigureRulesetPolicy(context.Background(), admin.ConfigureRulesetPolicyInput{
		TenantID:       "acme",
		ScopeType:      ruleset.ScopeTypeRepo,
		ScopeID:        "payments",
		PolicyEnvelope: rawEnv,
	}); err != nil {
		t.Fatalf("ConfigureRulesetPolicy: %v", err)
	}

	policyCache, err := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:  NewDDBRulesetPointerAdapter(stores),
		Documents: NewS3RulesetDocumentAdapter(s3Adapter),
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := ruleset.NewEvaluator(ruleset.EvaluatorConfig{Cache: policyCache})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	var lookupCalls atomic.Int64
	composite := NewCompositeHookEvaluator(eval, nil, func(_ context.Context, _ tenant.RepoKey) string {
		lookupCalls.Add(1)
		return "refs/heads/unexpected-fallback"
	})

	rk, _ := tenant.NewRepoKey("acme", "payments")
	meta := ddb.RepoMeta{
		Repo:          rk,
		DefaultBranch: "refs/heads/trunk",
	}

	deleteTrunkCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      rk,
		Meta:      meta,
		ActorID:   "usr_dev",
		Operation: wasm.OperationReceivePack,
		Updates: []ddb.RefUpdate{
			{RefName: "refs/heads/trunk", OldOID: "1111111111111111111111111111111111111111", NewOID: ddb.ZeroOID},
		},
	})
	deleteMainCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      rk,
		Meta:      meta,
		ActorID:   "usr_dev",
		Operation: wasm.OperationReceivePack,
		Updates: []ddb.RefUpdate{
			{RefName: "refs/heads/main", OldOID: "1111111111111111111111111111111111111111", NewOID: ddb.ZeroOID},
		},
	})

	// Cold call populates the PolicyCache.
	res, err := composite.EvaluatePush(context.Background(), deleteTrunkCtx, nil)
	if err != nil {
		t.Fatalf("cold EvaluatePush(trunk): %v", err)
	}
	if res.Allowed || res.RejectedBy != "rs-no-delete-default/r-del" {
		t.Fatalf("deleting custom default branch trunk: allowed=%v rejected_by=%q, want rejected by rs-no-delete-default/r-del", res.Allowed, res.RejectedBy)
	}

	// Warm pushes must perform 0 DDB reads and 0 DefaultBranchLookup calls.
	ddbBefore := stores.getCalls.Load()
	for range 20 {
		res, err = composite.EvaluatePush(context.Background(), deleteTrunkCtx, nil)
		if err != nil || res.Allowed {
			t.Fatalf("warm EvaluatePush(trunk): allowed=%v err=%v, want rejected", res.Allowed, err)
		}
		res, err = composite.EvaluatePush(context.Background(), deleteMainCtx, nil)
		if err != nil || !res.Allowed {
			t.Fatalf("warm EvaluatePush(main): allowed=%v err=%v, want allowed (trunk is default)", res.Allowed, err)
		}
	}
	if got := lookupCalls.Load(); got != 0 {
		t.Fatalf("DefaultBranchLookup called %d times when PushContext.DefaultBranch was set, want 0", got)
	}
	if got := stores.getCalls.Load(); got != ddbBefore {
		t.Fatalf("warm pushes triggered %d extra DDB GetItem reads, want 0", got-ddbBefore)
	}

	// Empty DefaultBranch with nil lookup defaults to refs/heads/main with 0 extra DDB reads.
	compositeNilLookup := NewCompositeHookEvaluator(eval, nil, nil)
	deleteMainDefaultCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      rk,
		Meta:      ddb.RepoMeta{Repo: rk},
		ActorID:   "usr_dev",
		Operation: wasm.OperationReceivePack,
		Updates: []ddb.RefUpdate{
			{RefName: "refs/heads/main", OldOID: "1111111111111111111111111111111111111111", NewOID: ddb.ZeroOID},
		},
	})
	ddbBefore = stores.getCalls.Load()
	res, err = compositeNilLookup.EvaluatePush(context.Background(), deleteMainDefaultCtx, nil)
	if err != nil || res.Allowed {
		t.Fatalf("empty DefaultBranch fallback to refs/heads/main: allowed=%v err=%v, want rejected", res.Allowed, err)
	}
	if got := stores.getCalls.Load(); got != ddbBefore {
		t.Fatalf("empty DefaultBranch warm push triggered %d extra DDB reads, want 0", got-ddbBefore)
	}
}
