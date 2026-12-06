package ruleset

import (
	"context"
	"errors"
	"strings"
	"testing"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/storage/ddb"
)

type stubObjectReader struct {
	commits []wasm.CommitMeta
	objects []wasm.NewObjectEntry
	sigMap  map[string]wasm.SignatureStatus
}

func (s *stubObjectReader) ListNewCommits(_, _ [20]byte, _ uint32) ([]wasm.CommitMeta, error) {
	return s.commits, nil
}
func (s *stubObjectReader) DiffTree(_, _ [20]byte, _ uint32) ([]wasm.TreeChange, error) {
	return nil, nil
}
func (s *stubObjectReader) ReadBlobChunk(_ [20]byte, _ uint64, _ uint32) ([]byte, error) {
	return nil, nil
}
func (s *stubObjectReader) ListNewCommitsByHex(_, _ string, _ uint32) ([]wasm.CommitMeta, error) {
	return s.commits, nil
}
func (s *stubObjectReader) DiffTreeByHex(_ context.Context, _, _ string, _ uint32) ([]wasm.TreeChange, error) {
	return nil, nil
}
func (s *stubObjectReader) ReadBlobChunkByHex(_ string, _ uint64, _ uint32) ([]byte, error) {
	return nil, nil
}
func (s *stubObjectReader) WalkNewObjects(_ context.Context, fn func(wasm.NewObjectEntry) error) error {
	for _, o := range s.objects {
		if err := fn(o); err != nil {
			return err
		}
	}
	return nil
}
func (s *stubObjectReader) ListNewObjects(_ context.Context, _ string, _ uint32) (wasm.NewObjectPage, error) {
	return wasm.NewObjectPage{Objects: s.objects}, nil
}
func (s *stubObjectReader) GetSignatureStatus(_ context.Context, commitOIDHex string) (wasm.SignatureResult, error) {
	st, ok := s.sigMap[commitOIDHex]
	if !ok {
		st = wasm.SignatureUnverified
	}
	return wasm.SignatureResult{CommitOID: commitOIDHex, Status: st}, nil
}

const (
	oidA = "1111111111111111111111111111111111111111"
	oidB = "2222222222222222222222222222222222222222"
)

func TestEvaluator_AncestorChainAllWithExclusionsAndShadow(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()

	// Root org: ~ALL repos except "sandbox", blocks deleting ~DEFAULT_BRANCH, plus shadow rule.
	rootPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-root-all",
				PolicyVersion:  3,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RepoTarget: &RepoTarget{
					MatchAll:        true,
					ExcludedRepoIDs: []string{"sandbox"},
				},
				RefSelector: RefSelector{Include: []string{SelectorDefaultBranch}},
				Rules: []Rule{
					{RuleID: "r-root-del", Type: RuleDeletion, BypassPolicy: BypassPolicyNone},
				},
			},
			{
				RulesetID:      "rs-root-shadow",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementEvaluate,
				RepoTarget:     &RepoTarget{MatchAll: true},
				RefSelector:    RefSelector{Include: []string{"refs/heads/*"}},
				Rules: []Rule{
					{
						RuleID: "r-shadow-name",
						Type:   RuleBranchNamePattern,
						Params: RuleParams{Pattern: `^(main|feat/.+)$`},
					},
				},
			},
		},
	}
	rawRoot, shaRoot, err := SignPolicyEnvelopeEd25519(rootPolicy, "gate-test-1", priv)
	if err != nil {
		t.Fatalf("sign rootPolicy: %v", err)
	}
	backend.put(ScopeKey{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_root"}, shaRoot, rawRoot)

	// Direct org: explicit repo_id targeting for "payments" requiring SemVer tag names.
	directPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeOrg,
		ScopeID:       "org_eng",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-eng-tags",
				PolicyVersion:  2,
				TargetCategory: CategoryTag,
				Enforcement:    EnforcementActive,
				RepoTarget:     &RepoTarget{IncludedRepoIDs: []string{"payments"}},
				RefSelector:    RefSelector{Include: []string{"refs/tags/v*"}},
				Rules: []Rule{
					{
						RuleID: "r-semver",
						Type:   RuleTagNamePattern,
						Params: RuleParams{Pattern: `^v[0-9]+\.[0-9]+\.[0-9]+$`},
					},
				},
			},
		},
	}
	rawDirect, shaDirect, err := SignPolicyEnvelopeEd25519(directPolicy, "gate-test-1", priv)
	if err != nil {
		t.Fatalf("sign directPolicy: %v", err)
	}
	backend.put(ScopeKey{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_eng"}, shaDirect, rawDirect)

	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:  backend,
		Documents: memDocAdapter{b: backend},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := NewEvaluator(EvaluatorConfig{Cache: cache})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	// 1. Deleting default branch in "payments" is blocked by root org ~ALL rule.
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_eng"},
		DefaultBranch:  "refs/heads/trunk",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/heads/trunk", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(delete default): %v", err)
	}
	if res.Allowed {
		t.Fatal("expected delete of ~DEFAULT_BRANCH to be blocked by root org ~ALL ruleset")
	}
	if res.RejectedBy != "rs-root-all/r-root-del" {
		t.Fatalf("RejectedBy = %q, want rs-root-all/r-root-del", res.RejectedBy)
	}

	// 2. Deleting default branch in "sandbox" is allowed because "sandbox" is in excluded_repo_ids.
	resSandbox, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "sandbox",
		AncestorOrgIDs: []string{"org_root", "org_eng"},
		DefaultBranch:  "refs/heads/trunk",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/heads/trunk", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(sandbox): %v", err)
	}
	if !resSandbox.Allowed {
		t.Fatalf("expected excluded repo sandbox to be allowed, rejected by %s: %s", resSandbox.RejectedBy, resSandbox.Message)
	}

	// 3. Shadow (evaluate) rule failure reports EVALUATE_FAILED without blocking.
	resShadow, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_eng"},
		DefaultBranch:  "refs/heads/trunk",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/heads/wip-bad-name", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidA}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(shadow): %v", err)
	}
	if !resShadow.Allowed {
		t.Fatalf("shadow evaluate rule must not block push; rejected by %s", resShadow.RejectedBy)
	}
	if len(resShadow.ShadowOutcomes) != 1 || resShadow.ShadowOutcomes[0].Result != RuleResultEvaluateFailed {
		t.Fatalf("ShadowOutcomes = %+v, want 1 EVALUATE_FAILED", resShadow.ShadowOutcomes)
	}

	// 4. Direct org explicit repo_id rule blocks bad tag name on "payments".
	resTag, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_eng"},
		DefaultBranch:  "refs/heads/trunk",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/tags/v1-beta", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidA}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(tag): %v", err)
	}
	if resTag.Allowed || resTag.RejectedBy != "rs-eng-tags/r-semver" {
		t.Fatalf("expected tag v1-beta blocked by rs-eng-tags/r-semver, got allowed=%v rejectedBy=%q", resTag.Allowed, resTag.RejectedBy)
	}
}

func TestEvaluator_BypassSemanticsAndGateAuthorization(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()

	rootPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-protected",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RepoTarget:     &RepoTarget{MatchAll: true},
				RefSelector:    RefSelector{Include: []string{"refs/heads/main"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeOrgRole, ActorRef: "admin", BypassMode: BypassModeAlways},
					{ActorType: ActorTypeTeam, ActorRef: "team_releng", BypassMode: BypassModeAlways},
					{ActorType: ActorTypeUser, ActorRef: "usr_pr_only", BypassMode: BypassModePullRequestOnly},
					{ActorType: ActorTypeApp, ActorRef: "app_release_bot", BypassMode: BypassModeExempt, ExemptReason: "automated release"},
				},
				Rules: []Rule{
					{RuleID: "r-pr", Type: RulePullRequestApprovals, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}
	raw, sha, err := SignPolicyEnvelopeEd25519(rootPolicy, "gate-test-1", priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	backend.put(ScopeKey{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_root"}, sha, raw)

	cache, _ := NewPolicyCache(PolicyCacheConfig{Pointers: backend, Documents: memDocAdapter{b: backend}, Verifier: verifier})
	eval, _ := NewEvaluator(EvaluatorConfig{Cache: cache})

	baseReq := EvalRequest{
		TenantID:       "acme",
		RepoID:         "core",
		AncestorOrgIDs: []string{"org_root", "org_child"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}

	// Child-org owner (NOT root-org admin) cannot bypass root-org rule.
	reqChildOwner := baseReq
	reqChildOwner.Principal = PrincipalClaims{
		ActorID:   "usr_child_owner",
		ActorKind: "human",
		OrgRoles:  []OrgRoleClaim{{OrgID: "org_child", Role: "owner"}},
	}
	reqChildOwner.PushOptions = []string{"bypass-reason=attempt"}
	res, _ := eval.Evaluate(context.Background(), reqChildOwner, nil)
	if res.Allowed || !res.ProtectedRef || !strings.Contains(res.Message, ErrMergeTokenRequired.Error()) {
		t.Fatalf("child owner must be blocked with MERGE_TOKEN_REQUIRED, got %+v", res)
	}

	// Root-org admin WITHOUT bypass-reason is blocked (require_bypass_reason defaults true).
	reqAdminNoReason := baseReq
	reqAdminNoReason.Principal = PrincipalClaims{
		ActorID:   "usr_root_admin",
		ActorKind: "human",
		OrgRoles:  []OrgRoleClaim{{OrgID: "org_root", Role: "admin"}},
	}
	res, _ = eval.Evaluate(context.Background(), reqAdminNoReason, nil)
	if res.Allowed {
		t.Fatal("root admin without bypass-reason must be blocked")
	}

	// Root-org admin WITH bypass-reason succeeds as BYPASSED.
	reqAdminReason := reqAdminNoReason
	reqAdminReason.PushOptions = []string{"bypass-reason=INC-1234 hotfix"}
	res, _ = eval.Evaluate(context.Background(), reqAdminReason, nil)
	if !res.Allowed || len(res.RuleOutcomes) != 1 || res.RuleOutcomes[0].Result != RuleResultBypassed {
		t.Fatalf("expected BYPASSED for root admin with reason, got %+v", res)
	}

	// pull_request_only actor is blocked on direct push even with bypass-reason.
	reqPROnly := baseReq
	reqPROnly.Principal = PrincipalClaims{ActorID: "usr_pr_only", ActorKind: "human"}
	reqPROnly.PushOptions = []string{"bypass-reason=hotfix"}
	res, _ = eval.Evaluate(context.Background(), reqPROnly, nil)
	if res.Allowed {
		t.Fatal("pull_request_only actor must be blocked on direct push")
	}

	// team_ids_truncated: true fails closed for team actor even if team_releng is listed.
	reqTruncated := baseReq
	reqTruncated.Principal = PrincipalClaims{
		ActorID:          "usr_team_member",
		ActorKind:        "human",
		TeamIDs:          []string{"team_releng"},
		TeamIDsTruncated: true,
	}
	reqTruncated.PushOptions = []string{"bypass-reason=hotfix"}
	res, _ = eval.Evaluate(context.Background(), reqTruncated, nil)
	if res.Allowed {
		t.Fatal("team_ids_truncated=true must fail closed for team bypass actor")
	}

	// Exempt app succeeds without bypass-reason and records EXEMPT + exempt_reason.
	reqApp := baseReq
	reqApp.Principal = PrincipalClaims{ActorID: "app_release_bot", ActorKind: ActorTypeApp}
	res, _ = eval.Evaluate(context.Background(), reqApp, nil)
	if !res.Allowed || len(res.RuleOutcomes) != 1 || res.RuleOutcomes[0].Result != RuleResultExempt || res.RuleOutcomes[0].BypassReason != "automated release" {
		t.Fatalf("expected EXEMPT for release app, got %+v", res)
	}

	// Verified Gate Merge Token allows protected-ref land without bypass.
	reqGate := baseReq
	reqGate.Operation = wasm.OperationAtomicRefCAS
	reqGate.GateAuthorization = &GateAuthorization{Verified: true, DecisionID: "dec_1", TargetRef: "refs/heads/main"}
	res, _ = eval.Evaluate(context.Background(), reqGate, nil)
	if !res.Allowed {
		t.Fatalf("expected verified Gate Merge Token to allow protected ref, got %+v", res)
	}
}

func TestEvaluator_PushContentRulesAndFailClosedOnUnreachablePolicy(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()

	pushPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-push-sec",
				PolicyVersion:  1,
				TargetCategory: CategoryPush,
				Enforcement:    EnforcementActive,
				Rules: []Rule{
					{
						RuleID:       "r-no-pem",
						Type:         RuleFileExtensionRestriction,
						BypassPolicy: BypassPolicyNone,
						Params:       RuleParams{Extensions: []string{".pem", ".key"}},
					},
				},
			},
		},
	}
	raw, sha, err := SignPolicyEnvelopeEd25519(pushPolicy, "gate-test-1", priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	backend.put(ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "core"}, sha, raw)

	cache, _ := NewPolicyCache(PolicyCacheConfig{Pointers: backend, Documents: memDocAdapter{b: backend}, Verifier: verifier})
	eval, _ := NewEvaluator(EvaluatorConfig{Cache: cache})

	reader := &stubObjectReader{
		objects: []wasm.NewObjectEntry{
			{OIDHex: oidA, Path: "certs/prod.pem", Type: "blob", SizeBytes: 128},
		},
	}
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		Updates:       []RefUpdate{{Ref: "refs/heads/feat/certs", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, reader)
	if err != nil {
		t.Fatalf("Evaluate(push content): %v", err)
	}
	if res.Allowed || res.RejectedBy != "rs-push-sec/r-no-pem" {
		t.Fatalf("expected .pem push blocked by rs-push-sec/r-no-pem, got %+v", res)
	}

	// Unreachable cold policy fails closed.
	backend.getErr = errors.New("ddb timeout")
	resErr, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme",
		RepoID:   "cold-repo",
		Updates:  []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err == nil || resErr.Allowed {
		t.Fatalf("expected fail-closed error on unreachable cold policy, got allowed=%v err=%v", resErr.Allowed, err)
	}
}
