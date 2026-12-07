package ruleset

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/storage/ddb"
)

type stubObjectReader struct {
	commits         []wasm.CommitMeta
	objects         []wasm.NewObjectEntry
	sigMap          map[string]wasm.SignatureStatus
	walkDelay       time.Duration
	commitPageDelay time.Duration
	sigDelay        time.Duration
	commitWalkCalls atomic.Int32
}

func (s *stubObjectReader) ListNewCommits(_, _ [20]byte, _ uint32) ([]wasm.CommitMeta, error) {
	s.commitWalkCalls.Add(1)
	return s.commits, nil
}
func (s *stubObjectReader) DiffTree(_, _ [20]byte, _ uint32) ([]wasm.TreeChange, error) {
	return nil, nil
}
func (s *stubObjectReader) ReadBlobChunk(_ [20]byte, _ uint64, _ uint32) ([]byte, error) {
	return nil, nil
}
func (s *stubObjectReader) ListNewCommitsByHex(_, _ string, _ uint32) ([]wasm.CommitMeta, error) {
	s.commitWalkCalls.Add(1)
	return s.commits, nil
}
func (s *stubObjectReader) ListNewCommitsPaged(ctx context.Context, _, _, cursor string, limit uint32) (wasm.CommitPage, error) {
	s.commitWalkCalls.Add(1)
	if s.commitPageDelay > 0 {
		select {
		case <-time.After(s.commitPageDelay):
		case <-ctx.Done():
			return wasm.CommitPage{}, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return wasm.CommitPage{}, err
	}
	offset := 0
	if cursor != "" {
		v, err := strconv.Atoi(cursor)
		if err != nil {
			return wasm.CommitPage{}, err
		}
		offset = v
	}
	if offset >= len(s.commits) {
		return wasm.CommitPage{}, nil
	}
	pageSize := int(limit)
	if pageSize <= 0 {
		pageSize = 500
	}
	end := min(offset+pageSize, len(s.commits))
	hasMore := end < len(s.commits)
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(end)
	}
	return wasm.CommitPage{
		Commits:    s.commits[offset:end],
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}
func (s *stubObjectReader) DiffTreeByHex(_ context.Context, _, _ string, _ uint32) ([]wasm.TreeChange, error) {
	return nil, nil
}
func (s *stubObjectReader) ReadBlobChunkByHex(_ string, _ uint64, _ uint32) ([]byte, error) {
	return nil, nil
}
func (s *stubObjectReader) WalkNewObjects(ctx context.Context, fn func(wasm.NewObjectEntry) error) error {
	if s.walkDelay > 0 {
		select {
		case <-time.After(s.walkDelay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	for _, o := range s.objects {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := fn(o); err != nil {
			return err
		}
	}
	return nil
}
func (s *stubObjectReader) ListNewObjects(_ context.Context, _ string, _ uint32) (wasm.NewObjectPage, error) {
	return wasm.NewObjectPage{Objects: s.objects}, nil
}
func (s *stubObjectReader) GetSignatureStatus(ctx context.Context, commitOIDHex string) (wasm.SignatureResult, error) {
	if s.sigDelay > 0 {
		select {
		case <-time.After(s.sigDelay):
		case <-ctx.Done():
			return wasm.SignatureResult{CommitOID: commitOIDHex, Status: wasm.SignatureUnknown}, ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return wasm.SignatureResult{CommitOID: commitOIDHex, Status: wasm.SignatureUnknown}, err
	}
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

func newTestEvaluatorWithPolicy(t *testing.T, policy PolicyData, pool *wasm.ContentPool) *Evaluator {
	t.Helper()
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()
	raw, sha, err := SignPolicyEnvelopeEd25519(policy, "gate-test-1", priv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	backend.put(ScopeKey{TenantID: policy.TenantID, ScopeType: policy.ScopeType, ScopeID: policy.ScopeID}, sha, raw)
	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:  backend,
		Documents: memDocAdapter{b: backend},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := NewEvaluator(EvaluatorConfig{Cache: cache, ContentPool: pool})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	return eval
}

func TestEvaluator_CategoryBTagRules(t *testing.T) {
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-tags-release",
				PolicyVersion:  1,
				TargetCategory: CategoryTag,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/tags/v*"}},
				Rules: []Rule{
					{RuleID: "r-tag-update", Type: RuleUpdate, BypassPolicy: BypassPolicyNone},
					{RuleID: "r-tag-delete", Type: RuleDeletion, BypassPolicy: BypassPolicyNone},
					{RuleID: "r-tag-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
					{
						RuleID:       "r-tag-name",
						Type:         RuleTagNamePattern,
						BypassPolicy: BypassPolicyNone,
						Params:       RuleParams{Operator: "regex", Pattern: `^v[0-9]+\.[0-9]+\.[0-9]+$`},
					},
				},
			},
			{
				RulesetID:      "rs-tags-locked",
				PolicyVersion:  1,
				TargetCategory: CategoryTag,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/tags/locked/*"}},
				Rules: []Rule{
					{RuleID: "r-tag-create", Type: RuleCreation, BypassPolicy: BypassPolicyNone},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicy(t, policy, nil)
	reader := &stubObjectReader{
		sigMap: map[string]wasm.SignatureStatus{
			oidA: wasm.SignatureVerified,
			oidB: wasm.SignatureUnverified,
		},
	}

	// 1. Valid signed SemVer tag creation passes without calling ListNewCommits.
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/tags/v1.0.0", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidA}},
	}, reader)
	if err != nil || !res.Allowed {
		t.Fatalf("valid signed tag creation failed: res=%+v err=%v", res, err)
	}
	if reader.commitWalkCalls.Load() != 0 {
		t.Fatalf("tag required_signatures invoked commit walk %d times, want 0", reader.commitWalkCalls.Load())
	}

	// 2. Unsigned tag creation is rejected by required_signatures.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/tags/v1.0.1", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, reader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-tags-release/r-tag-sig" {
		t.Fatalf("unsigned tag must fail r-tag-sig, got res=%+v err=%v", res, err)
	}

	// 3. Moving an existing tag is blocked by update rule.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/tags/v1.0.0", OldOIDHex: oidA, NewOIDHex: oidA[:39] + "2"}},
	}, reader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-tags-release/r-tag-update" {
		t.Fatalf("moving existing tag must fail r-tag-update, got res=%+v err=%v", res, err)
	}

	// 4. Deleting a release tag is blocked by deletion rule.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationDeleteRef,
		Updates: []RefUpdate{{Ref: "refs/tags/v1.0.0", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID}},
	}, reader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-tags-release/r-tag-delete" {
		t.Fatalf("deleting release tag must fail r-tag-delete, got res=%+v err=%v", res, err)
	}

	// 5. Creating a locked tag is blocked by creation rule.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/tags/locked/prod", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidA}},
	}, reader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-tags-locked/r-tag-create" {
		t.Fatalf("creating locked tag must fail r-tag-create, got res=%+v err=%v", res, err)
	}
}

func TestEvaluator_CategoryA4MetadataAndPagedCommitWalk(t *testing.T) {
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-a4",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/heads/*"}},
				Rules: []Rule{
					{RuleID: "r-linear", Type: RuleRequiredLinearHistory, BypassPolicy: BypassPolicyNone},
					{RuleID: "r-signoff", Type: RuleRequiredSignoff, BypassPolicy: BypassPolicyNone},
					{RuleID: "r-msg", Type: RuleCommitMessagePattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "starts_with", Pattern: "feat:"}},
					{RuleID: "r-author", Type: RuleCommitAuthorEmailPattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "ends_with", Pattern: "@acme.io"}},
					{RuleID: "r-committer", Type: RuleCommitterEmailPattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "contains", Pattern: "acme.io"}},
					{RuleID: "r-branch-name", Type: RuleBranchNamePattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "regex", Pattern: `^(main|feat-[0-9]+)$`}},
					{RuleID: "r-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicy(t, policy, nil)

	goodCommit := wasm.CommitMeta{
		OIDHex:      oidB,
		ParentHexes: []string{oidA},
		Author:      wasm.Signature{Email: "alice@acme.io"},
		Committer:   wasm.Signature{Email: "bot@acme.io"},
		Message:     "feat: add ruleset\n\nSigned-off-by: Alice <alice@acme.io>\n",
	}
	reader := &stubObjectReader{
		commits: []wasm.CommitMeta{goodCommit},
		sigMap:  map[string]wasm.SignatureStatus{oidB: wasm.SignatureVerified},
	}

	// 1. All A4 rules pass on valid branch creation.
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/feat-42", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, reader)
	if err != nil || !res.Allowed {
		t.Fatalf("valid A4 branch create failed: res=%+v err=%v", res, err)
	}

	// 2. branch_name_pattern applies to creation ONLY: updating an existing legacy branch name passes.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/legacy_bad_name", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, reader)
	if err != nil || !res.Allowed {
		t.Fatalf("updating existing non-matching branch must pass branch_name_pattern (creation only), got res=%+v err=%v", res, err)
	}

	// 3. Creating a non-matching branch name fails branch_name_pattern.
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/legacy_bad_name", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, reader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-a4/r-branch-name" {
		t.Fatalf("creating non-matching branch must fail r-branch-name, got res=%+v err=%v", res, err)
	}

	// 4. Paged commit walk past 1,000 commits catches missing Signed-off-by at commit 1,200.
	const totalCommits = 1250
	manyCommits := make([]wasm.CommitMeta, totalCommits)
	sigMap := make(map[string]wasm.SignatureStatus, totalCommits)
	for i := range totalCommits {
		oid := fmt.Sprintf("%040x", i+1)
		msg := "feat: commit\n\nSigned-off-by: Alice <alice@acme.io>\n"
		if i == 1200 {
			msg = "feat: commit without signoff\n"
		}
		manyCommits[i] = wasm.CommitMeta{
			OIDHex:      oid,
			ParentHexes: []string{oidA},
			Author:      wasm.Signature{Email: "alice@acme.io"},
			Committer:   wasm.Signature{Email: "bot@acme.io"},
			Message:     msg,
		}
		sigMap[oid] = wasm.SignatureVerified
	}
	pagedReader := &stubObjectReader{commits: manyCommits, sigMap: sigMap}
	res, err = eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: manyCommits[totalCommits-1].OIDHex}},
	}, pagedReader)
	if err != nil || res.Allowed || res.RejectedBy != "rs-a4/r-signoff" {
		t.Fatalf("paged walk past 1000 commits must catch commit 1200 missing signoff, got res=%+v err=%v", res, err)
	}
	if pagedReader.commitWalkCalls.Load() < 3 {
		t.Fatalf("expected >= 3 ListNewCommitsPaged pages for 1250 commits, got %d", pagedReader.commitWalkCalls.Load())
	}
}

func TestEvaluator_OverCapBudgetDegradation(t *testing.T) {
	tightPool := wasm.NewContentPool(wasm.ContentPoolConfig{
		MaxConcurrency: 2,
		HookBudget:     15 * time.Millisecond,
		ContentBudget:  15 * time.Millisecond,
	})

	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-push",
				PolicyVersion:  1,
				TargetCategory: CategoryPush,
				Enforcement:    EnforcementActive,
				Rules: []Rule{
					{RuleID: "r-push-ext", Type: RuleFileExtensionRestriction, Params: RuleParams{Extensions: []string{".pem"}}},
				},
			},
			{
				RulesetID:      "rs-main-protected",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{SelectorDefaultBranch}},
				Rules: []Rule{
					{RuleID: "r-main-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
				},
			},
			{
				RulesetID:      "rs-all-a4",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{SelectorAll}},
				Rules: []Rule{
					{RuleID: "r-all-signoff", Type: RuleRequiredSignoff, BypassPolicy: BypassPolicyNone},
				},
			},
			{
				RulesetID:      "rs-tag-sig",
				PolicyVersion:  1,
				TargetCategory: CategoryTag,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/tags/v*"}},
				Rules: []Rule{
					{RuleID: "r-tag-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicy(t, policy, tightPool)

	// 1. Slow push content pass on unprotected feature branch -> defers with deferred_rule_ids[].
	slowWalk := &stubObjectReader{
		walkDelay: 50 * time.Millisecond,
		commits: []wasm.CommitMeta{{
			OIDHex:  oidB,
			Message: "ok\n\nSigned-off-by: Alice <alice@acme.io>\n",
		}},
	}
	resUnprot, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/feat/large-import", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, slowWalk)
	if err != nil || !resUnprot.Allowed {
		t.Fatalf("unprotected branch over-cap push must defer, got res=%+v err=%v", resUnprot, err)
	}
	if len(resUnprot.DeferredRuleIDs) != 1 || resUnprot.DeferredRuleIDs[0] != "r-push-ext" {
		t.Fatalf("DeferredRuleIDs = %v, want [r-push-ext]", resUnprot.DeferredRuleIDs)
	}

	// 2. Slow push content pass on protected refs/heads/main -> rejects with INLINE_EVALUATION_BUDGET_EXCEEDED.
	resProt, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, slowWalk)
	if err != nil || resProt.Allowed || !resProt.ProtectedRef || !strings.Contains(resProt.Message, wasm.InlineEvaluationBudgetExceededCode) {
		t.Fatalf("protected ref over-cap push must reject with INLINE_EVALUATION_BUDGET_EXCEEDED, got res=%+v err=%v", resProt, err)
	}

	// 3. Slow A4 commit paging on unprotected feature branch -> defers r-all-signoff.
	slowCommits := &stubObjectReader{
		commitPageDelay: 50 * time.Millisecond,
	}
	resUnprotA4, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/feat/import-history", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, slowCommits)
	if err != nil || !resUnprotA4.Allowed {
		t.Fatalf("unprotected branch over-cap A4 walk must defer, got res=%+v err=%v", resUnprotA4, err)
	}
	if len(resUnprotA4.DeferredRuleIDs) != 1 || resUnprotA4.DeferredRuleIDs[0] != "r-all-signoff" {
		t.Fatalf("DeferredRuleIDs = %v, want [r-all-signoff]", resUnprotA4.DeferredRuleIDs)
	}

	// 4. Slow A4 signature verification on protected refs/heads/main -> rejects with INLINE_EVALUATION_BUDGET_EXCEEDED.
	slowSigs := &stubObjectReader{
		commits: []wasm.CommitMeta{{
			OIDHex:  oidB,
			Message: "ok\n\nSigned-off-by: Alice <alice@acme.io>\n",
		}},
		sigDelay: 50 * time.Millisecond,
	}
	resProtSig, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, slowSigs)
	if err != nil || resProtSig.Allowed || !strings.Contains(resProtSig.Message, wasm.InlineEvaluationBudgetExceededCode) {
		t.Fatalf("protected ref over-cap signature check must reject with INLINE_EVALUATION_BUDGET_EXCEEDED, got res=%+v err=%v", resProtSig, err)
	}

	// 5. Slow Tag signature verification on protected tag refs/tags/v1.0.0 -> rejects with INLINE_EVALUATION_BUDGET_EXCEEDED.
	resTagSig, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []RefUpdate{{Ref: "refs/tags/v1.0.0", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB}},
	}, slowSigs)
	if err != nil || resTagSig.Allowed || !strings.Contains(resTagSig.Message, wasm.InlineEvaluationBudgetExceededCode) {
		t.Fatalf("protected tag over-cap signature check must reject with INLINE_EVALUATION_BUDGET_EXCEEDED, got res=%+v err=%v", resTagSig, err)
	}
}

func TestEvaluator_FailClosedWhenReaderNilOnNonDelete(t *testing.T) {
	cases := []struct {
		name      string
		category  string
		selector  string
		rule      Rule
		update    RefUpdate
		wantAllow bool
	}{
		{
			name:     "non_fast_forward_update_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-nff", Type: RuleNonFastForward, BypassPolicy: BypassPolicyNone},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "branch_required_signatures_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "tag_required_signatures_nil_reader",
			category: CategoryTag,
			selector: "refs/tags/v*",
			rule:     Rule{RuleID: "r-tag-sig", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
			update:   RefUpdate{Ref: "refs/tags/v1.0.0", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB},
		},
		{
			name:     "required_linear_history_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-linear", Type: RuleRequiredLinearHistory, BypassPolicy: BypassPolicyNone},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "required_signoff_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-signoff", Type: RuleRequiredSignoff, BypassPolicy: BypassPolicyNone},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "commit_message_pattern_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-msg", Type: RuleCommitMessagePattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "starts_with", Pattern: "feat:"}},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "commit_author_email_pattern_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-author", Type: RuleCommitAuthorEmailPattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "ends_with", Pattern: "@acme.io"}},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "commit_committer_email_pattern_nil_reader",
			category: CategoryBranch,
			selector: "refs/heads/main",
			rule:     Rule{RuleID: "r-committer", Type: RuleCommitterEmailPattern, BypassPolicy: BypassPolicyNone, Params: RuleParams{Operator: "contains", Pattern: "acme.io"}},
			update:   RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB},
		},
		{
			name:     "push_content_rule_nil_reader",
			category: CategoryPush,
			selector: "",
			rule:     Rule{RuleID: "r-push-ext", Type: RuleFileExtensionRestriction, BypassPolicy: BypassPolicyNone, Params: RuleParams{Extensions: []string{".exe"}}},
			update:   RefUpdate{Ref: "refs/heads/feat/x", OldOIDHex: ddb.ZeroOID, NewOIDHex: oidB},
		},
		{
			name:      "delete_ref_nil_reader_still_passes",
			category:  CategoryBranch,
			selector:  "refs/heads/*",
			rule:      Rule{RuleID: "r-sig-del", Type: RuleRequiredSignatures, BypassPolicy: BypassPolicyNone},
			update:    RefUpdate{Ref: "refs/heads/feat/x", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID},
			wantAllow: true,
		},
		{
			name:      "delete_ref_push_content_nil_reader_still_passes",
			category:  CategoryPush,
			selector:  "",
			rule:      Rule{RuleID: "r-push-del", Type: RuleFileExtensionRestriction, BypassPolicy: BypassPolicyNone, Params: RuleParams{Extensions: []string{".exe"}}},
			update:    RefUpdate{Ref: "refs/heads/feat/x", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID},
			wantAllow: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs := Ruleset{
				RulesetID:      "rs-test",
				PolicyVersion:  1,
				TargetCategory: tc.category,
				Enforcement:    EnforcementActive,
				Rules:          []Rule{tc.rule},
			}
			if tc.selector != "" {
				rs.RefSelector = RefSelector{Include: []string{tc.selector}}
			}
			eval := newTestEvaluatorWithPolicy(t, PolicyData{
				SchemaVersion: PolicySchemaVersionV1,
				TenantID:      "acme",
				ScopeType:     ScopeTypeRepo,
				ScopeID:       "core",
				Rulesets:      []Ruleset{rs},
			}, nil)

			res, err := eval.Evaluate(context.Background(), EvalRequest{
				TenantID:      "acme",
				RepoID:        "core",
				DefaultBranch: "refs/heads/main",
				Operation:     wasm.OperationAtomicRefCAS,
				Updates:       []RefUpdate{tc.update},
			}, nil)
			if err != nil {
				t.Fatalf("Evaluate error = %v", err)
			}
			if res.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v, want %v (res=%+v)", res.Allowed, tc.wantAllow, res)
			}
			if !tc.wantAllow && !strings.Contains(res.Message, "reader unavailable") {
				t.Fatalf("Message = %q, want mention of reader unavailable", res.Message)
			}
		})
	}
}
