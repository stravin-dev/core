package ruleset

import (
	"context"
	"strings"
	"testing"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/storage/ddb"
)

func boolPtr(v bool) *bool { return &v }

func newTestEvaluatorWithPolicies(t *testing.T, policies ...PolicyData) *Evaluator {
	t.Helper()
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()
	for _, p := range policies {
		raw, sha, err := SignPolicyEnvelopeEd25519(p, "gate-test-1", priv)
		if err != nil {
			t.Fatalf("SignPolicyEnvelopeEd25519(%s/%s): %v", p.ScopeType, p.ScopeID, err)
		}
		backend.put(ScopeKey{
			TenantID:  p.TenantID,
			ScopeType: p.ScopeType,
			ScopeID:   p.ScopeID,
		}, sha, raw)
	}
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
	return eval
}

func TestPolicyDataValidate_BypassActorSecurityInvariants(t *testing.T) {
	base := func(scopeType, scopeID string, actors []BypassActor) PolicyData {
		return PolicyData{
			SchemaVersion: PolicySchemaVersionV1,
			TenantID:      "acme",
			ScopeType:     scopeType,
			ScopeID:       scopeID,
			Rulesets: []Ruleset{
				{
					RulesetID:           "rs-1",
					PolicyVersion:       1,
					TargetCategory:      CategoryBranch,
					Enforcement:         EnforcementActive,
					RefSelector:         RefSelector{Include: []string{"refs/heads/main"}},
					DefaultBypassActors: actors,
					Rules: []Rule{
						{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
					},
				},
			},
		}
	}

	cases := []struct {
		name      string
		policy    PolicyData
		wantErr   bool
		errSubstr string
	}{
		{
			name:      "repo_role disallowed on org ruleset",
			policy:    base(ScopeTypeOrg, "org_root", []BypassActor{{ActorType: ActorTypeRepoRole, ActorRef: "admin", BypassMode: BypassModeAlways}}),
			wantErr:   true,
			errSubstr: "repo_role",
		},
		{
			name:    "repo_role allowed on repo ruleset",
			policy:  base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeRepoRole, ActorRef: "admin", BypassMode: BypassModeAlways}}),
			wantErr: false,
		},
		{
			name:      "svc:stravin-gate disallowed as app bypass actor",
			policy:    base(ScopeTypeOrg, "org_root", []BypassActor{{ActorType: ActorTypeApp, ActorRef: "svc:stravin-gate", BypassMode: BypassModeAlways}}),
			wantErr:   true,
			errSubstr: "svc:stravin-gate",
		},
		{
			name:      "svc:stravin-gate disallowed as exempt actor (case-insensitive)",
			policy:    base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeApp, ActorRef: "SVC:STRAVIN-GATE", BypassMode: BypassModeExempt, ExemptReason: "auto"}}),
			wantErr:   true,
			errSubstr: "svc:stravin-gate",
		},
		{
			name:      "svc:stravin-gate disallowed as user bypass actor",
			policy:    base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeUser, ActorRef: "svc:stravin-gate", BypassMode: BypassModeAlways}}),
			wantErr:   true,
			errSubstr: "svc:stravin-gate",
		},
		{
			name:      "exempt disallowed for user actor",
			policy:    base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeUser, ActorRef: "usr_alice", BypassMode: BypassModeExempt, ExemptReason: "human exempt"}}),
			wantErr:   true,
			errSubstr: "exempt",
		},
		{
			name:      "exempt requires non-empty exempt_reason",
			policy:    base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeApp, ActorRef: "app_bot", BypassMode: BypassModeExempt, ExemptReason: "   "}}),
			wantErr:   true,
			errSubstr: "exempt_reason",
		},
		{
			name:      "invalid org_role actor_ref rejected",
			policy:    base(ScopeTypeOrg, "org_root", []BypassActor{{ActorType: ActorTypeOrgRole, ActorRef: "superadmin", BypassMode: BypassModeAlways}}),
			wantErr:   true,
			errSubstr: "role",
		},
		{
			name:      "invalid repo_role actor_ref rejected",
			policy:    base(ScopeTypeRepo, "repo_1", []BypassActor{{ActorType: ActorTypeRepoRole, ActorRef: "godmode", BypassMode: BypassModeAlways}}),
			wantErr:   true,
			errSubstr: "role",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.policy.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected validation error containing %q, got nil", tc.errSubstr)
				}
				if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.errSubstr)) {
					t.Fatalf("error %q does not contain %q", err.Error(), tc.errSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestEvaluator_OrgRoleScopeHierarchyAndRepoRuleset(t *testing.T) {
	// Root org ruleset requires org_role:owner at org_root.
	rootPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-root",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RepoTarget:     &RepoTarget{MatchAll: true},
				RefSelector:    RefSelector{Include: []string{"refs/heads/main"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeOrgRole, ActorRef: "owner", BypassMode: BypassModeAlways},
				},
				Rules: []Rule{
					{RuleID: "r-root-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}

	// Repo-scoped ruleset allows org_role:admin (owning org = repository's direct org or ancestors, ADR-0007 §3.1).
	repoPolicy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "payments",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-repo",
				PolicyVersion:  2,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/heads/release/*"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeOrgRole, ActorRef: "admin", BypassMode: BypassModeAlways},
				},
				Rules: []Rule{
					{RuleID: "r-repo-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}

	eval := newTestEvaluatorWithPolicies(t, rootPolicy, repoPolicy)

	// 1. Child-org owner CANNOT satisfy parent org_role:owner on push to main.
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_child"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:   "usr_child_owner",
			ActorKind: "human",
			OrgRoles:  []OrgRoleClaim{{OrgID: "org_child", Role: "owner"}},
		},
		PushOptions: []string{"bypass-reason=attempt"},
		Updates:     []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(child owner -> root): %v", err)
	}
	if res.Allowed {
		t.Fatal("child-org owner must NOT satisfy parent org_role:owner")
	}

	// 2. Direct-org admin CAN satisfy repo-scoped ruleset org_role:admin.
	resDirect, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_child"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:   "usr_direct_admin",
			ActorKind: "human",
			OrgRoles:  []OrgRoleClaim{{OrgID: "org_child", Role: "admin"}},
		},
		PushOptions: []string{"bypass-reason=release hotfix"},
		Updates:     []RefUpdate{{Ref: "refs/heads/release/v1", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(direct org admin -> repo ruleset): %v", err)
	}
	if !resDirect.Allowed {
		t.Fatalf("direct-org admin should satisfy repo-scoped org_role:admin, got %+v", resDirect)
	}
	if len(resDirect.RuleOutcomes) != 1 || resDirect.RuleOutcomes[0].Result != RuleResultBypassed ||
		resDirect.RuleOutcomes[0].BypassActorID != "usr_direct_admin" ||
		resDirect.RuleOutcomes[0].BypassActorType != ActorTypeOrgRole ||
		resDirect.RuleOutcomes[0].BypassMode != BypassModeAlways ||
		resDirect.RuleOutcomes[0].BypassReason != "release hotfix" {
		t.Fatalf("unexpected bypass attribution: %+v", resDirect.RuleOutcomes)
	}

	// 3. Ancestor-org owner CAN satisfy repo-scoped org_role:admin even when OrgRoles only lists org_root.
	resAncestor, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_child"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:   "usr_root_owner",
			ActorKind: "human",
			OrgRoles:  []OrgRoleClaim{{OrgID: "org_root", Role: "owner"}},
		},
		PushOptions: []string{"bypass-reason=ancestor emergency"},
		Updates:     []RefUpdate{{Ref: "refs/heads/release/v1", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(ancestor owner -> repo ruleset): %v", err)
	}
	if !resAncestor.Allowed {
		t.Fatalf("ancestor-org owner should satisfy repo-scoped org_role:admin, got %+v", resAncestor)
	}

	// 4. Unrelated org owner CANNOT satisfy repo-scoped org_role:admin.
	resUnrelated, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "payments",
		AncestorOrgIDs: []string{"org_root", "org_child"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:   "usr_other_owner",
			ActorKind: "human",
			OrgRoles:  []OrgRoleClaim{{OrgID: "org_other", Role: "owner"}},
		},
		PushOptions: []string{"bypass-reason=attempt"},
		Updates:     []RefUpdate{{Ref: "refs/heads/release/v1", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(unrelated org owner): %v", err)
	}
	if resUnrelated.Allowed {
		t.Fatal("unrelated org owner must NOT satisfy repo-scoped org_role:admin")
	}
}

func TestEvaluator_AgentNeverInheritsOnBehalfOfHumanBypass(t *testing.T) {
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-agent",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/heads/main"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeUser, ActorRef: "usr_alice", BypassMode: BypassModeAlways},
					{ActorType: ActorTypeApp, ActorRef: "app_bot", BypassMode: BypassModeExempt, ExemptReason: "bot"},
				},
				Rules: []Rule{
					{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicies(t, policy)

	// Agent acting on_behalf_of usr_alice MUST NOT inherit usr_alice's bypass.
	resAgent, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:    "agt_coder_1",
			ActorKind:  "agent",
			OnBehalfOf: "usr_alice",
		},
		PushOptions: []string{"bypass-reason=agent trying human bypass"},
		Updates:     []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(agent): %v", err)
	}
	if resAgent.Allowed {
		t.Fatal("agent must NEVER inherit on_behalf_of human's push bypass")
	}

	// Even if agent's ActorID somehow matched an exempt app_ref, ActorKind="agent" != "app".
	resAgentAsApp, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:    "app_bot",
			ActorKind:  "agent",
			OnBehalfOf: "usr_alice",
		},
		Updates: []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(agent as app): %v", err)
	}
	if resAgentAsApp.Allowed {
		t.Fatal("agent must NEVER satisfy app exempt bypass")
	}

	// Human usr_alice herself succeeds with bypass-reason.
	resHuman, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:   "usr_alice",
			ActorKind: "human",
		},
		PushOptions: []string{"bypass-reason=human emergency"},
		Updates:     []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil {
		t.Fatalf("Evaluate(human): %v", err)
	}
	if !resHuman.Allowed {
		t.Fatalf("human usr_alice should be allowed with bypass-reason, got %+v", resHuman)
	}
}

func TestEvaluator_PullRequestOnlyBlockedAcrossAllDirectOperations(t *testing.T) {
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-pr-only",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/heads/main"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeUser, ActorRef: "usr_pr_only", BypassMode: BypassModePullRequestOnly},
				},
				Rules: []Rule{
					{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
					{RuleID: "r-del", Type: RuleDeletion, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicies(t, policy)

	ops := []struct {
		op     string
		update RefUpdate
	}{
		{wasm.OperationReceivePack, RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
		{wasm.OperationDeleteRef, RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID}},
		{wasm.OperationWebCommit, RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
		{wasm.OperationMergeRefs, RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
		{wasm.OperationAtomicRefCAS, RefUpdate{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}

	for _, tc := range ops {
		t.Run(tc.op, func(t *testing.T) {
			res, err := eval.Evaluate(context.Background(), EvalRequest{
				TenantID:      "acme",
				RepoID:        "core",
				DefaultBranch: "refs/heads/main",
				Operation:     tc.op,
				Principal: PrincipalClaims{
					ActorID:   "usr_pr_only",
					ActorKind: "human",
				},
				PushOptions: []string{"bypass-reason=direct attempt"},
				Updates:     []RefUpdate{tc.update},
			}, nil)
			if err != nil {
				t.Fatalf("Evaluate(%s): %v", tc.op, err)
			}
			if res.Allowed {
				t.Fatalf("pull_request_only actor must be blocked on %s", tc.op)
			}
			if !strings.Contains(res.Message, "pull_request_only") {
				t.Fatalf("expected rejection message to mention pull_request_only, got %q", res.Message)
			}
		})
	}
}

func TestEvaluator_BypassReasonLengthAndOptionalMode(t *testing.T) {
	policyReq := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core-req",
		Rulesets: []Ruleset{
			{
				RulesetID:           "rs-req",
				PolicyVersion:       1,
				TargetCategory:      CategoryBranch,
				Enforcement:         EnforcementActive,
				RefSelector:         RefSelector{Include: []string{"refs/heads/main"}},
				RequireBypassReason: boolPtr(true),
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeUser, ActorRef: "usr_admin", BypassMode: BypassModeAlways},
				},
				Rules: []Rule{
					{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}

	policyOpt := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core-opt",
		Rulesets: []Ruleset{
			{
				RulesetID:           "rs-opt",
				PolicyVersion:       1,
				TargetCategory:      CategoryBranch,
				Enforcement:         EnforcementActive,
				RefSelector:         RefSelector{Include: []string{"refs/heads/main"}},
				RequireBypassReason: boolPtr(false),
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeUser, ActorRef: "usr_admin", BypassMode: BypassModeAlways},
				},
				Rules: []Rule{
					{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}

	eval := newTestEvaluatorWithPolicies(t, policyReq, policyOpt)

	evalWith := func(repoID string, opts []string) EvalResult {
		t.Helper()
		res, err := eval.Evaluate(context.Background(), EvalRequest{
			TenantID:      "acme",
			RepoID:        repoID,
			DefaultBranch: "refs/heads/main",
			Operation:     wasm.OperationReceivePack,
			Principal:     PrincipalClaims{ActorID: "usr_admin", ActorKind: "human"},
			PushOptions:   opts,
			Updates:       []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
		}, nil)
		if err != nil {
			t.Fatalf("Evaluate(%s): %v", repoID, err)
		}
		return res
	}

	// Whitespace-only reason rejected when required.
	if res := evalWith("core-req", []string{"bypass-reason=   "}); res.Allowed {
		t.Fatal("whitespace-only bypass-reason must be rejected when require_bypass_reason=true")
	}

	// Exactly 1000 Unicode runes (multi-byte) allowed.
	reason1000Runes := strings.Repeat("é", MaxBypassReasonLen)
	if res := evalWith("core-req", []string{"bypass-reason=" + reason1000Runes}); !res.Allowed {
		t.Fatalf("1000-rune bypass-reason must be allowed, got rejected: %s", res.Message)
	}

	// 1001 ASCII chars rejected.
	reason1001 := strings.Repeat("a", MaxBypassReasonLen+1)
	if res := evalWith("core-req", []string{"bypass-reason=" + reason1001}); res.Allowed {
		t.Fatal("1001-char bypass-reason must be rejected")
	} else if !strings.Contains(res.Message, "1000") {
		t.Fatalf("expected length error mentioning 1000, got %q", res.Message)
	}

	// 1001 runes rejected even when require_bypass_reason=false.
	if res := evalWith("core-opt", []string{"bypass-reason=" + reason1001}); res.Allowed {
		t.Fatal("1001-char bypass-reason must be rejected even when require_bypass_reason=false")
	}

	// Empty reason allowed when require_bypass_reason=false.
	if res := evalWith("core-opt", nil); !res.Allowed || len(res.RuleOutcomes) != 1 || res.RuleOutcomes[0].Result != RuleResultBypassed {
		t.Fatalf("expected BYPASSED when require_bypass_reason=false and no reason provided, got %+v", res)
	}
}

func TestEvaluator_PerRuleBypassIsolation_NoCrossRuleLeakage(t *testing.T) {
	// Ruleset has default bypass for usr_admin, but:
	// - r-nff uses inherit (usr_admin CAN bypass)
	// - r-del uses none (NOBODY can bypass)
	// - r-upd uses override listing ONLY usr_other (replaces default; usr_admin CANNOT bypass)
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-mixed",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{"refs/heads/**"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeUser, ActorRef: "usr_admin", BypassMode: BypassModeAlways},
				},
				Rules: []Rule{
					{RuleID: "r-nff", Type: RuleNonFastForward, BypassPolicy: BypassPolicyInherit},
					{RuleID: "r-del", Type: RuleDeletion, BypassPolicy: BypassPolicyNone},
					{
						RuleID:       "r-upd",
						Type:         RuleUpdate,
						BypassPolicy: BypassPolicyOverride,
						BypassActors: []BypassActor{
							{ActorType: ActorTypeUser, ActorRef: "usr_other", BypassMode: BypassModeAlways},
						},
					},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicies(t, policy)

	// Force-push to release/v1 (fails r-nff AND r-upd) + delete main (fails r-del) in one push:
	// usr_admin bypasses r-nff, but r-upd (override -> usr_other only) and r-del (none) MUST block the push!
	reader := &stubObjectReader{
		commits: []wasm.CommitMeta{
			{OIDHex: oidB, ParentHexes: []string{"3333333333333333333333333333333333333333"}},
		},
	}
	res, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		Principal:     PrincipalClaims{ActorID: "usr_admin", ActorKind: "human"},
		PushOptions:   []string{"bypass-reason=Sev-1 incident"},
		Updates: []RefUpdate{
			{Ref: "refs/heads/release/v1", OldOIDHex: oidA, NewOIDHex: oidB},
			{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: ddb.ZeroOID},
		},
	}, reader)
	if err != nil {
		t.Fatalf("Evaluate(mixed): %v", err)
	}
	if res.Allowed {
		t.Fatal("push must be REJECTED when any failing rule's bypass_policy excludes the actor")
	}

	var sawNFFBypassed, sawUpdFailed, sawDelFailed bool
	for _, o := range res.RuleOutcomes {
		switch {
		case o.RuleID == "r-nff" && o.Ref == "refs/heads/release/v1" && o.Result == RuleResultBypassed:
			sawNFFBypassed = true
		case o.RuleID == "r-upd" && o.Ref == "refs/heads/release/v1" && o.Result == RuleResultFail:
			sawUpdFailed = true
		case o.RuleID == "r-del" && o.Ref == "refs/heads/main" && o.Result == RuleResultFail:
			sawDelFailed = true
		}
	}
	if !sawNFFBypassed || !sawUpdFailed || !sawDelFailed {
		t.Fatalf("expected r-nff=BYPASSED, r-upd=FAIL (override), r-del=FAIL (none); got %+v", res.RuleOutcomes)
	}
}

func TestEvaluator_TeamTruncationAndServiceDefenseInDepth(t *testing.T) {
	policy := PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-team",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RepoTarget:     &RepoTarget{MatchAll: true},
				RefSelector:    RefSelector{Include: []string{"refs/heads/main"}},
				DefaultBypassActors: []BypassActor{
					{ActorType: ActorTypeTeam, ActorRef: "team_releng", BypassMode: BypassModeAlways},
					{ActorType: ActorTypeApp, ActorRef: "app_release_bot", BypassMode: BypassModeExempt, ExemptReason: "automated release pipeline"},
				},
				Rules: []Rule{
					{RuleID: "r-upd", Type: RuleUpdate, BypassPolicy: BypassPolicyInherit},
				},
			},
		},
	}
	eval := newTestEvaluatorWithPolicies(t, policy)

	// 1. team_ids_truncated=false allows team_releng with bypass-reason and records team attribution.
	resOK, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "core",
		AncestorOrgIDs: []string{"org_root"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:          "usr_releng",
			ActorKind:        "human",
			TeamIDs:          []string{"team_releng"},
			TeamIDsTruncated: false,
		},
		PushOptions: []string{"bypass-reason=release cut"},
		Updates:     []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil || !resOK.Allowed {
		t.Fatalf("expected team_releng bypass to succeed when not truncated, got allowed=%v err=%v msg=%q", resOK.Allowed, err, resOK.Message)
	}
	if len(resOK.RuleOutcomes) != 1 || resOK.RuleOutcomes[0].Result != RuleResultBypassed ||
		resOK.RuleOutcomes[0].BypassActorID != "usr_releng" ||
		resOK.RuleOutcomes[0].BypassActorType != ActorTypeTeam ||
		resOK.RuleOutcomes[0].BypassMode != BypassModeAlways ||
		resOK.RuleOutcomes[0].BypassReason != "release cut" {
		t.Fatalf("unexpected team bypass attribution: %+v", resOK.RuleOutcomes)
	}

	// 2. team_ids_truncated=true fails closed even when team_releng is listed in TeamIDs.
	resTrunc, err := eval.Evaluate(context.Background(), EvalRequest{
		TenantID:       "acme",
		RepoID:         "core",
		AncestorOrgIDs: []string{"org_root"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal: PrincipalClaims{
			ActorID:          "usr_releng",
			ActorKind:        "human",
			TeamIDs:          []string{"team_releng"},
			TeamIDsTruncated: true,
		},
		PushOptions: []string{"bypass-reason=release cut"},
		Updates:     []RefUpdate{{Ref: "refs/heads/main", OldOIDHex: oidA, NewOIDHex: oidB}},
	}, nil)
	if err != nil || resTrunc.Allowed {
		t.Fatalf("expected team_ids_truncated=true to fail closed, got allowed=%v err=%v", resTrunc.Allowed, err)
	}

	// 3. Defense-in-depth: svc:stravin-gate / service principal never matches bypass actors even if injected.
	cr := compiledRule{
		raw: Rule{RuleID: "r-upd", Type: RuleUpdate},
		effectiveBypassActors: []BypassActor{
			{ActorType: ActorTypeApp, ActorRef: ServiceActorGate, BypassMode: BypassModeExempt, ExemptReason: "injected"},
			{ActorType: ActorTypeTeam, ActorRef: "team_releng", BypassMode: BypassModeAlways},
		},
	}
	rs := &compiledRuleset{requireBypassReason: false}
	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_root"}
	if _, _, _, _, ok := matchDirectPushBypass(cr, rs, scope, []string{"org_root"}, PrincipalClaims{
		ActorID:   ServiceActorGate,
		ActorKind: "service",
		TeamIDs:   []string{"team_releng"},
	}, "reason"); ok {
		t.Fatal("svc:stravin-gate must NEVER match any bypass actor at evaluation time")
	}
}
