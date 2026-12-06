package ruleset

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"slices"
	"testing"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
)

// BenchmarkRulesetEvaluator_WarmFourScopeChain verifies ADR-0007 §8.1:
// warm 4-scope native RulesetEvaluator chain [root_org, parent_org, direct_org, repo]
// runs in < 1 ms p50 and < 5 ms p99 with 0 DynamoDB reads on warm pushes.
func BenchmarkRulesetEvaluator_WarmFourScopeChain(b *testing.B) {
	priv, verifier := newTestSignerB(b)
	backend := newMemPolicyBackend()

	scopes := []ScopeKey{
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_root"},
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_division"},
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_eng"},
		{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "monorepo"},
	}

	for i, sc := range scopes {
		var repoTarget *RepoTarget
		if sc.ScopeType == ScopeTypeOrg {
			repoTarget = &RepoTarget{MatchAll: true, ExcludedRepoIDs: []string{"sandbox-1", "sandbox-2"}}
		}
		p := PolicyData{
			SchemaVersion: PolicySchemaVersionV1,
			TenantID:      sc.TenantID,
			ScopeType:     sc.ScopeType,
			ScopeID:       sc.ScopeID,
			Rulesets: []Ruleset{
				{
					RulesetID:      fmt.Sprintf("rs-active-%d", i),
					PolicyVersion:  1,
					TargetCategory: CategoryBranch,
					Enforcement:    EnforcementActive,
					RepoTarget:     repoTarget,
					RefSelector: RefSelector{
						Include: []string{SelectorDefaultBranch, "refs/heads/release/*"},
						Exclude: []string{"refs/heads/release/tmp-*"},
					},
					Rules: []Rule{
						{RuleID: "r-del", Type: RuleDeletion, BypassPolicy: BypassPolicyNone},
						{RuleID: "r-pr", Type: RulePullRequestApprovals, BypassPolicy: BypassPolicyNone},
					},
				},
				{
					RulesetID:      fmt.Sprintf("rs-shadow-%d", i),
					PolicyVersion:  1,
					TargetCategory: CategoryBranch,
					Enforcement:    EnforcementEvaluate,
					RepoTarget:     repoTarget,
					RefSelector:    RefSelector{Include: []string{"refs/heads/**"}},
					Rules: []Rule{
						{RuleID: "r-name", Type: RuleBranchNamePattern, Params: RuleParams{Pattern: `^(main|feat/.+|release/.+)$`}},
					},
				},
			},
		}
		raw, sha, err := SignPolicyEnvelopeEd25519(p, "gate-bench-1", priv)
		if err != nil {
			b.Fatalf("sign scope %s: %v", sc.ScopeID, err)
		}
		backend.put(sc, sha, raw)
	}

	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:  backend,
		Documents: memDocAdapter{b: backend},
		Verifier:  verifier,
	})
	if err != nil {
		b.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := NewEvaluator(EvaluatorConfig{Cache: cache})
	if err != nil {
		b.Fatalf("NewEvaluator: %v", err)
	}

	req := EvalRequest{
		TenantID:       "acme",
		RepoID:         "monorepo",
		AncestorOrgIDs: []string{"org_root", "org_division", "org_eng"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Principal:      PrincipalClaims{ActorID: "usr_dev", ActorKind: "human", RepoRole: "write"},
		Updates:        []RefUpdate{{Ref: "refs/heads/feat/fast-path", OldOIDHex: oidA, NewOIDHex: oidB}},
	}

	// Warm all 4 scopes once.
	if res, err := eval.Evaluate(context.Background(), req, nil); err != nil || !res.Allowed {
		b.Fatalf("warmup Evaluate failed: allowed=%v err=%v", res.Allowed, err)
	}
	ddbCallsBefore := backend.getCalls.Load()
	s3CallsBefore := backend.s3GetCalls.Load()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		res, err := eval.Evaluate(context.Background(), req, nil)
		if err != nil || !res.Allowed {
			b.Fatalf("Evaluate failed: allowed=%v err=%v", res.Allowed, err)
		}
	}
	b.StopTimer()

	if delta := backend.getCalls.Load() - ddbCallsBefore; delta != 0 {
		b.Fatalf("warm pushes performed %d DynamoDB GetItem calls, want 0", delta)
	}
	if delta := backend.s3GetCalls.Load() - s3CallsBefore; delta != 0 {
		b.Fatalf("warm pushes performed %d S3 GetObject calls, want 0", delta)
	}
}

// TestRulesetEvaluator_WarmFourScopeLatencyBudget asserts ADR-0007 §8.1
// (< 1 ms p50, < 5 ms p99) and 0 DynamoDB reads on warm pushes.
func TestRulesetEvaluator_WarmFourScopeLatencyBudget(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()

	scopes := []ScopeKey{
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_root"},
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_division"},
		{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "org_eng"},
		{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "monorepo"},
	}
	for i, sc := range scopes {
		var repoTarget *RepoTarget
		if sc.ScopeType == ScopeTypeOrg {
			repoTarget = &RepoTarget{MatchAll: true}
		}
		p := PolicyData{
			SchemaVersion: PolicySchemaVersionV1,
			TenantID:      sc.TenantID,
			ScopeType:     sc.ScopeType,
			ScopeID:       sc.ScopeID,
			Rulesets: []Ruleset{
				{
					RulesetID:      fmt.Sprintf("rs-%d", i),
					PolicyVersion:  1,
					TargetCategory: CategoryBranch,
					Enforcement:    EnforcementActive,
					RepoTarget:     repoTarget,
					RefSelector:    RefSelector{Include: []string{SelectorDefaultBranch, "refs/heads/release/*"}},
					Rules:          []Rule{{RuleID: "r-del", Type: RuleDeletion, BypassPolicy: BypassPolicyNone}},
				},
			},
		}
		raw, sha, err := SignPolicyEnvelopeEd25519(p, "gate-test-1", priv)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		backend.put(sc, sha, raw)
	}

	cache, _ := NewPolicyCache(PolicyCacheConfig{Pointers: backend, Documents: memDocAdapter{b: backend}, Verifier: verifier})
	eval, _ := NewEvaluator(EvaluatorConfig{Cache: cache})

	req := EvalRequest{
		TenantID:       "acme",
		RepoID:         "monorepo",
		AncestorOrgIDs: []string{"org_root", "org_division", "org_eng"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		Updates:        []RefUpdate{{Ref: "refs/heads/feat/latency", OldOIDHex: oidA, NewOIDHex: oidB}},
	}
	if _, err := eval.Evaluate(context.Background(), req, nil); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	ddbBefore := backend.getCalls.Load()

	const samples = 500
	durations := make([]time.Duration, samples)
	for i := range samples {
		start := time.Now()
		res, err := eval.Evaluate(context.Background(), req, nil)
		durations[i] = time.Since(start)
		if err != nil || !res.Allowed {
			t.Fatalf("sample %d failed: allowed=%v err=%v", i, res.Allowed, err)
		}
	}

	if delta := backend.getCalls.Load() - ddbBefore; delta != 0 {
		t.Fatalf("warm evaluations caused %d DDB reads, want 0", delta)
	}

	slices.Sort(durations)
	p50 := durations[samples/2]
	p99 := durations[(samples*99)/100]
	t.Logf("warm 4-scope RulesetEvaluator latency: p50=%s p99=%s", p50, p99)
	if p50 >= time.Millisecond {
		t.Fatalf("p50 latency %s exceeds ADR-0007 §8.1 budget (< 1ms)", p50)
	}
	if p99 >= 5*time.Millisecond {
		t.Fatalf("p99 latency %s exceeds ADR-0007 §8.1 budget (< 5ms)", p99)
	}
}

func newTestSignerB(b *testing.B) (ed25519.PrivateKey, *EnvelopeVerifier) {
	b.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := NewEnvelopeVerifier(staticKeyProvider{
		"gate-bench-1": {Kid: "gate-bench-1", Alg: "EdDSA", PublicKey: pub},
	}, nil)
	if err != nil {
		b.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	return priv, verifier
}
