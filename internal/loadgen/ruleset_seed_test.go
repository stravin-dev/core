package loadgen

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http/httptest"
	"strings"
	"testing"

	"stravin.dev/core/internal/admin"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type stubAdminDDB struct {
	pointers map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer
}

func (s *stubAdminDDB) CreateMeta(_ context.Context, _ ddb.RepoMeta) error { return nil }
func (s *stubAdminDDB) PutRepoHooks(_ context.Context, _ tenant.RepoKey, _ []ddb.HookConfig) error {
	return nil
}
func (s *stubAdminDDB) GetRepoHooks(_ context.Context, _ tenant.RepoKey) ([]ddb.HookConfig, error) {
	return nil, nil
}
func (s *stubAdminDDB) GetWebhooks(_ context.Context, _ tenant.RepoKey) ([]ddb.WebhookConfig, error) {
	return nil, nil
}
func (s *stubAdminDDB) PutWebhooks(_ context.Context, _ tenant.RepoKey, _ []ddb.WebhookConfig) error {
	return nil
}
func (s *stubAdminDDB) PutRulesetPolicy(_ context.Context, ptr ddb.RulesetPolicyPointer) error {
	if s.pointers == nil {
		s.pointers = make(map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer)
	}
	s.pointers[ddb.RulesetPolicyScope{
		TenantID:  ptr.TenantID,
		ScopeType: ptr.ScopeType,
		ScopeID:   ptr.ScopeID,
	}] = ptr
	return nil
}

type stubAdminS3 struct {
	docs map[string][]byte
}

func (s *stubAdminS3) PutWasmHook(_ context.Context, _ string, _ []byte) error { return nil }
func (s *stubAdminS3) PutRulesetPolicy(_ context.Context, sha string, doc []byte) error {
	if s.docs == nil {
		s.docs = make(map[string][]byte)
	}
	s.docs[sha] = append([]byte(nil), doc...)
	return nil
}

type staticPolicyKeyProvider struct {
	kid string
	pub ed25519.PublicKey
}

func (p staticPolicyKeyProvider) ResolveKey(_ context.Context, kid string) (jwks.JWK, error) {
	if kid != p.kid {
		return jwks.JWK{}, ruleset.ErrUnknownKeyID
	}
	return jwks.JWK{Kid: p.kid, Alg: "EdDSA", PublicKey: p.pub}, nil
}

func TestBuildBenchmarkRootOrgPolicy_ValidatesAndCompilesAllThreeCategories(t *testing.T) {
	policy := BuildBenchmarkRootOrgPolicy("local", "org_root")
	if err := policy.Validate(); err != nil {
		t.Fatalf("PolicyData.Validate(): %v", err)
	}
	compiled, err := ruleset.CompilePolicy(policy)
	if err != nil {
		t.Fatalf("CompilePolicy(): %v", err)
	}
	if len(compiled.Rulesets) != 3 {
		t.Fatalf("compiled rulesets = %d, want 3 (push + branch + tag)", len(compiled.Rulesets))
	}

	seen := map[string]bool{}
	for _, rs := range policy.Rulesets {
		if rs.Enforcement != ruleset.EnforcementActive {
			t.Errorf("ruleset %s enforcement = %s, want active", rs.RulesetID, rs.Enforcement)
		}
		if rs.RepoTarget == nil || !rs.RepoTarget.MatchAll {
			t.Errorf("ruleset %s must target MatchAll=true for root-org ~ALL coverage", rs.RulesetID)
		}
		seen[rs.TargetCategory] = true
	}
	for _, cat := range []string{ruleset.CategoryPush, ruleset.CategoryBranch, ruleset.CategoryTag} {
		if !seen[cat] {
			t.Errorf("missing active %s ruleset in benchmark root-org policy", cat)
		}
	}
}

func TestSeedRulesetPolicy_PublishesSignedEnvelopeOverAdminHTTP(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	verifier, err := ruleset.NewEnvelopeVerifier(staticPolicyKeyProvider{kid: "loadgen-bench-1", pub: pub}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	ddbStore := &stubAdminDDB{}
	s3Store := &stubAdminS3{}
	adminSvc, err := admin.NewService(ddbStore, s3Store, nil, admin.WithPolicyVerifier(verifier))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}
	handler, err := admin.NewHTTPHandler(admin.HTTPHandlerConfig{
		Service:    adminSvc,
		AdminToken: "bench-admin-secret",
	})
	if err != nil {
		t.Fatalf("admin.NewHTTPHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	res, err := SeedRulesetPolicy(context.Background(), RulesetSeedConfig{
		AdminURL:     srv.URL,
		AdminToken:   "bench-admin-secret",
		TenantID:     "local",
		OrgID:        "org_root",
		SigningKeyID: "loadgen-bench-1",
		SigningKey:   priv,
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("SeedRulesetPolicy: %v", err)
	}
	if res.BundleSHA256 == "" || res.ScopeType != ruleset.ScopeTypeOrg || res.ScopeID != "org_root" {
		t.Fatalf("unexpected seed result: %+v", res)
	}
	ptr, ok := ddbStore.pointers[ddb.RulesetPolicyScope{
		TenantID:  "local",
		ScopeType: ruleset.ScopeTypeOrg,
		ScopeID:   "org_root",
	}]
	if !ok || ptr.BundleSHA256 != res.BundleSHA256 {
		t.Fatalf("DDB pointer not stored: ok=%v ptr=%+v", ok, ptr)
	}
	if _, ok := s3Store.docs[res.BundleSHA256]; !ok {
		t.Fatalf("S3 policy doc missing for sha %s", res.BundleSHA256)
	}

	// Wrong token fails closed.
	_, err = SeedRulesetPolicy(context.Background(), RulesetSeedConfig{
		AdminURL:     srv.URL,
		AdminToken:   "wrong-token",
		TenantID:     "local",
		OrgID:        "org_root",
		SigningKeyID: "loadgen-bench-1",
		SigningKey:   priv,
		HTTPClient:   srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error with wrong token, got %v", err)
	}
}

func TestParseFlags_SeedRulesetsRequiresAdminURLAndToken(t *testing.T) {
	_, err := ParseFlags([]string{"--seed-rulesets"}, nil)
	if err == nil {
		t.Fatal("expected validation error when --seed-rulesets set without --admin-url/--admin-token")
	}

	cfg, err := ParseFlags([]string{
		"--devs=0", "--agents=10", "--duration=5m",
		"--seed-rulesets",
		"--admin-url=http://127.0.0.1:8081",
		"--admin-token=secret",
		"--ruleset-org=org_bench",
	}, nil)
	if err != nil {
		t.Fatalf("ParseFlags valid seed-rulesets: %v", err)
	}
	if !cfg.SeedRulesets || cfg.RulesetOrgID != "org_bench" {
		t.Fatalf("cfg = %+v", cfg)
	}
}
