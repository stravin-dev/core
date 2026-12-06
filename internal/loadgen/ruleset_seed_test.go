package loadgen

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func encodePKCS8PEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestParseEd25519PrivateKey_PEMBase64AndFile(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBytes := encodePKCS8PEM(t, priv)

	tmpDir := t.TempDir()
	pemFile := filepath.Join(tmpDir, "policy.pem")
	if err := os.WriteFile(pemFile, pemBytes, 0o600); err != nil {
		t.Fatalf("WriteFile pem: %v", err)
	}
	b64File := filepath.Join(tmpDir, "policy.b64")
	if err := os.WriteFile(b64File, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile b64: %v", err)
	}

	cases := []struct {
		name  string
		input string
	}{
		{"inline_pem", string(pemBytes)},
		{"file_pem", pemFile},
		{"inline_base64_seed", base64.StdEncoding.EncodeToString(priv.Seed())},
		{"inline_raw_url_base64_seed", base64.RawURLEncoding.EncodeToString(priv.Seed())},
		{"inline_base64_full_key", base64.StdEncoding.EncodeToString(priv)},
		{"file_base64_seed", b64File},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseEd25519PrivateKey(tc.input)
			if err != nil {
				t.Fatalf("ParseEd25519PrivateKey(%s): %v", tc.name, err)
			}
			if !got.Equal(priv) {
				t.Fatalf("parsed key mismatch for %s", tc.name)
			}
		})
	}

	// Non-Ed25519 PEM key rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	if _, err := ParseEd25519PrivateKey(string(encodePKCS8PEM(t, ecKey))); err == nil {
		t.Fatal("expected error for non-Ed25519 PEM key")
	}

	// Wrong length base64 rejected.
	if _, err := ParseEd25519PrivateKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error for short base64 key")
	}

	// Nonexistent file path rejected.
	if _, err := ParseEd25519PrivateKey(filepath.Join(tmpDir, "missing.pem")); err == nil {
		t.Fatal("expected error for missing key file")
	}
}

func TestParseFlags_RulesetSigningFlagsAndEnv(t *testing.T) {
	t.Setenv("STRAVIN_RULESET_SIGNING_KEY", "env-key-value")
	t.Setenv("STRAVIN_RULESET_SIGNING_KID", "env-kid-1")

	cfg, err := ParseFlags([]string{
		"--devs=0", "--agents=1",
		"--seed-rulesets",
		"--admin-url=http://127.0.0.1:8081",
		"--admin-token=secret",
	}, nil)
	if err != nil {
		t.Fatalf("ParseFlags env defaults: %v", err)
	}
	if cfg.RulesetSigningKey != "env-key-value" || cfg.RulesetSigningKID != "env-kid-1" {
		t.Fatalf("env defaults not loaded: key=%q kid=%q", cfg.RulesetSigningKey, cfg.RulesetSigningKID)
	}

	// CLI flags override env vars.
	cfg, err = ParseFlags([]string{
		"--devs=0", "--agents=1",
		"--seed-rulesets",
		"--admin-url=http://127.0.0.1:8081",
		"--admin-token=secret",
		"--ruleset-signing-key=flag-key-value",
		"--ruleset-signing-kid=flag-kid-2",
	}, nil)
	if err != nil {
		t.Fatalf("ParseFlags flag override: %v", err)
	}
	if cfg.RulesetSigningKey != "flag-key-value" || cfg.RulesetSigningKID != "flag-kid-2" {
		t.Fatalf("flag override failed: key=%q kid=%q", cfg.RulesetSigningKey, cfg.RulesetSigningKID)
	}
}

func TestSeedRulesetPolicyFromConfig_VerifiesAgainstLiveJWKS(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey wrong: %v", err)
	}

	const kid = "local-policy-key-1"
	jwksDoc, err := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": kid,
				"alg": "EdDSA",
				"use": "sig",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksDoc)
	}))
	defer jwksSrv.Close()

	keySet, err := jwks.NewJWKSKeySet(context.Background(), jwks.JWKSKeySetConfig{
		URL:        jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	defer func() { _ = keySet.Close() }()

	verifier, err := ruleset.NewEnvelopeVerifier(keySet, nil)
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
		AdminToken: "jwks-admin-secret",
	})
	if err != nil {
		t.Fatalf("admin.NewHTTPHandler: %v", err)
	}
	adminSrv := httptest.NewServer(handler)
	defer adminSrv.Close()

	pemPath := filepath.Join(t.TempDir(), "policy-signing.pem")
	if err := os.WriteFile(pemPath, encodePKCS8PEM(t, priv), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// 1. Valid PEM file + matching kid succeeds.
	cfg := DefaultConfig()
	cfg.AdminURL = adminSrv.URL
	cfg.AdminToken = "jwks-admin-secret"
	cfg.Tenant = "local"
	cfg.RulesetOrgID = "org_root"
	cfg.RulesetSigningKey = pemPath
	cfg.RulesetSigningKID = kid

	res, err := SeedRulesetPolicyFromConfig(context.Background(), cfg, adminSrv.Client())
	if err != nil {
		t.Fatalf("SeedRulesetPolicyFromConfig(valid PEM): %v", err)
	}
	if res.BundleSHA256 == "" || res.ScopeID != "org_root" {
		t.Fatalf("unexpected seed result: %+v", res)
	}

	// 2. Valid base64 seed + matching kid succeeds.
	cfg.RulesetSigningKey = base64.StdEncoding.EncodeToString(priv.Seed())
	if _, err := SeedRulesetPolicyFromConfig(context.Background(), cfg, adminSrv.Client()); err != nil {
		t.Fatalf("SeedRulesetPolicyFromConfig(valid base64): %v", err)
	}

	// 3. Wrong kid fails with 400 Bad Request.
	cfg.RulesetSigningKID = "unknown-kid"
	if _, err := SeedRulesetPolicyFromConfig(context.Background(), cfg, adminSrv.Client()); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected HTTP 400 for wrong kid, got %v", err)
	}

	// 4. Wrong signing key with valid kid fails with 400 Bad Request.
	cfg.RulesetSigningKID = kid
	cfg.RulesetSigningKey = base64.StdEncoding.EncodeToString(wrongPriv.Seed())
	if _, err := SeedRulesetPolicyFromConfig(context.Background(), cfg, adminSrv.Client()); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected HTTP 400 for wrong signing key, got %v", err)
	}

	// 5. Missing signing key (ephemeral key) fails with 400 Bad Request.
	cfg.RulesetSigningKey = ""
	cfg.RulesetSigningKID = ""
	if _, err := SeedRulesetPolicyFromConfig(context.Background(), cfg, adminSrv.Client()); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected HTTP 400 for ephemeral key against JWKS verifier, got %v", err)
	}
}
