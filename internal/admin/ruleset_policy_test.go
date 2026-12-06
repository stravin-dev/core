package admin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/edge"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type staticAdminKeys map[string]edge.JWK

func (s staticAdminKeys) ResolveKey(_ context.Context, kid string) (edge.JWK, error) {
	k, ok := s[kid]
	if !ok {
		return edge.JWK{}, edge.ErrKeyNotFound
	}
	return k, nil
}

type memAdminStores struct {
	hooks    map[tenant.RepoKey][]ddb.HookConfig
	policies map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer
	wasms    map[string][]byte
	docs     map[string][]byte
}

func newMemAdminStores() *memAdminStores {
	return &memAdminStores{
		hooks:    make(map[tenant.RepoKey][]ddb.HookConfig),
		policies: make(map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer),
		wasms:    make(map[string][]byte),
		docs:     make(map[string][]byte),
	}
}

func (m *memAdminStores) CreateMeta(_ context.Context, _ ddb.RepoMeta) error { return nil }
func (m *memAdminStores) GetRepoHooks(_ context.Context, repo tenant.RepoKey) ([]ddb.HookConfig, error) {
	return m.hooks[repo], nil
}
func (m *memAdminStores) PutRepoHooks(_ context.Context, repo tenant.RepoKey, hooks []ddb.HookConfig) error {
	m.hooks[repo] = hooks
	return nil
}
func (m *memAdminStores) GetWebhooks(_ context.Context, _ tenant.RepoKey) ([]ddb.WebhookConfig, error) {
	return nil, nil
}
func (m *memAdminStores) PutWebhooks(_ context.Context, _ tenant.RepoKey, _ []ddb.WebhookConfig) error {
	return nil
}
func (m *memAdminStores) PutRulesetPolicy(_ context.Context, ptr ddb.RulesetPolicyPointer) error {
	sc := ddb.RulesetPolicyScope{TenantID: ptr.TenantID, ScopeType: ptr.ScopeType, ScopeID: ptr.ScopeID}
	m.policies[sc] = ptr
	return nil
}

type memAdminS3 struct {
	m *memAdminStores
}

func (s memAdminS3) PutWasmHook(_ context.Context, wasmSHA256 string, wasmBytes []byte) error {
	s.m.wasms[wasmSHA256] = wasmBytes
	return nil
}
func (s memAdminS3) PutRulesetPolicy(_ context.Context, bundleSHA256 string, policyDoc []byte) error {
	s.m.docs[bundleSHA256] = policyDoc
	return nil
}

func newTestAdminService(t *testing.T) (*Service, *memAdminStores, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := ruleset.NewEnvelopeVerifier(staticAdminKeys{
		"gate-admin-1": {Kid: "gate-admin-1", Alg: "EdDSA", PublicKey: pub},
	}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	stores := newMemAdminStores()
	svc, err := NewService(stores, memAdminS3{m: stores}, nil, WithPolicyVerifier(verifier))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, stores, priv
}

func TestService_ConfigureRulesetPolicyRepoAndOrgScopes(t *testing.T) {
	svc, stores, priv := newTestAdminService(t)

	orgPolicy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-org",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
				Rules:          []ruleset.Rule{{RuleID: "r-del", Type: ruleset.RuleDeletion}},
			},
		},
	}
	rawOrg, shaOrg, err := ruleset.SignPolicyEnvelopeEd25519(orgPolicy, "gate-admin-1", priv)
	if err != nil {
		t.Fatalf("sign org policy: %v", err)
	}

	res, err := svc.ConfigureRulesetPolicy(context.Background(), ConfigureRulesetPolicyInput{
		TenantID:       "acme",
		ScopeType:      ruleset.ScopeTypeOrg,
		ScopeID:        "org_root",
		PolicyEnvelope: rawOrg,
	})
	if err != nil {
		t.Fatalf("ConfigureRulesetPolicy(org): %v", err)
	}
	if res.BundleSHA256 != shaOrg || res.FailMode != string(ddb.FailModeClosed) || res.S3Key != "policies/"+shaOrg+".json" {
		t.Fatalf("unexpected result: %+v", res)
	}
	orgScope := ddb.RulesetPolicyScope{TenantID: "acme", ScopeType: ddb.RulesetScopeOrg, ScopeID: "org_root"}
	if stores.policies[orgScope].BundleSHA256 != shaOrg {
		t.Fatalf("DDB org pointer not persisted: %+v", stores.policies[orgScope])
	}
	if len(stores.docs[shaOrg]) == 0 {
		t.Fatal("S3 policy document not persisted")
	}

	// FailModeOpen must be rejected fail-closed.
	if _, err := svc.ConfigureRulesetPolicy(context.Background(), ConfigureRulesetPolicyInput{
		TenantID:       "acme",
		ScopeType:      ruleset.ScopeTypeOrg,
		ScopeID:        "org_root",
		FailMode:       ddb.FailModeOpen,
		PolicyEnvelope: rawOrg,
	}); err == nil {
		t.Fatal("expected FailModeOpen to be rejected")
	}

	// Cross-tenant submission must be rejected.
	if _, err := svc.ConfigureRulesetPolicy(context.Background(), ConfigureRulesetPolicyInput{
		TenantID:       "evil-tenant",
		ScopeType:      ruleset.ScopeTypeOrg,
		ScopeID:        "org_root",
		PolicyEnvelope: rawOrg,
	}); err == nil {
		t.Fatal("expected cross-tenant envelope to be rejected")
	}
}

func TestHTTPAdminHandler_AuthAndEndpoints(t *testing.T) {
	svc, _, priv := newTestAdminService(t)
	handler, err := NewHTTPHandler(HTTPHandlerConfig{
		Service:    svc,
		AdminToken: "secret-admin-token",
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	repoPolicy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets:      []ruleset.Ruleset{},
	}
	rawEnv, sha, err := ruleset.SignPolicyEnvelopeEd25519(repoPolicy, "gate-admin-1", priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	bodyBytes, _ := json.Marshal(map[string]any{
		"tenant_id":       "acme",
		"scope_type":      "repo",
		"scope_id":        "core",
		"fail_mode":       "closed",
		"policy_envelope": json.RawMessage(rawEnv),
	})

	// Unauthenticated request rejected with 401.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/v1/admin/ruleset-policy", bytes.NewReader(bodyBytes))
	recUnauth := httptest.NewRecorder()
	handler.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", recUnauth.Code)
	}

	// Authenticated ConfigureRulesetPolicy succeeds.
	reqAuth := httptest.NewRequest(http.MethodPost, "/v1/admin/ruleset-policy", bytes.NewReader(bodyBytes))
	reqAuth.Header.Set("Authorization", "Bearer secret-admin-token")
	recAuth := httptest.NewRecorder()
	handler.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Fatalf("authenticated status = %d, want 200; body=%s", recAuth.Code, recAuth.Body.String())
	}
	var gotRes ConfigureRulesetPolicyResult
	if err := json.Unmarshal(recAuth.Body.Bytes(), &gotRes); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if gotRes.BundleSHA256 != sha {
		t.Fatalf("BundleSHA256 = %q, want %q", gotRes.BundleSHA256, sha)
	}

	// Authenticated ConfigureWasmHook alongside ConfigureRulesetPolicy succeeds.
	wasmBody, _ := json.Marshal(map[string]any{
		"tenant_id": "acme",
		"repo_id":   "core",
		"hook_id":   "custom-hook",
		"wasm_b64":  base64.StdEncoding.EncodeToString([]byte("\x00asm\x01\x00\x00\x00")),
	})
	reqWasm := httptest.NewRequest(http.MethodPost, "/v1/admin/wasm-hook", bytes.NewReader(wasmBody))
	reqWasm.Header.Set("Authorization", "Bearer secret-admin-token")
	recWasm := httptest.NewRecorder()
	handler.ServeHTTP(recWasm, reqWasm)
	if recWasm.Code != http.StatusOK {
		t.Fatalf("wasm hook status = %d, want 200; body=%s", recWasm.Code, recWasm.Body.String())
	}
}

func TestGRPCAdminServer_AuthAndConfigureRulesetPolicy(t *testing.T) {
	svc, _, priv := newTestAdminService(t)
	grpcHandler, err := NewGRPCServer(svc)
	if err != nil {
		t.Fatalf("NewGRPCServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := grpc.NewServer()
	rpc.RegisterAdminServer(srv, grpcHandler, "grpc-admin-secret")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "core",
	}
	rawEnv, sha, err := ruleset.SignPolicyEnvelopeEd25519(policy, "gate-admin-1", priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Wrong token rejected with Unauthenticated.
	badClient := rpc.NewAdminClient(conn, "wrong-token")
	if _, err := badClient.ConfigureRulesetPolicy(context.Background(), &rpc.ConfigureRulesetPolicyRequest{
		TenantID:       "acme",
		ScopeType:      "repo",
		ScopeID:        "core",
		PolicyEnvelope: rawEnv,
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad token error = %v, want Unauthenticated", err)
	}

	// Valid token succeeds for ConfigureRulesetPolicy and ConfigureWasmHook.
	goodClient := rpc.NewAdminClient(conn, "grpc-admin-secret")
	resp, err := goodClient.ConfigureRulesetPolicy(context.Background(), &rpc.ConfigureRulesetPolicyRequest{
		TenantID:       "acme",
		ScopeType:      "repo",
		ScopeID:        "core",
		FailMode:       "closed",
		PolicyEnvelope: rawEnv,
	})
	if err != nil {
		t.Fatalf("ConfigureRulesetPolicy: %v", err)
	}
	if resp.BundleSHA256 != sha || resp.FailMode != "closed" {
		t.Fatalf("unexpected gRPC response: %+v", resp)
	}

	wasmResp, err := goodClient.ConfigureWasmHook(context.Background(), &rpc.ConfigureWasmHookRequest{
		TenantID:  "acme",
		RepoID:    "core",
		HookID:    "custom-wasm",
		WasmBytes: []byte("\x00asm\x01\x00\x00\x00"),
	})
	if err != nil {
		t.Fatalf("ConfigureWasmHook: %v", err)
	}
	if wasmResp.HookID != "custom-wasm" {
		t.Fatalf("unexpected wasm gRPC response: %+v", wasmResp)
	}
}
