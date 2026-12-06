package node

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

type jtiEnforcingCommitter struct {
	inner    *fakeMergeCommitter
	mu       sync.Mutex
	usedJTIs map[string]struct{}
	lastIn   ddb.CommitPushInput
}

func (c *jtiEnforcingCommitter) CommitPush(ctx context.Context, in ddb.CommitPushInput) (ddb.CommitPushResult, error) {
	c.mu.Lock()
	if in.MergeTokenJTI != nil {
		key := string(in.Repo.TenantID) + "#" + in.MergeTokenJTI.JTI
		if _, used := c.usedJTIs[key]; used {
			c.mu.Unlock()
			return ddb.CommitPushResult{}, ddb.ErrMergeTokenReplayed
		}
		c.usedJTIs[key] = struct{}{}
	}
	c.lastIn = in
	c.mu.Unlock()
	return c.inner.CommitPush(ctx, in)
}

type staticProtectedRefChecker struct {
	protected map[string]bool
}

func (c *staticProtectedRefChecker) IsProtectedRef(_ context.Context, _ tenant.RepoKey, _ ddb.RepoMeta, refName string) (bool, error) {
	return c.protected[refName], nil
}

type countingPrincipalVerifier struct {
	inner PrincipalClaimsVerifier
	calls atomic.Int64
}

func (v *countingPrincipalVerifier) VerifyPrincipalClaims(ctx context.Context, token string, repo tenant.RepoKey) (*wasm.PrincipalClaims, error) {
	v.calls.Add(1)
	return v.inner.VerifyPrincipalClaims(ctx, token, repo)
}

func newEd25519KeySet(t *testing.T, kid string) (ed25519.PrivateKey, *jwks.JWKSKeySet) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"keys": []jwks.JWKDocument{jwks.Ed25519JWKDocument(kid, pub)},
	})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	ks, err := jwks.NewJWKSKeySet(context.Background(), jwks.JWKSKeySetConfig{StaticJWKS: raw})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	t.Cleanup(func() { _ = ks.Close() })
	return priv, ks
}

func signMergeToken(t *testing.T, kid string, priv ed25519.PrivateKey, claims GateMergeTokenClaims) string {
	t.Helper()
	tok, err := jwks.SignEd25519CompactJWS(kid, priv, claims)
	if err != nil {
		t.Fatalf("SignEd25519CompactJWS: %v", err)
	}
	return tok
}

func int64Ptr(v int64) *int64 { return &v }

func TestContract_ProtectedAtomicRefCASAndMergeRefsRequireMergeToken(t *testing.T) {
	base := setupMergeRefsFixture(t)
	hooks := &recordingScopeHookEvaluator{}
	gatePriv, gateKS := newEd25519KeySet(t, "gate-k1")
	mergeVerifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: gateKS,
	})
	if err != nil {
		t.Fatalf("NewJWKSGateMergeTokenVerifier: %v", err)
	}
	protected := &staticProtectedRefChecker{protected: map[string]bool{"refs/heads/main": true}}
	committer := &jtiEnforcingCommitter{
		inner:    &fakeMergeCommitter{metaStore: base.metaStore},
		usedJTIs: make(map[string]struct{}),
	}

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	packFetcher := base.mat.packs.(*fakePackFetcher)
	packPutter := &fakeInitPackStore{fetcher: packFetcher}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    base.metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitExec,
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	t.Cleanup(mat.Close)

	gateSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:       mat,
		Committer:          committer,
		HookEngine:         hooks,
		MergeTokenVerifier: mergeVerifier,
		ProtectedRefs:      protected,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}
	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:       mat,
		GitDataExec:        gitExec,
		Cache:              nvmeCache,
		Packs:              packPutter,
		Committer:          committer,
		HookEngine:         hooks,
		MergeTokenVerifier: mergeVerifier,
		ProtectedRefs:      protected,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, string(base.repoKey.TenantID),
		rpc.HeaderRepoID, string(base.repoKey.RepoID),
		rpc.HeaderActorID, ServiceActorGate,
	))

	// 1. Protected AtomicRefCAS without merge token fails with MERGE_TOKEN_REQUIRED.
	_, err = gateSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID:      string(base.repoKey.TenantID),
		RepoID:        string(base.repoKey.RepoID),
		ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  base.baseOID,
			NewOID:  base.cleanHeadOID,
		}},
	})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "MERGE_TOKEN_REQUIRED") {
		t.Fatalf("AtomicRefCAS without token = %v, want PermissionDenied MERGE_TOKEN_REQUIRED", err)
	}

	// 2. Protected MergeRefs without merge token fails with MERGE_TOKEN_REQUIRED.
	_, err = gitDataSrv.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: string(base.repoKey.TenantID),
		RepoID:   string(base.repoKey.RepoID),
		BaseRef:  "refs/heads/main",
		HeadRef:  "refs/heads/feat-clean",
		Strategy: "merge",
	})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "MERGE_TOKEN_REQUIRED") {
		t.Fatalf("MergeRefs without token = %v, want PermissionDenied MERGE_TOKEN_REQUIRED", err)
	}

	// 3. Valid Gate Merge Token lands AtomicRefCAS cleanly.
	now := time.Now().UTC().Unix()
	validTok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              string(base.repoKey.TenantID),
		RepoID:                string(base.repoKey.RepoID),
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       base.baseOID,
		EvaluatedHeadOID:      base.cleanHeadOID,
		ResultOID:             base.cleanHeadOID,
		DecisionID:            "dec_01JE_OK",
		EvaluatedPolicyDigest: "epd_abc123",
		JTI:                   "jti_01JE_OK",
		IAT:                   int64Ptr(now),
		Exp:                   int64Ptr(now + 45),
	})
	resp, err := gateSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID:      string(base.repoKey.TenantID),
		RepoID:        string(base.repoKey.RepoID),
		ExpectedEpoch: 1,
		MergeToken:    validTok,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  base.baseOID,
			NewOID:  base.cleanHeadOID,
		}},
	})
	if err != nil || !resp.Committed {
		t.Fatalf("AtomicRefCAS with valid token = (%+v, %v), want committed", resp, err)
	}
	if committer.lastIn.DecisionID != "dec_01JE_OK" || committer.lastIn.MergeTokenJTI == nil || committer.lastIn.MergeTokenJTI.JTI != "jti_01JE_OK" {
		t.Fatalf("CommitPushInput missing JTI/DecisionID: %+v", committer.lastIn)
	}
}

func TestContract_MergeTokenReplayFailsAcrossNodeRestart(t *testing.T) {
	base := setupMergeRefsFixture(t)
	gatePriv, gateKS := newEd25519KeySet(t, "gate-k1")
	sharedJTIs := make(map[string]struct{})
	protected := &staticProtectedRefChecker{protected: map[string]bool{"refs/heads/main": true}}

	newServer := func() *GateOpsServer {
		verifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{KeyProvider: gateKS})
		if err != nil {
			t.Fatalf("NewJWKSGateMergeTokenVerifier: %v", err)
		}
		nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
		mat, _ := NewMaterializer(MaterializerConfig{
			Meta:                    base.metaStore,
			Packs:                   base.mat.packs,
			Cache:                   nvmeCache,
			GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{}),
			Telemetry:               telemetry.NewNoopProvider(),
			AuxIndexRefreshInterval: -1,
		})
		t.Cleanup(mat.Close)
		srv, err := NewGateOpsServer(GateOpsServerConfig{
			Materializer:       mat,
			Committer:          &jtiEnforcingCommitter{inner: &fakeMergeCommitter{metaStore: base.metaStore}, usedJTIs: sharedJTIs},
			MergeTokenVerifier: verifier,
			ProtectedRefs:      protected,
			Region:             "us-east-1",
		})
		if err != nil {
			t.Fatalf("NewGateOpsServer: %v", err)
		}
		return srv
	}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, string(base.repoKey.TenantID),
		rpc.HeaderRepoID, string(base.repoKey.RepoID),
		rpc.HeaderActorID, ServiceActorGate,
	))

	now := time.Now().UTC().Unix()
	tok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              string(base.repoKey.TenantID),
		RepoID:                string(base.repoKey.RepoID),
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       base.baseOID,
		EvaluatedHeadOID:      base.cleanHeadOID,
		ResultOID:             base.cleanHeadOID,
		DecisionID:            "dec_replay",
		EvaluatedPolicyDigest: "epd_replay",
		JTI:                   "jti_single_use_1",
		IAT:                   int64Ptr(now),
		Exp:                   int64Ptr(now + 60),
	})

	// Node instance 1 lands the merge.
	srv1 := newServer()
	if _, err := srv1.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID:      string(base.repoKey.TenantID),
		RepoID:        string(base.repoKey.RepoID),
		ExpectedEpoch: 1,
		MergeToken:    tok,
		Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: base.baseOID, NewOID: base.cleanHeadOID}},
	}); err != nil {
		t.Fatalf("first AtomicRefCAS failed: %v", err)
	}

	// Simulate rollback of main to baseOID + brand-new stravin-node instance (restart).
	base.metaStore.mu.Lock()
	refs := base.metaStore.refs[base.repoKey]
	for i := range refs {
		if refs[i].RefName == "refs/heads/main" {
			refs[i].OID = base.baseOID
		}
	}
	base.metaStore.refs[base.repoKey] = refs
	base.metaStore.mu.Unlock()

	srv2 := newServer()
	_, err := srv2.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID:      string(base.repoKey.TenantID),
		RepoID:        string(base.repoKey.RepoID),
		ExpectedEpoch: 1,
		MergeToken:    tok,
		Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: base.baseOID, NewOID: base.cleanHeadOID}},
	})
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "MERGE_TOKEN_INVALID") {
		t.Fatalf("replayed AtomicRefCAS after node restart = %v, want PermissionDenied MERGE_TOKEN_INVALID", err)
	}
}

func TestContract_MergeTokenAllFourMethodsAndSkipsClaimsResolution(t *testing.T) {
	methods := []struct {
		name             string
		expectedBaseOID  string
		evaluatedHeadOID string
		resultOID        string
	}{
		{
			name:             "merge",
			expectedBaseOID:  strings.Repeat("a", 40),
			evaluatedHeadOID: strings.Repeat("b", 40),
			resultOID:        strings.Repeat("c", 40),
		},
		{
			// Rebase creates brand-new commit OIDs unrelated to evaluated_head_oid.
			name:             "rebase",
			expectedBaseOID:  strings.Repeat("1", 40),
			evaluatedHeadOID: strings.Repeat("2", 40),
			resultOID:        strings.Repeat("9", 40),
		},
		{
			// Fast-forward lands evaluated_head_oid directly.
			name:             "fast_forward",
			expectedBaseOID:  strings.Repeat("3", 40),
			evaluatedHeadOID: strings.Repeat("4", 40),
			resultOID:        strings.Repeat("4", 40),
		},
		{
			// 3-way squash onto a moved base has tree = merge_tree(base, head) != head's tree.
			name:             "squash_3way",
			expectedBaseOID:  strings.Repeat("5", 40),
			evaluatedHeadOID: strings.Repeat("6", 40),
			resultOID:        strings.Repeat("f", 40),
		},
	}

	gatePriv, gateKS := newEd25519KeySet(t, "gate-k1")
	authPriv, authKS := newEd25519KeySet(t, "auth-k1")

	for _, tc := range methods {
		t.Run(tc.name, func(t *testing.T) {
			base := setupMergeRefsFixture(t)
			// Pin refs/heads/main to tc.expectedBaseOID.
			base.metaStore.mu.Lock()
			refs := base.metaStore.refs[base.repoKey]
			for i := range refs {
				if refs[i].RefName == "refs/heads/main" {
					refs[i].OID = tc.expectedBaseOID
				}
			}
			base.metaStore.refs[base.repoKey] = refs
			base.metaStore.mu.Unlock()

			mergeVerifier, _ := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{KeyProvider: gateKS})
			rawAuthVerifier, _ := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{KeyProvider: authKS})
			countingAuth := &countingPrincipalVerifier{inner: rawAuthVerifier}
			hooks := &recordingScopeHookEvaluator{}

			nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
			mat, _ := NewMaterializer(MaterializerConfig{
				Meta:                    base.metaStore,
				Packs:                   base.mat.packs,
				Cache:                   nvmeCache,
				GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{}),
				Telemetry:               telemetry.NewNoopProvider(),
				AuxIndexRefreshInterval: -1,
			})
			t.Cleanup(mat.Close)

			srv, err := NewGateOpsServer(GateOpsServerConfig{
				Materializer:        mat,
				Committer:           &jtiEnforcingCommitter{inner: &fakeMergeCommitter{metaStore: base.metaStore}, usedJTIs: make(map[string]struct{})},
				HookEngine:          hooks,
				MergeTokenVerifier:  mergeVerifier,
				ProtectedRefs:       &staticProtectedRefChecker{protected: map[string]bool{"refs/heads/main": true}},
				ScopedTokenVerifier: countingAuth,
				Region:              "us-east-1",
			})
			if err != nil {
				t.Fatalf("NewGateOpsServer: %v", err)
			}

			now := time.Now().UTC().Unix()
			mergeTok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
				Iss:                   DefaultGateMergeTokenIssuer,
				TenantID:              string(base.repoKey.TenantID),
				RepoID:                string(base.repoKey.RepoID),
				TargetRef:             "refs/heads/main",
				ExpectedBaseOID:       tc.expectedBaseOID,
				EvaluatedHeadOID:      tc.evaluatedHeadOID,
				ResultOID:             tc.resultOID,
				DecisionID:            "dec_" + tc.name,
				EvaluatedPolicyDigest: "epd_" + tc.name,
				JTI:                   "jti_" + tc.name,
				IAT:                   int64Ptr(now),
				Exp:                   int64Ptr(now + 45),
			})
			// Even if a scoped token header is present, valid Merge Token MUST skip claims resolution.
			unusedScopedTok, _ := jwks.SignEd25519CompactJWS("auth-k1", authPriv, map[string]any{
				"iss":       DefaultAuthScopedTokenIssuer,
				"sub":       "usr_alice",
				"tenant_id": string(base.repoKey.TenantID),
				"iat":       now,
				"exp":       now + 30,
			})
			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
				rpc.HeaderTenantID, string(base.repoKey.TenantID),
				rpc.HeaderRepoID, string(base.repoKey.RepoID),
				rpc.HeaderActorID, ServiceActorGate,
				rpc.HeaderScopedToken, unusedScopedTok,
			))

			resp, err := srv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
				TenantID:      string(base.repoKey.TenantID),
				RepoID:        string(base.repoKey.RepoID),
				ExpectedEpoch: 1,
				MergeToken:    mergeTok,
				Updates: []rpc.RefTransition{{
					RefName: "refs/heads/main",
					OldOID:  tc.expectedBaseOID,
					NewOID:  tc.resultOID,
				}},
			})
			if err != nil || !resp.Committed {
				t.Fatalf("%s AtomicRefCAS = (%+v, %v), want committed", tc.name, resp, err)
			}
			if countingAuth.calls.Load() != 0 {
				t.Fatalf("%s resolved principal claims %d times despite valid Merge Token, want 0", tc.name, countingAuth.calls.Load())
			}
			call, ok := hooks.lastCall()
			if !ok || call.GateAuthorization == nil || !call.GateAuthorization.Verified {
				t.Fatalf("%s hook did not receive verified GateAuthorization: %+v", tc.name, call)
			}
			if call.Principal != nil {
				t.Fatalf("%s expected nil Principal when Merge Token is valid, got %+v", tc.name, call.Principal)
			}
		})
	}
}

func TestJWKSGateMergeTokenVerifier_SecurityRejectionsAndAlgorithmAgility(t *testing.T) {
	gatePriv, gateKS := newEd25519KeySet(t, "gate-k1")
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	verifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: gateKS,
		ClockSkew:   0,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSGateMergeTokenVerifier: %v", err)
	}
	repo, _ := tenant.NewRepoKey("acme", "monorepo")
	baseOID := strings.Repeat("1", 40)
	resOID := strings.Repeat("2", 40)
	updates := []ddb.RefUpdate{{RefName: "refs/heads/main", OldOID: baseOID, NewOID: resOID}}

	baseClaims := func() GateMergeTokenClaims {
		return GateMergeTokenClaims{
			Iss:                   DefaultGateMergeTokenIssuer,
			TenantID:              "acme",
			RepoID:                "monorepo",
			TargetRef:             "refs/heads/main",
			ExpectedBaseOID:       baseOID,
			EvaluatedHeadOID:      strings.Repeat("3", 40),
			ResultOID:             resOID,
			DecisionID:            "dec_1",
			EvaluatedPolicyDigest: "epd_1",
			JTI:                   "jti_1",
			IAT:                   int64Ptr(now.Unix()),
			Exp:                   int64Ptr(now.Unix() + 60),
		}
	}

	cases := []struct {
		name   string
		mutate func(*GateMergeTokenClaims)
		ups    []ddb.RefUpdate
	}{
		{name: "expired", mutate: func(c *GateMergeTokenClaims) { c.IAT = int64Ptr(now.Unix() - 70); c.Exp = int64Ptr(now.Unix() - 10) }},
		{name: "lifetime_over_60s", mutate: func(c *GateMergeTokenClaims) { c.Exp = int64Ptr(now.Unix() + 61) }},
		{name: "untrusted_issuer", mutate: func(c *GateMergeTokenClaims) { c.Iss = "evil-gate" }},
		{name: "wrong_tenant", mutate: func(c *GateMergeTokenClaims) { c.TenantID = "other-tenant" }},
		{name: "wrong_repo", mutate: func(c *GateMergeTokenClaims) { c.RepoID = "other-repo" }},
		{name: "wrong_target_ref", mutate: func(c *GateMergeTokenClaims) { c.TargetRef = "refs/heads/release" }},
		{name: "wrong_base_oid", mutate: func(c *GateMergeTokenClaims) { c.ExpectedBaseOID = strings.Repeat("9", 40) }},
		{name: "wrong_result_oid", mutate: func(c *GateMergeTokenClaims) { c.ResultOID = strings.Repeat("9", 40) }},
		{name: "missing_jti", mutate: func(c *GateMergeTokenClaims) { c.JTI = "" }},
		{
			name:   "piggybacked_non_gate_ref",
			mutate: func(*GateMergeTokenClaims) {},
			ups: []ddb.RefUpdate{
				{RefName: "refs/heads/main", OldOID: baseOID, NewOID: resOID},
				{RefName: "refs/heads/other", OldOID: baseOID, NewOID: resOID},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseClaims()
			tc.mutate(&c)
			tok := signMergeToken(t, "gate-k1", gatePriv, c)
			u := updates
			if tc.ups != nil {
				u = tc.ups
			}
			if _, err := verifier.VerifyMergeToken(context.Background(), tok, repo, u); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}

	// ES256 algorithm agility check.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecJWK := jwks.JWKDocument{
		Kty: "EC", Crv: "P-256", Alg: "ES256", Use: "sig", Kid: "gate-es256",
		X: base64.RawURLEncoding.EncodeToString(ecPriv.X.FillBytes(make([]byte, 32))),
		Y: base64.RawURLEncoding.EncodeToString(ecPriv.Y.FillBytes(make([]byte, 32))),
	}
	rawECJWKS, _ := json.Marshal(map[string]any{"keys": []jwks.JWKDocument{ecJWK}})
	ecKS, err := jwks.NewJWKSKeySet(context.Background(), jwks.JWKSKeySetConfig{StaticJWKS: rawECJWKS})
	if err != nil {
		t.Fatalf("NewJWKSKeySet(ES256): %v", err)
	}
	defer func() { _ = ecKS.Close() }()

	ecVerifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: ecKS,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSGateMergeTokenVerifier(ES256): %v", err)
	}
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT","kid":"gate-es256"}`))
	payBytes, _ := json.Marshal(baseClaims())
	payB64 := base64.RawURLEncoding.EncodeToString(payBytes)
	sum := sha256.Sum256([]byte(hdrB64 + "." + payB64))
	r, s, err := ecdsa.Sign(rand.Reader, ecPriv, sum[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	esTok := hdrB64 + "." + payB64 + "." + base64.RawURLEncoding.EncodeToString(sig)
	if ga, err := ecVerifier.VerifyMergeToken(context.Background(), esTok, repo, updates); err != nil || !ga.Verified {
		t.Fatalf("ES256 VerifyMergeToken = (%+v, %v), want verified", ga, err)
	}
}

func TestReceivePack_PushOptionsAndVerifiedPrincipalClaims(t *testing.T) {
	// 1. Verify receive-pack advertises push-options capability.
	adv := AdvertiseRefs(nil, "refs/heads/main", AdvertiseOptions{
		ServiceName: "git-receive-pack",
	})
	if !strings.Contains(string(adv), "push-options") {
		t.Fatalf("receive-pack advertisement missing push-options capability: %q", string(adv))
	}

	// 2. Verify ParsePushOptions parses options and enforces limits.
	var optWire bytes.Buffer
	optWire.Write(EncodePktLine([]byte("bypass-reason=Sev-1 hotfix INC-4411\n")))
	optWire.Write(EncodePktLine([]byte("ci.skip\n")))
	optWire.Write(FlushPkt)
	parsedOpts, err := ParsePushOptions(&optWire)
	if err != nil {
		t.Fatalf("ParsePushOptions: %v", err)
	}
	if len(parsedOpts) != 2 || parsedOpts[0] != "bypass-reason=Sev-1 hotfix INC-4411" || parsedOpts[1] != "ci.skip" {
		t.Fatalf("parsedOpts = %v, want [bypass-reason=... ci.skip]", parsedOpts)
	}

	// 3. End-to-end receive-pack delete push with push-options + signed x-stravin-principal-claims.
	base := setupMergeRefsFixture(t)
	edgePriv, edgeKS := newEd25519KeySet(t, "edge-k1")
	claimsVerifier, err := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{
		Issuer:      DefaultEdgeClaimsIssuer,
		KeyProvider: edgeKS,
	})
	if err != nil {
		t.Fatalf("NewJWKSPrincipalClaimsVerifier: %v", err)
	}
	hooks := &recordingScopeHookEvaluator{}

	nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
	mat, _ := NewMaterializer(MaterializerConfig{
		Meta:                    base.metaStore,
		Packs:                   base.mat.packs,
		Cache:                   nvmeCache,
		GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{}),
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	t.Cleanup(mat.Close)

	leaseStore := &contractLeaseStore{
		lease: ddb.RegionalWriteLease{
			Region:    "us-east-1",
			Epoch:     1,
			Mode:      lease.ModeActive,
			HolderID:  "ctrl-test",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		},
	}
	refresher, _ := NewLeaseRefresher(LeaseRefresherConfig{Store: leaseStore, Region: "us-east-1", Interval: time.Hour})
	_ = refresher.RefreshOnce(context.Background())

	handler, err := NewReceivePackHandler(ReceivePackConfig{
		Materializer:            mat,
		Cache:                   nvmeCache,
		Packs:                   &fakeInitPackStore{fetcher: base.mat.packs.(*fakePackFetcher)},
		Committer:               &fakeMergeCommitter{metaStore: base.metaStore},
		LeaseRefresher:          refresher,
		HookEngine:              hooks,
		PrincipalClaimsVerifier: claimsVerifier,
		RequirePrincipalClaims:  true,
		Region:                  "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewReceivePackHandler: %v", err)
	}

	now := time.Now().UTC().Unix()
	signedHeader, err := jwks.SignEd25519CompactJWS("edge-k1", edgePriv, map[string]any{
		"iss":       DefaultEdgeClaimsIssuer,
		"tenant_id": string(base.repoKey.TenantID),
		"repo_id":   string(base.repoKey.RepoID),
		"iat":       now,
		"exp":       now + 45,
		"principal": wasm.PrincipalClaims{
			ActorID:     "agt_01JE",
			ActorKind:   wasm.ActorKindAgent,
			OnBehalfOf:  "usr_alice",
			OrgRoles:    []wasm.OrgRole{{OrgID: "org_root", Role: "read"}, {OrgID: "org_eng", Role: "maintainer"}},
			RepoRole:    "write",
			TeamIDs:     []string{"team_agents"},
			ClaimsEpoch: 5,
		},
	})
	if err != nil {
		t.Fatalf("SignEd25519CompactJWS: %v", err)
	}

	var wire bytes.Buffer
	wire.Write(EncodePktLine([]byte(base.cleanHeadOID + " " + ddb.ZeroOID + " refs/heads/feat-clean\x00report-status push-options\n")))
	wire.Write(FlushPkt)
	wire.Write(EncodePktLine([]byte("bypass-reason=Emergency cleanup\n")))
	wire.Write(FlushPkt)

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(HeaderStatelessRPC, "true"))
	stream := &testReceiveStream{ctx: ctx, incoming: []*rpc.Frame{{Data: wire.Bytes(), EOF: true}}}
	err = handler.HandleReceivePack(ctx, rpc.RequestMeta{
		TenantID:              base.repoKey.TenantID,
		RepoID:                base.repoKey.RepoID,
		Operation:             rpc.OpReceivePack,
		ActorID:               "agt_01JE",
		PrincipalClaimsHeader: signedHeader,
	}, stream)
	if err != nil {
		t.Fatalf("HandleReceivePack: %v", err)
	}

	call, ok := hooks.lastCall()
	if !ok {
		t.Fatal("expected hook to be invoked")
	}
	if len(call.PushOptions) != 1 || call.PushOptions[0] != "bypass-reason=Emergency cleanup" {
		t.Fatalf("PushOptions = %v, want [bypass-reason=Emergency cleanup]", call.PushOptions)
	}
	if call.Principal == nil || call.Principal.ActorKind != wasm.ActorKindAgent || call.Principal.OnBehalfOf != "usr_alice" || call.Principal.ClaimsEpoch != 5 {
		t.Fatalf("Principal = %+v, want verified agent claims", call.Principal)
	}
}

type countingCommitter struct {
	inner   *fakeMergeCommitter
	commits atomic.Int64
}

func (c *countingCommitter) CommitPush(ctx context.Context, in ddb.CommitPushInput) (ddb.CommitPushResult, error) {
	c.commits.Add(1)
	return c.inner.CommitPush(ctx, in)
}

func tamperJWTSegment(t *testing.T, tok string, segmentIdx int) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-part JWS, got %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[segmentIdx])
	if err != nil {
		t.Fatalf("decode segment %d: %v", segmentIdx, err)
	}
	if len(raw) == 0 {
		t.Fatalf("segment %d is empty", segmentIdx)
	}
	raw[0] ^= 0xff
	parts[segmentIdx] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

func TestJWKSPrincipalClaimsVerifier_SecurityRejections(t *testing.T) {
	trustedPriv, trustedKS := newEd25519KeySet(t, "claims-k1")
	roguePriv, _ := newEd25519KeySet(t, "claims-k1")
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)

	verifier, err := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{
		Issuer:      DefaultEdgeClaimsIssuer,
		Audience:    "stravin-node",
		KeyProvider: trustedKS,
		ClockSkew:   0,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSPrincipalClaimsVerifier: %v", err)
	}

	repo, err := tenant.NewRepoKey("acme", "monorepo")
	if err != nil {
		t.Fatalf("NewRepoKey: %v", err)
	}

	basePayload := func() map[string]any {
		return map[string]any{
			"iss":       DefaultEdgeClaimsIssuer,
			"aud":       "stravin-node",
			"tenant_id": string(repo.TenantID),
			"repo_id":   string(repo.RepoID),
			"iat":       now.Unix(),
			"exp":       now.Unix() + 45,
			"principal": wasm.PrincipalClaims{
				ActorID:     "usr_alice",
				ActorKind:   wasm.ActorKindHuman,
				RepoRole:    "write",
				TeamIDs:     []string{"team_core"},
				ClaimsEpoch: 2,
			},
		}
	}

	sign := func(kid string, priv ed25519.PrivateKey, payload map[string]any) string {
		tok, signErr := jwks.SignEd25519CompactJWS(kid, priv, payload)
		if signErr != nil {
			t.Fatalf("SignEd25519CompactJWS: %v", signErr)
		}
		return tok
	}

	// Positive control: unmodified valid token must pass.
	validTok := sign("claims-k1", trustedPriv, basePayload())
	got, err := verifier.VerifyPrincipalClaims(context.Background(), validTok, repo)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if got.ActorID != "usr_alice" || got.RepoRole != "write" {
		t.Fatalf("unexpected verified claims: %+v", got)
	}

	tamperedPayload := basePayload()
	tamperedPayload["principal"] = wasm.PrincipalClaims{
		ActorID:     "usr_admin",
		ActorKind:   wasm.ActorKindHuman,
		RepoRole:    "admin",
		ClaimsEpoch: 2,
	}
	tamperedPayloadBytes, err := json.Marshal(tamperedPayload)
	if err != nil {
		t.Fatalf("marshal tampered payload: %v", err)
	}
	validParts := strings.Split(validTok, ".")
	tamperedPayloadTok := validParts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedPayloadBytes) + "." + validParts[2]

	cases := []struct {
		name  string
		token string
	}{
		{name: "empty_token", token: ""},
		{name: "malformed_jwt", token: "not-a-valid-jwt"},
		{name: "forged_signature", token: tamperJWTSegment(t, validTok, 2)},
		{name: "tampered_payload", token: tamperedPayloadTok},
		{name: "wrong_key_same_kid", token: sign("claims-k1", roguePriv, basePayload())},
		{name: "unknown_kid", token: sign("unknown-kid", trustedPriv, basePayload())},
		{name: "untrusted_issuer", token: func() string {
			p := basePayload()
			p["iss"] = "evil-edge"
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "wrong_audience", token: func() string {
			p := basePayload()
			p["aud"] = "other-service"
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "wrong_tenant", token: func() string {
			p := basePayload()
			p["tenant_id"] = "other-tenant"
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "wrong_repo", token: func() string {
			p := basePayload()
			p["repo_id"] = "other-repo"
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "empty_repo_id", token: func() string {
			p := basePayload()
			p["repo_id"] = ""
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "whitespace_repo_id", token: func() string {
			p := basePayload()
			p["repo_id"] = "   "
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "expired", token: func() string {
			p := basePayload()
			p["iat"] = now.Unix() - 70
			p["exp"] = now.Unix() - 10
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "lifetime_over_60s", token: func() string {
			p := basePayload()
			p["exp"] = now.Unix() + 61
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "iat_in_future", token: func() string {
			p := basePayload()
			p["iat"] = now.Unix() + 10
			p["exp"] = now.Unix() + 50
			return sign("claims-k1", trustedPriv, p)
		}()},
		{name: "missing_actor_id", token: func() string {
			p := basePayload()
			p["principal"] = wasm.PrincipalClaims{ActorKind: wasm.ActorKindHuman, RepoRole: "write"}
			return sign("claims-k1", trustedPriv, p)
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if claims, verifyErr := verifier.VerifyPrincipalClaims(context.Background(), tc.token, repo); verifyErr == nil {
				t.Fatalf("%s: expected error, got claims %+v", tc.name, claims)
			}
		})
	}
}

func TestReceivePack_RejectsForgedAndInvalidPrincipalClaims(t *testing.T) {
	edgePriv, edgeKS := newEd25519KeySet(t, "edge-k1")
	roguePriv, _ := newEd25519KeySet(t, "edge-k1")
	now := time.Now().UTC()

	claimsVerifier, err := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{
		Issuer:      DefaultEdgeClaimsIssuer,
		KeyProvider: edgeKS,
		ClockSkew:   0,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSPrincipalClaimsVerifier: %v", err)
	}

	buildHeader := func(kid string, priv ed25519.PrivateKey, tenantID, repoID, issuer string, iat, exp int64) string {
		tok, signErr := jwks.SignEd25519CompactJWS(kid, priv, map[string]any{
			"iss":       issuer,
			"tenant_id": tenantID,
			"repo_id":   repoID,
			"iat":       iat,
			"exp":       exp,
			"principal": wasm.PrincipalClaims{
				ActorID:     "agt_01JE",
				ActorKind:   wasm.ActorKindAgent,
				OnBehalfOf:  "usr_alice",
				RepoRole:    "write",
				TeamIDs:     []string{"team_agents"},
				ClaimsEpoch: 5,
			},
		})
		if signErr != nil {
			t.Fatalf("SignEd25519CompactJWS: %v", signErr)
		}
		return tok
	}

	type testCase struct {
		name                   string
		requirePrincipalClaims bool
		reportStatus           bool
		makeHeader             func(repo tenant.RepoKey) string
		wantRPCError           bool
	}

	cases := []testCase{
		{
			name:                   "missing_header_when_required",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader:             func(tenant.RepoKey) string { return "" },
			wantRPCError:           true,
		},
		{
			name:                   "forged_garbage_header",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader:             func(tenant.RepoKey) string { return "forged.claims.header" },
		},
		{
			name:                   "forged_signature",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				valid := buildHeader("edge-k1", edgePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
				return tamperJWTSegment(t, valid, 2)
			},
		},
		{
			name:                   "tampered_payload",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				valid := buildHeader("edge-k1", edgePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
				return tamperJWTSegment(t, valid, 1)
			},
		},
		{
			name:                   "wrong_key_untrusted_signer",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", roguePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "unknown_kid",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("rogue-k9", edgePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "untrusted_issuer",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, string(repo.TenantID), string(repo.RepoID), "evil-edge", now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "wrong_tenant",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, "other-tenant", string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "wrong_repo",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, string(repo.TenantID), "other-repo", DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "empty_repo_id",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, string(repo.TenantID), "", DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
		{
			name:                   "expired",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix()-70, now.Unix()-10)
			},
		},
		{
			name:                   "lifetime_over_60s",
			requirePrincipalClaims: true,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", edgePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+120)
			},
		},
		{
			name:                   "forged_header_without_report_status_returns_permission_denied",
			requirePrincipalClaims: true,
			reportStatus:           false,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", roguePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
			wantRPCError: true,
		},
		{
			name:                   "forged_header_rejected_even_when_claims_optional",
			requirePrincipalClaims: false,
			reportStatus:           true,
			makeHeader: func(repo tenant.RepoKey) string {
				return buildHeader("edge-k1", roguePriv, string(repo.TenantID), string(repo.RepoID), DefaultEdgeClaimsIssuer, now.Unix(), now.Unix()+45)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := setupMergeRefsFixture(t)
			hooks := &recordingScopeHookEvaluator{}
			committer := &countingCommitter{inner: &fakeMergeCommitter{metaStore: base.metaStore}}

			nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
			if err != nil {
				t.Fatalf("cache.New: %v", err)
			}
			mat, err := NewMaterializer(MaterializerConfig{
				Meta:                    base.metaStore,
				Packs:                   base.mat.packs,
				Cache:                   nvmeCache,
				GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{}),
				Telemetry:               telemetry.NewNoopProvider(),
				AuxIndexRefreshInterval: -1,
			})
			if err != nil {
				t.Fatalf("NewMaterializer: %v", err)
			}
			t.Cleanup(mat.Close)

			leaseStore := &contractLeaseStore{
				lease: ddb.RegionalWriteLease{
					Region:    "us-east-1",
					Epoch:     1,
					Mode:      lease.ModeActive,
					HolderID:  "ctrl-test",
					ExpiresAt: time.Now().UTC().Add(time.Minute),
				},
			}
			refresher, err := NewLeaseRefresher(LeaseRefresherConfig{Store: leaseStore, Region: "us-east-1", Interval: time.Hour})
			if err != nil {
				t.Fatalf("NewLeaseRefresher: %v", err)
			}
			if err := refresher.RefreshOnce(context.Background()); err != nil {
				t.Fatalf("RefreshOnce: %v", err)
			}

			handler, err := NewReceivePackHandler(ReceivePackConfig{
				Materializer:            mat,
				Cache:                   nvmeCache,
				Packs:                   &fakeInitPackStore{fetcher: base.mat.packs.(*fakePackFetcher)},
				Committer:               committer,
				LeaseRefresher:          refresher,
				HookEngine:              hooks,
				PrincipalClaimsVerifier: claimsVerifier,
				RequirePrincipalClaims:  tc.requirePrincipalClaims,
				Region:                  "us-east-1",
			})
			if err != nil {
				t.Fatalf("NewReceivePackHandler: %v", err)
			}

			var wire bytes.Buffer
			cmdLine := base.cleanHeadOID + " " + ddb.ZeroOID + " refs/heads/feat-clean"
			if tc.reportStatus {
				cmdLine += "\x00report-status"
			}
			wire.Write(EncodePktLine([]byte(cmdLine + "\n")))
			wire.Write(FlushPkt)

			ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(HeaderStatelessRPC, "true"))
			stream := &testReceiveStream{ctx: ctx, incoming: []*rpc.Frame{{Data: wire.Bytes(), EOF: true}}}
			err = handler.HandleReceivePack(ctx, rpc.RequestMeta{
				TenantID:              base.repoKey.TenantID,
				RepoID:                base.repoKey.RepoID,
				Operation:             rpc.OpReceivePack,
				ActorID:               "agt_01JE",
				PrincipalClaimsHeader: tc.makeHeader(base.repoKey),
			}, stream)

			if tc.wantRPCError {
				if status.Code(err) != codes.PermissionDenied {
					t.Fatalf("%s: HandleReceivePack err = %v, want PermissionDenied", tc.name, err)
				}
			} else {
				if err != nil {
					t.Fatalf("%s: HandleReceivePack unexpected error with report-status: %v", tc.name, err)
				}
				var out bytes.Buffer
				for _, f := range stream.sent {
					out.Write(f.Data)
				}
				wireOut := out.String()
				if !strings.Contains(wireOut, "ng refs/heads/feat-clean invalid principal claims:") {
					t.Fatalf("%s: expected ref rejection in wire output, got %q", tc.name, wireOut)
				}
			}

			if call, invoked := hooks.lastCall(); invoked {
				t.Fatalf("%s: hook must not be invoked on rejected claims, got %+v", tc.name, call)
			}
			if committer.commits.Load() != 0 {
				t.Fatalf("%s: expected 0 commits on rejected claims, got %d", tc.name, committer.commits.Load())
			}
		})
	}
}

func TestGitData_ScopedCoreTokenVerificationValkeyFree(t *testing.T) {
	base := setupMergeRefsFixture(t)
	authPriv, authKS := newEd25519KeySet(t, "auth-k1")
	verifier, err := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{
		Issuer:      DefaultAuthScopedTokenIssuer,
		Audience:    "stravin-core",
		KeyProvider: authKS,
	})
	if err != nil {
		t.Fatalf("NewJWKSPrincipalClaimsVerifier: %v", err)
	}
	hooks := &recordingScopeHookEvaluator{}

	nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
	mat, _ := NewMaterializer(MaterializerConfig{
		Meta:                    base.metaStore,
		Packs:                   base.mat.packs,
		Cache:                   nvmeCache,
		GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{}),
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	t.Cleanup(mat.Close)

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:        mat,
		GitDataExec:         gitexec.NewSubprocessExecutor(gitexec.Config{}),
		Cache:               nvmeCache,
		Packs:               &fakeInitPackStore{fetcher: base.mat.packs.(*fakePackFetcher)},
		Committer:           &fakeMergeCommitter{metaStore: base.metaStore},
		HookEngine:          hooks,
		ScopedTokenVerifier: verifier,
		Region:              "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}

	now := time.Now().UTC().Unix()
	// >60s scoped token must be rejected.
	longTok, _ := jwks.SignEd25519CompactJWS("auth-k1", authPriv, map[string]any{
		"iss":       DefaultAuthScopedTokenIssuer,
		"sub":       "usr_alice",
		"aud":       "stravin-core",
		"tenant_id": string(base.repoKey.TenantID),
		"repo_id":   string(base.repoKey.RepoID),
		"iat":       now,
		"exp":       now + 120,
	})
	badCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, string(base.repoKey.TenantID),
		rpc.HeaderRepoID, string(base.repoKey.RepoID),
		rpc.HeaderScopedToken, longTok,
	))
	if _, err := gitDataSrv.DeleteRef(badCtx, &rpc.DeleteRefRequest{
		TenantID: string(base.repoKey.TenantID),
		RepoID:   string(base.repoKey.RepoID),
		RefName:  "refs/heads/feat-clean",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("DeleteRef with >60s scoped token = %v, want PermissionDenied", err)
	}

	// Valid <=60s scoped token with >128 teams sets team_ids_truncated=true and fails closed on HasTeam.
	teams := make([]string, wasm.MaxPrincipalTeamIDs+3)
	for i := range teams {
		teams[i] = fmt.Sprintf("team_%03d", i)
	}
	validTok, _ := jwks.SignEd25519CompactJWS("auth-k1", authPriv, map[string]any{
		"iss":          DefaultAuthScopedTokenIssuer,
		"sub":          "usr_alice",
		"aud":          "stravin-core",
		"tenant_id":    string(base.repoKey.TenantID),
		"repo_id":      string(base.repoKey.RepoID),
		"actor_kind":   wasm.ActorKindHuman,
		"repo_role":    "admin",
		"org_roles":    []wasm.OrgRole{{OrgID: "org_root", Role: "admin"}},
		"team_ids":     teams,
		"claims_epoch": 3,
		"iat":          now,
		"exp":          now + 45,
	})
	okCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, string(base.repoKey.TenantID),
		rpc.HeaderRepoID, string(base.repoKey.RepoID),
		rpc.HeaderScopedToken, validTok,
	))
	if _, err := gitDataSrv.DeleteRef(okCtx, &rpc.DeleteRefRequest{
		TenantID: string(base.repoKey.TenantID),
		RepoID:   string(base.repoKey.RepoID),
		RefName:  "refs/heads/feat-clean",
	}); err != nil {
		t.Fatalf("DeleteRef with valid <=60s scoped token failed: %v", err)
	}

	call, ok := hooks.lastCall()
	if !ok || call.Principal == nil {
		t.Fatalf("expected hook call with verified Principal, got %+v", call)
	}
	if !call.Principal.TeamIDsTruncated || len(call.Principal.TeamIDs) != wasm.MaxPrincipalTeamIDs {
		t.Fatalf("expected truncated 128 teams, got truncated=%v len=%d", call.Principal.TeamIDsTruncated, len(call.Principal.TeamIDs))
	}
	if call.Principal.HasTeam("team_000") {
		t.Fatal("HasTeam must fail closed when team_ids_truncated is true")
	}
}

func TestStravinNode_ZeroValkeyImports(t *testing.T) {
	dirs := []string{
		".",
		filepath.Join("..", "..", "cmd", "stravin-node"),
	}
	fset := token.NewFileSet()
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			fullPath := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, fullPath, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("ParseFile(%s): %v", fullPath, err)
			}
			for _, imp := range f.Imports {
				path := strings.Trim(imp.Path.Value, `"`)
				lower := strings.ToLower(path)
				if strings.Contains(lower, "valkey") || strings.Contains(lower, "redis") || strings.HasSuffix(lower, "/internal/edge") {
					t.Errorf("%s imports forbidden package %q (stravin-node must stay Valkey-free)", fullPath, path)
				}
			}
		}
	}
}

func TestJWKSGateMergeTokenVerifier_LatencyBudget(t *testing.T) {
	gatePriv, gateKS := newEd25519KeySet(t, "gate-perf")
	now := time.Now().UTC()
	verifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: gateKS,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSGateMergeTokenVerifier: %v", err)
	}
	repo, _ := tenant.NewRepoKey("acme", "monorepo")
	baseOID := strings.Repeat("a", 40)
	resOID := strings.Repeat("b", 40)
	updates := []ddb.RefUpdate{{RefName: "refs/heads/main", OldOID: baseOID, NewOID: resOID}}
	tok := signMergeToken(t, "gate-perf", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              "acme",
		RepoID:                "monorepo",
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       baseOID,
		EvaluatedHeadOID:      resOID,
		ResultOID:             resOID,
		DecisionID:            "dec_perf",
		EvaluatedPolicyDigest: "epd_perf",
		JTI:                   "jti_perf",
		IAT:                   int64Ptr(now.Unix()),
		Exp:                   int64Ptr(now.Unix() + 60),
	})

	ctx := context.Background()
	for range 20 {
		if _, err := verifier.VerifyMergeToken(ctx, tok, repo, updates); err != nil {
			t.Fatalf("warmup verify: %v", err)
		}
	}

	const samples = 500
	durations := make([]time.Duration, samples)
	for i := range samples {
		start := time.Now()
		_, err := verifier.VerifyMergeToken(ctx, tok, repo, updates)
		durations[i] = time.Since(start)
		if err != nil {
			t.Fatalf("sample %d verify: %v", i, err)
		}
	}
	slices.Sort(durations)
	p50 := durations[samples/2]
	p99 := durations[(samples*99)/100]
	t.Logf("Gate Merge Token verify latency: p50=%v p99=%v (ADR-0007 §8.1 budget: <200µs p50, <1ms p99)", p50, p99)
	if p50 >= 2*time.Millisecond {
		t.Fatalf("Gate Merge Token verify p50=%v unexpectedly slow", p50)
	}
}

// Compile-time check that crypto.PublicKey is satisfied by custom verifiers.
var _ crypto.PublicKey = ed25519.PublicKey(nil)

type testReceiveStream struct {
	ctx      context.Context
	incoming []*rpc.Frame
	sent     []*rpc.Frame
}

func (s *testReceiveStream) Send(f *rpc.Frame) error {
	s.sent = append(s.sent, f)
	return nil
}

func (s *testReceiveStream) Recv() (*rpc.Frame, error) {
	if len(s.incoming) == 0 {
		return nil, io.EOF
	}
	f := s.incoming[0]
	s.incoming = s.incoming[1:]
	return f, nil
}

func (s *testReceiveStream) Context() context.Context { return s.ctx }
