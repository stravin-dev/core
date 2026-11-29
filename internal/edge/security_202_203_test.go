package edge

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
)

// TestHTTPHandler_UniformCrossTenantNotFoundOracle verifies stravin-dev/core#203:
// Tenant A gets byte-for-byte identical 404 Not Found responses for both a
// non-existent path and Tenant B's existing private repository (legacy + nested).
func TestHTTPHandler_UniformCrossTenantNotFoundOracle(t *testing.T) {
	env := newTestEdgeEnv(t, LimiterConfig{})
	defer env.close()

	routes := &stubRouteResolver{
		routes: map[string]RouteEntry{
			"beta/eng/secret": {RootTenantID: "beta", RepoID: "secret"},
		},
	}
	env.handler.SetRouteResolver(routes)

	doGet := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer tok-acme")
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		return rec
	}

	// Legacy 2-segment: cross-tenant private repo vs non-existent path in own tenant.
	crossLegacy := doGet("/beta/secret.git/info/refs?service=git-upload-pack")
	missingLegacy := doGet("/acme/does-not-exist.git/info/refs?service=git-upload-pack")
	if crossLegacy.Code != http.StatusNotFound || missingLegacy.Code != http.StatusNotFound {
		t.Fatalf("legacy status cross=%d missing=%d, want both 404", crossLegacy.Code, missingLegacy.Code)
	}
	if crossLegacy.Body.String() != missingLegacy.Body.String() {
		t.Fatalf("legacy body mismatch: cross=%q missing=%q", crossLegacy.Body.String(), missingLegacy.Body.String())
	}

	// Nested 3-segment: mapped cross-tenant private repo vs unmapped path.
	crossNested := doGet("/beta/eng/secret.git/info/refs?service=git-upload-pack")
	missingNested := doGet("/beta/eng/does-not-exist.git/info/refs?service=git-upload-pack")
	if crossNested.Code != http.StatusNotFound || missingNested.Code != http.StatusNotFound {
		t.Fatalf("nested status cross=%d missing=%d, want both 404", crossNested.Code, missingNested.Code)
	}
	if crossNested.Body.String() != missingNested.Body.String() {
		t.Fatalf("nested body mismatch: cross=%q missing=%q", crossNested.Body.String(), missingNested.Body.String())
	}
}

// TestSSHServer_UniformCrossTenantNotFoundOracle verifies stravin-dev/core#203 on SSH:
// Tenant A gets identical "fatal: repository not found\n" for cross-tenant private
// repositories and non-existent repositories (legacy + nested).
func TestSSHServer_UniformCrossTenantNotFoundOracle(t *testing.T) {
	env := newTestEdgeEnv(t, LimiterConfig{})
	defer env.close()

	env.sshServer.SetRouteResolver(&stubRouteResolver{
		routes: map[string]RouteEntry{
			"beta/eng/secret": {RootTenantID: "beta", RepoID: "secret"},
		},
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = env.sshServer.Serve(ln) }()
	defer func() { _ = env.sshServer.Close() }()

	clientSigner := env.clientKey.(ssh.Signer)
	client, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // ephemeral test host key
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	defer func() { _ = client.Close() }()

	runCmd := func(cmd string) string {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession(%q): %v", cmd, err)
		}
		defer func() { _ = sess.Close() }()
		var stderr bytes.Buffer
		sess.Stderr = &stderr
		if err := sess.Run(cmd); err == nil {
			t.Fatalf("expected %q to fail", cmd)
		}
		return stderr.String()
	}

	crossLegacy := runCmd("git-upload-pack '/beta/secret.git'")
	missingLegacy := runCmd("git-upload-pack '/acme/does-not-exist.git'")
	crossNested := runCmd("git-upload-pack '/beta/eng/secret.git'")
	missingNested := runCmd("git-upload-pack '/beta/eng/does-not-exist.git'")

	const wantStderr = "fatal: repository not found\n"
	for name, got := range map[string]string{
		"crossLegacy":   crossLegacy,
		"missingLegacy": missingLegacy,
		"crossNested":   crossNested,
		"missingNested": missingNested,
	} {
		if got != wantStderr {
			t.Fatalf("%s stderr = %q, want %q", name, got, wantStderr)
		}
	}
}

// TestHTTPHandler_ForwardsJWTClaimsAndBypassesPackCacheOnCommitPin verifies stravin-dev/core#202:
// 1. Principal.RefGlobs and Principal.CommitOID are forwarded in rpc.RequestMeta to stravin-node.
// 2. Commit-pinned fetches bypass the shared PackCacheCoordinator.
// 3. Node PermissionDenied errors map cleanly to HTTP 403 Forbidden.
func TestHTTPHandler_ForwardsJWTClaimsAndBypassesPackCacheOnCommitPin(t *testing.T) {
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	signer := newEd25519TestSigner(t, "kid-1")

	ks, err := NewJWKSKeySet(context.Background(), JWKSKeySetConfig{
		StaticJWKS: marshalJWKS(t, signer),
	})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	defer func() { _ = ks.Close() }()

	auth, err := NewJWKSAuthenticator(JWKSAuthenticatorConfig{
		Issuer:      "stravin-auth",
		Audience:    "stravin-edge",
		KeyProvider: ks,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSAuthenticator: %v", err)
	}

	env := newTestEdgeEnv(t, LimiterConfig{})
	defer env.close()
	env.handler.auth = auth

	spyCache := &spyPackCache{inner: NoopPackResponseCache{}}
	env.handler.SetPackCache(NewPackCacheCoordinator(PackCacheCoordinatorConfig{
		Backend:         spyCache,
		TTL:             time.Minute,
		MaxCaptureBytes: 1 << 20,
		Metrics:         env.handler.metrics,
	}))

	// 1. Push with ref_globs forwards RefGlobs in rpc.RequestMeta.
	pushClaims := baseValidClaims(now)
	pushClaims["scopes"] = []string{ScopeGitWrite}
	pushClaims["ref_globs"] = []string{"refs/heads/feature/*", "refs/tags/v*"}
	pushTok := signer.signJWT(t, nil, pushClaims)

	req := httptest.NewRequest(http.MethodPost, "/acme/core.git/git-receive-pack", strings.NewReader("PACK"))
	req.Header.Set("Authorization", "Bearer "+pushTok)
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("push status = %d, want 200", rec.Code)
	}
	gotMeta, _ := env.node.snapshot()
	wantGlobs := []string{"refs/heads/feature/*", "refs/tags/v*"}
	if !reflect.DeepEqual(gotMeta.RefGlobs, wantGlobs) {
		t.Fatalf("forwarded RefGlobs = %v, want %v", gotMeta.RefGlobs, wantGlobs)
	}

	// 2. Commit-pinned v2 fetch forwards CommitOID and bypasses shared PackCacheCoordinator.
	commitOID := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
	pinClaims := baseValidClaims(now)
	pinClaims["scopes"] = []string{ScopeGitRead}
	pinClaims["commit_oid"] = commitOID
	pinTok := signer.signJWT(t, nil, pinClaims)

	fetchBody := []byte(
		pktLine("command=fetch\n") +
			"0001" +
			pktLine("want "+commitOID+"\n") +
			pktLine("done\n") +
			"0000",
	)
	req = httptest.NewRequest(http.MethodPost, "/acme/core.git/git-upload-pack", bytes.NewReader(fetchBody))
	req.Header.Set("Authorization", "Bearer "+pinTok)
	req.Header.Set("Git-Protocol", "version=2")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("commit-pinned fetch status = %d, want 200", rec.Code)
	}
	gotMeta, _ = env.node.snapshot()
	if gotMeta.CommitOID != commitOID {
		t.Fatalf("forwarded CommitOID = %q, want %q", gotMeta.CommitOID, commitOID)
	}
	if spyCache.getCalls.Load() != 0 {
		t.Fatalf("pack cache Get called %d times for commit-pinned fetch, want 0 (must bypass shared pack cache)", spyCache.getCalls.Load())
	}

	// 3. Node PermissionDenied (e.g., disallowed want OID) maps to HTTP 403.
	env.node.mu.Lock()
	env.node.onHandle = func(_ context.Context, _ rpc.RequestMeta, _ rpc.GitWireStream) error {
		return status.Error(codes.PermissionDenied, "node: commit-pinned token forbids requested oid")
	}
	env.node.mu.Unlock()

	req = httptest.NewRequest(http.MethodPost, "/acme/core.git/git-upload-pack", bytes.NewReader(fetchBody))
	req.Header.Set("Authorization", "Bearer "+pinTok)
	req.Header.Set("Git-Protocol", "version=2")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("node PermissionDenied status = %d, want 403", rec.Code)
	}
}
