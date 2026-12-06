package edge

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/crypto"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/tenant"
)

// TestSSHServer_PreservesPrincipalRestrictionsAndEnforcesAuthorizeRepoOperation verifies stravin-dev/core#207:
// SSH handshake preserves Principal.RepoID, Scopes, CommitOID, and RefGlobs across
// ssh.Permissions.Extensions, enforces AuthorizeRepoOperation before proxying, and
// forwards CommitOID and RefGlobs in rpc.RequestMeta.
func TestSSHServer_PreservesPrincipalRestrictionsAndEnforcesAuthorizeRepoOperation(t *testing.T) {
	env := newTestEdgeEnv(t, LimiterConfig{})
	defer env.close()

	readOnlySigner, readOnlyPub := generateTestSSHKey(t)
	repoPinnedSigner, repoPinnedPub := generateTestSSHKey(t)
	commitPinnedSigner, commitPinnedPub := generateTestSSHKey(t)
	refGlobsSigner, refGlobsPub := generateTestSSHKey(t)
	noReadSigner, noReadPub := generateTestSSHKey(t)

	const pinnedOID = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
	wantGlobs := []string{"refs/heads/feature/*", "refs/tags/v*"}

	auth, err := NewStaticAuthenticator(nil, []SSHKeyEntry{
		{
			Key: readOnlyPub,
			Principal: Principal{
				ActorID:  "ci-ro",
				TenantID: "acme",
				Scopes:   []string{ScopeGitRead},
			},
		},
		{
			Key: repoPinnedPub,
			Principal: Principal{
				ActorID:  "deploy-core",
				TenantID: "acme",
				RepoID:   "core",
				Scopes:   []string{ScopeGitRead, ScopeGitWrite},
			},
		},
		{
			Key: commitPinnedPub,
			Principal: Principal{
				ActorID:   "runner",
				TenantID:  "acme",
				RepoID:    "core",
				CommitOID: pinnedOID,
				Scopes:    []string{ScopeGitRead, ScopeGitWrite},
			},
		},
		{
			Key: refGlobsPub,
			Principal: Principal{
				ActorID:  "bot",
				TenantID: "acme",
				RepoID:   "core",
				RefGlobs: wantGlobs,
				Scopes:   []string{ScopeGitRead, ScopeGitWrite},
			},
		},
		{
			Key: noReadPub,
			Principal: Principal{
				ActorID:  "bundle-only",
				TenantID: "acme",
				Scopes:   []string{ScopeGitBundleRead},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewStaticAuthenticator: %v", err)
	}

	hostKey, err := LoadOrGenerateHostKey("")
	if err != nil {
		t.Fatalf("LoadOrGenerateHostKey: %v", err)
	}
	sshSrv, err := NewSSHServer([]ssh.Signer{hostKey}, auth, nil, env.sshServer.resolver, env.sshServer.router, env.sshServer.proxy, env.sshServer.metrics, nil)
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer func() { _ = sshSrv.Close() }()

	dial := func(signer ssh.Signer) *ssh.Client {
		t.Helper()
		c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			User:            "git",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // ephemeral test host key
			Timeout:         5 * time.Second,
		})
		if err != nil {
			t.Fatalf("ssh.Dial: %v", err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	run := func(c *ssh.Client, cmd string) (string, error) {
		t.Helper()
		sess, err := c.NewSession()
		if err != nil {
			t.Fatalf("NewSession(%q): %v", cmd, err)
		}
		defer func() { _ = sess.Close() }()
		var stderr bytes.Buffer
		sess.Stderr = &stderr
		runErr := sess.Run(cmd)
		return stderr.String(), runErr
	}

	// 1. git:read key allows upload-pack, denies receive-pack with permission denied.
	roClient := dial(readOnlySigner)
	if stderr, err := run(roClient, "git-upload-pack '/acme/core.git'"); err != nil {
		t.Fatalf("readOnly upload-pack failed: %v (stderr=%q)", err, stderr)
	}
	if stderr, err := run(roClient, "git-receive-pack '/acme/core.git'"); err == nil {
		t.Fatal("expected readOnly git-receive-pack to be rejected")
	} else if stderr != "fatal: permission denied\n" {
		t.Fatalf("readOnly receive-pack stderr = %q, want %q", stderr, "fatal: permission denied\n")
	}

	// 2. RepoID-pinned key allows pinned repo, denies other repo in same tenant with uniform not found.
	pinnedClient := dial(repoPinnedSigner)
	if stderr, err := run(pinnedClient, "git-upload-pack '/acme/core.git'"); err != nil {
		t.Fatalf("repoPinned upload-pack on core failed: %v (stderr=%q)", err, stderr)
	}
	if stderr, err := run(pinnedClient, "git-upload-pack '/acme/west.git'"); err == nil {
		t.Fatal("expected repoPinned upload-pack on west to be rejected")
	} else if stderr != "fatal: repository not found\n" {
		t.Fatalf("repoPinned upload-pack on west stderr = %q, want %q", stderr, "fatal: repository not found\n")
	}
	if stderr, err := run(pinnedClient, "git-receive-pack '/acme/west.git'"); err == nil {
		t.Fatal("expected repoPinned receive-pack on west to be rejected")
	} else if stderr != "fatal: repository not found\n" {
		t.Fatalf("repoPinned receive-pack on west stderr = %q, want %q", stderr, "fatal: repository not found\n")
	}

	// 3. CommitOID-pinned key forwards CommitOID on upload-pack and denies receive-pack.
	commitClient := dial(commitPinnedSigner)
	if stderr, err := run(commitClient, "git-upload-pack '/acme/core.git'"); err != nil {
		t.Fatalf("commitPinned upload-pack failed: %v (stderr=%q)", err, stderr)
	}
	gotMeta, _ := env.node.snapshot()
	if gotMeta.CommitOID != pinnedOID {
		t.Fatalf("forwarded CommitOID = %q, want %q", gotMeta.CommitOID, pinnedOID)
	}
	if stderr, err := run(commitClient, "git-receive-pack '/acme/core.git'"); err == nil {
		t.Fatal("expected commitPinned receive-pack to be rejected")
	} else if stderr != "fatal: permission denied\n" {
		t.Fatalf("commitPinned receive-pack stderr = %q, want %q", stderr, "fatal: permission denied\n")
	}

	// 4. RefGlobs key forwards RefGlobs on receive-pack.
	globClient := dial(refGlobsSigner)
	if stderr, err := run(globClient, "git-receive-pack '/acme/core.git'"); err != nil {
		t.Fatalf("refGlobs receive-pack failed: %v (stderr=%q)", err, stderr)
	}
	gotMeta, _ = env.node.snapshot()
	if !reflect.DeepEqual(gotMeta.RefGlobs, wantGlobs) {
		t.Fatalf("forwarded RefGlobs = %v, want %v", gotMeta.RefGlobs, wantGlobs)
	}

	// 5. Key without git:read scope is denied on upload-pack with uniform not found.
	noReadClient := dial(noReadSigner)
	if stderr, err := run(noReadClient, "git-upload-pack '/acme/core.git'"); err == nil {
		t.Fatal("expected noRead upload-pack to be rejected")
	} else if stderr != "fatal: repository not found\n" {
		t.Fatalf("noRead upload-pack stderr = %q, want %q", stderr, "fatal: repository not found\n")
	}
}

// TestHTTPHandler_UniformIntraTenantRepoNotFoundOracle verifies stravin-dev/core#210:
// Repo-pinned tokens and tokens lacking git:read receive byte-for-byte identical
// 404 Not Found responses for existing private nested repos vs missing paths,
// while principals with read visibility on the target repo still receive 403 on write.
func TestHTTPHandler_UniformIntraTenantRepoNotFoundOracle(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	signer := newEd25519TestSigner(t, "kid-210")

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
	env.handler.SetRouteResolver(&stubRouteResolver{
		routes: map[string]RouteEntry{
			"acme/eng/payments/core":   {RootTenantID: "acme", RepoID: "core"},
			"acme/eng/payments/secret": {RootTenantID: "acme", RepoID: "secret"},
		},
	})

	readCoreClaims := baseValidClaims(now)
	readCoreClaims["repo_id"] = "core"
	readCoreClaims["scopes"] = []string{ScopeGitRead}
	readCoreTok := signer.signJWT(t, nil, readCoreClaims)

	bundleOnlyClaims := baseValidClaims(now)
	delete(bundleOnlyClaims, "repo_id")
	bundleOnlyClaims["scopes"] = []string{ScopeGitBundleRead}
	bundleOnlyTok := signer.signJWT(t, nil, bundleOnlyClaims)

	commitPinClaims := baseValidClaims(now)
	commitPinClaims["repo_id"] = "core"
	commitPinClaims["commit_oid"] = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
	commitPinClaims["scopes"] = []string{ScopeGitRead, ScopeGitWrite}
	commitPinTok := signer.signJWT(t, nil, commitPinClaims)

	doReq := func(method, path, tok, body string) *httptest.ResponseRecorder {
		t.Helper()
		var rBody *strings.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		} else {
			rBody = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, rBody)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Repo-pinned token probing existing vs missing nested repos -> uniform 404.
	existingRead := doReq(http.MethodGet, "/acme/eng/payments/secret.git/info/refs?service=git-upload-pack", readCoreTok, "")
	missingRead := doReq(http.MethodGet, "/acme/eng/payments/nonexistent.git/info/refs?service=git-upload-pack", readCoreTok, "")
	existingWrite := doReq(http.MethodPost, "/acme/eng/payments/secret.git/git-receive-pack", readCoreTok, "PACK")
	missingWrite := doReq(http.MethodPost, "/acme/eng/payments/nonexistent.git/git-receive-pack", readCoreTok, "PACK")

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"existingRead":  existingRead,
		"missingRead":   missingRead,
		"existingWrite": existingWrite,
		"missingWrite":  missingWrite,
	} {
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", name, rec.Code)
		}
		if rec.Body.String() != missingRead.Body.String() {
			t.Fatalf("%s body = %q, want uniform %q", name, rec.Body.String(), missingRead.Body.String())
		}
	}

	// 2. Unpinned token without git:read visibility -> uniform 404.
	noReadExisting := doReq(http.MethodGet, "/acme/eng/payments/secret.git/info/refs?service=git-upload-pack", bundleOnlyTok, "")
	if noReadExisting.Code != http.StatusNotFound || noReadExisting.Body.String() != missingRead.Body.String() {
		t.Fatalf("bundleOnly existing = (%d, %q), want (404, %q)", noReadExisting.Code, noReadExisting.Body.String(), missingRead.Body.String())
	}

	// 3. Principal WITH read visibility on target repo attempting write -> 403 Forbidden.
	roPushCore := doReq(http.MethodPost, "/acme/eng/payments/core.git/git-receive-pack", readCoreTok, "PACK")
	if roPushCore.Code != http.StatusForbidden {
		t.Fatalf("readCore push on pinned core status = %d, want 403", roPushCore.Code)
	}
	commitPushCore := doReq(http.MethodPost, "/acme/eng/payments/core.git/git-receive-pack", commitPinTok, "PACK")
	if commitPushCore.Code != http.StatusForbidden {
		t.Fatalf("commitPin push on pinned core status = %d, want 403", commitPushCore.Code)
	}
}

type fakeEdgeKMS struct {
	mu   sync.Mutex
	keys map[string]struct {
		tenantID string
		plain    []byte
	}
}

func newFakeEdgeKMS() *fakeEdgeKMS {
	return &fakeEdgeKMS{
		keys: make(map[string]struct {
			tenantID string
			plain    []byte
		}),
	}
}

func (f *fakeEdgeKMS) GenerateDataKey(_ context.Context, params *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	plain := make([]byte, 32)
	if _, err := rand.Read(plain); err != nil {
		return nil, err
	}
	blob := make([]byte, 16)
	if _, err := rand.Read(blob); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.keys[string(blob)] = struct {
		tenantID string
		plain    []byte
	}{
		tenantID: params.EncryptionContext["tenant_id"],
		plain:    append([]byte(nil), plain...),
	}
	f.mu.Unlock()
	return &kms.GenerateDataKeyOutput{
		Plaintext:      plain,
		CiphertextBlob: blob,
	}, nil
}

func (f *fakeEdgeKMS) Decrypt(_ context.Context, params *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.mu.Lock()
	entry, ok := f.keys[string(params.CiphertextBlob)]
	f.mu.Unlock()
	if !ok || entry.tenantID != params.EncryptionContext["tenant_id"] {
		return nil, errors.New("kms: access denied or encryption context mismatch")
	}
	return &kms.DecryptOutput{
		Plaintext: append([]byte(nil), entry.plain...),
	}, nil
}

// TestS3PackCache_KMSEnvelopeEncryptionRepoBindingAndTTLExpiryDelete verifies stravin-dev/core#208:
// 1. Cached packfiles in S3 are KMS AES-256-GCM encrypted (never plaintext).
// 2. Ciphertext is bound to both tenant_id and repo_id (cross-tenant and cross-repo decrypt fail closed).
// 3. Missing repo context fails closed instead of writing plaintext.
// 4. Expired S3 cache objects are deleted on TTL miss.
// 5. End-to-end HTTPHandler + PackCacheCoordinator + S3PackCache encrypts at rest and serves hits.
func TestS3PackCache_KMSEnvelopeEncryptionRepoBindingAndTTLExpiryDelete(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	fakeS3 := newFakePackCacheS3API(clk.Now)
	cipher, err := crypto.NewKMSEnvelopeCipher(newFakeEdgeKMS(), "alias/stravin-local-dev")
	if err != nil {
		t.Fatalf("NewKMSEnvelopeCipher: %v", err)
	}

	sc, err := NewS3PackCache(S3PackCacheConfig{
		Client:        fakeS3,
		Bucket:        "git-objects-us-east-1",
		MaxEntryBytes: 64,
		TTL:           5 * time.Minute,
		Now:           clk.Now,
		Cipher:        cipher,
	})
	if err != nil {
		t.Fatalf("NewS3PackCache: %v", err)
	}

	repoCore := tenant.RepoKey{TenantID: "acme", RepoID: "core"}
	repoOther := tenant.RepoKey{TenantID: "acme", RepoID: "other"}
	repoBeta := tenant.RepoKey{TenantID: "beta", RepoID: "core"}

	// Payload of exact MaxEntryBytes size to ensure cipher overhead does not truncate reads.
	plaintext := []byte("PRIVATE-PACK-DATA-" + strings.Repeat("X", 64-len("PRIVATE-PACK-DATA-")))

	// 1. Missing repo context fails closed (no plaintext write).
	if err := sc.Set(context.Background(), "k-no-repo", plaintext, 5*time.Minute); err == nil {
		t.Fatal("expected Set without repo context to fail closed when KMS cipher is configured")
	}
	if fakeS3.putCalls.Load() != 0 {
		t.Fatalf("S3 putCalls = %d, want 0 after missing-repo failure", fakeS3.putCalls.Load())
	}

	// 2. Set with repo context encrypts object in S3 (no plaintext stored).
	ctxCore := WithPackCacheRepo(context.Background(), repoCore)
	if err := sc.Set(ctxCore, "k-encrypted", plaintext, 5*time.Minute); err != nil {
		t.Fatalf("Set(ctxCore): %v", err)
	}

	fakeS3.mu.Lock()
	rawObj, ok := fakeS3.objects[sc.objectKey("k-encrypted")]
	fakeS3.mu.Unlock()
	if !ok {
		t.Fatal("expected encrypted object in fake S3")
	}
	if bytes.Contains(rawObj.data, []byte("PRIVATE-PACK-DATA")) {
		t.Fatal("S3PackCache stored plaintext packfile bytes when KMS cipher was configured")
	}

	// 3. Get with matching (tenant_id, repo_id) decrypts cleanly.
	got, hit, err := sc.Get(ctxCore, "k-encrypted")
	if err != nil || !hit || !bytes.Equal(got, plaintext) {
		t.Fatalf("Get(ctxCore) = (len=%d, hit=%v, err=%v), want exact plaintext", len(got), hit, err)
	}

	// 4. Get with different repo_id in same tenant fails closed.
	ctxOther := WithPackCacheRepo(context.Background(), repoOther)
	if _, hit, err := sc.Get(ctxOther, "k-encrypted"); err == nil || hit {
		t.Fatalf("Get(ctxOther) = (hit=%v, err=%v), want error and miss", hit, err)
	}

	// 5. Get with different tenant_id fails closed.
	ctxBeta := WithPackCacheRepo(context.Background(), repoBeta)
	if _, hit, err := sc.Get(ctxBeta, "k-encrypted"); err == nil || hit {
		t.Fatalf("Get(ctxBeta) = (hit=%v, err=%v), want error and miss", hit, err)
	}

	// 6. Expired object on TTL miss is deleted from S3.
	clk.Advance(6 * time.Minute)
	if _, hit, err := sc.Get(ctxCore, "k-encrypted"); err != nil || hit {
		t.Fatalf("Get(expired) = (hit=%v, err=%v), want (false, nil)", hit, err)
	}
	if fakeS3.deleteCalls.Load() != 1 {
		t.Fatalf("S3 deleteCalls on TTL miss = %d, want 1", fakeS3.deleteCalls.Load())
	}
	fakeS3.mu.Lock()
	_, stillExists := fakeS3.objects[sc.objectKey("k-encrypted")]
	fakeS3.mu.Unlock()
	if stillExists {
		t.Fatal("expired S3PackCache object was not deleted on TTL miss")
	}

	// 7. End-to-end HTTPHandler + PackCacheCoordinator + KMS-encrypted S3PackCache.
	env := newTestEdgeEnv(t, LimiterConfig{})
	defer env.close()

	scHTTP, err := NewS3PackCache(S3PackCacheConfig{
		Client:        fakeS3,
		Bucket:        "git-objects-us-east-1",
		MaxEntryBytes: 1 << 20,
		TTL:           5 * time.Minute,
		Now:           clk.Now,
		Cipher:        cipher,
	})
	if err != nil {
		t.Fatalf("NewS3PackCache(http): %v", err)
	}
	env.handler.SetPackCache(NewPackCacheCoordinator(PackCacheCoordinatorConfig{
		Backend:         scHTTP,
		TTL:             5 * time.Minute,
		MaxCaptureBytes: 1 << 20,
		Metrics:         env.handler.metrics,
	}))

	fetchBody := buildTestV2Request("fetch", []string{"agent=git/2.47.0"}, []string{
		"want " + strings.Repeat("a", 40),
		"done",
	})

	doFetch := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/acme/core.git/git-upload-pack", bytes.NewReader(fetchBody))
		req.Header.Set("Authorization", "Bearer tok-acme")
		req.Header.Set("Git-Protocol", "version=2")
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		return rec
	}

	rec1 := doFetch()
	if rec1.Code != http.StatusOK {
		t.Fatalf("first fetch status = %d, want 200", rec1.Code)
	}
	// Verify S3 object is encrypted (does not contain fake node's plaintext output).
	cacheKey := UploadPackCacheKey(repoCore, "version=2", fetchBody)
	fakeS3.mu.Lock()
	storedHTTP, ok := fakeS3.objects[scHTTP.objectKey(cacheKey)]
	fakeS3.mu.Unlock()
	if !ok {
		t.Fatal("expected HTTP fetch response to be stored in S3PackCache")
	}
	if bytes.Contains(storedHTTP.data, []byte("refs/heads/main")) {
		t.Fatal("HTTP S3PackCache object contains plaintext upstream response")
	}

	// Second fetch is served from encrypted S3 cache without hitting node again.
	env.node.mu.Lock()
	env.node.onHandle = func(_ context.Context, _ rpc.RequestMeta, _ rpc.GitWireStream) error {
		return errors.New("unexpected upstream node call on cache hit")
	}
	env.node.mu.Unlock()
	rec2 := doFetch()
	if rec2.Code != http.StatusOK {
		t.Fatalf("second fetch status = %d, want 200", rec2.Code)
	}
	if rec2.Body.String() != rec1.Body.String() {
		t.Fatalf("cached fetch body mismatch: got %q, want %q", rec2.Body.String(), rec1.Body.String())
	}
}
