package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

func TestAuthServiceSSHAuthenticator_ResolveKey(t *testing.T) {
	_, pubValid := generateTestSSHKey(t)
	_, pubOther := generateTestSSHKey(t)
	pubValidMaterial := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubValid)))
	pubOtherMaterial := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubOther)))

	tests := []struct {
		name      string
		key       ssh.PublicKey
		handler   http.HandlerFunc
		wantErr   error
		wantActor string
		wantTen   tenant.TenantID
	}{
		{
			name: "valid key and active principal",
			key:  pubValid,
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/v1/auth/ssh/resolve" {
					http.NotFound(w, r)
					return
				}
				if got := r.Header.Get("X-Stravin-Tenant-ID"); got != "acme" {
					t.Errorf("X-Stravin-Tenant-ID = %q, want acme", got)
				}
				var req struct {
					FingerprintSHA256 string `json:"fingerprint_sha256"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if req.FingerprintSHA256 != ssh.FingerprintSHA256(pubValid) {
					t.Errorf("fingerprint = %q, want %q", req.FingerprintSHA256, ssh.FingerprintSHA256(pubValid))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-1",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": pubValidMaterial,
						"signing_enabled":     true,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"username":  "alice",
						"active":    true,
					},
				})
			},
			wantActor: "prin-alice",
			wantTen:   "acme",
		},
		{
			name: "valid key using public_key fallback and auth usage",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":           "key-2",
						"tenant_id":    "acme",
						"principal_id": "prin-bob",
						"public_key":   pubValidMaterial,
						"usage":        "auth",
					},
					"principal": map[string]any{
						"id":        "prin-bob",
						"tenant_id": "acme",
						"active":    true,
						"status":    "active",
					},
				})
			},
			wantActor: "prin-bob",
			wantTen:   "acme",
		},
		{
			name: "unknown or revoked key returns 404",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "fingerprint match with mismatched public key bytes rejected",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-spoof",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": pubOtherMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"active":    true,
					},
				})
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "signing-only key usage rejected",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-sign",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": pubValidMaterial,
						"usage":               "signing",
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"active":    true,
					},
				})
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "inactive principal rejected",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-1",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": pubValidMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"active":    false,
					},
				})
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "principal status suspended rejected",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-1",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": pubValidMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"active":    true,
						"status":    "suspended",
					},
				})
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "cross-tenant response rejected",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "key-1",
						"tenant_id":           "beta",
						"principal_id":        "prin-alice",
						"public_key_material": pubValidMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "beta",
						"active":    true,
					},
				})
			},
			wantErr: ErrUnauthorized,
		},
		{
			name: "server 500 fails closed with ErrAuthUnavailable",
			key:  pubValid,
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: ErrAuthUnavailable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			auth, err := NewAuthServiceSSHAuthenticator(AuthServiceSSHConfig{
				BaseURL:    srv.URL,
				TenantID:   "acme",
				HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatalf("NewAuthServiceSSHAuthenticator: %v", err)
			}

			p, err := auth.AuthenticateSSHKey(context.Background(), tc.key)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("AuthenticateSSHKey err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("AuthenticateSSHKey unexpected err: %v", err)
			}
			if p.ActorID != tc.wantActor || p.TenantID != tc.wantTen || !p.DynamicRBAC {
				t.Fatalf("unexpected principal: %+v", p)
			}
		})
	}

	t.Run("unreachable server fails closed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		url := srv.URL
		srv.Close()

		auth, err := NewAuthServiceSSHAuthenticator(AuthServiceSSHConfig{
			BaseURL:  url,
			TenantID: "acme",
			Timeout:  500 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewAuthServiceSSHAuthenticator: %v", err)
		}
		if _, err := auth.AuthenticateSSHKey(context.Background(), pubValid); !errors.Is(err, ErrAuthUnavailable) {
			t.Fatalf("expected ErrAuthUnavailable for unreachable server, got %v", err)
		}
	})
}

func TestAuthServiceSSHAuthenticator_AuthorizeSSHRepo(t *testing.T) {
	var lastReq struct {
		PrincipalID string `json:"principal_id"`
		RepoID      string `json:"repo_id"`
		MinimumRole string `json:"minimum_role"`
	}
	var lastTenant string
	var statusCode atomic.Int32
	var allowed atomic.Bool
	statusCode.Store(http.StatusOK)
	allowed.Store(true)

	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth/rbac/check" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		lastTenant = r.Header.Get("X-Stravin-Tenant-ID")
		_ = json.NewDecoder(r.Body).Decode(&lastReq)
		mu.Unlock()

		code := int(statusCode.Load())
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed":        allowed.Load(),
			"effective_role": "write",
		})
	}))
	defer srv.Close()

	auth, err := NewAuthServiceSSHAuthenticator(AuthServiceSSHConfig{
		BaseURL:    srv.URL,
		TenantID:   "acme",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAuthServiceSSHAuthenticator: %v", err)
	}

	p := Principal{ActorID: "prin-alice", TenantID: "acme", DynamicRBAC: true}

	if err := auth.AuthorizeSSHRepo(context.Background(), p, "acme/core", rpc.OpUploadPack); err != nil {
		t.Fatalf("AuthorizeSSHRepo upload-pack: %v", err)
	}
	mu.Lock()
	if lastTenant != "acme" || lastReq.PrincipalID != "prin-alice" || lastReq.RepoID != "acme/core" || lastReq.MinimumRole != "read" {
		t.Fatalf("unexpected rbac read payload: tenant=%q req=%+v", lastTenant, lastReq)
	}
	mu.Unlock()

	if err := auth.AuthorizeSSHRepo(context.Background(), p, "acme/core", rpc.OpReceivePack); err != nil {
		t.Fatalf("AuthorizeSSHRepo receive-pack: %v", err)
	}
	mu.Lock()
	if lastReq.MinimumRole != "write" {
		t.Fatalf("expected minimum_role=write, got %q", lastReq.MinimumRole)
	}
	mu.Unlock()

	allowed.Store(false)
	if err := auth.AuthorizeSSHRepo(context.Background(), p, "acme/secret", rpc.OpUploadPack); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden on deny, got %v", err)
	}

	allowed.Store(true)
	statusCode.Store(http.StatusInternalServerError)
	if err := auth.AuthorizeSSHRepo(context.Background(), p, "acme/core", rpc.OpUploadPack); !errors.Is(err, ErrAuthUnavailable) {
		t.Fatalf("expected ErrAuthUnavailable on 500, got %v", err)
	}
}

func TestSSHServer_DynamicSSHAuthAndRBAC_EndToEnd(t *testing.T) {
	validSigner, validPub := generateTestSSHKey(t)
	unknownSigner, _ := generateTestSSHKey(t)
	spoofSigner, spoofPub := generateTestSSHKey(t)
	staticSigner, staticPub := generateTestSSHKey(t)

	validPubMaterial := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(validPub)))
	validFP := ssh.FingerprintSHA256(validPub)
	spoofFP := ssh.FingerprintSHA256(spoofPub)

	var rbacForce500 atomic.Bool
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Stravin-Tenant-ID") != "acme" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v1/auth/ssh/resolve":
			var req struct {
				FingerprintSHA256 string `json:"fingerprint_sha256"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch req.FingerprintSHA256 {
			case validFP:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "k1",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": validPubMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"username":  "alice",
						"active":    true,
					},
				})
			case spoofFP:
				// Fingerprint matches spoofPub, but returned key material is validPub (mismatch!).
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"id":                  "k-spoof",
						"tenant_id":           "acme",
						"principal_id":        "prin-alice",
						"public_key_material": validPubMaterial,
					},
					"principal": map[string]any{
						"id":        "prin-alice",
						"tenant_id": "acme",
						"username":  "alice",
						"active":    true,
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case "/v1/auth/rbac/check":
			if rbacForce500.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var req struct {
				PrincipalID string `json:"principal_id"`
				RepoID      string `json:"repo_id"`
				MinimumRole string `json:"minimum_role"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			allowed := req.PrincipalID == "prin-alice" && req.RepoID == "acme/core" && (req.MinimumRole == "read" || req.MinimumRole == "write")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"allowed":        allowed,
				"effective_role": "write",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer authSrv.Close()

	remoteAuth, err := NewAuthServiceSSHAuthenticator(AuthServiceSSHConfig{
		BaseURL:    authSrv.URL,
		TenantID:   "acme",
		HTTPClient: authSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAuthServiceSSHAuthenticator: %v", err)
	}
	staticAuth, err := NewStaticAuthenticator(nil, []SSHKeyEntry{
		{Key: staticPub, Principal: Principal{ActorID: "ops-static", TenantID: "acme"}},
	})
	if err != nil {
		t.Fatalf("NewStaticAuthenticator: %v", err)
	}
	composedAuth := NewCompositeAuthenticator(staticAuth, staticAuth, remoteAuth)

	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	clk := &fakeClock{now: now}
	node := &mockGitNode{
		responseData: []byte("refs/heads/main\n0000"),
	}
	peerAddr, stopNode := startMockGRPCNode(t, node)
	defer stopNode()

	acmeCore := tenant.RepoKey{TenantID: "acme", RepoID: "core"}
	acmePrivate := tenant.RepoKey{TenantID: "acme", RepoID: "private"}
	metaStore := &stubMetaStore{
		metas: map[tenant.RepoKey]ddb.RepoMeta{
			acmeCore:    {Repo: acmeCore, HomeRegion: "us-east-1", FailoverEpoch: 1, RefShards: 4, ManifestShards: 4, WriteState: lease.ModeActive},
			acmePrivate: {Repo: acmePrivate, HomeRegion: "us-east-1", FailoverEpoch: 1, RefShards: 4, ManifestShards: 4, WriteState: lease.ModeActive},
		},
	}
	leaseStore := &stubLeaseStore{
		leases: map[tenant.RepoKey]lease.Lease{
			acmeCore: {
				Repo:       acmeCore,
				HomeRegion: "us-east-1",
				Epoch:      1,
				Mode:       lease.ModeActive,
				ExpiresAt:  now.Add(time.Minute),
				HolderID:   "ctrl-1",
			},
		},
	}
	verifier := lease.NewStoreVerifier(leaseStore, clk, 2*time.Second)
	resolver, err := NewResolver("us-east-1", metaStore, verifier, 30*time.Second, clk)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	dialer := NewGRPCNodeDialer()
	defer func() { _ = dialer.Close() }()
	proxy, err := NewWireProxy(dialer)
	if err != nil {
		t.Fatalf("NewWireProxy: %v", err)
	}
	hostKey, err := LoadOrGenerateHostKey("")
	if err != nil {
		t.Fatalf("LoadOrGenerateHostKey: %v", err)
	}
	sshSrv, err := NewSSHServer([]ssh.Signer{hostKey}, composedAuth, nil, resolver, NewRendezvousRouter([]string{peerAddr}), proxy, nil, slog.Default())
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	go func() { _ = sshSrv.Serve(ln) }()
	defer func() { _ = sshSrv.Close() }()

	dialSSH := func(signer ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{
			User:            "git",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         3 * time.Second,
		})
	}

	// 1. Unknown/revoked key rejected at handshake.
	if _, err := dialSSH(unknownSigner); err == nil {
		t.Fatal("expected unknown SSH key to be rejected")
	}

	// 2. Spoofed fingerprint with mismatched public key bytes rejected at handshake.
	if _, err := dialSSH(spoofSigner); err == nil {
		t.Fatal("expected mismatched public key bytes to be rejected")
	}

	// 3. Valid dynamic key connects and succeeds for authorized read & write.
	client, err := dialSSH(validSigner)
	if err != nil {
		t.Fatalf("dialSSH validSigner: %v", err)
	}
	defer func() { _ = client.Close() }()

	for _, tc := range []struct {
		cmd    string
		wantOp rpc.Operation
	}{
		{"git-upload-pack '/acme/core.git'", rpc.OpUploadPack},
		{"git-receive-pack '/acme/core.git'", rpc.OpReceivePack},
	} {
		sess, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession(%q): %v", tc.cmd, err)
		}
		var stdout, stderr bytes.Buffer
		sess.Stdout = &stdout
		sess.Stderr = &stderr
		if err := sess.Run(tc.cmd); err != nil {
			t.Fatalf("Run(%q) failed: %v (stderr=%q)", tc.cmd, err, stderr.String())
		}
		_ = sess.Close()
		meta, _ := node.snapshot()
		if meta.Operation != tc.wantOp || meta.RepoID != "core" {
			t.Fatalf("Run(%q) routed meta=%+v", tc.cmd, meta)
		}
	}

	// 4. Valid dynamic key + unauthorized repo -> uniform "fatal: repository not found\n".
	sessDeny, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession deny: %v", err)
	}
	var denyStderr bytes.Buffer
	sessDeny.Stderr = &denyStderr
	if err := sessDeny.Run("git-upload-pack '/acme/private.git'"); err == nil {
		t.Fatal("expected unauthorized repo to fail")
	}
	_ = sessDeny.Close()
	if denyStderr.String() != "fatal: repository not found\n" {
		t.Fatalf("expected uniform not found stderr, got %q", denyStderr.String())
	}

	// 5. stravin-auth RBAC 500 -> fail closed with uniform "fatal: repository not found\n".
	rbacForce500.Store(true)
	sess500, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession 500: %v", err)
	}
	var err500Stderr bytes.Buffer
	sess500.Stderr = &err500Stderr
	if err := sess500.Run("git-upload-pack '/acme/core.git'"); err == nil {
		t.Fatal("expected RBAC 500 to fail closed")
	}
	_ = sess500.Close()
	if err500Stderr.String() != "fatal: repository not found\n" {
		t.Fatalf("expected uniform not found stderr on 500, got %q", err500Stderr.String())
	}
	rbacForce500.Store(false)

	// 6. Static fallback key still works without dynamic RBAC.
	staticClient, err := dialSSH(staticSigner)
	if err != nil {
		t.Fatalf("dialSSH staticSigner: %v", err)
	}
	defer func() { _ = staticClient.Close() }()
	sessStatic, err := staticClient.NewSession()
	if err != nil {
		t.Fatalf("NewSession static: %v", err)
	}
	var staticStderr bytes.Buffer
	sessStatic.Stderr = &staticStderr
	if err := sessStatic.Run("git-upload-pack '/acme/private.git'"); err != nil {
		t.Fatalf("static key should bypass dynamic RBAC: %v (stderr=%q)", err, staticStderr.String())
	}
	_ = sessStatic.Close()

	// 7. stravin-auth unreachable -> RBAC fails closed and new SSH handshakes fail closed.
	authSrv.Close()
	sessDown, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession down: %v", err)
	}
	var downStderr bytes.Buffer
	sessDown.Stderr = &downStderr
	if err := sessDown.Run("git-upload-pack '/acme/core.git'"); err == nil {
		t.Fatal("expected unreachable stravin-auth RBAC to fail closed")
	}
	_ = sessDown.Close()
	if downStderr.String() != "fatal: repository not found\n" {
		t.Fatalf("expected uniform not found stderr when auth unreachable, got %q", downStderr.String())
	}
	if _, err := dialSSH(validSigner); err == nil {
		t.Fatal("expected SSH handshake to fail closed when stravin-auth unreachable")
	}
}
