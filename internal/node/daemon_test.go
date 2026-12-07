package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/crypto"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/storage/s3"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

func TestRunDaemon_FailClosedWithoutGRPCAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := RunDaemon(ctx, DaemonConfig{
		Region:     "us-east-1",
		GRPCAddr:   "127.0.0.1:0",
		HealthAddr: "127.0.0.1:0",
		CacheDir:   t.TempDir(),
	})
	if err == nil {
		t.Fatal("RunDaemon with empty GRPCTransport expected error, got nil")
	}
	if !strings.Contains(err.Error(), "grpc") {
		t.Fatalf("expected grpc transport config error, got: %v", err)
	}
}

func TestLoadDaemonConfigFromEnv_GRPCTransport(t *testing.T) {
	t.Setenv("STRAVIN_INTERNAL_GRPC_TOKEN", "dev-secret")
	t.Setenv("STRAVIN_GRPC_TLS_CERT", "/etc/tls/node.crt")
	t.Setenv("STRAVIN_GRPC_TLS_KEY", "/etc/tls/node.key")
	t.Setenv("STRAVIN_GRPC_TLS_CA", "/etc/tls/ca.crt")
	t.Setenv("STRAVIN_GRPC_ALLOW_INSECURE", "true")

	cfg := LoadDaemonConfigFromEnv()
	if cfg.GRPCTransport.Token != "dev-secret" {
		t.Fatalf("Token = %q, want %q", cfg.GRPCTransport.Token, "dev-secret")
	}
	if cfg.GRPCTransport.TLSCertFile != "/etc/tls/node.crt" {
		t.Fatalf("TLSCertFile = %q, want %q", cfg.GRPCTransport.TLSCertFile, "/etc/tls/node.crt")
	}
	if cfg.GRPCTransport.TLSKeyFile != "/etc/tls/node.key" {
		t.Fatalf("TLSKeyFile = %q, want %q", cfg.GRPCTransport.TLSKeyFile, "/etc/tls/node.key")
	}
	if cfg.GRPCTransport.TLSCAFile != "/etc/tls/ca.crt" {
		t.Fatalf("TLSCAFile = %q, want %q", cfg.GRPCTransport.TLSCAFile, "/etc/tls/ca.crt")
	}
	if !cfg.GRPCTransport.AllowInsecure {
		t.Fatal("AllowInsecure = false, want true")
	}
}

func TestLoadDaemonConfigFromEnvGitExecDefaults(t *testing.T) {
	t.Setenv("STRAVIN_GITEXEC_ENABLE_NAMESPACES", "")
	t.Setenv("STRAVIN_GITEXEC_ENABLE_CGROUP", "")
	t.Setenv("STRAVIN_GITEXEC_CGROUP_ROOT", "")
	t.Setenv("STRAVIN_GITEXEC_MEMORY_MAX_BYTES", "")
	t.Setenv("STRAVIN_GITEXEC_CPU_QUOTA", "")
	t.Setenv("STRAVIN_GITEXEC_PIDS_MAX", "")
	t.Setenv("STRAVIN_GITEXEC_TIMEOUT", "")

	cfg := LoadDaemonConfigFromEnv()

	if !cfg.GitExec.Sandbox.EnableNamespaces {
		t.Error("expected stravin-node default GitExec.Sandbox.EnableNamespaces = true")
	}
	if !cfg.GitExec.Sandbox.EnableCgroup {
		t.Error("expected stravin-node default GitExec.Sandbox.EnableCgroup = true")
	}
	if cfg.GitExec.Sandbox.MemoryMaxBytes <= 0 {
		t.Errorf("expected positive default MemoryMaxBytes, got %d", cfg.GitExec.Sandbox.MemoryMaxBytes)
	}
	if cfg.GitExec.Sandbox.CPUQuota == "" {
		t.Error("expected non-empty default CPUQuota")
	}
	if cfg.GitExec.Sandbox.PidsMax <= 0 {
		t.Errorf("expected positive default PidsMax, got %d", cfg.GitExec.Sandbox.PidsMax)
	}
	if cfg.GitExec.DefaultTimeout != defaultGitExecTimeout {
		t.Errorf("DefaultTimeout = %v, want %v", cfg.GitExec.DefaultTimeout, defaultGitExecTimeout)
	}
}

func TestLoadDaemonConfigFromEnvGitExecOverrides(t *testing.T) {
	t.Setenv("STRAVIN_GITEXEC_ENABLE_NAMESPACES", "false")
	t.Setenv("STRAVIN_GITEXEC_ENABLE_CGROUP", "false")
	t.Setenv("STRAVIN_GITEXEC_MEMORY_MAX_BYTES", "268435456")
	t.Setenv("STRAVIN_GITEXEC_CPU_QUOTA", "100000 100000")
	t.Setenv("STRAVIN_GITEXEC_PIDS_MAX", "32")
	t.Setenv("STRAVIN_GITEXEC_TIMEOUT", "90s")

	cfg := LoadDaemonConfigFromEnv()

	if cfg.GitExec.Sandbox.EnableNamespaces {
		t.Error("expected EnableNamespaces = false when overridden")
	}
	if cfg.GitExec.Sandbox.EnableCgroup {
		t.Error("expected EnableCgroup = false when overridden")
	}
	if cfg.GitExec.Sandbox.MemoryMaxBytes != 268435456 {
		t.Errorf("MemoryMaxBytes = %d, want 268435456", cfg.GitExec.Sandbox.MemoryMaxBytes)
	}
	if cfg.GitExec.Sandbox.CPUQuota != "100000 100000" {
		t.Errorf("CPUQuota = %q, want %q", cfg.GitExec.Sandbox.CPUQuota, "100000 100000")
	}
	if cfg.GitExec.Sandbox.PidsMax != 32 {
		t.Errorf("PidsMax = %d, want 32", cfg.GitExec.Sandbox.PidsMax)
	}
	if cfg.GitExec.DefaultTimeout != 90*time.Second {
		t.Errorf("DefaultTimeout = %v, want 90s", cfg.GitExec.DefaultTimeout)
	}
}

func TestResolveGitExecConfigZeroValueUsesSecureDefaults(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	resolved := resolveGitExecConfig(gitexec.Config{}, logger)

	if !resolved.Sandbox.EnableNamespaces || !resolved.Sandbox.EnableCgroup {
		t.Errorf("expected secure sandbox defaults for zero-value Config, got %+v", resolved.Sandbox)
	}
	if resolved.DefaultTimeout != defaultGitExecTimeout {
		t.Errorf("DefaultTimeout = %v, want %v", resolved.DefaultTimeout, defaultGitExecTimeout)
	}
	if resolved.Logger != logger {
		t.Error("expected logger to be wired into resolved gitexec.Config")
	}
}

type stubS3API struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (s *stubS3API) PutObject(_ context.Context, in *awss3.PutObjectInput, _ ...func(*awss3.Options)) (*awss3.PutObjectOutput, error) {
	b, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objects == nil {
		s.objects = make(map[string][]byte)
	}
	s.objects[aws.ToString(in.Key)] = b
	return &awss3.PutObjectOutput{}, nil
}

func (s *stubS3API) GetObject(_ context.Context, in *awss3.GetObjectInput, _ ...func(*awss3.Options)) (*awss3.GetObjectOutput, error) {
	s.mu.Lock()
	b := append([]byte(nil), s.objects[aws.ToString(in.Key)]...)
	s.mu.Unlock()
	return &awss3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(b))}, nil
}

func (s *stubS3API) HeadObject(_ context.Context, _ *awss3.HeadObjectInput, _ ...func(*awss3.Options)) (*awss3.HeadObjectOutput, error) {
	return &awss3.HeadObjectOutput{}, nil
}

func (s *stubS3API) DeleteObject(_ context.Context, _ *awss3.DeleteObjectInput, _ ...func(*awss3.Options)) (*awss3.DeleteObjectOutput, error) {
	return &awss3.DeleteObjectOutput{}, nil
}

func (s *stubS3API) ListObjectsV2(_ context.Context, _ *awss3.ListObjectsV2Input, _ ...func(*awss3.Options)) (*awss3.ListObjectsV2Output, error) {
	return &awss3.ListObjectsV2Output{}, nil
}

type stubKMSAPI struct {
	dek []byte
}

func (k *stubKMSAPI) GenerateDataKey(_ context.Context, _ *kms.GenerateDataKeyInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyOutput, error) {
	return &kms.GenerateDataKeyOutput{
		Plaintext:      append([]byte(nil), k.dek...),
		CiphertextBlob: []byte("node-wrapped-dek"),
	}, nil
}

func (k *stubKMSAPI) Decrypt(_ context.Context, _ *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return &kms.DecryptOutput{Plaintext: append([]byte(nil), k.dek...)}, nil
}

func TestLoadDaemonConfigFromEnv_KMSKeyID(t *testing.T) {
	t.Setenv("STRAVIN_KMS_KEY_ID", "")
	if cfg := LoadDaemonConfigFromEnv(); cfg.KMSKeyID != "" {
		t.Fatalf("KMSKeyID = %q, want empty", cfg.KMSKeyID)
	}

	t.Setenv("STRAVIN_KMS_KEY_ID", "alias/stravin-local-dev")
	if cfg := LoadDaemonConfigFromEnv(); cfg.KMSKeyID != "alias/stravin-local-dev" {
		t.Fatalf("KMSKeyID = %q, want %q", cfg.KMSKeyID, "alias/stravin-local-dev")
	}
}

func TestBuildS3Store_KMSEnvelopeWiringAndFailClosed(t *testing.T) {
	t.Run("wires_kms_cipher_when_key_set", func(t *testing.T) {
		s3API := &stubS3API{}
		kmsAPI := &stubKMSAPI{dek: bytes.Repeat([]byte{0x11}, 32)}
		store, err := buildS3Store(s3API, "git-objects-us-east-1", kmsAPI, "alias/stravin-local-dev")
		if err != nil {
			t.Fatalf("buildS3Store: %v", err)
		}

		rk, err := tenant.NewRepoKey("acme", "core")
		if err != nil {
			t.Fatalf("NewRepoKey: %v", err)
		}
		packSHA := strings.Repeat("a", 64)
		plain := []byte("PACK\x00\x00\x00\x02node-secret-pack")
		if err := store.PutPack(context.Background(), rk, packSHA, plain, []byte("IDX")); err != nil {
			t.Fatalf("PutPack: %v", err)
		}
		packKey, _ := s3.PackKey(rk, packSHA)
		raw := s3API.objects[packKey]
		if bytes.HasPrefix(raw, []byte("PACK")) || bytes.Contains(raw, plain) {
			t.Fatal("expected envelope-encrypted pack in S3, found plaintext")
		}
		got, err := store.GetPack(context.Background(), rk, packSHA)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("GetPack = %q, err=%v", got, err)
		}
	})

	t.Run("fails_closed_on_invalid_kms_config", func(t *testing.T) {
		if _, err := buildS3Store(&stubS3API{}, "git-objects-us-east-1", nil, "alias/stravin-local-dev"); !errors.Is(err, crypto.ErrInvalidInput) {
			t.Fatalf("nil kms client err = %v, want crypto.ErrInvalidInput", err)
		}
		kmsAPI := &stubKMSAPI{dek: bytes.Repeat([]byte{0x11}, 32)}
		if _, err := buildS3Store(&stubS3API{}, "git-objects-us-east-1", kmsAPI, "   "); !errors.Is(err, crypto.ErrInvalidInput) {
			t.Fatalf("whitespace kms key err = %v, want crypto.ErrInvalidInput", err)
		}
	})
}

func TestRunDaemon_FailClosedOnInvalidKMSKeyID(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	err := RunDaemon(context.Background(), DaemonConfig{
		Region:     "us-east-1",
		GRPCAddr:   "127.0.0.1:0",
		HealthAddr: "127.0.0.1:0",
		CacheDir:   t.TempDir(),
		KMSKeyID:   "   ",
		GRPCTransport: rpc.TransportConfig{
			Token:         "test-token",
			AllowInsecure: true,
		},
	})
	if !errors.Is(err, crypto.ErrInvalidInput) {
		t.Fatalf("RunDaemon(whitespace KMSKeyID) err = %v, want crypto.ErrInvalidInput", err)
	}
}

func TestLoadDaemonConfigFromEnv_TelemetryShutdownTimeout(t *testing.T) {
	t.Setenv("STRAVIN_OTEL_SHUTDOWN_TIMEOUT", "")
	if got := LoadDaemonConfigFromEnv().TelemetryShutdownTimeout; got != 5*time.Second {
		t.Fatalf("default TelemetryShutdownTimeout = %v, want 5s", got)
	}

	t.Setenv("STRAVIN_OTEL_SHUTDOWN_TIMEOUT", "11s")
	if got := LoadDaemonConfigFromEnv().TelemetryShutdownTimeout; got != 11*time.Second {
		t.Fatalf("override TelemetryShutdownTimeout = %v, want 11s", got)
	}
}

func TestLoadDaemonConfigFromEnv_UploadPackLimits(t *testing.T) {
	t.Run("defaults when unset", func(t *testing.T) {
		t.Setenv("STRAVIN_NODE_MAX_UPLOAD_PACKS", "")
		t.Setenv("STRAVIN_NODE_UPLOAD_PACK_QUEUE_TIMEOUT", "")

		cfg := LoadDaemonConfigFromEnv()
		wantMax := defaultMaxUploadPacks()
		if cfg.MaxUploadPacks != wantMax || cfg.MaxUploadPacks < 2 {
			t.Errorf("MaxUploadPacks = %d, want %d (>=2)", cfg.MaxUploadPacks, wantMax)
		}
		if cfg.UploadPackQueueTimeout != 15*time.Second {
			t.Errorf("UploadPackQueueTimeout = %v, want 15s", cfg.UploadPackQueueTimeout)
		}
	})

	t.Run("valid overrides", func(t *testing.T) {
		t.Setenv("STRAVIN_NODE_MAX_UPLOAD_PACKS", "6")
		t.Setenv("STRAVIN_NODE_UPLOAD_PACK_QUEUE_TIMEOUT", "25s")

		cfg := LoadDaemonConfigFromEnv()
		if cfg.MaxUploadPacks != 6 {
			t.Errorf("MaxUploadPacks = %d, want 6", cfg.MaxUploadPacks)
		}
		if cfg.UploadPackQueueTimeout != 25*time.Second {
			t.Errorf("UploadPackQueueTimeout = %v, want 25s", cfg.UploadPackQueueTimeout)
		}
	})

	t.Run("invalid values fall back to defaults", func(t *testing.T) {
		t.Setenv("STRAVIN_NODE_MAX_UPLOAD_PACKS", "0")
		t.Setenv("STRAVIN_NODE_UPLOAD_PACK_QUEUE_TIMEOUT", "-3s")

		cfg := LoadDaemonConfigFromEnv()
		if cfg.MaxUploadPacks != defaultMaxUploadPacks() {
			t.Errorf("MaxUploadPacks = %d, want default %d", cfg.MaxUploadPacks, defaultMaxUploadPacks())
		}
		if cfg.UploadPackQueueTimeout != defaultUploadPackQueueTimeout {
			t.Errorf("UploadPackQueueTimeout = %v, want default %v", cfg.UploadPackQueueTimeout, defaultUploadPackQueueTimeout)
		}
	})
}

func TestParseUploadPackLimitsFromEnv_ValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		maxEnv  string
		waitEnv string
	}{
		{name: "max zero", maxEnv: "0", waitEnv: "15s"},
		{name: "max negative", maxEnv: "-4", waitEnv: "15s"},
		{name: "max non-integer", maxEnv: "abc", waitEnv: "15s"},
		{name: "timeout zero", maxEnv: "2", waitEnv: "0s"},
		{name: "timeout negative", maxEnv: "2", waitEnv: "-1s"},
		{name: "timeout invalid", maxEnv: "2", waitEnv: "soon"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("STRAVIN_NODE_MAX_UPLOAD_PACKS", tc.maxEnv)
			t.Setenv("STRAVIN_NODE_UPLOAD_PACK_QUEUE_TIMEOUT", tc.waitEnv)
			if _, _, err := ParseUploadPackLimitsFromEnv(); err == nil {
				t.Errorf("ParseUploadPackLimitsFromEnv(max=%q, timeout=%q) = nil, want error", tc.maxEnv, tc.waitEnv)
			}
		})
	}
}

func TestLoadDaemonConfigFromEnv_AuthURL(t *testing.T) {
	t.Setenv("STRAVIN_AUTH_URL", "")
	if cfg := LoadDaemonConfigFromEnv(); cfg.AuthURL != "" {
		t.Fatalf("AuthURL = %q, want empty", cfg.AuthURL)
	}

	t.Setenv("STRAVIN_AUTH_URL", "  http://stravin-auth.internal:8080/  ")
	if cfg := LoadDaemonConfigFromEnv(); cfg.AuthURL != "http://stravin-auth.internal:8080/" {
		t.Fatalf("AuthURL = %q, want %q", cfg.AuthURL, "http://stravin-auth.internal:8080/")
	}
}

func TestDaemon_SignatureVerifierWiringAndRequiredSignatures(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	pubKey := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))

	var (
		authMu     sync.Mutex
		keyRevoked bool
	)
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth/signing-keys/resolve" {
			http.NotFound(w, r)
			return
		}
		tenantID := strings.TrimSpace(r.Header.Get("X-Stravin-Tenant-ID"))
		if tenantID == "" {
			http.Error(w, "missing X-Stravin-Tenant-ID", http.StatusBadRequest)
			return
		}
		var req struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Fingerprint) == "" {
			http.Error(w, "fingerprint is required", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		authMu.Lock()
		isRevoked := keyRevoked
		authMu.Unlock()
		if tenantID != "acme" || req.Fingerprint != fp || isRevoked {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"id":                  "sshk_dev",
					"kind":                "ssh",
					"principal_id":        "usr_dev",
					"fingerprint":         fp,
					"public_key_material": pubKey,
					"key_rev_epoch":       1,
				},
			},
		})
	}))
	defer authSrv.Close()

	// Unconfigured AuthURL -> nil verifier.
	t.Setenv("STRAVIN_AUTH_URL", "")
	if got := resolveSignatureVerifier(LoadDaemonConfigFromEnv()); got != nil {
		t.Fatalf("resolveSignatureVerifier(empty) = %v, want nil", got)
	}

	// Configured STRAVIN_AUTH_URL -> wired into ReceivePackHandler, GitDataServer, and GateOpsServer.
	t.Setenv("STRAVIN_AUTH_URL", authSrv.URL)
	cfg := LoadDaemonConfigFromEnv()
	sigVerifier := resolveSignatureVerifier(cfg)
	if sigVerifier == nil {
		t.Fatal("resolveSignatureVerifier(STRAVIN_AUTH_URL) = nil, want non-nil")
	}

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	metaStore := newFakeMetadataStore()
	packFetcher := newFakePackFetcher()
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 5 * time.Second})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitExec,
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	defer mat.Close()

	committer := &fakeMergeCommitter{metaStore: metaStore}
	packPutter := &fakeInitPackStore{fetcher: packFetcher}
	refresher, err := NewLeaseRefresher(LeaseRefresherConfig{
		Store:  &fakeRegionalLeaseStore{},
		Region: "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewLeaseRefresher: %v", err)
	}

	rpHandler, err := NewReceivePackHandler(ReceivePackConfig{
		Materializer:      mat,
		Cache:             nvmeCache,
		Packs:             packPutter,
		Committer:         committer,
		LeaseRefresher:    refresher,
		SignatureVerifier: sigVerifier,
		Region:            "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewReceivePackHandler: %v", err)
	}
	if rpHandler.sigVerifier != sigVerifier {
		t.Fatal("ReceivePackHandler.sigVerifier not wired")
	}

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:      mat,
		GitDataExec:       gitExec,
		Cache:             nvmeCache,
		Packs:             packPutter,
		Committer:         committer,
		SignatureVerifier: sigVerifier,
		Region:            "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}
	if gitDataSrv.sigVerifier != sigVerifier {
		t.Fatal("GitDataServer.sigVerifier not wired")
	}

	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:      mat,
		Committer:         committer,
		SignatureVerifier: sigVerifier,
		Region:            "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}
	if gateOpsSrv.sigVerifier != sigVerifier {
		t.Fatal("GateOpsServer.sigVerifier not wired")
	}

	// End-to-end verification: validly SSH-signed commit and annotated tag pass required_signatures
	// via the daemon-configured HTTP signing-key resolver, while unsigned objects are rejected.
	treeObj := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(nil))
	unsignedCommit := makeBenchCommit(treeObj.OID, nil, "unsigned\n")

	signedCommitPayload := fmt.Sprintf("tree %s\nauthor Dev <dev@acme.io> 1000 +0000\ncommitter Dev <dev@acme.io> 1000 +0000\n\nsigned commit\n", treeObj.OID.String())
	commitArmor := strings.ReplaceAll(makePhase6SSHSIGArmor(t, signer, []byte(signedCommitPayload)), "\n", "\n ")
	signedCommitRaw := fmt.Sprintf("tree %s\nauthor Dev <dev@acme.io> 1000 +0000\ncommitter Dev <dev@acme.io> 1000 +0000\ngpgsig %s\n\nsigned commit\n", treeObj.OID.String(), commitArmor)
	signedCommit := makeBenchObj(pack.ObjCommit, []byte(signedCommitRaw))

	signedTagPayload := fmt.Sprintf("object %s\ntype commit\ntag v2.0.0\ntagger Dev <dev@acme.io> 1000 +0000\n\nRelease v2.0.0\n", unsignedCommit.OID.String())
	signedTag := makeBenchObj(pack.ObjTag, []byte(signedTagPayload+makePhase6SSHSIGArmor(t, signer, []byte(signedTagPayload))+"\n"))

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			treeObj.OID:        treeObj,
			unsignedCommit.OID: unsignedCommit,
			signedCommit.OID:   signedCommit,
			signedTag.OID:      signedTag,
		},
	}
	reader := NewPackObjectReaderAdapterWithSignatures(pack.NewPackReader(parsed, nil), sigVerifier, "acme")

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "core",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-branch-sig",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/main"}},
				Rules:          []ruleset.Rule{{RuleID: "r-branch-sig", Type: ruleset.RuleRequiredSignatures, BypassPolicy: ruleset.BypassPolicyNone}},
			},
			{
				RulesetID:      "rs-tag-sig",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryTag,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/tags/v*"}},
				Rules:          []ruleset.Rule{{RuleID: "r-tag-sig", Type: ruleset.RuleRequiredSignatures, BypassPolicy: ruleset.BypassPolicyNone}},
			},
		},
	}
	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)

	resCommit, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{{Ref: "refs/heads/main", OldOIDHex: ddb.ZeroOID, NewOIDHex: signedCommit.OID.String()}},
	}, reader)
	if err != nil || !resCommit.Allowed {
		t.Fatalf("signed commit EvaluatePush = (%+v, %v), want allowed", resCommit, err)
	}

	resTag, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{{Ref: "refs/tags/v2.0.0", OldOIDHex: ddb.ZeroOID, NewOIDHex: signedTag.OID.String()}},
	}, reader)
	if err != nil || !resTag.Allowed {
		t.Fatalf("signed tag EvaluatePush = (%+v, %v), want allowed", resTag, err)
	}

	resUnsigned, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{{Ref: "refs/heads/main", OldOIDHex: ddb.ZeroOID, NewOIDHex: unsignedCommit.OID.String()}},
	}, reader)
	if err != nil || resUnsigned.Allowed {
		t.Fatalf("unsigned commit EvaluatePush = (%+v, %v), want rejected", resUnsigned, err)
	}

	// Unknown/unregistered SSH key -> stravin-auth returns 200 {"keys": []} -> rejected.
	_, unknownPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(unknown): %v", err)
	}
	unknownSigner, err := ssh.NewSignerFromKey(unknownPriv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(unknown): %v", err)
	}
	unknownCommitPayload := fmt.Sprintf("tree %s\nauthor Dev <dev@acme.io> 1001 +0000\ncommitter Dev <dev@acme.io> 1001 +0000\n\nunknown key commit\n", treeObj.OID.String())
	unknownArmor := strings.ReplaceAll(makePhase6SSHSIGArmor(t, unknownSigner, []byte(unknownCommitPayload)), "\n", "\n ")
	unknownCommitRaw := fmt.Sprintf("tree %s\nauthor Dev <dev@acme.io> 1001 +0000\ncommitter Dev <dev@acme.io> 1001 +0000\ngpgsig %s\n\nunknown key commit\n", treeObj.OID.String(), unknownArmor)
	unknownCommit := makeBenchObj(pack.ObjCommit, []byte(unknownCommitRaw))
	parsed.Objects[unknownCommit.OID] = unknownCommit

	resUnknown, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{{Ref: "refs/heads/main", OldOIDHex: ddb.ZeroOID, NewOIDHex: unknownCommit.OID.String()}},
	}, reader)
	if err != nil || resUnknown.Allowed {
		t.Fatalf("unregistered key commit EvaluatePush = (%+v, %v), want rejected", resUnknown, err)
	}

	// Revoked SSH key -> cache evicted and stravin-auth returns 200 {"keys": []} -> previously valid commit rejected.
	authMu.Lock()
	keyRevoked = true
	authMu.Unlock()
	sigVerifier.HandleRevocationEvent(wasm.EventSSHSigningKeyRevoked, "acme", fp)

	resRevoked, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID: "acme", RepoID: "core", DefaultBranch: "refs/heads/main", Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{{Ref: "refs/heads/main", OldOIDHex: ddb.ZeroOID, NewOIDHex: signedCommit.OID.String()}},
	}, reader)
	if err != nil || resRevoked.Allowed {
		t.Fatalf("revoked key commit EvaluatePush = (%+v, %v), want rejected", resRevoked, err)
	}
}
