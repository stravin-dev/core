package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/edge"
	"stravin.dev/core/internal/rpc"
)

func TestLoadAuthenticatorFromEnv_StaticDefaultAndJWKSMode(t *testing.T) {
	t.Run("defaults to StaticAuthenticator when JWKS not configured", func(t *testing.T) {
		t.Setenv("STRAVIN_AUTH_MODE", "")
		t.Setenv("STRAVIN_AUTH_JWKS_URL", "")
		t.Setenv("STRAVIN_AUTH_JWKS_STATIC", "")
		t.Setenv("STRAVIN_AUTH_TOKENS", "acme:alice:local-dev-tok")

		auth, cleanup, err := loadAuthenticatorFromEnv(context.Background(), slog.Default())
		if err != nil {
			t.Fatalf("loadAuthenticatorFromEnv: %v", err)
		}
		defer cleanup()

		if _, ok := auth.(*edge.StaticAuthenticator); !ok {
			t.Fatalf("expected *edge.StaticAuthenticator, got %T", auth)
		}
		p, err := auth.AuthenticateToken(context.Background(), "local-dev-tok")
		if err != nil || p.TenantID != "acme" || p.ActorID != "alice" {
			t.Fatalf("unexpected static auth result: principal=%+v err=%v", p, err)
		}
	})

	t.Run("selects JWKSAuthenticator when static JWKS is configured", func(t *testing.T) {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		jwksBytes, err := json.Marshal(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "OKP",
					"crv": "Ed25519",
					"kid": "kid-1",
					"use": "sig",
					"alg": "EdDSA",
					"x":   base64.RawURLEncoding.EncodeToString(pub),
				},
			},
		})
		if err != nil {
			t.Fatalf("marshal jwks: %v", err)
		}

		t.Setenv("STRAVIN_AUTH_MODE", "jwks")
		t.Setenv("STRAVIN_AUTH_JWKS_STATIC", string(jwksBytes))
		t.Setenv("STRAVIN_AUTH_JWKS_URL", "")
		t.Setenv("STRAVIN_AUTH_VALKEY_ADDR", "")

		auth, cleanup, err := loadAuthenticatorFromEnv(context.Background(), slog.Default())
		if err != nil {
			t.Fatalf("loadAuthenticatorFromEnv(jwks): %v", err)
		}
		defer cleanup()

		if _, ok := auth.(*edge.JWKSAuthenticator); !ok {
			t.Fatalf("expected *edge.JWKSAuthenticator, got %T", auth)
		}
	})

	t.Run("rejects unknown STRAVIN_AUTH_MODE", func(t *testing.T) {
		t.Setenv("STRAVIN_AUTH_MODE", "magic")
		if _, _, err := loadAuthenticatorFromEnv(context.Background(), slog.Default()); err == nil {
			t.Fatal("expected error for unsupported STRAVIN_AUTH_MODE")
		}
	})

	t.Run("wires STRAVIN_AUTH_URL and composes with static SSH keys", func(t *testing.T) {
		pubDynRaw, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey dyn: %v", err)
		}
		pubDyn, err := ssh.NewPublicKey(pubDynRaw)
		if err != nil {
			t.Fatalf("NewPublicKey dyn: %v", err)
		}
		pubStaticRaw, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey static: %v", err)
		}
		pubStatic, err := ssh.NewPublicKey(pubStaticRaw)
		if err != nil {
			t.Fatalf("NewPublicKey static: %v", err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/auth/ssh/resolve":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"key": map[string]any{
						"tenant_id":           "default",
						"principal_id":        "prin-1",
						"public_key_material": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubDyn))),
					},
					"principal": map[string]any{
						"id":        "prin-1",
						"tenant_id": "default",
						"active":    true,
					},
				})
			case "/v1/auth/rbac/check":
				_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "effective_role": "read"})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("STRAVIN_AUTH_MODE", "static")
		t.Setenv("STRAVIN_AUTH_URL", srv.URL)
		t.Setenv("STRAVIN_AUTH_TENANT_ID", "")
		t.Setenv("STRAVIN_AUTH_TOKENS", "default:alice:tok")
		t.Setenv("STRAVIN_SSH_AUTHORIZED_KEYS", fmt.Sprintf("%s default:static-ops", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubStatic)))))

		auth, cleanup, err := loadAuthenticatorFromEnv(context.Background(), slog.Default())
		if err != nil {
			t.Fatalf("loadAuthenticatorFromEnv: %v", err)
		}
		defer cleanup()

		pStatic, err := auth.AuthenticateSSHKey(context.Background(), pubStatic)
		if err != nil || pStatic.ActorID != "static-ops" || pStatic.DynamicRBAC {
			t.Fatalf("unexpected static ssh principal: %+v err=%v", pStatic, err)
		}
		pDyn, err := auth.AuthenticateSSHKey(context.Background(), pubDyn)
		if err != nil || pDyn.ActorID != "prin-1" || !pDyn.DynamicRBAC {
			t.Fatalf("unexpected dynamic ssh principal: %+v err=%v", pDyn, err)
		}
		authorizer, ok := auth.(edge.SSHRepoAuthorizer)
		if !ok {
			t.Fatalf("expected authenticator %T to implement edge.SSHRepoAuthorizer", auth)
		}
		if err := authorizer.AuthorizeSSHRepo(context.Background(), pDyn, "default/core", rpc.OpUploadPack); err != nil {
			t.Fatalf("AuthorizeSSHRepo: %v", err)
		}
	})
}

func TestInitPackCacheFromEnv_S3GatingAndKMSFailClosed(t *testing.T) {
	awsCfg := aws.Config{Region: "us-east-1"}

	t.Run("does not implicitly enable S3 pack cache when only STRAVIN_S3_BUCKET is set", func(t *testing.T) {
		t.Setenv("STRAVIN_PACK_CACHE_VALKEY_ADDR", "")
		t.Setenv("STRAVIN_S3_BUCKET", "git-objects-us-east-1")
		t.Setenv("STRAVIN_PACK_CACHE_S3_ENABLED", "")
		t.Setenv("STRAVIN_KMS_KEY_ID", "")

		coord, cleanup, err := initPackCacheFromEnv(awsCfg, nil, slog.Default())
		if err != nil {
			t.Fatalf("initPackCacheFromEnv: %v", err)
		}
		defer cleanup()
		if coord != nil {
			t.Fatal("expected nil PackCacheCoordinator when STRAVIN_PACK_CACHE_S3_ENABLED is not true")
		}
	})

	t.Run("fails closed when S3 pack cache enabled and STRAVIN_KMS_KEY_ID is whitespace-only", func(t *testing.T) {
		t.Setenv("STRAVIN_PACK_CACHE_VALKEY_ADDR", "")
		t.Setenv("STRAVIN_S3_BUCKET", "git-objects-us-east-1")
		t.Setenv("STRAVIN_PACK_CACHE_S3_ENABLED", "true")
		t.Setenv("STRAVIN_KMS_KEY_ID", "   ")

		if _, _, err := initPackCacheFromEnv(awsCfg, nil, slog.Default()); err == nil {
			t.Fatal("expected fail-closed error when STRAVIN_KMS_KEY_ID is whitespace-only")
		}
	})

	t.Run("enables S3 pack cache with KMS cipher when explicitly opted in", func(t *testing.T) {
		t.Setenv("STRAVIN_PACK_CACHE_VALKEY_ADDR", "")
		t.Setenv("STRAVIN_S3_BUCKET", "git-objects-us-east-1")
		t.Setenv("STRAVIN_PACK_CACHE_S3_ENABLED", "true")
		t.Setenv("STRAVIN_KMS_KEY_ID", "alias/stravin-local-dev")

		coord, cleanup, err := initPackCacheFromEnv(awsCfg, nil, slog.Default())
		if err != nil {
			t.Fatalf("initPackCacheFromEnv: %v", err)
		}
		defer cleanup()
		if coord == nil {
			t.Fatal("expected non-nil PackCacheCoordinator when STRAVIN_PACK_CACHE_S3_ENABLED=true")
		}
	})
}
