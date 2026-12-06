package ruleset

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"stravin.dev/core/internal/jwks"
)

type staticKeyProvider map[string]jwks.JWK

func (s staticKeyProvider) ResolveKey(_ context.Context, kid string) (jwks.JWK, error) {
	k, ok := s[kid]
	if !ok {
		return jwks.JWK{}, jwks.ErrKeyNotFound
	}
	return k, nil
}

func sampleRepoPolicy(tenantID, repoID string) PolicyData {
	return PolicyData{
		SchemaVersion: PolicySchemaVersionV1,
		TenantID:      tenantID,
		ScopeType:     ScopeTypeRepo,
		ScopeID:       repoID,
		Rulesets: []Ruleset{
			{
				RulesetID:      "rs-main",
				PolicyVersion:  1,
				TargetCategory: CategoryBranch,
				Enforcement:    EnforcementActive,
				RefSelector:    RefSelector{Include: []string{SelectorDefaultBranch}},
				Rules: []Rule{
					{RuleID: "r-del", Type: RuleDeletion, BypassPolicy: BypassPolicyNone},
				},
			},
		},
	}
}

func TestEnvelopeVerifier_Ed25519AndES256(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}

	keys := staticKeyProvider{
		"gate-ed-1": {Kid: "gate-ed-1", Alg: "EdDSA", PublicKey: edPub},
		"gate-ec-1": {Kid: "gate-ec-1", Alg: "ES256", PublicKey: &ecPriv.PublicKey},
	}
	verifier, err := NewEnvelopeVerifier(keys, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	policy := sampleRepoPolicy("acme", "payments")
	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "payments"}

	rawEd, shaEd, err := SignPolicyEnvelopeEd25519(policy, "gate-ed-1", edPriv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	gotEd, gotSHA, err := verifier.Verify(context.Background(), rawEd, scope, shaEd)
	if err != nil {
		t.Fatalf("Verify(EdDSA): %v", err)
	}
	if gotSHA != shaEd || gotEd.BundleSHA256 != shaEd || len(gotEd.Rulesets) != 1 {
		t.Fatalf("unexpected verified EdDSA policy: sha=%s policy=%+v", gotSHA, gotEd)
	}

	rawEC, shaEC, err := SignPolicyEnvelopeES256(policy, "gate-ec-1", ecPriv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeES256: %v", err)
	}
	gotEC, gotECSHA, err := verifier.Verify(context.Background(), rawEC, scope, shaEC)
	if err != nil {
		t.Fatalf("Verify(ES256): %v", err)
	}
	if gotECSHA != shaEC || gotEC.TenantID != "acme" {
		t.Fatalf("unexpected verified ES256 policy: sha=%s policy=%+v", gotECSHA, gotEC)
	}
}

func TestEnvelopeVerifier_SecurityFailClosed(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	keys := staticKeyProvider{
		"gate-k1": {Kid: "gate-k1", Alg: "EdDSA", PublicKey: edPub},
	}
	verifier, err := NewEnvelopeVerifier(keys, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	policy := sampleRepoPolicy("acme", "payments")
	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "payments"}
	raw, sha, err := SignPolicyEnvelopeEd25519(policy, "gate-k1", edPriv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}

	t.Run("tampered signature rejected", func(t *testing.T) {
		var env PolicyEnvelope
		_ = json.Unmarshal(raw, &env)
		sig, _ := base64.RawURLEncoding.DecodeString(env.SignatureB64)
		sig[0] ^= 0xFF
		env.SignatureB64 = base64.RawURLEncoding.EncodeToString(sig)
		tampered, _ := json.Marshal(env)
		if _, _, err := verifier.Verify(context.Background(), tampered, scope, sha); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify(tampered sig) = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered payload rejected", func(t *testing.T) {
		var env PolicyEnvelope
		_ = json.Unmarshal(raw, &env)
		var modified PolicyData
		_ = json.Unmarshal(env.Payload, &modified)
		modified.Rulesets[0].Enforcement = EnforcementDisabled
		env.Payload, _ = json.Marshal(modified)
		tampered, _ := json.Marshal(env)
		if _, _, err := verifier.Verify(context.Background(), tampered, scope, sha); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("Verify(tampered payload) = %v, want ErrDigestMismatch", err)
		}
	})

	t.Run("pointer bundle_sha256 mismatch rejected", func(t *testing.T) {
		wrongSHA := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		if _, _, err := verifier.Verify(context.Background(), raw, scope, wrongSHA); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("Verify(wrong pointer sha) = %v, want ErrDigestMismatch", err)
		}
	})

	t.Run("unknown kid rejected", func(t *testing.T) {
		rawUnknown, shaUnknown, err := SignPolicyEnvelopeEd25519(policy, "unknown-kid", edPriv)
		if err != nil {
			t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
		}
		if _, _, err := verifier.Verify(context.Background(), rawUnknown, scope, shaUnknown); !errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("Verify(unknown kid) = %v, want ErrUnknownKeyID", err)
		}
	})

	t.Run("alg none rejected", func(t *testing.T) {
		var env PolicyEnvelope
		_ = json.Unmarshal(raw, &env)
		env.Alg = "none"
		tampered, _ := json.Marshal(env)
		if _, _, err := verifier.Verify(context.Background(), tampered, scope, sha); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("Verify(alg=none) = %v, want ErrUnsupportedAlgorithm", err)
		}
	})

	t.Run("alg confusion rejected", func(t *testing.T) {
		var env PolicyEnvelope
		_ = json.Unmarshal(raw, &env)
		env.Alg = "ES256" // key is pinned to EdDSA
		tampered, _ := json.Marshal(env)
		if _, _, err := verifier.Verify(context.Background(), tampered, scope, sha); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("Verify(alg confusion) = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("unsupported envelope version rejected", func(t *testing.T) {
		var env PolicyEnvelope
		_ = json.Unmarshal(raw, &env)
		env.EnvelopeVersion = 2
		tampered, _ := json.Marshal(env)
		if _, _, err := verifier.Verify(context.Background(), tampered, scope, sha); !errors.Is(err, ErrInvalidEnvelope) {
			t.Fatalf("Verify(version=2) = %v, want ErrInvalidEnvelope", err)
		}
	})

	t.Run("cross-tenant replay rejected", func(t *testing.T) {
		otherTenant := ScopeKey{TenantID: "other-tenant", ScopeType: ScopeTypeRepo, ScopeID: "payments"}
		if _, _, err := verifier.Verify(context.Background(), raw, otherTenant, sha); !errors.Is(err, ErrScopeMismatch) {
			t.Fatalf("Verify(cross-tenant) = %v, want ErrScopeMismatch", err)
		}
	})

	t.Run("cross-scope replay rejected", func(t *testing.T) {
		otherScope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeOrg, ScopeID: "payments"}
		if _, _, err := verifier.Verify(context.Background(), raw, otherScope, sha); !errors.Is(err, ErrScopeMismatch) {
			t.Fatalf("Verify(cross-scope) = %v, want ErrScopeMismatch", err)
		}
	})
}

// mockPQCVerifier proves crypto-agility via jwks.VerifierRegistry (e.g. ML-DSA-65).
type mockPQCVerifier struct{}

func (mockPQCVerifier) Alg() string { return "ML-DSA-65" }
func (mockPQCVerifier) ParseJWK(doc jwks.JWKDocument) (crypto.PublicKey, error) {
	return jwks.ParseAKPPublicKey(doc, "ML-DSA-65")
}
func (mockPQCVerifier) Verify(pub crypto.PublicKey, signingInput, sig []byte) bool {
	akp, ok := pub.(jwks.AKPPublicKey)
	if !ok {
		return false
	}
	want := sha256.Sum256(append(append([]byte(nil), akp.Pub...), signingInput...))
	return string(sig) == string(want[:])
}

func TestEnvelopeVerifier_AgileCustomPQCAlgorithm(t *testing.T) {
	reg := jwks.DefaultVerifierRegistry()
	if err := reg.Register(mockPQCVerifier{}); err != nil {
		t.Fatalf("Register(ML-DSA-65): %v", err)
	}
	pubBytes := []byte("pqc-pub-key-material")
	keys := staticKeyProvider{
		"gate-pqc-1": {Kid: "gate-pqc-1", Alg: "ML-DSA-65", PublicKey: jwks.AKPPublicKey{Alg: "ML-DSA-65", Pub: pubBytes}},
	}
	verifier, err := NewEnvelopeVerifier(keys, reg)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	policy := sampleRepoPolicy("acme", "core")
	raw, sha, err := SignPolicyEnvelope(policy, "ML-DSA-65", "gate-pqc-1", func(signingInput []byte) ([]byte, error) {
		sum := sha256.Sum256(append(append([]byte(nil), pubBytes...), signingInput...))
		return sum[:], nil
	})
	if err != nil {
		t.Fatalf("SignPolicyEnvelope(ML-DSA-65): %v", err)
	}
	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "core"}
	if _, _, err := verifier.Verify(context.Background(), raw, scope, sha); err != nil {
		t.Fatalf("Verify(ML-DSA-65): %v", err)
	}
}
