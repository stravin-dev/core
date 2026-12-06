package edge

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAKPAlg = "ML-DSA-65"
const testAKPSignatureSize = 3309 // ML-DSA-65 signature size (non-classical)

// testAKPVerifier is a mock RFC 9864 AKP JWTVerifier using variable-length PQC-sized
// signatures (3309 bytes) to prove end-to-end algorithm agility without a runtime PQC dependency.
type testAKPVerifier struct {
	alg string
}

func (v testAKPVerifier) Alg() string { return v.alg }

func (v testAKPVerifier) ParseJWK(doc JWKDocument) (crypto.PublicKey, error) {
	return ParseAKPPublicKey(doc, v.alg)
}

func (v testAKPVerifier) Verify(pub crypto.PublicKey, signingInput, sig []byte) bool {
	akp, ok := pub.(AKPPublicKey)
	if !ok || akp.Alg != v.alg || len(akp.Pub) == 0 || len(sig) != testAKPSignatureSize {
		return false
	}
	expected := computeTestAKPSig(akp.Pub, signingInput)
	return subtle.ConstantTimeCompare(sig, expected) == 1
}

func computeTestAKPSig(pub, signingInput []byte) []byte {
	mac := hmac.New(sha256.New, pub)
	mac.Write(signingInput)
	tag := mac.Sum(nil)
	sig := make([]byte, testAKPSignatureSize)
	copy(sig, tag)
	return sig
}

type testAKPSigner struct {
	kid string
	alg string
	pub []byte
}

func newTestAKPSigner(t *testing.T, kid, alg string) testAKPSigner {
	t.Helper()
	pub := make([]byte, 1952) // ML-DSA-65 public key size
	if _, err := rand.Read(pub); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return testAKPSigner{kid: kid, alg: alg, pub: pub}
}

func (s testAKPSigner) jwkDocument() JWKDocument {
	return JWKDocument{
		Kty: "AKP",
		Kid: s.kid,
		Use: "sig",
		Alg: s.alg,
		Pub: base64.RawURLEncoding.EncodeToString(s.pub),
	}
}

func (s testAKPSigner) signJWT(t *testing.T, headerOverrides map[string]any, claims map[string]any) string {
	t.Helper()
	hdr := map[string]any{
		"alg": s.alg,
		"typ": "JWT",
		"kid": s.kid,
	}
	for k, v := range headerOverrides {
		hdr[k] = v
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig := computeTestAKPSig(s.pub, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func marshalMixedJWKS(t *testing.T, entries ...any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": entries})
	if err != nil {
		t.Fatalf("marshal mixed JWKS: %v", err)
	}
	return raw
}

func TestVerifierRegistry_DefaultsAndValidation(t *testing.T) {
	reg := DefaultVerifierRegistry()
	for _, alg := range []string{"EdDSA", "ES256", "RS256"} {
		if _, ok := reg.Lookup(alg); !ok {
			t.Fatalf("expected default registry to contain %q", alg)
		}
	}
	for _, alg := range []string{"", "none", "NONE", "HS256", "ML-DSA-65"} {
		if _, ok := reg.Lookup(alg); ok {
			t.Fatalf("expected default registry to reject %q", alg)
		}
	}

	if err := reg.Register(nil); err == nil {
		t.Fatal("expected error registering nil verifier")
	}
	if err := reg.Register(testAKPVerifier{alg: ""}); err == nil {
		t.Fatal("expected error registering empty alg")
	}
	if err := reg.Register(testAKPVerifier{alg: "none"}); err == nil {
		t.Fatal("expected error registering alg=none")
	}
	if err := reg.Register(testAKPVerifier{alg: "NONE"}); err == nil {
		t.Fatal("expected error registering alg=NONE")
	}
	if err := reg.Register(testAKPVerifier{alg: "EdDSA"}); err == nil {
		t.Fatal("expected error registering duplicate alg EdDSA")
	}

	cloned := reg.Clone()
	if err := cloned.Register(testAKPVerifier{alg: testAKPAlg}); err != nil {
		t.Fatalf("Register(%s) on clone: %v", testAKPAlg, err)
	}
	if _, ok := cloned.Lookup(testAKPAlg); !ok {
		t.Fatalf("expected clone to contain %s", testAKPAlg)
	}
	if _, ok := reg.Lookup(testAKPAlg); ok {
		t.Fatalf("expected original registry not to contain %s", testAKPAlg)
	}
}

func TestParseJWKS_AKPFailsClosedWithoutRegisteredVerifier(t *testing.T) {
	akpSigner := newTestAKPSigner(t, "kid-pqc-1", testAKPAlg)
	jwksJSON := marshalMixedJWKS(t, akpSigner.jwkDocument())

	_, err := ParseJWKS(jwksJSON)
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for unregistered AKP alg, got %v", err)
	}
}

func TestParseJWKSWithRegistry_AKPValidation(t *testing.T) {
	reg := DefaultVerifierRegistry()
	if err := reg.Register(testAKPVerifier{alg: testAKPAlg}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	cases := []struct {
		name string
		doc  JWKDocument
	}{
		{
			name: "missing alg on AKP",
			doc: JWKDocument{
				Kty: "AKP",
				Kid: "kid-pqc",
				Pub: base64.RawURLEncoding.EncodeToString([]byte("public-key")),
			},
		},
		{
			name: "missing pub on AKP",
			doc: JWKDocument{
				Kty: "AKP",
				Kid: "kid-pqc",
				Alg: testAKPAlg,
			},
		},
		{
			name: "invalid base64url pub on AKP",
			doc: JWKDocument{
				Kty: "AKP",
				Kid: "kid-pqc",
				Alg: testAKPAlg,
				Pub: "!!!not-base64url!!!",
			},
		},
		{
			name: "unregistered PQC algorithm",
			doc: JWKDocument{
				Kty: "AKP",
				Kid: "kid-pqc",
				Alg: "ML-DSA-87",
				Pub: base64.RawURLEncoding.EncodeToString([]byte("public-key")),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := marshalMixedJWKS(t, tc.doc)
			if _, err := ParseJWKSWithRegistry(raw, reg); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestJWKSAuthenticator_MixedAlgorithmWithPluggableAKP(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	edSigner := newEd25519TestSigner(t, "kid-ed")
	ecSigner := newES256TestSigner(t, "kid-ec")
	rsaSigner := newRS256TestSigner(t, "kid-rsa")
	akpSigner := newTestAKPSigner(t, "kid-pqc", testAKPAlg)

	reg := DefaultVerifierRegistry()
	if err := reg.Register(testAKPVerifier{alg: testAKPAlg}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	ks, err := NewJWKSKeySet(context.Background(), JWKSKeySetConfig{
		StaticJWKS: marshalMixedJWKS(t,
			edSigner.jwkMap(),
			ecSigner.jwkMap(),
			rsaSigner.jwkMap(),
			akpSigner.jwkDocument(),
		),
		Verifiers: reg,
	})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	defer func() { _ = ks.Close() }()

	auth, err := NewJWKSAuthenticator(JWKSAuthenticatorConfig{
		Issuer:      "stravin-auth",
		Audience:    "stravin-edge",
		KeyProvider: ks,
		Verifiers:   reg,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSAuthenticator: %v", err)
	}

	// Classical keys still verify alongside AKP key.
	for _, s := range []testSigner{edSigner, ecSigner, rsaSigner} {
		t.Run("classical_"+s.alg, func(t *testing.T) {
			tok := s.signJWT(t, nil, baseValidClaims(now))
			if _, err := auth.AuthenticateToken(context.Background(), tok); err != nil {
				t.Fatalf("AuthenticateToken(%s): %v", s.alg, err)
			}
		})
	}

	// AKP key verifies end-to-end with 3309-byte signature.
	t.Run("akp_"+testAKPAlg, func(t *testing.T) {
		tok := akpSigner.signJWT(t, nil, baseValidClaims(now))
		p, err := auth.AuthenticateToken(context.Background(), tok)
		if err != nil {
			t.Fatalf("AuthenticateToken(%s): %v", testAKPAlg, err)
		}
		if p.TenantID != "acme" || p.RepoID != "core" {
			t.Fatalf("unexpected principal: %+v", p)
		}
	})

	// Algorithm confusion & rejection cases.
	t.Run("rejects tampered AKP signature", func(t *testing.T) {
		tok := akpSigner.signJWT(t, nil, baseValidClaims(now))
		parts := strings.Split(tok, ".")
		sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("decode sig: %v", err)
		}
		sigBytes[0] ^= 0xff
		parts[2] = base64.RawURLEncoding.EncodeToString(sigBytes)
		if _, err := auth.AuthenticateToken(context.Background(), strings.Join(parts, ".")); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("rejects header alg mismatch against AKP kid", func(t *testing.T) {
		tok := edSigner.signJWT(t, map[string]any{"kid": akpSigner.kid, "alg": "EdDSA"}, baseValidClaims(now))
		if _, err := auth.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("rejects header AKP alg against classical kid", func(t *testing.T) {
		tok := akpSigner.signJWT(t, map[string]any{"kid": edSigner.kid, "alg": testAKPAlg}, baseValidClaims(now))
		if _, err := auth.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("rejects unknown/disallowed alg in token header", func(t *testing.T) {
		tok := akpSigner.signJWT(t, map[string]any{"alg": "ML-DSA-87"}, baseValidClaims(now))
		if _, err := auth.AuthenticateToken(context.Background(), tok); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized, got %v", err)
		}
	})
}

func TestJWKSAuthenticator_RollingRotationEdDSAToAKP(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	edSigner := newEd25519TestSigner(t, "kid-ed-1")
	akpSigner := newTestAKPSigner(t, "kid-pqc-2", testAKPAlg)

	reg := DefaultVerifierRegistry()
	if err := reg.Register(testAKPVerifier{alg: testAKPAlg}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	var mu sync.RWMutex
	activeJWKS := marshalMixedJWKS(t, edSigner.jwkMap())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.RLock()
		body := activeJWKS
		mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	ks, err := NewJWKSKeySet(context.Background(), JWKSKeySetConfig{
		URL:                srv.URL + "/.well-known/jwks.json",
		RefreshInterval:    5 * time.Minute,
		MinRefreshCooldown: 1 * time.Millisecond,
		Verifiers:          reg,
	})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	defer func() { _ = ks.Close() }()

	auth, err := NewJWKSAuthenticator(JWKSAuthenticatorConfig{
		Issuer:      "stravin-auth",
		Audience:    "stravin-edge",
		KeyProvider: ks,
		Verifiers:   reg,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSAuthenticator: %v", err)
	}

	// Phase 1: EdDSA only.
	if _, err := auth.AuthenticateToken(context.Background(), edSigner.signJWT(t, nil, baseValidClaims(now))); err != nil {
		t.Fatalf("phase 1 EdDSA failed: %v", err)
	}

	// Phase 2: Mixed EdDSA + ML-DSA-65 during rolling rotation.
	mu.Lock()
	activeJWKS = marshalMixedJWKS(t, edSigner.jwkMap(), akpSigner.jwkDocument())
	mu.Unlock()
	time.Sleep(5 * time.Millisecond)

	if _, err := auth.AuthenticateToken(context.Background(), akpSigner.signJWT(t, nil, baseValidClaims(now))); err != nil {
		t.Fatalf("phase 2 AKP failed: %v", err)
	}
	if _, err := auth.AuthenticateToken(context.Background(), edSigner.signJWT(t, nil, baseValidClaims(now))); err != nil {
		t.Fatalf("phase 2 EdDSA failed: %v", err)
	}
}

func TestParseJWKS_ClassicalInvariantsPreserved(t *testing.T) {
	// RSA < 2048 bits must still be rejected.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	weakDoc := JWKDocument{
		Kty: "RSA",
		Kid: "kid-weak-rsa",
		Use: "sig",
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(weakKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakKey.E)).Bytes()),
	}
	if _, err := ParseJWKS(marshalMixedJWKS(t, weakDoc)); err == nil {
		t.Fatal("expected error for 1024-bit RSA key")
	}

	// Classical OKP key with omitted alg still defaults to EdDSA.
	edSigner := newEd25519TestSigner(t, "kid-ed-noalg")
	m := edSigner.jwkMap()
	delete(m, "alg")
	keys, err := ParseJWKS(marshalMixedJWKS(t, m))
	if err != nil {
		t.Fatalf("expected classical OKP without alg to parse: %v", err)
	}
	if keys["kid-ed-noalg"].Alg != "EdDSA" {
		t.Fatalf("expected inferred alg EdDSA, got %q", keys["kid-ed-noalg"].Alg)
	}

	// Restricted registry omitting RS256 rejects RS256 keys.
	edOnly, err := NewVerifierRegistry(EdDSAVerifier())
	if err != nil {
		t.Fatalf("NewVerifierRegistry: %v", err)
	}
	rsaSigner := newRS256TestSigner(t, "kid-rsa")
	if _, err := ParseJWKSWithRegistry(marshalMixedJWKS(t, rsaSigner.jwkMap()), edOnly); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("expected ErrUnsupportedAlgorithm for RS256 in EdDSA-only registry, got %v", err)
	}
}
