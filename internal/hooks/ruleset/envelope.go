package ruleset

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"stravin.dev/core/internal/jwks"
)

// PolicyEnvelope wraps a serialized PolicyData payload with a versioned,
// crypto-agile signature header verified against Gate's JWKS (ADR-0007 §5.5).
type PolicyEnvelope struct {
	EnvelopeVersion int             `json:"envelope_version"`
	Alg             string          `json:"alg"`
	Kid             string          `json:"kid"`
	BundleSHA256    string          `json:"bundle_sha256"`
	SignatureB64    string          `json:"signature_b64"`
	Payload         json.RawMessage `json:"payload"`
}

// EnvelopeSigningInput constructs the canonical domain-separated bytes signed
// for a PolicyEnvelope. Binding envelope_version, alg, kid, and bundle_sha256
// prevents header substitution and downgrade attacks.
func EnvelopeSigningInput(version int, alg, kid, bundleSHA256 string) []byte {
	return []byte(fmt.Sprintf("stravin-policy-envelope-v%d\n%s\n%s\n%s", version, alg, kid, strings.ToLower(bundleSHA256)))
}

// SignPolicyEnvelope serializes policy, computes its SHA-256 digest, signs the
// canonical envelope signing input with signFn, and returns the encoded envelope
// JSON along with its lowercase hex bundle_sha256.
func SignPolicyEnvelope(
	policy PolicyData,
	alg, kid string,
	signFn func(signingInput []byte) ([]byte, error),
) ([]byte, string, error) {
	if strings.TrimSpace(alg) == "" || strings.EqualFold(strings.TrimSpace(alg), "none") {
		return nil, "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
	if strings.TrimSpace(kid) == "" {
		return nil, "", fmt.Errorf("%w: empty kid", ErrInvalidEnvelope)
	}
	if signFn == nil {
		return nil, "", fmt.Errorf("%w: nil signing function", ErrInvalidEnvelope)
	}
	if err := policy.Validate(); err != nil {
		return nil, "", err
	}

	payloadBytes, err := json.Marshal(policy)
	if err != nil {
		return nil, "", fmt.Errorf("hooks/ruleset: marshal policy payload: %w", err)
	}
	sum := sha256.Sum256(payloadBytes)
	bundleSHA := hex.EncodeToString(sum[:])

	signingInput := EnvelopeSigningInput(PolicyEnvelopeVersionV1, alg, kid, bundleSHA)
	sig, err := signFn(signingInput)
	if err != nil {
		return nil, "", fmt.Errorf("hooks/ruleset: sign policy envelope: %w", err)
	}

	env := PolicyEnvelope{
		EnvelopeVersion: PolicyEnvelopeVersionV1,
		Alg:             alg,
		Kid:             kid,
		BundleSHA256:    bundleSHA,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(sig),
		Payload:         payloadBytes,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, "", fmt.Errorf("hooks/ruleset: marshal policy envelope: %w", err)
	}
	return raw, bundleSHA, nil
}

// SignPolicyEnvelopeEd25519 signs policy with an Ed25519 private key (alg="EdDSA").
func SignPolicyEnvelopeEd25519(policy PolicyData, kid string, priv ed25519.PrivateKey) ([]byte, string, error) {
	return SignPolicyEnvelope(policy, "EdDSA", kid, func(signingInput []byte) ([]byte, error) {
		if len(priv) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid Ed25519 private key")
		}
		return ed25519.Sign(priv, signingInput), nil
	})
}

// SignPolicyEnvelopeES256 signs policy with a P-256 ECDSA private key (alg="ES256")
// using IEEE P1363 raw 64-byte (r || s) encoding compatible with JWS ES256.
func SignPolicyEnvelopeES256(policy PolicyData, kid string, priv *ecdsa.PrivateKey) ([]byte, string, error) {
	return SignPolicyEnvelope(policy, "ES256", kid, func(signingInput []byte) ([]byte, error) {
		if priv == nil {
			return nil, errors.New("nil ECDSA private key")
		}
		sum := sha256.Sum256(signingInput)
		r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
		if err != nil {
			return nil, err
		}
		var sig [64]byte
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig[:], nil
	})
}

// EnvelopeVerifier verifies signed PolicyEnvelope documents using an agile
// jwks.KeyProvider (JWKS) and jwks.VerifierRegistry (classical + PQC algorithms).
type EnvelopeVerifier struct {
	keys      jwks.KeyProvider
	verifiers *jwks.VerifierRegistry
}

// NewEnvelopeVerifier constructs a fail-closed EnvelopeVerifier.
// If verifiers is nil, jwks.DefaultVerifierRegistry() (EdDSA, ES256, RS256) is used.
func NewEnvelopeVerifier(keys jwks.KeyProvider, verifiers *jwks.VerifierRegistry) (*EnvelopeVerifier, error) {
	if keys == nil {
		return nil, errors.New("hooks/ruleset: key provider is required")
	}
	if verifiers == nil {
		verifiers = jwks.DefaultVerifierRegistry()
	}
	return &EnvelopeVerifier{
		keys:      keys,
		verifiers: verifiers,
	}, nil
}

// Verify parses rawEnvelope, checks envelope version, algorithm, kid, SHA-256 digest,
// cryptographic signature, and tenant/scope binding. Any failure returns an error (fail closed).
func (v *EnvelopeVerifier) Verify(
	ctx context.Context,
	rawEnvelope []byte,
	expectedScope ScopeKey,
	expectedBundleSHA256 string,
) (PolicyData, string, error) {
	if v == nil || v.keys == nil || v.verifiers == nil {
		return PolicyData{}, "", fmt.Errorf("%w: verifier not configured", ErrInvalidSignature)
	}
	if err := expectedScope.Validate(); err != nil {
		return PolicyData{}, "", err
	}
	if len(rawEnvelope) == 0 {
		return PolicyData{}, "", fmt.Errorf("%w: empty envelope", ErrInvalidEnvelope)
	}

	var env PolicyEnvelope
	if err := json.Unmarshal(rawEnvelope, &env); err != nil {
		return PolicyData{}, "", fmt.Errorf("%w: parse json: %w", ErrInvalidEnvelope, err)
	}
	if env.EnvelopeVersion != PolicyEnvelopeVersionV1 {
		return PolicyData{}, "", fmt.Errorf("%w: unsupported envelope_version %d", ErrInvalidEnvelope, env.EnvelopeVersion)
	}
	if strings.TrimSpace(env.Alg) == "" || strings.EqualFold(strings.TrimSpace(env.Alg), "none") {
		return PolicyData{}, "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, env.Alg)
	}
	verifier, ok := v.verifiers.Lookup(env.Alg)
	if !ok {
		return PolicyData{}, "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, env.Alg)
	}
	kid := strings.TrimSpace(env.Kid)
	if kid == "" {
		return PolicyData{}, "", fmt.Errorf("%w: missing kid", ErrInvalidEnvelope)
	}
	if len(env.Payload) == 0 {
		return PolicyData{}, "", fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}

	// Verify bundle_sha256 against the exact payload bytes before signature check.
	actualSum := sha256.Sum256(env.Payload)
	actualSHA := hex.EncodeToString(actualSum[:])
	envSHA := strings.ToLower(strings.TrimSpace(env.BundleSHA256))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(envSHA)) != 1 {
		return PolicyData{}, "", fmt.Errorf("%w: envelope bundle_sha256 does not match payload", ErrDigestMismatch)
	}
	if expected := strings.ToLower(strings.TrimSpace(expectedBundleSHA256)); expected != "" {
		if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expected)) != 1 {
			return PolicyData{}, "", fmt.Errorf("%w: pointer bundle_sha256 does not match payload", ErrDigestMismatch)
		}
	}

	// Resolve signing key from JWKS; fail closed on unknown kid or algorithm mismatch.
	jwk, err := v.keys.ResolveKey(ctx, kid)
	if err != nil {
		return PolicyData{}, "", fmt.Errorf("%w: kid %q: %w", ErrUnknownKeyID, kid, err)
	}
	if jwk.Alg != "" && jwk.Alg != env.Alg {
		return PolicyData{}, "", fmt.Errorf("%w: key %q pinned to %q, envelope claims %q", ErrInvalidSignature, kid, jwk.Alg, env.Alg)
	}

	sigBytes, err := decodeBase64Signature(env.SignatureB64)
	if err != nil || len(sigBytes) == 0 {
		return PolicyData{}, "", fmt.Errorf("%w: invalid signature_b64", ErrInvalidEnvelope)
	}

	signingInput := EnvelopeSigningInput(env.EnvelopeVersion, env.Alg, kid, actualSHA)
	if !verifier.Verify(jwk.PublicKey, signingInput, sigBytes) {
		return PolicyData{}, "", fmt.Errorf("%w: cryptographic signature mismatch for kid %q", ErrInvalidSignature, kid)
	}

	var policy PolicyData
	if err := json.Unmarshal(env.Payload, &policy); err != nil {
		return PolicyData{}, "", fmt.Errorf("%w: decode policy payload: %w", ErrInvalidPolicy, err)
	}
	if err := policy.Validate(); err != nil {
		return PolicyData{}, "", err
	}

	// Constant-time tenant and scope binding checks prevent cross-tenant/cross-scope replay.
	if subtle.ConstantTimeCompare([]byte(policy.TenantID), []byte(expectedScope.TenantID)) != 1 ||
		policy.ScopeType != expectedScope.ScopeType ||
		subtle.ConstantTimeCompare([]byte(policy.ScopeID), []byte(expectedScope.ScopeID)) != 1 {
		return PolicyData{}, "", fmt.Errorf("%w: policy (%s/%s/%s) != requested (%s/%s/%s)",
			ErrScopeMismatch,
			policy.TenantID, policy.ScopeType, policy.ScopeID,
			expectedScope.TenantID, expectedScope.ScopeType, expectedScope.ScopeID,
		)
	}
	if embedded := strings.ToLower(strings.TrimSpace(policy.BundleSHA256)); embedded != "" {
		if subtle.ConstantTimeCompare([]byte(embedded), []byte(actualSHA)) != 1 {
			return PolicyData{}, "", fmt.Errorf("%w: embedded payload bundle_sha256 mismatch", ErrDigestMismatch)
		}
	}
	policy.BundleSHA256 = actualSHA
	return policy, actualSHA, nil
}

// ParseUnverifiedEnvelope parses a PolicyEnvelope, checks its envelope_version,
// payload SHA-256 digest, and PolicyData schema validity without verifying the
// cryptographic signature. Used only when validating structure before storage;
// enforcement paths must always use EnvelopeVerifier.Verify.
func ParseUnverifiedEnvelope(rawEnvelope []byte) (PolicyEnvelope, PolicyData, string, error) {
	if len(rawEnvelope) == 0 {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: empty envelope", ErrInvalidEnvelope)
	}
	var env PolicyEnvelope
	if err := json.Unmarshal(rawEnvelope, &env); err != nil {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: parse json: %w", ErrInvalidEnvelope, err)
	}
	if env.EnvelopeVersion != PolicyEnvelopeVersionV1 {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: unsupported envelope_version %d", ErrInvalidEnvelope, env.EnvelopeVersion)
	}
	if strings.TrimSpace(env.Alg) == "" || strings.EqualFold(strings.TrimSpace(env.Alg), "none") {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, env.Alg)
	}
	if strings.TrimSpace(env.Kid) == "" {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: missing kid", ErrInvalidEnvelope)
	}
	if len(env.Payload) == 0 {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: empty payload", ErrInvalidEnvelope)
	}
	sum := sha256.Sum256(env.Payload)
	actualSHA := hex.EncodeToString(sum[:])
	if envSHA := strings.ToLower(strings.TrimSpace(env.BundleSHA256)); envSHA != "" {
		if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(envSHA)) != 1 {
			return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: envelope bundle_sha256 does not match payload", ErrDigestMismatch)
		}
	}
	var policy PolicyData
	if err := json.Unmarshal(env.Payload, &policy); err != nil {
		return PolicyEnvelope{}, PolicyData{}, "", fmt.Errorf("%w: decode policy payload: %w", ErrInvalidPolicy, err)
	}
	if err := policy.Validate(); err != nil {
		return PolicyEnvelope{}, PolicyData{}, "", err
	}
	return env, policy, actualSHA, nil
}

func decodeBase64Signature(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty signature")
	}
	if b, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(trimmed)
}
