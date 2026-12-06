package edge

import "stravin.dev/core/internal/jwks"

// ErrUnsupportedAlgorithm indicates that no JWTVerifier is registered for a JOSE algorithm.
var ErrUnsupportedAlgorithm = jwks.ErrUnsupportedAlgorithm

// AKPPublicKey represents an RFC 9864 Algorithm Key Pair (kty: "AKP") public key
// bound to a specific JOSE algorithm (e.g., ML-DSA-65).
type AKPPublicKey = jwks.AKPPublicKey

// JWTVerifier is the GoF Strategy interface for parsing JWK material and verifying
// compact JWS signatures for a single JOSE algorithm (e.g., EdDSA, ES256, RS256, ML-DSA-65).
type JWTVerifier = jwks.JWTVerifier

// VerifierRegistry maps JOSE alg identifiers to JWTVerifier strategies.
// All methods are safe for concurrent use.
type VerifierRegistry = jwks.VerifierRegistry

// ParseAKPPublicKey validates and decodes an RFC 9864 AKP JWKDocument into an AKPPublicKey.
// When expectedAlg is non-empty, doc.Alg must match it exactly.
func ParseAKPPublicKey(doc JWKDocument, expectedAlg string) (AKPPublicKey, error) {
	return jwks.ParseAKPPublicKey(doc, expectedAlg)
}

// NewVerifierRegistry constructs a VerifierRegistry populated with verifiers.
func NewVerifierRegistry(verifiers ...JWTVerifier) (*VerifierRegistry, error) {
	return jwks.NewVerifierRegistry(verifiers...)
}

// DefaultVerifierRegistry returns a new VerifierRegistry pre-populated with
// the built-in classical verifiers (EdDSA, ES256, RS256).
func DefaultVerifierRegistry() *VerifierRegistry {
	return jwks.DefaultVerifierRegistry()
}

// EdDSAVerifier returns the built-in Ed25519 (OKP / EdDSA) JWTVerifier.
func EdDSAVerifier() JWTVerifier { return jwks.EdDSAVerifier() }

// ES256Verifier returns the built-in ECDSA P-256 (EC / ES256) JWTVerifier.
func ES256Verifier() JWTVerifier { return jwks.ES256Verifier() }

// RS256Verifier returns the built-in RSASSA-PKCS1-v1_5 SHA-256 (RSA >=2048 / RS256) JWTVerifier.
func RS256Verifier() JWTVerifier { return jwks.RS256Verifier() }
