package edge

import (
	"context"
	"crypto"

	"stravin.dev/core/internal/jwks"
)

// ErrKeyNotFound indicates that no matching public key exists for the requested kid.
var ErrKeyNotFound = jwks.ErrKeyNotFound

// JWK holds a parsed public verification key and its optional pinned algorithm.
type JWK = jwks.JWK

// KeyProvider is the GoF Strategy/Proxy interface for resolving JWT verification keys by kid.
type KeyProvider = jwks.KeyProvider

// JWKSKeySetConfig configures a JWKSKeySet backed by an HTTP JWKS endpoint,
// static JWKS JSON, and/or static PEM public keys.
type JWKSKeySetConfig = jwks.JWKSKeySetConfig

// JWKSKeySet caches parsed JWKS public keys in memory for lock-free hot-path verification
// and refreshes them periodically in the background (or rate-limited on unknown kid).
type JWKSKeySet = jwks.JWKSKeySet

// JWKDocument represents a single RFC 7517 / RFC 9864 JSON Web Key entry,
// including the RFC 9864 AKP "pub" field alongside classical OKP/EC/RSA parameters.
type JWKDocument = jwks.JWKDocument

// NewJWKSKeySet constructs a JWKSKeySet from cfg, performs an initial fetch when URL is set,
// and starts a background refresh goroutine. Call Close to stop background refreshes.
func NewJWKSKeySet(ctx context.Context, cfg JWKSKeySetConfig) (*JWKSKeySet, error) {
	return jwks.NewJWKSKeySet(ctx, cfg)
}

// ParseJWKS parses an RFC 7517 / RFC 9864 JWKS JSON payload using DefaultVerifierRegistry.
func ParseJWKS(data []byte) (map[string]JWK, error) {
	return jwks.ParseJWKS(data)
}

// ParseJWKSWithRegistry parses an RFC 7517 / RFC 9864 JWKS JSON payload,
// dispatching each key to its alg-registered JWTVerifier in verifiers.
func ParseJWKSWithRegistry(data []byte, verifiers *VerifierRegistry) (map[string]JWK, error) {
	return jwks.ParseJWKSWithRegistry(data, verifiers)
}

// ParsePEMPublicKey decodes a PEM-encoded PKIX or PKCS#1 public key for Ed25519,
// P-256 ECDSA, or >=2048-bit RSA and returns the key with its canonical JWT alg.
func ParsePEMPublicKey(pemBytes []byte) (crypto.PublicKey, string, error) {
	return jwks.ParsePEMPublicKey(pemBytes)
}
