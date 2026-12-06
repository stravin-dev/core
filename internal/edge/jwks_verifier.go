package edge

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
)

// ErrUnsupportedAlgorithm indicates that no JWTVerifier is registered for a JOSE algorithm.
var ErrUnsupportedAlgorithm = errors.New("edge: unsupported jwt algorithm")

// AKPPublicKey represents an RFC 9864 Algorithm Key Pair (kty: "AKP") public key
// bound to a specific JOSE algorithm (e.g., ML-DSA-65).
type AKPPublicKey struct {
	Alg string
	Pub []byte
}

// ParseAKPPublicKey validates and decodes an RFC 9864 AKP JWKDocument into an AKPPublicKey.
// When expectedAlg is non-empty, doc.Alg must match it exactly.
func ParseAKPPublicKey(doc JWKDocument, expectedAlg string) (AKPPublicKey, error) {
	if doc.Kty != "AKP" {
		return AKPPublicKey{}, fmt.Errorf("expected kty AKP, got %q", doc.Kty)
	}
	alg := strings.TrimSpace(doc.Alg)
	if alg == "" {
		return AKPPublicKey{}, errors.New("AKP key requires explicit alg")
	}
	if expectedAlg != "" && alg != expectedAlg {
		return AKPPublicKey{}, fmt.Errorf("incompatible alg %q for %s", alg, expectedAlg)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(doc.Pub)
	if err != nil || len(pubBytes) == 0 {
		return AKPPublicKey{}, errors.New("invalid AKP public key bytes")
	}
	return AKPPublicKey{Alg: alg, Pub: pubBytes}, nil
}

// JWTVerifier is the GoF Strategy interface for parsing JWK material and verifying
// compact JWS signatures for a single JOSE algorithm (e.g., EdDSA, ES256, RS256, ML-DSA-65).
type JWTVerifier interface {
	Alg() string
	ParseJWK(doc JWKDocument) (crypto.PublicKey, error)
	Verify(pub crypto.PublicKey, signingInput, sig []byte) bool
}

// VerifierRegistry maps JOSE alg identifiers to JWTVerifier strategies.
// All methods are safe for concurrent use.
type VerifierRegistry struct {
	mu        sync.RWMutex
	verifiers map[string]JWTVerifier
}

// NewVerifierRegistry constructs a VerifierRegistry populated with verifiers.
func NewVerifierRegistry(verifiers ...JWTVerifier) (*VerifierRegistry, error) {
	reg := &VerifierRegistry{
		verifiers: make(map[string]JWTVerifier, len(verifiers)),
	}
	for _, v := range verifiers {
		if err := reg.Register(v); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// DefaultVerifierRegistry returns a new VerifierRegistry pre-populated with
// the built-in classical verifiers (EdDSA, ES256, RS256).
func DefaultVerifierRegistry() *VerifierRegistry {
	reg, err := NewVerifierRegistry(
		EdDSAVerifier(),
		ES256Verifier(),
		RS256Verifier(),
	)
	if err != nil {
		panic(fmt.Sprintf("edge: default verifier registry: %v", err))
	}
	return reg
}

// Register adds v to the registry keyed by v.Alg().
// It rejects nil verifiers, empty/whitespace algorithms, alg="none", and duplicates.
func (r *VerifierRegistry) Register(v JWTVerifier) error {
	if r == nil {
		return errors.New("edge: nil verifier registry")
	}
	if v == nil {
		return errors.New("edge: nil jwt verifier")
	}
	alg := v.Alg()
	trimmed := strings.TrimSpace(alg)
	if trimmed == "" || trimmed != alg {
		return fmt.Errorf("edge: invalid jwt verifier alg %q", alg)
	}
	if strings.EqualFold(alg, "none") {
		return errors.New("edge: jwt verifier alg \"none\" is forbidden")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.verifiers[alg]; exists {
		return fmt.Errorf("edge: duplicate jwt verifier for alg %q", alg)
	}
	r.verifiers[alg] = v
	return nil
}

// Lookup returns the registered JWTVerifier for alg, if any.
func (r *VerifierRegistry) Lookup(alg string) (JWTVerifier, bool) {
	if r == nil || alg == "" {
		return nil, false
	}
	r.mu.RLock()
	v, ok := r.verifiers[alg]
	r.mu.RUnlock()
	return v, ok
}

// AllowedAlgorithms returns the sorted list of registered JOSE alg identifiers.
func (r *VerifierRegistry) AllowedAlgorithms() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	algs := make([]string, 0, len(r.verifiers))
	for alg := range r.verifiers {
		algs = append(algs, alg)
	}
	r.mu.RUnlock()
	slices.Sort(algs)
	return algs
}

// Clone returns an independent shallow copy of r.
func (r *VerifierRegistry) Clone() *VerifierRegistry {
	if r == nil {
		return &VerifierRegistry{verifiers: make(map[string]JWTVerifier)}
	}
	r.mu.RLock()
	cloned := make(map[string]JWTVerifier, len(r.verifiers))
	for alg, v := range r.verifiers {
		cloned[alg] = v
	}
	r.mu.RUnlock()
	return &VerifierRegistry{verifiers: cloned}
}

// EdDSAVerifier returns the built-in Ed25519 (OKP / EdDSA) JWTVerifier.
func EdDSAVerifier() JWTVerifier { return edDSAVerifier{} }

// ES256Verifier returns the built-in ECDSA P-256 (EC / ES256) JWTVerifier.
func ES256Verifier() JWTVerifier { return es256Verifier{} }

// RS256Verifier returns the built-in RSASSA-PKCS1-v1_5 SHA-256 (RSA >=2048 / RS256) JWTVerifier.
func RS256Verifier() JWTVerifier { return rs256Verifier{} }

type edDSAVerifier struct{}

func (edDSAVerifier) Alg() string { return "EdDSA" }

func (edDSAVerifier) ParseJWK(doc JWKDocument) (crypto.PublicKey, error) {
	if doc.Kty != "OKP" {
		return nil, fmt.Errorf("incompatible kty %q for EdDSA", doc.Kty)
	}
	if doc.Crv != "Ed25519" {
		return nil, fmt.Errorf("unsupported OKP curve %q", doc.Crv)
	}
	if doc.Alg != "" && doc.Alg != "EdDSA" {
		return nil, fmt.Errorf("incompatible alg %q for Ed25519", doc.Alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(doc.X)
	if err != nil || len(xBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key bytes")
	}
	return ed25519.PublicKey(xBytes), nil
}

func (edDSAVerifier) Verify(pub crypto.PublicKey, signingInput, sig []byte) bool {
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(edPub, signingInput, sig)
}

type es256Verifier struct{}

func (es256Verifier) Alg() string { return "ES256" }

func (es256Verifier) ParseJWK(doc JWKDocument) (crypto.PublicKey, error) {
	if doc.Kty != "EC" {
		return nil, fmt.Errorf("incompatible kty %q for ES256", doc.Kty)
	}
	if doc.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported EC curve %q", doc.Crv)
	}
	if doc.Alg != "" && doc.Alg != "ES256" {
		return nil, fmt.Errorf("incompatible alg %q for P-256", doc.Alg)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(doc.X)
	if err != nil || len(xBytes) == 0 || len(xBytes) > 32 {
		return nil, errors.New("invalid EC x coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(doc.Y)
	if err != nil || len(yBytes) == 0 || len(yBytes) > 32 {
		return nil, errors.New("invalid EC y coordinate")
	}
	var uncompressed [65]byte
	uncompressed[0] = 0x04
	copy(uncompressed[1+(32-len(xBytes)):33], xBytes)
	copy(uncompressed[33+(32-len(yBytes)):65], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
	}
	return pub, nil
}

func (es256Verifier) Verify(pub crypto.PublicKey, signingInput, sig []byte) bool {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub == nil || ecPub.Curve != elliptic.P256() || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	sum := sha256.Sum256(signingInput)
	return ecdsa.Verify(ecPub, sum[:], r, s)
}

type rs256Verifier struct{}

func (rs256Verifier) Alg() string { return "RS256" }

func (rs256Verifier) ParseJWK(doc JWKDocument) (crypto.PublicKey, error) {
	if doc.Kty != "RSA" {
		return nil, fmt.Errorf("incompatible kty %q for RS256", doc.Kty)
	}
	if doc.Alg != "" && doc.Alg != "RS256" {
		return nil, fmt.Errorf("incompatible alg %q for RSA", doc.Alg)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(doc.N)
	if err != nil || len(nBytes) == 0 {
		return nil, errors.New("invalid RSA modulus")
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(doc.E)
	if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
		return nil, errors.New("invalid RSA exponent")
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < minRSAModulusBits {
		return nil, fmt.Errorf("RSA key too small (%d bits < %d)", n.BitLen(), minRSAModulusBits)
	}
	eBig := new(big.Int).SetBytes(eBytes)
	if !eBig.IsInt64() {
		return nil, errors.New("RSA exponent overflow")
	}
	e := int(eBig.Int64())
	if e < 3 || e%2 == 0 {
		return nil, errors.New("invalid RSA public exponent")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func (rs256Verifier) Verify(pub crypto.PublicKey, signingInput, sig []byte) bool {
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok || rsaPub == nil || rsaPub.N == nil || rsaPub.N.BitLen() < minRSAModulusBits {
		return false
	}
	sum := sha256.Sum256(signingInput)
	return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig) == nil
}
