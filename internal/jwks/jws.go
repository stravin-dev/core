package jwks

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidToken indicates a malformed or cryptographically invalid compact JWS.
var ErrInvalidToken = errors.New("jwks: invalid token")

// Header represents the standard JOSE protected header fields verified on compact JWS tokens.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// VerifyCompactJWS verifies a compact JWS (header.payload.signature) against keys
// using verifiers, checking alg, kid, optional typ (JWT / at+jwt), and signature.
// It returns the decoded payload bytes and parsed header on success.
func VerifyCompactJWS(
	ctx context.Context,
	token string,
	keys KeyProvider,
	verifiers *VerifierRegistry,
) ([]byte, Header, error) {
	if keys == nil {
		return nil, Header{}, fmt.Errorf("%w: nil key provider", ErrInvalidToken)
	}
	if verifiers == nil {
		verifiers = DefaultVerifierRegistry()
	}

	headerB64, payloadB64, sigB64, ok := splitCompactJWS(token)
	if !ok {
		return nil, Header{}, fmt.Errorf("%w: malformed compact jws", ErrInvalidToken)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return nil, Header{}, fmt.Errorf("%w: decode header", ErrInvalidToken)
	}
	var hdr Header
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, Header{}, fmt.Errorf("%w: unmarshal header", ErrInvalidToken)
	}
	verifier, ok := verifiers.Lookup(hdr.Alg)
	if !ok {
		return nil, Header{}, fmt.Errorf("%w: %w: %q", ErrInvalidToken, ErrUnsupportedAlgorithm, hdr.Alg)
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return nil, Header{}, fmt.Errorf("%w: missing kid", ErrInvalidToken)
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") && !strings.EqualFold(hdr.Typ, "at+jwt") {
		return nil, Header{}, fmt.Errorf("%w: unsupported typ %q", ErrInvalidToken, hdr.Typ)
	}

	jwk, err := keys.ResolveKey(ctx, hdr.Kid)
	if err != nil {
		return nil, Header{}, fmt.Errorf("%w: resolve key: %w", ErrInvalidToken, err)
	}
	if jwk.Alg != "" && jwk.Alg != hdr.Alg {
		return nil, Header{}, fmt.Errorf("%w: key alg %q mismatches header alg %q", ErrInvalidToken, jwk.Alg, hdr.Alg)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, Header{}, fmt.Errorf("%w: decode signature", ErrInvalidToken)
	}
	signingInput := []byte(headerB64 + "." + payloadB64)
	if !verifier.Verify(jwk.PublicKey, signingInput, sigBytes) {
		return nil, Header{}, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, Header{}, fmt.Errorf("%w: decode payload", ErrInvalidToken)
	}
	return payloadBytes, hdr, nil
}

// SignEd25519CompactJWS signs payload as a compact EdDSA JWS with the given kid and private key.
func SignEd25519CompactJWS(kid string, priv ed25519.PrivateKey, payload any) (string, error) {
	if strings.TrimSpace(kid) == "" {
		return "", errors.New("jwks: kid is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("jwks: invalid ed25519 private key")
	}
	hdrJSON, err := json.Marshal(Header{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	headerB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Ed25519JWKDocument encodes pub under kid as an RFC 7517 OKP/Ed25519 JWKDocument.
func Ed25519JWKDocument(kid string, pub ed25519.PublicKey) JWKDocument {
	return JWKDocument{
		Kty: "OKP",
		Crv: "Ed25519",
		Alg: "EdDSA",
		Use: "sig",
		Kid: kid,
		X:   base64.RawURLEncoding.EncodeToString(pub),
	}
}

func splitCompactJWS(token string) (headerB64, payloadB64, sigB64 string, ok bool) {
	first := strings.IndexByte(token, '.')
	if first <= 0 {
		return "", "", "", false
	}
	rest := token[first+1:]
	second := strings.IndexByte(rest, '.')
	if second <= 0 {
		return "", "", "", false
	}
	sig := rest[second+1:]
	if sig == "" || strings.IndexByte(sig, '.') >= 0 {
		return "", "", "", false
	}
	return token[:first], rest[:second], sig, true
}
