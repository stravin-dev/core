package node

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/tenant"
)

const (
	// DefaultAuthScopedTokenIssuer is the canonical issuer for Auth-signed <=60s scoped Core tokens.
	DefaultAuthScopedTokenIssuer = "stravin-auth" //nolint:gosec // JWT issuer identifier, not a credential
	// DefaultEdgeClaimsIssuer is the canonical issuer for workload-signed x-stravin-principal-claims headers.
	DefaultEdgeClaimsIssuer = "stravin-edge"
	// MaxScopedCoreTokenLifetime caps Auth-signed scoped Core tokens and edge claims headers at 60s.
	MaxScopedCoreTokenLifetime = 60 * time.Second
	defaultClaimsClockSkew     = 5 * time.Second
)

// PrincipalClaimsVerifier verifies a signed principal claims token (either an Auth-signed
// <=60s scoped Core token on GitData RPCs or a workload-signed x-stravin-principal-claims
// header from stravin-edge) locally via cached JWKS with zero Valkey dependency.
type PrincipalClaimsVerifier interface {
	VerifyPrincipalClaims(ctx context.Context, token string, repo tenant.RepoKey) (*wasm.PrincipalClaims, error)
}

// JWKSPrincipalClaimsVerifierConfig configures local JWKS verification for principal claims tokens.
type JWKSPrincipalClaimsVerifierConfig struct {
	Issuer      string
	Audience    string // optional; when non-empty, token aud must include Audience
	KeyProvider jwks.KeyProvider
	Verifiers   *jwks.VerifierRegistry
	ClockSkew   time.Duration
	MaxLifetime time.Duration
	Now         func() time.Time
}

// JWKSPrincipalClaimsVerifier verifies Auth-signed <=60s scoped Core tokens (flat claims)
// and workload-signed x-stravin-principal-claims tokens (nested principal object) locally
// against cached JWKS without any Valkey client or network call on the hot path.
type JWKSPrincipalClaimsVerifier struct {
	issuer      string
	audience    string
	keys        jwks.KeyProvider
	verifiers   *jwks.VerifierRegistry
	clockSkew   time.Duration
	maxLifetime time.Duration
	now         func() time.Time
}

var _ PrincipalClaimsVerifier = (*JWKSPrincipalClaimsVerifier)(nil)

// NewJWKSPrincipalClaimsVerifier constructs a validated Valkey-free JWKSPrincipalClaimsVerifier.
func NewJWKSPrincipalClaimsVerifier(cfg JWKSPrincipalClaimsVerifierConfig) (*JWKSPrincipalClaimsVerifier, error) {
	if cfg.KeyProvider == nil {
		return nil, errors.New("node: principal claims jwks key provider is required")
	}
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		issuer = DefaultAuthScopedTokenIssuer
	}
	verifiers := cfg.Verifiers
	if verifiers == nil {
		verifiers = jwks.DefaultVerifierRegistry()
	}
	skew := cfg.ClockSkew
	if skew < 0 {
		skew = 0
	}
	if skew == 0 && cfg.Now == nil {
		skew = defaultClaimsClockSkew
	}
	maxLife := cfg.MaxLifetime
	if maxLife <= 0 || maxLife > MaxScopedCoreTokenLifetime {
		maxLife = MaxScopedCoreTokenLifetime
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &JWKSPrincipalClaimsVerifier{
		issuer:      issuer,
		audience:    strings.TrimSpace(cfg.Audience),
		keys:        cfg.KeyProvider,
		verifiers:   verifiers,
		clockSkew:   skew,
		maxLifetime: maxLife,
		now:         nowFn,
	}, nil
}

type claimsAudience []string

func (a *claimsAudience) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		*a = multi
		return nil
	}
	return errors.New("invalid jwt aud claim")
}

type rawPrincipalClaimsJWT struct {
	Iss              string                `json:"iss"`
	Sub              string                `json:"sub"`
	Aud              claimsAudience        `json:"aud"`
	TenantID         string                `json:"tenant_id"`
	RepoID           string                `json:"repo_id"`
	IAT              *int64                `json:"iat"`
	Exp              *int64                `json:"exp"`
	Nbf              *int64                `json:"nbf,omitempty"`
	Principal        *wasm.PrincipalClaims `json:"principal,omitempty"`
	ActorID          string                `json:"actor_id,omitempty"`
	ActorKind        string                `json:"actor_kind,omitempty"`
	OnBehalfOf       string                `json:"on_behalf_of,omitempty"`
	OrgRoles         []wasm.OrgRole        `json:"org_roles,omitempty"`
	RepoRole         string                `json:"repo_role,omitempty"`
	TeamIDs          []string              `json:"team_ids,omitempty"`
	TeamIDsTruncated bool                  `json:"team_ids_truncated,omitempty"`
	ClaimsEpoch      int64                 `json:"claims_epoch,omitempty"`
}

// VerifyPrincipalClaims verifies token locally against cached JWKS, enforces issuer,
// audience (when configured), <=60s lifetime, constant-time tenant/repo binding, and
// the 128-team cap (fail-closed truncation).
func (v *JWKSPrincipalClaimsVerifier) VerifyPrincipalClaims(
	ctx context.Context,
	token string,
	repo tenant.RepoKey,
) (*wasm.PrincipalClaims, error) {
	if v == nil {
		return nil, errors.New("principal claims verifier is nil")
	}
	payloadBytes, _, err := jwks.VerifyCompactJWS(ctx, strings.TrimSpace(token), v.keys, v.verifiers)
	if err != nil {
		return nil, err
	}

	var raw rawPrincipalClaimsJWT
	if err := json.Unmarshal(payloadBytes, &raw); err != nil {
		return nil, errors.New("malformed principal claims jwt payload")
	}

	if subtle.ConstantTimeCompare([]byte(raw.Iss), []byte(v.issuer)) != 1 {
		return nil, fmt.Errorf("untrusted principal claims issuer %q", raw.Iss)
	}
	if v.audience != "" && !audienceContains(raw.Aud, v.audience) {
		return nil, errors.New("principal claims audience mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(raw.TenantID), []byte(repo.TenantID)) != 1 {
		return nil, errors.New("principal claims tenant_id mismatch")
	}
	if strings.TrimSpace(raw.RepoID) == "" {
		return nil, errors.New("principal claims missing repo_id")
	}
	if subtle.ConstantTimeCompare([]byte(raw.RepoID), []byte(repo.RepoID)) != 1 {
		return nil, errors.New("principal claims repo_id mismatch")
	}
	if err := v.validateTimestamps(raw); err != nil {
		return nil, err
	}

	var claims wasm.PrincipalClaims
	if raw.Principal != nil {
		claims = *raw.Principal
	} else {
		actorID := strings.TrimSpace(raw.ActorID)
		if actorID == "" {
			actorID = strings.TrimSpace(raw.Sub)
		}
		claims = wasm.PrincipalClaims{
			ActorID:          actorID,
			ActorKind:        raw.ActorKind,
			OnBehalfOf:       raw.OnBehalfOf,
			OrgRoles:         raw.OrgRoles,
			RepoRole:         raw.RepoRole,
			TeamIDs:          raw.TeamIDs,
			TeamIDsTruncated: raw.TeamIDsTruncated,
			ClaimsEpoch:      raw.ClaimsEpoch,
		}
	}
	if strings.TrimSpace(claims.ActorID) == "" {
		return nil, errors.New("principal claims missing actor_id")
	}
	normalized := claims.Clone()
	if err := normalized.Validate(); err != nil {
		return nil, err
	}
	return normalized, nil
}

func (v *JWKSPrincipalClaimsVerifier) validateTimestamps(raw rawPrincipalClaimsJWT) error {
	if raw.Exp == nil || raw.IAT == nil {
		return errors.New("principal claims token missing iat or exp")
	}
	nowUnix := v.now().UTC().Unix()
	skewSec := int64(v.clockSkew / time.Second)
	maxLifeSec := int64(v.maxLifetime / time.Second)

	if *raw.Exp <= *raw.IAT {
		return errors.New("principal claims token exp must be after iat")
	}
	if *raw.Exp-*raw.IAT > maxLifeSec {
		return fmt.Errorf("principal claims token lifetime %ds exceeds max %ds", *raw.Exp-*raw.IAT, maxLifeSec)
	}
	if nowUnix > *raw.Exp+skewSec {
		return errors.New("principal claims token expired")
	}
	if *raw.IAT > nowUnix+skewSec {
		return errors.New("principal claims token iat is in the future")
	}
	if raw.Nbf != nil && nowUnix+skewSec < *raw.Nbf {
		return errors.New("principal claims token not yet valid")
	}
	return nil
}

func audienceContains(aud []string, want string) bool {
	for _, a := range aud {
		if subtle.ConstantTimeCompare([]byte(a), []byte(want)) == 1 {
			return true
		}
	}
	return false
}
