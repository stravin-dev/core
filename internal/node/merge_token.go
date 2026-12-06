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
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

const (
	// DefaultGateMergeTokenIssuer is the canonical JWT issuer for Gate Merge Tokens (ADR-0007 §0.2).
	DefaultGateMergeTokenIssuer = "stravin-gate" //nolint:gosec // JWT issuer identifier, not a credential
	// MaxMergeTokenLifetime caps Gate Merge Token lifetime at 60s (exp - iat <= 60s).
	MaxMergeTokenLifetime = 60 * time.Second
	defaultMergeClockSkew = 5 * time.Second
)

// ProtectedRefChecker reports whether refName in repo is covered by an active PR-protection
// rule requiring a verified Gate Merge Token on AtomicRefCAS / MergeRefs (ADR-0007 §0.1, §0.2).
type ProtectedRefChecker interface {
	IsProtectedRef(ctx context.Context, repo tenant.RepoKey, meta ddb.RepoMeta, refName string) (bool, error)
}

// GateMergeTokenClaims is the signed JWT payload minted by Stravin Gate inside DecideAndLand
// (ADR-0007 §0.2, core-gate.md §4.4).
type GateMergeTokenClaims struct {
	Iss                   string `json:"iss"`
	TenantID              string `json:"tenant_id"`
	RepoID                string `json:"repo_id"`
	TargetRef             string `json:"target_ref"`
	ExpectedBaseOID       string `json:"expected_base_oid"`
	EvaluatedHeadOID      string `json:"evaluated_head_oid,omitempty"`
	ResultOID             string `json:"result_oid"`
	DecisionID            string `json:"decision_id"`
	EvaluatedPolicyDigest string `json:"evaluated_policy_digest"`
	JTI                   string `json:"jti"`
	IAT                   *int64 `json:"iat"`
	Exp                   *int64 `json:"exp"`
	Nbf                   *int64 `json:"nbf,omitempty"`
}

// JWKSGateMergeTokenVerifierConfig configures local, Valkey-free Gate Merge Token verification.
type JWKSGateMergeTokenVerifierConfig struct {
	Issuer      string
	KeyProvider jwks.KeyProvider
	Verifiers   *jwks.VerifierRegistry
	ClockSkew   time.Duration
	MaxLifetime time.Duration
	Now         func() time.Time
}

// JWKSGateMergeTokenVerifier verifies Gate Merge Tokens locally against cached Gate JWKS
// using the algorithm-agile jwks.VerifierRegistry. It pins target_ref, expected_base_oid,
// and result_oid without inspecting commit ancestry or trees so merge, rebase, fast_forward,
// and 3-way squash transitions all land cleanly (ADR-0007 §0.2).
type JWKSGateMergeTokenVerifier struct {
	issuer      string
	keys        jwks.KeyProvider
	verifiers   *jwks.VerifierRegistry
	clockSkew   time.Duration
	maxLifetime time.Duration
	now         func() time.Time
}

var _ MergeTokenVerifier = (*JWKSGateMergeTokenVerifier)(nil)

// NewJWKSGateMergeTokenVerifier constructs a validated JWKSGateMergeTokenVerifier.
func NewJWKSGateMergeTokenVerifier(cfg JWKSGateMergeTokenVerifierConfig) (*JWKSGateMergeTokenVerifier, error) {
	if cfg.KeyProvider == nil {
		return nil, errors.New("node: gate jwks key provider is required")
	}
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		issuer = DefaultGateMergeTokenIssuer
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
		skew = defaultMergeClockSkew
	}
	maxLife := cfg.MaxLifetime
	if maxLife <= 0 || maxLife > MaxMergeTokenLifetime {
		maxLife = MaxMergeTokenLifetime
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &JWKSGateMergeTokenVerifier{
		issuer:      issuer,
		keys:        cfg.KeyProvider,
		verifiers:   verifiers,
		clockSkew:   skew,
		maxLifetime: maxLife,
		now:         nowFn,
	}, nil
}

// VerifyMergeToken verifies token signature, issuer, lifetime (<= 60s), tenant/repo scope,
// and exact transition pinning (target_ref, old_oid == expected_base_oid, new_oid == result_oid).
func (v *JWKSGateMergeTokenVerifier) VerifyMergeToken(
	ctx context.Context,
	token string,
	repo tenant.RepoKey,
	updates []ddb.RefUpdate,
) (*wasm.GateAuthorization, error) {
	if v == nil {
		return nil, errors.New("merge token verifier is nil")
	}
	payloadBytes, _, err := jwks.VerifyCompactJWS(ctx, strings.TrimSpace(token), v.keys, v.verifiers)
	if err != nil {
		return nil, err
	}

	var claims GateMergeTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("malformed merge token payload")
	}

	if subtle.ConstantTimeCompare([]byte(claims.Iss), []byte(v.issuer)) != 1 {
		return nil, fmt.Errorf("untrusted merge token issuer %q", claims.Iss)
	}
	if subtle.ConstantTimeCompare([]byte(claims.TenantID), []byte(repo.TenantID)) != 1 {
		return nil, errors.New("merge token tenant_id mismatch")
	}
	if subtle.ConstantTimeCompare([]byte(claims.RepoID), []byte(repo.RepoID)) != 1 {
		return nil, errors.New("merge token repo_id mismatch")
	}

	if err := v.validateTimestamps(claims); err != nil {
		return nil, err
	}

	jti := strings.TrimSpace(claims.JTI)
	decisionID := strings.TrimSpace(claims.DecisionID)
	targetRef := strings.TrimSpace(claims.TargetRef)
	expectedBase := strings.TrimSpace(claims.ExpectedBaseOID)
	resultOID := strings.TrimSpace(claims.ResultOID)
	policyDigest := strings.TrimSpace(claims.EvaluatedPolicyDigest)

	if jti == "" {
		return nil, errors.New("merge token missing jti")
	}
	if decisionID == "" {
		return nil, errors.New("merge token missing decision_id")
	}
	if policyDigest == "" {
		return nil, errors.New("merge token missing evaluated_policy_digest")
	}
	if targetRef == "" || expectedBase == "" || resultOID == "" {
		return nil, errors.New("merge token missing target_ref, expected_base_oid, or result_oid")
	}

	if err := verifyTransitionPinning(updates, targetRef, expectedBase, resultOID); err != nil {
		return nil, err
	}

	return &wasm.GateAuthorization{
		Verified:              true,
		DecisionID:            decisionID,
		TargetRef:             targetRef,
		EvaluatedHeadOID:      strings.TrimSpace(claims.EvaluatedHeadOID),
		EvaluatedPolicyDigest: policyDigest,
		JTI:                   jti,
		ExpiresAt:             *claims.Exp,
	}, nil
}

func (v *JWKSGateMergeTokenVerifier) validateTimestamps(claims GateMergeTokenClaims) error {
	if claims.Exp == nil || claims.IAT == nil {
		return errors.New("merge token missing iat or exp")
	}
	nowUnix := v.now().UTC().Unix()
	skewSec := int64(v.clockSkew / time.Second)
	maxLifeSec := int64(v.maxLifetime / time.Second)

	if *claims.Exp <= *claims.IAT {
		return errors.New("merge token exp must be after iat")
	}
	if *claims.Exp-*claims.IAT > maxLifeSec {
		return fmt.Errorf("merge token lifetime %ds exceeds max %ds", *claims.Exp-*claims.IAT, maxLifeSec)
	}
	if nowUnix > *claims.Exp+skewSec {
		return errors.New("merge token expired")
	}
	if *claims.IAT > nowUnix+skewSec {
		return errors.New("merge token iat is in the future")
	}
	if claims.Nbf != nil && nowUnix+skewSec < *claims.Nbf {
		return errors.New("merge token not yet valid")
	}
	return nil
}

func verifyTransitionPinning(updates []ddb.RefUpdate, targetRef, expectedBase, resultOID string) error {
	matched := false
	for _, u := range updates {
		if u.RefName == targetRef {
			if matched {
				return fmt.Errorf("duplicate transition for target_ref %q", targetRef)
			}
			if subtle.ConstantTimeCompare([]byte(u.OldOID), []byte(expectedBase)) != 1 {
				return fmt.Errorf("expected_base_oid mismatch for %s", targetRef)
			}
			if subtle.ConstantTimeCompare([]byte(u.NewOID), []byte(resultOID)) != 1 {
				return fmt.Errorf("result_oid mismatch for %s", targetRef)
			}
			matched = true
			continue
		}
		// Non-target refs piggybacked on a Gate Merge Token must be speculative gate refs
		// (e.g. atomic cleanup of refs/stravin/gate/*) so a single token cannot authorize
		// unrelated branch/tag updates.
		if !strings.HasPrefix(u.RefName, GateRefPrefix) {
			return fmt.Errorf("merge token for %s does not authorize ref %s", targetRef, u.RefName)
		}
	}
	if !matched {
		return fmt.Errorf("target_ref %q not found in ref transitions", targetRef)
	}
	return nil
}

func mergeTokenJTIFromAuth(ga *wasm.GateAuthorization) *ddb.MergeTokenJTI {
	if ga == nil || !ga.Verified || ga.JTI == "" || ga.ExpiresAt <= 0 {
		return nil
	}
	return &ddb.MergeTokenJTI{
		JTI:        ga.JTI,
		DecisionID: ga.DecisionID,
		TargetRef:  ga.TargetRef,
		ExpiresAt:  time.Unix(ga.ExpiresAt, 0).UTC(),
	}
}
