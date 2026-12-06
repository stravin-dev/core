package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/storage/s3"
	"stravin.dev/core/internal/tenant"
)

// RulesetPolicyStore is the narrow DynamoDB seam for writing RULESET_POLICY pointers.
// *ddb.Repository satisfies this interface directly.
type RulesetPolicyStore interface {
	PutRulesetPolicy(ctx context.Context, ptr ddb.RulesetPolicyPointer) error
}

// RulesetPolicyObjectStore is the narrow S3 seam for uploading signed PolicyData envelopes.
// *s3.Store satisfies this interface directly.
type RulesetPolicyObjectStore interface {
	PutRulesetPolicy(ctx context.Context, bundleSHA256 string, policyDoc []byte) error
}

// ServiceOption configures optional capabilities on Service.
type ServiceOption func(*Service)

// WithPolicyVerifier enables cryptographic verification of signed PolicyEnvelope
// payloads during ConfigureRulesetPolicy before persisting to S3 and DynamoDB.
func WithPolicyVerifier(v *ruleset.EnvelopeVerifier) ServiceOption {
	return func(s *Service) {
		s.policyVerifier = v
	}
}

// ConfigureRulesetPolicyInput publishes a signed, data-only PolicyData document
// for a repository or organization scope (ADR-0007 §5.5).
type ConfigureRulesetPolicyInput struct {
	TenantID       string
	ScopeType      string // "repo" or "org"
	ScopeID        string // repo_id or org_id
	PolicyEnvelope []byte
	FailMode       ddb.FailMode // defaults to "closed"; "open" is rejected
}

// ConfigureRulesetPolicyResult summarizes a published ruleset PolicyData pointer.
type ConfigureRulesetPolicyResult struct {
	TenantID     string `json:"tenant_id"`
	ScopeType    string `json:"scope_type"`
	ScopeID      string `json:"scope_id"`
	BundleSHA256 string `json:"bundle_sha256"`
	S3Key        string `json:"s3_key"`
	FailMode     string `json:"fail_mode"`
}

// ConfigureRulesetPolicy validates/verifies PolicyEnvelope, uploads it to S3 at
// policies/{bundle_sha256}.json, and advances the scope's RULESET_POLICY pointer
// in DynamoDB (PK=T#{tenant}#REPO#{repo} or T#{tenant}#ORG#{org}, SK=RULESET_POLICY).
func (s *Service) ConfigureRulesetPolicy(ctx context.Context, in ConfigureRulesetPolicyInput) (ConfigureRulesetPolicyResult, error) {
	if s.s3 == nil {
		return ConfigureRulesetPolicyResult{}, errors.New("admin: s3 store is required for ruleset policies")
	}
	policyObjStore, ok := s.s3.(RulesetPolicyObjectStore)
	if !ok {
		return ConfigureRulesetPolicyResult{}, errors.New("admin: s3 store does not support ruleset policy uploads")
	}
	policyDDBStore, ok := s.ddb.(RulesetPolicyStore)
	if !ok {
		return ConfigureRulesetPolicyResult{}, errors.New("admin: ddb store does not support ruleset policy pointers")
	}

	failMode := in.FailMode
	if failMode == "" {
		failMode = ddb.FailModeClosed
	}
	if failMode != ddb.FailModeClosed {
		return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: ruleset policy fail_mode must be %q (got %q)", ddb.FailModeClosed, failMode)
	}

	scope := ruleset.ScopeKey{
		TenantID:  strings.TrimSpace(in.TenantID),
		ScopeType: strings.TrimSpace(in.ScopeType),
		ScopeID:   strings.TrimSpace(in.ScopeID),
	}
	if err := scope.Validate(); err != nil {
		return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: invalid policy scope: %w", err)
	}

	var bundleSHA string
	if s.policyVerifier != nil {
		_, verifiedSHA, err := s.policyVerifier.Verify(ctx, in.PolicyEnvelope, scope, "")
		if err != nil {
			return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: verify ruleset policy envelope: %w", err)
		}
		bundleSHA = verifiedSHA
	} else {
		_, policy, actualSHA, err := ruleset.ParseUnverifiedEnvelope(in.PolicyEnvelope)
		if err != nil {
			return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: parse ruleset policy envelope: %w", err)
		}
		if policy.TenantID != scope.TenantID || policy.ScopeType != scope.ScopeType || policy.ScopeID != scope.ScopeID {
			return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: %w: envelope scope (%s/%s/%s) != request scope (%s/%s/%s)",
				ruleset.ErrScopeMismatch,
				policy.TenantID, policy.ScopeType, policy.ScopeID,
				scope.TenantID, scope.ScopeType, scope.ScopeID,
			)
		}
		bundleSHA = actualSHA
	}

	s3Key, err := s3.RulesetPolicyKey(bundleSHA)
	if err != nil {
		return ConfigureRulesetPolicyResult{}, err
	}
	if err := policyObjStore.PutRulesetPolicy(ctx, bundleSHA, in.PolicyEnvelope); err != nil {
		return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: upload ruleset policy: %w", err)
	}

	ptr := ddb.RulesetPolicyPointer{
		TenantID:     tenant.TenantID(scope.TenantID),
		ScopeType:    scope.ScopeType,
		ScopeID:      scope.ScopeID,
		BundleSHA256: bundleSHA,
		S3Key:        s3Key,
		FailMode:     ddb.FailModeClosed,
	}
	if err := policyDDBStore.PutRulesetPolicy(ctx, ptr); err != nil {
		return ConfigureRulesetPolicyResult{}, fmt.Errorf("admin: write ruleset policy pointer: %w", err)
	}

	return ConfigureRulesetPolicyResult{
		TenantID:     scope.TenantID,
		ScopeType:    scope.ScopeType,
		ScopeID:      scope.ScopeID,
		BundleSHA256: bundleSHA,
		S3Key:        s3Key,
		FailMode:     string(ddb.FailModeClosed),
	}, nil
}
