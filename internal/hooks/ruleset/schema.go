// Package ruleset implements Stravin Core's fleet-wide native Go RulesetEvaluator,
// signed data-only PolicyData schema and agile JWKS envelope verifier, gitignore-style
// wildmatch ref matcher, and active-working-set RAM PolicyCache (ADR-0007 §5.2, §5.5, §8.1).
package ruleset

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// PolicySchemaVersionV1 is the current PolicyData JSON schema version.
	PolicySchemaVersionV1 = 1

	// PolicyEnvelopeVersionV1 is the current signed PolicyEnvelope version.
	PolicyEnvelopeVersionV1 = 1

	// Scope types for PolicyData documents.
	ScopeTypeOrg  = "org"
	ScopeTypeRepo = "repo"

	// Ruleset target categories (ADR-0007 §2).
	CategoryBranch = "branch"
	CategoryTag    = "tag"
	CategoryPush   = "push"

	// Ruleset enforcement modes (ADR-0007 §1.2).
	EnforcementActive   = "active"
	EnforcementEvaluate = "evaluate"
	EnforcementDisabled = "disabled"

	// Per-rule bypass policy modes (ADR-0007 §3.3).
	BypassPolicyInherit  = "inherit"
	BypassPolicyOverride = "override"
	BypassPolicyNone     = "none"

	// Bypass actor modes (ADR-0007 §3.2).
	BypassModeAlways          = "always"
	BypassModePullRequestOnly = "pull_request_only"
	BypassModeExempt          = "exempt"

	// Symbolic bypass actor types (ADR-0007 §3.1).
	ActorTypeOrgRole  = "org_role"
	ActorTypeRepoRole = "repo_role"
	ActorTypeTeam     = "team"
	ActorTypeUser     = "user"
	ActorTypeApp      = "app"

	// Special ref selectors (ADR-0007 §1.4).
	SelectorAll           = "~ALL"
	SelectorDefaultBranch = "~DEFAULT_BRANCH"

	// MaxBypassReasonLen caps mandatory bypass justifications (ADR-0007 §3.4).
	MaxBypassReasonLen = 1000

	// ServiceActorGate is the implicit Stravin Gate service principal, which is
	// strictly forbidden from appearing in ruleset bypass_actors (ADR-0007 §3.1).
	ServiceActorGate = "svc:stravin-gate"
)

// RuleType identifies a built-in ruleset rule evaluated natively by Core (ADR-0007 §2).
type RuleType string

const (
	// Branch A1 & Tag B ref lifecycle rules.
	RuleCreation       RuleType = "creation"
	RuleUpdate         RuleType = "update"
	RuleDeletion       RuleType = "deletion"
	RuleNonFastForward RuleType = "non_fast_forward"

	// Branch A2 & A3 PR/check/queue rules (direct push blocked with MERGE_TOKEN_REQUIRED).
	RulePullRequestApprovals RuleType = "pull_request_approvals"
	RuleCodeOwnersReview     RuleType = "code_owners_review"
	RuleRequiredStatusChecks RuleType = "required_status_checks"
	RuleMergeQueue           RuleType = "merge_queue"

	// Branch A4 & Tag B commit history, integrity, and metadata rules.
	RuleRequiredLinearHistory    RuleType = "required_linear_history"
	RuleRequiredSignatures       RuleType = "required_signatures"
	RuleRequiredSignoff          RuleType = "required_signoff"
	RuleCommitMessagePattern     RuleType = "commit_message_pattern"
	RuleCommitAuthorEmailPattern RuleType = "commit_author_email_pattern"
	RuleCommitterEmailPattern    RuleType = "committer_email_pattern"
	RuleBranchNamePattern        RuleType = "branch_name_pattern"
	RuleTagNamePattern           RuleType = "tag_name_pattern"

	// Push C content rules.
	RuleFilePathRestriction      RuleType = "file_path_restriction"
	RuleMaxFilePathLength        RuleType = "max_file_path_length"
	RuleFileExtensionRestriction RuleType = "file_extension_restriction"
	RuleMaxFileSize              RuleType = "max_file_size"
)

// RuleResult records the per-rule evaluation verdict carried in EvalResult.
type RuleResult string

const (
	RuleResultPass           RuleResult = "PASS"
	RuleResultFail           RuleResult = "FAIL"
	RuleResultBypassed       RuleResult = "BYPASSED"
	RuleResultExempt         RuleResult = "EXEMPT"
	RuleResultDeferred       RuleResult = "DEFERRED"
	RuleResultEvaluatePassed RuleResult = "EVALUATE_PASSED"
	RuleResultEvaluateFailed RuleResult = "EVALUATE_FAILED"
)

// Sentinel errors returned by ruleset verification, caching, and evaluation.
var (
	ErrInvalidPolicy        = errors.New("hooks/ruleset: invalid policy document")
	ErrInvalidEnvelope      = errors.New("hooks/ruleset: invalid policy signature envelope")
	ErrInvalidSignature     = errors.New("hooks/ruleset: policy signature verification failed")
	ErrUnsupportedAlgorithm = errors.New("hooks/ruleset: unsupported signing algorithm")
	ErrUnknownKeyID         = errors.New("hooks/ruleset: unknown signing key id")
	ErrScopeMismatch        = errors.New("hooks/ruleset: policy tenant or scope mismatch")
	ErrDigestMismatch       = errors.New("hooks/ruleset: policy bundle_sha256 mismatch")
	ErrPolicyLoadFailed     = errors.New("hooks/ruleset: failed to load ruleset policy")
	ErrMergeTokenRequired   = errors.New("MERGE_TOKEN_REQUIRED")
)

// ScopeKey uniquely identifies an org or repo ruleset scope within a tenant.
type ScopeKey struct {
	TenantID  string
	ScopeType string // "org" or "repo"
	ScopeID   string // org_id or repo_id
}

// Validate checks that k has non-empty tenant, valid scope_type, and non-empty scope_id.
func (k ScopeKey) Validate() error {
	if strings.TrimSpace(k.TenantID) == "" {
		return fmt.Errorf("%w: empty tenant_id", ErrInvalidPolicy)
	}
	if k.ScopeType != ScopeTypeOrg && k.ScopeType != ScopeTypeRepo {
		return fmt.Errorf("%w: invalid scope_type %q", ErrInvalidPolicy, k.ScopeType)
	}
	if strings.TrimSpace(k.ScopeID) == "" {
		return fmt.Errorf("%w: empty scope_id", ErrInvalidPolicy)
	}
	return nil
}

// PolicyData is the signed, versioned, data-only document published per scope by Gate
// via ConfigureRulesetPolicy and cached in stravin-node RAM (ADR-0007 §5.2, §5.5).
type PolicyData struct {
	SchemaVersion int       `json:"schema_version"`
	TenantID      string    `json:"tenant_id"`
	ScopeType     string    `json:"scope_type"`
	ScopeID       string    `json:"scope_id"`
	BundleSHA256  string    `json:"bundle_sha256,omitempty"`
	Rulesets      []Ruleset `json:"rulesets"`
}

// Ruleset describes a single Branch, Tag, or Push ruleset attached to a scope.
type Ruleset struct {
	RulesetID           string        `json:"ruleset_id"`
	Name                string        `json:"name,omitempty"`
	PolicyVersion       int64         `json:"policy_version"`
	TargetCategory      string        `json:"target_category"`
	Enforcement         string        `json:"enforcement"`
	RepoTarget          *RepoTarget   `json:"repo_target,omitempty"`
	RefSelector         RefSelector   `json:"ref_selector,omitempty"`
	DefaultBypassActors []BypassActor `json:"default_bypass_actors,omitempty"`
	RequireBypassReason *bool         `json:"require_bypass_reason,omitempty"`
	Rules               []Rule        `json:"rules"`
}

// RepoTarget specifies which repositories an org-scoped ruleset applies to (ADR-0007 §5.2).
// Symbolic ~ALL targeting is represented as MatchAll: true plus optional ExcludedRepoIDs.
type RepoTarget struct {
	MatchAll        bool     `json:"match_all,omitempty"`
	IncludedRepoIDs []string `json:"included_repo_ids,omitempty"`
	ExcludedRepoIDs []string `json:"excluded_repo_ids,omitempty"`
}

// RefSelector selects target refs using include/exclude wildmatch patterns, ~ALL, or ~DEFAULT_BRANCH.
type RefSelector struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

// BypassActor defines a symbolic principal allowed to bypass a rule (ADR-0007 §3.1-3.2).
type BypassActor struct {
	ActorType    string `json:"actor_type"`
	ActorRef     string `json:"actor_ref"`
	BypassMode   string `json:"bypass_mode"`
	ExemptReason string `json:"exempt_reason,omitempty"`
}

// Rule defines one enforceable rule inside a Ruleset.
type Rule struct {
	RuleID       string        `json:"rule_id"`
	Type         RuleType      `json:"type"`
	BypassPolicy string        `json:"bypass_policy,omitempty"`
	BypassActors []BypassActor `json:"bypass_actors,omitempty"`
	Params       RuleParams    `json:"params,omitempty"`
}

// RuleParams holds optional rule-specific configuration parameters.
type RuleParams struct {
	// Metadata & ref-name pattern parameters.
	Pattern  string `json:"pattern,omitempty"`
	Operator string `json:"operator,omitempty"` // "regex" (default) | "starts_with" | "ends_with" | "contains"
	Negate   bool   `json:"negate,omitempty"`

	// Push content rule parameters (ADR-0007 §2.3).
	Patterns         []string `json:"patterns,omitempty"`
	Extensions       []string `json:"extensions,omitempty"`
	Exceptions       []string `json:"exceptions,omitempty"`
	MaxPathLength    int      `json:"max_path_length,omitempty"`
	MaxFileSizeBytes int64    `json:"max_file_size_bytes,omitempty"`

	// Branch update parameter.
	UpdateAllowsFetchAndMerge bool `json:"update_allows_fetch_and_merge,omitempty"`
}

// Validate checks structural and security invariants of a PolicyData document.
func (p PolicyData) Validate() error {
	if p.SchemaVersion != PolicySchemaVersionV1 {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrInvalidPolicy, p.SchemaVersion)
	}
	scope := ScopeKey{TenantID: p.TenantID, ScopeType: p.ScopeType, ScopeID: p.ScopeID}
	if err := scope.Validate(); err != nil {
		return err
	}
	for i, rs := range p.Rulesets {
		if strings.TrimSpace(rs.RulesetID) == "" {
			return fmt.Errorf("%w: ruleset[%d] missing ruleset_id", ErrInvalidPolicy, i)
		}
		switch rs.TargetCategory {
		case CategoryBranch, CategoryTag, CategoryPush:
		default:
			return fmt.Errorf("%w: ruleset %q invalid target_category %q", ErrInvalidPolicy, rs.RulesetID, rs.TargetCategory)
		}
		switch rs.Enforcement {
		case EnforcementActive, EnforcementEvaluate, EnforcementDisabled:
		default:
			return fmt.Errorf("%w: ruleset %q invalid enforcement %q", ErrInvalidPolicy, rs.RulesetID, rs.Enforcement)
		}
		for _, actor := range rs.DefaultBypassActors {
			if err := validateBypassActor(p.ScopeType, actor); err != nil {
				return fmt.Errorf("%w: ruleset %q default_bypass_actors: %w", ErrInvalidPolicy, rs.RulesetID, err)
			}
		}
		for j, rule := range rs.Rules {
			if strings.TrimSpace(rule.RuleID) == "" {
				return fmt.Errorf("%w: ruleset %q rule[%d] missing rule_id", ErrInvalidPolicy, rs.RulesetID, j)
			}
			if rule.Type == "" {
				return fmt.Errorf("%w: ruleset %q rule %q missing type", ErrInvalidPolicy, rs.RulesetID, rule.RuleID)
			}
			switch rule.BypassPolicy {
			case "", BypassPolicyInherit, BypassPolicyOverride, BypassPolicyNone:
			default:
				return fmt.Errorf("%w: ruleset %q rule %q invalid bypass_policy %q", ErrInvalidPolicy, rs.RulesetID, rule.RuleID, rule.BypassPolicy)
			}
			for _, actor := range rule.BypassActors {
				if err := validateBypassActor(p.ScopeType, actor); err != nil {
					return fmt.Errorf("%w: ruleset %q rule %q bypass_actors: %w", ErrInvalidPolicy, rs.RulesetID, rule.RuleID, err)
				}
			}
		}
	}
	return nil
}

func validateBypassActor(scopeType string, actor BypassActor) error {
	actorRef := strings.TrimSpace(actor.ActorRef)
	if actorRef == "" {
		return errors.New("empty actor_ref")
	}
	// ADR-0007 §3.1: svc:stravin-gate is an implicit system principal outside bypass_actors.
	if strings.EqualFold(actorRef, ServiceActorGate) {
		return errors.New("svc:stravin-gate is an implicit system principal and cannot appear in bypass_actors")
	}
	switch actor.ActorType {
	case ActorTypeOrgRole:
		if roleRank(actorRef) == 0 {
			return fmt.Errorf("invalid role %q for org_role bypass actor", actorRef)
		}
	case ActorTypeRepoRole:
		// ADR-0007 §3.1: repo_role actors are only valid on repository-scoped rulesets.
		if scopeType != ScopeTypeRepo {
			return errors.New("repo_role bypass actor is forbidden on org-scoped rulesets")
		}
		if roleRank(actorRef) == 0 {
			return fmt.Errorf("invalid role %q for repo_role bypass actor", actorRef)
		}
	case ActorTypeTeam, ActorTypeUser, ActorTypeApp:
	default:
		return fmt.Errorf("invalid actor_type %q", actor.ActorType)
	}
	switch actor.BypassMode {
	case BypassModeAlways, BypassModePullRequestOnly:
	case BypassModeExempt:
		// ADR-0007 §3.2: exempt mode is restricted exclusively to app principals.
		if actor.ActorType != ActorTypeApp {
			return errors.New("exempt bypass_mode is allowed only for app actors")
		}
		exemptReason := strings.TrimSpace(actor.ExemptReason)
		if exemptReason == "" {
			return errors.New("exempt bypass_mode requires non-empty exempt_reason")
		}
		if utf8.RuneCountInString(exemptReason) > MaxBypassReasonLen {
			return fmt.Errorf("exempt_reason exceeds maximum length of %d characters", MaxBypassReasonLen)
		}
	default:
		return fmt.Errorf("invalid bypass_mode %q", actor.BypassMode)
	}
	return nil
}

// OrgRoleClaim carries the principal's effective role on one org in the ancestor chain.
type OrgRoleClaim struct {
	OrgID string `json:"org_id"`
	Role  string `json:"role"`
}

// PrincipalClaims carries verified principal identity claims for symbolic actor matching.
type PrincipalClaims struct {
	ActorID          string         `json:"actor_id"`
	ActorKind        string         `json:"actor_kind"` // "human" | "agent" | "app" | "service"
	OnBehalfOf       string         `json:"on_behalf_of,omitempty"`
	OrgRoles         []OrgRoleClaim `json:"org_roles,omitempty"`
	RepoRole         string         `json:"repo_role,omitempty"`
	TeamIDs          []string       `json:"team_ids,omitempty"`
	TeamIDsTruncated bool           `json:"team_ids_truncated,omitempty"`
	ClaimsEpoch      uint64         `json:"claims_epoch,omitempty"`
}

// GateAuthorization carries verified Gate Merge Token authorization for a protected ref.
type GateAuthorization struct {
	Verified   bool
	DecisionID string
	TargetRef  string
}

// RefUpdate describes a single ref transition being evaluated.
type RefUpdate struct {
	Ref       string
	OldOIDHex string
	NewOIDHex string
}

// EvalRequest is the input to RulesetEvaluator.Evaluate.
type EvalRequest struct {
	TenantID          string
	RepoID            string
	AncestorOrgIDs    []string // ordered [root_org, parent_orgs..., direct_org]
	DefaultBranch     string   // from repo META.DefaultBranch (e.g. "refs/heads/main")
	Operation         string   // receive_pack | web_commit | delete_ref | merge_refs | atomic_ref_cas
	ObjectFormat      string   // sha1 | sha256
	Principal         PrincipalClaims
	PushOptions       []string
	GateAuthorization *GateAuthorization
	Updates           []RefUpdate
}

// RuleOutcome records the evaluation outcome of one rule on one ref (or push).
type RuleOutcome struct {
	ScopeType       string     `json:"scope_type"`
	ScopeID         string     `json:"scope_id"`
	RulesetID       string     `json:"ruleset_id"`
	PolicyVersion   int64      `json:"policy_version"`
	Enforcement     string     `json:"enforcement"`
	RuleID          string     `json:"rule_id"`
	RuleType        RuleType   `json:"rule_type"`
	Ref             string     `json:"ref,omitempty"`
	Result          RuleResult `json:"result"`
	Message         string     `json:"message,omitempty"`
	BypassActorID   string     `json:"bypass_actor_id,omitempty"`
	BypassActorType string     `json:"bypass_actor_type,omitempty"`
	BypassMode      string     `json:"bypass_mode,omitempty"`
	BypassReason    string     `json:"bypass_reason,omitempty"`
}

// EvalResult is the aggregate verdict of native Go ruleset evaluation across the ancestor chain.
type EvalResult struct {
	Allowed         bool
	Message         string
	RejectedBy      string
	ProtectedRef    bool
	BundleSHA256s   []string
	RuleOutcomes    []RuleOutcome
	ShadowOutcomes  []RuleOutcome
	DeferredRuleIDs []string
}
