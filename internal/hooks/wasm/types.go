package wasm

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"runtime"
	"strings"
	"time"
)

// Supported Git object hash formats for HookHostABI.
const (
	ObjectFormatSHA1   = "sha1"
	ObjectFormatSHA256 = "sha256"
)

// Ref-write operation identifiers carried in PushContext.Operation (ADR-0007 §0.1).
const (
	OperationReceivePack  = "receive_pack"
	OperationWebCommit    = "web_commit"
	OperationDeleteRef    = "delete_ref"
	OperationMergeRefs    = "merge_refs"
	OperationAtomicRefCAS = "atomic_ref_cas"
)

// Default resource guardrails for Tier 1 synchronous Wasm hooks.
const (
	DefaultModuleCacheSize  = 64
	DefaultTimeoutMS        = 50
	MaxTimeoutMS            = 250
	DefaultMemoryLimitMB    = 16
	MaxMemoryLimitMB        = 64
	DefaultMaxCommitsWalked = 1000
	DefaultMaxBlobBytesRead = 10 << 20 // 10 MiB
	DefaultMaxHostCalls     = 1024
	DefaultDiffTreeLimit    = 1000
	MaxDiffTreeLimit        = 10_000
	wasmPagesPerMB          = 16 // 1 Wasm linear memory page = 64 KiB
)

// Sentinel errors returned by the Tier 1 Wasm hook engine.
var (
	ErrTimeout              = errors.New("hooks/wasm: execution timed out")
	ErrBudgetExceeded       = errors.New("hooks/wasm: host-call budget exceeded")
	ErrMemoryLimitExceeded  = errors.New("hooks/wasm: memory limit exceeded")
	ErrChecksumMismatch     = errors.New("hooks/wasm: wasm sha256 mismatch")
	ErrInvalidConfig        = errors.New("hooks/wasm: invalid configuration")
	ErrModuleTrap           = errors.New("hooks/wasm: module trapped")
	ErrMissingArtifact      = errors.New("hooks/wasm: wasm artifact not found")
	ErrMissingAncestorChain = errors.New("hooks/wasm: missing ancestor_org_ids chain metadata")
)

// WasmLoader fetches content-addressed .wasm hook binaries by lowercase SHA-256 hex digest.
// Implementations (e.g., S3) are wired outside this package.
type WasmLoader interface {
	LoadWasm(ctx context.Context, sha256Hex string) ([]byte, error)
}

// HookConfigStore lists ordered Tier 1 Wasm hooks configured for a repository/organization.
// Implementations (e.g., DynamoDB) are wired outside this package.
type HookConfigStore interface {
	ListHooks(ctx context.Context, tenantID, repoID, orgID string) ([]HookConfig, error)
}

// HookChainConfigStore is an optional extension of HookConfigStore that resolves
// hooks across the full ordered ancestor scope chain [root_org, parent_orgs..., direct_org, repo].
type HookChainConfigStore interface {
	ListHooksForChain(ctx context.Context, tenantID, repoID string, ancestorOrgIDs []string) ([]HookConfig, error)
}

// ObjectReader is the narrow read-only Git object inspection contract consumed by HookHostABI.
// It mirrors internal/pack.ObjectReader without coupling internal/hooks/wasm to internal/pack.
type ObjectReader interface {
	ListNewCommits(oldOID, newOID [20]byte, limit uint32) ([]CommitMeta, error)
	DiffTree(oldTreeOID, newTreeOID [20]byte, limit uint32) ([]TreeChange, error)
	ReadBlobChunk(blobOID [20]byte, offset uint64, maxBytes uint32) ([]byte, error)
}

// ContextDiffTreeReader is an optional extension of ObjectReader that accepts a
// context.Context so host-side tree traversal aborts promptly on hook timeout.
type ContextDiffTreeReader interface {
	DiffTreeContext(ctx context.Context, oldTreeOID, newTreeOID [20]byte, limit uint32) ([]TreeChange, error)
}

// DualHashObjectReader is an optional extension of ObjectReader supporting both
// 40-hex SHA-1 and 64-hex SHA-256 object IDs for HookHostABI v2 calls.
type DualHashObjectReader interface {
	ListNewCommitsByHex(oldOIDHex, newOIDHex string, limit uint32) ([]CommitMeta, error)
	DiffTreeByHex(ctx context.Context, oldTreeOIDHex, newTreeOIDHex string, limit uint32) ([]TreeChange, error)
	ReadBlobChunkByHex(blobOIDHex string, offset uint64, maxBytes uint32) ([]byte, error)
}

// CommitPage holds a cursor-paged batch of commits returned by list_new_commits_v3.
type CommitPage struct {
	Commits    []CommitMeta
	NextCursor string
	HasMore    bool
}

// NewObjectReader is an optional extension of ObjectReader for HookHostABI v3
// new-object streaming and cursor-paged enumeration.
type NewObjectReader interface {
	WalkNewObjects(ctx context.Context, fn func(NewObjectEntry) error) error
	ListNewObjects(ctx context.Context, cursor string, limit uint32) (NewObjectPage, error)
}

// PagedCommitReader is an optional extension of ObjectReader for HookHostABI v3
// cursor-paged commit walks past the v2 1,000-commit cap.
type PagedCommitReader interface {
	ListNewCommitsPaged(ctx context.Context, oldOIDHex, newOIDHex, cursor string, limit uint32) (CommitPage, error)
}

// SignatureStatusReader is an optional extension of ObjectReader for HookHostABI v3
// native commit signature verification.
type SignatureStatusReader interface {
	GetSignatureStatus(ctx context.Context, commitOIDHex string) (SignatureResult, error)
}

// FailMode controls whether a hook runtime failure blocks or warns on a push.
type FailMode string

const (
	FailModeClosed FailMode = "closed"
	FailModeOpen   FailMode = "open"
)

// HookConfig describes a single synchronous Tier 1 Wasm hook in a push pipeline.
type HookConfig struct {
	HookID        string
	WasmSHA256    string
	RefGlob       string
	TimeoutMS     int
	MemoryLimitMB int
	FailMode      FailMode
}

// RefUpdate represents a single ref transition in an incoming Git push.
// For SHA-256 repositories, OldOIDHex and NewOIDHex carry the 64-character hex OIDs.
type RefUpdate struct {
	Ref       string
	OldOID    [20]byte
	NewOID    [20]byte
	OldOIDHex string
	NewOIDHex string
}

// EffectiveOldOIDHex returns OldOIDHex when set, otherwise the 40-hex encoding of OldOID.
func (u RefUpdate) EffectiveOldOIDHex() string {
	if u.OldOIDHex != "" {
		return u.OldOIDHex
	}
	return encodeOIDHex(u.OldOID)
}

// EffectiveNewOIDHex returns NewOIDHex when set, otherwise the 40-hex encoding of NewOID.
func (u RefUpdate) EffectiveNewOIDHex() string {
	if u.NewOIDHex != "" {
		return u.NewOIDHex
	}
	return encodeOIDHex(u.NewOID)
}

// GateAuthorization carries verified Gate Merge Token authorization claims
// attached to a protected-ref transition (ADR-0007 §0.2, §5.1).
type GateAuthorization struct {
	Verified              bool   `json:"verified"`
	DecisionID            string `json:"decision_id,omitempty"`
	TargetRef             string `json:"target_ref,omitempty"`
	EvaluatedHeadOID      string `json:"evaluated_head_oid,omitempty"`
	EvaluatedPolicyDigest string `json:"evaluated_policy_digest,omitempty"`
	JTI                   string `json:"-"`
	ExpiresAt             int64  `json:"-"`
}

// PushContext describes the incoming Git ref-write operation evaluated by hooks (v3).
type PushContext struct {
	TenantID          string
	RepoID            string
	OrgID             string
	AncestorOrgIDs    []string
	DefaultBranch     string
	ActorID           string
	Principal         *PrincipalClaims
	PushOptions       []string
	Operation         string
	ObjectFormat      string
	GateAuthorization *GateAuthorization
	Updates           []RefUpdate
}

// EffectiveAncestorOrgIDs returns the ordered org ancestry chain [root_org, ..., direct_org].
// When AncestorOrgIDs is empty and OrgID is set, it returns a single-element slice [OrgID].
func (p PushContext) EffectiveAncestorOrgIDs() []string {
	if len(p.AncestorOrgIDs) > 0 {
		return p.AncestorOrgIDs
	}
	if strings.TrimSpace(p.OrgID) != "" {
		return []string{strings.TrimSpace(p.OrgID)}
	}
	return nil
}

// EffectiveDirectOrgID returns the direct owning org (last entry in AncestorOrgIDs, or OrgID).
func (p PushContext) EffectiveDirectOrgID() string {
	if len(p.AncestorOrgIDs) > 0 {
		return p.AncestorOrgIDs[len(p.AncestorOrgIDs)-1]
	}
	return strings.TrimSpace(p.OrgID)
}

// EffectiveObjectFormat returns the repository's object format, defaulting to "sha1".
func (p PushContext) EffectiveObjectFormat() string {
	switch strings.ToLower(strings.TrimSpace(p.ObjectFormat)) {
	case ObjectFormatSHA256:
		return ObjectFormatSHA256
	default:
		return ObjectFormatSHA1
	}
}

// Signature represents a Git commit author or committer identity.
type Signature struct {
	Name  string    `json:"name"`
	Email string    `json:"email"`
	When  time.Time `json:"when"`
	Raw   string    `json:"raw,omitempty"`
}

// CommitMeta holds header fields and message parsed from a Git commit object.
type CommitMeta struct {
	OID         [20]byte
	TreeOID     [20]byte
	Parents     [][20]byte
	OIDHex      string
	TreeOIDHex  string
	ParentHexes []string
	Author      Signature
	Committer   Signature
	Message     string
}

// EffectiveOIDHex returns OIDHex when set, otherwise the 40-hex encoding of OID.
func (c CommitMeta) EffectiveOIDHex() string {
	if c.OIDHex != "" {
		return c.OIDHex
	}
	return encodeOIDHex(c.OID)
}

// EffectiveTreeOIDHex returns TreeOIDHex when set, otherwise the 40-hex encoding of TreeOID.
func (c CommitMeta) EffectiveTreeOIDHex() string {
	if c.TreeOIDHex != "" {
		return c.TreeOIDHex
	}
	return encodeOIDHex(c.TreeOID)
}

// EffectiveParentHexes returns ParentHexes when set, otherwise the 40-hex encodings of Parents.
func (c CommitMeta) EffectiveParentHexes() []string {
	if len(c.ParentHexes) > 0 {
		return c.ParentHexes
	}
	if len(c.Parents) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.Parents))
	for _, p := range c.Parents {
		out = append(out, encodeOIDHex(p))
	}
	return out
}

// ChangeKind classifies a file-level difference between two Git trees.
type ChangeKind string

const (
	ChangeAdd    ChangeKind = "add"
	ChangeModify ChangeKind = "modify"
	ChangeDelete ChangeKind = "delete"
)

// TreeChange describes a single changed path between two Git trees.
type TreeChange struct {
	Path      string
	Kind      ChangeKind
	OldMode   uint32
	NewMode   uint32
	OldOID    [20]byte
	NewOID    [20]byte
	OldOIDHex string
	NewOIDHex string
	OldSize   int64
	NewSize   int64
}

// EffectiveOldOIDHex returns OldOIDHex when set, otherwise the 40-hex encoding of OldOID.
func (ch TreeChange) EffectiveOldOIDHex() string {
	if ch.OldOIDHex != "" {
		return ch.OldOIDHex
	}
	return encodeOIDHex(ch.OldOID)
}

// EffectiveNewOIDHex returns NewOIDHex when set, otherwise the 40-hex encoding of NewOID.
func (ch TreeChange) EffectiveNewOIDHex() string {
	if ch.NewOIDHex != "" {
		return ch.NewOIDHex
	}
	return encodeOIDHex(ch.NewOID)
}

// VerdictDecision is the allow/reject decision emitted by a hook.
type VerdictDecision string

const (
	VerdictAllow  VerdictDecision = "ALLOW"
	VerdictReject VerdictDecision = "REJECT"
)

// RefVerdict records an optional per-ref decision from a hook.
type RefVerdict struct {
	Ref      string          `json:"ref"`
	Decision VerdictDecision `json:"decision"`
	Message  string          `json:"message,omitempty"`
}

// HookVerdict is the structured decision emitted via HookHostABI.SetVerdict.
type HookVerdict struct {
	Decision    VerdictDecision `json:"decision"`
	Message     string          `json:"message,omitempty"`
	RefVerdicts []RefVerdict    `json:"ref_verdicts,omitempty"`
}

// HookOutcome captures the result of running a single hook in the pipeline.
type HookOutcome struct {
	HookID      string
	Decision    VerdictDecision
	Message     string
	RefVerdicts []RefVerdict
	Warning     string
	Duration    time.Duration
	CacheHit    bool
}

// RuleOutcomeSummary carries a single rule evaluation outcome across the native
// ruleset / Wasm hook boundary for verdict outbox emission (ADR-0007 §4.4).
type RuleOutcomeSummary struct {
	ScopeType       string
	ScopeID         string
	RulesetID       string
	PolicyVersion   int64
	Enforcement     string
	RuleID          string
	RuleType        string
	Ref             string
	Result          string
	Message         string
	BypassActorID   string
	BypassActorType string
	BypassMode      string
	BypassReason    string
}

// PipelineResult is the aggregate outcome of evaluating all matching Tier 1 hooks for a push.
type PipelineResult struct {
	Allowed          bool
	RejectedBy       string
	Message          string
	RefVerdicts      []RefVerdict
	Warnings         []string
	HookOutcomes     []HookOutcome
	RulesetEvaluated bool
	ProtectedRef     bool
	BundleSHA256s    []string
	RuleOutcomes     []RuleOutcomeSummary
	DeferredRuleIDs  []string
}

// EngineConfig configures resource guardrails, caching, and bulkhead concurrency for Engine.
type EngineConfig struct {
	ModuleCacheSize      int
	MaxConcurrency       int
	DefaultTimeoutMS     int
	MaxTimeoutMS         int
	DefaultMemoryLimitMB int
	MaxMemoryLimitMB     int
	MaxCommitsWalked     uint32
	MaxBlobBytesRead     uint64
	MaxHostCalls         uint32
	ContentPool          *ContentPool
	RequireAncestorChain bool
	Logger               *slog.Logger
}

func (c EngineConfig) withDefaults() EngineConfig {
	if c.ModuleCacheSize <= 0 {
		c.ModuleCacheSize = DefaultModuleCacheSize
	}
	if c.MaxConcurrency <= 0 {
		c.MaxConcurrency = max(1, runtime.NumCPU()/4)
	}
	if c.DefaultTimeoutMS <= 0 {
		c.DefaultTimeoutMS = DefaultTimeoutMS
	}
	if c.MaxTimeoutMS <= 0 {
		c.MaxTimeoutMS = MaxTimeoutMS
	}
	if c.DefaultTimeoutMS > c.MaxTimeoutMS {
		c.DefaultTimeoutMS = c.MaxTimeoutMS
	}
	if c.DefaultMemoryLimitMB <= 0 {
		c.DefaultMemoryLimitMB = DefaultMemoryLimitMB
	}
	if c.MaxMemoryLimitMB <= 0 {
		c.MaxMemoryLimitMB = MaxMemoryLimitMB
	}
	if c.DefaultMemoryLimitMB > c.MaxMemoryLimitMB {
		c.DefaultMemoryLimitMB = c.MaxMemoryLimitMB
	}
	if c.MaxCommitsWalked == 0 {
		c.MaxCommitsWalked = DefaultMaxCommitsWalked
	}
	if c.MaxBlobBytesRead == 0 {
		c.MaxBlobBytesRead = DefaultMaxBlobBytesRead
	}
	if c.MaxHostCalls == 0 {
		c.MaxHostCalls = DefaultMaxHostCalls
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

func encodeOIDHex(oid [20]byte) string {
	return hex.EncodeToString(oid[:])
}
