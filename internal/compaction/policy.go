package compaction

import (
	"context"
	"fmt"

	"stravin.dev/core/internal/tenant"
)

// PackKind classifies an output pack produced by a compaction run.
const (
	PackKindCombined = ""
	PackKindTree     = "tree"
	PackKindMain     = "main"
)

// PackPolicy configures opt-in per-repository pack layout optimizations for
// low-latency random-access CAS reads (e.g. GitData batch reads or ABFS).
//
// The zero value disables all optimizations and preserves default stravin-pack
// compaction behavior with zero overhead.
type PackPolicy struct {
	// MaxDeltaDepth bounds the delta chain depth passed to git repack /
	// git pack-objects (--depth=N). Nil leaves Git's default unchanged;
	// 0 disables deltas completely; positive values cap chain depth at N.
	MaxDeltaDepth *int `json:"max_delta_depth,omitempty"`

	// SeparateTreePack splits tree objects into a dedicated tree-only packfile
	// separate from commits, blobs, and tags during compaction.
	SeparateTreePack bool `json:"separate_tree_pack,omitempty"`

	// TreeDeltaDepth bounds the delta chain depth for the dedicated tree-only
	// pack when SeparateTreePack is true. Nil defaults to 0 (no deltas in the
	// tree pack) for O(1) random-access tree reads.
	TreeDeltaDepth *int `json:"tree_delta_depth,omitempty"`
}

// IsDefault reports whether no opt-in policy overrides are configured.
func (p PackPolicy) IsDefault() bool {
	return p.MaxDeltaDepth == nil && !p.SeparateTreePack && p.TreeDeltaDepth == nil
}

// Validate rejects invalid negative delta depth values.
func (p PackPolicy) Validate() error {
	if p.MaxDeltaDepth != nil && *p.MaxDeltaDepth < 0 {
		return fmt.Errorf("%w: max_delta_depth %d must be >= 0", ErrInvalidConfig, *p.MaxDeltaDepth)
	}
	if p.TreeDeltaDepth != nil && *p.TreeDeltaDepth < 0 {
		return fmt.Errorf("%w: tree_delta_depth %d must be >= 0", ErrInvalidConfig, *p.TreeDeltaDepth)
	}
	return nil
}

// EffectiveTreeDeltaDepth returns the delta depth to use for the separated
// tree-only pack, defaulting to 0 (no deltas) when TreeDeltaDepth is nil.
func (p PackPolicy) EffectiveTreeDeltaDepth() int {
	if p.TreeDeltaDepth != nil {
		return *p.TreeDeltaDepth
	}
	return 0
}

// IntPtr returns a pointer to v for constructing PackPolicy literals.
func IntPtr(v int) *int {
	return &v
}

// PolicyResolver supplies opt-in per-repository PackPolicy overrides.
type PolicyResolver interface {
	ResolvePolicy(ctx context.Context, repo tenant.RepoKey) (PackPolicy, error)
}

// StaticPolicyResolver resolves opt-in PackPolicy entries from an immutable
// per-repository map. Unlisted repositories receive the zero-value default policy.
type StaticPolicyResolver struct {
	policies map[tenant.RepoKey]PackPolicy
}

// NewStaticPolicyResolver validates and constructs a StaticPolicyResolver.
func NewStaticPolicyResolver(policies map[tenant.RepoKey]PackPolicy) (*StaticPolicyResolver, error) {
	cp := make(map[tenant.RepoKey]PackPolicy, len(policies))
	for rk, pol := range policies {
		if err := rk.Validate(); err != nil {
			return nil, fmt.Errorf("%w: invalid policy repo key: %w", ErrInvalidConfig, err)
		}
		if err := pol.Validate(); err != nil {
			return nil, fmt.Errorf("policy for %s: %w", rk, err)
		}
		if pol.MaxDeltaDepth != nil {
			v := *pol.MaxDeltaDepth
			pol.MaxDeltaDepth = &v
		}
		if pol.TreeDeltaDepth != nil {
			v := *pol.TreeDeltaDepth
			pol.TreeDeltaDepth = &v
		}
		cp[rk] = pol
	}
	return &StaticPolicyResolver{policies: cp}, nil
}

// ResolvePolicy returns the configured PackPolicy for repo, or the zero-value
// default policy if repo has no explicit override.
func (r *StaticPolicyResolver) ResolvePolicy(_ context.Context, repo tenant.RepoKey) (PackPolicy, error) {
	if r == nil {
		return PackPolicy{}, nil
	}
	pol, ok := r.policies[repo]
	if !ok {
		return PackPolicy{}, nil
	}
	return pol, nil
}
