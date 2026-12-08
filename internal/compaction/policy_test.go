package compaction

import (
	"context"
	"errors"
	"testing"

	"stravin.dev/core/internal/tenant"
)

func TestPackPolicy_DefaultsAndValidation(t *testing.T) {
	var def PackPolicy
	if !def.IsDefault() {
		t.Fatal("zero PackPolicy must be default")
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("zero PackPolicy.Validate() = %v", err)
	}
	if got := def.EffectiveTreeDeltaDepth(); got != 0 {
		t.Fatalf("EffectiveTreeDeltaDepth = %d, want 0", got)
	}

	shallow := PackPolicy{MaxDeltaDepth: IntPtr(2)}
	if shallow.IsDefault() {
		t.Fatal("MaxDeltaDepth=2 policy must not be default")
	}
	if err := shallow.Validate(); err != nil {
		t.Fatalf("shallow.Validate() = %v", err)
	}

	sep := PackPolicy{SeparateTreePack: true, TreeDeltaDepth: IntPtr(1)}
	if sep.IsDefault() {
		t.Fatal("SeparateTreePack policy must not be default")
	}
	if got := sep.EffectiveTreeDeltaDepth(); got != 1 {
		t.Fatalf("EffectiveTreeDeltaDepth = %d, want 1", got)
	}

	for _, bad := range []PackPolicy{
		{MaxDeltaDepth: IntPtr(-1)},
		{TreeDeltaDepth: IntPtr(-3)},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("Validate(%+v) = %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func TestStaticPolicyResolver(t *testing.T) {
	rk1 := mustTestRepoKey(t, "acme", "monorepo")
	rk2 := mustTestRepoKey(t, "acme", "standard")

	resolver, err := NewStaticPolicyResolver(map[tenant.RepoKey]PackPolicy{
		rk1: {MaxDeltaDepth: IntPtr(4), SeparateTreePack: true},
	})
	if err != nil {
		t.Fatalf("NewStaticPolicyResolver: %v", err)
	}

	got1, err := resolver.ResolvePolicy(context.Background(), rk1)
	if err != nil {
		t.Fatalf("ResolvePolicy(rk1): %v", err)
	}
	if !got1.SeparateTreePack || got1.MaxDeltaDepth == nil || *got1.MaxDeltaDepth != 4 {
		t.Fatalf("unexpected rk1 policy: %+v", got1)
	}

	got2, err := resolver.ResolvePolicy(context.Background(), rk2)
	if err != nil {
		t.Fatalf("ResolvePolicy(rk2): %v", err)
	}
	if !got2.IsDefault() {
		t.Fatalf("unlisted repo must receive default policy, got %+v", got2)
	}

	if _, err := NewStaticPolicyResolver(map[tenant.RepoKey]PackPolicy{
		rk1: {MaxDeltaDepth: IntPtr(-1)},
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("invalid policy err = %v, want ErrInvalidConfig", err)
	}
}
