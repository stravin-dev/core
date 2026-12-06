package node

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type countingHookChainStore struct {
	chainCalls atomic.Int64
	hooks      []ddb.HookConfig
	err        error
}

func (s *countingHookChainStore) GetEffectiveHooks(_ context.Context, _ tenant.RepoKey, _ string) ([]ddb.HookConfig, error) {
	s.chainCalls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.hooks, nil
}

func (s *countingHookChainStore) GetEffectiveHooksChain(_ context.Context, _ tenant.RepoKey, _ []string) ([]ddb.HookConfig, error) {
	s.chainCalls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return s.hooks, nil
}

func TestCachedDDBHookConfigStore_WarmZeroReadsAndFailClosedOnError(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	backend := &countingHookChainStore{}

	cached := NewCachedDDBHookConfigStore(backend, 5*time.Second)
	cached.now = func() time.Time { return now }

	// 1. Cold miss hits backend once; subsequent warm calls hit RAM (0 DDB reads).
	for i := 0; i < 10; i++ {
		got, err := cached.ListHooksForChain(context.Background(), "acme", "monorepo", []string{"org_root", "org_eng"})
		if err != nil {
			t.Fatalf("ListHooksForChain[%d]: %v", i, err)
		}
		if len(got) != 0 {
			t.Fatalf("got %d hooks, want 0", len(got))
		}
	}
	if calls := backend.chainCalls.Load(); calls != 1 {
		t.Fatalf("backend calls = %d, want 1 (0 reads on warm hits)", calls)
	}

	// 2. After TTL expiry, backend is queried again and picks up newly configured hook.
	now = now.Add(6 * time.Second)
	backend.hooks = []ddb.HookConfig{{HookID: "custom-hook", WasmSHA256: "abc", FailMode: ddb.FailModeClosed}}
	got, err := cached.ListHooksForChain(context.Background(), "acme", "monorepo", []string{"org_root", "org_eng"})
	if err != nil {
		t.Fatalf("ListHooksForChain(post-ttl): %v", err)
	}
	if len(got) != 1 || got[0].HookID != "custom-hook" {
		t.Fatalf("post-ttl hooks = %+v, want [custom-hook]", got)
	}
	if calls := backend.chainCalls.Load(); calls != 2 {
		t.Fatalf("backend calls = %d, want 2", calls)
	}

	// 3. Errors are never cached (fail closed on every call while backend is down).
	cached.InvalidateAll()
	backend.err = errors.New("ddb transient failure")
	for i := 0; i < 3; i++ {
		if _, err := cached.ListHooksForChain(context.Background(), "acme", "monorepo", []string{"org_root"}); err == nil {
			t.Fatalf("call %d expected error, got nil", i)
		}
	}
	if calls := backend.chainCalls.Load(); calls != 5 {
		t.Fatalf("backend calls after 3 errors = %d, want 5 (errors must not be cached)", calls)
	}
}
