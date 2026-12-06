package node

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"

	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type memAncestorMetaStore struct {
	mu    sync.Mutex
	metas map[tenant.RepoKey]ddb.RepoMeta
}

func newMemAncestorMetaStore() *memAncestorMetaStore {
	return &memAncestorMetaStore{metas: make(map[tenant.RepoKey]ddb.RepoMeta)}
}

func (s *memAncestorMetaStore) Put(meta ddb.RepoMeta) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metas[meta.Repo] = meta
}

func (s *memAncestorMetaStore) GetMeta(_ context.Context, repo tenant.RepoKey) (ddb.RepoMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[repo]
	if !ok {
		return ddb.RepoMeta{}, ddb.ErrNotFound
	}
	return m, nil
}

func (s *memAncestorMetaStore) UpdateAncestorOrgIDs(_ context.Context, repo tenant.RepoKey, ids []string) error {
	if err := ddb.ValidateAncestorOrgIDs(ids); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.metas[repo]
	if !ok {
		return ddb.ErrNotFound
	}
	m.AncestorOrgIDs = append([]string(nil), ids...)
	s.metas[repo] = m
	return nil
}

func (s *memAncestorMetaStore) ListTenantRepoIDs(_ context.Context, tid tenant.TenantID) ([]tenant.RepoID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []tenant.RepoID
	for rk := range s.metas {
		if rk.TenantID == tid {
			out = append(out, rk.RepoID)
		}
	}
	return out, nil
}

func TestAncestorLifecycleHandler_RepoCreatedRepoMovedOrgMoved(t *testing.T) {
	ctx := context.Background()
	store := newMemAncestorMetaStore()
	rk1, _ := tenant.NewRepoKey("acme", "payments")
	rk2, _ := tenant.NewRepoKey("acme", "billing")
	rkOther, _ := tenant.NewRepoKey("acme", "unrelated")

	seed := func(rk tenant.RepoKey, chain []string) {
		store.Put(ddb.RepoMeta{
			Repo:           rk,
			HomeRegion:     "us-east-1",
			FailoverEpoch:  1,
			RefShards:      1,
			ManifestShards: 1,
			WriteState:     lease.ModeActive,
			AncestorOrgIDs: chain,
		})
	}
	seed(rk1, nil)
	seed(rk2, []string{"org_root", "org_eng", "org_fin"})
	seed(rkOther, []string{"org_root", "org_sales"})

	h, err := NewAncestorLifecycleHandler(store)
	if err != nil {
		t.Fatalf("NewAncestorLifecycleHandler: %v", err)
	}

	// 1. auth.repo.created materializes initial ancestor_org_ids.
	createdEv, _ := json.Marshal(map[string]any{
		"event_type": "auth.repo.created",
		"data": map[string]any{
			"tenant_id":        "acme",
			"repo_id":          "payments",
			"ancestor_org_ids": []string{"org_root", "org_eng", "org_pay"},
		},
	})
	if err := h.HandleEvent(ctx, "stravin.auth.acme.repo.created", createdEv); err != nil {
		t.Fatalf("HandleEvent(repo.created): %v", err)
	}
	m1, _ := store.GetMeta(ctx, rk1)
	if want := []string{"org_root", "org_eng", "org_pay"}; !reflect.DeepEqual(m1.AncestorOrgIDs, want) {
		t.Fatalf("after repo.created: got %v, want %v", m1.AncestorOrgIDs, want)
	}

	// 2. repo.moved updates the moved repository's ancestor_org_ids.
	repoMovedEv, _ := json.Marshal(map[string]any{
		"event_type": "auth.repo.moved",
		"data": map[string]any{
			"tenant_id":            "acme",
			"repo_id":              "payments",
			"new_ancestor_org_ids": []string{"org_root", "org_eng", "org_fin"},
		},
	})
	if err := h.HandleEvent(ctx, "stravin.auth.acme.repo.moved", repoMovedEv); err != nil {
		t.Fatalf("HandleEvent(repo.moved): %v", err)
	}
	m1, _ = store.GetMeta(ctx, rk1)
	if want := []string{"org_root", "org_eng", "org_fin"}; !reflect.DeepEqual(m1.AncestorOrgIDs, want) {
		t.Fatalf("after repo.moved: got %v, want %v", m1.AncestorOrgIDs, want)
	}

	// 3. org.moved rewrites the moved org's prefix across all descendant repos while
	//    preserving descendant sub-org segments and leaving unrelated repos untouched.
	orgMovedEv, _ := json.Marshal(map[string]any{
		"event_type": "auth.org.moved",
		"data": map[string]any{
			"tenant_id":            "acme",
			"org_id":               "org_eng",
			"new_ancestor_org_ids": []string{"org_root", "org_platform", "org_eng"},
		},
	})
	if err := h.HandleEvent(ctx, "stravin.auth.acme.org.moved", orgMovedEv); err != nil {
		t.Fatalf("HandleEvent(org.moved): %v", err)
	}

	wantAfterOrgMove := []string{"org_root", "org_platform", "org_eng", "org_fin"}
	for _, rk := range []tenant.RepoKey{rk1, rk2} {
		m, _ := store.GetMeta(ctx, rk)
		if !reflect.DeepEqual(m.AncestorOrgIDs, wantAfterOrgMove) {
			t.Fatalf("after org.moved %s: got %v, want %v", rk, m.AncestorOrgIDs, wantAfterOrgMove)
		}
	}
	mOther, _ := store.GetMeta(ctx, rkOther)
	if want := []string{"org_root", "org_sales"}; !reflect.DeepEqual(mOther.AncestorOrgIDs, want) {
		t.Fatalf("unrelated repo modified: got %v, want %v", mOther.AncestorOrgIDs, want)
	}

	// 4. Missing ancestor_org_ids in repo.created fails closed with an error.
	badEv, _ := json.Marshal(map[string]any{
		"event_type": "auth.repo.created",
		"data": map[string]any{
			"tenant_id": "acme",
			"repo_id":   "payments",
		},
	})
	if err := h.HandleEvent(ctx, "stravin.auth.acme.repo.created", badEv); err == nil {
		t.Fatal("expected error when repo.created omits ancestor_org_ids")
	}

	// 5. Missing repo returns ddb.ErrNotFound.
	missingRepoEv, _ := json.Marshal(map[string]any{
		"event_type": "auth.repo.moved",
		"data": map[string]any{
			"tenant_id":            "acme",
			"repo_id":              "does-not-exist",
			"new_ancestor_org_ids": []string{"org_root"},
		},
	})
	if err := h.HandleEvent(ctx, "stravin.auth.acme.repo.moved", missingRepoEv); !errors.Is(err, ddb.ErrNotFound) {
		t.Fatalf("missing repo err = %v, want ddb.ErrNotFound", err)
	}
}
