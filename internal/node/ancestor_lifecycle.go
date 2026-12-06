package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

// AncestorMetaStore is the narrow DynamoDB seam for materializing ancestor_org_ids
// on repository META items in response to auth lifecycle events.
// *ddb.Repository satisfies this interface directly.
type AncestorMetaStore interface {
	GetMeta(ctx context.Context, repo tenant.RepoKey) (ddb.RepoMeta, error)
	UpdateAncestorOrgIDs(ctx context.Context, repo tenant.RepoKey, ancestorOrgIDs []string) error
}

// TenantRepoLister is an optional extension of AncestorMetaStore that enumerates
// repositories in a tenant when an org.moved event does not list affected_repo_ids.
type TenantRepoLister interface {
	ListTenantRepoIDs(ctx context.Context, tenantID tenant.TenantID) ([]tenant.RepoID, error)
}

// AncestorLifecycleHandler materializes repo META.ancestor_org_ids from
// stravin.auth.<tenant_id>.repo.created, repo.moved, and org.moved events.
type AncestorLifecycleHandler struct {
	store AncestorMetaStore
}

// NewAncestorLifecycleHandler constructs an AncestorLifecycleHandler.
func NewAncestorLifecycleHandler(store AncestorMetaStore) (*AncestorLifecycleHandler, error) {
	if store == nil {
		return nil, errors.New("node: ancestor meta store is required")
	}
	return &AncestorLifecycleHandler{store: store}, nil
}

type ancestorAffectedRepo struct {
	RepoID         string   `json:"repo_id"`
	AncestorOrgIDs []string `json:"ancestor_org_ids"`
}

type ancestorLifecyclePayload struct {
	TenantID          string                 `json:"tenant_id"`
	RootTenantID      string                 `json:"root_tenant_id"`
	RepoID            string                 `json:"repo_id"`
	OrgID             string                 `json:"org_id"`
	AncestorOrgIDs    []string               `json:"ancestor_org_ids"`
	NewAncestorOrgIDs []string               `json:"new_ancestor_org_ids"`
	AffectedRepoIDs   []string               `json:"affected_repo_ids"`
	AffectedRepos     []ancestorAffectedRepo `json:"affected_repos"`
}

type ancestorLifecycleEnvelope struct {
	ancestorLifecyclePayload
	EventType string                    `json:"event_type"`
	Data      *ancestorLifecyclePayload `json:"data"`
	Payload   *ancestorLifecyclePayload `json:"payload"`
}

// HandleEvent processes a single auth lifecycle event (repo.created, repo.moved, org.moved)
// and updates META.ancestor_org_ids for all affected repositories.
func (h *AncestorLifecycleHandler) HandleEvent(ctx context.Context, subject string, raw []byte) error {
	var env ancestorLifecycleEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("node: decode ancestor lifecycle event %q: %w", subject, err)
	}

	p := mergeAncestorPayload(env, subject)
	kind := classifyAncestorEvent(subject, env.EventType)

	switch kind {
	case "repo.created", "repo.moved":
		return h.handleRepoEvent(ctx, p)
	case "org.moved":
		return h.handleOrgMoved(ctx, p)
	default:
		return nil
	}
}

func (h *AncestorLifecycleHandler) handleRepoEvent(ctx context.Context, p ancestorLifecyclePayload) error {
	rk, err := tenant.NewRepoKey(p.TenantID, p.RepoID)
	if err != nil {
		return fmt.Errorf("node: ancestor lifecycle repo key: %w", err)
	}
	chain := p.NewAncestorOrgIDs
	if len(chain) == 0 {
		chain = p.AncestorOrgIDs
	}
	if len(chain) == 0 && strings.TrimSpace(p.OrgID) != "" {
		chain = []string{strings.TrimSpace(p.OrgID)}
	}
	if len(chain) == 0 {
		return fmt.Errorf("node: missing ancestor_org_ids in repo lifecycle event for %s", rk)
	}
	return h.store.UpdateAncestorOrgIDs(ctx, rk, chain)
}

func (h *AncestorLifecycleHandler) handleOrgMoved(ctx context.Context, p ancestorLifecyclePayload) error {
	tid := tenant.TenantID(strings.TrimSpace(p.TenantID))
	if err := tid.Validate(); err != nil {
		return fmt.Errorf("node: org.moved tenant_id: %w", err)
	}

	// Explicit per-repo chains take precedence when supplied by stravin-auth.
	if len(p.AffectedRepos) > 0 {
		for _, ar := range p.AffectedRepos {
			rk, err := tenant.NewRepoKey(string(tid), ar.RepoID)
			if err != nil {
				return fmt.Errorf("node: org.moved affected repo %q: %w", ar.RepoID, err)
			}
			if len(ar.AncestorOrgIDs) == 0 {
				return fmt.Errorf("node: org.moved missing ancestor_org_ids for %s", rk)
			}
			if err := h.store.UpdateAncestorOrgIDs(ctx, rk, ar.AncestorOrgIDs); err != nil {
				return err
			}
		}
		return nil
	}

	movedOrgID := strings.TrimSpace(p.OrgID)
	newPrefix := p.NewAncestorOrgIDs
	if len(newPrefix) == 0 {
		newPrefix = p.AncestorOrgIDs
	}
	if movedOrgID == "" || len(newPrefix) == 0 {
		return errors.New("node: org.moved requires org_id and new_ancestor_org_ids (or affected_repos)")
	}
	// Ensure movedOrgID is the tail of newPrefix (append if caller supplied only parent ancestors).
	if newPrefix[len(newPrefix)-1] != movedOrgID {
		newPrefix = append(append([]string(nil), newPrefix...), movedOrgID)
	}

	repoIDs := make([]tenant.RepoID, 0, len(p.AffectedRepoIDs))
	for _, id := range p.AffectedRepoIDs {
		rid := tenant.RepoID(strings.TrimSpace(id))
		if err := rid.Validate(); err != nil {
			return fmt.Errorf("node: org.moved affected_repo_id %q: %w", id, err)
		}
		repoIDs = append(repoIDs, rid)
	}
	if len(repoIDs) == 0 {
		lister, ok := h.store.(TenantRepoLister)
		if !ok {
			return nil
		}
		var err error
		repoIDs, err = lister.ListTenantRepoIDs(ctx, tid)
		if err != nil {
			return fmt.Errorf("node: org.moved list tenant repos: %w", err)
		}
	}

	for _, rid := range repoIDs {
		rk := tenant.RepoKey{TenantID: tid, RepoID: rid}
		meta, err := h.store.GetMeta(ctx, rk)
		if err != nil {
			if errors.Is(err, ddb.ErrNotFound) {
				continue
			}
			return err
		}
		updated, changed := rewriteOrgAncestryPrefix(meta.AncestorOrgIDs, movedOrgID, newPrefix)
		if !changed {
			continue
		}
		if err := h.store.UpdateAncestorOrgIDs(ctx, rk, updated); err != nil {
			return err
		}
	}
	return nil
}

// rewriteOrgAncestryPrefix replaces [..., movedOrgID] with newPrefix while preserving
// any descendant sub-orgs that appeared after movedOrgID.
func rewriteOrgAncestryPrefix(current []string, movedOrgID string, newPrefix []string) ([]string, bool) {
	idx := -1
	for i, org := range current {
		if org == movedOrgID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return current, false
	}
	tail := current[idx+1:]
	out := make([]string, 0, len(newPrefix)+len(tail))
	out = append(out, newPrefix...)
	out = append(out, tail...)
	return out, true
}

func mergeAncestorPayload(env ancestorLifecycleEnvelope, subject string) ancestorLifecyclePayload {
	p := env.ancestorLifecyclePayload
	for _, nested := range []*ancestorLifecyclePayload{env.Data, env.Payload} {
		if nested == nil {
			continue
		}
		if p.TenantID == "" {
			p.TenantID = nested.TenantID
		}
		if p.RootTenantID == "" {
			p.RootTenantID = nested.RootTenantID
		}
		if p.RepoID == "" {
			p.RepoID = nested.RepoID
		}
		if p.OrgID == "" {
			p.OrgID = nested.OrgID
		}
		if len(p.AncestorOrgIDs) == 0 {
			p.AncestorOrgIDs = nested.AncestorOrgIDs
		}
		if len(p.NewAncestorOrgIDs) == 0 {
			p.NewAncestorOrgIDs = nested.NewAncestorOrgIDs
		}
		if len(p.AffectedRepoIDs) == 0 {
			p.AffectedRepoIDs = nested.AffectedRepoIDs
		}
		if len(p.AffectedRepos) == 0 {
			p.AffectedRepos = nested.AffectedRepos
		}
	}
	if p.TenantID == "" {
		p.TenantID = p.RootTenantID
	}
	if p.TenantID == "" {
		parts := strings.Split(subject, ".")
		if len(parts) >= 5 && parts[0] == "stravin" && parts[1] == "auth" {
			p.TenantID = parts[2]
		}
	}
	return p
}

func classifyAncestorEvent(subject, eventType string) string {
	for _, s := range []string{eventType, subject} {
		switch {
		case strings.HasSuffix(s, ".repo.created") || s == "auth.repo.created" || s == "repo.created":
			return "repo.created"
		case strings.HasSuffix(s, ".repo.moved") || s == "auth.repo.moved" || s == "repo.moved":
			return "repo.moved"
		case strings.HasSuffix(s, ".org.moved") || s == "auth.org.moved" || s == "org.moved":
			return "org.moved"
		}
	}
	return ""
}
