package wasm

import (
	"fmt"
	"strings"
)

// MaxPrincipalTeamIDs is the hard cap on ancestor-owned team IDs carried in
// PushContext v3 principal claims (ADR-0007 §5.1). Exceeding this cap sets
// TeamIDsTruncated=true and causes team-based ruleset actors to fail closed.
const MaxPrincipalTeamIDs = 128

// Principal actor kinds carried in PushContext.Principal.ActorKind (ADR-0007 §5.1).
const (
	ActorKindHuman   = "human"
	ActorKindAgent   = "agent"
	ActorKindApp     = "app"
	ActorKindService = "service"
)

// OrgRole pairs an ancestor organization ID with the principal's effective role
// at that organization scope (memberships and team bindings on that org or its ancestors only).
type OrgRole struct {
	OrgID string `json:"org_id"`
	Role  string `json:"role"`
}

// PrincipalClaims carries verified, short-lived principal identity and RBAC claims
// injected by stravin-edge (via workload-signed header) or stravin-node (from
// Auth-signed <=60s scoped Core tokens) into PushContext v3 (ADR-0007 §5.1).
type PrincipalClaims struct {
	ActorID          string    `json:"actor_id"`
	ActorKind        string    `json:"actor_kind,omitempty"`
	OnBehalfOf       string    `json:"on_behalf_of,omitempty"`
	OrgRoles         []OrgRole `json:"org_roles,omitempty"`
	RepoRole         string    `json:"repo_role,omitempty"`
	TeamIDs          []string  `json:"team_ids,omitempty"`
	TeamIDsTruncated bool      `json:"team_ids_truncated"`
	ClaimsEpoch      int64     `json:"claims_epoch"`
}

// Validate checks that ActorKind (when set) and ClaimsEpoch are well-formed.
func (p PrincipalClaims) Validate() error {
	if p.ClaimsEpoch < 0 {
		return fmt.Errorf("hooks/wasm: negative claims_epoch %d", p.ClaimsEpoch)
	}
	switch strings.TrimSpace(p.ActorKind) {
	case "", ActorKindHuman, ActorKindAgent, ActorKindApp, ActorKindService:
		return nil
	default:
		return fmt.Errorf("hooks/wasm: unsupported actor_kind %q", p.ActorKind)
	}
}

// NormalizeTeamIDs enforces the 128-team cap in place. When len(TeamIDs) exceeds
// MaxPrincipalTeamIDs, TeamIDs is truncated to MaxPrincipalTeamIDs and
// TeamIDsTruncated is set to true.
func (p *PrincipalClaims) NormalizeTeamIDs() {
	if p == nil {
		return
	}
	if len(p.TeamIDs) > MaxPrincipalTeamIDs {
		p.TeamIDs = append([]string(nil), p.TeamIDs[:MaxPrincipalTeamIDs]...)
		p.TeamIDsTruncated = true
	}
}

// Clone returns a deep copy of p with TeamIDs normalized to the 128-team cap.
func (p *PrincipalClaims) Clone() *PrincipalClaims {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.OrgRoles) > 0 {
		cp.OrgRoles = append([]OrgRole(nil), p.OrgRoles...)
	}
	if len(p.TeamIDs) > 0 {
		cp.TeamIDs = append([]string(nil), p.TeamIDs...)
	}
	cp.NormalizeTeamIDs()
	return &cp
}

// HasTeam reports whether the principal belongs to teamID.
// Per ADR-0007 §5.1, when TeamIDsTruncated is true (team count exceeded 128),
// team-based actors MUST fail closed and always return false on the push path.
func (p *PrincipalClaims) HasTeam(teamID string) bool {
	if p == nil || p.TeamIDsTruncated {
		return false
	}
	want := strings.TrimSpace(teamID)
	if want == "" {
		return false
	}
	for _, id := range p.TeamIDs {
		if id == want {
			return true
		}
	}
	return false
}

// EffectiveOrgRole returns the principal's effective role for orgID from OrgRoles,
// or "" if orgID is not present in the repository's ancestor chain claims.
func (p *PrincipalClaims) EffectiveOrgRole(orgID string) string {
	if p == nil {
		return ""
	}
	want := strings.TrimSpace(orgID)
	if want == "" {
		return ""
	}
	for _, entry := range p.OrgRoles {
		if entry.OrgID == want {
			return entry.Role
		}
	}
	return ""
}
