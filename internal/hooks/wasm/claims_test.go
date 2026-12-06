package wasm

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestPrincipalClaims_TeamTruncationFailsClosed(t *testing.T) {
	teams := make([]string, MaxPrincipalTeamIDs+5)
	for i := range teams {
		teams[i] = fmt.Sprintf("team_%03d", i)
	}

	claims := &PrincipalClaims{
		ActorID:     "usr_alice",
		ActorKind:   ActorKindHuman,
		RepoRole:    "maintainer",
		TeamIDs:     teams,
		ClaimsEpoch: 4,
	}

	cloned := claims.Clone()
	if len(cloned.TeamIDs) != MaxPrincipalTeamIDs {
		t.Fatalf("len(TeamIDs) = %d, want %d", len(cloned.TeamIDs), MaxPrincipalTeamIDs)
	}
	if !cloned.TeamIDsTruncated {
		t.Fatal("expected TeamIDsTruncated=true when team count exceeds 128")
	}
	// Even a team present in the first 128 MUST fail closed when TeamIDsTruncated=true.
	if cloned.HasTeam("team_000") {
		t.Fatal("HasTeam(team_000) = true with TeamIDsTruncated=true, want false (fail closed)")
	}
	if cloned.HasTeam("team_130") {
		t.Fatal("HasTeam(team_130) = true, want false")
	}
}

func TestPrincipalClaims_HasTeamAndEffectiveOrgRole(t *testing.T) {
	claims := &PrincipalClaims{
		ActorID:    "agt_01JE",
		ActorKind:  ActorKindAgent,
		OnBehalfOf: "usr_alice",
		OrgRoles: []OrgRole{
			{OrgID: "org_root", Role: "read"},
			{OrgID: "org_eng", Role: "owner"},
		},
		RepoRole:         "admin",
		TeamIDs:          []string{"team_platform", "team_security"},
		TeamIDsTruncated: false,
		ClaimsEpoch:      7,
	}

	if err := claims.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !claims.HasTeam("team_platform") {
		t.Fatal("expected HasTeam(team_platform) = true")
	}
	if claims.HasTeam("team_other") {
		t.Fatal("expected HasTeam(team_other) = false")
	}
	if got := claims.EffectiveOrgRole("org_root"); got != "read" {
		t.Fatalf("EffectiveOrgRole(org_root) = %q, want read", got)
	}
	if got := claims.EffectiveOrgRole("org_eng"); got != "owner" {
		t.Fatalf("EffectiveOrgRole(org_eng) = %q, want owner", got)
	}
	if got := claims.EffectiveOrgRole("org_missing"); got != "" {
		t.Fatalf("EffectiveOrgRole(org_missing) = %q, want empty", got)
	}
}

func TestPrincipalClaims_ValidateRejectsInvalidActorKindAndEpoch(t *testing.T) {
	if err := (PrincipalClaims{ActorKind: "robot"}).Validate(); err == nil {
		t.Fatal("expected error for invalid actor_kind")
	}
	if err := (PrincipalClaims{ActorKind: ActorKindHuman, ClaimsEpoch: -1}).Validate(); err == nil {
		t.Fatal("expected error for negative claims_epoch")
	}
}

func TestWirePushContextV3_JSONContract(t *testing.T) {
	wire := wirePushContext{
		TenantID:       "acme",
		RepoID:         "monorepo",
		OrgID:          "org_eng",
		AncestorOrgIDs: []string{"org_acme", "org_eng"},
		ActorID:        "usr_01J",
		Principal: &PrincipalClaims{
			ActorID:     "usr_01J",
			ActorKind:   ActorKindHuman,
			OrgRoles:    []OrgRole{{OrgID: "org_acme", Role: "admin"}, {OrgID: "org_eng", Role: "owner"}},
			RepoRole:    "maintainer",
			TeamIDs:     []string{"team_01J"},
			ClaimsEpoch: 4,
		},
		PushOptions:  []string{"bypass-reason=Sev-1 hotfix INC-4411"},
		Operation:    OperationReceivePack,
		ObjectFormat: ObjectFormatSHA1,
		GateAuthorization: &GateAuthorization{
			Verified:              true,
			DecisionID:            "dec_01JE",
			TargetRef:             "refs/heads/main",
			EvaluatedHeadOID:      "9f8e",
			EvaluatedPolicyDigest: "epd_7c1f",
			JTI:                   "jti_internal_only",
			ExpiresAt:             time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC).Unix(),
		},
		Updates: []wireRefUpdate{{Ref: "refs/heads/main", OldOID: "1111", NewOID: "2222"}},
	}

	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded["operation"] != OperationReceivePack {
		t.Fatalf("operation = %v, want %s", decoded["operation"], OperationReceivePack)
	}
	ga, ok := decoded["gate_authorization"].(map[string]any)
	if !ok {
		t.Fatalf("missing gate_authorization: %s", string(raw))
	}
	if _, leaked := ga["JTI"]; leaked {
		t.Fatalf("internal JTI leaked into wire JSON: %s", string(raw))
	}
	if _, leaked := ga["jti"]; leaked {
		t.Fatalf("internal jti leaked into wire JSON: %s", string(raw))
	}
}
