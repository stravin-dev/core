package loadgen

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"stravin.dev/core/internal/hooks/ruleset"
)

const (
	// DefaultBenchmarkOrgID is the default root-org scope seeded by --seed-rulesets
	// for ADR-0007 §8.2 Benchmark 1.
	DefaultBenchmarkOrgID = "org_root"

	defaultRulesetSeedTimeout = 15 * time.Second
	defaultRulesetSigningKID  = "loadgen-benchmark-1"
	maxAdminResponseBytes     = 1 << 20 // 1 MiB
)

// RulesetSeedConfig configures seeding an active root-org Push + Branch + Tag
// PolicyData document via Core's authenticated ConfigureRulesetPolicy Admin API.
type RulesetSeedConfig struct {
	AdminURL     string
	AdminToken   string
	TenantID     string
	OrgID        string
	SigningKeyID string
	SigningKey   ed25519.PrivateKey
	HTTPClient   *http.Client
}

// RulesetSeedResult captures the ConfigureRulesetPolicy response metadata.
type RulesetSeedResult struct {
	TenantID     string `json:"tenant_id"`
	ScopeType    string `json:"scope_type"`
	ScopeID      string `json:"scope_id"`
	BundleSHA256 string `json:"bundle_sha256"`
	S3Key        string `json:"s3_key"`
	FailMode     string `json:"fail_mode"`
}

// BuildBenchmarkRootOrgPolicy constructs the ADR-0007 §8.2 Benchmark 1 root-org
// PolicyData containing one active Push ruleset, one active Branch ruleset, and
// one active Tag ruleset targeting all repositories (~ALL via match_all: true).
func BuildBenchmarkRootOrgPolicy(tenantID, orgID string) ruleset.PolicyData {
	if strings.TrimSpace(orgID) == "" {
		orgID = DefaultBenchmarkOrgID
	}
	allRepos := &ruleset.RepoTarget{MatchAll: true}
	return ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      strings.TrimSpace(tenantID),
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       strings.TrimSpace(orgID),
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-bench-root-push",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryPush,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     allRepos,
				Rules: []ruleset.Rule{
					{
						RuleID:       "r-bench-push-path",
						Type:         ruleset.RuleFilePathRestriction,
						BypassPolicy: ruleset.BypassPolicyNone,
						Params: ruleset.RuleParams{
							Patterns: []string{"secrets/**", "private/**"},
						},
					},
					{
						RuleID:       "r-bench-push-ext",
						Type:         ruleset.RuleFileExtensionRestriction,
						BypassPolicy: ruleset.BypassPolicyNone,
						Params: ruleset.RuleParams{
							Extensions: []string{".pem", ".key", ".p12", ".exe"},
						},
					},
					{
						RuleID:       "r-bench-push-path-len",
						Type:         ruleset.RuleMaxFilePathLength,
						BypassPolicy: ruleset.BypassPolicyNone,
						Params: ruleset.RuleParams{
							MaxPathLength: 256,
						},
					},
					{
						RuleID:       "r-bench-push-max-size",
						Type:         ruleset.RuleMaxFileSize,
						BypassPolicy: ruleset.BypassPolicyNone,
						Params: ruleset.RuleParams{
							MaxFileSizeBytes: 50 << 20,
						},
					},
				},
			},
			{
				RulesetID:      "rs-bench-root-branch",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     allRepos,
				RefSelector: ruleset.RefSelector{
					Include: []string{ruleset.SelectorDefaultBranch, "refs/heads/release/*"},
				},
				Rules: []ruleset.Rule{
					{
						RuleID:       "r-bench-branch-delete",
						Type:         ruleset.RuleDeletion,
						BypassPolicy: ruleset.BypassPolicyNone,
					},
					{
						RuleID:       "r-bench-branch-nff",
						Type:         ruleset.RuleNonFastForward,
						BypassPolicy: ruleset.BypassPolicyNone,
					},
				},
			},
			{
				RulesetID:      "rs-bench-root-tag",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryTag,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     allRepos,
				RefSelector: ruleset.RefSelector{
					Include: []string{"refs/tags/v*"},
				},
				Rules: []ruleset.Rule{
					{
						RuleID:       "r-bench-tag-delete",
						Type:         ruleset.RuleDeletion,
						BypassPolicy: ruleset.BypassPolicyNone,
					},
					{
						RuleID:       "r-bench-tag-update",
						Type:         ruleset.RuleUpdate,
						BypassPolicy: ruleset.BypassPolicyNone,
					},
					{
						RuleID:       "r-bench-tag-name",
						Type:         ruleset.RuleTagNamePattern,
						BypassPolicy: ruleset.BypassPolicyNone,
						Params: ruleset.RuleParams{
							Operator: "regex",
							Pattern:  `^v[0-9]+\.[0-9]+\.[0-9]+$`,
						},
					},
				},
			},
		},
	}
}

type configureRulesetPolicyPayload struct {
	TenantID       string          `json:"tenant_id"`
	ScopeType      string          `json:"scope_type"`
	ScopeID        string          `json:"scope_id"`
	FailMode       string          `json:"fail_mode"`
	PolicyEnvelope json.RawMessage `json:"policy_envelope"`
}

// SeedRulesetPolicy signs BuildBenchmarkRootOrgPolicy and publishes it through
// Core's authenticated HTTP Admin API (POST /v1/admin/ruleset-policy).
func SeedRulesetPolicy(ctx context.Context, cfg RulesetSeedConfig) (RulesetSeedResult, error) {
	adminURL := strings.TrimRight(strings.TrimSpace(cfg.AdminURL), "/")
	if adminURL == "" {
		return RulesetSeedResult{}, errors.New("loadgen: --admin-url is required to seed rulesets")
	}
	adminToken := strings.TrimSpace(cfg.AdminToken)
	if adminToken == "" {
		return RulesetSeedResult{}, errors.New("loadgen: --admin-token is required to seed rulesets")
	}
	tenantID := strings.TrimSpace(cfg.TenantID)
	if tenantID == "" {
		return RulesetSeedResult{}, errors.New("loadgen: tenant_id is required to seed rulesets")
	}
	orgID := strings.TrimSpace(cfg.OrgID)
	if orgID == "" {
		orgID = DefaultBenchmarkOrgID
	}

	priv := cfg.SigningKey
	if len(priv) == 0 {
		var err error
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return RulesetSeedResult{}, fmt.Errorf("loadgen: generate benchmark policy signing key: %w", err)
		}
	}
	kid := strings.TrimSpace(cfg.SigningKeyID)
	if kid == "" {
		kid = defaultRulesetSigningKID
	}

	policy := BuildBenchmarkRootOrgPolicy(tenantID, orgID)
	envelope, _, err := ruleset.SignPolicyEnvelopeEd25519(policy, kid, priv)
	if err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: sign benchmark ruleset policy: %w", err)
	}

	body, err := json.Marshal(configureRulesetPolicyPayload{
		TenantID:       tenantID,
		ScopeType:      ruleset.ScopeTypeOrg,
		ScopeID:        orgID,
		FailMode:       "closed",
		PolicyEnvelope: envelope,
	})
	if err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: marshal ConfigureRulesetPolicy request: %w", err)
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultRulesetSeedTimeout}
	}

	endpoint := adminURL + "/v1/admin/ruleset-policy"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: build ConfigureRulesetPolicy request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+adminToken)

	resp, err := client.Do(req)
	if err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: POST %s: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAdminResponseBytes))
	if err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: read ConfigureRulesetPolicy response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: POST %s returned HTTP %d: %s",
			endpoint, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var result RulesetSeedResult
	if err := json.Unmarshal(respBody, &result); err != nil {
		return RulesetSeedResult{}, fmt.Errorf("loadgen: decode ConfigureRulesetPolicy response: %w", err)
	}
	return result, nil
}
