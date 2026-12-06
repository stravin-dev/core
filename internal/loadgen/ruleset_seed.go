package loadgen

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"stravin.dev/core/internal/hooks/ruleset"
)

const (
	// DefaultBenchmarkOrgID is the default root-org scope seeded by --seed-rulesets
	// for ADR-0007 §8.2 Benchmark 1.
	DefaultBenchmarkOrgID = "org_root"

	// DefaultRulesetSigningKID is the default JWS kid used when signing benchmark ruleset policies.
	DefaultRulesetSigningKID = "loadgen-benchmark-1"

	defaultRulesetSeedTimeout = 15 * time.Second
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
		kid = DefaultRulesetSigningKID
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

// SeedRulesetPolicyFromConfig resolves any configured signing key/kid from cfg
// and delegates to SeedRulesetPolicy.
func SeedRulesetPolicyFromConfig(ctx context.Context, cfg Config, client *http.Client) (RulesetSeedResult, error) {
	var priv ed25519.PrivateKey
	if rawKey := strings.TrimSpace(cfg.RulesetSigningKey); rawKey != "" {
		var err error
		priv, err = ParseEd25519PrivateKey(rawKey)
		if err != nil {
			return RulesetSeedResult{}, err
		}
	}
	return SeedRulesetPolicy(ctx, RulesetSeedConfig{
		AdminURL:     cfg.AdminURL,
		AdminToken:   cfg.AdminToken,
		TenantID:     cfg.Tenant,
		OrgID:        cfg.RulesetOrgID,
		SigningKeyID: cfg.RulesetSigningKID,
		SigningKey:   priv,
		HTTPClient:   client,
	})
}

// ParseEd25519PrivateKey parses an Ed25519 private key from either a file path
// or inline value in PKCS#8 PEM or base64 (standard/URL-safe, 32-byte seed or
// 64-byte Ed25519 private key) format.
func ParseEd25519PrivateKey(raw string) (ed25519.PrivateKey, error) {
	input := strings.TrimSpace(raw)
	if input == "" {
		return nil, errors.New("loadgen: empty ruleset signing key")
	}

	if strings.Contains(input, "-----BEGIN") {
		return parseEd25519PEM([]byte(input))
	}

	// #nosec G304 -- operator-supplied CLI flag / env var key file path
	if fileBytes, err := os.ReadFile(input); err == nil {
		trimmed := bytes.TrimSpace(fileBytes)
		if bytes.Contains(trimmed, []byte("-----BEGIN")) {
			return parseEd25519PEM(trimmed)
		}
		return parseEd25519Base64(string(trimmed))
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("loadgen: read ruleset signing key file %q: %w", input, err)
	}

	if priv, err := parseEd25519Base64(input); err == nil {
		return priv, nil
	}
	if strings.ContainsAny(input, `/\`) || strings.HasSuffix(input, ".pem") || strings.HasSuffix(input, ".key") {
		return nil, fmt.Errorf("loadgen: ruleset signing key file %q not found", input)
	}
	return nil, errors.New("loadgen: invalid ruleset signing key (expected PKCS#8 PEM, base64 Ed25519 seed/key, or readable key file path)")
}

func parseEd25519PEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("loadgen: invalid PEM block in ruleset signing key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("loadgen: parse PKCS#8 ruleset signing key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("loadgen: ruleset signing key must be Ed25519 (got %T)", parsed)
	}
	return priv, nil
}

func parseEd25519Base64(raw string) (ed25519.PrivateKey, error) {
	cleaned := strings.TrimSpace(raw)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(cleaned)
		if err != nil {
			continue
		}
		switch len(decoded) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(decoded), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(decoded), nil
		default:
			return nil, fmt.Errorf("loadgen: invalid Ed25519 key length %d bytes (want %d or %d)",
				len(decoded), ed25519.SeedSize, ed25519.PrivateKeySize)
		}
	}
	return nil, errors.New("loadgen: invalid base64 ruleset signing key")
}
