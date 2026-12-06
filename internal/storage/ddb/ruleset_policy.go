package ddb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/tenant"
)

const (
	// RulesetScopeRepo identifies a repository-scoped RULESET_POLICY pointer.
	RulesetScopeRepo = "repo"
	// RulesetScopeOrg identifies an organization-scoped RULESET_POLICY pointer.
	RulesetScopeOrg = "org"

	maxBatchGetKeys          = 100
	maxBatchGetRetryAttempts = 5
)

// BatchGetAPI is an optional extension of API for batched DynamoDB reads.
// *dynamodb.Client satisfies this interface directly.
type BatchGetAPI interface {
	BatchGetItem(ctx context.Context, params *dynamodb.BatchGetItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error)
}

var _ BatchGetAPI = (*dynamodb.Client)(nil)

// RulesetPolicyScope identifies a single repo or org RULESET_POLICY pointer key.
type RulesetPolicyScope struct {
	TenantID  tenant.TenantID
	ScopeType string // "repo" or "org"
	ScopeID   string // repo_id or org_id
}

// Validate checks that s is a well-formed repo or org policy scope.
func (s RulesetPolicyScope) Validate() error {
	if err := s.TenantID.Validate(); err != nil {
		return err
	}
	switch s.ScopeType {
	case RulesetScopeRepo:
		rk := tenant.RepoKey{TenantID: s.TenantID, RepoID: tenant.RepoID(s.ScopeID)}
		return rk.Validate()
	case RulesetScopeOrg:
		_, err := OrgRulesetPolicyKey(s.TenantID, s.ScopeID)
		return err
	default:
		return fmt.Errorf("%w: invalid ruleset scope_type %q (want repo or org)", ErrInvalidInput, s.ScopeType)
	}
}

// Key builds the DynamoDB (PK, SK) for s.
func (s RulesetPolicyScope) Key() (Key, error) {
	switch s.ScopeType {
	case RulesetScopeRepo:
		return RepoRulesetPolicyKey(tenant.RepoKey{TenantID: s.TenantID, RepoID: tenant.RepoID(s.ScopeID)})
	case RulesetScopeOrg:
		return OrgRulesetPolicyKey(s.TenantID, s.ScopeID)
	default:
		return Key{}, fmt.Errorf("%w: invalid ruleset scope_type %q", ErrInvalidInput, s.ScopeType)
	}
}

// RulesetPolicyPointer is the DynamoDB pointer item (SK=RULESET_POLICY) referencing
// a signed, immutable, data-only PolicyData document in S3.
type RulesetPolicyPointer struct {
	TenantID     tenant.TenantID
	ScopeType    string
	ScopeID      string
	BundleSHA256 string
	S3Key        string
	FailMode     FailMode
	UpdatedAt    time.Time
}

// Validate checks that p is a well-formed fail-closed ruleset policy pointer.
func (p RulesetPolicyPointer) Validate() error {
	scope := RulesetPolicyScope{
		TenantID:  p.TenantID,
		ScopeType: p.ScopeType,
		ScopeID:   p.ScopeID,
	}
	if err := scope.Validate(); err != nil {
		return err
	}
	sha := strings.ToLower(strings.TrimSpace(p.BundleSHA256))
	if len(sha) != 64 || validateLowerHex(sha) != nil {
		return fmt.Errorf("%w: invalid bundle_sha256 %q", ErrInvalidInput, p.BundleSHA256)
	}
	if err := validateNonEmpty("s3_key", p.S3Key); err != nil {
		return err
	}
	if p.FailMode != FailModeClosed {
		return fmt.Errorf("%w: ruleset policy fail_mode must be %q (got %q)", ErrInvalidInput, FailModeClosed, p.FailMode)
	}
	return nil
}

// PutRepoRulesetPolicy persists the RULESET_POLICY pointer for a repository scope.
func (r *Repository) PutRepoRulesetPolicy(ctx context.Context, repo tenant.RepoKey, ptr RulesetPolicyPointer) error {
	ptr.TenantID = repo.TenantID
	ptr.ScopeType = RulesetScopeRepo
	ptr.ScopeID = string(repo.RepoID)
	return r.PutRulesetPolicy(ctx, ptr)
}

// GetRepoRulesetPolicy fetches the RULESET_POLICY pointer for a repository scope.
func (r *Repository) GetRepoRulesetPolicy(ctx context.Context, repo tenant.RepoKey) (RulesetPolicyPointer, error) {
	return r.GetRulesetPolicy(ctx, RulesetPolicyScope{
		TenantID:  repo.TenantID,
		ScopeType: RulesetScopeRepo,
		ScopeID:   string(repo.RepoID),
	})
}

// PutOrgRulesetPolicy persists the RULESET_POLICY pointer for an organization scope.
func (r *Repository) PutOrgRulesetPolicy(ctx context.Context, tenantID tenant.TenantID, orgID string, ptr RulesetPolicyPointer) error {
	ptr.TenantID = tenantID
	ptr.ScopeType = RulesetScopeOrg
	ptr.ScopeID = orgID
	return r.PutRulesetPolicy(ctx, ptr)
}

// GetOrgRulesetPolicy fetches the RULESET_POLICY pointer for an organization scope.
func (r *Repository) GetOrgRulesetPolicy(ctx context.Context, tenantID tenant.TenantID, orgID string) (RulesetPolicyPointer, error) {
	return r.GetRulesetPolicy(ctx, RulesetPolicyScope{
		TenantID:  tenantID,
		ScopeType: RulesetScopeOrg,
		ScopeID:   orgID,
	})
}

// PutRulesetPolicy validates and writes a RULESET_POLICY pointer item to DynamoDB.
func (r *Repository) PutRulesetPolicy(ctx context.Context, ptr RulesetPolicyPointer) error {
	if ptr.FailMode == "" {
		ptr.FailMode = FailModeClosed
	}
	ptr.BundleSHA256 = strings.ToLower(strings.TrimSpace(ptr.BundleSHA256))
	if err := ptr.Validate(); err != nil {
		return err
	}
	scope := RulesetPolicyScope{
		TenantID:  ptr.TenantID,
		ScopeType: ptr.ScopeType,
		ScopeID:   ptr.ScopeID,
	}
	key, err := scope.Key()
	if err != nil {
		return err
	}
	updatedAt := ptr.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = r.clock.Now().UTC()
	}

	_, err = r.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(r.tableName),
		Item: map[string]types.AttributeValue{
			AttrPK:          attrS(key.PK),
			AttrSK:          attrS(key.SK),
			"tenant_id":     attrS(string(ptr.TenantID)),
			"scope_type":    attrS(ptr.ScopeType),
			"scope_id":      attrS(ptr.ScopeID),
			"bundle_sha256": attrS(ptr.BundleSHA256),
			"s3_key":        attrS(ptr.S3Key),
			"fail_mode":     attrS(string(ptr.FailMode)),
			"updated_at":    attrS(updatedAt.UTC().Format(time.RFC3339Nano)),
		},
	})
	return err
}

// GetRulesetPolicy fetches a single RULESET_POLICY pointer with consistent read.
func (r *Repository) GetRulesetPolicy(ctx context.Context, scope RulesetPolicyScope) (RulesetPolicyPointer, error) {
	key, err := scope.Key()
	if err != nil {
		return RulesetPolicyPointer{}, err
	}
	out, err := r.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(r.tableName),
		Key:            key.AttributeMap(),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return RulesetPolicyPointer{}, err
	}
	if len(out.Item) == 0 {
		return RulesetPolicyPointer{}, ErrNotFound
	}
	return unmarshalRulesetPolicyPointer(scope, out.Item)
}

// BatchGetRulesetPolicies fetches RULESET_POLICY pointers for all requested scopes
// in chunks of up to 100 keys via DynamoDB BatchGetItem. Scopes without a stored
// pointer are omitted from the returned map.
func (r *Repository) BatchGetRulesetPolicies(ctx context.Context, scopes []RulesetPolicyScope) (map[RulesetPolicyScope]RulesetPolicyPointer, error) {
	result := make(map[RulesetPolicyScope]RulesetPolicyPointer, len(scopes))
	if len(scopes) == 0 {
		return result, nil
	}

	// Deduplicate and validate scopes before issuing DynamoDB calls.
	unique := make([]RulesetPolicyScope, 0, len(scopes))
	keyToScope := make(map[Key]RulesetPolicyScope, len(scopes))
	for _, sc := range scopes {
		k, err := sc.Key()
		if err != nil {
			return nil, err
		}
		if _, seen := keyToScope[k]; seen {
			continue
		}
		keyToScope[k] = sc
		unique = append(unique, sc)
	}

	batchClient, hasBatch := r.client.(BatchGetAPI)
	if !hasBatch {
		for _, sc := range unique {
			ptr, err := r.GetRulesetPolicy(ctx, sc)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					continue
				}
				return nil, err
			}
			result[sc] = ptr
		}
		return result, nil
	}

	for start := 0; start < len(unique); start += maxBatchGetKeys {
		end := min(start+maxBatchGetKeys, len(unique))
		pendingKeys := make([]map[string]types.AttributeValue, 0, end-start)
		for _, sc := range unique[start:end] {
			k, err := sc.Key()
			if err != nil {
				return nil, err
			}
			pendingKeys = append(pendingKeys, k.AttributeMap())
		}

		for attempt := 0; len(pendingKeys) > 0; attempt++ {
			if attempt >= maxBatchGetRetryAttempts {
				return nil, fmt.Errorf("ddb: batch get ruleset policies exceeded retries with %d unprocessed keys", len(pendingKeys))
			}
			out, err := batchClient.BatchGetItem(ctx, &dynamodb.BatchGetItemInput{
				RequestItems: map[string]types.KeysAndAttributes{
					r.tableName: {
						Keys:           pendingKeys,
						ConsistentRead: aws.Bool(true),
					},
				},
			})
			if err != nil {
				return nil, err
			}

			for _, item := range out.Responses[r.tableName] {
				k := Key{PK: getString(item, AttrPK), SK: getString(item, AttrSK)}
				sc, ok := keyToScope[k]
				if !ok {
					continue
				}
				ptr, err := unmarshalRulesetPolicyPointer(sc, item)
				if err != nil {
					return nil, err
				}
				result[sc] = ptr
			}

			unprocessed, ok := out.UnprocessedKeys[r.tableName]
			if !ok || len(unprocessed.Keys) == 0 {
				break
			}
			pendingKeys = unprocessed.Keys
		}
	}

	return result, nil
}

func unmarshalRulesetPolicyPointer(scope RulesetPolicyScope, item map[string]types.AttributeValue) (RulesetPolicyPointer, error) {
	updatedAt, err := getTime(item, "updated_at")
	if err != nil {
		return RulesetPolicyPointer{}, fmt.Errorf("ddb: parse ruleset policy updated_at: %w", err)
	}
	ptr := RulesetPolicyPointer{
		TenantID:     scope.TenantID,
		ScopeType:    scope.ScopeType,
		ScopeID:      scope.ScopeID,
		BundleSHA256: strings.ToLower(strings.TrimSpace(getString(item, "bundle_sha256"))),
		S3Key:        getString(item, "s3_key"),
		FailMode:     FailMode(getString(item, "fail_mode")),
		UpdatedAt:    updatedAt,
	}
	if err := ptr.Validate(); err != nil {
		return RulesetPolicyPointer{}, fmt.Errorf("ddb: invalid stored ruleset policy pointer: %w", err)
	}
	return ptr, nil
}
