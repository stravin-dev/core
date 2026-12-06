package ddb

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/tenant"
)

// RepoMeta represents the per-repository META routing and fencing item.
type RepoMeta struct {
	Repo            tenant.RepoKey
	HomeRegion      lease.Region
	FailoverEpoch   lease.Epoch
	RefShards       int
	ManifestShards  int
	WriteState      lease.Mode
	DefaultBranch   string
	ObjectFormat    ObjectFormat
	AncestorOrgIDs  []string
	RefVersion      uint64
	ManifestVersion uint64
}

// ValidateAncestorOrgIDs checks that an ordered org ancestry chain
// [root_org, parent_orgs..., direct_org] contains non-empty, unique org IDs
// without key delimiter or control characters.
func ValidateAncestorOrgIDs(ids []string) error {
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || id != raw || strings.ContainsAny(id, "#\r\n\x00") {
			return fmt.Errorf("%w: invalid ancestor_org_id %q", ErrInvalidInput, raw)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("%w: duplicate ancestor_org_id %q", ErrInvalidInput, id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

// EffectiveObjectFormat returns the repository's object format, defaulting to sha1
// when omitted for backward compatibility with existing DynamoDB META records.
func (m RepoMeta) EffectiveObjectFormat() ObjectFormat {
	return NormalizeObjectFormat(m.ObjectFormat)
}

// Validate checks all required META fields and shard bounds.
func (m RepoMeta) Validate() error {
	if err := m.Repo.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(string(m.HomeRegion)) == "" {
		return lease.ErrEmptyRegion
	}
	if m.FailoverEpoch == 0 {
		return lease.ErrInvalidEpoch
	}
	if err := ValidateRefShards(m.RefShards); err != nil {
		return err
	}
	if err := ValidateManifestShards(m.ManifestShards); err != nil {
		return err
	}
	if err := ValidateObjectFormat(m.ObjectFormat); err != nil {
		return err
	}
	if err := ValidateAncestorOrgIDs(m.AncestorOrgIDs); err != nil {
		return err
	}
	switch m.WriteState {
	case lease.ModeActive, lease.ModeDraining, lease.ModeReadOnly:
	default:
		return fmt.Errorf("%w: invalid write_state %q", ErrInvalidInput, m.WriteState)
	}
	return nil
}

// GetMeta retrieves the META record for repo.
func (r *Repository) GetMeta(ctx context.Context, repo tenant.RepoKey) (RepoMeta, error) {
	key, err := MetaKey(repo)
	if err != nil {
		return RepoMeta{}, err
	}
	out, err := r.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(r.tableName),
		Key:            key.AttributeMap(),
		ConsistentRead: aws.Bool(true),
	})
	if err != nil {
		return RepoMeta{}, err
	}
	if len(out.Item) == 0 {
		return RepoMeta{}, ErrNotFound
	}
	return unmarshalRepoMeta(repo, out.Item)
}

// CreateMeta inserts a new META record if one does not already exist.
func (r *Repository) CreateMeta(ctx context.Context, meta RepoMeta) error {
	if err := meta.Validate(); err != nil {
		return err
	}
	key, err := MetaKey(meta.Repo)
	if err != nil {
		return err
	}
	_, err = r.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(r.tableName),
		Item:                marshalRepoMeta(key, meta),
		ConditionExpression: aws.String("attribute_not_exists(PK)"),
	})
	if err != nil {
		if isConditionalCheckFailed(err) {
			return ErrAlreadyExists
		}
		return err
	}
	return nil
}

// UpdateMeta updates a repository META record conditioned on expectedEpoch.
func (r *Repository) UpdateMeta(ctx context.Context, meta RepoMeta, expectedEpoch lease.Epoch) error {
	if err := meta.Validate(); err != nil {
		return err
	}
	if expectedEpoch == 0 {
		return lease.ErrInvalidEpoch
	}
	if meta.FailoverEpoch < expectedEpoch {
		return fmt.Errorf("%w: new epoch %d < expected %d", ErrEpochConflict, meta.FailoverEpoch, expectedEpoch)
	}
	key, err := MetaKey(meta.Repo)
	if err != nil {
		return err
	}

	expr := "SET home_region = :home_region, failover_epoch = :epoch, ref_shards = :ref_shards, manifest_shards = :manifest_shards, write_state = :write_state"
	values := map[string]types.AttributeValue{
		":home_region":     attrS(string(meta.HomeRegion)),
		":epoch":           attrNUint64(uint64(meta.FailoverEpoch)),
		":ref_shards":      attrNInt(meta.RefShards),
		":manifest_shards": attrNInt(meta.ManifestShards),
		":write_state":     attrS(string(meta.WriteState)),
		":expected_epoch":  attrNUint64(uint64(expectedEpoch)),
	}
	if meta.DefaultBranch != "" {
		expr += ", default_branch = :default_branch"
		values[":default_branch"] = attrS(meta.DefaultBranch)
	}
	if meta.ObjectFormat != "" {
		expr += ", object_format = :object_format"
		values[":object_format"] = attrS(string(meta.EffectiveObjectFormat()))
	}
	if meta.AncestorOrgIDs != nil {
		expr += ", ancestor_org_ids = :ancestor_org_ids"
		values[":ancestor_org_ids"] = marshalStringList(meta.AncestorOrgIDs)
	}

	_, err = r.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(r.tableName),
		Key:                       key.AttributeMap(),
		UpdateExpression:          aws.String(expr),
		ConditionExpression:       aws.String("failover_epoch = :expected_epoch"),
		ExpressionAttributeValues: values,
	})
	if err != nil {
		if isConditionalCheckFailed(err) {
			return ErrEpochConflict
		}
		return err
	}
	return nil
}

// UpdateAncestorOrgIDs updates only the materialized ancestor_org_ids attribute
// on an existing repository META item.
func (r *Repository) UpdateAncestorOrgIDs(ctx context.Context, repo tenant.RepoKey, ancestorOrgIDs []string) error {
	if err := repo.Validate(); err != nil {
		return err
	}
	if err := ValidateAncestorOrgIDs(ancestorOrgIDs); err != nil {
		return err
	}
	key, err := MetaKey(repo)
	if err != nil {
		return err
	}
	_, err = r.client.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:           aws.String(r.tableName),
		Key:                 key.AttributeMap(),
		UpdateExpression:    aws.String("SET ancestor_org_ids = :ancestor_org_ids"),
		ConditionExpression: aws.String("attribute_exists(PK)"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":ancestor_org_ids": marshalStringList(ancestorOrgIDs),
		},
	})
	if err != nil {
		if isConditionalCheckFailed(err) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

func marshalRepoMeta(key Key, meta RepoMeta) map[string]types.AttributeValue {
	item := map[string]types.AttributeValue{
		AttrPK:             attrS(key.PK),
		AttrSK:             attrS(key.SK),
		"tenant_id":        attrS(string(meta.Repo.TenantID)),
		"repo_id":          attrS(string(meta.Repo.RepoID)),
		"home_region":      attrS(string(meta.HomeRegion)),
		"failover_epoch":   attrNUint64(uint64(meta.FailoverEpoch)),
		"ref_shards":       attrNInt(meta.RefShards),
		"manifest_shards":  attrNInt(meta.ManifestShards),
		"write_state":      attrS(string(meta.WriteState)),
		"object_format":    attrS(string(meta.EffectiveObjectFormat())),
		"ref_version":      attrNUint64(meta.RefVersion),
		"manifest_version": attrNUint64(meta.ManifestVersion),
	}
	if meta.DefaultBranch != "" {
		item["default_branch"] = attrS(meta.DefaultBranch)
	}
	if len(meta.AncestorOrgIDs) > 0 {
		item["ancestor_org_ids"] = marshalStringList(meta.AncestorOrgIDs)
	}
	return item
}

func unmarshalRepoMeta(repo tenant.RepoKey, item map[string]types.AttributeValue) (RepoMeta, error) {
	epoch, err := getUint64(item, "failover_epoch")
	if err != nil {
		return RepoMeta{}, err
	}
	refShards, err := getInt(item, "ref_shards")
	if err != nil {
		return RepoMeta{}, err
	}
	manifestShards, err := getInt(item, "manifest_shards")
	if err != nil {
		return RepoMeta{}, err
	}
	refVersion, err := getUint64(item, "ref_version")
	if err != nil {
		return RepoMeta{}, err
	}
	manifestVersion, err := getUint64(item, "manifest_version")
	if err != nil {
		return RepoMeta{}, err
	}
	objFormat := NormalizeObjectFormat(ObjectFormat(getString(item, "object_format")))
	ancestorOrgIDs, err := unmarshalStringList(item, "ancestor_org_ids")
	if err != nil {
		return RepoMeta{}, err
	}
	return RepoMeta{
		Repo:            repo,
		HomeRegion:      lease.Region(getString(item, "home_region")),
		FailoverEpoch:   lease.Epoch(epoch),
		RefShards:       refShards,
		ManifestShards:  manifestShards,
		WriteState:      lease.Mode(getString(item, "write_state")),
		DefaultBranch:   getString(item, "default_branch"),
		ObjectFormat:    objFormat,
		AncestorOrgIDs:  ancestorOrgIDs,
		RefVersion:      refVersion,
		ManifestVersion: manifestVersion,
	}, nil
}

func marshalStringList(items []string) types.AttributeValue {
	list := make([]types.AttributeValue, 0, len(items))
	for _, s := range items {
		list = append(list, attrS(s))
	}
	return &types.AttributeValueMemberL{Value: list}
}

func unmarshalStringList(item map[string]types.AttributeValue, attr string) ([]string, error) {
	av, ok := item[attr]
	if !ok {
		return nil, nil
	}
	list, ok := av.(*types.AttributeValueMemberL)
	if !ok {
		return nil, fmt.Errorf("ddb: %s attribute is not a list", attr)
	}
	out := make([]string, 0, len(list.Value))
	for _, elem := range list.Value {
		sv, ok := elem.(*types.AttributeValueMemberS)
		if !ok {
			return nil, fmt.Errorf("ddb: %s entry is not a string", attr)
		}
		out = append(out, sv.Value)
	}
	if err := ValidateAncestorOrgIDs(out); err != nil {
		return nil, err
	}
	return out, nil
}
