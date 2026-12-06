package ddb

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/tenant"
)

const testPolicySHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type batchStubAPI struct {
	stubAPI
	batchGetFn func(ctx context.Context, in *dynamodb.BatchGetItemInput) (*dynamodb.BatchGetItemOutput, error)
}

func (b *batchStubAPI) BatchGetItem(ctx context.Context, in *dynamodb.BatchGetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.BatchGetItemOutput, error) {
	if b.batchGetFn == nil {
		return &dynamodb.BatchGetItemOutput{}, nil
	}
	return b.batchGetFn(ctx, in)
}

func TestRulesetPolicyKeysAndValidation(t *testing.T) {
	repo := mustRepoKey(t, "acme", "payments")
	rk, err := RepoRulesetPolicyKey(repo)
	if err != nil {
		t.Fatalf("RepoRulesetPolicyKey: %v", err)
	}
	if rk.PK != "T#acme#REPO#payments" || rk.SK != "RULESET_POLICY" {
		t.Fatalf("RepoRulesetPolicyKey = %+v", rk)
	}

	ok, err := OrgRulesetPolicyKey(tenant.TenantID("acme"), "org_root")
	if err != nil {
		t.Fatalf("OrgRulesetPolicyKey: %v", err)
	}
	if ok.PK != "T#acme#ORG#org_root" || ok.SK != "RULESET_POLICY" {
		t.Fatalf("OrgRulesetPolicyKey = %+v", ok)
	}

	if _, err := OrgRulesetPolicyKey(tenant.TenantID("acme"), "bad#org"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("OrgRulesetPolicyKey(bad#org) = %v, want ErrInvalidInput", err)
	}

	ptr := RulesetPolicyPointer{
		TenantID:     "acme",
		ScopeType:    RulesetScopeRepo,
		ScopeID:      "payments",
		BundleSHA256: testPolicySHA,
		S3Key:        "policies/" + testPolicySHA + ".json",
		FailMode:     FailModeOpen, // must fail closed
	}
	if err := ptr.Validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("Validate(FailModeOpen) = %v, want ErrInvalidInput", err)
	}
}

func TestRepository_PutGetAndBatchGetRulesetPolicies(t *testing.T) {
	store := make(map[Key]map[string]types.AttributeValue)
	var batchCalls int

	api := &batchStubAPI{
		stubAPI: stubAPI{
			putItemFn: func(_ context.Context, in *dynamodb.PutItemInput) (*dynamodb.PutItemOutput, error) {
				k := Key{PK: getString(in.Item, AttrPK), SK: getString(in.Item, AttrSK)}
				store[k] = in.Item
				return &dynamodb.PutItemOutput{}, nil
			},
			getItemFn: func(_ context.Context, in *dynamodb.GetItemInput) (*dynamodb.GetItemOutput, error) {
				k := Key{PK: getString(in.Key, AttrPK), SK: getString(in.Key, AttrSK)}
				return &dynamodb.GetItemOutput{Item: store[k]}, nil
			},
		},
		batchGetFn: func(_ context.Context, in *dynamodb.BatchGetItemInput) (*dynamodb.BatchGetItemOutput, error) {
			batchCalls++
			req := in.RequestItems["stravin-core"]
			var items []map[string]types.AttributeValue
			var unprocessed []map[string]types.AttributeValue
			for i, rawKey := range req.Keys {
				// Simulate UnprocessedKeys on first call for the last key to test retry loop.
				if batchCalls == 1 && i == len(req.Keys)-1 && len(req.Keys) > 1 {
					unprocessed = append(unprocessed, rawKey)
					continue
				}
				k := Key{PK: getString(rawKey, AttrPK), SK: getString(rawKey, AttrSK)}
				if item, ok := store[k]; ok {
					items = append(items, item)
				}
			}
			out := &dynamodb.BatchGetItemOutput{
				Responses: map[string][]map[string]types.AttributeValue{
					"stravin-core": items,
				},
			}
			if len(unprocessed) > 0 {
				out.UnprocessedKeys = map[string]types.KeysAndAttributes{
					"stravin-core": {Keys: unprocessed},
				}
			}
			return out, nil
		},
	}

	r, err := NewRepository(api, "stravin-core")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}

	repo := mustRepoKey(t, "acme", "payments")
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	if err := r.PutRepoRulesetPolicy(context.Background(), repo, RulesetPolicyPointer{
		BundleSHA256: strings.ToUpper(testPolicySHA),
		S3Key:        "policies/" + testPolicySHA + ".json",
		FailMode:     FailModeClosed,
		UpdatedAt:    now,
	}); err != nil {
		t.Fatalf("PutRepoRulesetPolicy: %v", err)
	}
	orgSHA := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := r.PutOrgRulesetPolicy(context.Background(), "acme", "org_root", RulesetPolicyPointer{
		BundleSHA256: orgSHA,
		S3Key:        "policies/" + orgSHA + ".json",
		FailMode:     FailModeClosed,
		UpdatedAt:    now,
	}); err != nil {
		t.Fatalf("PutOrgRulesetPolicy: %v", err)
	}

	gotRepo, err := r.GetRepoRulesetPolicy(context.Background(), repo)
	if err != nil {
		t.Fatalf("GetRepoRulesetPolicy: %v", err)
	}
	if gotRepo.BundleSHA256 != testPolicySHA || gotRepo.FailMode != FailModeClosed {
		t.Fatalf("GetRepoRulesetPolicy = %+v", gotRepo)
	}

	gotOrg, err := r.GetOrgRulesetPolicy(context.Background(), "acme", "org_root")
	if err != nil {
		t.Fatalf("GetOrgRulesetPolicy: %v", err)
	}
	if gotOrg.BundleSHA256 != orgSHA {
		t.Fatalf("GetOrgRulesetPolicy = %+v", gotOrg)
	}

	missingScope := RulesetPolicyScope{TenantID: "acme", ScopeType: RulesetScopeOrg, ScopeID: "org_missing"}
	repoScope := RulesetPolicyScope{TenantID: "acme", ScopeType: RulesetScopeRepo, ScopeID: "payments"}
	orgScope := RulesetPolicyScope{TenantID: "acme", ScopeType: RulesetScopeOrg, ScopeID: "org_root"}

	gotBatch, err := r.BatchGetRulesetPolicies(context.Background(), []RulesetPolicyScope{
		repoScope,
		orgScope,
		repoScope, // duplicate should be deduped
		missingScope,
	})
	if err != nil {
		t.Fatalf("BatchGetRulesetPolicies: %v", err)
	}
	if batchCalls != 2 {
		t.Fatalf("expected 2 BatchGetItem calls (1 initial + 1 retry for UnprocessedKeys), got %d", batchCalls)
	}
	if len(gotBatch) != 2 {
		t.Fatalf("len(gotBatch) = %d, want 2", len(gotBatch))
	}
	if gotBatch[repoScope].BundleSHA256 != testPolicySHA {
		t.Fatalf("batch repo pointer = %+v", gotBatch[repoScope])
	}
	if gotBatch[orgScope].BundleSHA256 != orgSHA {
		t.Fatalf("batch org pointer = %+v", gotBatch[orgScope])
	}
	if _, exists := gotBatch[missingScope]; exists {
		t.Fatal("missing scope should not be present in batch result")
	}
}
