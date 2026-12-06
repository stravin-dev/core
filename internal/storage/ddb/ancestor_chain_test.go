package ddb

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/lease"
)

func TestRepoMeta_AncestorOrgIDsRoundTripAndValidation(t *testing.T) {
	repo := mustRepoKey(t, "acme", "payments")
	metaKey, err := MetaKey(repo)
	if err != nil {
		t.Fatalf("MetaKey: %v", err)
	}

	meta := RepoMeta{
		Repo:           repo,
		HomeRegion:     "us-east-1",
		FailoverEpoch:  1,
		RefShards:      1,
		ManifestShards: 1,
		WriteState:     lease.ModeActive,
		DefaultBranch:  "refs/heads/main",
		AncestorOrgIDs: []string{"org_root", "org_eng", "org_payments"},
	}
	if err := meta.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	item := marshalRepoMeta(metaKey, meta)
	got, err := unmarshalRepoMeta(repo, item)
	if err != nil {
		t.Fatalf("unmarshalRepoMeta: %v", err)
	}
	if !reflect.DeepEqual(got.AncestorOrgIDs, meta.AncestorOrgIDs) {
		t.Fatalf("AncestorOrgIDs = %v, want %v", got.AncestorOrgIDs, meta.AncestorOrgIDs)
	}

	// Invalid entries fail validation.
	for _, bad := range [][]string{
		{""},
		{"org_root", "  "},
		{"org_root", "org_root"},
		{"org#bad"},
	} {
		invalid := meta
		invalid.AncestorOrgIDs = bad
		if err := invalid.Validate(); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("Validate(%v) = %v, want ErrInvalidInput", bad, err)
		}
	}
}

func TestRepository_UpdateAncestorOrgIDs(t *testing.T) {
	repo := mustRepoKey(t, "acme", "payments")
	var captured *dynamodb.UpdateItemInput

	api := &stubAPI{
		updateItemFn: func(_ context.Context, in *dynamodb.UpdateItemInput) (*dynamodb.UpdateItemOutput, error) {
			captured = in
			return &dynamodb.UpdateItemOutput{}, nil
		},
	}
	r, err := NewRepository(api, "stravin-core")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}

	want := []string{"org_root", "org_platform", "org_payments"}
	if err := r.UpdateAncestorOrgIDs(context.Background(), repo, want); err != nil {
		t.Fatalf("UpdateAncestorOrgIDs: %v", err)
	}
	if captured == nil {
		t.Fatal("expected UpdateItem call")
	}
	av, ok := captured.ExpressionAttributeValues[":ancestor_org_ids"]
	if !ok {
		t.Fatalf("missing :ancestor_org_ids in %v", captured.ExpressionAttributeValues)
	}
	list, ok := av.(*types.AttributeValueMemberL)
	if !ok || len(list.Value) != 3 {
		t.Fatalf("unexpected :ancestor_org_ids value: %#v", av)
	}

	// ConditionalCheckFailed maps to ErrNotFound.
	api.updateItemFn = func(_ context.Context, _ *dynamodb.UpdateItemInput) (*dynamodb.UpdateItemOutput, error) {
		return nil, &types.ConditionalCheckFailedException{}
	}
	if err := r.UpdateAncestorOrgIDs(context.Background(), repo, want); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateAncestorOrgIDs missing repo = %v, want ErrNotFound", err)
	}
}

func TestRepository_GetEffectiveHooksChainOrderAndFailClosed(t *testing.T) {
	repo := mustRepoKey(t, "acme", "payments")
	rootKey, _ := OrgHooksKey(repo.TenantID, "org_root")
	parentKey, _ := OrgHooksKey(repo.TenantID, "org_eng")
	directKey, _ := OrgHooksKey(repo.TenantID, "org_payments")
	repoKey, _ := RepoHooksKey(repo)

	stored := map[string]map[string]types.AttributeValue{}
	var failPK string
	api := &stubAPI{
		putItemFn: func(_ context.Context, in *dynamodb.PutItemInput) (*dynamodb.PutItemOutput, error) {
			k := getString(in.Item, AttrPK) + "|" + getString(in.Item, AttrSK)
			stored[k] = in.Item
			return &dynamodb.PutItemOutput{}, nil
		},
		getItemFn: func(_ context.Context, in *dynamodb.GetItemInput) (*dynamodb.GetItemOutput, error) {
			pk := getString(in.Key, AttrPK)
			if failPK != "" && pk == failPK {
				return nil, errors.New("ddb unavailable")
			}
			k := pk + "|" + getString(in.Key, AttrSK)
			return &dynamodb.GetItemOutput{Item: stored[k]}, nil
		},
	}

	r, err := NewRepository(api, "stravin-core")
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}

	ctx := context.Background()
	mkHook := func(id string) []HookConfig {
		return []HookConfig{{
			HookID:        id,
			WasmSHA256:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			RefGlob:       "*",
			TimeoutMS:     50,
			MemoryLimitMB: 16,
			FailMode:      FailModeClosed,
		}}
	}

	_ = rootKey
	_ = parentKey
	_ = directKey
	_ = repoKey

	if err := r.PutOrgHooks(ctx, repo.TenantID, "org_root", mkHook("root-hook")); err != nil {
		t.Fatalf("PutOrgHooks root: %v", err)
	}
	if err := r.PutOrgHooks(ctx, repo.TenantID, "org_eng", mkHook("parent-hook")); err != nil {
		t.Fatalf("PutOrgHooks parent: %v", err)
	}
	// org_payments intentionally has no hooks configured (ErrNotFound -> empty).
	if err := r.PutRepoHooks(ctx, repo, mkHook("repo-hook")); err != nil {
		t.Fatalf("PutRepoHooks: %v", err)
	}

	hooks, err := r.GetEffectiveHooksChain(ctx, repo, []string{"org_root", "org_eng", "org_payments"})
	if err != nil {
		t.Fatalf("GetEffectiveHooksChain: %v", err)
	}
	gotIDs := make([]string, 0, len(hooks))
	for _, h := range hooks {
		gotIDs = append(gotIDs, h.HookID)
	}
	wantIDs := []string{"root-hook", "parent-hook", "repo-hook"}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("hook order = %v, want %v", gotIDs, wantIDs)
	}

	// Storage error on any ancestor scope fails closed.
	failPK = parentKey.PK
	if _, err := r.GetEffectiveHooksChain(ctx, repo, []string{"org_root", "org_eng", "org_payments"}); err == nil {
		t.Fatal("expected error when ancestor scope hooks fail to load")
	}
}
