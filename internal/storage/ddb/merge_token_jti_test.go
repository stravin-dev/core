package ddb

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/tenant"
)

func TestMergeTokenJTIKey_Format(t *testing.T) {
	key, err := MergeTokenJTIKey("acme", "jti_01JEABC")
	if err != nil {
		t.Fatalf("MergeTokenJTIKey: %v", err)
	}
	if key.PK != "T#acme#JTI#jti_01JEABC" || key.SK != "JTI" {
		t.Fatalf("key = %+v, want PK=T#acme#JTI#jti_01JEABC SK=JTI", key)
	}
	if _, err := MergeTokenJTIKey("acme", "   "); err == nil {
		t.Fatal("expected error for empty jti")
	}
}

func TestBuildPushTransaction_WithMergeTokenJTIAndDecisionID(t *testing.T) {
	repo, err := tenant.NewRepoKey("acme", "monorepo")
	if err != nil {
		t.Fatalf("NewRepoKey: %v", err)
	}
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	exp := now.Add(45 * time.Second)
	oldOID := "1111111111111111111111111111111111111111"
	newOID := "2222222222222222222222222222222222222222"

	items, refIndex, err := BuildPushTransaction(CommitPushInput{
		Repo:         repo,
		RefShards:    4,
		Epoch:        lease.Epoch(2),
		OriginRegion: lease.Region("us-east-1"),
		DecisionID:   "dec_01JE999",
		Updates: []RefUpdate{
			{RefName: "refs/heads/main", OldOID: oldOID, NewOID: newOID},
		},
		MergeTokenJTI: &MergeTokenJTI{
			JTI:        "jti_01JE999",
			DecisionID: "dec_01JE999",
			TargetRef:  "refs/heads/main",
			ExpiresAt:  exp,
		},
	}, "01JEULID000000000000000000", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction: %v", err)
	}
	// 1 RS Update + 1 RH Put + 1 META Update + 1 JTI Put = 4 items.
	if len(items) != 4 {
		t.Fatalf("len(items) = %d, want 4", len(items))
	}

	// Verify RH#s carries decision_id.
	rhPut := items[1].Put
	if rhPut == nil {
		t.Fatalf("item[1] expected Put for RH, got %+v", items[1])
	}
	if got := getString(rhPut.Item, "decision_id"); got != "dec_01JE999" {
		t.Fatalf("RH decision_id = %q, want dec_01JE999", got)
	}

	// Verify JTI# conditional PutItem.
	jtiPut := items[3].Put
	if jtiPut == nil {
		t.Fatalf("item[3] expected Put for JTI#, got %+v", items[3])
	}
	if got := getString(jtiPut.Item, AttrPK); got != "T#acme#JTI#jti_01JE999" {
		t.Fatalf("JTI PK = %q, want T#acme#JTI#jti_01JE999", got)
	}
	if got := getString(jtiPut.Item, AttrSK); got != "JTI" {
		t.Fatalf("JTI SK = %q, want JTI", got)
	}
	if aws.ToString(jtiPut.ConditionExpression) != "attribute_not_exists(PK)" {
		t.Fatalf("JTI ConditionExpression = %q, want attribute_not_exists(PK)", aws.ToString(jtiPut.ConditionExpression))
	}
	gotTTL, err := getInt64(jtiPut.Item, "ttl")
	if err != nil {
		t.Fatalf("getInt64(ttl): %v", err)
	}
	wantTTL := exp.Add(60 * time.Second).Unix()
	if gotTTL != wantTTL {
		t.Fatalf("JTI ttl = %d, want %d (exp + 60s)", gotTTL, wantTTL)
	}

	// Classify ConditionalCheckFailed on JTI item index as ErrMergeTokenReplayed.
	tce := &types.TransactionCanceledException{
		CancellationReasons: []types.CancellationReason{
			{Code: aws.String("None")},
			{Code: aws.String("None")},
			{Code: aws.String("None")},
			{Code: aws.String("ConditionalCheckFailed")},
		},
	}
	classified := classifyTransactionError(tce, refIndex)
	if !errors.Is(classified, ErrMergeTokenReplayed) {
		t.Fatalf("classifyTransactionError = %v, want ErrMergeTokenReplayed", classified)
	}
	if errors.Is(classified, ErrRefConflict) {
		t.Fatalf("replayed JTI must not be classified as ErrRefConflict: %v", classified)
	}
}

func TestCommitPush_AtomicJTIReplayRejected(t *testing.T) {
	usedJTIs := make(map[string]struct{})
	mock := &jtiTrackingMockDDB{usedJTIs: usedJTIs}

	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	repo, err := NewRepository(mock, "stravin-core", WithClock(staticClock{t: now}))
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}
	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	in := CommitPushInput{
		Repo:         rk,
		RefShards:    1,
		Epoch:        lease.Epoch(1),
		OriginRegion: lease.Region("us-east-1"),
		DecisionID:   "dec_1",
		Updates: []RefUpdate{
			{
				RefName: "refs/heads/main",
				OldOID:  "1111111111111111111111111111111111111111",
				NewOID:  "2222222222222222222222222222222222222222",
			},
		},
		MergeTokenJTI: &MergeTokenJTI{
			JTI:        "jti_replay_1",
			DecisionID: "dec_1",
			TargetRef:  "refs/heads/main",
			ExpiresAt:  now.Add(60 * time.Second),
		},
	}

	if _, err := repo.CommitPush(context.Background(), in); err != nil {
		t.Fatalf("first CommitPush failed: %v", err)
	}
	if _, err := repo.CommitPush(context.Background(), in); !errors.Is(err, ErrMergeTokenReplayed) {
		t.Fatalf("replayed CommitPush = %v, want ErrMergeTokenReplayed", err)
	}
}

type staticClock struct{ t time.Time }

func (c staticClock) Now() time.Time { return c.t }

type jtiTrackingMockDDB struct {
	API
	usedJTIs map[string]struct{}
}

func (m *jtiTrackingMockDDB) TransactWriteItems(_ context.Context, in *dynamodb.TransactWriteItemsInput, _ ...func(*dynamodb.Options)) (*dynamodb.TransactWriteItemsOutput, error) {
	reasons := make([]types.CancellationReason, len(in.TransactItems))
	for i := range reasons {
		reasons[i] = types.CancellationReason{Code: aws.String("None")}
	}
	for i, item := range in.TransactItems {
		if item.Put != nil && aws.ToString(item.Put.ConditionExpression) == "attribute_not_exists(PK)" {
			pk := getString(item.Put.Item, AttrPK)
			if _, exists := m.usedJTIs[pk]; exists {
				reasons[i] = types.CancellationReason{Code: aws.String("ConditionalCheckFailed")}
				return nil, &types.TransactionCanceledException{CancellationReasons: reasons}
			}
		}
	}
	for _, item := range in.TransactItems {
		if item.Put != nil && aws.ToString(item.Put.ConditionExpression) == "attribute_not_exists(PK)" {
			pk := getString(item.Put.Item, AttrPK)
			m.usedJTIs[pk] = struct{}{}
		}
	}
	return &dynamodb.TransactWriteItemsOutput{}, nil
}
