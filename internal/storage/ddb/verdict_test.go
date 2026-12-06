package ddb

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/tenant"
)

func TestHookVerdictKey_ShardingFNV64a(t *testing.T) {
	repo, err := tenant.NewRepoKey("acme", "monorepo")
	if err != nil {
		t.Fatalf("NewRepoKey: %v", err)
	}
	const (
		verdictID = "01JEXAMPL1234567890ABCDEFG"
		shards    = 16
	)
	key, err := HookVerdictKey(repo, verdictID, shards)
	if err != nil {
		t.Fatalf("HookVerdictKey: %v", err)
	}

	h := fnv.New64a()
	_, _ = h.Write([]byte(verdictID))
	wantShard := int(h.Sum64() % uint64(shards))
	wantPK := fmt.Sprintf("T#acme#REPO#monorepo#HV#%d", wantShard)
	wantSK := "HV#" + verdictID

	if key.PK != wantPK {
		t.Errorf("PK = %q, want %q", key.PK, wantPK)
	}
	if key.SK != wantSK {
		t.Errorf("SK = %q, want %q", key.SK, wantSK)
	}
}

func TestBuildPushTransaction_EmbeddedVerdictUnder1KBZeroExtraItems(t *testing.T) {
	repo, _ := tenant.NewRepoKey("acme", "monorepo")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)

	baseIn := CommitPushInput{
		Repo:           repo,
		RefShards:      8,
		ManifestShards: 4,
		Epoch:          lease.Epoch(2),
		OriginRegion:   lease.Region("us-east-1"),
		DecisionID:     "dec_01JE123",
		Updates: []RefUpdate{
			{RefName: "refs/heads/main", OldOID: oidA, NewOID: oidB},
		},
	}
	itemsWithout, _, err := BuildPushTransaction(baseIn, "01JVERDICT0000000000000001", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction(without verdict): %v", err)
	}

	withVerdictIn := baseIn
	withVerdictIn.Verdict = &HookVerdictRecord{
		Operation:    "atomic_ref_cas",
		Decision:     VerdictDecisionAllow,
		ActorID:      "svc:stravin-gate",
		ActorKind:    "service",
		BundleSHA256: []string{"abc123"},
		ProtectedRef: true,
		RuleOutcomes: []VerdictRuleOutcome{
			{RuleID: "r1", Result: "PASS"},
		},
	}
	itemsWith, _, err := BuildPushTransaction(withVerdictIn, "01JVERDICT0000000000000001", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction(with verdict): %v", err)
	}

	if len(itemsWith) != len(itemsWithout) {
		t.Fatalf("transaction item count = %d, want %d (0 extra WCU for embedded < 1KB verdict)", len(itemsWith), len(itemsWithout))
	}

	var rhItem map[string]types.AttributeValue
	for _, it := range itemsWith {
		if it.Put != nil && strings.Contains(getString(it.Put.Item, AttrPK), "#RH#") {
			rhItem = it.Put.Item
		}
		if it.Put != nil && strings.Contains(getString(it.Put.Item, AttrPK), "#HV#") {
			t.Fatalf("unexpected spilled HV# item for compact < 1KB verdict")
		}
	}
	if rhItem == nil {
		t.Fatalf("expected RH# item in transaction")
	}
	if got := EstimateItemBytes(rhItem); got >= MaxEmbeddedRefHistoryBytes {
		t.Fatalf("embedded RH# item size = %d bytes, want < %d", got, MaxEmbeddedRefHistoryBytes)
	}
	if got := getString(rhItem, "decision_id"); got != "dec_01JE123" {
		t.Errorf("RH# decision_id = %q, want dec_01JE123", got)
	}

	rawSummary := getString(rhItem, "verdict_summary")
	if rawSummary == "" {
		t.Fatalf("expected verdict_summary attribute on RH# item")
	}
	var decoded HookVerdictRecord
	if err := json.Unmarshal([]byte(rawSummary), &decoded); err != nil {
		t.Fatalf("unmarshal verdict_summary: %v", err)
	}
	if decoded.VerdictID != "01JVERDICT0000000000000001" || decoded.DecisionID != "dec_01JE123" || !decoded.ProtectedRef {
		t.Errorf("unexpected decoded verdict_summary: %+v", decoded)
	}
}

func TestBuildPushTransaction_MultiRefEmbedsOnSingleRHItem(t *testing.T) {
	repo, _ := tenant.NewRepoKey("acme", "monorepo")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)

	in := CommitPushInput{
		Repo:           repo,
		RefShards:      4,
		ManifestShards: 2,
		Epoch:          lease.Epoch(1),
		OriginRegion:   lease.Region("us-east-1"),
		Updates: []RefUpdate{
			{RefName: "refs/heads/f1", OldOID: ZeroOID, NewOID: oidA},
			{RefName: "refs/heads/f2", OldOID: ZeroOID, NewOID: oidB},
			{RefName: "refs/heads/f3", OldOID: ZeroOID, NewOID: oidA},
		},
		Verdict: &HookVerdictRecord{
			Operation: "receive_pack",
			Decision:  VerdictDecisionAllow,
			ActorID:   "usr_1",
			ActorKind: "human",
		},
	}

	items, _, err := BuildPushTransaction(in, "01JMULTIREF000000000000001", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction: %v", err)
	}
	embeddedCount := 0
	for _, it := range items {
		if it.Put != nil && strings.Contains(getString(it.Put.Item, AttrPK), "#RH#") {
			if getString(it.Put.Item, "verdict_summary") != "" {
				embeddedCount++
			}
		}
		if it.Put != nil && strings.Contains(getString(it.Put.Item, AttrPK), "#HV#") {
			t.Fatalf("unexpected HV# spill for small multi-ref verdict")
		}
	}
	if embeddedCount != 1 {
		t.Fatalf("embedded verdict_summary count = %d, want 1", embeddedCount)
	}
}

func TestBuildPushTransaction_LargeVerdictSpillsToShardedHV(t *testing.T) {
	repo, _ := tenant.NewRepoKey("acme", "monorepo")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)

	outcomes := make([]VerdictRuleOutcome, 0, 20)
	for i := 0; i < 20; i++ {
		outcomes = append(outcomes, VerdictRuleOutcome{
			ScopeType:    "org",
			ScopeID:      "org_root",
			RulesetID:    fmt.Sprintf("rs_%02d", i),
			RuleID:       fmt.Sprintf("rule_%02d", i),
			RuleType:     "file_path_restriction",
			Result:       "BYPASSED",
			BypassReason: "Sev-1 incident hotfix with detailed justification payload",
		})
	}

	in := CommitPushInput{
		Repo:           repo,
		RefShards:      16,
		ManifestShards: 4,
		Epoch:          lease.Epoch(3),
		OriginRegion:   lease.Region("us-east-1"),
		TraceParent:    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		Updates: []RefUpdate{
			{RefName: "refs/heads/main", OldOID: oidA, NewOID: oidB},
		},
		Verdict: &HookVerdictRecord{
			VerdictID:    "01JLARGEVERDICT00000000001",
			Operation:    "receive_pack",
			Decision:     VerdictDecisionAllow,
			ActorID:      "usr_admin",
			ActorKind:    "human",
			RuleOutcomes: outcomes,
			BundleSHA256: []string{strings.Repeat("f", 64)},
		},
	}

	items, _, err := BuildPushTransaction(in, "01JTXULID00000000000000001", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction: %v", err)
	}

	var hvItem map[string]types.AttributeValue
	for _, it := range items {
		if it.Put == nil {
			continue
		}
		pk := getString(it.Put.Item, AttrPK)
		if strings.Contains(pk, "#RH#") && getString(it.Put.Item, "verdict_summary") != "" {
			t.Fatalf("RH# item must not embed verdict_summary when >= 1 KB")
		}
		if strings.Contains(pk, "#HV#") {
			hvItem = it.Put.Item
		}
	}
	if hvItem == nil {
		t.Fatalf("expected spilled sharded HV# item in transaction")
	}

	wantKey, err := HookVerdictKey(repo, "01JLARGEVERDICT00000000001", 16)
	if err != nil {
		t.Fatalf("HookVerdictKey: %v", err)
	}
	if got := getString(hvItem, AttrPK); got != wantKey.PK {
		t.Errorf("HV# PK = %q, want %q", got, wantKey.PK)
	}
	if got := getString(hvItem, AttrSK); got != wantKey.SK {
		t.Errorf("HV# SK = %q, want %q", got, wantKey.SK)
	}
	if got := getString(hvItem, "traceparent"); got != in.TraceParent {
		t.Errorf("HV# traceparent = %q, want %q", got, in.TraceParent)
	}
}

func TestRepository_PutHookVerdict_StandaloneRejectionPutItem(t *testing.T) {
	var savedItem map[string]types.AttributeValue
	api := &stubAPI{
		putItemFn: func(_ context.Context, in *dynamodb.PutItemInput) (*dynamodb.PutItemOutput, error) {
			savedItem = in.Item
			return &dynamodb.PutItemOutput{}, nil
		},
	}
	repo, err := NewRepository(api, "stravin-core",
		WithClock(&fixedClock{now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}),
		WithULIDGenerator(func(time.Time) (string, error) { return "01JREJECT00000000000000001", nil }),
	)
	if err != nil {
		t.Fatalf("NewRepository: %v", err)
	}

	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	vid, err := repo.PutHookVerdict(context.Background(), PutHookVerdictInput{
		Repo:        rk,
		RefShards:   8,
		TraceParent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		Verdict: HookVerdictRecord{
			Operation:      "delete_ref",
			Decision:       VerdictDecisionReject,
			ActorID:        "usr_dev",
			ActorKind:      "human",
			CoalescedCount: 1,
			ProtectedRef:   true,
			BundleSHA256:   []string{strings.Repeat("a", 64)},
			RuleOutcomes: []VerdictRuleOutcome{
				{RuleID: "no-delete-main", Result: "FAIL", Message: "deletion blocked"},
			},
		},
	})
	if err != nil {
		t.Fatalf("PutHookVerdict: %v", err)
	}
	if vid != "01JREJECT00000000000000001" {
		t.Fatalf("verdict_id = %q, want 01JREJECT00000000000000001", vid)
	}

	wantKey, _ := HookVerdictKey(rk, vid, 8)
	if len(savedItem) == 0 {
		t.Fatalf("expected PutItem to be called")
	}
	if got := getString(savedItem, AttrPK); got != wantKey.PK {
		t.Errorf("PK = %q, want %q", got, wantKey.PK)
	}
	if got := getString(savedItem, AttrSK); got != wantKey.SK {
		t.Errorf("SK = %q, want %q", got, wantKey.SK)
	}
	if got := getString(savedItem, "decision"); got != VerdictDecisionReject {
		t.Errorf("decision = %q, want %q", got, VerdictDecisionReject)
	}
}
