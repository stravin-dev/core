package relay

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	streamtypes "github.com/aws/aws-sdk-go-v2/service/dynamodbstreams/types"

	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type capturePublisher struct {
	msgs []Message
}

func (c *capturePublisher) Publish(_ context.Context, msg Message) (PublishAck, error) {
	c.msgs = append(c.msgs, msg)
	return PublishAck{Stream: "STRAVIN_CORE", Sequence: uint64(len(c.msgs))}, nil
}

func (c *capturePublisher) Close() error { return nil }

func TestParseStreamRecords_RHWithDecisionIDAndEmbeddedVerdictSummary(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 30, 0, 0, time.UTC)
	verdict := ddb.HookVerdictRecord{
		TenantID:     "acme",
		RepoID:       "monorepo",
		VerdictID:    "01JVERDICT0000000000000010",
		Operation:    "atomic_ref_cas",
		Decision:     ddb.VerdictDecisionAllow,
		ActorID:      "svc:stravin-gate",
		ActorKind:    "service",
		DecisionID:   "dec_01JE999",
		BundleSHA256: []string{"sha256_bundle_1"},
		ProtectedRef: true,
		OccurredAt:   now,
	}
	rawSummary, err := json.Marshal(verdict)
	if err != nil {
		t.Fatalf("marshal verdict: %v", err)
	}

	rec := streamtypes.Record{
		EventName: streamtypes.OperationTypeInsert,
		Dynamodb: &streamtypes.StreamRecord{
			SequenceNumber: aws.String("seq-100"),
			NewImage: map[string]streamtypes.AttributeValue{
				ddb.AttrPK:        &streamtypes.AttributeValueMemberS{Value: "T#acme#REPO#monorepo#RH#3"},
				ddb.AttrSK:        &streamtypes.AttributeValueMemberS{Value: "REF#refs/heads/main#01JVERDICT0000000000000010"},
				"tenant_id":       &streamtypes.AttributeValueMemberS{Value: "acme"},
				"repo_id":         &streamtypes.AttributeValueMemberS{Value: "monorepo"},
				"ref_name":        &streamtypes.AttributeValueMemberS{Value: "refs/heads/main"},
				"ulid":            &streamtypes.AttributeValueMemberS{Value: "01JVERDICT0000000000000010"},
				"oid":             &streamtypes.AttributeValueMemberS{Value: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
				"prev_oid":        &streamtypes.AttributeValueMemberS{Value: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
				"decision_id":     &streamtypes.AttributeValueMemberS{Value: "dec_01JE999"},
				"verdict_summary": &streamtypes.AttributeValueMemberS{Value: string(rawSummary)},
				"updated_at":      &streamtypes.AttributeValueMemberS{Value: now.Format(time.RFC3339Nano)},
				"epoch":           &streamtypes.AttributeValueMemberN{Value: "4"},
			},
		},
	}

	events, err := ParseStreamRecords(rec)
	if err != nil {
		t.Fatalf("ParseStreamRecords: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2 (ref.updated + hook.verdict)", len(events))
	}

	refEv := events[0]
	if refEv.Kind != EventKindRefUpdated {
		t.Fatalf("events[0].Kind = %q, want ref.updated", refEv.Kind)
	}
	if refEv.DecisionID != "dec_01JE999" {
		t.Errorf("ref.updated DecisionID = %q, want dec_01JE999", refEv.DecisionID)
	}

	subj, env, err := BuildEnvelope(refEv, "", now)
	if err != nil {
		t.Fatalf("BuildEnvelope(ref.updated): %v", err)
	}
	if subj != "stravin.core.acme.monorepo.ref.updated" {
		t.Errorf("ref.updated subject = %q", subj)
	}
	refData, ok := env.Data.(RefUpdatedData)
	if !ok || refData.DecisionID != "dec_01JE999" {
		t.Fatalf("RefUpdatedData = %+v, want decision_id=dec_01JE999", env.Data)
	}

	verdictEv := events[1]
	if verdictEv.Kind != EventKindHookVerdict {
		t.Fatalf("events[1].Kind = %q, want hook.verdict", verdictEv.Kind)
	}
	vSubj, vEnv, err := BuildEnvelope(verdictEv, "", now)
	if err != nil {
		t.Fatalf("BuildEnvelope(hook.verdict): %v", err)
	}
	if vSubj != "stravin.core.acme.monorepo.hook.verdict" {
		t.Errorf("hook.verdict subject = %q", vSubj)
	}
	if vEnv.EventType != EventTypeHookVerdict {
		t.Errorf("hook.verdict event_type = %q", vEnv.EventType)
	}
	if vEnv.IdempotencyKey != verdict.VerdictID {
		t.Errorf("hook.verdict IdempotencyKey = %q, want %q", vEnv.IdempotencyKey, verdict.VerdictID)
	}
	gotVerdict, ok := vEnv.Data.(*ddb.HookVerdictRecord)
	if !ok || len(gotVerdict.BundleSHA256) != 1 || gotVerdict.BundleSHA256[0] != "sha256_bundle_1" {
		t.Fatalf("unexpected hook.verdict data: %+v", vEnv.Data)
	}
}

func TestParseStreamRecords_ShardedHVItem(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 31, 0, 0, time.UTC)
	verdict := ddb.HookVerdictRecord{
		TenantID:       "acme",
		RepoID:         "monorepo",
		VerdictID:      "01JHVITEM00000000000000022",
		Operation:      "receive_pack",
		Decision:       ddb.VerdictDecisionReject,
		ActorID:        "usr_dev",
		ActorKind:      "human",
		CoalescedCount: 3,
		BundleSHA256:   []string{"bundle_org", "bundle_repo"},
		OccurredAt:     now,
	}
	rawJSON, _ := json.Marshal(verdict)

	rec := streamtypes.Record{
		EventName: streamtypes.OperationTypeInsert,
		Dynamodb: &streamtypes.StreamRecord{
			SequenceNumber: aws.String("seq-200"),
			NewImage: map[string]streamtypes.AttributeValue{
				ddb.AttrPK:     &streamtypes.AttributeValueMemberS{Value: "T#acme#REPO#monorepo#HV#7"},
				ddb.AttrSK:     &streamtypes.AttributeValueMemberS{Value: "HV#01JHVITEM00000000000000022"},
				"verdict_json": &streamtypes.AttributeValueMemberS{Value: string(rawJSON)},
				"updated_at":   &streamtypes.AttributeValueMemberS{Value: now.Format(time.RFC3339Nano)},
			},
		},
	}

	events, err := ParseStreamRecords(rec)
	if err != nil {
		t.Fatalf("ParseStreamRecords(HV#): %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if events[0].Kind != EventKindHookVerdict || events[0].Verdict == nil {
		t.Fatalf("unexpected HV# event: %+v", events[0])
	}
	if events[0].Verdict.CoalescedCount != 3 || len(events[0].Verdict.BundleSHA256) != 2 {
		t.Errorf("unexpected verdict fields: %+v", events[0].Verdict)
	}
}

func TestRelayDispatcher_DeduplicatesHookVerdictByVerdictID(t *testing.T) {
	pub := &capturePublisher{}
	disp, err := NewRelayDispatcher(DispatcherConfig{
		Publisher: pub,
	})
	if err != nil {
		t.Fatalf("NewRelayDispatcher: %v", err)
	}
	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	ev := OutboxEvent{
		Kind: EventKindHookVerdict,
		Repo: rk,
		ULID: "01JDEDUP000000000000000001",
		Verdict: &ddb.HookVerdictRecord{
			TenantID:     "acme",
			RepoID:       "monorepo",
			VerdictID:    "01JDEDUP000000000000000001",
			Operation:    "receive_pack",
			Decision:     ddb.VerdictDecisionAllow,
			BundleSHA256: []string{"bundle_1"},
		},
	}

	if err := disp.OnEvent(context.Background(), ev); err != nil {
		t.Fatalf("first OnEvent: %v", err)
	}
	if err := disp.OnEvent(context.Background(), ev); err != nil {
		t.Fatalf("second OnEvent (duplicate): %v", err)
	}
	if len(pub.msgs) != 1 {
		t.Fatalf("published %d messages, want 1 (dedup by verdict_id)", len(pub.msgs))
	}
	if pub.msgs[0].MsgID != "01JDEDUP000000000000000001" {
		t.Errorf("Nats-Msg-Id = %q, want 01JDEDUP000000000000000001", pub.msgs[0].MsgID)
	}
	if pub.msgs[0].Subject != "stravin.core.acme.monorepo.hook.verdict" {
		t.Errorf("Subject = %q", pub.msgs[0].Subject)
	}
}
