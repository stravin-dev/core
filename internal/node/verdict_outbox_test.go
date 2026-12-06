package node

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/relay"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

type recordingVerdictStore struct {
	mu      sync.Mutex
	inputs  []ddb.PutHookVerdictInput
	failErr error
}

func (s *recordingVerdictStore) PutHookVerdict(_ context.Context, in ddb.PutHookVerdictInput) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return "", s.failErr
	}
	s.inputs = append(s.inputs, in)
	if in.Verdict.VerdictID != "" {
		return in.Verdict.VerdictID, nil
	}
	return "01JVERDICT" + string(rune('A'+len(s.inputs))), nil
}

func (s *recordingVerdictStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.inputs)
}

func (s *recordingVerdictStore) all() []ddb.PutHookVerdictInput {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ddb.PutHookVerdictInput, len(s.inputs))
	copy(out, s.inputs)
	return out
}

type recordingDirectPub struct {
	mu   sync.Mutex
	msgs []relay.Message
}

func (p *recordingDirectPub) Publish(_ context.Context, msg relay.Message) (relay.PublishAck, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.msgs = append(p.msgs, msg)
	return relay.PublishAck{Stream: "STRAVIN_CORE", Sequence: uint64(len(p.msgs))}, nil
}

func (p *recordingDirectPub) Close() error { return nil }

func TestVerdictOutbox_CoalescesIdenticalRapidRejectionsWithin1s(t *testing.T) {
	store := &recordingVerdictStore{}
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	outbox := NewVerdictOutbox(VerdictOutboxConfig{
		Store:          store,
		CoalesceWindow: time.Second,
		Clock:          func() time.Time { return now },
	})

	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	pushCtx := wasm.PushContext{
		TenantID:  "acme",
		RepoID:    "monorepo",
		ActorID:   "usr_dev",
		Operation: wasm.OperationReceivePack,
		Updates: []wasm.RefUpdate{
			{Ref: "refs/heads/main", OldOIDHex: ddb.ZeroOID, NewOIDHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
	}
	res := wasm.PipelineResult{
		Allowed:      false,
		RejectedBy:   "rs_branch",
		Message:      "direct push blocked",
		ProtectedRef: true,
	}

	// 5 rapid identical rejections within 1s.
	for i := 0; i < 5; i++ {
		outbox.RecordRejection(context.Background(), rk, 8, "", pushCtx, res, "direct push blocked")
		now = now.Add(100 * time.Millisecond)
	}

	// Only 1 immediate write during the 1s window.
	if got := store.count(); got != 1 {
		t.Fatalf("writes during 1s window = %d, want 1", got)
	}
	if got := store.all()[0].Verdict.CoalescedCount; got != 1 {
		t.Errorf("first verdict coalesced_count = %d, want 1", got)
	}

	// Flush emits the 4 coalesced repeats as a single HV# item.
	outbox.Flush(context.Background())
	all := store.all()
	if len(all) != 2 {
		t.Fatalf("writes after flush = %d, want 2", len(all))
	}
	if all[1].Verdict.CoalescedCount != 4 {
		t.Errorf("coalesced flush count = %d, want 4", all[1].Verdict.CoalescedCount)
	}
}

func TestVerdictOutbox_FailClosedMetricAndDirectNATSFallback(t *testing.T) {
	store := &recordingVerdictStore{failErr: errors.New("dynamodb throttled")}
	directRelay := &recordingDirectPub{}
	metrics := NewMetrics(telemetry.NewNoopProvider(), "us-east-1")

	outbox := NewVerdictOutbox(VerdictOutboxConfig{
		Store:     store,
		DirectPub: NewRelayDirectVerdictPublisher(directRelay),
		Metrics:   metrics,
	})

	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	pushCtx := wasm.PushContext{
		TenantID:  "acme",
		RepoID:    "monorepo",
		ActorID:   "usr_dev",
		Operation: wasm.OperationDeleteRef,
		Updates: []wasm.RefUpdate{
			{Ref: "refs/heads/main", OldOIDHex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NewOIDHex: ddb.ZeroOID},
		},
	}

	outbox.RecordRejection(context.Background(), rk, 4, "", pushCtx, wasm.PipelineResult{
		Allowed:    false,
		RejectedBy: "no-delete",
		Message:    "deletion forbidden",
	}, "deletion forbidden")

	if got := metrics.HookVerdictAuditWriteFailedCount(); got != 1 {
		t.Fatalf("hook_verdict_audit_write_failed = %d, want 1", got)
	}
	if len(directRelay.msgs) != 1 {
		t.Fatalf("direct NATS fallback publishes = %d, want 1", len(directRelay.msgs))
	}
	if directRelay.msgs[0].Subject != "stravin.core.acme.monorepo.hook.verdict" {
		t.Errorf("fallback subject = %q, want stravin.core.acme.monorepo.hook.verdict", directRelay.msgs[0].Subject)
	}
}
