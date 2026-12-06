package node

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/relay"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

const (
	defaultRejectionCoalesceWindow = time.Second
	maxCoalescedRejectionEntries   = 4096
)

// HookVerdictStore is the narrow DynamoDB write seam for standalone sharded HV#
// verdict records written on push rejections (ADR-0007 §4.4).
// *ddb.Repository satisfies this interface directly.
type HookVerdictStore interface {
	PutHookVerdict(ctx context.Context, in ddb.PutHookVerdictInput) (string, error)
}

// DirectVerdictPublisher is the best-effort direct NATS publish fallback used
// when a DynamoDB HV# rejection write fails (ADR-0007 §4.4).
type DirectVerdictPublisher interface {
	PublishVerdict(ctx context.Context, repo tenant.RepoKey, rec ddb.HookVerdictRecord, traceParent string) error
}

// RelayDirectVerdictPublisher adapts a relay.Publisher as a DirectVerdictPublisher.
type RelayDirectVerdictPublisher struct {
	publisher relay.Publisher
	clock     func() time.Time
}

var _ DirectVerdictPublisher = (*RelayDirectVerdictPublisher)(nil)

// NewRelayDirectVerdictPublisher wraps a relay.Publisher for best-effort direct
// hook.verdict publishing on DynamoDB audit write failure.
func NewRelayDirectVerdictPublisher(pub relay.Publisher) *RelayDirectVerdictPublisher {
	if pub == nil {
		return nil
	}
	return &RelayDirectVerdictPublisher{
		publisher: pub,
		clock:     func() time.Time { return time.Now().UTC() },
	}
}

// PublishVerdict encodes rec into a Standard Async Event Envelope and publishes
// it directly to STRAVIN_CORE hook.verdict.
func (p *RelayDirectVerdictPublisher) PublishVerdict(ctx context.Context, repo tenant.RepoKey, rec ddb.HookVerdictRecord, traceParent string) error {
	if p == nil || p.publisher == nil {
		return nil
	}
	now := p.clock()
	if rec.VerdictID == "" {
		ulid, err := ddb.NewULID(now)
		if err != nil {
			return err
		}
		rec.VerdictID = ulid
	}
	ev := relay.OutboxEvent{
		Kind:        relay.EventKindHookVerdict,
		Repo:        repo,
		ULID:        rec.VerdictID,
		TraceParent: traceParent,
		OccurredAt:  now,
		DecisionID:  rec.DecisionID,
		Verdict:     &rec,
	}
	subject, env, err := relay.BuildEnvelope(ev, traceParent, now)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("node: marshal direct verdict envelope: %w", err)
	}
	headers := map[string]string{
		relay.HeaderNatsMsgID:     env.IdempotencyKey,
		relay.HeaderEventType:     env.EventType,
		relay.HeaderSchemaVersion: env.SchemaVersion,
	}
	if traceParent != "" {
		headers[relay.HeaderTraceparent] = traceParent
	}
	_, err = p.publisher.Publish(ctx, relay.Message{
		Subject: subject,
		MsgID:   env.IdempotencyKey,
		Headers: headers,
		Payload: payload,
	})
	return err
}

// VerdictOutboxConfig configures VerdictOutbox.
type VerdictOutboxConfig struct {
	Store          HookVerdictStore
	DirectPub      DirectVerdictPublisher
	Metrics        *Metrics
	Logger         *slog.Logger
	CoalesceWindow time.Duration
	Clock          func() time.Time
}

type coalesceKey struct {
	tenantID  string
	repoID    string
	actorID   string
	operation string
	refs      string
	reason    string
}

type coalesceEntry struct {
	windowEnd   time.Time
	pending     uint32
	repo        tenant.RepoKey
	refShards   int
	traceParent string
	verdict     ddb.HookVerdictRecord
}

// VerdictOutbox builds accepted verdict payloads for RH#s / HV# transactions and
// writes rejected push verdicts to sharded HV# items with 1s coalescing and
// fail-closed best-effort direct NATS fallback (ADR-0007 §4.4).
type VerdictOutbox struct {
	store          HookVerdictStore
	directPub      DirectVerdictPublisher
	metrics        *Metrics
	logger         *slog.Logger
	coalesceWindow time.Duration
	clock          func() time.Time

	mu        sync.Mutex
	coalesced map[coalesceKey]*coalesceEntry
}

// NewVerdictOutbox constructs a VerdictOutbox.
func NewVerdictOutbox(cfg VerdictOutboxConfig) *VerdictOutbox {
	win := cfg.CoalesceWindow
	if win <= 0 {
		win = defaultRejectionCoalesceWindow
	}
	clk := cfg.Clock
	if clk == nil {
		clk = func() time.Time { return time.Now().UTC() }
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &VerdictOutbox{
		store:          cfg.Store,
		directPub:      cfg.DirectPub,
		metrics:        cfg.Metrics,
		logger:         logger,
		coalesceWindow: win,
		clock:          clk,
		coalesced:      make(map[coalesceKey]*coalesceEntry),
	}
}

// BuildAcceptedVerdict constructs a HookVerdictRecord for an accepted ref write
// when at least one ruleset or custom Wasm hook evaluated the operation.
// Returns nil when no ruleset or hook evaluated (0 overhead on unconfigured repos).
func BuildAcceptedVerdict(pushCtx wasm.PushContext, res wasm.PipelineResult, now time.Time) *ddb.HookVerdictRecord {
	if !res.RulesetEvaluated && len(res.HookOutcomes) == 0 && len(res.RuleOutcomes) == 0 && len(res.BundleSHA256s) == 0 && len(res.DeferredRuleIDs) == 0 && !res.ProtectedRef {
		return nil
	}
	rec := buildVerdictRecord(pushCtx, res, ddb.VerdictDecisionAllow, "", 0, now)
	return &rec
}

// RecordRejection writes a sharded HV# verdict record for a rejected ref write.
// Identical rejections by the same actor on the same ref(s) within 1s are
// coalesced with a count. On DynamoDB write failure, the rejection still fails
// closed, increments hook_verdict_audit_write_failed, and attempts a best-effort
// direct NATS publish.
func (o *VerdictOutbox) RecordRejection(
	ctx context.Context,
	repo tenant.RepoKey,
	refShards int,
	traceParent string,
	pushCtx wasm.PushContext,
	res wasm.PipelineResult,
	fallbackReason string,
) {
	if o == nil || (o.store == nil && o.directPub == nil) {
		return
	}
	now := o.clock().UTC()
	rec := buildVerdictRecord(pushCtx, res, ddb.VerdictDecisionReject, fallbackReason, 1, now)
	key := makeCoalesceKey(repo, pushCtx, res, fallbackReason)

	var toFlush []coalesceEntry
	writeImmediate := true

	o.mu.Lock()
	// Collect expired entries that accumulated coalesced repeats.
	for k, e := range o.coalesced {
		if !now.Before(e.windowEnd) {
			if e.pending > 0 {
				toFlush = append(toFlush, *e)
			}
			delete(o.coalesced, k)
		}
	}

	if existing, ok := o.coalesced[key]; ok && now.Before(existing.windowEnd) {
		existing.pending++
		existing.traceParent = traceParent
		existing.verdict = rec
		writeImmediate = false
	} else {
		if len(o.coalesced) >= maxCoalescedRejectionEntries {
			// Evict oldest window when bounded map is full.
			var oldestKey coalesceKey
			var oldestTime time.Time
			for k, e := range o.coalesced {
				if oldestTime.IsZero() || e.windowEnd.Before(oldestTime) {
					oldestKey = k
					oldestTime = e.windowEnd
				}
			}
			if evicted := o.coalesced[oldestKey]; evicted != nil && evicted.pending > 0 {
				toFlush = append(toFlush, *evicted)
			}
			delete(o.coalesced, oldestKey)
		}
		o.coalesced[key] = &coalesceEntry{
			windowEnd:   now.Add(o.coalesceWindow),
			pending:     0,
			repo:        repo,
			refShards:   refShards,
			traceParent: traceParent,
			verdict:     rec,
		}
	}
	o.mu.Unlock()

	for _, entry := range toFlush {
		v := entry.verdict
		v.VerdictID = ""
		v.CoalescedCount = entry.pending
		o.persistRejection(ctx, entry.repo, entry.refShards, entry.traceParent, v)
	}

	if writeImmediate {
		o.persistRejection(ctx, repo, refShards, traceParent, rec)
	}
}

// Flush writes any pending coalesced rejection counts accumulated within active windows.
func (o *VerdictOutbox) Flush(ctx context.Context) {
	if o == nil {
		return
	}
	var toFlush []coalesceEntry
	o.mu.Lock()
	for k, e := range o.coalesced {
		if e.pending > 0 {
			toFlush = append(toFlush, *e)
		}
		delete(o.coalesced, k)
	}
	o.mu.Unlock()

	for _, entry := range toFlush {
		v := entry.verdict
		v.VerdictID = ""
		v.CoalescedCount = entry.pending
		o.persistRejection(ctx, entry.repo, entry.refShards, entry.traceParent, v)
	}
}

func (o *VerdictOutbox) persistRejection(
	ctx context.Context,
	repo tenant.RepoKey,
	refShards int,
	traceParent string,
	rec ddb.HookVerdictRecord,
) {
	if o.store == nil {
		if o.directPub != nil {
			_ = o.directPub.PublishVerdict(ctx, repo, rec, traceParent)
		}
		return
	}

	_, err := o.store.PutHookVerdict(ctx, ddb.PutHookVerdictInput{
		Repo:        repo,
		RefShards:   refShards,
		TraceParent: traceParent,
		Verdict:     rec,
	})
	if err == nil {
		return
	}

	// ADR-0007 §4.4: fail closed on write error, record hook_verdict_audit_write_failed
	// metric, log alert, and attempt best-effort direct NATS publish.
	if o.metrics != nil {
		o.metrics.RecordHookVerdictAuditWriteFailed(ctx)
	}
	o.logger.ErrorContext(ctx, "hook verdict HV# audit write failed; attempting best-effort direct NATS publish",
		"tenant_id", string(repo.TenantID),
		"repo_id", string(repo.RepoID),
		"operation", rec.Operation,
		"actor_id", rec.ActorID,
		"error", err,
	)
	if o.directPub != nil {
		if pubErr := o.directPub.PublishVerdict(ctx, repo, rec, traceParent); pubErr != nil {
			o.logger.ErrorContext(ctx, "best-effort direct NATS hook.verdict publish failed",
				"tenant_id", string(repo.TenantID),
				"repo_id", string(repo.RepoID),
				"operation", rec.Operation,
				"error", pubErr,
			)
		}
	}
}

func buildVerdictRecord(
	pushCtx wasm.PushContext,
	res wasm.PipelineResult,
	decision string,
	fallbackReason string,
	coalescedCount uint32,
	now time.Time,
) ddb.HookVerdictRecord {
	updates := make([]ddb.VerdictRefUpdate, 0, len(pushCtx.Updates))
	for _, u := range pushCtx.Updates {
		updates = append(updates, ddb.VerdictRefUpdate{
			RefName: u.Ref,
			OldOID:  u.EffectiveOldOIDHex(),
			NewOID:  u.EffectiveNewOIDHex(),
		})
	}

	actorID := strings.TrimSpace(pushCtx.ActorID)
	actorKind := ""
	if pushCtx.Principal != nil {
		if actorID == "" {
			actorID = strings.TrimSpace(pushCtx.Principal.ActorID)
		}
		actorKind = strings.TrimSpace(pushCtx.Principal.ActorKind)
	}
	if actorKind == "" && strings.HasPrefix(actorID, "svc:") {
		actorKind = "service"
	}

	var decisionID string
	if pushCtx.GateAuthorization != nil && pushCtx.GateAuthorization.Verified {
		decisionID = pushCtx.GateAuthorization.DecisionID
	}

	outcomes := make([]ddb.VerdictRuleOutcome, 0, len(res.RuleOutcomes)+len(res.HookOutcomes))
	for _, o := range res.RuleOutcomes {
		outcomes = append(outcomes, ddb.VerdictRuleOutcome{
			ScopeType:       o.ScopeType,
			ScopeID:         o.ScopeID,
			RulesetID:       o.RulesetID,
			PolicyVersion:   o.PolicyVersion,
			Enforcement:     o.Enforcement,
			RuleID:          o.RuleID,
			RuleType:        o.RuleType,
			Ref:             o.Ref,
			Result:          o.Result,
			Message:         o.Message,
			BypassActorID:   o.BypassActorID,
			BypassActorType: o.BypassActorType,
			BypassMode:      o.BypassMode,
			BypassReason:    o.BypassReason,
		})
	}
	for _, h := range res.HookOutcomes {
		result := "PASS"
		if h.Decision == wasm.VerdictReject {
			result = "FAIL"
		}
		outcomes = append(outcomes, ddb.VerdictRuleOutcome{
			RuleID:   h.HookID,
			RuleType: "wasm_hook",
			Result:   result,
			Message:  h.Message,
		})
	}
	if decision == ddb.VerdictDecisionReject && len(outcomes) == 0 {
		msg := strings.TrimSpace(res.Message)
		if msg == "" {
			msg = strings.TrimSpace(fallbackReason)
		}
		ruleID := strings.TrimSpace(res.RejectedBy)
		if ruleID == "" {
			ruleID = "hook_guard"
		}
		outcomes = append(outcomes, ddb.VerdictRuleOutcome{
			RuleID:  ruleID,
			Result:  "FAIL",
			Message: msg,
		})
	}

	var pushOpts []string
	if len(pushCtx.PushOptions) > 0 {
		pushOpts = append([]string(nil), pushCtx.PushOptions...)
	}

	return ddb.HookVerdictRecord{
		TenantID:        pushCtx.TenantID,
		RepoID:          pushCtx.RepoID,
		Operation:       pushCtx.Operation,
		Decision:        decision,
		Updates:         updates,
		ActorID:         actorID,
		ActorKind:       actorKind,
		RuleOutcomes:    outcomes,
		BundleSHA256:    append([]string(nil), res.BundleSHA256s...),
		PushOptions:     pushOpts,
		DecisionID:      decisionID,
		CoalescedCount:  coalescedCount,
		ProtectedRef:    res.ProtectedRef,
		DeferredRuleIDs: append([]string(nil), res.DeferredRuleIDs...),
		OccurredAt:      now.UTC(),
	}
}

func makeCoalesceKey(repo tenant.RepoKey, pushCtx wasm.PushContext, res wasm.PipelineResult, fallbackReason string) coalesceKey {
	refs := make([]string, 0, len(pushCtx.Updates))
	for _, u := range pushCtx.Updates {
		refs = append(refs, u.Ref)
	}
	sort.Strings(refs)

	reason := strings.TrimSpace(res.RejectedBy) + "|" + strings.TrimSpace(res.Message)
	if reason == "|" {
		reason = strings.TrimSpace(fallbackReason)
	}
	actorID := strings.TrimSpace(pushCtx.ActorID)
	if actorID == "" && pushCtx.Principal != nil {
		actorID = strings.TrimSpace(pushCtx.Principal.ActorID)
	}
	return coalesceKey{
		tenantID:  string(repo.TenantID),
		repoID:    string(repo.RepoID),
		actorID:   actorID,
		operation: pushCtx.Operation,
		refs:      strings.Join(refs, ","),
		reason:    reason,
	}
}
