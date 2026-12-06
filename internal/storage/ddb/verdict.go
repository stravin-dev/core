package ddb

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"stravin.dev/core/internal/tenant"
)

const (
	// VerdictDecisionAllow indicates an accepted ref-write evaluation.
	VerdictDecisionAllow = "ALLOW"
	// VerdictDecisionReject indicates a rejected ref-write evaluation.
	VerdictDecisionReject = "REJECT"
)

// VerdictRefUpdate is a ref transition recorded inside HookVerdictRecord.
type VerdictRefUpdate struct {
	RefName string `json:"ref_name"`
	OldOID  string `json:"old_oid"`
	NewOID  string `json:"new_oid"`
}

// VerdictRuleOutcome captures one rule's outcome and optional bypass attribution
// inside HookVerdictRecord (core-gate.md §4.4).
type VerdictRuleOutcome struct {
	ScopeType       string `json:"scope_type,omitempty"`
	ScopeID         string `json:"scope_id,omitempty"`
	RulesetID       string `json:"ruleset_id,omitempty"`
	PolicyVersion   int64  `json:"policy_version,omitempty"`
	Enforcement     string `json:"enforcement,omitempty"`
	RuleID          string `json:"rule_id"`
	RuleType        string `json:"rule_type,omitempty"`
	Ref             string `json:"ref,omitempty"`
	Result          string `json:"result"`
	Message         string `json:"message,omitempty"`
	BypassActorID   string `json:"bypass_actor_id,omitempty"`
	BypassActorType string `json:"bypass_actor_type,omitempty"`
	BypassMode      string `json:"bypass_mode,omitempty"`
	BypassReason    string `json:"bypass_reason,omitempty"`
}

// HookVerdictRecord is the canonical Core -> Gate verdict payload stored either
// embedded on RH#s as verdict_summary (< 1 KB) or in a sharded HV# item, then
// relayed by stravin-relay to STRAVIN_CORE hook.verdict (ADR-0007 §4.4, core-gate.md §4.4).
type HookVerdictRecord struct {
	TenantID        string               `json:"tenant_id"`
	RepoID          string               `json:"repo_id"`
	VerdictID       string               `json:"verdict_id"`
	Operation       string               `json:"operation"`
	Decision        string               `json:"decision"`
	Updates         []VerdictRefUpdate   `json:"updates,omitempty"`
	ActorID         string               `json:"actor_id,omitempty"`
	ActorKind       string               `json:"actor_kind,omitempty"`
	RuleOutcomes    []VerdictRuleOutcome `json:"rule_outcomes,omitempty"`
	BundleSHA256    []string             `json:"bundle_sha256,omitempty"`
	PushOptions     []string             `json:"push_options,omitempty"`
	DecisionID      string               `json:"decision_id,omitempty"`
	CoalescedCount  uint32               `json:"coalesced_count,omitempty"`
	ProtectedRef    bool                 `json:"protected_ref,omitempty"`
	DeferredRuleIDs []string             `json:"deferred_rule_ids,omitempty"`
	OccurredAt      time.Time            `json:"occurred_at,omitempty"`
}

// PutHookVerdictInput specifies a standalone sharded HV# PutItem write (used for rejections).
type PutHookVerdictInput struct {
	Repo        tenant.RepoKey
	RefShards   int
	TraceParent string
	Verdict     HookVerdictRecord
}

// NormalizeHookVerdict fills defaults and validates a HookVerdictRecord before persistence.
func NormalizeHookVerdict(repo tenant.RepoKey, rec HookVerdictRecord, defaultVerdictID, defaultDecision, defaultDecisionID string, now time.Time) (HookVerdictRecord, error) {
	if err := repo.Validate(); err != nil {
		return HookVerdictRecord{}, err
	}
	if rec.TenantID == "" {
		rec.TenantID = string(repo.TenantID)
	} else if rec.TenantID != string(repo.TenantID) {
		return HookVerdictRecord{}, fmt.Errorf("%w: verdict tenant_id %q does not match repo tenant %q", ErrInvalidInput, rec.TenantID, repo.TenantID)
	}
	if rec.RepoID == "" {
		rec.RepoID = string(repo.RepoID)
	} else if rec.RepoID != string(repo.RepoID) {
		return HookVerdictRecord{}, fmt.Errorf("%w: verdict repo_id %q does not match repo %q", ErrInvalidInput, rec.RepoID, repo.RepoID)
	}
	if strings.TrimSpace(rec.VerdictID) == "" {
		rec.VerdictID = strings.TrimSpace(defaultVerdictID)
	}
	if strings.TrimSpace(rec.VerdictID) == "" {
		return HookVerdictRecord{}, fmt.Errorf("%w: empty verdict_id", ErrInvalidInput)
	}
	if strings.TrimSpace(rec.Decision) == "" {
		rec.Decision = defaultDecision
	}
	if rec.Decision != VerdictDecisionAllow && rec.Decision != VerdictDecisionReject {
		return HookVerdictRecord{}, fmt.Errorf("%w: invalid verdict decision %q", ErrInvalidInput, rec.Decision)
	}
	if strings.TrimSpace(rec.Operation) == "" {
		return HookVerdictRecord{}, fmt.Errorf("%w: empty verdict operation", ErrInvalidInput)
	}
	if rec.DecisionID == "" && defaultDecisionID != "" {
		rec.DecisionID = defaultDecisionID
	}
	if rec.OccurredAt.IsZero() && !now.IsZero() {
		rec.OccurredAt = now.UTC()
	}
	return rec, nil
}

// MarshalHookVerdictItem encodes a sharded HV# DynamoDB item.
func MarshalHookVerdictItem(
	repo tenant.RepoKey,
	rec HookVerdictRecord,
	shards int,
	traceParent string,
	now time.Time,
) (map[string]types.AttributeValue, error) {
	key, err := HookVerdictKey(repo, rec.VerdictID, shards)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("ddb: marshal hook verdict: %w", err)
	}

	nowUTC := now.UTC()
	if nowUTC.IsZero() {
		nowUTC = time.Now().UTC()
	}
	item := map[string]types.AttributeValue{
		AttrPK:         attrS(key.PK),
		AttrSK:         attrS(key.SK),
		"tenant_id":    attrS(string(repo.TenantID)),
		"repo_id":      attrS(string(repo.RepoID)),
		"verdict_id":   attrS(rec.VerdictID),
		"operation":    attrS(rec.Operation),
		"decision":     attrS(rec.Decision),
		"verdict_json": attrS(string(payload)),
		"ttl":          attrNInt64(nowUTC.Add(HookVerdictTTL).Unix()),
		"updated_at":   attrS(nowUTC.Format(time.RFC3339Nano)),
	}
	if traceParent != "" {
		item["traceparent"] = attrS(traceParent)
	}
	if rec.DecisionID != "" {
		item["decision_id"] = attrS(rec.DecisionID)
	}
	return item, nil
}

// EstimateItemBytes returns a conservative DynamoDB item size estimate in bytes
// (sum of UTF-8 attribute names and encoded attribute values) used to keep
// RH#s items with embedded verdict_summary strictly under MaxEmbeddedRefHistoryBytes (1 KB).
func EstimateItemBytes(item map[string]types.AttributeValue) int {
	total := 0
	for k, av := range item {
		total += len(k)
		switch v := av.(type) {
		case *types.AttributeValueMemberS:
			total += len(v.Value)
		case *types.AttributeValueMemberB:
			total += len(v.Value)
		case *types.AttributeValueMemberN:
			total += len(v.Value)
		case *types.AttributeValueMemberBOOL:
			total++
		case *types.AttributeValueMemberNULL:
			total++
		}
	}
	return total
}

// PutHookVerdict writes a standalone sharded HV# item (single PutItem) for a
// rejected ref-write operation (ADR-0007 §4.4).
func (r *Repository) PutHookVerdict(ctx context.Context, in PutHookVerdictInput) (string, error) {
	shards := in.RefShards
	if shards == 0 {
		shards = MinRefShards
	}
	if err := ValidateRefShards(shards); err != nil {
		return "", err
	}
	now := r.clock.Now().UTC()
	verdictID := strings.TrimSpace(in.Verdict.VerdictID)
	if verdictID == "" {
		var err error
		verdictID, err = r.ulidGen(now)
		if err != nil {
			return "", err
		}
	}
	rec, err := NormalizeHookVerdict(in.Repo, in.Verdict, verdictID, VerdictDecisionReject, "", now)
	if err != nil {
		return "", err
	}
	item, err := MarshalHookVerdictItem(in.Repo, rec, shards, in.TraceParent, now)
	if err != nil {
		return "", err
	}
	if _, err := r.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(r.tableName),
		Item:      item,
	}); err != nil {
		return "", err
	}
	return rec.VerdictID, nil
}
