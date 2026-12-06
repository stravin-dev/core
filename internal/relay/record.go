// Package relay implements Stravin Core's transactional DynamoDB Streams to
// NATS JetStream outbox relay (stravin-relay). It emits Standard Async Event
// Envelopes to STRAVIN_CORE with deterministic Nats-Msg-Id deduplication and
// W3C traceparent propagation, with zero Wasm execution and zero outbound HTTP
// webhook calls.
package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	streamtypes "github.com/aws/aws-sdk-go-v2/service/dynamodbstreams/types"

	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

// ErrMalformedRecord is returned when a matching DynamoDB Streams record fails validation.
var ErrMalformedRecord = errors.New("relay: malformed stream record")

// EventKind identifies the Stravin Core domain event parsed from a DynamoDB Streams record.
type EventKind string

const (
	EventKindRefUpdated  EventKind = "ref.updated"
	EventKindRepoCreated EventKind = "repo.created"
	EventKindRepoDeleted EventKind = "repo.deleted"
	EventKindHookVerdict EventKind = "hook.verdict"
)

// OutboxEvent is a normalized domain event decoded from a DynamoDB Streams record.
type OutboxEvent struct {
	Kind           EventKind
	SequenceNumber string
	Repo           tenant.RepoKey
	ULID           string
	TraceParent    string
	OccurredAt     time.Time

	// Ref-updated fields (RH# items).
	RefName      string
	OID          string
	PrevOID      string
	PackID       string
	Epoch        uint64
	OriginRegion string
	DecisionID   string

	// Hook-verdict payload (embedded RH#s verdict_summary or sharded HV# item).
	Verdict *ddb.HookVerdictRecord

	// Repository lifecycle fields (META items).
	HomeRegion     string
	FailoverEpoch  uint64
	RefShards      int
	ManifestShards int
	WriteState     string
	DefaultBranch  string
	ObjectFormat   string
}

// ParseStreamRecord decodes a DynamoDB Streams record into its primary OutboxEvent.
// Use ParseStreamRecords to also receive embedded hook.verdict events attached to RH#s items.
func ParseStreamRecord(rec streamtypes.Record) (OutboxEvent, bool, error) {
	events, err := ParseStreamRecords(rec)
	if err != nil || len(events) == 0 {
		return OutboxEvent{}, false, err
	}
	return events[0], true, nil
}

// ParseStreamRecords decodes a DynamoDB Streams record into zero, one, or two
// OutboxEvents: ref.updated (RH# INSERT, plus optional embedded hook.verdict
// from verdict_summary), hook.verdict (HV# INSERT), repo.created (META INSERT),
// or repo.deleted (META REMOVE or META tombstone MODIFY).
func ParseStreamRecords(rec streamtypes.Record) ([]OutboxEvent, error) {
	if rec.Dynamodb == nil {
		return nil, nil
	}

	switch rec.EventName {
	case streamtypes.OperationTypeInsert:
		if len(rec.Dynamodb.NewImage) == 0 {
			return nil, nil
		}
		pk := streamAttrString(rec.Dynamodb.NewImage, ddb.AttrPK)
		sk := streamAttrString(rec.Dynamodb.NewImage, ddb.AttrSK)
		if strings.Contains(pk, "#RH#") && strings.HasPrefix(sk, "REF#") {
			return parseRefHistoryInsertRecords(rec, pk, sk)
		}
		if strings.Contains(pk, "#HV#") && strings.HasPrefix(sk, "HV#") {
			ev, err := parseHookVerdictInsert(rec, pk, sk)
			if err != nil {
				return nil, err
			}
			return []OutboxEvent{ev}, nil
		}
		if sk == "META" && isRepoMetaPK(pk) {
			ev, ok, err := parseRepoMetaEvent(rec, EventKindRepoCreated, rec.Dynamodb.NewImage, pk)
			if err != nil || !ok {
				return nil, err
			}
			return []OutboxEvent{ev}, nil
		}
		return nil, nil

	case streamtypes.OperationTypeRemove:
		img := rec.Dynamodb.OldImage
		pk := firstNonEmpty(streamAttrString(img, ddb.AttrPK), streamAttrString(rec.Dynamodb.Keys, ddb.AttrPK))
		sk := firstNonEmpty(streamAttrString(img, ddb.AttrSK), streamAttrString(rec.Dynamodb.Keys, ddb.AttrSK))
		if sk == "META" && isRepoMetaPK(pk) {
			ev, ok, err := parseRepoMetaEvent(rec, EventKindRepoDeleted, img, pk)
			if err != nil || !ok {
				return nil, err
			}
			return []OutboxEvent{ev}, nil
		}
		return nil, nil

	case streamtypes.OperationTypeModify:
		if len(rec.Dynamodb.NewImage) == 0 {
			return nil, nil
		}
		pk := streamAttrString(rec.Dynamodb.NewImage, ddb.AttrPK)
		sk := streamAttrString(rec.Dynamodb.NewImage, ddb.AttrSK)
		if sk == "META" && isRepoMetaPK(pk) {
			wasDeleted := streamAttrBool(rec.Dynamodb.OldImage, "deleted")
			isDeleted := streamAttrBool(rec.Dynamodb.NewImage, "deleted")
			if isDeleted && !wasDeleted {
				ev, ok, err := parseRepoMetaEvent(rec, EventKindRepoDeleted, rec.Dynamodb.NewImage, pk)
				if err != nil || !ok {
					return nil, err
				}
				return []OutboxEvent{ev}, nil
			}
		}
		return nil, nil

	default:
		return nil, nil
	}
}

func parseRefHistoryInsertRecords(rec streamtypes.Record, pk, sk string) ([]OutboxEvent, error) {
	ev, ok, err := parseRefHistoryInsert(rec, pk, sk)
	if err != nil || !ok {
		return nil, err
	}
	events := []OutboxEvent{ev}
	if rawSummary := streamAttrString(rec.Dynamodb.NewImage, "verdict_summary"); rawSummary != "" {
		verdictEv, err := parseEmbeddedVerdictSummary(ev, rawSummary)
		if err != nil {
			return nil, err
		}
		events = append(events, verdictEv)
	}
	return events, nil
}

func parseEmbeddedVerdictSummary(refEv OutboxEvent, rawSummary string) (OutboxEvent, error) {
	var verdict ddb.HookVerdictRecord
	if err := json.Unmarshal([]byte(rawSummary), &verdict); err != nil {
		return OutboxEvent{}, fmt.Errorf("%w: invalid verdict_summary json: %w", ErrMalformedRecord, err)
	}
	if verdict.TenantID == "" {
		verdict.TenantID = string(refEv.Repo.TenantID)
	}
	if verdict.RepoID == "" {
		verdict.RepoID = string(refEv.Repo.RepoID)
	}
	if verdict.TenantID != string(refEv.Repo.TenantID) || verdict.RepoID != string(refEv.Repo.RepoID) {
		return OutboxEvent{}, fmt.Errorf("%w: verdict_summary tenant/repo mismatch", ErrMalformedRecord)
	}
	if strings.TrimSpace(verdict.VerdictID) == "" {
		verdict.VerdictID = refEv.ULID
	}
	if strings.TrimSpace(verdict.VerdictID) == "" {
		return OutboxEvent{}, fmt.Errorf("%w: verdict_summary missing verdict_id", ErrMalformedRecord)
	}
	if verdict.DecisionID == "" && refEv.DecisionID != "" {
		verdict.DecisionID = refEv.DecisionID
	}
	occurredAt := verdict.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = refEv.OccurredAt
	}
	return OutboxEvent{
		Kind:           EventKindHookVerdict,
		SequenceNumber: refEv.SequenceNumber,
		Repo:           refEv.Repo,
		ULID:           verdict.VerdictID,
		TraceParent:    refEv.TraceParent,
		OccurredAt:     occurredAt,
		DecisionID:     verdict.DecisionID,
		Verdict:        &verdict,
	}, nil
}

func parseHookVerdictInsert(rec streamtypes.Record, pk, sk string) (OutboxEvent, error) {
	img := rec.Dynamodb.NewImage

	tenantID := streamAttrString(img, "tenant_id")
	repoID := streamAttrString(img, "repo_id")
	if tenantID == "" || repoID == "" {
		parsedTenant, parsedRepo, err := parseRepoFromShardedPK(pk, "#HV#")
		if err != nil {
			return OutboxEvent{}, err
		}
		if tenantID == "" {
			tenantID = parsedTenant
		}
		if repoID == "" {
			repoID = parsedRepo
		}
	}

	repoKey := tenant.RepoKey{
		TenantID: tenant.TenantID(tenantID),
		RepoID:   tenant.RepoID(repoID),
	}
	if err := repoKey.Validate(); err != nil {
		return OutboxEvent{}, fmt.Errorf("%w: %w", ErrMalformedRecord, err)
	}

	rawJSON := streamAttrString(img, "verdict_json")
	if rawJSON == "" {
		return OutboxEvent{}, fmt.Errorf("%w: HV# item missing verdict_json", ErrMalformedRecord)
	}
	var verdict ddb.HookVerdictRecord
	if err := json.Unmarshal([]byte(rawJSON), &verdict); err != nil {
		return OutboxEvent{}, fmt.Errorf("%w: invalid HV# verdict_json: %w", ErrMalformedRecord, err)
	}
	if verdict.TenantID == "" {
		verdict.TenantID = tenantID
	}
	if verdict.RepoID == "" {
		verdict.RepoID = repoID
	}
	if verdict.TenantID != tenantID || verdict.RepoID != repoID {
		return OutboxEvent{}, fmt.Errorf("%w: HV# verdict_json tenant/repo mismatch", ErrMalformedRecord)
	}
	if strings.TrimSpace(verdict.VerdictID) == "" {
		verdict.VerdictID = firstNonEmpty(streamAttrString(img, "verdict_id"), strings.TrimPrefix(sk, "HV#"))
	}
	if strings.TrimSpace(verdict.VerdictID) == "" {
		return OutboxEvent{}, fmt.Errorf("%w: HV# item missing verdict_id", ErrMalformedRecord)
	}

	occurredAt := verdict.OccurredAt
	if occurredAt.IsZero() {
		if raw := streamAttrString(img, "updated_at"); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return OutboxEvent{}, fmt.Errorf("%w: invalid updated_at %q: %w", ErrMalformedRecord, raw, err)
			}
			occurredAt = parsed
		}
	}

	return OutboxEvent{
		Kind:           EventKindHookVerdict,
		SequenceNumber: aws.ToString(rec.Dynamodb.SequenceNumber),
		Repo:           repoKey,
		ULID:           verdict.VerdictID,
		TraceParent:    streamAttrString(img, "traceparent"),
		OccurredAt:     occurredAt,
		DecisionID:     firstNonEmpty(verdict.DecisionID, streamAttrString(img, "decision_id")),
		Verdict:        &verdict,
	}, nil
}

func parseRefHistoryInsert(rec streamtypes.Record, pk, sk string) (OutboxEvent, bool, error) {
	img := rec.Dynamodb.NewImage

	tenantID := streamAttrString(img, "tenant_id")
	repoID := streamAttrString(img, "repo_id")
	if tenantID == "" || repoID == "" {
		parsedTenant, parsedRepo, err := parseRepoFromRefHistoryPK(pk)
		if err != nil {
			return OutboxEvent{}, false, err
		}
		if tenantID == "" {
			tenantID = parsedTenant
		}
		if repoID == "" {
			repoID = parsedRepo
		}
	}

	repoKey := tenant.RepoKey{
		TenantID: tenant.TenantID(tenantID),
		RepoID:   tenant.RepoID(repoID),
	}
	if err := repoKey.Validate(); err != nil {
		return OutboxEvent{}, false, fmt.Errorf("%w: %w", ErrMalformedRecord, err)
	}

	refName := streamAttrString(img, "ref_name")
	ulid := streamAttrString(img, "ulid")
	if refName == "" || ulid == "" {
		skBody := strings.TrimPrefix(sk, "REF#")
		if idx := strings.LastIndex(skBody, "#"); idx > 0 {
			if refName == "" {
				refName = skBody[:idx]
			}
			if ulid == "" {
				ulid = skBody[idx+1:]
			}
		} else if refName == "" {
			refName = skBody
		}
	}
	if strings.TrimSpace(refName) == "" {
		return OutboxEvent{}, false, fmt.Errorf("%w: missing ref_name", ErrMalformedRecord)
	}

	var occurredAt time.Time
	if raw := streamAttrString(img, "updated_at"); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return OutboxEvent{}, false, fmt.Errorf("%w: invalid updated_at %q: %w", ErrMalformedRecord, raw, err)
		}
		occurredAt = parsed
	}

	var epoch uint64
	if raw := streamAttrNumber(img, "epoch"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return OutboxEvent{}, false, fmt.Errorf("%w: invalid epoch %q: %w", ErrMalformedRecord, raw, err)
		}
		epoch = parsed
	}

	return OutboxEvent{
		Kind:           EventKindRefUpdated,
		SequenceNumber: aws.ToString(rec.Dynamodb.SequenceNumber),
		Repo:           repoKey,
		RefName:        refName,
		ULID:           ulid,
		OID:            streamAttrString(img, "oid"),
		PrevOID:        streamAttrString(img, "prev_oid"),
		PackID:         streamAttrString(img, "pack_id"),
		TraceParent:    streamAttrString(img, "traceparent"),
		OccurredAt:     occurredAt,
		Epoch:          epoch,
		OriginRegion:   streamAttrString(img, "origin_region"),
		DecisionID:     streamAttrString(img, "decision_id"),
	}, true, nil
}

func parseRepoMetaEvent(
	rec streamtypes.Record,
	kind EventKind,
	img map[string]streamtypes.AttributeValue,
	pk string,
) (OutboxEvent, bool, error) {
	tenantID := streamAttrString(img, "tenant_id")
	repoID := streamAttrString(img, "repo_id")
	if tenantID == "" || repoID == "" {
		parsedTenant, parsedRepo, err := parseRepoFromMetaPK(pk)
		if err != nil {
			return OutboxEvent{}, false, err
		}
		if tenantID == "" {
			tenantID = parsedTenant
		}
		if repoID == "" {
			repoID = parsedRepo
		}
	}

	repoKey := tenant.RepoKey{
		TenantID: tenant.TenantID(tenantID),
		RepoID:   tenant.RepoID(repoID),
	}
	if err := repoKey.Validate(); err != nil {
		return OutboxEvent{}, false, fmt.Errorf("%w: %w", ErrMalformedRecord, err)
	}

	var failoverEpoch uint64
	if raw := streamAttrNumber(img, "failover_epoch"); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return OutboxEvent{}, false, fmt.Errorf("%w: invalid failover_epoch %q: %w", ErrMalformedRecord, raw, err)
		}
		failoverEpoch = parsed
	}

	var refShards int
	if raw := streamAttrNumber(img, "ref_shards"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return OutboxEvent{}, false, fmt.Errorf("%w: invalid ref_shards %q: %w", ErrMalformedRecord, raw, err)
		}
		refShards = parsed
	}

	var manifestShards int
	if raw := streamAttrNumber(img, "manifest_shards"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil {
			return OutboxEvent{}, false, fmt.Errorf("%w: invalid manifest_shards %q: %w", ErrMalformedRecord, raw, err)
		}
		manifestShards = parsed
	}

	var occurredAt time.Time
	for _, tsKey := range []string{"deleted_at", "updated_at", "created_at"} {
		if raw := streamAttrString(img, tsKey); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return OutboxEvent{}, false, fmt.Errorf("%w: invalid %s %q: %w", ErrMalformedRecord, tsKey, raw, err)
			}
			occurredAt = parsed
			break
		}
	}

	objFormat := string(ddb.NormalizeObjectFormat(ddb.ObjectFormat(streamAttrString(img, "object_format"))))

	return OutboxEvent{
		Kind:           kind,
		SequenceNumber: aws.ToString(rec.Dynamodb.SequenceNumber),
		Repo:           repoKey,
		ULID:           streamAttrString(img, "ulid"),
		TraceParent:    streamAttrString(img, "traceparent"),
		OccurredAt:     occurredAt,
		HomeRegion:     streamAttrString(img, "home_region"),
		FailoverEpoch:  failoverEpoch,
		RefShards:      refShards,
		ManifestShards: manifestShards,
		WriteState:     streamAttrString(img, "write_state"),
		DefaultBranch:  streamAttrString(img, "default_branch"),
		ObjectFormat:   objFormat,
	}, true, nil
}

func isRepoMetaPK(pk string) bool {
	if !strings.HasPrefix(pk, "T#") {
		return false
	}
	rest := strings.TrimPrefix(pk, "T#")
	tID, rID, ok := strings.Cut(rest, "#REPO#")
	if !ok || tID == "" || rID == "" {
		return false
	}
	// Exclude sharded/sub-entity keys like #RH#, #RS#, #MS#, #LEASE, #DLQ.
	return !strings.Contains(rID, "#")
}

func parseRepoFromMetaPK(pk string) (string, string, error) {
	if !strings.HasPrefix(pk, "T#") {
		return "", "", fmt.Errorf("%w: META PK %q does not start with T#", ErrMalformedRecord, pk)
	}
	rest := strings.TrimPrefix(pk, "T#")
	tenantID, repoID, ok := strings.Cut(rest, "#REPO#")
	if !ok || tenantID == "" || repoID == "" || strings.Contains(repoID, "#") {
		return "", "", fmt.Errorf("%w: invalid META PK %q", ErrMalformedRecord, pk)
	}
	return tenantID, repoID, nil
}

func parseRepoFromRefHistoryPK(pk string) (string, string, error) {
	return parseRepoFromShardedPK(pk, "#RH#")
}

func parseRepoFromShardedPK(pk, segment string) (string, string, error) {
	idx := strings.Index(pk, segment)
	if idx <= 0 {
		return "", "", fmt.Errorf("%w: missing %s segment in PK %q", ErrMalformedRecord, segment, pk)
	}
	prefix := pk[:idx]
	if !strings.HasPrefix(prefix, "T#") {
		return "", "", fmt.Errorf("%w: PK %q does not start with T#", ErrMalformedRecord, pk)
	}
	rest := strings.TrimPrefix(prefix, "T#")
	tenantID, repoID, ok := strings.Cut(rest, "#REPO#")
	if !ok || tenantID == "" || repoID == "" {
		return "", "", fmt.Errorf("%w: invalid tenant/repo prefix in PK %q", ErrMalformedRecord, pk)
	}
	return tenantID, repoID, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func streamAttrString(img map[string]streamtypes.AttributeValue, key string) string {
	av, ok := img[key]
	if !ok {
		return ""
	}
	s, ok := av.(*streamtypes.AttributeValueMemberS)
	if !ok {
		return ""
	}
	return s.Value
}

func streamAttrNumber(img map[string]streamtypes.AttributeValue, key string) string {
	av, ok := img[key]
	if !ok {
		return ""
	}
	n, ok := av.(*streamtypes.AttributeValueMemberN)
	if !ok {
		return ""
	}
	return n.Value
}

func streamAttrBool(img map[string]streamtypes.AttributeValue, key string) bool {
	av, ok := img[key]
	if !ok {
		return false
	}
	b, ok := av.(*streamtypes.AttributeValueMemberBOOL)
	if !ok {
		return false
	}
	return b.Value
}
