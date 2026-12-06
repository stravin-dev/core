package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	streamtypes "github.com/aws/aws-sdk-go-v2/service/dynamodbstreams/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/relay"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

func incomingCtxWithActor(tenantID, repoID, actorID string) context.Context {
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, tenantID,
		rpc.HeaderRepoID, repoID,
		rpc.HeaderActorID, actorID,
	))
}

// inMemoryRulesetStores implements ruleset.PointerStore and ruleset.DocumentStore for Phase 0 exit tests.
type inMemoryRulesetStores struct {
	pointers map[ruleset.ScopeKey]ruleset.PolicyPointer
	docs     map[string][]byte
}

func newInMemoryRulesetStores() *inMemoryRulesetStores {
	return &inMemoryRulesetStores{
		pointers: make(map[ruleset.ScopeKey]ruleset.PolicyPointer),
		docs:     make(map[string][]byte),
	}
}

func (s *inMemoryRulesetStores) putSignedPolicy(t *testing.T, priv ed25519.PrivateKey, kid string, policy ruleset.PolicyData) string {
	t.Helper()
	rawEnv, sha, err := ruleset.SignPolicyEnvelope(policy, "EdDSA", kid, func(signingInput []byte) ([]byte, error) {
		return ed25519.Sign(priv, signingInput), nil
	})
	if err != nil {
		t.Fatalf("SignPolicyEnvelope: %v", err)
	}
	sc := ruleset.ScopeKey{
		TenantID:  policy.TenantID,
		ScopeType: policy.ScopeType,
		ScopeID:   policy.ScopeID,
	}
	s.pointers[sc] = ruleset.PolicyPointer{
		Scope:        sc,
		BundleSHA256: sha,
		S3Key:        "rulesets/" + sha + ".json",
	}
	s.docs[sha] = rawEnv
	return sha
}

func (s *inMemoryRulesetStores) GetRulesetPolicy(_ context.Context, scope ruleset.ScopeKey) (ruleset.PolicyPointer, error) {
	ptr, ok := s.pointers[scope]
	if !ok {
		return ruleset.PolicyPointer{}, ruleset.ErrPointerNotFound
	}
	return ptr, nil
}

func (s *inMemoryRulesetStores) BatchGetRulesetPolicies(_ context.Context, scopes []ruleset.ScopeKey) (map[ruleset.ScopeKey]ruleset.PolicyPointer, error) {
	out := make(map[ruleset.ScopeKey]ruleset.PolicyPointer, len(scopes))
	for _, sc := range scopes {
		if ptr, ok := s.pointers[sc]; ok {
			out[sc] = ptr
		}
	}
	return out, nil
}

type inMemoryDocStore struct{ s *inMemoryRulesetStores }

func (d inMemoryDocStore) GetRulesetPolicy(_ context.Context, bundleSHA256 string) ([]byte, error) {
	raw, ok := d.s.docs[bundleSHA256]
	if !ok {
		return nil, ruleset.ErrPolicyLoadFailed
	}
	return raw, nil
}

// ddbItemToStreamImage converts DynamoDB Put item attributes to DynamoDB Streams NewImage attributes.
func ddbItemToStreamImage(item map[string]ddbtypes.AttributeValue) map[string]streamtypes.AttributeValue {
	out := make(map[string]streamtypes.AttributeValue, len(item))
	for k, av := range item {
		switch v := av.(type) {
		case *ddbtypes.AttributeValueMemberS:
			out[k] = &streamtypes.AttributeValueMemberS{Value: v.Value}
		case *ddbtypes.AttributeValueMemberN:
			out[k] = &streamtypes.AttributeValueMemberN{Value: v.Value}
		case *ddbtypes.AttributeValueMemberBOOL:
			out[k] = &streamtypes.AttributeValueMemberBOOL{Value: v.Value}
		}
	}
	return out
}

func relayItemThroughDispatcher(t *testing.T, disp *relay.RelayDispatcher, seq string, item map[string]ddbtypes.AttributeValue) {
	t.Helper()
	rec := streamtypes.Record{
		EventName: streamtypes.OperationTypeInsert,
		Dynamodb: &streamtypes.StreamRecord{
			SequenceNumber: aws.String(seq),
			NewImage:       ddbItemToStreamImage(item),
		},
	}
	events, err := relay.ParseStreamRecords(rec)
	if err != nil {
		t.Fatalf("ParseStreamRecords: %v", err)
	}
	for _, ev := range events {
		if err := disp.OnEvent(context.Background(), ev); err != nil {
			t.Fatalf("RelayDispatcher.OnEvent(%s): %v", ev.Kind, err)
		}
	}
}

func TestPhase0Exit_VerdictOutbox_EmbeddedVsSpillAndDecisionIDRelay(t *testing.T) {
	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	oidA := strings.Repeat("1", 40)
	oidB := strings.Repeat("2", 40)

	pub := &recordingDirectPub{}
	disp, err := relay.NewRelayDispatcher(relay.DispatcherConfig{Publisher: pub})
	if err != nil {
		t.Fatalf("NewRelayDispatcher: %v", err)
	}

	// 1. Compact accepted write (< 1 KB): embedded on RH#s (0 extra HV# items), ref.updated carries decision_id.
	compactIn := ddb.CommitPushInput{
		Repo:           rk,
		RefShards:      8,
		ManifestShards: 4,
		Epoch:          lease.Epoch(2),
		OriginRegion:   lease.Region("us-east-1"),
		DecisionID:     "dec_01JE_COMPACT",
		Updates:        []ddb.RefUpdate{{RefName: "refs/heads/main", OldOID: oidA, NewOID: oidB}},
		Verdict: &ddb.HookVerdictRecord{
			VerdictID:    "01JCOMPACT0000000000000001",
			Operation:    wasm.OperationAtomicRefCAS,
			Decision:     ddb.VerdictDecisionAllow,
			ActorID:      ServiceActorGate,
			ActorKind:    "service",
			BundleSHA256: []string{"bundle_sha_compact"},
			ProtectedRef: true,
		},
	}
	items, _, err := ddb.BuildPushTransaction(compactIn, "01JCOMPACT0000000000000001", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction(compact): %v", err)
	}
	hvCount := 0
	for i, it := range items {
		if it.Put == nil {
			continue
		}
		pk := it.Put.Item[ddb.AttrPK].(*ddbtypes.AttributeValueMemberS).Value
		if strings.Contains(pk, "#HV#") {
			hvCount++
		}
		if strings.Contains(pk, "#RH#") {
			relayItemThroughDispatcher(t, disp, fmt.Sprintf("seq-compact-%d", i), it.Put.Item)
		}
	}
	if hvCount != 0 {
		t.Fatalf("compact accepted write produced %d HV# items, want 0", hvCount)
	}
	if len(pub.msgs) != 2 {
		t.Fatalf("compact write relayed %d messages, want 2 (ref.updated + hook.verdict)", len(pub.msgs))
	}

	var refEnv, verdictEnv relay.Envelope
	if err := json.Unmarshal(pub.msgs[0].Payload, &refEnv); err != nil {
		t.Fatalf("unmarshal ref.updated: %v", err)
	}
	refDataBytes, _ := json.Marshal(refEnv.Data)
	var refData relay.RefUpdatedData
	_ = json.Unmarshal(refDataBytes, &refData)
	if refData.DecisionID != "dec_01JE_COMPACT" {
		t.Errorf("ref.updated decision_id = %q, want dec_01JE_COMPACT", refData.DecisionID)
	}

	if pub.msgs[1].Subject != "stravin.core.acme.monorepo.hook.verdict" {
		t.Errorf("hook.verdict subject = %q", pub.msgs[1].Subject)
	}
	if pub.msgs[1].MsgID != "01JCOMPACT0000000000000001" {
		t.Errorf("hook.verdict Nats-Msg-Id = %q", pub.msgs[1].MsgID)
	}
	if err := json.Unmarshal(pub.msgs[1].Payload, &verdictEnv); err != nil {
		t.Fatalf("unmarshal hook.verdict: %v", err)
	}
	if verdictEnv.EventType != relay.EventTypeHookVerdict {
		t.Errorf("event_type = %q, want %q", verdictEnv.EventType, relay.EventTypeHookVerdict)
	}

	// 2. Large accepted write (>= 1 KB): spills to sharded HV# item and relays hook.verdict.
	largeOutcomes := make([]ddb.VerdictRuleOutcome, 0, 18)
	for i := 0; i < 18; i++ {
		largeOutcomes = append(largeOutcomes, ddb.VerdictRuleOutcome{
			RuleID:       fmt.Sprintf("rule_%02d", i),
			Result:       "BYPASSED",
			BypassReason: "emergency hotfix justification with ample detail",
		})
	}
	largeIn := compactIn
	largeIn.Verdict = &ddb.HookVerdictRecord{
		VerdictID:    "01JLARGE000000000000000002",
		Operation:    wasm.OperationReceivePack,
		Decision:     ddb.VerdictDecisionAllow,
		ActorID:      "usr_admin",
		ActorKind:    "human",
		BundleSHA256: []string{"bundle_sha_large"},
		RuleOutcomes: largeOutcomes,
	}
	largeItems, _, err := ddb.BuildPushTransaction(largeIn, "01JLARGE000000000000000002", now, "stravin-core")
	if err != nil {
		t.Fatalf("BuildPushTransaction(large): %v", err)
	}
	pub.msgs = nil
	hvCount = 0
	for i, it := range largeItems {
		if it.Put == nil {
			continue
		}
		pk := it.Put.Item[ddb.AttrPK].(*ddbtypes.AttributeValueMemberS).Value
		if strings.Contains(pk, "#HV#") {
			hvCount++
			relayItemThroughDispatcher(t, disp, fmt.Sprintf("seq-large-hv-%d", i), it.Put.Item)
		}
		if strings.Contains(pk, "#RH#") {
			relayItemThroughDispatcher(t, disp, fmt.Sprintf("seq-large-rh-%d", i), it.Put.Item)
		}
	}
	if hvCount != 1 {
		t.Fatalf("large accepted write produced %d HV# items, want 1", hvCount)
	}
	if len(pub.msgs) != 2 {
		t.Fatalf("large write relayed %d messages, want 2 (ref.updated + spilled hook.verdict)", len(pub.msgs))
	}
}

func TestPhase0Exit_DenyAllRejectsAllRefWritePathsAndEmitsHookVerdict(t *testing.T) {
	priv, keySet := newEd25519KeySet(t, "policy-kid-1")
	defer keySet.Close()

	verifier, err := ruleset.NewEnvelopeVerifier(keySet, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	base := setupMergeRefsFixture(t)
	tid := string(base.repoKey.TenantID)
	rid := string(base.repoKey.RepoID)

	stores := newInMemoryRulesetStores()
	bundleSHA := stores.putSignedPolicy(t, priv, "policy-kid-1", ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      tid,
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       rid,
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-deny-all",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorAll}},
				Rules: []ruleset.Rule{
					{RuleID: "r-no-create", Type: ruleset.RuleCreation, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-no-update", Type: ruleset.RuleUpdate, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-no-delete", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
		},
	})

	policyCache, err := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:  stores,
		Documents: inMemoryDocStore{s: stores},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	eval, err := ruleset.NewEvaluator(ruleset.EvaluatorConfig{Cache: policyCache})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	composite := NewCompositeHookEvaluator(eval, nil, nil)

	verdictStore := &recordingVerdictStore{}
	outbox := NewVerdictOutbox(VerdictOutboxConfig{Store: verdictStore})

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	packFetcher, ok := base.mat.packs.(*fakePackFetcher)
	if !ok {
		t.Fatalf("expected *fakePackFetcher, got %T", base.mat.packs)
	}
	packPutter := &fakeInitPackStore{fetcher: packFetcher}
	committer := &fakeMergeCommitter{metaStore: base.metaStore}
	gitDataExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 10 * time.Second})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    base.metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitDataExec,
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	defer mat.Close()

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:  mat,
		GitDataExec:   gitDataExec,
		Cache:         nvmeCache,
		Packs:         packPutter,
		Committer:     committer,
		HookEngine:    composite,
		VerdictOutbox: outbox,
		Region:        "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}
	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:  mat,
		Committer:     committer,
		HookEngine:    composite,
		VerdictOutbox: outbox,
		Region:        "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}

	leaseStore := &contractLeaseStore{
		lease: ddb.RegionalWriteLease{
			Region:    "us-east-1",
			Epoch:     1,
			Mode:      lease.ModeActive,
			HolderID:  "ctrl-test",
			ExpiresAt: time.Now().UTC().Add(time.Minute),
		},
	}
	refresher, err := NewLeaseRefresher(LeaseRefresherConfig{
		Store:    leaseStore,
		Region:   "us-east-1",
		Interval: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewLeaseRefresher: %v", err)
	}
	if err := refresher.RefreshOnce(context.Background()); err != nil {
		t.Fatalf("refresher.RefreshOnce: %v", err)
	}

	recvHandler, err := NewReceivePackHandler(ReceivePackConfig{
		Materializer:   mat,
		Cache:          nvmeCache,
		Packs:          packPutter,
		Committer:      committer,
		LeaseRefresher: refresher,
		HookEngine:     composite,
		VerdictOutbox:  outbox,
		Region:         "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewReceivePackHandler: %v", err)
	}

	userCtx := incomingCtxWithActor(tid, rid, "usr_dev")

	// 1. MergeRefs rejected
	if _, err := gitDataSrv.MergeRefs(userCtx, &rpc.MergeRefsRequest{
		TenantID: tid, RepoID: rid, BaseRef: "refs/heads/main", HeadRef: "refs/heads/feat-clean", Strategy: "merge",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("MergeRefs err = %v, want FailedPrecondition", err)
	}

	// 2. DeleteRef rejected
	if _, err := gitDataSrv.DeleteRef(userCtx, &rpc.DeleteRefRequest{
		TenantID: tid, RepoID: rid, RefName: "refs/heads/feat-clean",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteRef err = %v, want FailedPrecondition", err)
	}

	// 3. CreateCommitAndUpdateRef (web commit) rejected
	if _, err := gitDataSrv.CreateCommitAndUpdateRef(userCtx, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       tid,
		RepoID:         rid,
		RefName:        "refs/heads/main",
		ExpectedOldOID: base.baseOID,
		AuthorName:     "Dev",
		AuthorEmail:    "dev@acme.io",
		CommitMessage:  "web edit",
		Files:          []rpc.CommitFileChange{{Path: "README.md", Content: []byte("hello\n")}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateCommitAndUpdateRef err = %v, want FailedPrecondition", err)
	}

	// 4. AtomicRefCAS rejected
	if _, err := gateOpsSrv.AtomicRefCAS(userCtx, &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: base.baseOID, NewOID: base.cleanHeadOID}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("AtomicRefCAS err = %v, want FailedPrecondition", err)
	}

	// 5. git-receive-pack rejected
	var reqBuf bytes.Buffer
	reqBuf.Write(EncodePktLine([]byte(base.cleanHeadOID + " " + ddb.ZeroOID + " refs/heads/feat-clean\x00report-status\n")))
	reqBuf.Write(FlushPkt)
	recvStream := &memGitWireStream{
		ctx:        metadata.NewIncomingContext(context.Background(), metadata.Pairs(HeaderStatelessRPC, "true")),
		recvFrames: []*rpc.Frame{{Data: reqBuf.Bytes(), EOF: true}},
	}
	if err := recvHandler.HandleReceivePack(recvStream.ctx, rpc.RequestMeta{
		TenantID:  base.repoKey.TenantID,
		RepoID:    base.repoKey.RepoID,
		Operation: rpc.OpReceivePack,
		ActorID:   "usr_dev",
	}, recvStream); err != nil {
		t.Fatalf("HandleReceivePack unexpected transport err: %v", err)
	}

	// Relay every recorded HV# rejection through stravin-relay and verify 1 hook.verdict per rejection.
	recorded := verdictStore.all()
	if len(recorded) != 5 {
		t.Fatalf("recorded rejection HV# count = %d, want 5", len(recorded))
	}
	pub := &recordingDirectPub{}
	disp, _ := relay.NewRelayDispatcher(relay.DispatcherConfig{Publisher: pub})
	wantOps := []string{
		wasm.OperationMergeRefs,
		wasm.OperationDeleteRef,
		wasm.OperationWebCommit,
		wasm.OperationAtomicRefCAS,
		wasm.OperationReceivePack,
	}
	for i, in := range recorded {
		in.Verdict.VerdictID = fmt.Sprintf("01JDENYALL000000000000000%d", i+1)
		hvItem, err := ddb.MarshalHookVerdictItem(in.Repo, in.Verdict, in.RefShards, in.TraceParent, time.Now().UTC())
		if err != nil {
			t.Fatalf("MarshalHookVerdictItem[%d]: %v", i, err)
		}
		relayItemThroughDispatcher(t, disp, fmt.Sprintf("seq-deny-%d", i), hvItem)
	}
	if len(pub.msgs) != 5 {
		t.Fatalf("relayed hook.verdict count = %d, want 5", len(pub.msgs))
	}
	for i, msg := range pub.msgs {
		var env relay.Envelope
		_ = json.Unmarshal(msg.Payload, &env)
		rawData, _ := json.Marshal(env.Data)
		var v ddb.HookVerdictRecord
		_ = json.Unmarshal(rawData, &v)
		if v.Operation != wantOps[i] || v.Decision != ddb.VerdictDecisionReject {
			t.Errorf("msg[%d] = (op=%q, decision=%q), want (%q, REJECT)", i, v.Operation, v.Decision, wantOps[i])
		}
		if len(v.BundleSHA256) != 1 || v.BundleSHA256[0] != bundleSHA {
			t.Errorf("msg[%d] bundle_sha256 = %v, want [%s]", i, v.BundleSHA256, bundleSHA)
		}
	}
}

func TestPhase0Exit_ProtectedAtomicRefCAS_MergeTokensAll4MethodsAndReplay(t *testing.T) {
	policyPriv, policyKeySet := newEd25519KeySet(t, "policy-k1")
	defer policyKeySet.Close()
	gatePriv, gateKeySet := newEd25519KeySet(t, "gate-k1")
	defer gateKeySet.Close()

	policyVerifier, _ := ruleset.NewEnvelopeVerifier(policyKeySet, nil)
	stores := newInMemoryRulesetStores()
	stores.putSignedPolicy(t, policyPriv, "policy-k1", ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "monorepo",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-main-pr",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/main"}},
				Rules: []ruleset.Rule{
					{RuleID: "r-pr-approvals", Type: ruleset.RulePullRequestApprovals, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
		},
	})
	policyCache, _ := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:  stores,
		Documents: inMemoryDocStore{s: stores},
		Verifier:  policyVerifier,
	})
	eval, _ := ruleset.NewEvaluator(ruleset.EvaluatorConfig{Cache: policyCache})
	composite := NewCompositeHookEvaluator(eval, nil, nil)
	protectedRefs := NewPolicyCacheProtectedRefChecker(policyCache)

	now := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)
	mergeVerifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: gateKeySet,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewJWKSGateMergeTokenVerifier: %v", err)
	}

	rk, _ := tenant.NewRepoKey("acme", "monorepo")
	oid0 := strings.Repeat("0", 39) + "1"
	metaStore := newFakeMetadataStore()
	metaStore.metas[rk] = ddb.RepoMeta{
		Repo:           rk,
		HomeRegion:     "us-east-1",
		WriteState:     lease.ModeActive,
		FailoverEpoch:  1,
		RefShards:      4,
		ManifestShards: 1,
		DefaultBranch:  "refs/heads/main",
	}
	metaStore.refs[rk] = []ddb.RefState{{Repo: rk, RefName: "refs/heads/main", OID: oid0}}

	innerCommitter := &fakeMergeCommitter{metaStore: metaStore}
	jtiCommitter := &jtiEnforcingCommitter{
		inner:    innerCommitter,
		usedJTIs: make(map[string]struct{}),
	}
	verdictStore := &recordingVerdictStore{}
	outbox := NewVerdictOutbox(VerdictOutboxConfig{Store: verdictStore})
	nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
	mat, _ := NewMaterializer(MaterializerConfig{
		Meta:                    metaStore,
		Packs:                   newFakePackFetcher(),
		Cache:                   nvmeCache,
		GitExecutor:             gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 5 * time.Second}),
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	defer mat.Close()

	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:       mat,
		Committer:          jtiCommitter,
		HookEngine:         composite,
		VerdictOutbox:      outbox,
		MergeTokenVerifier: mergeVerifier,
		ProtectedRefs:      protectedRefs,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}

	gateCtx := incomingCtxWithActor("acme", "monorepo", ServiceActorGate)

	// 1. Protected AtomicRefCAS without token fails with MERGE_TOKEN_REQUIRED + emits rejection HV#.
	if _, err := gateOpsSrv.AtomicRefCAS(gateCtx, &rpc.AtomicRefCASRequest{
		TenantID:      "acme",
		RepoID:        "monorepo",
		ExpectedEpoch: 1,
		Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: oid0, NewOID: strings.Repeat("a", 40)}},
	}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "MERGE_TOKEN_REQUIRED") {
		t.Fatalf("missing token err = %v, want PermissionDenied MERGE_TOKEN_REQUIRED", err)
	}
	if verdictStore.count() != 1 {
		t.Fatalf("missing token rejection verdict count = %d, want 1", verdictStore.count())
	}

	// 2. Valid tokens land for all 4 merge methods: merge, rebase, fast_forward, 3-way squash onto moved base.
	methods := []struct {
		name       string
		resultOID  string
		headOID    string
		decisionID string
		jti        string
	}{
		{"merge", strings.Repeat("a", 40), strings.Repeat("1", 40), "dec_merge_1", "jti_merge_1"},
		{"rebase", strings.Repeat("b", 40), strings.Repeat("2", 40), "dec_rebase_2", "jti_rebase_2"},
		{"fast_forward", strings.Repeat("c", 40), strings.Repeat("c", 40), "dec_ff_3", "jti_ff_3"},
		{"squash_3way", strings.Repeat("d", 40), strings.Repeat("4", 40), "dec_squash_4", "jti_squash_4"},
	}

	curBase := oid0
	for _, m := range methods {
		iat := now.Unix()
		exp := now.Add(60 * time.Second).Unix()
		tok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
			Iss:                   DefaultGateMergeTokenIssuer,
			TenantID:              "acme",
			RepoID:                "monorepo",
			TargetRef:             "refs/heads/main",
			ExpectedBaseOID:       curBase,
			EvaluatedHeadOID:      m.headOID,
			ResultOID:             m.resultOID,
			DecisionID:            m.decisionID,
			EvaluatedPolicyDigest: "epd_0123456789ab",
			JTI:                   m.jti,
			IAT:                   &iat,
			Exp:                   &exp,
		})
		resp, err := gateOpsSrv.AtomicRefCAS(gateCtx, &rpc.AtomicRefCASRequest{
			TenantID:      "acme",
			RepoID:        "monorepo",
			ExpectedEpoch: 1,
			MergeToken:    tok,
			Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: curBase, NewOID: m.resultOID}},
		})
		if err != nil || !resp.Committed {
			t.Fatalf("method %s AtomicRefCAS failed: resp=%+v err=%v", m.name, resp, err)
		}
		if jtiCommitter.lastIn.DecisionID != m.decisionID {
			t.Errorf("method %s DecisionID = %q, want %q", m.name, jtiCommitter.lastIn.DecisionID, m.decisionID)
		}
		if jtiCommitter.lastIn.Verdict == nil || jtiCommitter.lastIn.Verdict.DecisionID != m.decisionID {
			t.Errorf("method %s Verdict = %+v, want non-nil with decision_id=%q", m.name, jtiCommitter.lastIn.Verdict, m.decisionID)
		}
		curBase = m.resultOID
	}

	// 3. Replayed JTI fails with MERGE_TOKEN_INVALID + emits rejection HV#.
	metaStore.mu.Lock()
	metaStore.refs[rk] = []ddb.RefState{{Repo: rk, RefName: "refs/heads/main", OID: oid0}}
	metaStore.mu.Unlock()
	iat := now.Unix()
	exp := now.Add(60 * time.Second).Unix()
	replayedTok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              "acme",
		RepoID:                "monorepo",
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       oid0,
		EvaluatedHeadOID:      strings.Repeat("1", 40),
		ResultOID:             strings.Repeat("a", 40),
		DecisionID:            "dec_merge_1",
		EvaluatedPolicyDigest: "epd_0123456789ab",
		JTI:                   "jti_merge_1", // already consumed!
		IAT:                   &iat,
		Exp:                   &exp,
	})
	if _, err := gateOpsSrv.AtomicRefCAS(gateCtx, &rpc.AtomicRefCASRequest{
		TenantID:      "acme",
		RepoID:        "monorepo",
		ExpectedEpoch: 1,
		MergeToken:    replayedTok,
		Updates:       []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: oid0, NewOID: strings.Repeat("a", 40)}},
	}); status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), "MERGE_TOKEN_INVALID") {
		t.Fatalf("replayed jti err = %v, want PermissionDenied MERGE_TOKEN_INVALID", err)
	}
	if verdictStore.count() != 2 {
		t.Fatalf("after replayed jti rejection verdict count = %d, want 2", verdictStore.count())
	}
}

// TestPhase0Exit_200kFileBranchCreationBenchmarkUnder10ms verifies ADR-0007 §8.2
// benchmark gate 2a: branch creation (old_oid = 0) with 1 new commit on a 200k-file
// repository through the full CompositeHookEvaluator (PolicyCache + native
// RulesetEvaluator + 100-rule Push content pass) completes in < 10 ms.
func TestPhase0Exit_200kFileBranchCreationBenchmarkUnder10ms(t *testing.T) {
	priv, keySet := newEd25519KeySet(t, "bench-k1")
	defer keySet.Close()
	verifier, _ := ruleset.NewEnvelopeVerifier(keySet, nil)

	pushRules := make([]ruleset.Rule, 0, 100)
	for i := 0; i < 40; i++ {
		pushRules = append(pushRules, ruleset.Rule{
			RuleID: fmt.Sprintf("prefix-%02d", i),
			Type:   ruleset.RuleFilePathRestriction,
			Params: ruleset.RuleParams{Patterns: []string{fmt.Sprintf("secrets/svc-%02d/**", i)}},
		})
	}
	for i := 0; i < 30; i++ {
		pushRules = append(pushRules, ruleset.Rule{
			RuleID: fmt.Sprintf("ext-%02d", i),
			Type:   ruleset.RuleFileExtensionRestriction,
			Params: ruleset.RuleParams{Extensions: []string{fmt.Sprintf(".bad%02d", i), ".pem", ".key"}},
		})
	}
	for i := 0; i < 20; i++ {
		pushRules = append(pushRules, ruleset.Rule{
			RuleID: fmt.Sprintf("glob-%02d", i),
			Type:   ruleset.RuleFilePathRestriction,
			Params: ruleset.RuleParams{Patterns: []string{fmt.Sprintf("**/restricted_%02d/*.yaml", i)}},
		})
	}
	for i := 0; i < 5; i++ {
		pushRules = append(pushRules, ruleset.Rule{
			RuleID: fmt.Sprintf("len-%02d", i),
			Type:   ruleset.RuleMaxFilePathLength,
			Params: ruleset.RuleParams{MaxPathLength: 256},
		})
	}
	for i := 0; i < 5; i++ {
		pushRules = append(pushRules, ruleset.Rule{
			RuleID: fmt.Sprintf("size-%02d", i),
			Type:   ruleset.RuleMaxFileSize,
			Params: ruleset.RuleParams{MaxFileSizeBytes: 10 << 20},
		})
	}

	stores := newInMemoryRulesetStores()
	stores.putSignedPolicy(t, priv, "bench-k1", ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "monorepo",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-push-100",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryPush,
				Enforcement:    ruleset.EnforcementActive,
				Rules:          pushRules,
			},
		},
	})
	policyCache, _ := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:  stores,
		Documents: inMemoryDocStore{s: stores},
		Verifier:  verifier,
	})
	eval, _ := ruleset.NewEvaluator(ruleset.EvaluatorConfig{Cache: policyCache})
	composite := NewCompositeHookEvaluator(eval, nil, nil)

	parsed, fallback := build200kRepoBranchCreatePack(1)
	reader := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, fallback))

	var tipCommit string
	for _, e := range parsed.Entries {
		if e.Type == pack.ObjCommit {
			tipCommit = e.OID.String()
		}
	}
	pushCtx := wasm.PushContext{
		TenantID:     "acme",
		RepoID:       "monorepo",
		ActorID:      "usr_dev",
		Operation:    wasm.OperationReceivePack,
		ObjectFormat: wasm.ObjectFormatSHA1,
		Updates: []wasm.RefUpdate{
			{Ref: "refs/heads/new-feature", OldOIDHex: ddb.ZeroOID, NewOIDHex: tipCommit},
		},
	}

	// Warm the PolicyCache once (simulating warm stravin-node RAM cache).
	res, err := composite.EvaluatePush(context.Background(), pushCtx, reader)
	if err != nil || !res.Allowed {
		t.Fatalf("warm EvaluatePush failed: res=%+v err=%v", res, err)
	}

	start := time.Now()
	res, err = composite.EvaluatePush(context.Background(), pushCtx, reader)
	elapsed := time.Since(start)
	if err != nil || !res.Allowed {
		t.Fatalf("EvaluatePush failed: res=%+v err=%v", res, err)
	}
	const budget = 10 * time.Millisecond
	if elapsed >= budget {
		t.Fatalf("ADR-0007 §8.2 benchmark 2a exceeded budget: elapsed=%v >= %v", elapsed, budget)
	}
	t.Logf("ADR-0007 §8.2 benchmark 2a (200k-file branch creation + 100 push rules): %v (< %v)", elapsed, budget)
}

type fixedMergeTokenVerifier struct {
	auth *wasm.GateAuthorization
	err  error
}

func (s fixedMergeTokenVerifier) VerifyMergeToken(_ context.Context, _ string, _ tenant.RepoKey, _ []ddb.RefUpdate) (*wasm.GateAuthorization, error) {
	return s.auth, s.err
}

type stubProtectedRefChecker struct {
	protected bool
}

func (s stubProtectedRefChecker) IsProtectedRef(_ context.Context, _ tenant.RepoKey, _ ddb.RepoMeta, _ string) (bool, error) {
	return s.protected, nil
}

type errCommitter struct {
	err error
}

func (c errCommitter) CommitPush(_ context.Context, _ ddb.CommitPushInput) (ddb.CommitPushResult, error) {
	return ddb.CommitPushResult{}, c.err
}

func TestPhase0Exit_MergeRefsTokenRejectionVerdicts(t *testing.T) {
	base := setupMergeRefsFixture(t)
	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 5 * time.Second})
	ctx := incomingCtxWithActor(string(base.repoKey.TenantID), string(base.repoKey.RepoID), ServiceActorGate)

	cases := []struct {
		name         string
		protected    bool
		mergeToken   string
		verifier     MergeTokenVerifier
		committer    PushCommitter
		wantErrSub   string
		wantVerdictM string
	}{
		{
			name:         "fast_fail_missing_token",
			protected:    true,
			mergeToken:   "",
			verifier:     nil,
			committer:    &fakeMergeCommitter{metaStore: base.metaStore},
			wantErrSub:   "MERGE_TOKEN_REQUIRED",
			wantVerdictM: "MERGE_TOKEN_REQUIRED",
		},
		{
			name:         "verifier_not_configured",
			protected:    true,
			mergeToken:   "tok-no-verifier",
			verifier:     nil,
			committer:    &fakeMergeCommitter{metaStore: base.metaStore},
			wantErrSub:   "MERGE_TOKEN_INVALID",
			wantVerdictM: "MERGE_TOKEN_INVALID",
		},
		{
			name:         "verify_merge_token_error",
			protected:    true,
			mergeToken:   "tok-bad-sig",
			verifier:     fixedMergeTokenVerifier{err: fmt.Errorf("signature mismatch")},
			committer:    &fakeMergeCommitter{metaStore: base.metaStore},
			wantErrSub:   "MERGE_TOKEN_INVALID",
			wantVerdictM: "MERGE_TOKEN_INVALID",
		},
		{
			name:       "post_verify_target_ref_mismatch",
			protected:  true,
			mergeToken: "tok-wrong-ref",
			verifier: fixedMergeTokenVerifier{auth: &wasm.GateAuthorization{
				Verified:   true,
				DecisionID: "dec_wrong_ref",
				TargetRef:  "refs/heads/other",
				JTI:        "jti_wrong_ref",
			}},
			committer:    &fakeMergeCommitter{metaStore: base.metaStore},
			wantErrSub:   "MERGE_TOKEN_REQUIRED",
			wantVerdictM: "MERGE_TOKEN_REQUIRED",
		},
		{
			name:       "commit_merge_token_replayed",
			protected:  true,
			mergeToken: "tok-replayed",
			verifier: fixedMergeTokenVerifier{auth: &wasm.GateAuthorization{
				Verified:   true,
				DecisionID: "dec_replayed",
				TargetRef:  "refs/heads/main",
				JTI:        "jti_replayed",
			}},
			committer:    errCommitter{err: ddb.ErrMergeTokenReplayed},
			wantErrSub:   "MERGE_TOKEN_INVALID",
			wantVerdictM: "MERGE_TOKEN_INVALID",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdictStore := &recordingVerdictStore{}
			outbox := NewVerdictOutbox(VerdictOutboxConfig{Store: verdictStore})
			srv, err := NewGitDataServer(GitDataServerConfig{
				Materializer:       base.mat,
				GitDataExec:        gitExec,
				Cache:              nvmeCache,
				Packs:              &fakeInitPackStore{fetcher: newFakePackFetcher()},
				Committer:          tc.committer,
				VerdictOutbox:      outbox,
				MergeTokenVerifier: tc.verifier,
				ProtectedRefs:      stubProtectedRefChecker{protected: tc.protected},
				Region:             "us-east-1",
			})
			if err != nil {
				t.Fatalf("NewGitDataServer: %v", err)
			}

			_, err = srv.MergeRefs(ctx, &rpc.MergeRefsRequest{
				TenantID:   string(base.repoKey.TenantID),
				RepoID:     string(base.repoKey.RepoID),
				BaseRef:    "refs/heads/main",
				HeadRef:    "refs/heads/feat-ff",
				Strategy:   "rebase",
				MergeToken: tc.mergeToken,
			})
			if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("MergeRefs err = %v, want PermissionDenied containing %q", err, tc.wantErrSub)
			}

			got := verdictStore.all()
			if len(got) != 1 {
				t.Fatalf("recorded rejection verdicts = %d, want 1", len(got))
			}
			v := got[0].Verdict
			if v.Operation != wasm.OperationMergeRefs {
				t.Errorf("verdict operation = %q, want %q", v.Operation, wasm.OperationMergeRefs)
			}
			if v.Decision != ddb.VerdictDecisionReject {
				t.Errorf("verdict decision = %q, want %q", v.Decision, ddb.VerdictDecisionReject)
			}
			if !v.ProtectedRef {
				t.Errorf("verdict protected_ref = false, want true")
			}
			if len(v.RuleOutcomes) != 1 {
				t.Fatalf("verdict rule_outcomes = %d, want 1", len(v.RuleOutcomes))
			}
			if v.RuleOutcomes[0].RuleID != "merge_token_guard" {
				t.Errorf("verdict rule_id = %q, want merge_token_guard", v.RuleOutcomes[0].RuleID)
			}
			if !strings.Contains(v.RuleOutcomes[0].Message, tc.wantVerdictM) {
				t.Errorf("verdict message = %q, want substring %q", v.RuleOutcomes[0].Message, tc.wantVerdictM)
			}
		})
	}
}
