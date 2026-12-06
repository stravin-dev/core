package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	streamtypes "github.com/aws/aws-sdk-go-v2/service/dynamodbstreams/types"
	"google.golang.org/grpc/metadata"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/relay"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
)

type recordingPushCommitter struct {
	inner   *fakeMergeCommitter
	mu      sync.Mutex
	commits []ddb.CommitPushInput
}

func (c *recordingPushCommitter) CommitPush(ctx context.Context, in ddb.CommitPushInput) (ddb.CommitPushResult, error) {
	res, err := c.inner.CommitPush(ctx, in)
	if err == nil {
		c.mu.Lock()
		c.commits = append(c.commits, in)
		c.mu.Unlock()
	}
	return res, err
}

func (c *recordingPushCommitter) lastCommit() (ddb.CommitPushInput, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.commits) == 0 {
		return ddb.CommitPushInput{}, false
	}
	return c.commits[len(c.commits)-1], true
}

type p52Harness struct {
	t               *testing.T
	base            *mergeTestFixture
	tid             string
	rid             string
	committer       *recordingPushCommitter
	verdictStore    *recordingVerdictStore
	gitDataSrv      *GitDataServer
	gateOpsSrv      *GateOpsServer
	recvHandler     *ReceivePackHandler
	claimsSignerKey ed25519.PrivateKey
	claimsKID       string
}

func newP52Harness(t *testing.T, policies []ruleset.PolicyData, ancestorOrgs []string) *p52Harness {
	t.Helper()

	priv, policyKeySet := newEd25519KeySet(t, "p52-policy-kid")
	t.Cleanup(func() { _ = policyKeySet.Close() })

	verifier, err := ruleset.NewEnvelopeVerifier(policyKeySet, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	claimsPriv, claimsKeySet := newEd25519KeySet(t, "p52-claims-kid")
	t.Cleanup(func() { _ = claimsKeySet.Close() })

	claimsVerifier, err := NewJWKSPrincipalClaimsVerifier(JWKSPrincipalClaimsVerifierConfig{
		KeyProvider: claimsKeySet,
	})
	if err != nil {
		t.Fatalf("NewJWKSPrincipalClaimsVerifier: %v", err)
	}

	base := setupMergeRefsFixture(t)
	tid := string(base.repoKey.TenantID)
	rid := string(base.repoKey.RepoID)

	if len(ancestorOrgs) > 0 {
		base.metaStore.mu.Lock()
		m := base.metaStore.metas[base.repoKey]
		m.AncestorOrgIDs = append([]string(nil), ancestorOrgs...)
		base.metaStore.metas[base.repoKey] = m
		base.metaStore.mu.Unlock()
	}

	stores := newInMemoryRulesetStores()
	for _, p := range policies {
		p.TenantID = tid
		if p.ScopeType == ruleset.ScopeTypeRepo {
			p.ScopeID = rid
		}
		stores.putSignedPolicy(t, priv, "p52-policy-kid", p)
	}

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
	outbox := NewVerdictOutbox(VerdictOutboxConfig{
		Store:          verdictStore,
		CoalesceWindow: time.Millisecond,
	})

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	packFetcher := base.mat.packs.(*fakePackFetcher)
	packPutter := &fakeInitPackStore{fetcher: packFetcher}
	committer := &recordingPushCommitter{
		inner: &fakeMergeCommitter{metaStore: base.metaStore},
	}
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
	t.Cleanup(mat.Close)

	leaseStore := &contractLeaseStore{
		lease: ddb.RegionalWriteLease{
			Region:    "us-east-1",
			Epoch:     1,
			Mode:      lease.ModeActive,
			HolderID:  "ctrl-p52",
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

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:        mat,
		GitDataExec:         gitDataExec,
		Cache:               nvmeCache,
		Packs:               packPutter,
		Committer:           committer,
		HookEngine:          composite,
		VerdictOutbox:       outbox,
		ScopedTokenVerifier: claimsVerifier,
		Region:              "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}

	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:        mat,
		Committer:           committer,
		LeaseRefresher:      refresher,
		HookEngine:          composite,
		VerdictOutbox:       outbox,
		ScopedTokenVerifier: claimsVerifier,
		Region:              "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}

	recvHandler, err := NewReceivePackHandler(ReceivePackConfig{
		Materializer:            mat,
		Cache:                   nvmeCache,
		Packs:                   packPutter,
		Committer:               committer,
		LeaseRefresher:          refresher,
		HookEngine:              composite,
		VerdictOutbox:           outbox,
		PrincipalClaimsVerifier: claimsVerifier,
		Region:                  "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewReceivePackHandler: %v", err)
	}

	return &p52Harness{
		t:               t,
		base:            base,
		tid:             tid,
		rid:             rid,
		committer:       committer,
		verdictStore:    verdictStore,
		gitDataSrv:      gitDataSrv,
		gateOpsSrv:      gateOpsSrv,
		recvHandler:     recvHandler,
		claimsSignerKey: claimsPriv,
		claimsKID:       "p52-claims-kid",
	}
}

func (h *p52Harness) ctxWithClaims(claims wasm.PrincipalClaims) context.Context {
	h.t.Helper()
	now := time.Now().UTC()
	payload := map[string]any{
		"iss":       "stravin-auth",
		"tenant_id": h.tid,
		"repo_id":   h.rid,
		"iat":       now.Unix(),
		"exp":       now.Add(time.Minute).Unix(),
		"principal": claims,
	}
	tok, err := jwks.SignEd25519CompactJWS(h.claimsKID, h.claimsSignerKey, payload)
	if err != nil {
		h.t.Fatalf("SignEd25519CompactJWS: %v", err)
	}
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, h.tid,
		rpc.HeaderRepoID, h.rid,
		rpc.HeaderActorID, claims.ActorID,
		rpc.HeaderScopedToken, tok,
		rpc.HeaderPrincipalClaims, tok,
		HeaderStatelessRPC, "true",
	))
}

func (h *p52Harness) runReceivePackWithOptions(ctx context.Context, actorID, oldOID, newOID, refName string, pushOptions []string, packBytes []byte) string {
	h.t.Helper()
	var reqBuf bytes.Buffer
	caps := "report-status"
	if len(pushOptions) > 0 {
		caps += " push-options"
	}
	reqBuf.Write(EncodePktLine([]byte(fmt.Sprintf("%s %s %s\x00%s\n", oldOID, newOID, refName, caps))))
	reqBuf.Write(FlushPkt)
	if len(pushOptions) > 0 {
		for _, opt := range pushOptions {
			reqBuf.Write(EncodePktLine([]byte(opt + "\n")))
		}
		reqBuf.Write(FlushPkt)
	}
	if len(packBytes) > 0 {
		reqBuf.Write(packBytes)
	}
	stream := &memGitWireStream{
		ctx:        ctx,
		recvFrames: []*rpc.Frame{{Data: reqBuf.Bytes(), EOF: true}},
	}
	var claimsHeader string
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get(rpc.HeaderPrincipalClaims); len(vals) > 0 {
			claimsHeader = vals[0]
		}
	}
	err := h.recvHandler.HandleReceivePack(ctx, rpc.RequestMeta{
		TenantID:              h.base.repoKey.TenantID,
		RepoID:                h.base.repoKey.RepoID,
		Operation:             rpc.OpReceivePack,
		ActorID:               actorID,
		PrincipalClaimsHeader: claimsHeader,
	}, stream)
	if err != nil {
		h.t.Fatalf("HandleReceivePack transport err: %v", err)
	}
	var out bytes.Buffer
	for _, f := range stream.sentFrames {
		out.Write(f.Data)
	}
	return out.String()
}

func (h *p52Harness) getRef(refName string) string {
	h.base.metaStore.mu.Lock()
	defer h.base.metaStore.mu.Unlock()
	for _, r := range h.base.metaStore.refs[h.base.repoKey] {
		if r.RefName == refName {
			return r.OID
		}
	}
	return ""
}

func relayHookVerdictFromCommit(t *testing.T, commitIn ddb.CommitPushInput, ulid string) (verdict *ddb.HookVerdictRecord, usedSpillHV bool) {
	t.Helper()
	now := time.Now().UTC()
	txItems, _, err := ddb.BuildPushTransaction(commitIn, ulid, now, "stravin-core")
	if err != nil {
		t.Fatalf("ddb.BuildPushTransaction: %v", err)
	}
	for _, tx := range txItems {
		if tx.Put == nil {
			continue
		}
		pkAttr, ok := tx.Put.Item[ddb.AttrPK].(*ddbtypes.AttributeValueMemberS)
		if !ok {
			continue
		}
		if !strings.Contains(pkAttr.Value, "#RH#") && !strings.Contains(pkAttr.Value, "#HV#") {
			continue
		}
		if strings.Contains(pkAttr.Value, "#HV#") {
			usedSpillHV = true
		}
		rec := streamtypes.Record{
			EventName: streamtypes.OperationTypeInsert,
			Dynamodb: &streamtypes.StreamRecord{
				NewImage: ddbItemToStreamImage(tx.Put.Item),
			},
		}
		events, err := relay.ParseStreamRecords(rec)
		if err != nil {
			t.Fatalf("relay.ParseStreamRecords(%s): %v", pkAttr.Value, err)
		}
		for _, ev := range events {
			if ev.Kind == relay.EventKindHookVerdict {
				subject, env, err := relay.BuildEnvelope(ev, commitIn.TraceParent, now)
				if err != nil {
					t.Fatalf("relay.BuildEnvelope: %v", err)
				}
				if env.EventType != relay.EventTypeHookVerdict {
					t.Fatalf("EventType = %q, want %q", env.EventType, relay.EventTypeHookVerdict)
				}
				if !strings.HasSuffix(subject, ".hook.verdict") {
					t.Fatalf("subject = %q, want *.hook.verdict", subject)
				}
				got, ok := env.Data.(*ddb.HookVerdictRecord)
				if !ok || got == nil {
					t.Fatalf("envelope Data = %T, want *ddb.HookVerdictRecord", env.Data)
				}
				return got, usedSpillHV
			}
		}
	}
	t.Fatalf("no hook.verdict event emitted from CommitPush transaction")
	return nil, false
}

// TestP52Contract_PushBypassEnforcementAndRelayAttribution verifies stravin-dev/core#229 end-to-end:
//   - pull_request_only actor blocked on receive_pack, delete_ref, web_commit, non-gate merge_refs, and atomic_ref_cas;
//   - always actor rejected without -o bypass-reason=, rejected with >1000 chars, and succeeds with valid reason
//     emitting BYPASSED attribution in RH#s verdict_summary (and spilling to HV# for long reasons) -> stravin-relay hook.verdict;
//   - exempt app succeeds without -o bypass-reason= and emits EXEMPT + static exempt_reason in hook.verdict;
//   - child-org owner cannot satisfy parent org_role:owner;
//   - agent never inherits on_behalf_of human bypass;
//   - team_ids_truncated fails closed;
//   - bypassing one rule never bypasses another failing rule whose bypass_policy excludes the actor.
func TestP52Contract_PushBypassEnforcementAndRelayAttribution(t *testing.T) {
	reqTrue := true
	parentOrgPolicy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:           "rs-root-main",
				PolicyVersion:       4,
				TargetCategory:      ruleset.CategoryBranch,
				Enforcement:         ruleset.EnforcementActive,
				RepoTarget:          &ruleset.RepoTarget{MatchAll: true},
				RefSelector:         ruleset.RefSelector{Include: []string{"refs/heads/main"}},
				RequireBypassReason: &reqTrue,
				DefaultBypassActors: []ruleset.BypassActor{
					{ActorType: ruleset.ActorTypeOrgRole, ActorRef: "owner", BypassMode: ruleset.BypassModeAlways},
					{ActorType: ruleset.ActorTypeTeam, ActorRef: "team_releng", BypassMode: ruleset.BypassModeAlways},
					{ActorType: ruleset.ActorTypeUser, ActorRef: "usr_pr_only", BypassMode: ruleset.BypassModePullRequestOnly},
					{ActorType: ruleset.ActorTypeApp, ActorRef: "app_release_bot", BypassMode: ruleset.BypassModeExempt, ExemptReason: "signed release automation"},
				},
				Rules: []ruleset.Rule{
					{RuleID: "r-upd", Type: ruleset.RuleUpdate, BypassPolicy: ruleset.BypassPolicyInherit},
					{RuleID: "r-del", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
		},
	}

	h := newP52Harness(t, []ruleset.PolicyData{parentOrgPolicy}, []string{"org_root", "org_child"})
	mainOID := h.getRef("refs/heads/main")
	if mainOID == "" {
		t.Fatal("missing refs/heads/main in fixture")
	}

	// 1. pull_request_only actor is REJECTED on receive_pack, delete_ref, web_commit, non-gate merge_refs, and atomic_ref_cas.
	prOnlyClaims := wasm.PrincipalClaims{ActorID: "usr_pr_only", ActorKind: "human"}
	prOnlyCtx := h.ctxWithClaims(prOnlyClaims)

	c1, p1 := buildSingleCommitPack(t, mainOID, "pr-only direct push", "pr-only")
	out := h.runReceivePackWithOptions(prOnlyCtx, "usr_pr_only", mainOID, c1, "refs/heads/main", []string{"bypass-reason=attempt"}, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("pull_request_only must be rejected on receive_pack, got %q", out)
	}

	if _, err := h.gitDataSrv.DeleteRef(prOnlyCtx, &rpc.DeleteRefRequest{
		TenantID: h.tid, RepoID: h.rid, RefName: "refs/heads/main", ExpectedOID: mainOID,
	}); err == nil {
		t.Fatal("pull_request_only must be rejected on delete_ref")
	}

	if _, err := h.gitDataSrv.CreateCommitAndUpdateRef(prOnlyCtx, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID: h.tid, RepoID: h.rid, RefName: "refs/heads/main", ExpectedOldOID: mainOID,
		CommitMessage: "web commit attempt",
		AuthorName:    "PR Only",
		AuthorEmail:   "pr@acme.test",
		Files:         []rpc.CommitFileChange{{Path: "README.md", Content: []byte("blocked\n")}},
	}); err == nil {
		t.Fatal("pull_request_only must be rejected on web_commit")
	}

	if _, err := h.gitDataSrv.MergeRefs(prOnlyCtx, &rpc.MergeRefsRequest{
		TenantID: h.tid, RepoID: h.rid, BaseRef: "refs/heads/main", HeadRef: "refs/heads/feature",
		Strategy: "merge", AuthorName: "PR Only", AuthorEmail: "pr@acme.test",
	}); err == nil {
		t.Fatal("pull_request_only must be rejected on non-gate merge_refs")
	}

	if _, err := h.gateOpsSrv.AtomicRefCAS(prOnlyCtx, &rpc.AtomicRefCASRequest{
		TenantID: h.tid, RepoID: h.rid, ExpectedEpoch: 1, IdempotencyKey: "p52-pr-only-cas",
		Updates: []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: mainOID, NewOID: c1}},
	}); err == nil {
		t.Fatal("pull_request_only must be rejected on non-gate atomic_ref_cas")
	}

	// 2. Child-org owner CANNOT satisfy parent org_role:owner on push.
	childOwnerCtx := h.ctxWithClaims(wasm.PrincipalClaims{
		ActorID:   "usr_child_owner",
		ActorKind: "human",
		OrgRoles:  []wasm.OrgRole{{OrgID: "org_child", Role: "owner"}},
	})
	out = h.runReceivePackWithOptions(childOwnerCtx, "usr_child_owner", mainOID, c1, "refs/heads/main", []string{"bypass-reason=child owner escalation"}, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("child-org owner must be rejected on parent org_role:owner, got %q", out)
	}

	// 3. Agent acting on_behalf_of root owner NEVER inherits human's bypass.
	agentCtx := h.ctxWithClaims(wasm.PrincipalClaims{
		ActorID:    "agt_bot_1",
		ActorKind:  "agent",
		OnBehalfOf: "usr_root_owner",
	})
	out = h.runReceivePackWithOptions(agentCtx, "agt_bot_1", mainOID, c1, "refs/heads/main", []string{"bypass-reason=agent escalation"}, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("agent must never inherit on_behalf_of human bypass, got %q", out)
	}

	// 4. team_ids_truncated == true fails closed for team_releng bypass.
	truncTeamCtx := h.ctxWithClaims(wasm.PrincipalClaims{
		ActorID:          "usr_releng",
		ActorKind:        "human",
		TeamIDs:          []string{"team_releng"},
		TeamIDsTruncated: true,
	})
	out = h.runReceivePackWithOptions(truncTeamCtx, "usr_releng", mainOID, c1, "refs/heads/main", []string{"bypass-reason=truncated team"}, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("team_ids_truncated=true must fail closed, got %q", out)
	}

	// 5. always actor (root owner) WITHOUT -o bypass-reason= is REJECTED; with >1000 chars is REJECTED.
	rootOwnerCtx := h.ctxWithClaims(wasm.PrincipalClaims{
		ActorID:   "usr_root_owner",
		ActorKind: "human",
		OrgRoles:  []wasm.OrgRole{{OrgID: "org_root", Role: "owner"}},
	})
	out = h.runReceivePackWithOptions(rootOwnerCtx, "usr_root_owner", mainOID, c1, "refs/heads/main", nil, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("always actor without -o bypass-reason= must be rejected, got %q", out)
	}
	tooLongReason := strings.Repeat("x", ruleset.MaxBypassReasonLen+1)
	out = h.runReceivePackWithOptions(rootOwnerCtx, "usr_root_owner", mainOID, c1, "refs/heads/main", []string{"bypass-reason=" + tooLongReason}, p1)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("always actor with >1000 char bypass-reason must be rejected, got %q", out)
	}

	// 6. always actor WITH valid -o bypass-reason= SUCCEEDS and emits BYPASSED attribution through RH#s verdict_summary -> stravin-relay hook.verdict.
	out = h.runReceivePackWithOptions(rootOwnerCtx, "usr_root_owner", mainOID, c1, "refs/heads/main", []string{"bypass-reason=Sev-1 hotfix INC-4411"}, p1)
	if !strings.Contains(out, "ok refs/heads/main") {
		t.Fatalf("always actor with valid bypass-reason should succeed, got %q", out)
	}
	commitIn, ok := h.committer.lastCommit()
	if !ok || commitIn.Verdict == nil {
		t.Fatalf("expected CommitPushInput with accepted Verdict")
	}
	relayedBypass, _ := relayHookVerdictFromCommit(t, commitIn, "01JP52BYPASS00000000000001")
	if relayedBypass.Decision != ddb.VerdictDecisionAllow || relayedBypass.ActorID != "usr_root_owner" || relayedBypass.ActorKind != "human" {
		t.Fatalf("unexpected relayed bypass verdict header: %+v", relayedBypass)
	}
	if len(relayedBypass.RuleOutcomes) == 0 {
		t.Fatalf("expected rule_outcomes in relayed hook.verdict")
	}
	var foundBypassed bool
	for _, ro := range relayedBypass.RuleOutcomes {
		if ro.RuleID == "r-upd" && ro.Result == string(ruleset.RuleResultBypassed) &&
			ro.BypassActorID == "usr_root_owner" && ro.BypassActorType == ruleset.ActorTypeOrgRole &&
			ro.BypassMode == ruleset.BypassModeAlways && ro.BypassReason == "Sev-1 hotfix INC-4411" {
			foundBypassed = true
		}
	}
	if !foundBypassed {
		t.Fatalf("missing BYPASSED attribution in relayed hook.verdict: %+v", relayedBypass.RuleOutcomes)
	}

	// 7. always actor WITH a long (950-char) valid -o bypass-reason= SUCCEEDS, spills to sharded HV#, and relays full attribution.
	c2, p2 := buildSingleCommitPack(t, c1, "long reason bypass", "long-reason")
	longReason := strings.Repeat("R", 950)
	out = h.runReceivePackWithOptions(rootOwnerCtx, "usr_root_owner", c1, c2, "refs/heads/main", []string{"bypass-reason=" + longReason}, p2)
	if !strings.Contains(out, "ok refs/heads/main") {
		t.Fatalf("always actor with 950-char bypass-reason should succeed, got %q", out)
	}
	commitLong, _ := h.committer.lastCommit()
	relayedLong, spillLong := relayHookVerdictFromCommit(t, commitLong, "01JP52BYPASS00000000000002")
	if !spillLong {
		t.Fatalf("expected 950-char bypass verdict to spill to sharded HV# item")
	}
	var foundLongBypass bool
	for _, ro := range relayedLong.RuleOutcomes {
		if ro.RuleID == "r-upd" && ro.Result == string(ruleset.RuleResultBypassed) && ro.BypassReason == longReason {
			foundLongBypass = true
		}
	}
	if !foundLongBypass {
		t.Fatalf("missing full 950-char bypass_reason in HV# relayed hook.verdict: %+v", relayedLong.RuleOutcomes)
	}

	// 8. exempt app SUCCEEDS without -o bypass-reason= and emits EXEMPT + static exempt_reason in stravin-relay hook.verdict.
	exemptCtx := h.ctxWithClaims(wasm.PrincipalClaims{
		ActorID:   "app_release_bot",
		ActorKind: "app",
	})
	c3, p3 := buildSingleCommitPack(t, c2, "release bot commit", "release-bot")
	out = h.runReceivePackWithOptions(exemptCtx, "app_release_bot", c2, c3, "refs/heads/main", nil, p3)
	if !strings.Contains(out, "ok refs/heads/main") {
		t.Fatalf("exempt app should succeed without bypass-reason, got %q", out)
	}
	commitExempt, _ := h.committer.lastCommit()
	relayedExempt, _ := relayHookVerdictFromCommit(t, commitExempt, "01JP52EXEMPT00000000000003")
	var foundExempt bool
	for _, ro := range relayedExempt.RuleOutcomes {
		if ro.RuleID == "r-upd" && ro.Result == string(ruleset.RuleResultExempt) &&
			ro.BypassActorID == "app_release_bot" && ro.BypassActorType == ruleset.ActorTypeApp &&
			ro.BypassMode == ruleset.BypassModeExempt && ro.BypassReason == "signed release automation" {
			foundExempt = true
		}
	}
	if !foundExempt {
		t.Fatalf("missing EXEMPT attribution in relayed hook.verdict: %+v", relayedExempt.RuleOutcomes)
	}

	// 9. Bypassing r-upd (inherit) does NOT bypass r-del (bypass_policy: none) on refs/heads/main!
	out = h.runReceivePackWithOptions(rootOwnerCtx, "usr_root_owner", c3, ddb.ZeroOID, "refs/heads/main", []string{"bypass-reason=attempt delete"}, nil)
	if !strings.Contains(out, "ng refs/heads/main") {
		t.Fatalf("root owner must NOT bypass deletion rule with bypass_policy=none, got %q", out)
	}
	if h.getRef("refs/heads/main") != c3 {
		t.Fatalf("refs/heads/main must remain at %s after rejected deletion", c3)
	}
}
