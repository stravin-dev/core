package node

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

// recordingScopeHookEvaluator evaluates ordered ancestor scopes
// [root_org, parent_orgs..., direct_org, repo] with all-must-allow semantics
// and records every PushContext + ObjectReader passed by ref-write paths.
type recordingScopeHookEvaluator struct {
	mu                 sync.Mutex
	denyScope          string // "org_root", "org_parent", "org_direct", "repo", or ""
	requireGateToken   bool
	failLoad           bool
	requireChain       bool
	calls              []wasm.PushContext
	inspectedNewCommit bool
}

func (e *recordingScopeHookEvaluator) EvaluatePush(_ context.Context, pushCtx wasm.PushContext, reader wasm.ObjectReader) (wasm.PipelineResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, pushCtx)

	if e.failLoad {
		return wasm.PipelineResult{Allowed: false}, errors.New("ancestor scope policy unavailable")
	}
	ancestors := pushCtx.EffectiveAncestorOrgIDs()
	if e.requireChain && len(ancestors) == 0 {
		return wasm.PipelineResult{Allowed: false}, wasm.ErrMissingAncestorChain
	}

	if reader != nil && len(pushCtx.Updates) > 0 {
		if dual, ok := reader.(wasm.DualHashObjectReader); ok {
			u := pushCtx.Updates[0]
			if commits, err := dual.ListNewCommitsByHex(u.EffectiveOldOIDHex(), u.EffectiveNewOIDHex(), 10); err == nil && len(commits) > 0 {
				e.inspectedNewCommit = true
			}
		}
	}

	if e.requireGateToken {
		if pushCtx.GateAuthorization == nil || !pushCtx.GateAuthorization.Verified {
			return wasm.PipelineResult{
				Allowed:    false,
				RejectedBy: "gate-token-required",
				Message:    "MERGE_TOKEN_REQUIRED",
			}, nil
		}
		return wasm.PipelineResult{Allowed: true}, nil
	}

	scopes := append(append([]string(nil), ancestors...), "repo")
	for _, scope := range scopes {
		if e.denyScope != "" && scope == e.denyScope {
			return wasm.PipelineResult{
				Allowed:    false,
				RejectedBy: "deny-all-" + scope,
				Message:    "denied by " + scope + " policy",
			}, nil
		}
	}
	return wasm.PipelineResult{Allowed: true}, nil
}

func (e *recordingScopeHookEvaluator) lastCall() (wasm.PushContext, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		return wasm.PushContext{}, false
	}
	return e.calls[len(e.calls)-1], true
}

func (e *recordingScopeHookEvaluator) reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = nil
	e.inspectedNewCommit = false
}

type stubMergeTokenVerifier struct {
	validToken string
	decisionID string
}

func (v *stubMergeTokenVerifier) VerifyMergeToken(_ context.Context, token string, _ tenant.RepoKey, updates []ddb.RefUpdate) (*wasm.GateAuthorization, error) {
	if token != v.validToken {
		return nil, errors.New("invalid signature")
	}
	targetRef := ""
	if len(updates) > 0 {
		targetRef = updates[0].RefName
	}
	return &wasm.GateAuthorization{
		Verified:   true,
		DecisionID: v.decisionID,
		TargetRef:  targetRef,
	}, nil
}

type contractLeaseStore struct {
	lease ddb.RegionalWriteLease
}

func (s *contractLeaseStore) GetRegionalWriteLease(_ context.Context, _ lease.Region) (ddb.RegionalWriteLease, error) {
	return s.lease, nil
}

type contractFixture struct {
	*mergeTestFixture
	gateClient     rpc.GateOpsClient
	receiveHandler *ReceivePackHandler
	hooks          *recordingScopeHookEvaluator
	ancestorChain  []string
}

func setupRefWriteContractFixture(t *testing.T, hooks *recordingScopeHookEvaluator, verifier MergeTokenVerifier) *contractFixture {
	t.Helper()
	base := setupMergeRefsFixture(t)
	chain := []string{"org_root", "org_parent", "org_direct"}

	// Materialize ancestor_org_ids on META.
	base.metaStore.mu.Lock()
	meta := base.metaStore.metas[base.repoKey]
	meta.AncestorOrgIDs = append([]string(nil), chain...)
	base.metaStore.metas[base.repoKey] = meta
	base.metaStore.mu.Unlock()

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
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{})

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

	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    base.metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitExec,
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	t.Cleanup(mat.Close)

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:   mat,
		GitDataExec:    gitExec,
		Cache:          nvmeCache,
		Packs:          packPutter,
		Committer:      committer,
		LeaseRefresher: refresher,
		HookEngine:     hooks,
		Region:         "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGitDataServer: %v", err)
	}

	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:       mat,
		Committer:          committer,
		LeaseRefresher:     refresher,
		HookEngine:         hooks,
		MergeTokenVerifier: verifier,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewGateOpsServer: %v", err)
	}

	recvHandler, err := NewReceivePackHandler(ReceivePackConfig{
		Materializer:   mat,
		Cache:          nvmeCache,
		Packs:          packPutter,
		Committer:      committer,
		LeaseRefresher: refresher,
		HookEngine:     hooks,
		Region:         "us-east-1",
	})
	if err != nil {
		t.Fatalf("NewReceivePackHandler: %v", err)
	}

	lis := bufconn.Listen(2 << 20)
	t.Cleanup(func() { _ = lis.Close() })
	grpcSrv := grpc.NewServer()
	rpc.RegisterGitDataServer(grpcSrv, gitDataSrv)
	rpc.RegisterGateOpsServer(grpcSrv, gateOpsSrv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	return &contractFixture{
		mergeTestFixture: &mergeTestFixture{
			repoKey:         base.repoKey,
			client:          rpc.NewGRPCGitDataClient(cc),
			mat:             mat,
			metaStore:       base.metaStore,
			baseOID:         base.baseOID,
			cleanHeadOID:    base.cleanHeadOID,
			ffHeadOID:       base.ffHeadOID,
			conflictHeadOID: base.conflictHeadOID,
			multiHeadOID:    base.multiHeadOID,
		},
		gateClient:     rpc.NewGateOpsClient(cc),
		receiveHandler: recvHandler,
		hooks:          hooks,
		ancestorChain:  chain,
	}
}

func ctxWithActor(actorID string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), rpc.HeaderActorID, actorID)
}

func runReceivePackDelete(t *testing.T, f *contractFixture, actorID, refName, oldOID string) (string, error) {
	t.Helper()
	zeroOID := ddb.ZeroOIDForFormat(ddb.ObjectFormatSHA1)
	cmdLine := oldOID + " " + zeroOID + " " + refName + "\x00report-status\n"
	var reqBuf bytes.Buffer
	reqBuf.Write(EncodePktLine([]byte(cmdLine)))
	reqBuf.Write(FlushPkt)

	stream := &memGitWireStream{
		ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(HeaderStatelessRPC, "true")),
		recvFrames: []*rpc.Frame{
			{Data: reqBuf.Bytes(), EOF: true},
		},
	}
	err := f.receiveHandler.HandleReceivePack(stream.ctx, rpc.RequestMeta{
		TenantID:  f.repoKey.TenantID,
		RepoID:    f.repoKey.RepoID,
		Operation: rpc.OpReceivePack,
		ActorID:   actorID,
	}, stream)
	var out bytes.Buffer
	for _, fr := range stream.sentFrames {
		out.Write(fr.Data)
	}
	return out.String(), err
}

type memGitWireStream struct {
	ctx        context.Context
	recvFrames []*rpc.Frame
	recvIdx    int
	sentFrames []*rpc.Frame
}

func (s *memGitWireStream) Context() context.Context { return s.ctx }
func (s *memGitWireStream) Send(f *rpc.Frame) error {
	s.sentFrames = append(s.sentFrames, f)
	return nil
}
func (s *memGitWireStream) Recv() (*rpc.Frame, error) {
	if s.recvIdx >= len(s.recvFrames) {
		return nil, io.EOF
	}
	f := s.recvFrames[s.recvIdx]
	s.recvIdx++
	return f, nil
}

func TestRefWritePaths_RejectedByDenyAllAtEveryScope(t *testing.T) {
	scopes := []string{"org_parent", "org_direct", "repo"}

	for _, denyScope := range scopes {
		t.Run("deny_scope="+denyScope, func(t *testing.T) {
			hooks := &recordingScopeHookEvaluator{denyScope: denyScope, requireChain: true}
			f := setupRefWriteContractFixture(t, hooks, nil)
			tid := string(f.repoKey.TenantID)
			rid := string(f.repoKey.RepoID)

			// 1. git-receive-pack
			hooks.reset()
			respStr, err := runReceivePackDelete(t, f, "usr_alice", "refs/heads/feat-clean", f.cleanHeadOID)
			if err != nil {
				t.Fatalf("HandleReceivePack unexpected transport err: %v", err)
			}
			if !strings.Contains(respStr, "ng refs/heads/feat-clean") || !strings.Contains(respStr, "denied by "+denyScope) {
				t.Fatalf("receive-pack expected rejection by %s, got: %q", denyScope, respStr)
			}
			if call, ok := hooks.lastCall(); !ok || call.Operation != wasm.OperationReceivePack || !reflect.DeepEqual(call.AncestorOrgIDs, f.ancestorChain) {
				t.Fatalf("receive-pack pushCtx = %+v (ok=%v)", call, ok)
			}

			// 2. GitData.MergeRefs
			hooks.reset()
			if _, err := f.client.MergeRefs(ctxWithActor("usr_alice"), &rpc.MergeRefsRequest{
				TenantID: tid,
				RepoID:   rid,
				BaseRef:  "refs/heads/main",
				HeadRef:  "refs/heads/feat-clean",
				Strategy: "merge",
			}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "denied by "+denyScope) {
				t.Fatalf("MergeRefs err = %v, want FailedPrecondition denied by %s", err, denyScope)
			}
			if call, ok := hooks.lastCall(); !ok || call.Operation != wasm.OperationMergeRefs || !reflect.DeepEqual(call.AncestorOrgIDs, f.ancestorChain) {
				t.Fatalf("MergeRefs pushCtx = %+v (ok=%v)", call, ok)
			}

			// 3. GitData.DeleteRef
			hooks.reset()
			if _, err := f.client.DeleteRef(ctxWithActor("usr_alice"), &rpc.DeleteRefRequest{
				TenantID: tid,
				RepoID:   rid,
				RefName:  "refs/heads/feat-clean",
			}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "denied by "+denyScope) {
				t.Fatalf("DeleteRef err = %v, want FailedPrecondition denied by %s", err, denyScope)
			}
			if call, ok := hooks.lastCall(); !ok || call.Operation != wasm.OperationDeleteRef || !reflect.DeepEqual(call.AncestorOrgIDs, f.ancestorChain) {
				t.Fatalf("DeleteRef pushCtx = %+v (ok=%v)", call, ok)
			}

			// 4. GitData.CreateCommitAndUpdateRef
			hooks.reset()
			if _, err := f.client.CreateCommitAndUpdateRef(ctxWithActor("usr_alice"), &rpc.CreateCommitAndUpdateRefRequest{
				TenantID:       tid,
				RepoID:         rid,
				RefName:        "refs/heads/main",
				ExpectedOldOID: f.baseOID,
				CommitMessage:  "web edit",
				Files:          []rpc.CommitFileChange{{Path: "notes.txt", Content: []byte("hello\n")}},
			}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "denied by "+denyScope) {
				t.Fatalf("CreateCommitAndUpdateRef err = %v, want FailedPrecondition denied by %s", err, denyScope)
			}
			if call, ok := hooks.lastCall(); !ok || call.Operation != wasm.OperationWebCommit || call.ActorID != "usr_alice" || !reflect.DeepEqual(call.AncestorOrgIDs, f.ancestorChain) {
				t.Fatalf("CreateCommitAndUpdateRef pushCtx = %+v (ok=%v)", call, ok)
			}
			if !hooks.inspectedNewCommit {
				t.Fatal("CreateCommitAndUpdateRef must expose newly created commit/objects to Push rules via ObjectReader")
			}

			// 5. GateOps.AtomicRefCAS
			hooks.reset()
			if _, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
				TenantID:      tid,
				RepoID:        rid,
				ExpectedEpoch: 1,
				Updates: []rpc.RefTransition{{
					RefName: "refs/heads/main",
					OldOID:  f.baseOID,
					NewOID:  f.ffHeadOID,
				}},
			}); status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "denied by "+denyScope) {
				t.Fatalf("AtomicRefCAS err = %v, want FailedPrecondition denied by %s", err, denyScope)
			}
			if call, ok := hooks.lastCall(); !ok || call.Operation != wasm.OperationAtomicRefCAS || !reflect.DeepEqual(call.AncestorOrgIDs, f.ancestorChain) {
				t.Fatalf("AtomicRefCAS pushCtx = %+v (ok=%v)", call, ok)
			}
		})
	}
}

func TestRefWritePaths_AllowedWhenAllAncestorScopesAllow(t *testing.T) {
	hooks := &recordingScopeHookEvaluator{requireChain: true}
	f := setupRefWriteContractFixture(t, hooks, nil)
	tid := string(f.repoKey.TenantID)
	rid := string(f.repoKey.RepoID)

	// 1. CreateCommitAndUpdateRef succeeds with end-user actor.
	commitResp, err := f.client.CreateCommitAndUpdateRef(ctxWithActor("usr_alice"), &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       tid,
		RepoID:         rid,
		RefName:        "refs/heads/feat-web",
		ExpectedOldOID: "",
		CommitMessage:  "web commit on new branch",
		Files:          []rpc.CommitFileChange{{Path: "web.txt", Content: []byte("web\n")}},
	})
	if err != nil {
		t.Fatalf("CreateCommitAndUpdateRef: %v", err)
	}
	if commitResp.CommitOID == "" || commitResp.RefName != "refs/heads/feat-web" {
		t.Fatalf("unexpected commitResp: %+v", commitResp)
	}

	// 2. DeleteRef succeeds.
	if _, err := f.client.DeleteRef(ctxWithActor("usr_alice"), &rpc.DeleteRefRequest{
		TenantID: tid,
		RepoID:   rid,
		RefName:  "refs/heads/feat-web",
	}); err != nil {
		t.Fatalf("DeleteRef: %v", err)
	}

	// 3. AtomicRefCAS succeeds for fast-forward update on main.
	casResp, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  f.baseOID,
			NewOID:  f.ffHeadOID,
		}},
	})
	if err != nil || !casResp.Committed {
		t.Fatalf("AtomicRefCAS = (%+v, %v), want committed", casResp, err)
	}

	// 4. MergeRefs succeeds.
	if _, err := f.client.MergeRefs(ctxWithActor("usr_alice"), &rpc.MergeRefsRequest{
		TenantID: tid,
		RepoID:   rid,
		BaseRef:  "refs/heads/main",
		HeadRef:  "refs/heads/feat-clean",
		Strategy: "merge",
	}); err != nil {
		t.Fatalf("MergeRefs: %v", err)
	}

	// 5. git-receive-pack delete succeeds.
	respStr, err := runReceivePackDelete(t, f, "usr_alice", "refs/heads/feat-multi", f.multiHeadOID)
	if err != nil || !strings.Contains(respStr, "ok refs/heads/feat-multi") {
		t.Fatalf("receive-pack delete = (%q, %v), want ok", respStr, err)
	}
}

func TestRefWritePaths_ServiceCredentialsCannotBypassHooksWithoutMergeToken(t *testing.T) {
	hooks := &recordingScopeHookEvaluator{requireGateToken: true, requireChain: true}
	verifier := &stubMergeTokenVerifier{validToken: "tok_valid_123", decisionID: "dec_01JE"}
	f := setupRefWriteContractFixture(t, hooks, verifier)
	tid := string(f.repoKey.TenantID)
	rid := string(f.repoKey.RepoID)

	// svc:stravin-review cannot bypass hooks on MergeRefs or DeleteRef.
	if _, err := f.client.MergeRefs(ctxWithActor(ServiceActorReview), &rpc.MergeRefsRequest{
		TenantID: tid,
		RepoID:   rid,
		BaseRef:  "refs/heads/main",
		HeadRef:  "refs/heads/feat-clean",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("MergeRefs as svc:stravin-review code = %v, want FailedPrecondition", status.Code(err))
	}

	if _, err := f.client.DeleteRef(ctxWithActor(ServiceActorReview), &rpc.DeleteRefRequest{
		TenantID: tid,
		RepoID:   rid,
		RefName:  "refs/heads/feat-clean",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteRef as svc:stravin-review code = %v, want FailedPrecondition", status.Code(err))
	}

	// CreateCommitAndUpdateRef explicitly forbids svc:stravin-review and missing actor_id.
	for _, badActor := range []string{"", ServiceActorReview} {
		if _, err := f.client.CreateCommitAndUpdateRef(ctxWithActor(badActor), &rpc.CreateCommitAndUpdateRefRequest{
			TenantID:      tid,
			RepoID:        rid,
			RefName:       "refs/heads/main",
			CommitMessage: "should reject",
			Files:         []rpc.CommitFileChange{{Path: "x.txt", Content: []byte("x")}},
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("CreateCommitAndUpdateRef actor=%q code = %v, want PermissionDenied", badActor, status.Code(err))
		}
	}

	// svc:stravin-gate WITHOUT a Merge Token cannot bypass the hook chain.
	if _, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  f.baseOID,
			NewOID:  f.ffHeadOID,
		}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("AtomicRefCAS without merge token code = %v, want FailedPrecondition", status.Code(err))
	}

	// svc:stravin-gate WITH an invalid Merge Token is rejected with PermissionDenied.
	if _, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		MergeToken:    "tok_forged",
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  f.baseOID,
			NewOID:  f.ffHeadOID,
		}},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("AtomicRefCAS with forged token code = %v, want PermissionDenied", status.Code(err))
	}

	// svc:stravin-gate WITH a valid Merge Token receives verified GateAuthorization in PushContext and succeeds.
	resp, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		MergeToken:    "tok_valid_123",
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  f.baseOID,
			NewOID:  f.ffHeadOID,
		}},
	})
	if err != nil || !resp.Committed {
		t.Fatalf("AtomicRefCAS with valid merge token = (%+v, %v), want committed", resp, err)
	}
	call, _ := hooks.lastCall()
	if call.GateAuthorization == nil || !call.GateAuthorization.Verified || call.GateAuthorization.DecisionID != "dec_01JE" {
		t.Fatalf("unexpected GateAuthorization: %+v", call.GateAuthorization)
	}
}

func TestRefWritePaths_GateSpeculativeNamespaceRestrictedToGate(t *testing.T) {
	hooks := &recordingScopeHookEvaluator{}
	f := setupRefWriteContractFixture(t, hooks, nil)
	tid := string(f.repoKey.TenantID)
	rid := string(f.repoKey.RepoID)
	specRef := "refs/stravin/gate/main/qe_01JE"
	zeroOID := ddb.ZeroOIDForFormat(ddb.ObjectFormatSHA1)

	// Non-gate actor rejected on AtomicRefCAS.
	for _, actor := range []string{"", "usr_alice", ServiceActorReview} {
		if _, err := f.gateClient.AtomicRefCAS(ctxWithActor(actor), &rpc.AtomicRefCASRequest{
			TenantID:      tid,
			RepoID:        rid,
			ExpectedEpoch: 1,
			Updates: []rpc.RefTransition{{
				RefName: specRef,
				OldOID:  zeroOID,
				NewOID:  f.ffHeadOID,
			}},
		}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("AtomicRefCAS %s actor=%q code = %v, want PermissionDenied", specRef, actor, status.Code(err))
		}
	}

	// Non-gate actor rejected on CreateCommitAndUpdateRef.
	if _, err := f.client.CreateCommitAndUpdateRef(ctxWithActor("usr_alice"), &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:      tid,
		RepoID:        rid,
		RefName:       specRef,
		CommitMessage: "try speculative ref",
		Files:         []rpc.CommitFileChange{{Path: "x.txt", Content: []byte("x")}},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateCommitAndUpdateRef %s code = %v, want PermissionDenied", specRef, status.Code(err))
	}

	// Non-gate actor rejected on receive-pack.
	respStr, err := runReceivePackDelete(t, f, "usr_alice", specRef, f.ffHeadOID)
	if err != nil || !strings.Contains(respStr, "refs/stravin/gate/* writes are restricted") {
		t.Fatalf("receive-pack %s as usr_alice = (%q, %v), want gate restriction rejection", specRef, respStr, err)
	}

	// svc:stravin-gate IS allowed to create refs/stravin/gate/* via AtomicRefCAS.
	resp, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{
			RefName: specRef,
			OldOID:  zeroOID,
			NewOID:  f.ffHeadOID,
		}},
	})
	if err != nil || !resp.Committed {
		t.Fatalf("AtomicRefCAS %s as svc:stravin-gate = (%+v, %v), want committed", specRef, resp, err)
	}
}

func TestRefWritePaths_FailClosedOnMissingChainMetadata(t *testing.T) {
	hooks := &recordingScopeHookEvaluator{requireChain: true}
	f := setupRefWriteContractFixture(t, hooks, nil)
	tid := string(f.repoKey.TenantID)
	rid := string(f.repoKey.RepoID)

	// Clear AncestorOrgIDs on META to simulate missing chain metadata.
	f.metaStore.mu.Lock()
	meta := f.metaStore.metas[f.repoKey]
	meta.AncestorOrgIDs = nil
	f.metaStore.metas[f.repoKey] = meta
	f.metaStore.mu.Unlock()

	if _, err := f.client.DeleteRef(ctxWithActor("usr_alice"), &rpc.DeleteRefRequest{
		TenantID: tid,
		RepoID:   rid,
		RefName:  "refs/heads/feat-clean",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteRef missing chain code = %v, want FailedPrecondition", status.Code(err))
	}

	if _, err := f.gateClient.AtomicRefCAS(ctxWithActor(ServiceActorGate), &rpc.AtomicRefCASRequest{
		TenantID:      tid,
		RepoID:        rid,
		ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  f.baseOID,
			NewOID:  f.ffHeadOID,
		}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("AtomicRefCAS missing chain code = %v, want FailedPrecondition", status.Code(err))
	}
}
