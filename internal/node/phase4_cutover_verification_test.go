package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/admin"
	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

type phase4Harness struct {
	t               *testing.T
	base            *mergeTestFixture
	tid             string
	rid             string
	priv            ed25519.PrivateKey
	stores          *inMemoryRulesetStores
	policyCache     *ruleset.PolicyCache
	verdictStore    *recordingVerdictStore
	gitDataSrv      *GitDataServer
	recvHandler     *ReceivePackHandler
	claimsSignerKey ed25519.PrivateKey
	claimsKID       string
}

func newPhase4Harness(t *testing.T, policy *ruleset.PolicyData, ancestorOrgs []string, extraWasm HookEvaluator) *phase4Harness {
	t.Helper()

	priv, policyKeySet := newEd25519KeySet(t, "phase4-policy-kid")
	t.Cleanup(func() { _ = policyKeySet.Close() })

	verifier, err := ruleset.NewEnvelopeVerifier(policyKeySet, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	claimsPriv, claimsKeySet := newEd25519KeySet(t, "phase4-claims-kid")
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
	if policy != nil {
		stores.putSignedPolicy(t, priv, "phase4-policy-kid", *policy)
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
	composite := NewCompositeHookEvaluator(eval, extraWasm, nil)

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
	t.Cleanup(mat.Close)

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

	leaseStore := &contractLeaseStore{
		lease: ddb.RegionalWriteLease{
			Region:    "us-east-1",
			Epoch:     1,
			Mode:      lease.ModeActive,
			HolderID:  "ctrl-phase4",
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

	return &phase4Harness{
		t:               t,
		base:            base,
		tid:             tid,
		rid:             rid,
		priv:            priv,
		stores:          stores,
		policyCache:     policyCache,
		verdictStore:    verdictStore,
		gitDataSrv:      gitDataSrv,
		recvHandler:     recvHandler,
		claimsSignerKey: claimsPriv,
		claimsKID:       "phase4-claims-kid",
	}
}

func (h *phase4Harness) signClaimsToken(claims wasm.PrincipalClaims, ttl time.Duration) string {
	h.t.Helper()
	now := time.Now().UTC()
	payload := map[string]any{
		"iss":       "stravin-auth",
		"tenant_id": h.tid,
		"repo_id":   h.rid,
		"iat":       now.Unix(),
		"exp":       now.Add(ttl).Unix(),
		"principal": claims,
	}
	tok, err := jwks.SignEd25519CompactJWS(h.claimsKID, h.claimsSignerKey, payload)
	if err != nil {
		h.t.Fatalf("SignEd25519CompactJWS: %v", err)
	}
	return tok
}

func (h *phase4Harness) ctxWithClaims(claims wasm.PrincipalClaims, ttl time.Duration) context.Context {
	h.t.Helper()
	tok := h.signClaimsToken(claims, ttl)
	return metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, h.tid,
		rpc.HeaderRepoID, h.rid,
		rpc.HeaderActorID, claims.ActorID,
		rpc.HeaderScopedToken, tok,
		rpc.HeaderPrincipalClaims, tok,
		HeaderStatelessRPC, "true",
	))
}

func (h *phase4Harness) runReceivePack(ctx context.Context, actorID, oldOID, newOID, refName string, packBytes []byte) string {
	h.t.Helper()
	var reqBuf bytes.Buffer
	reqBuf.Write(EncodePktLine([]byte(fmt.Sprintf("%s %s %s\x00report-status\n", oldOID, newOID, refName))))
	reqBuf.Write(FlushPkt)
	if len(packBytes) > 0 {
		reqBuf.Write(packBytes)
	}
	stream := &memGitWireStream{
		ctx:        ctx,
		recvFrames: []*rpc.Frame{{Data: reqBuf.Bytes(), EOF: true}},
	}
	err := h.recvHandler.HandleReceivePack(ctx, rpc.RequestMeta{
		TenantID:  h.base.repoKey.TenantID,
		RepoID:    h.base.repoKey.RepoID,
		Operation: rpc.OpReceivePack,
		ActorID:   actorID,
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

func (h *phase4Harness) setRef(refName, oid string) {
	h.base.metaStore.mu.Lock()
	defer h.base.metaStore.mu.Unlock()
	refs := h.base.metaStore.refs[h.base.repoKey]
	for i := range refs {
		if refs[i].RefName == refName {
			refs[i].OID = oid
			h.base.metaStore.refs[h.base.repoKey] = refs
			return
		}
	}
	h.base.metaStore.refs[h.base.repoKey] = append(refs, ddb.RefState{RefName: refName, OID: oid})
}

func (h *phase4Harness) getRef(refName string) string {
	h.base.metaStore.mu.Lock()
	defer h.base.metaStore.mu.Unlock()
	for _, r := range h.base.metaStore.refs[h.base.repoKey] {
		if r.RefName == refName {
			return r.OID
		}
	}
	return ""
}

func buildSingleCommitPack(t *testing.T, parentOIDHex, content, msg string) (string, []byte) {
	t.Helper()
	var parent *pack.OID
	if parentOIDHex != "" && !ddb.IsZeroOID(parentOIDHex) {
		p, err := pack.ParseOID(parentOIDHex)
		if err != nil {
			t.Fatalf("ParseOID(%s): %v", parentOIDHex, err)
		}
		parent = &p
	}
	commitOID, _, rawPack := buildSyntheticCommitPack(t, content, msg, parent)
	return commitOID.String(), rawPack
}

// TestPhase4Cutover_BranchA1ParityAcrossAllFourRefWritePaths verifies ADR-0007 Phase 4 exit criteria:
// deletion, non_fast_forward, creation, and update Branch A1 rules are enforced identically across
// receive-pack, DeleteRef, CreateCommitAndUpdateRef, and MergeRefs.
func TestPhase4Cutover_BranchA1ParityAcrossAllFourRefWritePaths(t *testing.T) {
	base := setupMergeRefsFixture(t)
	tid := string(base.repoKey.TenantID)
	_ = base

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      tid,
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-a1-release",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/release/*"}},
				Rules: []ruleset.Rule{
					{RuleID: "r-del", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-nff", Type: ruleset.RuleNonFastForward, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
			{
				RulesetID:      "rs-a1-protected-create",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/protected/*"}},
				Rules: []ruleset.Rule{
					{RuleID: "r-create", Type: ruleset.RuleCreation, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
			{
				RulesetID:      "rs-a1-default-update",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
				Rules: []ruleset.Rule{
					{RuleID: "r-update", Type: ruleset.RuleUpdate, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
		},
	}

	h := newPhase4Harness(t, &policy, []string{"org_root"}, nil)
	// Seed release/v1 at baseOID so we can test deletion and non_fast_forward on it.
	h.setRef("refs/heads/release/v1", h.base.baseOID)

	devClaims := wasm.PrincipalClaims{ActorID: "usr_dev", ActorKind: "human", RepoRole: "write"}
	ctx := h.ctxWithClaims(devClaims, time.Minute)

	// 1. deletion parity: receive-pack AND DeleteRef both reject deleting refs/heads/release/v1.
	recvDelOut := h.runReceivePack(ctx, "usr_dev", h.base.baseOID, ddb.ZeroOID, "refs/heads/release/v1", nil)
	if !strings.Contains(recvDelOut, "ng refs/heads/release/v1") {
		t.Fatalf("receive-pack deletion of release/v1 should be rejected; got %q", recvDelOut)
	}
	if _, err := h.gitDataSrv.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: h.tid, RepoID: h.rid, RefName: "refs/heads/release/v1",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("DeleteRef(release/v1) err = %v, want FailedPrecondition", err)
	}

	// 2. non_fast_forward parity: receive-pack rejects force-push (diverged root commit) on release/v1,
	//    while allowing fast-forward push onto release/v1.
	divergedOID, divergedPack := buildSingleCommitPack(t, "", "diverged\n", "diverged root\n")
	recvNFFOut := h.runReceivePack(ctx, "usr_dev", h.base.baseOID, divergedOID, "refs/heads/release/v1", divergedPack)
	if !strings.Contains(recvNFFOut, "ng refs/heads/release/v1") {
		t.Fatalf("receive-pack non-fast-forward on release/v1 should be rejected; got %q", recvNFFOut)
	}
	ffOID, ffPack := buildSingleCommitPack(t, h.base.baseOID, "fast-forward\n", "ff commit\n")
	recvFFOut := h.runReceivePack(ctx, "usr_dev", h.base.baseOID, ffOID, "refs/heads/release/v1", ffPack)
	if !strings.Contains(recvFFOut, "ok refs/heads/release/v1") {
		t.Fatalf("receive-pack fast-forward on release/v1 should be allowed; got %q", recvFFOut)
	}

	// 3. creation parity: receive-pack AND CreateCommitAndUpdateRef both reject creating refs/heads/protected/new.
	newBranchOID, newBranchPack := buildSingleCommitPack(t, h.base.baseOID, "prot\n", "create protected\n")
	recvCreateOut := h.runReceivePack(ctx, "usr_dev", ddb.ZeroOID, newBranchOID, "refs/heads/protected/new", newBranchPack)
	if !strings.Contains(recvCreateOut, "ng refs/heads/protected/new") {
		t.Fatalf("receive-pack creation of protected/new should be rejected; got %q", recvCreateOut)
	}
	if _, err := h.gitDataSrv.CreateCommitAndUpdateRef(ctx, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       h.tid,
		RepoID:         h.rid,
		RefName:        "refs/heads/protected/new",
		ExpectedOldOID: "",
		AuthorName:     "Dev",
		AuthorEmail:    "dev@acme.io",
		CommitMessage:  "create protected branch",
		Files:          []rpc.CommitFileChange{{Path: "p.txt", Content: []byte("blocked\n")}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateCommitAndUpdateRef(protected/new) err = %v, want FailedPrecondition", err)
	}

	// 4. update parity: receive-pack, CreateCommitAndUpdateRef, AND MergeRefs all reject updating ~DEFAULT_BRANCH (refs/heads/main).
	mainUpdateOID, mainUpdatePack := buildSingleCommitPack(t, h.base.baseOID, "direct\n", "direct update\n")
	recvUpdOut := h.runReceivePack(ctx, "usr_dev", h.base.baseOID, mainUpdateOID, "refs/heads/main", mainUpdatePack)
	if !strings.Contains(recvUpdOut, "ng refs/heads/main") {
		t.Fatalf("receive-pack update of main should be rejected; got %q", recvUpdOut)
	}
	if _, err := h.gitDataSrv.CreateCommitAndUpdateRef(ctx, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       h.tid,
		RepoID:         h.rid,
		RefName:        "refs/heads/main",
		ExpectedOldOID: h.base.baseOID,
		AuthorName:     "Dev",
		AuthorEmail:    "dev@acme.io",
		CommitMessage:  "web commit on main",
		Files:          []rpc.CommitFileChange{{Path: "README.md", Content: []byte("blocked\n")}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CreateCommitAndUpdateRef(main) err = %v, want FailedPrecondition", err)
	}
	if _, err := h.gitDataSrv.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: h.tid, RepoID: h.rid, BaseRef: "refs/heads/main", HeadRef: "refs/heads/feat-clean", Strategy: "merge",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("MergeRefs(main) err = %v, want FailedPrecondition", err)
	}

	// Verify refs/heads/main was never mutated by any rejected path.
	if gotMain := h.getRef("refs/heads/main"); gotMain != h.base.baseOID {
		t.Fatalf("refs/heads/main = %s, want unchanged %s", gotMain, h.base.baseOID)
	}
}

// TestPhase4Cutover_RoleAndTeamChangesTakeEffectWithinClaimsTTLWithoutRepublish verifies
// that symbolic org_role and team rules evaluate live PrincipalClaims so role/team promotions
// and revocations take effect within the claims TTL without republishing PolicyData.
func TestPhase4Cutover_RoleAndTeamChangesTakeEffectWithinClaimsTTLWithoutRepublish(t *testing.T) {
	requireReason := false
	base := setupMergeRefsFixture(t)
	tid := string(base.repoKey.TenantID)
	_ = base

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      tid,
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:           "rs-symbolic-roles",
				PolicyVersion:       1,
				TargetCategory:      ruleset.CategoryBranch,
				Enforcement:         ruleset.EnforcementActive,
				RepoTarget:          &ruleset.RepoTarget{MatchAll: true},
				RefSelector:         ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch, "refs/heads/release/*"}},
				RequireBypassReason: &requireReason,
				Rules: []ruleset.Rule{
					{
						RuleID:       "r-admin-update",
						Type:         ruleset.RuleUpdate,
						BypassPolicy: ruleset.BypassPolicyOverride,
						BypassActors: []ruleset.BypassActor{
							{ActorType: ruleset.ActorTypeOrgRole, ActorRef: "admin", BypassMode: ruleset.BypassModeAlways},
						},
					},
					{
						RuleID:       "r-team-create",
						Type:         ruleset.RuleCreation,
						BypassPolicy: ruleset.BypassPolicyOverride,
						BypassActors: []ruleset.BypassActor{
							{ActorType: ruleset.ActorTypeTeam, ActorRef: "team-release", BypassMode: ruleset.BypassModeAlways},
						},
					},
				},
			},
		},
	}

	h := newPhase4Harness(t, &policy, []string{"org_root"}, nil)
	initialBundleSHA := h.stores.pointers[ruleset.ScopeKey{
		TenantID: tid, ScopeType: ruleset.ScopeTypeOrg, ScopeID: "org_root",
	}].BundleSHA256

	// Phase 1: Alice is a plain org member with no team memberships (claims_epoch=1) -> rejected.
	epoch1Claims := wasm.PrincipalClaims{
		ActorID:     "usr_alice",
		ActorKind:   "human",
		OrgRoles:    []wasm.OrgRole{{OrgID: "org_root", Role: "member"}},
		RepoRole:    "write",
		ClaimsEpoch: 1,
	}
	ctx1 := h.ctxWithClaims(epoch1Claims, time.Minute)
	if _, err := h.gitDataSrv.CreateCommitAndUpdateRef(ctx1, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       h.tid,
		RepoID:         h.rid,
		RefName:        "refs/heads/release/v2",
		ExpectedOldOID: "",
		AuthorName:     "Alice",
		AuthorEmail:    "alice@acme.io",
		CommitMessage:  "cut release v2",
		Files:          []rpc.CommitFileChange{{Path: "VERSION", Content: []byte("2.0.0\n")}},
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("epoch1 CreateCommitAndUpdateRef(release/v2) err = %v, want FailedPrecondition", err)
	}
	if _, err := h.gitDataSrv.MergeRefs(ctx1, &rpc.MergeRefsRequest{
		TenantID: h.tid, RepoID: h.rid, BaseRef: "refs/heads/main", HeadRef: "refs/heads/feat-clean", Strategy: "merge",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("epoch1 MergeRefs(main) err = %v, want FailedPrecondition", err)
	}

	// Phase 2: Alice is promoted to org_root admin + added to team-release (claims_epoch=2).
	// ZERO PolicyData republishes occur; bundle_sha256 is identical.
	epoch2Claims := wasm.PrincipalClaims{
		ActorID:     "usr_alice",
		ActorKind:   "human",
		OrgRoles:    []wasm.OrgRole{{OrgID: "org_root", Role: "admin"}},
		RepoRole:    "admin",
		TeamIDs:     []string{"team-release"},
		ClaimsEpoch: 2,
	}
	ctx2 := h.ctxWithClaims(epoch2Claims, time.Minute)
	if _, err := h.gitDataSrv.CreateCommitAndUpdateRef(ctx2, &rpc.CreateCommitAndUpdateRefRequest{
		TenantID:       h.tid,
		RepoID:         h.rid,
		RefName:        "refs/heads/release/v2",
		ExpectedOldOID: "",
		AuthorName:     "Alice",
		AuthorEmail:    "alice@acme.io",
		CommitMessage:  "cut release v2",
		Files:          []rpc.CommitFileChange{{Path: "VERSION", Content: []byte("2.0.0\n")}},
	}); err != nil {
		t.Fatalf("epoch2 CreateCommitAndUpdateRef(release/v2) unexpected err: %v", err)
	}
	if _, err := h.gitDataSrv.MergeRefs(ctx2, &rpc.MergeRefsRequest{
		TenantID: h.tid, RepoID: h.rid, BaseRef: "refs/heads/main", HeadRef: "refs/heads/feat-clean", Strategy: "merge",
	}); err != nil {
		t.Fatalf("epoch2 MergeRefs(main) unexpected err: %v", err)
	}

	// Phase 3: Alice's role/team are revoked (claims_epoch=3), still without republishing PolicyData.
	epoch3Claims := wasm.PrincipalClaims{
		ActorID:     "usr_alice",
		ActorKind:   "human",
		OrgRoles:    []wasm.OrgRole{{OrgID: "org_root", Role: "member"}},
		RepoRole:    "write",
		ClaimsEpoch: 3,
	}
	ctx3 := h.ctxWithClaims(epoch3Claims, time.Minute)
	curMain := h.getRef("refs/heads/main")
	revokedOID, revokedPack := buildSingleCommitPack(t, curMain, "nope\n", "after revoke\n")
	recvOut := h.runReceivePack(ctx3, "usr_alice", curMain, revokedOID, "refs/heads/main", revokedPack)
	if !strings.Contains(recvOut, "ng refs/heads/main") {
		t.Fatalf("epoch3 receive-pack after role revocation should be rejected; got %q", recvOut)
	}

	// Confirm PolicyData was never republished.
	afterBundleSHA := h.stores.pointers[ruleset.ScopeKey{
		TenantID: tid, ScopeType: ruleset.ScopeTypeOrg, ScopeID: "org_root",
	}].BundleSHA256
	if afterBundleSHA != initialBundleSHA {
		t.Fatalf("PolicyData bundle_sha256 changed (%s -> %s); role changes must not require republish", initialBundleSHA, afterBundleSHA)
	}
}

type legacyWasmRepoSwitch struct {
	mu      sync.RWMutex
	enabled map[string]bool
	calls   map[string]*atomic.Int64
}

func newLegacyWasmRepoSwitch(repos ...string) *legacyWasmRepoSwitch {
	s := &legacyWasmRepoSwitch{
		enabled: make(map[string]bool, len(repos)),
		calls:   make(map[string]*atomic.Int64, len(repos)),
	}
	for _, r := range repos {
		s.enabled[r] = true
		s.calls[r] = &atomic.Int64{}
	}
	return s
}

func (s *legacyWasmRepoSwitch) Disable(repoID string) {
	s.mu.Lock()
	s.enabled[repoID] = false
	s.mu.Unlock()
}

func (s *legacyWasmRepoSwitch) Calls(repoID string) int64 {
	s.mu.RLock()
	c := s.calls[repoID]
	s.mu.RUnlock()
	if c == nil {
		return 0
	}
	return c.Load()
}

func (s *legacyWasmRepoSwitch) EvaluatePush(_ context.Context, pushCtx wasm.PushContext, _ wasm.ObjectReader) (wasm.PipelineResult, error) {
	s.mu.RLock()
	on := s.enabled[pushCtx.RepoID]
	counter := s.calls[pushCtx.RepoID]
	s.mu.RUnlock()
	if !on {
		return wasm.PipelineResult{Allowed: true}, nil
	}
	if counter != nil {
		counter.Add(1)
	}
	for _, u := range pushCtx.Updates {
		if u.Ref == "refs/heads/main" && ddb.IsZeroOID(u.EffectiveNewOIDHex()) {
			return wasm.PipelineResult{
				Allowed:    false,
				RejectedBy: "legacy-wasm-branch-protect",
				Message:    "legacy wasm hook blocked main deletion",
			}, nil
		}
	}
	return wasm.PipelineResult{Allowed: true}, nil
}

// TestPhase4Cutover_PerRepoSwitchFromLegacyWasmToNativeLeavesZeroGap verifies that
// cutting over one repository from legacy Wasm branch-protection hooks to the native
// ruleset chain (publish PolicyData -> refresh active node -> remove legacy Wasm hook)
// leaves zero enforcement gaps while keeping non-cutover repos protected by legacy Wasm.
func TestPhase4Cutover_PerRepoSwitchFromLegacyWasmToNativeLeavesZeroGap(t *testing.T) {
	priv, keySet := newEd25519KeySet(t, "cutover-kid")
	defer func() { _ = keySet.Close() }()

	verifier, err := ruleset.NewEnvelopeVerifier(keySet, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}

	stores := newInMemoryRulesetStores()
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

	legacy := newLegacyWasmRepoSwitch("repo-cutover", "repo-legacy")
	composite := NewCompositeHookEvaluator(eval, legacy, nil)

	deleteMainCtx := func(repoID string) wasm.PushContext {
		return wasm.PushContext{
			TenantID:      "acme",
			RepoID:        repoID,
			DefaultBranch: "refs/heads/main",
			Operation:     wasm.OperationDeleteRef,
			ActorID:       "usr_dev",
			Updates: []wasm.RefUpdate{{
				Ref:       "refs/heads/main",
				OldOIDHex: strings.Repeat("a", 40),
				NewOIDHex: ddb.ZeroOID,
			}},
		}
	}

	// Stage 1 (pre-cutover): both repos protected by legacy Wasm hook.
	resCutover, err := composite.EvaluatePush(context.Background(), deleteMainCtx("repo-cutover"), nil)
	if err != nil || resCutover.Allowed || resCutover.RejectedBy != "legacy-wasm-branch-protect" {
		t.Fatalf("stage 1 repo-cutover = (%+v, %v), want legacy reject", resCutover, err)
	}
	resLegacy, err := composite.EvaluatePush(context.Background(), deleteMainCtx("repo-legacy"), nil)
	if err != nil || resLegacy.Allowed || resLegacy.RejectedBy != "legacy-wasm-branch-protect" {
		t.Fatalf("stage 1 repo-legacy = (%+v, %v), want legacy reject", resLegacy, err)
	}

	// Stage 2 (cutover repo-cutover via ConfigureRulesetPolicy + RefreshActive):
	// Native chain takes over and short-circuits before legacy Wasm; repo-legacy stays on legacy Wasm.
	adminDDB := &cutoverAdminDDB{stores: stores}
	adminS3 := &cutoverAdminS3{stores: stores}
	adminSvc, err := admin.NewService(adminDDB, adminS3, nil, admin.WithPolicyVerifier(verifier))
	if err != nil {
		t.Fatalf("admin.NewService: %v", err)
	}
	envBytes, _, err := ruleset.SignPolicyEnvelopeEd25519(ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "repo-cutover",
		Rulesets: []ruleset.Ruleset{{
			RulesetID:      "rs-native-main-protect",
			PolicyVersion:  1,
			TargetCategory: ruleset.CategoryBranch,
			Enforcement:    ruleset.EnforcementActive,
			RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
			Rules: []ruleset.Rule{
				{RuleID: "r-del", Type: ruleset.RuleDeletion, BypassPolicy: ruleset.BypassPolicyNone},
			},
		}},
	}, "cutover-kid", priv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	if _, err := adminSvc.ConfigureRulesetPolicy(context.Background(), admin.ConfigureRulesetPolicyInput{
		TenantID:       "acme",
		ScopeType:      ruleset.ScopeTypeRepo,
		ScopeID:        "repo-cutover",
		PolicyEnvelope: envBytes,
	}); err != nil {
		t.Fatalf("ConfigureRulesetPolicy: %v", err)
	}
	if err := policyCache.RefreshActive(context.Background()); err != nil {
		t.Fatalf("RefreshActive: %v", err)
	}

	legacyCallsBeforeStage2 := legacy.Calls("repo-cutover")
	resCutover, err = composite.EvaluatePush(context.Background(), deleteMainCtx("repo-cutover"), nil)
	if err != nil || resCutover.Allowed || !resCutover.RulesetEvaluated {
		t.Fatalf("stage 2 repo-cutover = (%+v, %v), want native ruleset reject", resCutover, err)
	}
	if legacy.Calls("repo-cutover") != legacyCallsBeforeStage2 {
		t.Fatalf("stage 2 repo-cutover invoked legacy Wasm hook despite native reject")
	}

	// Stage 3 (remove legacy Wasm hook on repo-cutover under concurrent traffic):
	// 0 allowed deletions across the transition window; repo-legacy remains protected.
	var allowedGaps atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				r, evalErr := composite.EvaluatePush(context.Background(), deleteMainCtx("repo-cutover"), nil)
				if evalErr != nil || r.Allowed {
					allowedGaps.Add(1)
				}
			}
		}()
	}
	legacy.Disable("repo-cutover")
	wg.Wait()

	if gaps := allowedGaps.Load(); gaps != 0 {
		t.Fatalf("observed %d enforcement gaps during per-repo legacy hook removal, want 0", gaps)
	}

	resLegacyAfter, err := composite.EvaluatePush(context.Background(), deleteMainCtx("repo-legacy"), nil)
	if err != nil || resLegacyAfter.Allowed || resLegacyAfter.RejectedBy != "legacy-wasm-branch-protect" {
		t.Fatalf("stage 3 repo-legacy = (%+v, %v), want legacy Wasm still active", resLegacyAfter, err)
	}
}

type cutoverAdminDDB struct {
	stores *inMemoryRulesetStores
}

func (s *cutoverAdminDDB) CreateMeta(_ context.Context, _ ddb.RepoMeta) error { return nil }
func (s *cutoverAdminDDB) GetRepoHooks(_ context.Context, _ tenant.RepoKey) ([]ddb.HookConfig, error) {
	return nil, nil
}
func (s *cutoverAdminDDB) PutRepoHooks(_ context.Context, _ tenant.RepoKey, _ []ddb.HookConfig) error {
	return nil
}
func (s *cutoverAdminDDB) GetWebhooks(_ context.Context, _ tenant.RepoKey) ([]ddb.WebhookConfig, error) {
	return nil, nil
}
func (s *cutoverAdminDDB) PutWebhooks(_ context.Context, _ tenant.RepoKey, _ []ddb.WebhookConfig) error {
	return nil
}
func (s *cutoverAdminDDB) PutRulesetPolicy(_ context.Context, ptr ddb.RulesetPolicyPointer) error {
	sc := ruleset.ScopeKey{
		TenantID:  string(ptr.TenantID),
		ScopeType: ptr.ScopeType,
		ScopeID:   ptr.ScopeID,
	}
	s.stores.pointers[sc] = ruleset.PolicyPointer{
		Scope:        sc,
		BundleSHA256: ptr.BundleSHA256,
		S3Key:        ptr.S3Key,
	}
	return nil
}

type cutoverAdminS3 struct {
	stores *inMemoryRulesetStores
}

func (s *cutoverAdminS3) PutWasmHook(_ context.Context, _ string, _ []byte) error { return nil }
func (s *cutoverAdminS3) PutRulesetPolicy(_ context.Context, sha string, doc []byte) error {
	s.stores.docs[sha] = append([]byte(nil), doc...)
	return nil
}
