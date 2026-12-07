package node

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

// MergeTokenVerifier is the narrow seam for verifying signed Gate Merge Tokens
// attached to GateOps.AtomicRefCAS requests (ADR-0007 §0.2).
type MergeTokenVerifier interface {
	VerifyMergeToken(ctx context.Context, token string, repo tenant.RepoKey, updates []ddb.RefUpdate) (*wasm.GateAuthorization, error)
}

// GateOpsServerConfig configures the stravin.core.v1.GateOps gRPC service on stravin-node.
type GateOpsServerConfig struct {
	Materializer        *Materializer
	Committer           PushCommitter
	LeaseRefresher      *LeaseRefresher
	HookEngine          HookEvaluator
	VerdictOutbox       *VerdictOutbox
	SignatureVerifier   *wasm.SignatureVerifier
	MergeTokenVerifier  MergeTokenVerifier
	ProtectedRefs       ProtectedRefChecker
	ScopedTokenVerifier PrincipalClaimsVerifier
	Telemetry           *telemetry.Provider
	Metrics             *Metrics
	Logger              *slog.Logger
	Region              string
}

// GateOpsServer implements rpc.GateOpsHandler with epoch fencing, refs/stravin/gate/*
// namespace enforcement, and full ruleset hook chain evaluation.
type GateOpsServer struct {
	materializer        *Materializer
	committer           PushCommitter
	leaseRefresher      *LeaseRefresher
	hookEngine          HookEvaluator
	verdictOutbox       *VerdictOutbox
	sigVerifier         *wasm.SignatureVerifier
	mergeTokenVerifier  MergeTokenVerifier
	protectedRefs       ProtectedRefChecker
	scopedTokenVerifier PrincipalClaimsVerifier
	region              lease.Region
	tracer              trace.Tracer
	metrics             *Metrics
	logger              *slog.Logger
}

var _ rpc.GateOpsHandler = (*GateOpsServer)(nil)

// NewGateOpsServer constructs a GateOps gRPC handler.
func NewGateOpsServer(cfg GateOpsServerConfig) (*GateOpsServer, error) {
	if cfg.Materializer == nil {
		return nil, errors.New("node: materializer is required for GateOpsServer")
	}
	if cfg.Committer == nil {
		return nil, errors.New("node: committer is required for GateOpsServer")
	}
	tp := cfg.Telemetry
	if tp == nil {
		tp = telemetry.NewNoopProvider()
	}
	metrics := cfg.Metrics
	if metrics == nil {
		metrics = NewMetrics(tp, cfg.Region)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &GateOpsServer{
		materializer:        cfg.Materializer,
		committer:           cfg.Committer,
		leaseRefresher:      cfg.LeaseRefresher,
		hookEngine:          cfg.HookEngine,
		verdictOutbox:       cfg.VerdictOutbox,
		sigVerifier:         cfg.SignatureVerifier,
		mergeTokenVerifier:  cfg.MergeTokenVerifier,
		protectedRefs:       cfg.ProtectedRefs,
		scopedTokenVerifier: cfg.ScopedTokenVerifier,
		region:              lease.Region(strings.TrimSpace(cfg.Region)),
		tracer:              tp.Tracer("stravin-node"),
		metrics:             metrics,
		logger:              logger,
	}, nil
}

// AtomicRefCAS atomically applies up to ddb.MaxAtomicPushRefs ref transitions fenced by
// expected_epoch and evaluated by the full ancestor ruleset hook chain.
func (s *GateOpsServer) AtomicRefCAS(ctx context.Context, req *rpc.AtomicRefCASRequest) (*rpc.AtomicRefCASResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gateops: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gateops.atomic_ref_cas", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gateops_atomic_ref_cas").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleAtomicRefCAS(ctx, repoKey, req)
	if err != nil {
		recordSpanError(span, err)
	}
	if s.metrics != nil {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		s.metrics.RecordRequest(ctx, "gateops_atomic_ref_cas", outcome, time.Since(start))
	}
	return resp, err
}

func (s *GateOpsServer) handleAtomicRefCAS(
	ctx context.Context,
	repoKey tenant.RepoKey,
	req *rpc.AtomicRefCASRequest,
) (*rpc.AtomicRefCASResponse, error) {
	if len(req.Updates) == 0 {
		return nil, status.Error(codes.InvalidArgument, "gateops: at least one ref transition is required")
	}
	if len(req.Updates) > ddb.MaxAtomicPushRefs {
		return nil, status.Errorf(codes.InvalidArgument, "gateops: updates exceed max atomic ref limit (%d)", ddb.MaxAtomicPushRefs)
	}

	cmds := make([]ddb.RefUpdate, 0, len(req.Updates))
	for _, u := range req.Updates {
		refName := strings.TrimSpace(u.RefName)
		if !isSafeRefName(refName) {
			return nil, status.Errorf(codes.InvalidArgument, "gateops: invalid ref_name %q", u.RefName)
		}
		cmds = append(cmds, ddb.RefUpdate{
			RefName: refName,
			OldOID:  strings.TrimSpace(u.OldOID),
			NewOID:  strings.TrimSpace(u.NewOID),
		})
	}

	actorID := rpc.ActorIDFromContext(ctx)
	if gateErr := validateGateRefWriteAuthorization(cmds, actorID); gateErr != nil {
		return nil, status.Errorf(codes.PermissionDenied, "gateops: %v", gateErr)
	}

	var currentLease ddb.RegionalWriteLease
	if s.leaseRefresher != nil {
		if err := s.leaseRefresher.CheckWriteAllowed(); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gateops: regional write lease unavailable: %v", err)
		}
		var err error
		currentLease, err = s.leaseRefresher.Current()
		if err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gateops: regional write lease unavailable: %v", err)
		}
	}

	repoMeta, currentRefs, checkCollisions, err := s.materializer.LoadAuthoritativeRefsForCommands(ctx, repoKey, cmds)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}

	objFormat := repoMeta.EffectiveObjectFormat()
	for _, c := range cmds {
		if err := ddb.ValidateOIDForFormat(c.OldOID, objFormat); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "gateops: invalid old_oid for %s: %v", c.RefName, err)
		}
		if err := ddb.ValidateOIDForFormat(c.NewOID, objFormat); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "gateops: invalid new_oid for %s: %v", c.RefName, err)
		}
	}

	if repoMeta.WriteState != lease.ModeActive {
		return nil, status.Errorf(codes.FailedPrecondition, "gateops: repository %s write state is %s", repoKey, repoMeta.WriteState)
	}
	if s.region != "" && repoMeta.HomeRegion != s.region {
		return nil, status.Errorf(codes.FailedPrecondition, "gateops: region %s is not home region %s for %s", s.region, repoMeta.HomeRegion, repoKey)
	}
	if req.ExpectedEpoch > 0 && lease.Epoch(req.ExpectedEpoch) != repoMeta.FailoverEpoch {
		return nil, status.Errorf(codes.FailedPrecondition, "gateops: EPOCH_CONFLICT (expected %d, current %d)", req.ExpectedEpoch, repoMeta.FailoverEpoch)
	}
	if s.leaseRefresher != nil {
		if err := s.leaseRefresher.CheckEpochFence(repoMeta.FailoverEpoch); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gateops: EPOCH_CONFLICT: %v", err)
		}
	}

	if stale := findStaleRefUpdates(cmds, currentRefs); len(stale) > 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "gateops: REF_CONFLICT (%d stale ref updates)", len(stale))
	}
	if checkCollisions {
		if collisions := findRefCollisions(cmds, currentRefs); len(collisions) > 0 {
			return nil, status.Errorf(codes.FailedPrecondition, "gateops: ref/directory collision (%v)", collisions)
		}
	}

	traceParent := telemetry.TraceparentFromContext(ctx)
	var gateAuth *wasm.GateAuthorization
	if token := strings.TrimSpace(req.MergeToken); token != "" {
		if s.mergeTokenVerifier == nil {
			if s.verdictOutbox != nil {
				s.recordGateOpsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: merge token verifier not configured")
			}
			return nil, status.Error(codes.PermissionDenied, "gateops: MERGE_TOKEN_INVALID: merge token verifier not configured")
		}
		verified, err := s.mergeTokenVerifier.VerifyMergeToken(ctx, token, repoKey, cmds)
		if err != nil {
			if s.verdictOutbox != nil {
				s.recordGateOpsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: "+err.Error())
			}
			return nil, status.Errorf(codes.PermissionDenied, "gateops: MERGE_TOKEN_INVALID: %v", err)
		}
		gateAuth = verified
	}

	if s.protectedRefs != nil {
		for _, c := range cmds {
			if strings.HasPrefix(c.RefName, GateRefPrefix) {
				continue
			}
			protected, protErr := s.protectedRefs.IsProtectedRef(ctx, repoKey, repoMeta, c.RefName)
			if protErr != nil {
				return nil, status.Errorf(codes.FailedPrecondition, "gateops: MERGE_TOKEN_REQUIRED: check protected ref %s: %v", c.RefName, protErr)
			}
			if protected && (gateAuth == nil || !gateAuth.Verified || gateAuth.TargetRef != c.RefName) {
				if s.verdictOutbox != nil {
					s.recordGateOpsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_REQUIRED")
				}
				return nil, status.Errorf(codes.PermissionDenied, "gateops: MERGE_TOKEN_REQUIRED: protected ref %s requires a valid Gate Merge Token", c.RefName)
			}
		}
	}

	// ADR-0007 §0.2 step 6 & §5.1: a valid Gate Merge Token skips principal-claims
	// resolution altogether (svc:stravin-gate + gate_authorization is the whole identity).
	var principalClaims *wasm.PrincipalClaims
	if gateAuth == nil || !gateAuth.Verified {
		if scopedTok := rpc.ScopedTokenFromContext(ctx); scopedTok != "" && s.scopedTokenVerifier != nil {
			claims, claimsErr := s.scopedTokenVerifier.VerifyPrincipalClaims(ctx, scopedTok, repoKey)
			if claimsErr != nil {
				return nil, status.Errorf(codes.PermissionDenied, "gateops: invalid scoped principal token: %v", claimsErr)
			}
			principalClaims = claims
			if claims != nil && claims.ActorID != "" {
				actorID = claims.ActorID
			}
		}
	}

	var reader wasm.ObjectReader
	if s.hookEngine != nil && hasNonDeleteRefUpdate(cmds) {
		handle, syncErr := s.materializer.SyncPacksAndPin(ctx, repoKey, repoMeta)
		if syncErr != nil {
			return nil, mapSyncError(repoKey, syncErr)
		}
		defer handle.Release()
		packReader := pack.NewPackReader(nil, handle.BaseResolver())
		reader = NewPackObjectReaderAdapterWithSignatures(packReader, s.sigVerifier, string(repoKey.TenantID))
	}

	pushCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:              repoKey,
		Meta:              repoMeta,
		ActorID:           actorID,
		Principal:         principalClaims,
		Operation:         wasm.OperationAtomicRefCAS,
		GateAuthorization: gateAuth,
		Updates:           cmds,
	})
	hookRes, err := evaluateRefWriteHooks(ctx, s.hookEngine, s.verdictOutbox, repoKey, repoMeta, traceParent, pushCtx, reader)
	if err != nil {
		return nil, err
	}

	originRegion := s.region
	if originRegion == "" {
		originRegion = repoMeta.HomeRegion
	}
	commitEpoch := currentLease.Epoch
	if commitEpoch == 0 {
		commitEpoch = repoMeta.FailoverEpoch
	}

	var decisionID string
	if gateAuth != nil && gateAuth.Verified {
		decisionID = gateAuth.DecisionID
	}

	if _, err := s.committer.CommitPush(ctx, ddb.CommitPushInput{
		Repo:           repoKey,
		RefShards:      repoMeta.RefShards,
		ManifestShards: repoMeta.ManifestShards,
		Epoch:          commitEpoch,
		OriginRegion:   originRegion,
		TraceParent:    traceParent,
		DecisionID:     decisionID,
		ObjectFormat:   objFormat,
		Updates:        cmds,
		MergeTokenJTI:  mergeTokenJTIFromAuth(gateAuth),
		Verdict:        BuildAcceptedVerdict(pushCtx, hookRes, time.Now().UTC()),
	}); err != nil {
		if errors.Is(err, ddb.ErrMergeTokenReplayed) {
			if s.verdictOutbox != nil {
				s.recordGateOpsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: merge token jti already used")
			}
			return nil, status.Error(codes.PermissionDenied, "gateops: MERGE_TOKEN_INVALID: merge token jti already used")
		}
		if errors.Is(err, ddb.ErrRefCASConflict) {
			return nil, status.Errorf(codes.FailedPrecondition, "gateops: REF_CONFLICT while committing %s", repoKey)
		}
		return nil, status.Errorf(codes.Internal, "gateops: commit atomic ref CAS %s: %v", repoKey, err)
	}
	s.materializer.RecordLocalPush(repoKey, repoMeta.RefVersion, repoMeta.ManifestVersion, cmds, false)

	applied := make([]rpc.RefTransition, 0, len(cmds))
	for _, c := range cmds {
		applied = append(applied, rpc.RefTransition{
			RefName: c.RefName,
			OldOID:  c.OldOID,
			NewOID:  c.NewOID,
		})
	}
	return &rpc.AtomicRefCASResponse{
		Committed: true,
		Epoch:     uint64(commitEpoch),
		Updates:   applied,
	}, nil
}

func (s *GateOpsServer) recordGateOpsRejection(
	ctx context.Context,
	repoKey tenant.RepoKey,
	repoMeta ddb.RepoMeta,
	traceParent string,
	actorID string,
	cmds []ddb.RefUpdate,
	reason string,
) {
	rejectCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      repoKey,
		Meta:      repoMeta,
		ActorID:   actorID,
		Operation: wasm.OperationAtomicRefCAS,
		Updates:   cmds,
	})
	s.verdictOutbox.RecordRejection(ctx, repoKey, repoMeta.RefShards, traceParent, rejectCtx, wasm.PipelineResult{
		Allowed:      false,
		RejectedBy:   "merge_token_guard",
		Message:      reason,
		ProtectedRef: true,
	}, reason)
}

func hasNonDeleteRefUpdate(cmds []ddb.RefUpdate) bool {
	for _, c := range cmds {
		if !ddb.IsZeroOID(c.NewOID) {
			return true
		}
	}
	return false
}
