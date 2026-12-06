package node

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

// DeleteRef atomically deletes a branch or tag ref via Ref-CAS and updates the local
// materializer ref cache so ListRefs and git fetch immediately observe the deletion.
func (s *GitDataServer) DeleteRef(ctx context.Context, req *rpc.DeleteRefRequest) (*rpc.DeleteRefResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.delete_ref", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_delete_ref").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleDeleteRef(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_delete_ref", start, err)
	return resp, err
}

func (s *GitDataServer) handleDeleteRef(ctx context.Context, repoKey tenant.RepoKey, req *rpc.DeleteRefRequest) (*rpc.DeleteRefResponse, error) {
	if s.committer == nil {
		return nil, status.Error(codes.Unimplemented, "gitdata: DeleteRef write persistence is not configured")
	}

	refName, expectedOID, err := normalizeAndValidateDeleteRefRequest(req)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "gitdata: %v", err)
	}

	var currentLease ddb.RegionalWriteLease
	if s.leaseRefresher != nil {
		if err := s.leaseRefresher.CheckWriteAllowed(); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: regional write lease unavailable: %v", err)
		}
		currentLease, err = s.leaseRefresher.Current()
		if err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: regional write lease unavailable: %v", err)
		}
	}

	repoMeta, refs, err := s.materializer.LoadAuthoritativeRefs(ctx, repoKey)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}
	if repoMeta.WriteState != lease.ModeActive {
		return nil, status.Errorf(codes.FailedPrecondition, "gitdata: repository %s write state is %s", repoKey, repoMeta.WriteState)
	}
	if s.region != "" && repoMeta.HomeRegion != s.region {
		return nil, status.Errorf(codes.FailedPrecondition, "gitdata: region %s is not home region %s for %s", s.region, repoMeta.HomeRegion, repoKey)
	}
	if s.leaseRefresher != nil {
		if err := s.leaseRefresher.CheckEpochFence(repoMeta.FailoverEpoch); err != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: failover_epoch fenced: %v", err)
		}
	}

	currentOID, found := findRefOID(refs, refName)
	if !found {
		return nil, status.Errorf(codes.NotFound, "gitdata: ref %q not found", refName)
	}
	if expectedOID != "" && currentOID != expectedOID {
		return nil, status.Errorf(codes.FailedPrecondition, "gitdata: ref %q is at %s, expected %s", refName, currentOID, expectedOID)
	}

	objFormat := repoMeta.EffectiveObjectFormat()
	originRegion := s.region
	if originRegion == "" {
		originRegion = repoMeta.HomeRegion
	}
	commitEpoch := currentLease.Epoch
	if commitEpoch == 0 {
		commitEpoch = repoMeta.FailoverEpoch
	}

	cmds := []ddb.RefUpdate{
		{
			RefName: refName,
			OldOID:  currentOID,
			NewOID:  ddb.ZeroOIDForFormat(objFormat),
		},
	}

	principalClaims, actorID, claimsErr := s.resolveScopedPrincipal(ctx, repoKey)
	if claimsErr != nil {
		return nil, claimsErr
	}
	if gateErr := validateGateRefWriteAuthorization(cmds, actorID); gateErr != nil {
		return nil, status.Errorf(codes.PermissionDenied, "gitdata: %v", gateErr)
	}

	traceParent := telemetry.TraceparentFromContext(ctx)
	pushCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      repoKey,
		Meta:      repoMeta,
		ActorID:   actorID,
		Principal: principalClaims,
		Operation: wasm.OperationDeleteRef,
		Updates:   cmds,
	})
	hookRes, err := evaluateRefWriteHooks(ctx, s.hookEngine, s.verdictOutbox, repoKey, repoMeta, traceParent, pushCtx, nil)
	if err != nil {
		return nil, err
	}

	if _, err := s.committer.CommitPush(ctx, ddb.CommitPushInput{
		Repo:           repoKey,
		RefShards:      repoMeta.RefShards,
		ManifestShards: repoMeta.ManifestShards,
		Epoch:          commitEpoch,
		OriginRegion:   originRegion,
		TraceParent:    traceParent,
		ObjectFormat:   objFormat,
		Updates:        cmds,
		Verdict:        BuildAcceptedVerdict(pushCtx, hookRes, time.Now().UTC()),
	}); err != nil {
		if errors.Is(err, ddb.ErrRefCASConflict) {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: ref CAS conflict while deleting %s", refName)
		}
		return nil, status.Errorf(codes.Internal, "gitdata: commit delete ref %s: %v", repoKey, err)
	}
	s.materializer.RecordLocalPush(repoKey, repoMeta.RefVersion, repoMeta.ManifestVersion, cmds, false)

	return &rpc.DeleteRefResponse{
		Deleted:     true,
		RefName:     refName,
		PreviousOID: currentOID,
	}, nil
}

func findRefOID(refs []ddb.RefState, refName string) (string, bool) {
	for _, r := range refs {
		if r.RefName == refName {
			return r.OID, true
		}
	}
	return "", false
}

func normalizeAndValidateDeleteRefRequest(req *rpc.DeleteRefRequest) (refName, expectedOID string, err error) {
	refName, err = normalizeDeletableRef("ref_name", req.RefName)
	if err != nil {
		return "", "", err
	}
	expectedOID = strings.TrimSpace(req.ExpectedOID)
	if expectedOID != "" && !gitexec.IsValidHexOID(expectedOID) {
		return "", "", fmt.Errorf("invalid expected_oid %q", req.ExpectedOID)
	}
	return refName, expectedOID, nil
}

func normalizeDeletableRef(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxInitRepoBranchBytes || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("invalid %s %q", field, raw)
	}
	fullRef := trimmed
	if strings.HasPrefix(fullRef, "refs/") {
		if !strings.HasPrefix(fullRef, "refs/heads/") && !strings.HasPrefix(fullRef, "refs/tags/") {
			return "", fmt.Errorf("invalid %s %q: only refs/heads/* and refs/tags/* refs can be deleted", field, raw)
		}
	} else {
		if fullRef == "HEAD" {
			return "", fmt.Errorf("invalid %s %q", field, raw)
		}
		fullRef = "refs/heads/" + fullRef
	}
	if fullRef == "refs/heads/HEAD" || fullRef == "refs/tags/HEAD" || !isSafeRefName(fullRef) {
		return "", fmt.Errorf("invalid %s %q", field, raw)
	}
	return fullRef, nil
}
