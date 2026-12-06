package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

// MergeRefs executes a server-side Git merge (merge, squash, or rebase) of HeadRef
// into BaseRef, uploads any newly created packfile to S3, and atomically advances
// BaseRef via Ref-CAS (optionally deleting HeadRef).
func (s *GitDataServer) MergeRefs(ctx context.Context, req *rpc.MergeRefsRequest) (*rpc.MergeRefsResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.merge_refs", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_merge_refs").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleMergeRefs(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_merge_refs", start, err)
	return resp, err
}

type normalizedMergeRefs struct {
	baseRef            string
	headRef            string
	expectedBaseOID    string
	expectedHeadOID    string
	strategy           string
	authorName         string
	authorEmail        string
	commitMessage      string
	deleteSourceBranch bool
}

func (s *GitDataServer) handleMergeRefs(ctx context.Context, repoKey tenant.RepoKey, req *rpc.MergeRefsRequest) (*rpc.MergeRefsResponse, error) {
	if s.packs == nil || s.committer == nil || s.cache == nil {
		return nil, status.Error(codes.Unimplemented, "gitdata: MergeRefs write persistence is not configured")
	}

	norm, err := normalizeAndValidateMergeRefsRequest(req)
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

	syncRes, err := s.materializer.SyncAndPin(ctx, repoKey)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}
	defer syncRes.Handle.Release()

	repoMeta := syncRes.Meta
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

	baseOID, headOID, err := resolveMergeRefOIDs(syncRes.Refs, norm)
	if err != nil {
		return nil, err
	}

	traceParent := telemetry.TraceparentFromContext(ctx)
	actorID := rpc.ActorIDFromContext(ctx)

	// ADR-0007 §0.1/§0.2: on an active PR-protected target, MergeRefs without a Gate
	// Merge Token fails fast with MERGE_TOKEN_REQUIRED before spawning git merge.
	var targetProtected bool
	if s.protectedRefs != nil {
		var protErr error
		targetProtected, protErr = s.protectedRefs.IsProtectedRef(ctx, repoKey, repoMeta, norm.baseRef)
		if protErr != nil {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: MERGE_TOKEN_REQUIRED: check protected ref %s: %v", norm.baseRef, protErr)
		}
		if targetProtected && strings.TrimSpace(req.MergeToken) == "" {
			s.recordMergeRefsRejection(ctx, repoKey, repoMeta, traceParent, actorID,
				[]ddb.RefUpdate{{RefName: norm.baseRef, OldOID: baseOID, NewOID: headOID}},
				"MERGE_TOKEN_REQUIRED",
			)
			return nil, status.Errorf(codes.PermissionDenied, "gitdata: MERGE_TOKEN_REQUIRED: protected ref %s requires a valid Gate Merge Token", norm.baseRef)
		}
	}

	mergeRes, err := s.gitExec.ExecMergeRefs(ctx, gitexec.MergeRefsRequest{
		Repo:          repoKey,
		RepoDir:       syncRes.Handle.Path(),
		BaseOID:       baseOID,
		HeadOID:       headOID,
		Strategy:      norm.strategy,
		AuthorName:    norm.authorName,
		AuthorEmail:   norm.authorEmail,
		CommitMessage: norm.commitMessage,
		Timeout:       gitDataSubprocessTimeout,
	})
	if err != nil {
		if errors.Is(err, gitexec.ErrMergeConflict) {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: %v", err)
		}
		return nil, status.Errorf(codes.Internal, "gitdata: merge refs: %v", err)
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

	cmds := make([]ddb.RefUpdate, 0, 2)
	if mergeRes.MergeCommitOID != baseOID {
		cmds = append(cmds, ddb.RefUpdate{
			RefName: norm.baseRef,
			OldOID:  baseOID,
			NewOID:  mergeRes.MergeCommitOID,
		})
	}
	if norm.deleteSourceBranch {
		cmds = append(cmds, ddb.RefUpdate{
			RefName: norm.headRef,
			OldOID:  headOID,
			NewOID:  ddb.ZeroOIDForFormat(objFormat),
		})
	}

	var gateAuth *wasm.GateAuthorization
	if token := strings.TrimSpace(req.MergeToken); token != "" {
		if s.mergeTokenVerifier == nil {
			s.recordMergeRefsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: merge token verifier not configured")
			return nil, status.Error(codes.PermissionDenied, "gitdata: MERGE_TOKEN_INVALID: merge token verifier not configured")
		}
		verified, verifyErr := s.mergeTokenVerifier.VerifyMergeToken(ctx, token, repoKey, cmds)
		if verifyErr != nil {
			s.recordMergeRefsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: "+verifyErr.Error())
			return nil, status.Errorf(codes.PermissionDenied, "gitdata: MERGE_TOKEN_INVALID: %v", verifyErr)
		}
		gateAuth = verified
	}
	if targetProtected && (gateAuth == nil || !gateAuth.Verified || gateAuth.TargetRef != norm.baseRef) {
		s.recordMergeRefsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_REQUIRED")
		return nil, status.Errorf(codes.PermissionDenied, "gitdata: MERGE_TOKEN_REQUIRED: protected ref %s requires a valid Gate Merge Token", norm.baseRef)
	}

	var principalClaims *wasm.PrincipalClaims
	// Valid Gate Merge Token skips principal-claims resolution (ADR-0007 §0.2 step 6).
	if gateAuth == nil || !gateAuth.Verified {
		var claimsErr error
		principalClaims, actorID, claimsErr = s.resolveScopedPrincipal(ctx, repoKey)
		if claimsErr != nil {
			return nil, claimsErr
		}
	}
	if gateErr := validateGateRefWriteAuthorization(cmds, actorID); gateErr != nil {
		return nil, status.Errorf(codes.PermissionDenied, "gitdata: %v", gateErr)
	}

	var (
		packUpload *ddb.PackUpload
		packSHA256 string
		idxBytes   []byte
		packReader *pack.PackReader
	)
	if len(mergeRes.PackBytes) > 0 {
		var parsed *pack.ParsedPack
		parsed, packSHA256, idxBytes, err = parseAndIndexPackBytes(objFormat, mergeRes.PackBytes)
		if err != nil {
			return nil, err
		}
		packReader = pack.NewPackReader(parsed, syncRes.Handle.BaseResolver())
	} else {
		packReader = pack.NewPackReader(nil, syncRes.Handle.BaseResolver())
	}

	if len(cmds) > 0 {
		pushCtx := buildWasmPushContextWithOptions(pushContextOptions{
			Repo:              repoKey,
			Meta:              repoMeta,
			ActorID:           actorID,
			Principal:         principalClaims,
			Operation:         wasm.OperationMergeRefs,
			GateAuthorization: gateAuth,
			Updates:           cmds,
		})
		var reader wasm.ObjectReader
		if packReader != nil {
			reader = NewPackObjectReaderAdapterWithSignatures(packReader, s.sigVerifier, string(repoKey.TenantID))
		}
		hookRes, err := evaluateRefWriteHooks(ctx, s.hookEngine, s.verdictOutbox, repoKey, repoMeta, traceParent, pushCtx, reader)
		if err != nil {
			return nil, err
		}

		if len(mergeRes.PackBytes) > 0 {
			if err := s.packs.PutPack(ctx, repoKey, packSHA256, mergeRes.PackBytes, idxBytes); err != nil {
				return nil, status.Errorf(codes.Internal, "gitdata: s3 put merge pack %s: %v", repoKey, err)
			}
			packUpload = &ddb.PackUpload{
				PackID:       packSHA256,
				SizeBytes:    int64(len(mergeRes.PackBytes)),
				OriginRegion: originRegion,
			}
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
			Pack:           packUpload,
			MergeTokenJTI:  mergeTokenJTIFromAuth(gateAuth),
			Verdict:        BuildAcceptedVerdict(pushCtx, hookRes, time.Now().UTC()),
		}); err != nil {
			if errors.Is(err, ddb.ErrMergeTokenReplayed) {
				s.recordMergeRefsRejection(ctx, repoKey, repoMeta, traceParent, actorID, cmds, "MERGE_TOKEN_INVALID: merge token jti already used")
				return nil, status.Error(codes.PermissionDenied, "gitdata: MERGE_TOKEN_INVALID: merge token jti already used")
			}
			if errors.Is(err, ddb.ErrRefCASConflict) {
				return nil, status.Errorf(codes.FailedPrecondition, "gitdata: ref CAS conflict while merging %s into %s", norm.headRef, norm.baseRef)
			}
			return nil, status.Errorf(codes.Internal, "gitdata: commit merge ref %s: %v", repoKey, err)
		}

		installedPack := false
		if len(mergeRes.PackBytes) > 0 {
			if err := s.cache.InstallPack(repoKey, packSHA256, mergeRes.PackBytes, idxBytes); err != nil {
				s.logger.WarnContext(ctx, "gitdata: warm cache install after merge failed",
					"tenant_id", string(repoKey.TenantID),
					"repo_id", string(repoKey.RepoID),
					"pack_id", packSHA256,
					"error", err,
				)
			} else {
				installedPack = true
				if s.metrics != nil {
					s.metrics.RecordCacheBytes(ctx, s.cache.Stats().TotalBytes)
				}
			}
		}
		s.materializer.RecordLocalPush(repoKey, repoMeta.RefVersion, repoMeta.ManifestVersion, cmds, installedPack)
	}

	return &rpc.MergeRefsResponse{
		MergeCommitOID:  mergeRes.MergeCommitOID,
		BaseRef:         norm.baseRef,
		PreviousBaseOID: baseOID,
		HeadOID:         headOID,
		Strategy:        norm.strategy,
	}, nil
}

func (s *GitDataServer) recordMergeRefsRejection(
	ctx context.Context,
	repoKey tenant.RepoKey,
	repoMeta ddb.RepoMeta,
	traceParent string,
	actorID string,
	cmds []ddb.RefUpdate,
	reason string,
) {
	if s.verdictOutbox == nil {
		return
	}
	rejectCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      repoKey,
		Meta:      repoMeta,
		ActorID:   actorID,
		Operation: wasm.OperationMergeRefs,
		Updates:   cmds,
	})
	s.verdictOutbox.RecordRejection(ctx, repoKey, repoMeta.RefShards, traceParent, rejectCtx, wasm.PipelineResult{
		Allowed:      false,
		RejectedBy:   "merge_token_guard",
		Message:      reason,
		ProtectedRef: true,
	}, reason)
}

func parseAndIndexPackBytes(
	objFormat ddb.ObjectFormat,
	packBytes []byte,
) (*pack.ParsedPack, string, []byte, error) {
	algo, err := pack.HashAlgorithmForFormat(string(objFormat))
	if err != nil {
		return nil, "", nil, status.Errorf(codes.Internal, "gitdata: object format: %v", err)
	}
	parsed, err := pack.Parse(bytes.NewReader(packBytes), pack.ParseOptions{
		Limits:        pack.DefaultLimits(),
		HashAlgorithm: algo,
	})
	if err != nil {
		return nil, "", nil, status.Errorf(codes.Internal, "gitdata: parse pack: %v", err)
	}
	idxBytes, err := pack.BuildIdx(parsed)
	if err != nil {
		return nil, "", nil, status.Errorf(codes.Internal, "gitdata: index pack: %v", err)
	}
	packSum := sha256.Sum256(packBytes)
	return parsed, hex.EncodeToString(packSum[:]), idxBytes, nil
}

func resolveMergeRefOIDs(refs []ddb.RefState, norm normalizedMergeRefs) (baseOID, headOID string, err error) {
	for _, r := range refs {
		if r.RefName == norm.baseRef {
			baseOID = r.OID
		}
		if r.RefName == norm.headRef {
			headOID = r.OID
		}
	}
	if baseOID == "" {
		return "", "", status.Errorf(codes.NotFound, "gitdata: base_ref %q not found", norm.baseRef)
	}
	if headOID == "" {
		return "", "", status.Errorf(codes.NotFound, "gitdata: head_ref %q not found", norm.headRef)
	}
	if norm.expectedBaseOID != "" && baseOID != norm.expectedBaseOID {
		return "", "", status.Errorf(codes.FailedPrecondition, "gitdata: base_ref %q is at %s, expected %s", norm.baseRef, baseOID, norm.expectedBaseOID)
	}
	if norm.expectedHeadOID != "" && headOID != norm.expectedHeadOID {
		return "", "", status.Errorf(codes.FailedPrecondition, "gitdata: head_ref %q is at %s, expected %s", norm.headRef, headOID, norm.expectedHeadOID)
	}
	return baseOID, headOID, nil
}

func normalizeAndValidateMergeRefsRequest(req *rpc.MergeRefsRequest) (normalizedMergeRefs, error) {
	baseRef, err := normalizeMergeRef("base_ref", req.BaseRef)
	if err != nil {
		return normalizedMergeRefs{}, err
	}
	headRef, err := normalizeMergeRef("head_ref", req.HeadRef)
	if err != nil {
		return normalizedMergeRefs{}, err
	}
	if baseRef == headRef {
		return normalizedMergeRefs{}, fmt.Errorf("base_ref and head_ref must differ (%q)", baseRef)
	}

	expectedBaseOID := strings.TrimSpace(req.ExpectedBaseOID)
	if expectedBaseOID != "" && !gitexec.IsValidHexOID(expectedBaseOID) {
		return normalizedMergeRefs{}, fmt.Errorf("invalid expected_base_oid %q", req.ExpectedBaseOID)
	}
	expectedHeadOID := strings.TrimSpace(req.ExpectedHeadOID)
	if expectedHeadOID != "" && !gitexec.IsValidHexOID(expectedHeadOID) {
		return normalizedMergeRefs{}, fmt.Errorf("invalid expected_head_oid %q", req.ExpectedHeadOID)
	}

	strategy := strings.ToLower(strings.TrimSpace(req.Strategy))
	if strategy == "" {
		strategy = "merge"
	}
	switch strategy {
	case "merge", "squash", "rebase":
	default:
		return normalizedMergeRefs{}, fmt.Errorf("invalid strategy %q", req.Strategy)
	}

	authorName := strings.TrimSpace(req.AuthorName)
	if authorName == "" {
		authorName = defaultInitAuthorName
	}
	if len(authorName) > maxInitRepoAuthorBytes || strings.ContainsAny(authorName, "\x00\r\n") {
		return normalizedMergeRefs{}, errors.New("invalid author_name")
	}

	authorEmail := strings.TrimSpace(req.AuthorEmail)
	if authorEmail == "" {
		authorEmail = defaultInitAuthorEmail
	}
	if len(authorEmail) > maxInitRepoAuthorBytes || strings.ContainsAny(authorEmail, "\x00\r\n") {
		return normalizedMergeRefs{}, errors.New("invalid author_email")
	}

	commitMessage := strings.TrimSpace(req.CommitMessage)
	if commitMessage == "" {
		commitMessage = fmt.Sprintf("Merge %s into %s", strings.TrimPrefix(headRef, "refs/heads/"), strings.TrimPrefix(baseRef, "refs/heads/"))
	}
	if len(commitMessage) > maxInitRepoMessageBytes || strings.ContainsRune(commitMessage, '\x00') {
		return normalizedMergeRefs{}, errors.New("invalid commit_message")
	}

	return normalizedMergeRefs{
		baseRef:            baseRef,
		headRef:            headRef,
		expectedBaseOID:    expectedBaseOID,
		expectedHeadOID:    expectedHeadOID,
		strategy:           strategy,
		authorName:         authorName,
		authorEmail:        authorEmail,
		commitMessage:      commitMessage,
		deleteSourceBranch: req.DeleteSourceBranch,
	}, nil
}

func normalizeMergeRef(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxInitRepoBranchBytes || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "/") || strings.HasSuffix(trimmed, "/") {
		return "", fmt.Errorf("invalid %s %q", field, raw)
	}
	fullRef := trimmed
	if !strings.HasPrefix(fullRef, "refs/") {
		fullRef = "refs/heads/" + fullRef
	}
	if !isSafeRefName(fullRef) {
		return "", fmt.Errorf("invalid %s %q", field, raw)
	}
	return fullRef, nil
}
