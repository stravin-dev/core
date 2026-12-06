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
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

// CreateCommitAndUpdateRef creates a commit from submitted file changes, runs
// the full ruleset hook chain (including Push rules on newly created objects)
// using the end user's actor identity (never svc:stravin-review), uploads the
// pack to S3, and atomically advances the ref via Ref-CAS.
func (s *GitDataServer) CreateCommitAndUpdateRef(ctx context.Context, req *rpc.CreateCommitAndUpdateRefRequest) (*rpc.CreateCommitAndUpdateRefResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.create_commit_and_update_ref", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_web_commit").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleCreateCommitAndUpdateRef(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_web_commit", start, err)
	return resp, err
}

type normalizedCreateCommit struct {
	refName        string
	expectedOldOID string
	authorName     string
	authorEmail    string
	committerName  string
	committerEmail string
	commitMessage  string
	files          []gitexec.CommitFileEntry
}

func (s *GitDataServer) handleCreateCommitAndUpdateRef(
	ctx context.Context,
	repoKey tenant.RepoKey,
	req *rpc.CreateCommitAndUpdateRefRequest,
) (*rpc.CreateCommitAndUpdateRefResponse, error) {
	if s.packs == nil || s.committer == nil || s.cache == nil {
		return nil, status.Error(codes.Unimplemented, "gitdata: CreateCommitAndUpdateRef write persistence is not configured")
	}

	principalClaims, actorID, claimsErr := s.resolveScopedPrincipal(ctx, repoKey)
	if claimsErr != nil {
		return nil, claimsErr
	}
	if actorID == "" || actorID == ServiceActorReview {
		return nil, status.Errorf(codes.PermissionDenied,
			"gitdata: CreateCommitAndUpdateRef requires an end-user actor_id (%s is not permitted)", ServiceActorReview)
	}

	norm, err := normalizeAndValidateCreateCommitRequest(req)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "gitdata: %v", err)
	}

	if gateErr := validateGateRefWriteAuthorization([]ddb.RefUpdate{{RefName: norm.refName}}, actorID); gateErr != nil {
		return nil, status.Errorf(codes.PermissionDenied, "gitdata: %v", gateErr)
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

	objFormat := repoMeta.EffectiveObjectFormat()
	zeroOID := ddb.ZeroOIDForFormat(objFormat)

	currentOID, exists := findRefOID(syncRes.Refs, norm.refName)
	var oldOID, parentOID string
	if exists {
		if norm.expectedOldOID != "" && norm.expectedOldOID != currentOID {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: ref %q is at %s, expected %s", norm.refName, currentOID, norm.expectedOldOID)
		}
		oldOID = currentOID
		parentOID = currentOID
	} else {
		if norm.expectedOldOID != "" && norm.expectedOldOID != zeroOID {
			return nil, status.Errorf(codes.NotFound, "gitdata: ref %q not found (expected %s)", norm.refName, norm.expectedOldOID)
		}
		oldOID = zeroOID
	}

	commitRes, err := s.gitExec.ExecCreateCommit(ctx, gitexec.CreateCommitRequest{
		Repo:           repoKey,
		RepoDir:        syncRes.Handle.Path(),
		ParentOID:      parentOID,
		AuthorName:     norm.authorName,
		AuthorEmail:    norm.authorEmail,
		CommitterName:  norm.committerName,
		CommitterEmail: norm.committerEmail,
		CommitMessage:  norm.commitMessage,
		Files:          norm.files,
		Timeout:        gitDataSubprocessTimeout,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "gitdata: create commit: %v", err)
	}

	parsed, packSHA256, idxBytes, err := parseAndIndexPackBytes(objFormat, commitRes.PackBytes)
	if err != nil {
		return nil, err
	}
	packReader := pack.NewPackReader(parsed, syncRes.Handle.BaseResolver())

	cmds := []ddb.RefUpdate{
		{
			RefName: norm.refName,
			OldOID:  oldOID,
			NewOID:  commitRes.CommitOID,
		},
	}

	traceParent := telemetry.TraceparentFromContext(ctx)
	pushCtx := buildWasmPushContextWithOptions(pushContextOptions{
		Repo:      repoKey,
		Meta:      repoMeta,
		ActorID:   actorID,
		Principal: principalClaims,
		Operation: wasm.OperationWebCommit,
		Updates:   cmds,
	})
	hookRes, err := evaluateRefWriteHooks(ctx, s.hookEngine, s.verdictOutbox, repoKey, repoMeta, traceParent, pushCtx, NewPackObjectReaderAdapterWithSignatures(packReader, s.sigVerifier, string(repoKey.TenantID)))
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

	if err := s.packs.PutPack(ctx, repoKey, packSHA256, commitRes.PackBytes, idxBytes); err != nil {
		return nil, status.Errorf(codes.Internal, "gitdata: s3 put commit pack %s: %v", repoKey, err)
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
		Pack: &ddb.PackUpload{
			PackID:       packSHA256,
			SizeBytes:    int64(len(commitRes.PackBytes)),
			OriginRegion: originRegion,
		},
		Verdict: BuildAcceptedVerdict(pushCtx, hookRes, time.Now().UTC()),
	}); err != nil {
		if errors.Is(err, ddb.ErrRefCASConflict) {
			return nil, status.Errorf(codes.FailedPrecondition, "gitdata: ref CAS conflict updating %s", norm.refName)
		}
		return nil, status.Errorf(codes.Internal, "gitdata: commit web_commit %s: %v", repoKey, err)
	}

	installedPack := false
	if err := s.cache.InstallPack(repoKey, packSHA256, commitRes.PackBytes, idxBytes); err != nil {
		s.logger.WarnContext(ctx, "gitdata: warm cache install after web_commit failed",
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
	s.materializer.RecordLocalPush(repoKey, repoMeta.RefVersion, repoMeta.ManifestVersion, cmds, installedPack)

	return &rpc.CreateCommitAndUpdateRefResponse{
		RefName:        norm.refName,
		CommitOID:      commitRes.CommitOID,
		TreeOID:        commitRes.TreeOID,
		PreviousOldOID: oldOID,
	}, nil
}

func normalizeAndValidateCreateCommitRequest(req *rpc.CreateCommitAndUpdateRefRequest) (normalizedCreateCommit, error) {
	refName, err := normalizeMergeRef("ref_name", req.RefName)
	if err != nil {
		return normalizedCreateCommit{}, err
	}
	expectedOldOID := strings.TrimSpace(req.ExpectedOldOID)
	if expectedOldOID != "" && !gitexec.IsValidHexOID(expectedOldOID) {
		return normalizedCreateCommit{}, fmt.Errorf("invalid expected_old_oid %q", req.ExpectedOldOID)
	}

	authorName := strings.TrimSpace(req.AuthorName)
	if authorName == "" {
		authorName = defaultInitAuthorName
	}
	if len(authorName) > maxInitRepoAuthorBytes || strings.ContainsAny(authorName, "\x00\r\n") {
		return normalizedCreateCommit{}, errors.New("invalid author_name")
	}

	authorEmail := strings.TrimSpace(req.AuthorEmail)
	if authorEmail == "" {
		authorEmail = defaultInitAuthorEmail
	}
	if len(authorEmail) > maxInitRepoAuthorBytes || strings.ContainsAny(authorEmail, "\x00\r\n") {
		return normalizedCreateCommit{}, errors.New("invalid author_email")
	}

	committerName := strings.TrimSpace(req.CommitterName)
	if len(committerName) > maxInitRepoAuthorBytes || strings.ContainsAny(committerName, "\x00\r\n") {
		return normalizedCreateCommit{}, errors.New("invalid committer_name")
	}
	committerEmail := strings.TrimSpace(req.CommitterEmail)
	if len(committerEmail) > maxInitRepoAuthorBytes || strings.ContainsAny(committerEmail, "\x00\r\n") {
		return normalizedCreateCommit{}, errors.New("invalid committer_email")
	}

	commitMessage := strings.TrimSpace(req.CommitMessage)
	if commitMessage == "" || len(commitMessage) > maxInitRepoMessageBytes || strings.ContainsRune(commitMessage, '\x00') {
		return normalizedCreateCommit{}, errors.New("invalid commit_message")
	}

	if len(req.Files) == 0 || len(req.Files) > maxInitRepoFiles {
		return normalizedCreateCommit{}, fmt.Errorf("files must contain 1..%d entries", maxInitRepoFiles)
	}
	var totalBytes int
	files := make([]gitexec.CommitFileEntry, 0, len(req.Files))
	for _, f := range req.Files {
		p := strings.TrimSpace(f.Path)
		if p == "" || len(p) > maxInitRepoPathBytes {
			return normalizedCreateCommit{}, fmt.Errorf("invalid file path %q", f.Path)
		}
		if !f.Delete {
			totalBytes += len(f.Content)
			if totalBytes > maxInitRepoTotalBytes {
				return normalizedCreateCommit{}, fmt.Errorf("total file size exceeds %d bytes", maxInitRepoTotalBytes)
			}
		}
		files = append(files, gitexec.CommitFileEntry{
			Path:    p,
			Content: f.Content,
			Delete:  f.Delete,
			Mode:    strings.TrimSpace(f.Mode),
		})
	}

	return normalizedCreateCommit{
		refName:        refName,
		expectedOldOID: expectedOldOID,
		authorName:     authorName,
		authorEmail:    authorEmail,
		committerName:  committerName,
		committerEmail: committerEmail,
		commitMessage:  commitMessage,
		files:          files,
	}, nil
}
