package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

const (
	gitModeTree    = 0o040000
	gitModeGitlink = 0o160000
)

// BatchGetBlobs resolves multiple blob OIDs in a single RPC using one pinned RepoHandle
// and direct .idx/.pack random-access reads with zero subprocess spawning.
func (s *GitDataServer) BatchGetBlobs(ctx context.Context, req *rpc.BatchGetBlobsRequest) (*rpc.BatchGetBlobsResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.batch_get_blobs", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_batch_blobs").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleBatchGetBlobs(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_batch_blobs", start, err)
	return resp, err
}

func (s *GitDataServer) handleBatchGetBlobs(ctx context.Context, repoKey tenant.RepoKey, req *rpc.BatchGetBlobsRequest) (*rpc.BatchGetBlobsResponse, error) {
	if len(req.BlobOIDs) > rpc.MaxBatchGetBlobsOIDs {
		return nil, status.Errorf(codes.InvalidArgument, "gitdata: too many blob_oids %d (max %d)", len(req.BlobOIDs), rpc.MaxBatchGetBlobsOIDs)
	}
	for _, rawOID := range req.BlobOIDs {
		if !gitexec.IsValidHexOID(rawOID) {
			return nil, status.Errorf(codes.InvalidArgument, "gitdata: invalid blob_oid %q", rawOID)
		}
	}
	if len(req.BlobOIDs) == 0 {
		return &rpc.BatchGetBlobsResponse{Blobs: []rpc.BatchBlobEntry{}}, nil
	}

	maxTotalBytes := clampBatchMaxBytes(req.MaxTotalBytes, rpc.DefaultBatchGetBlobsMaxBytes, rpc.MaxBatchGetBlobsMaxBytes)

	syncRes, err := s.materializer.SyncAndPin(ctx, repoKey)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}
	defer syncRes.Handle.Release()

	algo, err := pack.HashAlgorithmForFormat(string(syncRes.Meta.EffectiveObjectFormat()))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "gitdata: resolve object format: %v", err)
	}

	reader := syncRes.Handle.NewObjectBatchReader(algo)
	defer func() { _ = reader.Close() }()

	blobs := make([]rpc.BatchBlobEntry, 0, len(req.BlobOIDs))
	var totalBytes uint64

	for _, rawOID := range req.BlobOIDs {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		oid, parseErr := pack.ParseOIDForAlgorithm(rawOID, algo)
		if parseErr != nil {
			blobs = append(blobs, rpc.BatchBlobEntry{OID: rawOID, Found: false, Error: "not_found"})
			continue
		}

		typ, sz, statErr := reader.Stat(oid)
		if statErr != nil {
			if errors.Is(statErr, pack.ErrObjectNotFound) {
				blobs = append(blobs, rpc.BatchBlobEntry{OID: rawOID, Found: false, Error: "not_found"})
				continue
			}
			return nil, status.Errorf(codes.Internal, "gitdata: stat blob %s: %v", rawOID, statErr)
		}
		if typ != pack.ObjBlob {
			blobs = append(blobs, rpc.BatchBlobEntry{OID: rawOID, Found: false, Error: "not_a_blob"})
			continue
		}
		if sz < 0 || uint64(sz) > maxTotalBytes-totalBytes {
			return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_blobs exceeds max_total_bytes %d at blob %s (size %d)", maxTotalBytes, rawOID, sz)
		}

		readCap := int64(maxTotalBytes - totalBytes)
		if readCap == 0 {
			readCap = 1
		}
		_, data, readErr := reader.Read(oid, readCap)
		if readErr != nil {
			if errors.Is(readErr, pack.ErrLimitExceeded) {
				return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_blobs exceeds max_total_bytes %d at blob %s", maxTotalBytes, rawOID)
			}
			return nil, status.Errorf(codes.Internal, "gitdata: read blob %s: %v", rawOID, readErr)
		}
		if uint64(len(data)) > maxTotalBytes-totalBytes {
			return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_blobs exceeds max_total_bytes %d at blob %s", maxTotalBytes, rawOID)
		}
		totalBytes += uint64(len(data))
		blobs = append(blobs, rpc.BatchBlobEntry{
			OID:       rawOID,
			Found:     true,
			SizeBytes: uint64(len(data)),
			Data:      data,
		})
	}

	return &rpc.BatchGetBlobsResponse{
		Blobs:      blobs,
		TotalBytes: totalBytes,
	}, nil
}

// BatchGetTrees resolves multiple tree OIDs in a single RPC using one pinned RepoHandle
// and direct .idx/.pack random-access reads with zero subprocess spawning.
func (s *GitDataServer) BatchGetTrees(ctx context.Context, req *rpc.BatchGetTreesRequest) (*rpc.BatchGetTreesResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.batch_get_trees", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_batch_trees").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleBatchGetTrees(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_batch_trees", start, err)
	return resp, err
}

func (s *GitDataServer) handleBatchGetTrees(ctx context.Context, repoKey tenant.RepoKey, req *rpc.BatchGetTreesRequest) (*rpc.BatchGetTreesResponse, error) {
	if len(req.TreeOIDs) > rpc.MaxBatchGetTreesOIDs {
		return nil, status.Errorf(codes.InvalidArgument, "gitdata: too many tree_oids %d (max %d)", len(req.TreeOIDs), rpc.MaxBatchGetTreesOIDs)
	}
	for _, rawOID := range req.TreeOIDs {
		if !gitexec.IsValidHexOID(rawOID) {
			return nil, status.Errorf(codes.InvalidArgument, "gitdata: invalid tree_oid %q", rawOID)
		}
	}
	if len(req.TreeOIDs) == 0 {
		return &rpc.BatchGetTreesResponse{Trees: []rpc.BatchTreeEntry{}}, nil
	}

	maxTotalBytes := clampBatchMaxBytes(req.MaxTotalBytes, rpc.DefaultBatchGetTreesMaxBytes, rpc.MaxBatchGetTreesMaxBytes)

	syncRes, err := s.materializer.SyncAndPin(ctx, repoKey)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}
	defer syncRes.Handle.Release()

	algo, err := pack.HashAlgorithmForFormat(string(syncRes.Meta.EffectiveObjectFormat()))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "gitdata: resolve object format: %v", err)
	}

	reader := syncRes.Handle.NewObjectBatchReader(algo)
	defer func() { _ = reader.Close() }()

	trees := make([]rpc.BatchTreeEntry, 0, len(req.TreeOIDs))
	blobSizeCache := make(map[pack.OID]uint64)
	var totalBytes uint64

	for _, rawOID := range req.TreeOIDs {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		oid, parseErr := pack.ParseOIDForAlgorithm(rawOID, algo)
		if parseErr != nil {
			trees = append(trees, rpc.BatchTreeEntry{OID: rawOID, Found: false, Error: "not_found"})
			continue
		}

		typ, sz, statErr := reader.Stat(oid)
		if statErr != nil {
			if errors.Is(statErr, pack.ErrObjectNotFound) {
				trees = append(trees, rpc.BatchTreeEntry{OID: rawOID, Found: false, Error: "not_found"})
				continue
			}
			return nil, status.Errorf(codes.Internal, "gitdata: stat tree %s: %v", rawOID, statErr)
		}
		if typ != pack.ObjTree {
			trees = append(trees, rpc.BatchTreeEntry{OID: rawOID, Found: false, Error: "not_a_tree"})
			continue
		}
		if sz < 0 || uint64(sz) > maxTotalBytes-totalBytes {
			return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_trees exceeds max_total_bytes %d at tree %s (size %d)", maxTotalBytes, rawOID, sz)
		}

		readCap := int64(maxTotalBytes - totalBytes)
		if readCap == 0 {
			readCap = 1
		}
		_, rawTree, readErr := reader.Read(oid, readCap)
		if readErr != nil {
			if errors.Is(readErr, pack.ErrLimitExceeded) {
				return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_trees exceeds max_total_bytes %d at tree %s", maxTotalBytes, rawOID)
			}
			return nil, status.Errorf(codes.Internal, "gitdata: read tree %s: %v", rawOID, readErr)
		}

		parsedEntries, parseTreeErr := pack.ParseTreeWithAlgorithm(rawTree, algo)
		if parseTreeErr != nil {
			return nil, status.Errorf(codes.Internal, "gitdata: parse tree %s: %v", rawOID, parseTreeErr)
		}

		rpcEntries := make([]rpc.TreeEntry, len(parsedEntries))
		var treeBytes uint64
		for i, pe := range parsedEntries {
			entryType := treeEntryTypeFromMode(pe.Mode)
			var entrySize uint64
			if entryType == "blob" {
				if cachedSz, ok := blobSizeCache[pe.OID]; ok {
					entrySize = cachedSz
				} else if stTyp, stSz, err := reader.Stat(pe.OID); err == nil && stTyp == pack.ObjBlob && stSz >= 0 {
					entrySize = uint64(stSz)
					blobSizeCache[pe.OID] = entrySize
				}
			}
			oidHex := pe.OID.String()
			rpcEntries[i] = rpc.TreeEntry{
				Name:      pe.Name,
				Path:      pe.Name,
				Mode:      fmt.Sprintf("%06o", pe.Mode),
				Type:      entryType,
				OID:       oidHex,
				SizeBytes: entrySize,
			}
			treeBytes += uint64(len(pe.Name)*2 + len(oidHex) + 32)
		}
		if uint64(len(rawTree)) > treeBytes {
			treeBytes = uint64(len(rawTree))
		}
		if treeBytes > maxTotalBytes-totalBytes {
			return nil, status.Errorf(codes.ResourceExhausted, "gitdata: batch_get_trees exceeds max_total_bytes %d at tree %s", maxTotalBytes, rawOID)
		}
		totalBytes += treeBytes
		trees = append(trees, rpc.BatchTreeEntry{
			OID:     rawOID,
			Found:   true,
			Entries: rpcEntries,
		})
	}

	return &rpc.BatchGetTreesResponse{
		Trees:      trees,
		TotalBytes: totalBytes,
	}, nil
}

// BatchStat returns existence, type, and uncompressed size for multiple OIDs in a single RPC
// using one pinned RepoHandle and header-only .idx/.pack lookups with zero subprocess spawning.
func (s *GitDataServer) BatchStat(ctx context.Context, req *rpc.BatchStatRequest) (*rpc.BatchStatResponse, error) {
	start := time.Now()
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.batch_stat", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_batch_stat").
			Build()...,
	))
	defer span.End()

	resp, err := s.handleBatchStat(ctx, repoKey, req)
	s.recordMetricsAndSpan(ctx, span, "gitdata_batch_stat", start, err)
	return resp, err
}

func (s *GitDataServer) handleBatchStat(ctx context.Context, repoKey tenant.RepoKey, req *rpc.BatchStatRequest) (*rpc.BatchStatResponse, error) {
	if len(req.OIDs) > rpc.MaxBatchStatOIDs {
		return nil, status.Errorf(codes.InvalidArgument, "gitdata: too many oids %d (max %d)", len(req.OIDs), rpc.MaxBatchStatOIDs)
	}
	for _, rawOID := range req.OIDs {
		if !gitexec.IsValidHexOID(rawOID) {
			return nil, status.Errorf(codes.InvalidArgument, "gitdata: invalid oid %q", rawOID)
		}
	}
	if len(req.OIDs) == 0 {
		return &rpc.BatchStatResponse{Entries: []rpc.BatchStatEntry{}}, nil
	}

	syncRes, err := s.materializer.SyncAndPin(ctx, repoKey)
	if err != nil {
		return nil, mapSyncError(repoKey, err)
	}
	defer syncRes.Handle.Release()

	algo, err := pack.HashAlgorithmForFormat(string(syncRes.Meta.EffectiveObjectFormat()))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "gitdata: resolve object format: %v", err)
	}

	reader := syncRes.Handle.NewObjectBatchReader(algo)
	defer func() { _ = reader.Close() }()

	entries := make([]rpc.BatchStatEntry, 0, len(req.OIDs))
	for _, rawOID := range req.OIDs {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		oid, parseErr := pack.ParseOIDForAlgorithm(rawOID, algo)
		if parseErr != nil {
			entries = append(entries, rpc.BatchStatEntry{OID: rawOID, Found: false})
			continue
		}

		typ, sz, statErr := reader.Stat(oid)
		if statErr != nil {
			if errors.Is(statErr, pack.ErrObjectNotFound) {
				entries = append(entries, rpc.BatchStatEntry{OID: rawOID, Found: false})
				continue
			}
			return nil, status.Errorf(codes.Internal, "gitdata: stat oid %s: %v", rawOID, statErr)
		}
		var sizeBytes uint64
		if sz > 0 {
			sizeBytes = uint64(sz)
		}
		entries = append(entries, rpc.BatchStatEntry{
			OID:       rawOID,
			Found:     true,
			Type:      typ.String(),
			SizeBytes: sizeBytes,
		})
	}

	return &rpc.BatchStatResponse{Entries: entries}, nil
}

func clampBatchMaxBytes(requested, defaultCap, hardCap uint64) uint64 {
	if requested == 0 {
		return defaultCap
	}
	if requested > hardCap {
		return hardCap
	}
	return requested
}

func treeEntryTypeFromMode(mode uint32) string {
	switch mode {
	case gitModeTree:
		return "tree"
	case gitModeGitlink:
		return "commit"
	default:
		return "blob"
	}
}
