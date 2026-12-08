package rpc_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/tenant"
)

type fakeGitDataHandler struct {
	gotRepoKey tenant.RepoKey
	blobData   []byte
}

func (h *fakeGitDataHandler) GetDiff(ctx context.Context, req *rpc.GetDiffRequest) (*rpc.GetDiffResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	return &rpc.GetDiffResponse{
		BaseOID: req.BaseOID,
		HeadOID: req.HeadOID,
		Files: []rpc.DiffFileEntry{
			{
				Path:       "README.md",
				ChangeKind: "modify",
				MimeType:   "text/markdown",
				Additions:  1,
			},
		},
	}, nil
}

func (h *fakeGitDataHandler) GetBlob(ctx context.Context, _ *rpc.GetBlobRequest, stream rpc.GitDataBlobStream) error {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	total := uint64(len(h.blobData))
	if len(h.blobData) > 0 {
		if err := stream.Send(&rpc.BlobChunk{Data: h.blobData, TotalBytes: total}); err != nil {
			return err
		}
	}
	return stream.Send(&rpc.BlobChunk{TotalBytes: total, EOF: true})
}

func (h *fakeGitDataHandler) ListTree(ctx context.Context, req *rpc.ListTreeRequest) (*rpc.ListTreeResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	return &rpc.ListTreeResponse{
		TreeOID: req.TreeOID,
		Entries: []rpc.TreeEntry{
			{Name: "main.go", Path: "main.go", Mode: "100644", Type: "blob", OID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SizeBytes: 42},
		},
	}, nil
}

func (h *fakeGitDataHandler) ListRefs(ctx context.Context, req *rpc.ListRefsRequest) (*rpc.ListRefsResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	return &rpc.ListRefsResponse{
		DefaultBranch: "refs/heads/main",
		HeadOID:       "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		BranchCount:   1,
		TagCount:      1,
		Refs: []rpc.RefEntry{
			{Name: "refs/heads/main", ShortName: "main", TargetOID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Kind: "branch", IsDefault: true},
		},
		NextCursor: req.Cursor,
	}, nil
}

func (h *fakeGitDataHandler) GetCommitLog(ctx context.Context, req *rpc.GetCommitLogRequest) (*rpc.GetCommitLogResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	resp := &rpc.GetCommitLogResponse{
		TotalCommits: 2,
		Commits: []rpc.CommitEntry{
			{
				OID:           "cccccccccccccccccccccccccccccccccccccccc",
				ShortOID:      "ccccccc",
				TreeOID:       "dddddddddddddddddddddddddddddddddddddddd",
				ParentOIDs:    []string{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
				AuthorName:    "Alice",
				AuthorEmail:   "alice@example.com",
				AuthorTime:    "2026-11-27T12:00:00Z",
				Subject:       "feat: add overview",
				RawSignature:  "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----",
				SignedPayload: "tree dddddddddddddddddddddddddddddddddddddddd\n\nfeat: add overview\n",
			},
		},
	}
	if req.IncludePathLastCommits {
		resp.TreePathCommits = map[string]rpc.CommitSummary{
			"README.md": {
				OID:        "cccccccccccccccccccccccccccccccccccccccc",
				ShortOID:   "ccccccc",
				Subject:    "feat: add overview",
				AuthorName: "Alice",
				AuthorTime: "2026-11-27T12:00:00Z",
			},
		}
	}
	return resp, nil
}

func (h *fakeGitDataHandler) InitRepo(ctx context.Context, req *rpc.InitRepoRequest) (*rpc.InitRepoResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	branch := req.DefaultBranch
	if branch == "" {
		branch = "main"
	}
	return &rpc.InitRepoResponse{
		DefaultBranch: branch,
		CommitOID:     "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		TreeOID:       "ffffffffffffffffffffffffffffffffffffffff",
	}, nil
}

func (h *fakeGitDataHandler) MergeRefs(ctx context.Context, req *rpc.MergeRefsRequest) (*rpc.MergeRefsResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	strategy := req.Strategy
	if strategy == "" {
		strategy = "merge"
	}
	return &rpc.MergeRefsResponse{
		MergeCommitOID:  "1212121212121212121212121212121212121212",
		BaseRef:         req.BaseRef,
		PreviousBaseOID: "1111111111111111111111111111111111111111",
		HeadOID:         "2222222222222222222222222222222222222222",
		Strategy:        strategy,
	}, nil
}

func (h *fakeGitDataHandler) DeleteRef(ctx context.Context, req *rpc.DeleteRefRequest) (*rpc.DeleteRefResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	return &rpc.DeleteRefResponse{
		Deleted:     true,
		RefName:     req.RefName,
		PreviousOID: "2222222222222222222222222222222222222222",
	}, nil
}

func (h *fakeGitDataHandler) ListChangedPaths(ctx context.Context, _ *rpc.ListChangedPathsRequest, stream rpc.GitDataChangedPathsStream) error {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	entries := []*rpc.ChangedPath{
		{NewPath: "added.go", ChangeKind: "add"},
		{OldPath: "old.go", NewPath: "renamed.go", ChangeKind: "rename"},
		{OldPath: "deleted.go", ChangeKind: "delete"},
	}
	for _, e := range entries {
		if err := stream.Send(e); err != nil {
			return err
		}
	}
	return nil
}

func (h *fakeGitDataHandler) CreateCommitAndUpdateRef(ctx context.Context, req *rpc.CreateCommitAndUpdateRefRequest) (*rpc.CreateCommitAndUpdateRefResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	return &rpc.CreateCommitAndUpdateRefResponse{
		RefName:        req.RefName,
		CommitOID:      "3333333333333333333333333333333333333333",
		TreeOID:        "4444444444444444444444444444444444444444",
		PreviousOldOID: req.ExpectedOldOID,
	}, nil
}

func (h *fakeGitDataHandler) BatchGetBlobs(ctx context.Context, req *rpc.BatchGetBlobsRequest) (*rpc.BatchGetBlobsResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	blobs := make([]rpc.BatchBlobEntry, len(req.BlobOIDs))
	var total uint64
	for i, oid := range req.BlobOIDs {
		blobs[i] = rpc.BatchBlobEntry{
			OID:       oid,
			Found:     true,
			SizeBytes: uint64(len(h.blobData)),
			Data:      h.blobData,
		}
		total += uint64(len(h.blobData))
	}
	return &rpc.BatchGetBlobsResponse{Blobs: blobs, TotalBytes: total}, nil
}

func (h *fakeGitDataHandler) BatchGetTrees(ctx context.Context, req *rpc.BatchGetTreesRequest) (*rpc.BatchGetTreesResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	trees := make([]rpc.BatchTreeEntry, len(req.TreeOIDs))
	for i, oid := range req.TreeOIDs {
		trees[i] = rpc.BatchTreeEntry{
			OID:   oid,
			Found: true,
			Entries: []rpc.TreeEntry{
				{Name: "README.md", Path: "README.md", Mode: "100644", Type: "blob", OID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", SizeBytes: 12},
			},
		}
	}
	return &rpc.BatchGetTreesResponse{Trees: trees, TotalBytes: uint64(len(trees) * 64)}, nil
}

func (h *fakeGitDataHandler) BatchStat(ctx context.Context, req *rpc.BatchStatRequest) (*rpc.BatchStatResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	entries := make([]rpc.BatchStatEntry, len(req.OIDs))
	for i, oid := range req.OIDs {
		entries[i] = rpc.BatchStatEntry{
			OID:       oid,
			Found:     true,
			Type:      "blob",
			SizeBytes: uint64(len(h.blobData)),
		}
	}
	return &rpc.BatchStatResponse{Entries: entries}, nil
}

func startGitDataTestServer(t *testing.T, handler rpc.GitDataHandler, opts ...grpc.ServerOption) (rpc.GitDataClient, *grpc.ClientConn) {
	t.Helper()
	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(func() { _ = lis.Close() })

	srv := grpc.NewServer(opts...)
	rpc.RegisterGitDataServer(srv, handler)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}
	cc, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return rpc.NewGRPCGitDataClient(cc), cc
}

func TestGitDataRoundTrip(t *testing.T) {
	handler := &fakeGitDataHandler{blobData: []byte("hello gitdata")}
	client, _ := startGitDataTestServer(t, handler)
	ctx := context.Background()

	diffResp, err := client.GetDiff(ctx, &rpc.GetDiffRequest{
		TenantID: "acme",
		RepoID:   "core",
		BaseOID:  "1111111111111111111111111111111111111111",
		HeadOID:  "2222222222222222222222222222222222222222",
	})
	if err != nil {
		t.Fatalf("GetDiff: %v", err)
	}
	if len(diffResp.Files) != 1 || diffResp.Files[0].Path != "README.md" {
		t.Fatalf("unexpected diff response: %+v", diffResp)
	}
	if handler.gotRepoKey.String() != "acme/core" {
		t.Fatalf("handler RepoKey = %s, want acme/core", handler.gotRepoKey)
	}

	blobStream, err := client.GetBlob(ctx, &rpc.GetBlobRequest{
		TenantID: "acme",
		RepoID:   "core",
		BlobOID:  "3333333333333333333333333333333333333333",
	})
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	var buf bytes.Buffer
	for {
		chunk, recvErr := blobStream.Recv()
		if recvErr == io.EOF {
			break
		}
		if recvErr != nil {
			t.Fatalf("GetBlob Recv: %v", recvErr)
		}
		buf.Write(chunk.Data)
		if chunk.EOF {
			break
		}
	}
	if buf.String() != "hello gitdata" {
		t.Fatalf("blob = %q, want %q", buf.String(), "hello gitdata")
	}

	treeResp, err := client.ListTree(ctx, &rpc.ListTreeRequest{
		TenantID: "acme",
		RepoID:   "core",
		TreeOID:  "4444444444444444444444444444444444444444",
	})
	if err != nil {
		t.Fatalf("ListTree: %v", err)
	}
	if len(treeResp.Entries) != 1 || treeResp.Entries[0].Name != "main.go" {
		t.Fatalf("unexpected tree response: %+v", treeResp)
	}

	refsResp, err := client.ListRefs(ctx, &rpc.ListRefsRequest{
		TenantID: "acme",
		RepoID:   "core",
		Prefix:   "refs/heads/",
		Limit:    50,
	})
	if err != nil {
		t.Fatalf("ListRefs: %v", err)
	}
	if refsResp.DefaultBranch != "refs/heads/main" || refsResp.BranchCount != 1 || refsResp.TagCount != 1 || len(refsResp.Refs) != 1 || !refsResp.Refs[0].IsDefault {
		t.Fatalf("unexpected refs response: %+v", refsResp)
	}

	logResp, err := client.GetCommitLog(ctx, &rpc.GetCommitLogRequest{
		TenantID:               "acme",
		RepoID:                 "core",
		Ref:                    "main",
		Limit:                  10,
		IncludePathLastCommits: true,
	})
	if err != nil {
		t.Fatalf("GetCommitLog: %v", err)
	}
	if logResp.TotalCommits != 2 || len(logResp.Commits) != 1 || logResp.Commits[0].RawSignature == "" || logResp.TreePathCommits["README.md"].ShortOID != "ccccccc" {
		t.Fatalf("unexpected commit log response: %+v", logResp)
	}

	initResp, err := client.InitRepo(ctx, &rpc.InitRepoRequest{
		TenantID:      "acme",
		RepoID:        "core",
		DefaultBranch: "main",
		AuthorName:    "Stravin",
		AuthorEmail:   "noreply@stravin.dev",
		CommitMessage: "Initial commit",
		Files: []rpc.InitFile{
			{Path: "README.md", Content: []byte("# Core\n")},
		},
	})
	if err != nil {
		t.Fatalf("InitRepo: %v", err)
	}
	if initResp.DefaultBranch != "main" || initResp.CommitOID == "" || initResp.TreeOID == "" {
		t.Fatalf("unexpected init repo response: %+v", initResp)
	}

	mergeResp, err := client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID:      "acme",
		RepoID:        "core",
		BaseRef:       "refs/heads/main",
		HeadRef:       "refs/heads/feat",
		Strategy:      "merge",
		AuthorName:    "Stravin",
		AuthorEmail:   "noreply@stravin.dev",
		CommitMessage: "Merge feat into main",
	})
	if err != nil {
		t.Fatalf("MergeRefs: %v", err)
	}
	if mergeResp.MergeCommitOID == "" || mergeResp.BaseRef != "refs/heads/main" || mergeResp.Strategy != "merge" {
		t.Fatalf("unexpected merge refs response: %+v", mergeResp)
	}

	delResp, err := client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID:    "acme",
		RepoID:      "core",
		RefName:     "refs/heads/feat",
		ExpectedOID: "2222222222222222222222222222222222222222",
	})
	if err != nil {
		t.Fatalf("DeleteRef: %v", err)
	}
	if !delResp.Deleted || delResp.RefName != "refs/heads/feat" || delResp.PreviousOID != "2222222222222222222222222222222222222222" {
		t.Fatalf("unexpected delete ref response: %+v", delResp)
	}
}

func TestGitDataTenantIsolation(t *testing.T) {
	handler := &fakeGitDataHandler{}
	client, cc := startGitDataTestServer(t, handler)

	t.Run("mismatched tenant metadata rejected with PermissionDenied", func(t *testing.T) {
		ctx := metadata.AppendToOutgoingContext(context.Background(),
			rpc.HeaderTenantID, "other-tenant",
			rpc.HeaderRepoID, "core",
		)
		_, err := client.GetDiff(ctx, &rpc.GetDiffRequest{
			TenantID: "acme",
			RepoID:   "core",
			HeadOID:  "2222222222222222222222222222222222222222",
		})
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("GetDiff code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
	})

	t.Run("mismatched repo metadata rejected on GetBlob with PermissionDenied", func(t *testing.T) {
		ctx := metadata.AppendToOutgoingContext(context.Background(),
			rpc.HeaderTenantID, "acme",
			rpc.HeaderRepoID, "other-repo",
		)
		stream, err := client.GetBlob(ctx, &rpc.GetBlobRequest{
			TenantID: "acme",
			RepoID:   "core",
			BlobOID:  "3333333333333333333333333333333333333333",
		})
		if err != nil {
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("GetBlob open code = %v, want PermissionDenied", status.Code(err))
			}
			return
		}
		_, err = stream.Recv()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("GetBlob Recv code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
	})

	t.Run("missing metadata rejected with InvalidArgument", func(t *testing.T) {
		out := new(rpc.ListTreeResponse)
		err := cc.Invoke(context.Background(), rpc.GitDataListTreeMethod, &rpc.ListTreeRequest{
			TenantID: "acme",
			RepoID:   "core",
			TreeOID:  "4444444444444444444444444444444444444444",
		}, out, grpc.ForceCodec(rpc.GitDataCodec()))
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("ListTree without metadata code = %v (%v), want InvalidArgument", status.Code(err), err)
		}
	})

	t.Run("invalid tenant id rejected with InvalidArgument", func(t *testing.T) {
		_, err := client.ListTree(context.Background(), &rpc.ListTreeRequest{
			TenantID: "../evil",
			RepoID:   "core",
			TreeOID:  "4444444444444444444444444444444444444444",
		})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("ListTree invalid tenant code = %v (%v), want InvalidArgument", status.Code(err), err)
		}
	})

	t.Run("mismatched tenant metadata rejected on ListRefs and GetCommitLog", func(t *testing.T) {
		ctx := metadata.AppendToOutgoingContext(context.Background(),
			rpc.HeaderTenantID, "other-tenant",
			rpc.HeaderRepoID, "core",
		)
		if _, err := client.ListRefs(ctx, &rpc.ListRefsRequest{TenantID: "acme", RepoID: "core"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("ListRefs code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
		if _, err := client.GetCommitLog(ctx, &rpc.GetCommitLogRequest{TenantID: "acme", RepoID: "core"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("GetCommitLog code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
		if _, err := client.InitRepo(ctx, &rpc.InitRepoRequest{TenantID: "acme", RepoID: "core"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("InitRepo code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
		if _, err := client.MergeRefs(ctx, &rpc.MergeRefsRequest{TenantID: "acme", RepoID: "core"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("MergeRefs code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
		if _, err := client.DeleteRef(ctx, &rpc.DeleteRefRequest{TenantID: "acme", RepoID: "core"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("DeleteRef code = %v (%v), want PermissionDenied", status.Code(err), err)
		}
	})

	t.Run("missing metadata rejected on ListRefs, GetCommitLog, InitRepo, MergeRefs, and DeleteRef", func(t *testing.T) {
		refsOut := new(rpc.ListRefsResponse)
		if err := cc.Invoke(context.Background(), rpc.GitDataListRefsMethod, &rpc.ListRefsRequest{TenantID: "acme", RepoID: "core"}, refsOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("ListRefs without metadata code = %v, want InvalidArgument", status.Code(err))
		}
		logOut := new(rpc.GetCommitLogResponse)
		if err := cc.Invoke(context.Background(), rpc.GitDataGetCommitLogMethod, &rpc.GetCommitLogRequest{TenantID: "acme", RepoID: "core"}, logOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("GetCommitLog without metadata code = %v, want InvalidArgument", status.Code(err))
		}
		initOut := new(rpc.InitRepoResponse)
		if err := cc.Invoke(context.Background(), rpc.GitDataInitRepoMethod, &rpc.InitRepoRequest{TenantID: "acme", RepoID: "core"}, initOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("InitRepo without metadata code = %v, want InvalidArgument", status.Code(err))
		}
		mergeOut := new(rpc.MergeRefsResponse)
		if err := cc.Invoke(context.Background(), rpc.GitDataMergeRefsMethod, &rpc.MergeRefsRequest{TenantID: "acme", RepoID: "core"}, mergeOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("MergeRefs without metadata code = %v, want InvalidArgument", status.Code(err))
		}
		delOut := new(rpc.DeleteRefResponse)
		if err := cc.Invoke(context.Background(), rpc.GitDataDeleteRefMethod, &rpc.DeleteRefRequest{TenantID: "acme", RepoID: "core"}, delOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("DeleteRef without metadata code = %v, want InvalidArgument", status.Code(err))
		}
	})
}

func TestUnaryAuthInterceptor_EnforcesInternalToken(t *testing.T) {
	srvOpts, err := rpc.ServerOptions(rpc.TransportConfig{
		Token:         "secret-gitdata-token",
		AllowInsecure: true,
	})
	if err != nil {
		t.Fatalf("ServerOptions: %v", err)
	}
	handler := &fakeGitDataHandler{}
	client, _ := startGitDataTestServer(t, handler, srvOpts...)

	// Without token -> Unauthenticated.
	_, err = client.ListTree(context.Background(), &rpc.ListTreeRequest{
		TenantID: "acme",
		RepoID:   "core",
		TreeOID:  "4444444444444444444444444444444444444444",
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("without token code = %v, want Unauthenticated", status.Code(err))
	}

	// With valid token -> OK.
	ctx := metadata.AppendToOutgoingContext(context.Background(),
		rpc.HeaderInternalToken, "secret-gitdata-token",
		rpc.HeaderTenantID, "acme",
		rpc.HeaderRepoID, "core",
	)
	resp, err := client.ListTree(ctx, &rpc.ListTreeRequest{
		TenantID: "acme",
		RepoID:   "core",
		TreeOID:  "4444444444444444444444444444444444444444",
	})
	if err != nil {
		t.Fatalf("with valid token: %v", err)
	}
	if len(resp.Entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(resp.Entries))
	}
}

func TestGitDataBatchRoundTripAndTenantIsolation(t *testing.T) {
	handler := &fakeGitDataHandler{blobData: []byte("batch payload")}
	client, cc := startGitDataTestServer(t, handler)
	ctx := context.Background()

	oid1 := "1111111111111111111111111111111111111111"
	oid2 := "2222222222222222222222222222222222222222"

	blobsResp, err := client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
		TenantID: "acme",
		RepoID:   "core",
		BlobOIDs: []string{oid1, oid2},
	})
	if err != nil {
		t.Fatalf("BatchGetBlobs: %v", err)
	}
	if len(blobsResp.Blobs) != 2 || string(blobsResp.Blobs[0].Data) != "batch payload" {
		t.Fatalf("unexpected BatchGetBlobs response: %+v", blobsResp)
	}

	treesResp, err := client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
		TenantID: "acme",
		RepoID:   "core",
		TreeOIDs: []string{oid1},
	})
	if err != nil {
		t.Fatalf("BatchGetTrees: %v", err)
	}
	if len(treesResp.Trees) != 1 || len(treesResp.Trees[0].Entries) != 1 {
		t.Fatalf("unexpected BatchGetTrees response: %+v", treesResp)
	}

	statResp, err := client.BatchStat(ctx, &rpc.BatchStatRequest{
		TenantID: "acme",
		RepoID:   "core",
		OIDs:     []string{oid1, oid2},
	})
	if err != nil {
		t.Fatalf("BatchStat: %v", err)
	}
	if len(statResp.Entries) != 2 || statResp.Entries[0].Type != "blob" {
		t.Fatalf("unexpected BatchStat response: %+v", statResp)
	}

	// Cross-tenant metadata mismatch must fail closed with PermissionDenied on all three RPCs.
	wrongTenantCtx := metadata.AppendToOutgoingContext(ctx,
		rpc.HeaderTenantID, "evil-tenant",
		rpc.HeaderRepoID, "core",
	)
	if _, err := client.BatchGetBlobs(wrongTenantCtx, &rpc.BatchGetBlobsRequest{TenantID: "acme", RepoID: "core", BlobOIDs: []string{oid1}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchGetBlobs cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}
	if _, err := client.BatchGetTrees(wrongTenantCtx, &rpc.BatchGetTreesRequest{TenantID: "acme", RepoID: "core", TreeOIDs: []string{oid1}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchGetTrees cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}
	if _, err := client.BatchStat(wrongTenantCtx, &rpc.BatchStatRequest{TenantID: "acme", RepoID: "core", OIDs: []string{oid1}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchStat cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}

	// Missing metadata must fail closed with InvalidArgument on raw invoke.
	blobOut := new(rpc.BatchGetBlobsResponse)
	if err := cc.Invoke(ctx, rpc.GitDataBatchGetBlobsMethod, &rpc.BatchGetBlobsRequest{TenantID: "acme", RepoID: "core"}, blobOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchGetBlobs missing metadata code = %v, want InvalidArgument", status.Code(err))
	}
	treeOut := new(rpc.BatchGetTreesResponse)
	if err := cc.Invoke(ctx, rpc.GitDataBatchGetTreesMethod, &rpc.BatchGetTreesRequest{TenantID: "acme", RepoID: "core"}, treeOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchGetTrees missing metadata code = %v, want InvalidArgument", status.Code(err))
	}
	statOut := new(rpc.BatchStatResponse)
	if err := cc.Invoke(ctx, rpc.GitDataBatchStatMethod, &rpc.BatchStatRequest{TenantID: "acme", RepoID: "core"}, statOut, grpc.ForceCodec(rpc.GitDataCodec())); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchStat missing metadata code = %v, want InvalidArgument", status.Code(err))
	}
}
