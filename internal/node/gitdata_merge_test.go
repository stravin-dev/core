package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

type fakeMergeCommitter struct {
	metaStore *fakeMetadataStore
}

func (c *fakeMergeCommitter) CommitPush(_ context.Context, in ddb.CommitPushInput) (ddb.CommitPushResult, error) {
	c.metaStore.mu.Lock()
	defer c.metaStore.mu.Unlock()

	existing := make(map[string]string)
	for _, r := range c.metaStore.refs[in.Repo] {
		existing[r.RefName] = r.OID
	}

	// Enforce CAS preconditions for every ref update before mutating state.
	for _, u := range in.Updates {
		cur, exists := existing[u.RefName]
		switch {
		case u.IsCreate():
			if exists {
				return ddb.CommitPushResult{}, &ddb.RefConflictError{ConflictingRefs: []string{u.RefName}}
			}
		case u.IsDelete():
			if !exists || cur != u.OldOID {
				return ddb.CommitPushResult{}, &ddb.RefConflictError{ConflictingRefs: []string{u.RefName}}
			}
		default:
			if !exists || cur != u.OldOID {
				return ddb.CommitPushResult{}, &ddb.RefConflictError{ConflictingRefs: []string{u.RefName}}
			}
		}
	}

	for _, u := range in.Updates {
		if u.IsDelete() {
			delete(existing, u.RefName)
		} else {
			existing[u.RefName] = u.NewOID
		}
	}

	nextRefs := make([]ddb.RefState, 0, len(existing))
	for refName, oid := range existing {
		nextRefs = append(nextRefs, ddb.RefState{
			Repo:         in.Repo,
			RefName:      refName,
			OID:          oid,
			Epoch:        in.Epoch,
			OriginRegion: in.OriginRegion,
		})
	}
	c.metaStore.refs[in.Repo] = nextRefs

	meta := c.metaStore.metas[in.Repo]
	meta.RefVersion++
	if in.Pack != nil {
		meta.ManifestVersion++
		if c.metaStore.manifestsByShard[in.Repo] == nil {
			c.metaStore.manifestsByShard[in.Repo] = make(map[int][]ddb.PackManifest)
		}
		ulid, err := ddb.NewULID(lease.RealClock{}.Now().UTC())
		if err != nil {
			return ddb.CommitPushResult{}, err
		}
		c.metaStore.manifestsByShard[in.Repo][0] = append(c.metaStore.manifestsByShard[in.Repo][0], ddb.PackManifest{
			Repo:         in.Repo,
			ULID:         ulid,
			PackID:       in.Pack.PackID,
			SizeBytes:    in.Pack.SizeBytes,
			OriginRegion: in.Pack.OriginRegion,
			Status:       ddb.PackStatusActive,
		})
	}
	c.metaStore.metas[in.Repo] = meta

	return ddb.CommitPushResult{RefCount: len(in.Updates)}, nil
}

type mergeTestFixture struct {
	repoKey         tenant.RepoKey
	client          rpc.GitDataClient
	mat             *Materializer
	metaStore       *fakeMetadataStore
	baseOID         string
	cleanHeadOID    string
	ffHeadOID       string
	conflictHeadOID string
	multiHeadOID    string
}

func setupMergeRefsFixture(t *testing.T) *mergeTestFixture {
	t.Helper()

	workDir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Alice",
			"GIT_AUTHOR_EMAIL=alice@example.com",
			"GIT_COMMITTER_NAME=Alice",
			"GIT_COMMITTER_EMAIL=alice@example.com",
			"GIT_AUTHOR_DATE=2026-11-29T10:00:00Z",
			"GIT_COMMITTER_DATE=2026-11-29T10:00:00Z",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "initial commit")
	rootOID := runGit("rev-parse", "HEAD")

	// feat-clean: diverges from rootOID, modifies bottom of README + adds feature.txt.
	runGit("checkout", "-b", "feat-clean", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "feature.txt"), []byte("feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1\nline2\nline3\nline4\nline5-feat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "feature.txt", "README.md")
	runGit("commit", "-m", "feat: clean change")
	cleanHeadOID := runGit("rev-parse", "HEAD")

	// feat-multi: 2 commits diverged from rootOID.
	runGit("checkout", "-b", "feat-multi", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "a.txt")
	runGit("commit", "-m", "feat: commit a")
	if err := os.WriteFile(filepath.Join(workDir, "b.txt"), []byte("b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "b.txt")
	runGit("commit", "-m", "feat: commit b")
	multiHeadOID := runGit("rev-parse", "HEAD")

	// feat-conflict: diverges from rootOID, modifies line1 of README.md.
	runGit("checkout", "-b", "feat-conflict", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1-conflict\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "feat: conflict change")
	conflictHeadOID := runGit("rev-parse", "HEAD")

	// Advance main on line1 of README.md.
	runGit("checkout", "main")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1-main\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "main: update line1")
	baseOID := runGit("rev-parse", "HEAD")

	// feat-ff: strictly ahead of main.
	runGit("checkout", "-b", "feat-ff", baseOID)
	if err := os.WriteFile(filepath.Join(workDir, "ff.txt"), []byte("ff\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "ff.txt")
	runGit("commit", "-m", "feat: fast-forward")
	ffHeadOID := runGit("rev-parse", "HEAD")

	// Pack all objects into a single pack + idx.
	runGit("repack", "-a", "-d")
	packDir := filepath.Join(workDir, ".git", "objects", "pack")
	packFiles, err := filepath.Glob(filepath.Join(packDir, "*.pack"))
	if err != nil || len(packFiles) == 0 {
		t.Fatalf("glob pack files: %v (count=%d)", err, len(packFiles))
	}
	packBytes, err := os.ReadFile(packFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	idxPath := strings.TrimSuffix(packFiles[0], ".pack") + ".idx"
	idxBytes, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(packBytes)
	packID := hex.EncodeToString(sum[:])

	rk, err := tenant.NewRepoKey("acme", "merge-repo")
	if err != nil {
		t.Fatal(err)
	}
	metaStore := newFakeMetadataStore()
	metaStore.PutMeta(ddb.RepoMeta{
		Repo:            rk,
		HomeRegion:      "us-east-1",
		FailoverEpoch:   1,
		RefShards:       1,
		ManifestShards:  1,
		WriteState:      lease.ModeActive,
		DefaultBranch:   "refs/heads/main",
		RefVersion:      1,
		ManifestVersion: 1,
	})
	metaStore.SetRefs(rk, []ddb.RefState{
		{Repo: rk, RefName: "refs/heads/main", OID: baseOID},
		{Repo: rk, RefName: "refs/heads/feat-clean", OID: cleanHeadOID},
		{Repo: rk, RefName: "refs/heads/feat-ff", OID: ffHeadOID},
		{Repo: rk, RefName: "refs/heads/feat-conflict", OID: conflictHeadOID},
		{Repo: rk, RefName: "refs/heads/feat-multi", OID: multiHeadOID},
	})
	metaStore.AddManifest(rk, 0, ddb.PackManifest{
		Repo:      rk,
		ULID:      "01JDF8Z7Q2K9M4N6P8R0T2V4W6",
		PackID:    packID,
		SizeBytes: int64(len(packBytes)),
		Status:    ddb.PackStatusActive,
	})

	packFetcher := newFakePackFetcher()
	packFetcher.Put(packID, packBytes, idxBytes)

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	tp, err := telemetry.NewInMemoryProvider("stravin-node")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitExec,
		Telemetry:               tp,
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mat.Close)

	srv, err := NewGitDataServer(GitDataServerConfig{
		Materializer: mat,
		GitDataExec:  gitExec,
		Cache:        nvmeCache,
		Packs:        &fakeInitPackStore{fetcher: packFetcher},
		Committer:    &fakeMergeCommitter{metaStore: metaStore},
		Telemetry:    tp,
		Region:       "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	lis := bufconn.Listen(1024 * 1024)
	t.Cleanup(func() { _ = lis.Close() })
	grpcSrv := grpc.NewServer()
	rpc.RegisterGitDataServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	dialer := func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}
	cc, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	return &mergeTestFixture{
		repoKey:         rk,
		client:          rpc.NewGRPCGitDataClient(cc),
		mat:             mat,
		metaStore:       metaStore,
		baseOID:         baseOID,
		cleanHeadOID:    cleanHeadOID,
		ffHeadOID:       ffHeadOID,
		conflictHeadOID: conflictHeadOID,
		multiHeadOID:    multiHeadOID,
	}
}

func assertMaterializedFsck(t *testing.T, f *mergeTestFixture) {
	t.Helper()
	syncRes, err := f.mat.SyncAndPin(context.Background(), f.repoKey)
	if err != nil {
		t.Fatalf("SyncAndPin for fsck: %v", err)
	}
	defer syncRes.Handle.Release()
	cmd := exec.Command("git", "--git-dir", syncRes.Handle.Path(), "fsck", "--full", "--strict")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git fsck failed: %v\n%s", err, string(out))
	}
}

func findRef(t *testing.T, client rpc.GitDataClient, rk tenant.RepoKey, refName string) (string, bool) {
	t.Helper()
	resp, err := client.ListRefs(context.Background(), &rpc.ListRefsRequest{
		TenantID: string(rk.TenantID),
		RepoID:   string(rk.RepoID),
	})
	if err != nil {
		t.Fatalf("ListRefs: %v", err)
	}
	for _, r := range resp.Refs {
		if r.Name == refName {
			return r.TargetOID, true
		}
	}
	return "", false
}

func TestGitDataMergeRefs_MergeStrategy(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	resp, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID:        string(f.repoKey.TenantID),
		RepoID:          string(f.repoKey.RepoID),
		BaseRef:         "main",
		HeadRef:         "feat-clean",
		ExpectedBaseOID: f.baseOID,
		ExpectedHeadOID: f.cleanHeadOID,
		AuthorName:      "Ben",
		AuthorEmail:     "ben@stravin.dev",
		CommitMessage:   "Merge pull request #1 from feat-clean",
	})
	if err != nil {
		t.Fatalf("MergeRefs: %v", err)
	}
	if resp.BaseRef != "refs/heads/main" {
		t.Fatalf("BaseRef = %q, want refs/heads/main", resp.BaseRef)
	}
	if resp.PreviousBaseOID != f.baseOID || resp.HeadOID != f.cleanHeadOID || resp.Strategy != "merge" {
		t.Fatalf("unexpected response metadata: %+v", resp)
	}

	gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main")
	if !ok || gotMain != resp.MergeCommitOID {
		t.Fatalf("ListRefs refs/heads/main = (%q, %v), want %s", gotMain, ok, resp.MergeCommitOID)
	}
	// Source branch preserved when DeleteSourceBranch is false.
	if _, ok := findRef(t, f.client, f.repoKey, "refs/heads/feat-clean"); !ok {
		t.Fatalf("expected refs/heads/feat-clean to remain when DeleteSourceBranch is false")
	}

	// Verify commit log shows 2-parent merge commit.
	logResp, err := f.client.GetCommitLog(ctx, &rpc.GetCommitLogRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		Ref:      "refs/heads/main",
		Limit:    1,
	})
	if err != nil {
		t.Fatalf("GetCommitLog: %v", err)
	}
	if len(logResp.Commits) != 1 || logResp.Commits[0].OID != resp.MergeCommitOID {
		t.Fatalf("top commit = %+v, want %s", logResp.Commits, resp.MergeCommitOID)
	}
	if len(logResp.Commits[0].ParentOIDs) != 2 || logResp.Commits[0].ParentOIDs[0] != f.baseOID || logResp.Commits[0].ParentOIDs[1] != f.cleanHeadOID {
		t.Fatalf("parents = %v, want [%s %s]", logResp.Commits[0].ParentOIDs, f.baseOID, f.cleanHeadOID)
	}

	assertMaterializedFsck(t, f)
}

func TestGitDataMergeRefs_SquashAndDeleteSourceBranch(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	resp, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID:           string(f.repoKey.TenantID),
		RepoID:             string(f.repoKey.RepoID),
		BaseRef:            "refs/heads/main",
		HeadRef:            "refs/heads/feat-clean",
		Strategy:           "squash",
		AuthorName:         "Ben",
		AuthorEmail:        "ben@stravin.dev",
		CommitMessage:      "Squash feat-clean (#2)",
		DeleteSourceBranch: true,
	})
	if err != nil {
		t.Fatalf("MergeRefs(squash): %v", err)
	}
	if resp.Strategy != "squash" {
		t.Fatalf("Strategy = %q, want squash", resp.Strategy)
	}

	gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main")
	if !ok || gotMain != resp.MergeCommitOID {
		t.Fatalf("refs/heads/main = (%q, %v), want %s", gotMain, ok, resp.MergeCommitOID)
	}
	if _, exists := findRef(t, f.client, f.repoKey, "refs/heads/feat-clean"); exists {
		t.Fatalf("refs/heads/feat-clean should be deleted when DeleteSourceBranch is true")
	}

	logResp, err := f.client.GetCommitLog(ctx, &rpc.GetCommitLogRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		Ref:      "refs/heads/main",
		Limit:    1,
	})
	if err != nil {
		t.Fatalf("GetCommitLog: %v", err)
	}
	if len(logResp.Commits) != 1 || len(logResp.Commits[0].ParentOIDs) != 1 || logResp.Commits[0].ParentOIDs[0] != f.baseOID {
		t.Fatalf("squash parents = %v, want [%s]", logResp.Commits[0].ParentOIDs, f.baseOID)
	}

	assertMaterializedFsck(t, f)
}

func TestGitDataMergeRefs_RebaseFastForward(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	resp, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		BaseRef:  "main",
		HeadRef:  "feat-ff",
		Strategy: "rebase",
	})
	if err != nil {
		t.Fatalf("MergeRefs(rebase ff): %v", err)
	}
	if resp.MergeCommitOID != f.ffHeadOID || resp.Strategy != "rebase" {
		t.Fatalf("unexpected rebase ff response: %+v", resp)
	}
	gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main")
	if !ok || gotMain != f.ffHeadOID {
		t.Fatalf("refs/heads/main = (%q, %v), want %s", gotMain, ok, f.ffHeadOID)
	}
	assertMaterializedFsck(t, f)
}

func TestGitDataMergeRefs_RebaseNonFastForward(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	resp, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		BaseRef:  "main",
		HeadRef:  "feat-multi",
		Strategy: "rebase",
	})
	if err != nil {
		t.Fatalf("MergeRefs(rebase non-ff): %v", err)
	}
	if resp.MergeCommitOID == f.multiHeadOID || resp.MergeCommitOID == f.baseOID {
		t.Fatalf("expected new rebased tip, got %s", resp.MergeCommitOID)
	}

	logResp, err := f.client.GetCommitLog(ctx, &rpc.GetCommitLogRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		Ref:      "refs/heads/main",
		Limit:    3,
	})
	if err != nil {
		t.Fatalf("GetCommitLog: %v", err)
	}
	if len(logResp.Commits) < 3 {
		t.Fatalf("expected at least 3 commits, got %d", len(logResp.Commits))
	}
	if len(logResp.Commits[0].ParentOIDs) != 1 || len(logResp.Commits[1].ParentOIDs) != 1 || logResp.Commits[1].ParentOIDs[0] != f.baseOID {
		t.Fatalf("expected linear rebased history onto %s, got commits %+v", f.baseOID, logResp.Commits)
	}
	assertMaterializedFsck(t, f)
}

func TestGitDataMergeRefs_ConflictLeavesBaseUnchanged(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	_, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		BaseRef:  "main",
		HeadRef:  "feat-conflict",
		Strategy: "merge",
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("conflict code = %v (%v), want FailedPrecondition", status.Code(err), err)
	}
	gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main")
	if !ok || gotMain != f.baseOID {
		t.Fatalf("refs/heads/main changed after conflict: got %q, want %s", gotMain, f.baseOID)
	}
}

func TestGitDataMergeRefs_ExpectedOIDMismatch(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()
	wrongOID := strings.Repeat("a", 40)

	_, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID:        string(f.repoKey.TenantID),
		RepoID:          string(f.repoKey.RepoID),
		BaseRef:         "main",
		HeadRef:         "feat-clean",
		ExpectedBaseOID: wrongOID,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ExpectedBaseOID mismatch code = %v (%v), want FailedPrecondition", status.Code(err), err)
	}

	_, err = f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID:        string(f.repoKey.TenantID),
		RepoID:          string(f.repoKey.RepoID),
		BaseRef:         "main",
		HeadRef:         "feat-clean",
		ExpectedHeadOID: wrongOID,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ExpectedHeadOID mismatch code = %v (%v), want FailedPrecondition", status.Code(err), err)
	}

	gotMain, _ := findRef(t, f.client, f.repoKey, "refs/heads/main")
	if gotMain != f.baseOID {
		t.Fatalf("refs/heads/main changed after mismatch: got %q, want %s", gotMain, f.baseOID)
	}
}

func TestGitDataMergeRefs_ValidationAndAuth(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	// Tenant mismatch -> PermissionDenied.
	badTenantCtx := metadata.AppendToOutgoingContext(ctx,
		rpc.HeaderTenantID, "other-tenant",
		rpc.HeaderRepoID, string(f.repoKey.RepoID),
	)
	if _, err := f.client.MergeRefs(badTenantCtx, &rpc.MergeRefsRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		BaseRef:  "main",
		HeadRef:  "feat-clean",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant mismatch code = %v (%v), want PermissionDenied", status.Code(err), err)
	}

	// Missing ref -> NotFound.
	if _, err := f.client.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		BaseRef:  "main",
		HeadRef:  "does-not-exist",
	}); status.Code(err) != codes.NotFound {
		t.Fatalf("missing head_ref code = %v (%v), want NotFound", status.Code(err), err)
	}

	// Invalid ref names & same ref -> InvalidArgument.
	invalidReqs := []*rpc.MergeRefsRequest{
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), BaseRef: "main", HeadRef: "main"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), BaseRef: "refs/heads/main", HeadRef: "main"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), BaseRef: "../evil", HeadRef: "feat-clean"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), BaseRef: "main", HeadRef: "feat-clean", Strategy: "octopus"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), BaseRef: "main", HeadRef: "feat-clean", ExpectedBaseOID: "bad-oid"},
	}
	for i, req := range invalidReqs {
		if _, err := f.client.MergeRefs(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("invalid case %d: code = %v (%v), want InvalidArgument", i, status.Code(err), err)
		}
	}
}
