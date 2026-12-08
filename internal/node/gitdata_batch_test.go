package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

func TestGitDataBatchGetBlobsMixedHitsMissesAndCaps(t *testing.T) {
	fx := setupGitDataFixture(t)
	ctx := context.Background()
	missingOID := "ffffffffffffffffffffffffffffffffffffffff"

	resp, err := fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		BlobOIDs: []string{
			fx.readmeBlobOID,
			fx.emptyBlobOID,
			missingOID,
			fx.assetsTreeOID, // tree, not blob
			fx.readmeBlobOID, // duplicate
		},
	})
	if err != nil {
		t.Fatalf("BatchGetBlobs: %v", err)
	}
	if len(resp.Blobs) != 5 {
		t.Fatalf("len(Blobs) = %d, want 5", len(resp.Blobs))
	}

	wantReadme := "# Stravin Core\nline 2\nline 3\nline 4\n"
	if !resp.Blobs[0].Found || string(resp.Blobs[0].Data) != wantReadme || resp.Blobs[0].SizeBytes != uint64(len(wantReadme)) {
		t.Fatalf("blob[0] = %+v, want readme hit", resp.Blobs[0])
	}
	if !resp.Blobs[1].Found || len(resp.Blobs[1].Data) != 0 || resp.Blobs[1].SizeBytes != 0 {
		t.Fatalf("blob[1] = %+v, want empty blob hit", resp.Blobs[1])
	}
	if resp.Blobs[2].Found || resp.Blobs[2].Error != "not_found" {
		t.Fatalf("blob[2] = %+v, want not_found", resp.Blobs[2])
	}
	if resp.Blobs[3].Found || resp.Blobs[3].Error != "not_a_blob" {
		t.Fatalf("blob[3] = %+v, want not_a_blob", resp.Blobs[3])
	}
	if !resp.Blobs[4].Found || string(resp.Blobs[4].Data) != wantReadme {
		t.Fatalf("blob[4] = %+v, want duplicate readme hit", resp.Blobs[4])
	}
	if resp.TotalBytes != uint64(2*len(wantReadme)) {
		t.Fatalf("TotalBytes = %d, want %d", resp.TotalBytes, 2*len(wantReadme))
	}

	// Empty batch returns empty response cleanly.
	emptyResp, err := fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		BlobOIDs: nil,
	})
	if err != nil || len(emptyResp.Blobs) != 0 || emptyResp.TotalBytes != 0 {
		t.Fatalf("empty BatchGetBlobs = (%+v, %v), want empty", emptyResp, err)
	}

	// Total byte cap enforcement (512 KiB large blob vs 64 KiB cap).
	_, err = fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
		TenantID:      string(fx.repoKey.TenantID),
		RepoID:        string(fx.repoKey.RepoID),
		BlobOIDs:      []string{fx.readmeBlobOID, fx.largeBlobOID},
		MaxTotalBytes: 64 * 1024,
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("BatchGetBlobs over max_total_bytes code = %v, want ResourceExhausted", status.Code(err))
	}

	// Item count cap enforcement.
	tooMany := make([]string, rpc.MaxBatchGetBlobsOIDs+1)
	for i := range tooMany {
		tooMany[i] = fx.readmeBlobOID
	}
	_, err = fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		BlobOIDs: tooMany,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchGetBlobs over item cap code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestGitDataBatchGetTreesMatchesListTreeAndCaps(t *testing.T) {
	fx := setupGitDataFixture(t)
	ctx := context.Background()
	missingOID := "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

	// Get expected single ListTree output for assetsTreeOID.
	singleTree, err := fx.client.ListTree(ctx, &rpc.ListTreeRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		TreeOID:  fx.assetsTreeOID,
	})
	if err != nil {
		t.Fatalf("ListTree: %v", err)
	}

	resp, err := fx.client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		TreeOIDs: []string{
			fx.assetsTreeOID,
			missingOID,
			fx.readmeBlobOID, // blob, not tree
		},
	})
	if err != nil {
		t.Fatalf("BatchGetTrees: %v", err)
	}
	if len(resp.Trees) != 3 {
		t.Fatalf("len(Trees) = %d, want 3", len(resp.Trees))
	}
	if !resp.Trees[0].Found {
		t.Fatalf("tree[0] not found: %+v", resp.Trees[0])
	}
	if len(resp.Trees[0].Entries) != len(singleTree.Entries) {
		t.Fatalf("tree[0] entries = %d, want %d", len(resp.Trees[0].Entries), len(singleTree.Entries))
	}
	for i, got := range resp.Trees[0].Entries {
		want := singleTree.Entries[i]
		if got != want {
			t.Fatalf("tree[0].Entries[%d] = %+v, want %+v", i, got, want)
		}
	}
	if resp.Trees[1].Found || resp.Trees[1].Error != "not_found" {
		t.Fatalf("tree[1] = %+v, want not_found", resp.Trees[1])
	}
	if resp.Trees[2].Found || resp.Trees[2].Error != "not_a_tree" {
		t.Fatalf("tree[2] = %+v, want not_a_tree", resp.Trees[2])
	}

	// Byte cap enforcement.
	_, err = fx.client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
		TenantID:      string(fx.repoKey.TenantID),
		RepoID:        string(fx.repoKey.RepoID),
		TreeOIDs:      []string{fx.assetsTreeOID},
		MaxTotalBytes: 16,
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("BatchGetTrees over max_total_bytes code = %v, want ResourceExhausted", status.Code(err))
	}

	// Item count cap enforcement.
	tooMany := make([]string, rpc.MaxBatchGetTreesOIDs+1)
	for i := range tooMany {
		tooMany[i] = fx.assetsTreeOID
	}
	_, err = fx.client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		TreeOIDs: tooMany,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchGetTrees over item cap code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestGitDataBatchStatMixedTypesAndCaps(t *testing.T) {
	fx := setupGitDataFixture(t)
	ctx := context.Background()
	missingOID := "dddddddddddddddddddddddddddddddddddddddd"

	resp, err := fx.client.BatchStat(ctx, &rpc.BatchStatRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		OIDs: []string{
			fx.readmeBlobOID,
			fx.emptyBlobOID,
			fx.largeBlobOID,
			fx.assetsTreeOID,
			fx.secondCommit,
			missingOID,
		},
	})
	if err != nil {
		t.Fatalf("BatchStat: %v", err)
	}
	if len(resp.Entries) != 6 {
		t.Fatalf("len(Entries) = %d, want 6", len(resp.Entries))
	}

	wantReadmeLen := uint64(len("# Stravin Core\nline 2\nline 3\nline 4\n"))
	if !resp.Entries[0].Found || resp.Entries[0].Type != "blob" || resp.Entries[0].SizeBytes != wantReadmeLen {
		t.Fatalf("stat[0] = %+v, want blob len %d", resp.Entries[0], wantReadmeLen)
	}
	if !resp.Entries[1].Found || resp.Entries[1].Type != "blob" || resp.Entries[1].SizeBytes != 0 {
		t.Fatalf("stat[1] = %+v, want empty blob", resp.Entries[1])
	}
	if !resp.Entries[2].Found || resp.Entries[2].Type != "blob" || resp.Entries[2].SizeBytes != 512*1024 {
		t.Fatalf("stat[2] = %+v, want 512KiB blob", resp.Entries[2])
	}
	if !resp.Entries[3].Found || resp.Entries[3].Type != "tree" || resp.Entries[3].SizeBytes == 0 {
		t.Fatalf("stat[3] = %+v, want tree", resp.Entries[3])
	}
	if !resp.Entries[4].Found || resp.Entries[4].Type != "commit" || resp.Entries[4].SizeBytes == 0 {
		t.Fatalf("stat[4] = %+v, want commit", resp.Entries[4])
	}
	if resp.Entries[5].Found {
		t.Fatalf("stat[5] = %+v, want miss", resp.Entries[5])
	}

	// Item count cap enforcement.
	tooMany := make([]string, rpc.MaxBatchStatOIDs+1)
	for i := range tooMany {
		tooMany[i] = fx.readmeBlobOID
	}
	_, err = fx.client.BatchStat(ctx, &rpc.BatchStatRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		OIDs:     tooMany,
	})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("BatchStat over item cap code = %v, want InvalidArgument", status.Code(err))
	}
}

func TestGitDataBatchCrossTenantAndInvalidOIDRejection(t *testing.T) {
	fx := setupGitDataFixture(t)
	ctx := context.Background()

	// Cross-tenant metadata mismatch must fail closed with PermissionDenied.
	wrongTenantCtx := metadata.AppendToOutgoingContext(ctx,
		rpc.HeaderTenantID, "other-tenant",
		rpc.HeaderRepoID, string(fx.repoKey.RepoID),
	)
	if _, err := fx.client.BatchGetBlobs(wrongTenantCtx, &rpc.BatchGetBlobsRequest{
		TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), BlobOIDs: []string{fx.readmeBlobOID},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchGetBlobs cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}
	if _, err := fx.client.BatchGetTrees(wrongTenantCtx, &rpc.BatchGetTreesRequest{
		TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), TreeOIDs: []string{fx.assetsTreeOID},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchGetTrees cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}
	if _, err := fx.client.BatchStat(wrongTenantCtx, &rpc.BatchStatRequest{
		TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), OIDs: []string{fx.readmeBlobOID},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchStat cross-tenant code = %v, want PermissionDenied", status.Code(err))
	}

	// Cross-repo metadata mismatch must fail closed with PermissionDenied.
	wrongRepoCtx := metadata.AppendToOutgoingContext(ctx,
		rpc.HeaderTenantID, string(fx.repoKey.TenantID),
		rpc.HeaderRepoID, "other-repo",
	)
	if _, err := fx.client.BatchStat(wrongRepoCtx, &rpc.BatchStatRequest{
		TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), OIDs: []string{fx.readmeBlobOID},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("BatchStat cross-repo code = %v, want PermissionDenied", status.Code(err))
	}

	// Invalid OIDs must fail with InvalidArgument.
	badOIDs := []string{"", "not-hex", "../etc/passwd", "123456789012345678901234567890123456789"}
	for _, bad := range badOIDs {
		if _, err := fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
			TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), BlobOIDs: []string{bad},
		}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("BatchGetBlobs(%q) code = %v, want InvalidArgument", bad, status.Code(err))
		}
		if _, err := fx.client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
			TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), TreeOIDs: []string{bad},
		}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("BatchGetTrees(%q) code = %v, want InvalidArgument", bad, status.Code(err))
		}
		if _, err := fx.client.BatchStat(ctx, &rpc.BatchStatRequest{
			TenantID: string(fx.repoKey.TenantID), RepoID: string(fx.repoKey.RepoID), OIDs: []string{bad},
		}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("BatchStat(%q) code = %v, want InvalidArgument", bad, status.Code(err))
		}
	}
}

type forbiddenGitDataExecutor struct {
	gitexec.GitDataExecutor
	t *testing.T
}

func (f forbiddenGitDataExecutor) ExecCatFileBatchCheck(context.Context, gitexec.CatFileBatchCheckRequest) (map[string]gitexec.ObjectMeta, error) {
	f.t.Error("unexpected subprocess call: ExecCatFileBatchCheck")
	return nil, fmt.Errorf("subprocess forbidden")
}

func (f forbiddenGitDataExecutor) ExecCatFileBlob(context.Context, gitexec.CatFileBlobRequest) error {
	f.t.Error("unexpected subprocess call: ExecCatFileBlob")
	return fmt.Errorf("subprocess forbidden")
}

func (f forbiddenGitDataExecutor) ExecLsTree(context.Context, gitexec.LsTreeRequest) error {
	f.t.Error("unexpected subprocess call: ExecLsTree")
	return fmt.Errorf("subprocess forbidden")
}

func (f forbiddenGitDataExecutor) ExecRevParse(context.Context, gitexec.RevParseRequest) (string, error) {
	f.t.Error("unexpected subprocess call: ExecRevParse")
	return "", fmt.Errorf("subprocess forbidden")
}

func TestGitDataBatchZeroSubprocessSpawningAndConcurrentRace(t *testing.T) {
	fx := setupGitDataFixture(t)
	ctx := context.Background()

	// Warm the repo once via BatchStat, then test concurrency under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				if _, err := fx.client.BatchGetBlobs(ctx, &rpc.BatchGetBlobsRequest{
					TenantID: string(fx.repoKey.TenantID),
					RepoID:   string(fx.repoKey.RepoID),
					BlobOIDs: []string{fx.readmeBlobOID, fx.pngBlobOID, fx.emptyBlobOID},
				}); err != nil {
					t.Errorf("concurrent BatchGetBlobs: %v", err)
				}
				if _, err := fx.client.BatchGetTrees(ctx, &rpc.BatchGetTreesRequest{
					TenantID: string(fx.repoKey.TenantID),
					RepoID:   string(fx.repoKey.RepoID),
					TreeOIDs: []string{fx.assetsTreeOID},
				}); err != nil {
					t.Errorf("concurrent BatchGetTrees: %v", err)
				}
				if _, err := fx.client.BatchStat(ctx, &rpc.BatchStatRequest{
					TenantID: string(fx.repoKey.TenantID),
					RepoID:   string(fx.repoKey.RepoID),
					OIDs:     []string{fx.readmeBlobOID, fx.assetsTreeOID, fx.secondCommit},
				}); err != nil {
					t.Errorf("concurrent BatchStat: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	// Verify with a forbiddenGitDataExecutor that zero gitexec subprocesses are spawned.
	workDir := t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.txt"), []byte("zero subprocess"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	blobOID := runGit("rev-parse", "HEAD:a.txt")
	treeOID := runGit("rev-parse", "HEAD^{tree}")
	commitOID := runGit("rev-parse", "HEAD")
	runGit("repack", "-a", "-d", "-q")

	packMatches, _ := filepath.Glob(filepath.Join(workDir, ".git", "objects", "pack", "*.pack"))
	packBytes, _ := os.ReadFile(packMatches[0])
	idxBytes, _ := os.ReadFile(strings.TrimSuffix(packMatches[0], ".pack") + ".idx")
	packSum := sha256.Sum256(packBytes)
	packID := hex.EncodeToString(packSum[:])

	rk, _ := tenant.NewRepoKey("acme", "zero-subproc")
	metaStore := newFakeMetadataStore()
	metaStore.PutMeta(ddb.RepoMeta{
		Repo: rk, HomeRegion: "us-east-1", FailoverEpoch: 1,
		RefShards: 1, ManifestShards: 1, WriteState: lease.ModeActive, DefaultBranch: "refs/heads/main",
	})
	metaStore.SetRefs(rk, []ddb.RefState{{Repo: rk, RefName: "refs/heads/main", OID: commitOID}})
	metaStore.AddManifest(rk, 0, ddb.PackManifest{
		Repo: rk, ULID: "01JDF8Z7Q2K9M4N6P8R0T2V4W9", PackID: packID, SizeBytes: int64(len(packBytes)), Status: ddb.PackStatusActive,
	})
	packFetcher := newFakePackFetcher()
	packFetcher.Put(packID, packBytes, idxBytes)
	nvmeCache, _ := cache.New(cache.Config{Root: t.TempDir()})
	realExec := gitexec.NewSubprocessExecutor(gitexec.Config{})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta: metaStore, Packs: packFetcher, Cache: nvmeCache, GitExecutor: realExec,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mat.Close)

	srv, err := NewGitDataServer(GitDataServerConfig{
		Materializer: mat,
		GitDataExec:  forbiddenGitDataExecutor{GitDataExecutor: realExec, t: t},
	})
	if err != nil {
		t.Fatal(err)
	}
	authedCtx, _ := tenant.WithRepoKey(ctx, rk)

	bResp, err := srv.BatchGetBlobs(authedCtx, &rpc.BatchGetBlobsRequest{
		TenantID: string(rk.TenantID), RepoID: string(rk.RepoID), BlobOIDs: []string{blobOID},
	})
	if err != nil || len(bResp.Blobs) != 1 || string(bResp.Blobs[0].Data) != "zero subprocess" {
		t.Fatalf("BatchGetBlobs(zero-subproc) = (%+v, %v)", bResp, err)
	}
	tResp, err := srv.BatchGetTrees(authedCtx, &rpc.BatchGetTreesRequest{
		TenantID: string(rk.TenantID), RepoID: string(rk.RepoID), TreeOIDs: []string{treeOID},
	})
	if err != nil || len(tResp.Trees) != 1 || len(tResp.Trees[0].Entries) != 1 {
		t.Fatalf("BatchGetTrees(zero-subproc) = (%+v, %v)", tResp, err)
	}
	sResp, err := srv.BatchStat(authedCtx, &rpc.BatchStatRequest{
		TenantID: string(rk.TenantID), RepoID: string(rk.RepoID), OIDs: []string{blobOID, treeOID, commitOID},
	})
	if err != nil || len(sResp.Entries) != 3 || !sResp.Entries[0].Found {
		t.Fatalf("BatchStat(zero-subproc) = (%+v, %v)", sResp, err)
	}
}

type batchBenchFixture struct {
	repoKey  tenant.RepoKey
	client   rpc.GitDataClient
	blobOIDs []string
	treeOIDs []string
}

func setupBatchBenchFixture(b *testing.B, numBlobs, numSubdirs int) *batchBenchFixture {
	b.Helper()

	workDir := b.TempDir()
	runGit := func(args ...string) string {
		b.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = workDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Bench", "GIT_AUTHOR_EMAIL=bench@example.com",
			"GIT_COMMITTER_NAME=Bench", "GIT_COMMITTER_EMAIL=bench@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			b.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	for d := range numSubdirs {
		dir := filepath.Join(workDir, fmt.Sprintf("dir_%02d", d))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			b.Fatal(err)
		}
		for f := range numBlobs / numSubdirs {
			content := bytes.Repeat([]byte(fmt.Sprintf("dir=%02d file=%02d payload line\n", d, f)), 32)
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file_%02d.txt", f)), content, 0o600); err != nil {
				b.Fatal(err)
			}
		}
	}
	runGit("add", ".")
	runGit("commit", "-m", "bench repo")
	commitOID := runGit("rev-parse", "HEAD")

	blobOIDs := make([]string, 0, numBlobs)
	treeOIDs := make([]string, 0, numSubdirs)
	for d := range numSubdirs {
		treeOIDs = append(treeOIDs, runGit("rev-parse", fmt.Sprintf("HEAD:dir_%02d", d)))
		for f := range numBlobs / numSubdirs {
			blobOIDs = append(blobOIDs, runGit("rev-parse", fmt.Sprintf("HEAD:dir_%02d/file_%02d.txt", d, f)))
		}
	}

	runGit("repack", "-a", "-d", "-q")
	packMatches, _ := filepath.Glob(filepath.Join(workDir, ".git", "objects", "pack", "*.pack"))
	packBytes, err := os.ReadFile(packMatches[0])
	if err != nil {
		b.Fatal(err)
	}
	idxBytes, err := os.ReadFile(strings.TrimSuffix(packMatches[0], ".pack") + ".idx")
	if err != nil {
		b.Fatal(err)
	}
	packSum := sha256.Sum256(packBytes)
	packID := hex.EncodeToString(packSum[:])

	rk, err := tenant.NewRepoKey("acme", "bench-repo")
	if err != nil {
		b.Fatal(err)
	}
	metaStore := newFakeMetadataStore()
	metaStore.PutMeta(ddb.RepoMeta{
		Repo: rk, HomeRegion: "us-east-1", FailoverEpoch: 1,
		RefShards: 1, ManifestShards: 1, WriteState: lease.ModeActive, DefaultBranch: "refs/heads/main",
	})
	metaStore.SetRefs(rk, []ddb.RefState{{Repo: rk, RefName: "refs/heads/main", OID: commitOID}})
	metaStore.AddManifest(rk, 0, ddb.PackManifest{
		Repo: rk, ULID: "01JDF8Z7Q2K9M4N6P8R0T2V4W0", PackID: packID, SizeBytes: int64(len(packBytes)), Status: ddb.PackStatusActive,
	})
	packFetcher := newFakePackFetcher()
	packFetcher.Put(packID, packBytes, idxBytes)
	nvmeCache, err := cache.New(cache.Config{Root: b.TempDir()})
	if err != nil {
		b.Fatal(err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta: metaStore, Packs: packFetcher, Cache: nvmeCache, GitExecutor: gitExec,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(mat.Close)

	srv, err := NewGitDataServer(GitDataServerConfig{
		Materializer: mat,
		GitDataExec:  gitExec,
		Telemetry:    telemetry.NewNoopProvider(),
		Region:       "us-east-1",
	})
	if err != nil {
		b.Fatal(err)
	}

	lis := bufconn.Listen(4 * 1024 * 1024)
	b.Cleanup(func() { _ = lis.Close() })
	grpcSrv := grpc.NewServer()
	rpc.RegisterGitDataServer(grpcSrv, srv)
	go func() { _ = grpcSrv.Serve(lis) }()
	b.Cleanup(grpcSrv.Stop)

	cc, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = cc.Close() })
	client := rpc.NewGRPCGitDataClient(cc)

	// Warm NVMe cache and idxCache before timing.
	if _, err := client.BatchStat(context.Background(), &rpc.BatchStatRequest{
		TenantID: string(rk.TenantID), RepoID: string(rk.RepoID), OIDs: blobOIDs[:1],
	}); err != nil {
		b.Fatalf("warmup BatchStat: %v", err)
	}

	return &batchBenchFixture{
		repoKey:  rk,
		client:   client,
		blobOIDs: blobOIDs,
		treeOIDs: treeOIDs,
	}
}

func BenchmarkGitData_BatchGetBlobs_20(b *testing.B) {
	fx := setupBatchBenchFixture(b, 20, 5)
	ctx := context.Background()
	req := &rpc.BatchGetBlobsRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		BlobOIDs: fx.blobOIDs,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp, err := fx.client.BatchGetBlobs(ctx, req)
		if err != nil || len(resp.Blobs) != len(fx.blobOIDs) {
			b.Fatalf("BatchGetBlobs: err=%v len=%d", err, len(resp.Blobs))
		}
	}
}

func BenchmarkGitData_SingleGetBlob_20(b *testing.B) {
	fx := setupBatchBenchFixture(b, 20, 5)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for _, oid := range fx.blobOIDs {
			stream, err := fx.client.GetBlob(ctx, &rpc.GetBlobRequest{
				TenantID: string(fx.repoKey.TenantID),
				RepoID:   string(fx.repoKey.RepoID),
				BlobOID:  oid,
			})
			if err != nil {
				b.Fatalf("GetBlob: %v", err)
			}
			for {
				_, err := stream.Recv()
				if err == io.EOF {
					break
				}
				if err != nil {
					b.Fatalf("GetBlob Recv: %v", err)
				}
			}
		}
	}
}

func BenchmarkGitData_BatchGetTrees_10(b *testing.B) {
	fx := setupBatchBenchFixture(b, 20, 10)
	ctx := context.Background()
	req := &rpc.BatchGetTreesRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		TreeOIDs: fx.treeOIDs,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp, err := fx.client.BatchGetTrees(ctx, req)
		if err != nil || len(resp.Trees) != len(fx.treeOIDs) {
			b.Fatalf("BatchGetTrees: err=%v len=%d", err, len(resp.Trees))
		}
	}
}

func BenchmarkGitData_SingleListTree_10(b *testing.B) {
	fx := setupBatchBenchFixture(b, 20, 10)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for _, oid := range fx.treeOIDs {
			resp, err := fx.client.ListTree(ctx, &rpc.ListTreeRequest{
				TenantID: string(fx.repoKey.TenantID),
				RepoID:   string(fx.repoKey.RepoID),
				TreeOID:  oid,
			})
			if err != nil || len(resp.Entries) == 0 {
				b.Fatalf("ListTree: err=%v len=%d", err, len(resp.Entries))
			}
		}
	}
}

func BenchmarkGitData_BatchStat_20(b *testing.B) {
	fx := setupBatchBenchFixture(b, 20, 5)
	ctx := context.Background()
	req := &rpc.BatchStatRequest{
		TenantID: string(fx.repoKey.TenantID),
		RepoID:   string(fx.repoKey.RepoID),
		OIDs:     fx.blobOIDs,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp, err := fx.client.BatchStat(ctx, req)
		if err != nil || len(resp.Entries) != len(fx.blobOIDs) {
			b.Fatalf("BatchStat: err=%v len=%d", err, len(resp.Entries))
		}
	}
}
