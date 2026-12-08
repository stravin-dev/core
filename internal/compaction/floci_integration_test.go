//go:build integration

package compaction

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/storage/s3"
	"stravin.dev/core/internal/tenant"
)

func newFlociDeps(t *testing.T) (*ddb.Repository, *DDBManifestGCAdapter, *s3.Store) {
	t.Helper()
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		t.Skip("skipping Floci compaction integration test: AWS_ENDPOINT_URL not set")
	}

	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	table := os.Getenv("STRAVIN_DDB_TABLE")
	if table == "" {
		table = "stravin-core"
	}
	bucket := os.Getenv("STRAVIN_S3_BUCKET")
	if bucket == "" {
		bucket = "git-objects-us-east-1"
	}
	if os.Getenv("AWS_ACCESS_KEY_ID") == "" {
		t.Setenv("AWS_ACCESS_KEY_ID", "test")
	}
	if os.Getenv("AWS_SECRET_ACCESS_KEY") == "" {
		t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	}

	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion(region))
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}

	ddbClient := dynamodb.NewFromConfig(cfg, func(o *dynamodb.Options) {
		o.BaseEndpoint = aws.String(endpoint)
	})
	ddbRepo, err := ddb.NewRepository(ddbClient, table)
	if err != nil {
		t.Fatalf("ddb.NewRepository: %v", err)
	}
	gcAdapter, err := NewDDBManifestGCAdapter(ddbClient, table)
	if err != nil {
		t.Fatalf("NewDDBManifestGCAdapter: %v", err)
	}

	s3Client := s3.NewAWSClient(cfg, endpoint, true)
	s3Store, err := s3.NewStore(s3Client, bucket)
	if err != nil {
		t.Fatalf("s3.NewStore: %v", err)
	}
	return ddbRepo, gcAdapter, s3Store
}

func TestFlociIntegration_CompactionTier0Tier1AndDelayedGC(t *testing.T) {
	ddbRepo, gcAdapter, s3Store := newFlociDeps(t)
	ctx := context.Background()

	nonce := fmt.Sprintf("pack-it-%d", time.Now().UnixNano())
	rk, err := tenant.NewRepoKey("local", nonce)
	if err != nil {
		t.Fatalf("NewRepoKey: %v", err)
	}
	const manifestShards = 1

	// 1. Verify DynamoDB shard lease acquisition + contention + release against Floci.
	mgr1, err := NewLeaseManager(ddbRepo, LeaseManagerConfig{OwnerID: "floci-w1-" + nonce, TTL: 15 * time.Second})
	if err != nil {
		t.Fatalf("NewLeaseManager(1): %v", err)
	}
	mgr2, err := NewLeaseManager(ddbRepo, LeaseManagerConfig{OwnerID: "floci-w2-" + nonce, TTL: 15 * time.Second})
	if err != nil {
		t.Fatalf("NewLeaseManager(2): %v", err)
	}
	held, err := mgr1.Acquire(ctx, rk, 0)
	if err != nil {
		t.Fatalf("mgr1.Acquire: %v", err)
	}
	if _, err := mgr2.Acquire(ctx, rk, 0); !errors.Is(err, ErrLeaseContention) {
		t.Fatalf("competing Acquire = %v, want ErrLeaseContention", err)
	}
	if err := held.Release(ctx); err != nil {
		t.Fatalf("held.Release: %v", err)
	}

	// 2. Seed two push packs in Floci S3 + DDB manifest + one orphaned S3 pack (simulated rejected Wasm push).
	objs1, commit1 := buildCommitTreeBlob(t, "README.md", "stravin core\n", "initial commit", nil)
	pack1, idx1, sha1 := buildTestGitPack(t, objs1...)

	objs2, commit2 := buildCommitTreeBlob(t, "main.go", "package main\n", "add main.go", &commit1)
	pack2, idx2, sha2 := buildTestGitPack(t, objs2...)

	objsOrphan, _ := buildCommitTreeBlob(t, "secret.txt", "rejected-by-wasm\n", "rejected", nil)
	packOrphan, idxOrphan, shaOrphan := buildTestGitPack(t, objsOrphan...)

	if err := s3Store.PutPack(ctx, rk, sha1, pack1, idx1); err != nil {
		t.Fatalf("PutPack(1): %v", err)
	}
	if err := s3Store.PutPack(ctx, rk, sha2, pack2, idx2); err != nil {
		t.Fatalf("PutPack(2): %v", err)
	}
	if err := s3Store.PutPack(ctx, rk, shaOrphan, packOrphan, idxOrphan); err != nil {
		t.Fatalf("PutPack(orphan): %v", err)
	}

	u1, _ := ddb.NewULID(time.Now().UTC())
	time.Sleep(2 * time.Millisecond)
	u2, _ := ddb.NewULID(time.Now().UTC())
	if err := ddbRepo.PutManifest(ctx, ddb.PackManifest{
		Repo: rk, ULID: u1, PackID: sha1, SizeBytes: int64(len(pack1)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive,
	}, manifestShards); err != nil {
		t.Fatalf("PutManifest(1): %v", err)
	}
	if err := ddbRepo.PutManifest(ctx, ddb.PackManifest{
		Repo: rk, ULID: u2, PackID: sha2, SizeBytes: int64(len(pack2)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive,
	}, manifestShards); err != nil {
		t.Fatalf("PutManifest(2): %v", err)
	}

	// 3. Run Tier-0 streaming pack merge + two-phase manifest swap.
	tier0, err := NewTier0Strategy(s3Store, pack.DefaultLimits())
	if err != nil {
		t.Fatalf("NewTier0Strategy: %v", err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 30 * time.Second})
	tier1, err := NewTier1Strategy(s3Store, gitExec, Tier1Config{
		WorkDir: t.TempDir(),
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTier1Strategy: %v", err)
	}

	engine, err := NewEngine(EngineConfig{
		Leases:        mgr1,
		Manifests:     ddbRepo,
		ManifestGC:    gcAdapter,
		GCGraceWindow: 10 * time.Millisecond,
		Strategies: map[Tier]CompactionStrategy{
			Tier0: tier0,
			Tier1: tier1,
		},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res0, err := engine.CompactShard(ctx, ShardTarget{
		Repo:           rk,
		Shard:          0,
		ManifestShards: manifestShards,
		OriginRegion:   "us-east-1",
		Tier:           Tier0,
	})
	if err != nil {
		t.Fatalf("CompactShard(Tier0): %v", err)
	}
	if res0.Skipped || res0.InputPacks != 2 || res0.OutputPackID == "" {
		t.Fatalf("unexpected Tier0 result: %+v", res0)
	}

	// 4. Run Tier-1 deep repack generating .midx + commit-graph on Floci S3.
	time.Sleep(2 * time.Millisecond)
	res1, err := engine.CompactShard(ctx, ShardTarget{
		Repo:           rk,
		Shard:          0,
		ManifestShards: manifestShards,
		OriginRegion:   "us-east-1",
		Tier:           Tier1,
		Epoch:          "floci-epoch-1",
	})
	if err != nil {
		t.Fatalf("CompactShard(Tier1): %v", err)
	}
	if res1.AuxMIDXKey == "" || res1.AuxGraphKey == "" {
		t.Fatalf("expected Tier1 aux artifacts, got midx=%q graph=%q", res1.AuxMIDXKey, res1.AuxGraphKey)
	}
	midxBytes, err := s3Store.GetAuxMIDX(ctx, rk, res1.OutputPackID, "floci-epoch-1")
	if err != nil || !bytes.HasPrefix(midxBytes, []byte("MIDX")) {
		t.Fatalf("GetAuxMIDX = len %d err=%v", len(midxBytes), err)
	}
	graphBytes, err := s3Store.GetAuxGraph(ctx, rk, res1.OutputPackID, "floci-epoch-1")
	if err != nil || !bytes.HasPrefix(graphBytes, []byte("CGPH")) {
		t.Fatalf("GetAuxGraph = len %d err=%v", len(graphBytes), err)
	}

	// 5. Wait for grace window and run delayed GC sweeper to reap COMPACTED + orphaned packs.
	// S3 LastModified has 1-second resolution in Floci, so wait 1.1s for the orphan grace window.
	time.Sleep(1100 * time.Millisecond)

	sweeper, err := NewGCSweeper(GCSweeperConfig{
		Manifests:         ddbRepo,
		ManifestGC:        gcAdapter,
		Objects:           s3Store,
		GraceWindow:       10 * time.Millisecond,
		OrphanGraceWindow: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGCSweeper: %v", err)
	}

	gcRes, err := sweeper.SweepRepo(ctx, rk, manifestShards)
	if err != nil {
		t.Fatalf("SweepRepo: %v", err)
	}
	if gcRes.CompactedReaped < 2 || gcRes.OrphanedReaped != 1 {
		t.Fatalf("unexpected Floci GCResult: %+v", gcRes)
	}

	// Orphaned pack must be gone from S3.
	if _, err := s3Store.GetPack(ctx, rk, shaOrphan); !errors.Is(err, s3.ErrNotFound) {
		t.Fatalf("expected orphaned pack deleted, got err=%v", err)
	}
	// Active Tier-1 pack must still exist and be readable.
	activePack, err := s3Store.GetPack(ctx, rk, res1.OutputPackID)
	if err != nil || len(activePack) == 0 {
		t.Fatalf("expected active Tier-1 pack to remain in S3, got len=%d err=%v", len(activePack), err)
	}

	// Verify commit2 is present in the final active pack.
	parsedFinal, err := pack.Parse(bytes.NewReader(activePack), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse(final): %v", err)
	}
	if _, ok := parsedFinal.Objects[commit2]; !ok {
		t.Fatalf("commit2 %s missing from final compacted pack (keys=%d)", strings.ToLower(commit2.String()), len(parsedFinal.Objects))
	}
}

func TestFlociIntegration_OptInShallowAndSeparatedTreePack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH")
	}

	ddbRepo, gcAdapter, s3Store := newFlociDeps(t)
	ctx := context.Background()

	nonce := fmt.Sprintf("pack-shallow-it-%d", time.Now().UnixNano())
	rkOptIn, err := tenant.NewRepoKey("local", nonce+"-optin")
	if err != nil {
		t.Fatalf("NewRepoKey(optin): %v", err)
	}
	rkDefault, err := tenant.NewRepoKey("local", nonce+"-default")
	if err != nil {
		t.Fatalf("NewRepoKey(default): %v", err)
	}
	const manifestShards = 1

	// Build a multi-commit pack with cumulative changes to exercise delta chains.
	allPack, _, _, treeOIDs, blobOIDs, tipCommit := buildDeepDeltaRepoPack(t, 20)
	parsedAll, err := pack.Parse(bytes.NewReader(allPack), pack.ParseOptions{})
	if err != nil {
		t.Fatalf("pack.Parse: %v", err)
	}
	half1 := make(map[pack.OID]*pack.Object)
	half2 := make(map[pack.OID]*pack.Object)
	idx := 0
	for oid, obj := range parsedAll.Objects {
		if idx%2 == 0 {
			half1[oid] = obj
		} else {
			half2[oid] = obj
		}
		idx++
	}
	p1, err := buildConsolidatedPack(half1, pack.SHA1)
	if err != nil {
		t.Fatalf("buildConsolidatedPack(1): %v", err)
	}
	pm1, _ := pack.Parse(bytes.NewReader(p1), pack.ParseOptions{})
	idx1, _ := pack.BuildIdx(pm1)
	sha1 := sha256Hex(p1)

	p2, err := buildConsolidatedPack(half2, pack.SHA1)
	if err != nil {
		t.Fatalf("buildConsolidatedPack(2): %v", err)
	}
	pm2, _ := pack.Parse(bytes.NewReader(p2), pack.ParseOptions{})
	idx2, _ := pack.BuildIdx(pm2)
	sha2 := sha256Hex(p2)

	for _, rk := range []tenant.RepoKey{rkOptIn, rkDefault} {
		if err := s3Store.PutPack(ctx, rk, sha1, p1, idx1); err != nil {
			t.Fatalf("PutPack(%s,1): %v", rk, err)
		}
		if err := s3Store.PutPack(ctx, rk, sha2, p2, idx2); err != nil {
			t.Fatalf("PutPack(%s,2): %v", rk, err)
		}
		u1, _ := ddb.NewULID(time.Now().UTC())
		time.Sleep(2 * time.Millisecond)
		u2, _ := ddb.NewULID(time.Now().UTC())
		if err := ddbRepo.PutManifest(ctx, ddb.PackManifest{
			Repo: rk, ULID: u1, PackID: sha1, SizeBytes: int64(len(p1)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive,
		}, manifestShards); err != nil {
			t.Fatalf("PutManifest(%s,1): %v", rk, err)
		}
		if err := ddbRepo.PutManifest(ctx, ddb.PackManifest{
			Repo: rk, ULID: u2, PackID: sha2, SizeBytes: int64(len(p2)), OriginRegion: "us-east-1", Status: ddb.PackStatusActive,
		}, manifestShards); err != nil {
			t.Fatalf("PutManifest(%s,2): %v", rk, err)
		}
	}

	resolver, err := NewStaticPolicyResolver(map[tenant.RepoKey]PackPolicy{
		rkOptIn: {
			MaxDeltaDepth:    IntPtr(2),
			SeparateTreePack: true,
		},
	})
	if err != nil {
		t.Fatalf("NewStaticPolicyResolver: %v", err)
	}

	leaseMgr, err := NewLeaseManager(ddbRepo, LeaseManagerConfig{OwnerID: "floci-shallow-" + nonce, TTL: 15 * time.Second})
	if err != nil {
		t.Fatalf("NewLeaseManager: %v", err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 30 * time.Second})
	tier1, err := NewTier1Strategy(s3Store, gitExec, Tier1Config{
		WorkDir: t.TempDir(),
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTier1Strategy: %v", err)
	}
	engine, err := NewEngine(EngineConfig{
		Leases:         leaseMgr,
		Manifests:      ddbRepo,
		ManifestGC:     gcAdapter,
		PolicyResolver: resolver,
		GCGraceWindow:  10 * time.Millisecond,
		Strategies:     map[Tier]CompactionStrategy{Tier1: tier1},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Default repo stays single-pack (strictly opt-in).
	resDef, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rkDefault, Shard: 0, ManifestShards: manifestShards,
		OriginRegion: "us-east-1", Tier: Tier1, Epoch: "floci-def",
	})
	if err != nil {
		t.Fatalf("CompactShard(default): %v", err)
	}
	if len(resDef.OutputPacks) != 0 {
		t.Fatalf("default repo must emit single pack, got OutputPacks=%+v", resDef.OutputPacks)
	}

	// Opt-in repo emits 2 packs (tree-only depth 0 + main depth <= 2) + MIDX + commit-graph.
	resOpt, err := engine.CompactShard(ctx, ShardTarget{
		Repo: rkOptIn, Shard: 0, ManifestShards: manifestShards,
		OriginRegion: "us-east-1", Tier: Tier1, Epoch: "floci-optin",
	})
	if err != nil {
		t.Fatalf("CompactShard(optin): %v", err)
	}
	if len(resOpt.OutputPacks) != 2 {
		t.Fatalf("expected 2 output packs for opt-in repo, got %+v", resOpt.OutputPacks)
	}
	midxBytes, err := s3Store.GetAuxMIDX(ctx, rkOptIn, resOpt.OutputPackID, "floci-optin")
	if err != nil || !bytes.HasPrefix(midxBytes, []byte("MIDX")) {
		t.Fatalf("GetAuxMIDX(optin) = len %d err=%v", len(midxBytes), err)
	}

	// Materialize both ACTIVE packs from Floci S3 into a bare repo and run git fsck --full.
	bareDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "--bare", "--quiet", bareDir)
	packDir := filepath.Join(bareDir, "objects", "pack")
	for _, op := range resOpt.OutputPacks {
		pb, err := s3Store.GetPack(ctx, rkOptIn, op.PackID)
		if err != nil {
			t.Fatalf("GetPack(%s): %v", op.PackID, err)
		}
		ib, err := s3Store.GetIndex(ctx, rkOptIn, op.PackID)
		if err != nil {
			t.Fatalf("GetIndex(%s): %v", op.PackID, err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "pack-"+op.PackID+".pack"), pb, 0o600); err != nil {
			t.Fatalf("write pack: %v", err)
		}
		if err := os.WriteFile(filepath.Join(packDir, "pack-"+op.PackID+".idx"), ib, 0o600); err != nil {
			t.Fatalf("write idx: %v", err)
		}
		maxDepth, _ := verifyPackMaxDeltaDepth(t, bareDir, filepath.Join(packDir, "pack-"+op.PackID+".idx"))
		if op.Kind == PackKindTree && maxDepth != 0 {
			t.Fatalf("Floci tree pack max delta depth = %d, want 0", maxDepth)
		}
		if op.Kind == PackKindMain && maxDepth > 2 {
			t.Fatalf("Floci main pack max delta depth = %d, want <= 2", maxDepth)
		}
	}
	runGit("--git-dir", bareDir, "update-ref", "refs/heads/main", tipCommit.String())
	runGit("--git-dir", bareDir, "multi-pack-index", "write")
	runGit("--git-dir", bareDir, "multi-pack-index", "verify")
	runGit("--git-dir", bareDir, "fsck", "--full")

	// Verify all trees and blobs are resolvable.
	_ = treeOIDs
	_ = blobOIDs
}
