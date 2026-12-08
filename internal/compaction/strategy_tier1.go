package compaction

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/storage/s3"
	"stravin.dev/core/internal/tenant"
)

const (
	bareDirPerm  = 0o700
	bareFilePerm = 0o600
)

// Tier1Strategy implements deep LSM Tier-1 compaction strictly through the
// sandboxed internal/gitexec subprocess boundary (git repack + multi-pack-index
// + commit-graph) inside an ephemeral temp bare repository.
type Tier1Strategy struct {
	store   PackObjectStore
	gitExec gitexec.GitExecutor
	workDir string
	timeout time.Duration
	limits  pack.Limits
}

// Tier1Config configures Tier1Strategy.
type Tier1Config struct {
	WorkDir string
	Timeout time.Duration
	Limits  pack.Limits
}

// NewTier1Strategy constructs a Tier-1 deep repack strategy.
func NewTier1Strategy(store PackObjectStore, gitExec gitexec.GitExecutor, cfg Tier1Config) (*Tier1Strategy, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil object store", ErrInvalidConfig)
	}
	if gitExec == nil {
		return nil, fmt.Errorf("%w: nil git executor", ErrInvalidConfig)
	}
	return &Tier1Strategy{
		store:   store,
		gitExec: gitExec,
		workDir: cfg.WorkDir,
		timeout: cfg.Timeout,
		limits:  cfg.Limits,
	}, nil
}

// Tier returns Tier1.
func (s *Tier1Strategy) Tier() Tier {
	return Tier1
}

// Compact downloads input packs into an ephemeral bare repo, runs sandboxed
// git repack + multi-pack-index + commit-graph via internal/gitexec, and
// uploads the repacked .pack, .idx, aux/{epoch}.midx, and aux/{epoch}.graph to S3.
func (s *Tier1Strategy) Compact(ctx context.Context, req StrategyRequest) (StrategyResult, error) {
	if len(req.Inputs) == 0 {
		return StrategyResult{}, ErrNothingToCompact
	}
	if err := req.Policy.Validate(); err != nil {
		return StrategyResult{}, err
	}

	tmpDir, err := os.MkdirTemp(s.workDir, "stravin-tier1-*")
	if err != nil {
		return StrategyResult{}, fmt.Errorf("compaction tier1: create temp repo: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	algo := pack.DefaultHashAlgorithm(req.HashAlgorithm)
	trailerBytes := algo.Size()

	if refExec, ok := s.gitExec.(gitexec.BareRepoExecutor); ok {
		if err := refExec.ExecInitBare(ctx, gitexec.InitBareRequest{
			Repo:         req.Repo,
			RepoDir:      tmpDir,
			ObjectFormat: pack.DefaultHashAlgorithm(algo).Name(),
			RefFormat:    "reftable",
			Timeout:      s.timeout,
		}); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: init reftable bare repo: %w", err)
		}
	} else if err := initBareRepoLayout(tmpDir, algo); err != nil {
		return StrategyResult{}, fmt.Errorf("compaction tier1: init bare repo: %w", err)
	}

	packDir := filepath.Join(tmpDir, "objects", "pack")
	var discoveredCommits []pack.OID

	for _, in := range req.Inputs {
		if err := ctx.Err(); err != nil {
			return StrategyResult{}, err
		}
		packBytes, err := s.store.GetPack(ctx, req.Repo, in.PackID)
		if err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: get pack %s: %w", in.PackID, err)
		}
		if len(packBytes) < 12+trailerBytes {
			return StrategyResult{}, fmt.Errorf("compaction tier1: pack %s too short (%d bytes)", in.PackID, len(packBytes))
		}
		idxBytes, err := s.store.GetIndex(ctx, req.Repo, in.PackID)
		if err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: get idx %s: %w", in.PackID, err)
		}

		// Collect commit OIDs if caller did not supply refs so commit-graph --reachable has tips.
		if len(req.Refs) == 0 {
			if parsed, parseErr := pack.Parse(bytes.NewReader(packBytes), pack.ParseOptions{
				Limits:        s.limits,
				HashAlgorithm: algo,
			}); parseErr == nil {
				for oid, obj := range parsed.Objects {
					if obj.Type == pack.ObjCommit {
						discoveredCommits = append(discoveredCommits, oid)
					}
				}
			}
		}

		packHex := hex.EncodeToString(packBytes[len(packBytes)-trailerBytes:])
		packPath := filepath.Join(packDir, "pack-"+packHex+".pack")
		idxPath := filepath.Join(packDir, "pack-"+packHex+".idx")
		if err := os.WriteFile(packPath, packBytes, bareFilePerm); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: stage pack %s: %w", in.PackID, err)
		}
		if err := os.WriteFile(idxPath, idxBytes, bareFilePerm); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: stage idx %s: %w", in.PackID, err)
		}
	}

	if refExec, ok := s.gitExec.(gitexec.BareRepoExecutor); ok {
		if err := populateTier1Refs(ctx, refExec, req.Repo, tmpDir, req.Refs, discoveredCommits, s.timeout); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: update refs: %w", err)
		}
	} else if err := writePackedRefs(tmpDir, req.Refs, discoveredCommits); err != nil {
		return StrategyResult{}, fmt.Errorf("compaction tier1: write packed-refs: %w", err)
	}

	hasReachableRefs := len(req.Refs) > 0 || len(discoveredCommits) > 0

	var (
		packSHA256  string
		outputSize  int64
		outputPacks []OutputPack
	)
	if req.Policy.SeparateTreePack {
		packExec, ok := s.gitExec.(gitexec.PackObjectsExecutor)
		if !ok {
			return StrategyResult{}, fmt.Errorf("compaction tier1: git executor does not support separated tree-pack generation")
		}
		outputPacks, err = s.compactSeparatedTreePack(ctx, packExec, req, tmpDir, packDir, hasReachableRefs)
		if err != nil {
			return StrategyResult{}, err
		}
		packSHA256 = outputPacks[0].PackID
		for _, op := range outputPacks {
			outputSize += op.SizeBytes
		}
	} else {
		repackReq := gitexec.RepackRequest{
			Repo:             req.Repo,
			RepoDir:          tmpDir,
			Repack:           true,
			All:              true,
			DeleteRedundant:  true,
			Quiet:            true,
			WriteMIDX:        true,
			WriteBitmap:      hasReachableRefs,
			WriteCommitGraph: hasReachableRefs,
			MaxDeltaDepth:    req.Policy.MaxDeltaDepth,
			Timeout:          s.timeout,
		}
		if err := s.gitExec.ExecRepack(ctx, repackReq); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: gitexec repack: %w", err)
		}

		packBytes, idxBytes, readErr := readRepackedArtifact(packDir)
		if readErr != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: read repacked artifact: %w", readErr)
		}

		packSHA256 = sha256Hex(packBytes)
		if err := s.store.PutPack(ctx, req.Repo, packSHA256, packBytes, idxBytes); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: upload repacked pack %s: %w", packSHA256, err)
		}
		outputSize = int64(len(packBytes))
	}

	epoch := req.Epoch
	if epoch == "" {
		epoch = fmt.Sprintf("tier1-%d", time.Now().UTC().UnixNano())
	}

	var auxMIDXKey string
	midxPath := filepath.Join(packDir, "multi-pack-index")
	//nolint:gosec // midxPath is constructed strictly inside our ephemeral MkdirTemp directory
	midxBytes, err := os.ReadFile(midxPath)
	if err != nil {
		return StrategyResult{}, fmt.Errorf("compaction tier1: read multi-pack-index: %w", err)
	}
	if err := s.store.PutAuxMIDX(ctx, req.Repo, packSHA256, epoch, midxBytes); err != nil {
		return StrategyResult{}, fmt.Errorf("compaction tier1: upload midx: %w", err)
	}
	auxMIDXKey, _ = s3.AuxMIDXKey(req.Repo, packSHA256, epoch)

	var auxGraphKey string
	graphPath := filepath.Join(tmpDir, "objects", "info", "commit-graph")
	//nolint:gosec // graphPath is constructed strictly inside our ephemeral MkdirTemp directory
	graphBytes, err := os.ReadFile(graphPath)
	if err == nil && len(graphBytes) > 0 {
		if err := s.store.PutAuxGraph(ctx, req.Repo, packSHA256, epoch, graphBytes); err != nil {
			return StrategyResult{}, fmt.Errorf("compaction tier1: upload commit-graph: %w", err)
		}
		auxGraphKey, _ = s3.AuxGraphKey(req.Repo, packSHA256, epoch)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return StrategyResult{}, fmt.Errorf("compaction tier1: read commit-graph: %w", err)
	}

	var bundleKey string
	if len(req.Refs) > 0 {
		if bundleExec, ok := s.gitExec.(gitexec.BundleExecutor); ok {
			if bundlePutter, ok := s.store.(BundlePutter); ok {
				bundlePath := filepath.Join(tmpDir, "latest.bundle")
				if err := bundleExec.ExecBundleCreate(ctx, gitexec.BundleCreateRequest{
					Repo:       req.Repo,
					RepoDir:    tmpDir,
					OutputPath: bundlePath,
					Timeout:    s.timeout,
				}); err == nil {
					//nolint:gosec // bundlePath is strictly inside our ephemeral MkdirTemp directory
					if bundleBytes, readErr := os.ReadFile(bundlePath); readErr == nil && len(bundleBytes) > 0 {
						if err := bundlePutter.PutBundle(ctx, req.Repo, bundleBytes); err != nil {
							return StrategyResult{}, fmt.Errorf("compaction tier1: upload bundle: %w", err)
						}
						bundleKey, _ = s3.BundleKey(req.Repo)
					}
				}
			}
		}
	}

	return StrategyResult{
		OutputPackID: packSHA256,
		OutputSize:   outputSize,
		OutputPacks:  outputPacks,
		AuxMIDXKey:   auxMIDXKey,
		AuxGraphKey:  auxGraphKey,
		BundleKey:    bundleKey,
	}, nil
}

type generatedPackSpec struct {
	packFile string
	kind     string
}

func (s *Tier1Strategy) compactSeparatedTreePack(
	ctx context.Context,
	packExec gitexec.PackObjectsExecutor,
	req StrategyRequest,
	tmpDir, packDir string,
	hasReachableRefs bool,
) ([]OutputPack, error) {
	stagedFiles, err := listPackFiles(packDir)
	if err != nil {
		return nil, fmt.Errorf("compaction tier1: list staged packs: %w", err)
	}

	entries, err := packExec.ExecListObjectsByType(ctx, gitexec.ListObjectsRequest{
		Repo:    req.Repo,
		RepoDir: tmpDir,
		Timeout: s.timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("compaction tier1: list objects by type: %w", err)
	}

	var treeOIDs, mainOIDs []string
	for _, entry := range entries {
		if entry.Type == "tree" {
			treeOIDs = append(treeOIDs, entry.OID)
		} else {
			mainOIDs = append(mainOIDs, entry.OID)
		}
	}
	sort.Strings(treeOIDs)
	sort.Strings(mainOIDs)

	if len(treeOIDs) == 0 && len(mainOIDs) == 0 {
		return nil, errors.New("compaction tier1: no objects found for separated tree-pack compaction")
	}

	packPrefix := filepath.Join(packDir, "pack")
	var generated []generatedPackSpec
	keepPackFiles := make(map[string]struct{}, 2)

	if len(treeOIDs) > 0 {
		treeDepth := req.Policy.EffectiveTreeDeltaDepth()
		treeHash, err := packExec.ExecPackObjects(ctx, gitexec.PackObjectsRequest{
			Repo:          req.Repo,
			RepoDir:       tmpDir,
			OutputPrefix:  packPrefix,
			OIDs:          treeOIDs,
			MaxDeltaDepth: &treeDepth,
			NoReuseDelta:  true,
			Quiet:         true,
			Timeout:       s.timeout,
		})
		if err != nil {
			return nil, fmt.Errorf("compaction tier1: pack tree objects: %w", err)
		}
		packFile := "pack-" + treeHash + ".pack"
		generated = append(generated, generatedPackSpec{packFile: packFile, kind: PackKindTree})
		keepPackFiles[packFile] = struct{}{}
	}

	if len(mainOIDs) > 0 {
		mainHash, err := packExec.ExecPackObjects(ctx, gitexec.PackObjectsRequest{
			Repo:          req.Repo,
			RepoDir:       tmpDir,
			OutputPrefix:  packPrefix,
			OIDs:          mainOIDs,
			MaxDeltaDepth: req.Policy.MaxDeltaDepth,
			NoReuseDelta:  req.Policy.MaxDeltaDepth != nil,
			Quiet:         true,
			Timeout:       s.timeout,
		})
		if err != nil {
			return nil, fmt.Errorf("compaction tier1: pack non-tree objects: %w", err)
		}
		packFile := "pack-" + mainHash + ".pack"
		generated = append(generated, generatedPackSpec{packFile: packFile, kind: PackKindMain})
		keepPackFiles[packFile] = struct{}{}
	}

	for _, oldPack := range stagedFiles {
		if _, keep := keepPackFiles[oldPack]; keep {
			continue
		}
		oldIdx := strings.TrimSuffix(oldPack, ".pack") + ".idx"
		_ = os.Remove(filepath.Join(packDir, oldPack))
		_ = os.Remove(filepath.Join(packDir, oldIdx))
	}

	if err := s.gitExec.ExecRepack(ctx, gitexec.RepackRequest{
		Repo:             req.Repo,
		RepoDir:          tmpDir,
		WriteMIDX:        true,
		WriteBitmap:      hasReachableRefs,
		WriteCommitGraph: hasReachableRefs,
		Timeout:          s.timeout,
	}); err != nil {
		return nil, fmt.Errorf("compaction tier1: write midx/commit-graph for separated packs: %w", err)
	}

	outputPacks := make([]OutputPack, 0, len(generated))
	for _, spec := range generated {
		idxFile := strings.TrimSuffix(spec.packFile, ".pack") + ".idx"
		//nolint:gosec // packDir is our ephemeral MkdirTemp objects/pack directory
		packBytes, err := os.ReadFile(filepath.Join(packDir, spec.packFile))
		if err != nil {
			return nil, fmt.Errorf("compaction tier1: read %s pack %s: %w", spec.kind, spec.packFile, err)
		}
		//nolint:gosec // packDir is our ephemeral MkdirTemp objects/pack directory
		idxBytes, err := os.ReadFile(filepath.Join(packDir, idxFile))
		if err != nil {
			return nil, fmt.Errorf("compaction tier1: read %s idx %s: %w", spec.kind, idxFile, err)
		}
		packSHA256 := sha256Hex(packBytes)
		if err := s.store.PutPack(ctx, req.Repo, packSHA256, packBytes, idxBytes); err != nil {
			return nil, fmt.Errorf("compaction tier1: upload %s pack %s: %w", spec.kind, packSHA256, err)
		}
		outputPacks = append(outputPacks, OutputPack{
			PackID:    packSHA256,
			SizeBytes: int64(len(packBytes)),
			Kind:      spec.kind,
		})
	}
	return outputPacks, nil
}

func listPackFiles(packDir string) ([]string, error) {
	entries, err := os.ReadDir(packDir)
	if err != nil {
		return nil, err
	}
	var packs []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pack") {
			packs = append(packs, entry.Name())
		}
	}
	return packs, nil
}

func populateTier1Refs(ctx context.Context, refExec gitexec.BareRepoExecutor, repo tenant.RepoKey, dir string, refs []ddb.RefState, fallbackCommits []pack.OID, timeout time.Duration) error {
	var updates []gitexec.RefUpdateSpec
	if len(refs) > 0 {
		sorted := make([]ddb.RefState, len(refs))
		copy(sorted, refs)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].RefName < sorted[j].RefName
		})
		for _, r := range sorted {
			if r.OID == "" || ddb.IsZeroOID(r.OID) || r.RefName == "" {
				continue
			}
			updates = append(updates, gitexec.RefUpdateSpec{
				RefName: r.RefName,
				NewOID:  r.OID,
			})
		}
	} else if len(fallbackCommits) > 0 {
		sort.Slice(fallbackCommits, func(i, j int) bool {
			return fallbackCommits[i].Compare(fallbackCommits[j]) < 0
		})
		for i, oid := range fallbackCommits {
			updates = append(updates, gitexec.RefUpdateSpec{
				RefName: fmt.Sprintf("refs/heads/stravin-pack-%d", i),
				NewOID:  oid.String(),
			})
		}
	}
	if len(updates) == 0 {
		return nil
	}
	return refExec.ExecUpdateRef(ctx, gitexec.UpdateRefRequest{
		Repo:    repo,
		RepoDir: dir,
		Updates: updates,
		Timeout: timeout,
	})
}

func initBareRepoLayout(dir string, algo pack.HashAlgorithm) error {
	for _, sub := range []string{
		filepath.Join(dir, "objects", "pack"),
		filepath.Join(dir, "objects", "info"),
		filepath.Join(dir, "refs", "heads"),
		filepath.Join(dir, "refs", "tags"),
	} {
		if err := os.MkdirAll(sub, bareDirPerm); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("ref: refs/heads/main\n"), bareFilePerm); err != nil {
		return err
	}
	cfg := "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
	if pack.DefaultHashAlgorithm(algo).Name() == "sha256" {
		cfg = "[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
	}
	return os.WriteFile(filepath.Join(dir, "config"), []byte(cfg), bareFilePerm)
}

func writePackedRefs(dir string, refs []ddb.RefState, fallbackCommits []pack.OID) error {
	var b strings.Builder
	b.WriteString("# pack-refs with: peeled fully-peeled sorted\n")
	if len(refs) > 0 {
		sorted := make([]ddb.RefState, len(refs))
		copy(sorted, refs)
		sort.Slice(sorted, func(i, j int) bool {
			return sorted[i].RefName < sorted[j].RefName
		})
		for _, r := range sorted {
			if r.OID == "" || ddb.IsZeroOID(r.OID) || r.RefName == "" {
				continue
			}
			b.WriteString(r.OID)
			b.WriteByte(' ')
			b.WriteString(r.RefName)
			b.WriteByte('\n')
		}
	} else if len(fallbackCommits) > 0 {
		sort.Slice(fallbackCommits, func(i, j int) bool {
			return fallbackCommits[i].Compare(fallbackCommits[j]) < 0
		})
		for i, oid := range fallbackCommits {
			fmt.Fprintf(&b, "%s refs/heads/stravin-pack-%d\n", oid.String(), i)
		}
	}
	return os.WriteFile(filepath.Join(dir, "packed-refs"), []byte(b.String()), bareFilePerm)
}

func readRepackedArtifact(packDir string) ([]byte, []byte, error) {
	entries, err := os.ReadDir(packDir)
	if err != nil {
		return nil, nil, err
	}
	var packFile string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".pack") {
			packFile = entry.Name()
			break
		}
	}
	if packFile == "" {
		return nil, nil, errors.New("no repacked .pack file produced")
	}
	idxFile := strings.TrimSuffix(packFile, ".pack") + ".idx"

	//nolint:gosec // packDir is our ephemeral MkdirTemp objects/pack directory
	packBytes, err := os.ReadFile(filepath.Join(packDir, packFile))
	if err != nil {
		return nil, nil, err
	}
	//nolint:gosec // packDir is our ephemeral MkdirTemp objects/pack directory
	idxBytes, err := os.ReadFile(filepath.Join(packDir, idxFile))
	if err != nil {
		return nil, nil, err
	}
	return packBytes, idxBytes, nil
}
