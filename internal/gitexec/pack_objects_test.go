package gitexec

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestExecRepack_MaxDeltaDepth(t *testing.T) {
	requireGit(t)

	bareDir, _ := createBareRepoWithCommits(t, 12)
	execImpl := NewSubprocessExecutor(Config{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	neg := -1
	if err := execImpl.ExecRepack(context.Background(), RepackRequest{
		RepoDir:       bareDir,
		Repack:        true,
		All:           true,
		MaxDeltaDepth: &neg,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("negative MaxDeltaDepth err = %v, want ErrInvalidRequest", err)
	}

	zero := 0
	if err := execImpl.ExecRepack(context.Background(), RepackRequest{
		RepoDir:         bareDir,
		Repack:          true,
		All:             true,
		DeleteRedundant: true,
		Quiet:           true,
		WriteMIDX:       true,
		MaxDeltaDepth:   &zero,
	}); err != nil {
		t.Fatalf("ExecRepack(MaxDeltaDepth=0): %v", err)
	}

	maxDepth := maxPackDeltaDepth(t, bareDir)
	if maxDepth != 0 {
		t.Fatalf("max delta depth after --depth=0 repack = %d, want 0", maxDepth)
	}

	fsck := exec.Command("git", "--git-dir", bareDir, "fsck", "--full")
	if out, err := fsck.CombinedOutput(); err != nil {
		t.Fatalf("git fsck --full failed: %v\n%s", err, string(out))
	}
}

func TestExecListObjectsByTypeAndPackObjects(t *testing.T) {
	requireGit(t)

	bareDir, _ := createBareRepoWithCommits(t, 6)
	execImpl := NewSubprocessExecutor(Config{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	entries, err := execImpl.ExecListObjectsByType(context.Background(), ListObjectsRequest{
		RepoDir: bareDir,
	})
	if err != nil {
		t.Fatalf("ExecListObjectsByType: %v", err)
	}
	var treeOIDs, otherOIDs []string
	for _, e := range entries {
		if e.Type == "tree" {
			treeOIDs = append(treeOIDs, e.OID)
		} else {
			otherOIDs = append(otherOIDs, e.OID)
		}
	}
	if len(treeOIDs) == 0 || len(otherOIDs) == 0 {
		t.Fatalf("expected both tree and non-tree objects, got trees=%d others=%d", len(treeOIDs), len(otherOIDs))
	}

	outDir := filepath.Join(t.TempDir(), "packs")
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		t.Fatalf("mkdir outDir: %v", err)
	}

	zero := 0
	treeHash, err := execImpl.ExecPackObjects(context.Background(), PackObjectsRequest{
		RepoDir:       bareDir,
		OutputPrefix:  filepath.Join(outDir, "pack"),
		OIDs:          treeOIDs,
		MaxDeltaDepth: &zero,
		NoReuseDelta:  true,
		Quiet:         true,
	})
	if err != nil {
		t.Fatalf("ExecPackObjects(trees): %v", err)
	}
	if treeHash == "" {
		t.Fatal("expected non-empty tree pack hash")
	}
	if _, err := os.Stat(filepath.Join(outDir, "pack-"+treeHash+".pack")); err != nil {
		t.Fatalf("missing tree pack file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "pack-"+treeHash+".idx")); err != nil {
		t.Fatalf("missing tree idx file: %v", err)
	}

	// Validation errors.
	if _, err := execImpl.ExecListObjectsByType(context.Background(), ListObjectsRequest{}); !errors.Is(err, ErrEmptyRepoDir) {
		t.Errorf("ExecListObjectsByType empty RepoDir err = %v, want ErrEmptyRepoDir", err)
	}
	if _, err := execImpl.ExecPackObjects(context.Background(), PackObjectsRequest{}); !errors.Is(err, ErrEmptyRepoDir) {
		t.Errorf("ExecPackObjects empty RepoDir err = %v, want ErrEmptyRepoDir", err)
	}
	if _, err := execImpl.ExecPackObjects(context.Background(), PackObjectsRequest{
		RepoDir:      bareDir,
		OutputPrefix: filepath.Join(outDir, "pack"),
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("ExecPackObjects empty OIDs err = %v, want ErrInvalidRequest", err)
	}
	neg := -2
	if _, err := execImpl.ExecPackObjects(context.Background(), PackObjectsRequest{
		RepoDir:       bareDir,
		OutputPrefix:  filepath.Join(outDir, "pack"),
		OIDs:          treeOIDs,
		MaxDeltaDepth: &neg,
	}); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("ExecPackObjects negative depth err = %v, want ErrInvalidRequest", err)
	}
}

func maxPackDeltaDepth(t *testing.T, bareDir string) int {
	t.Helper()
	packDir := filepath.Join(bareDir, "objects", "pack")
	packs, err := filepath.Glob(filepath.Join(packDir, "*.idx"))
	if err != nil || len(packs) == 0 {
		t.Fatalf("glob idx in %s: %v (len=%d)", packDir, err, len(packs))
	}
	maxDepth := 0
	for _, idx := range packs {
		cmd := exec.Command("git", "--git-dir", bareDir, "verify-pack", "-v", idx)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("verify-pack -v %s: %v\n%s", idx, err, string(out))
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			// Delta entries in `git verify-pack -v` have 7 fields:
			// <oid> <type> <size> <size-in-pack> <offset> <depth> <base-oid>
			if len(fields) == 7 && (fields[1] == "commit" || fields[1] == "tree" || fields[1] == "blob" || fields[1] == "tag") {
				depth, parseErr := strconv.Atoi(fields[5])
				if parseErr == nil && depth > maxDepth {
					maxDepth = depth
				}
			}
		}
	}
	return maxDepth
}
