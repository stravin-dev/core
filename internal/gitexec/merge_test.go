package gitexec

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"stravin.dev/core/internal/tenant"
)

func buildMergeTestRepo(t *testing.T) (bareDir string, baseOID, cleanHeadOID, ffHeadOID, conflictHeadOID, multiHeadOID string) {
	t.Helper()

	workDir := filepath.Join(t.TempDir(), "work")
	bareDir = filepath.Join(t.TempDir(), "bare.git")

	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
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

	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "README.md")
	run(workDir, "commit", "-m", "initial commit")
	rootOID := run(workDir, "rev-parse", "HEAD")

	// Fast-forward branch from main (after we advance main below, we'll create ff-branch from baseOID).
	// Diverged clean feature branch from rootOID modifying a new file + bottom of README.md.
	run(workDir, "checkout", "-b", "feat-clean", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "feature.txt"), []byte("hello feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1\nline2\nline3\nline4\nline5-feat\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "feature.txt", "README.md")
	run(workDir, "commit", "-m", "feat: add feature")
	cleanHeadOID = run(workDir, "rev-parse", "HEAD")

	// Multi-commit branch from rootOID for non-FF rebase test.
	run(workDir, "checkout", "-b", "feat-multi", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "one.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "one.txt")
	run(workDir, "commit", "-m", "feat: commit one")
	if err := os.WriteFile(filepath.Join(workDir, "two.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "two.txt")
	run(workDir, "commit", "-m", "feat: commit two")
	multiHeadOID = run(workDir, "rev-parse", "HEAD")

	// Conflicting branch from rootOID modifying line1 of README.md.
	run(workDir, "checkout", "-b", "feat-conflict", rootOID)
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1-conflict-head\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "README.md")
	run(workDir, "commit", "-m", "feat: conflicting edit")
	conflictHeadOID = run(workDir, "rev-parse", "HEAD")

	// Advance main modifying line1 of README.md (cleanly merges with feat-clean and feat-multi, conflicts with feat-conflict).
	run(workDir, "checkout", "main")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("line1-main\nline2\nline3\nline4\nline5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "README.md")
	run(workDir, "commit", "-m", "main: update line1")
	baseOID = run(workDir, "rev-parse", "HEAD")

	// Fast-forward branch strictly ahead of baseOID.
	run(workDir, "checkout", "-b", "feat-ff", baseOID)
	if err := os.WriteFile(filepath.Join(workDir, "ff.txt"), []byte("fast forward\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(workDir, "add", "ff.txt")
	run(workDir, "commit", "-m", "feat: fast-forward commit")
	ffHeadOID = run(workDir, "rev-parse", "HEAD")

	run(workDir, "clone", "--bare", workDir, bareDir)
	return bareDir, baseOID, cleanHeadOID, ffHeadOID, conflictHeadOID, multiHeadOID
}

func installPackAndFsck(t *testing.T, e *SubprocessExecutor, rk tenant.RepoKey, bareDir string, packBytes []byte, packName string) {
	t.Helper()
	ctx := context.Background()
	if len(packBytes) > 0 {
		if err := e.ExecIndexPack(ctx, IndexPackRequest{
			Repo:           rk,
			RepoDir:        bareDir,
			FromStdin:      true,
			OutputPackPath: filepath.Join(bareDir, "objects", "pack", packName+".pack"),
			Stdin:          bytes.NewReader(packBytes),
		}); err != nil {
			t.Fatalf("ExecIndexPack(%s): %v", packName, err)
		}
	}
	cmd := exec.Command("git", "--git-dir", bareDir, "fsck", "--full", "--strict")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git fsck failed: %v\n%s", err, string(out))
	}
}

func TestExecMergeRefs(t *testing.T) {
	bareDir, baseOID, cleanHeadOID, ffHeadOID, conflictHeadOID, multiHeadOID := buildMergeTestRepo(t)
	e := NewSubprocessExecutor(Config{})
	rk, err := tenant.NewRepoKey("acme", "core")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	t.Run("merge creates 2-parent commit and self-contained pack", func(t *testing.T) {
		res, err := e.ExecMergeRefs(ctx, MergeRefsRequest{
			Repo:          rk,
			RepoDir:       bareDir,
			BaseOID:       baseOID,
			HeadOID:       cleanHeadOID,
			Strategy:      "merge",
			AuthorName:    "Merger",
			AuthorEmail:   "merger@stravin.dev",
			CommitMessage: "Merge feat-clean into main",
		})
		if err != nil {
			t.Fatalf("ExecMergeRefs(merge): %v", err)
		}
		if !IsValidHexOID(res.MergeCommitOID) {
			t.Fatalf("invalid MergeCommitOID %q", res.MergeCommitOID)
		}
		if !bytes.HasPrefix(res.PackBytes, []byte("PACK")) {
			t.Fatalf("PackBytes missing PACK header (len=%d)", len(res.PackBytes))
		}

		installPackAndFsck(t, e, rk, bareDir, res.PackBytes, "merge")

		// Verify 2 parents: baseOID and cleanHeadOID.
		p1, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + "^1"})
		if err != nil || p1 != baseOID {
			t.Fatalf("parent 1 = (%q, %v), want %s", p1, err, baseOID)
		}
		p2, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + "^2"})
		if err != nil || p2 != cleanHeadOID {
			t.Fatalf("parent 2 = (%q, %v), want %s", p2, err, cleanHeadOID)
		}
		// Verify 3-way merged README.md contains both line1-main and line5-feat.
		readmeOID, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + ":README.md"})
		if err != nil {
			t.Fatalf("rev-parse README.md: %v", err)
		}
		var buf bytes.Buffer
		if err := e.ExecCatFileBlob(ctx, CatFileBlobRequest{Repo: rk, RepoDir: bareDir, BlobOID: readmeOID, Stdout: &buf}); err != nil {
			t.Fatalf("cat-file README.md: %v", err)
		}
		if !strings.Contains(buf.String(), "line1-main") || !strings.Contains(buf.String(), "line5-feat") {
			t.Fatalf("merged README.md = %q, want both line1-main and line5-feat", buf.String())
		}
	})

	t.Run("squash creates 1-parent commit", func(t *testing.T) {
		res, err := e.ExecMergeRefs(ctx, MergeRefsRequest{
			Repo:          rk,
			RepoDir:       bareDir,
			BaseOID:       baseOID,
			HeadOID:       cleanHeadOID,
			Strategy:      "squash",
			AuthorName:    "Squasher",
			AuthorEmail:   "squasher@stravin.dev",
			CommitMessage: "Squash feat-clean",
		})
		if err != nil {
			t.Fatalf("ExecMergeRefs(squash): %v", err)
		}
		installPackAndFsck(t, e, rk, bareDir, res.PackBytes, "squash")

		p1, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + "^1"})
		if err != nil || p1 != baseOID {
			t.Fatalf("squash parent 1 = (%q, %v), want %s", p1, err, baseOID)
		}
		if _, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + "^2"}); err == nil {
			t.Fatalf("squash commit should not have a 2nd parent")
		}
	})

	t.Run("rebase fast-forward produces no new pack", func(t *testing.T) {
		res, err := e.ExecMergeRefs(ctx, MergeRefsRequest{
			Repo:          rk,
			RepoDir:       bareDir,
			BaseOID:       baseOID,
			HeadOID:       ffHeadOID,
			Strategy:      "rebase",
			AuthorName:    "Rebaser",
			AuthorEmail:   "rebaser@stravin.dev",
			CommitMessage: "Rebase feat-ff",
		})
		if err != nil {
			t.Fatalf("ExecMergeRefs(rebase ff): %v", err)
		}
		if res.MergeCommitOID != ffHeadOID {
			t.Fatalf("MergeCommitOID = %s, want %s", res.MergeCommitOID, ffHeadOID)
		}
		if len(res.PackBytes) != 0 {
			t.Fatalf("fast-forward rebase PackBytes len = %d, want 0", len(res.PackBytes))
		}
	})

	t.Run("rebase non-ff replays commits linearly onto base", func(t *testing.T) {
		res, err := e.ExecMergeRefs(ctx, MergeRefsRequest{
			Repo:          rk,
			RepoDir:       bareDir,
			BaseOID:       baseOID,
			HeadOID:       multiHeadOID,
			Strategy:      "rebase",
			AuthorName:    "Rebaser",
			AuthorEmail:   "rebaser@stravin.dev",
			CommitMessage: "Rebase feat-multi",
		})
		if err != nil {
			t.Fatalf("ExecMergeRefs(rebase non-ff): %v", err)
		}
		if res.MergeCommitOID == multiHeadOID || res.MergeCommitOID == baseOID {
			t.Fatalf("expected new rebased commit OID, got %s", res.MergeCommitOID)
		}
		installPackAndFsck(t, e, rk, bareDir, res.PackBytes, "rebase")

		// Two replayed commits: tip^1 is replayed commit 1, tip^1^1 is baseOID.
		p1, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + "^1"})
		if err != nil {
			t.Fatalf("rebase tip^1: %v", err)
		}
		p2, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: p1 + "^1"})
		if err != nil || p2 != baseOID {
			t.Fatalf("rebase tip^1^1 = (%q, %v), want %s", p2, err, baseOID)
		}
		// Both files from feat-multi and main's README change exist on rebased tip.
		if _, err := e.ExecRevParse(ctx, RevParseRequest{Repo: rk, RepoDir: bareDir, Rev: res.MergeCommitOID + ":two.txt"}); err != nil {
			t.Fatalf("missing two.txt on rebased tip: %v", err)
		}
	})

	t.Run("conflict returns ErrMergeConflict with file details", func(t *testing.T) {
		_, err := e.ExecMergeRefs(ctx, MergeRefsRequest{
			Repo:          rk,
			RepoDir:       bareDir,
			BaseOID:       baseOID,
			HeadOID:       conflictHeadOID,
			Strategy:      "merge",
			AuthorName:    "Merger",
			AuthorEmail:   "merger@stravin.dev",
			CommitMessage: "Merge conflict",
		})
		if !errors.Is(err, ErrMergeConflict) {
			t.Fatalf("err = %v, want ErrMergeConflict", err)
		}
		var conflictErr *MergeConflictError
		if !errors.As(err, &conflictErr) {
			t.Fatalf("expected *MergeConflictError, got %T", err)
		}
		if !strings.Contains(conflictErr.Error(), "README.md") {
			t.Fatalf("conflict error %q should mention README.md", conflictErr.Error())
		}
	})

	t.Run("invalid requests rejected", func(t *testing.T) {
		bad := []MergeRefsRequest{
			{Repo: rk, RepoDir: "", BaseOID: baseOID, HeadOID: cleanHeadOID, Strategy: "merge", AuthorName: "A", AuthorEmail: "a@b", CommitMessage: "m"},
			{Repo: rk, RepoDir: bareDir, BaseOID: "not-an-oid", HeadOID: cleanHeadOID, Strategy: "merge", AuthorName: "A", AuthorEmail: "a@b", CommitMessage: "m"},
			{Repo: rk, RepoDir: bareDir, BaseOID: baseOID, HeadOID: cleanHeadOID, Strategy: "octopus", AuthorName: "A", AuthorEmail: "a@b", CommitMessage: "m"},
		}
		for i, tc := range bad {
			if _, err := e.ExecMergeRefs(ctx, tc); !errors.Is(err, ErrInvalidRequest) && !errors.Is(err, ErrEmptyRepoDir) {
				t.Errorf("bad case %d: err = %v, want ErrInvalidRequest or ErrEmptyRepoDir", i, err)
			}
		}
	})
}
