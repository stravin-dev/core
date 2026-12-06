package gitexec

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"stravin.dev/core/internal/tenant"
)

func TestSubprocessExecutor_ExecCreateCommit(t *testing.T) {
	ctx := context.Background()
	bareDir := filepath.Join(t.TempDir(), "repo.git")
	workDir := filepath.Join(t.TempDir(), "work")

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(cmd.Environ(),
			"GIT_AUTHOR_NAME=Seed",
			"GIT_AUTHOR_EMAIL=seed@stravin.dev",
			"GIT_COMMITTER_NAME=Seed",
			"GIT_COMMITTER_EMAIL=seed@stravin.dev",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit(t.TempDir(), "init", "--bare", bareDir)
	runGit(t.TempDir(), "clone", bareDir, workDir)
	runGit(workDir, "checkout", "-b", "main")
	if err := exec.CommandContext(ctx, "sh", "-c", "echo base > "+filepath.Join(workDir, "README.md")).Run(); err != nil {
		t.Fatalf("write README: %v", err)
	}
	runGit(workDir, "add", "README.md")
	runGit(workDir, "commit", "-m", "initial")
	runGit(workDir, "push", "origin", "main")
	parentOID := runGit(bareDir, "rev-parse", "refs/heads/main")

	rk, err := tenant.NewRepoKey("acme", "core")
	if err != nil {
		t.Fatalf("NewRepoKey: %v", err)
	}
	e := NewSubprocessExecutor(Config{})

	res, err := e.ExecCreateCommit(ctx, CreateCommitRequest{
		Repo:          rk,
		RepoDir:       bareDir,
		ParentOID:     parentOID,
		AuthorName:    "Alice",
		AuthorEmail:   "alice@acme.dev",
		CommitMessage: "web edit: add config",
		Files: []CommitFileEntry{
			{Path: "configs/app.yaml", Content: []byte("env: prod\n")},
			{Path: "README.md", Delete: true},
		},
	})
	if err != nil {
		t.Fatalf("ExecCreateCommit: %v", err)
	}
	if !IsValidHexOID(res.CommitOID) || !IsValidHexOID(res.TreeOID) || len(res.PackBytes) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.CommitOID == parentOID {
		t.Fatal("expected new commit OID distinct from parent")
	}
}
