package gitexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"stravin.dev/core/internal/tenant"
)

// CommitFileEntry describes a single file addition, modification, or deletion for ExecCreateCommit.
type CommitFileEntry struct {
	Path    string
	Content []byte
	Delete  bool
	Mode    string // "100644" (default) or "100755"
}

// CreateCommitRequest configures creating a new commit on top of an optional ParentOID
// in an ephemeral object directory without mutating RepoDir.
type CreateCommitRequest struct {
	Repo           tenant.RepoKey
	RepoDir        string
	ParentOID      string // optional; empty creates a root commit
	AuthorName     string
	AuthorEmail    string
	CommitterName  string
	CommitterEmail string
	CommitMessage  string
	Files          []CommitFileEntry
	Timeout        time.Duration
}

// CreateCommitResult returns the new commit OID, tree OID, and a packfile of newly created objects.
type CreateCommitResult struct {
	CommitOID string
	TreeOID   string
	PackBytes []byte
}

// ExecCreateCommit builds a commit from Files on top of optional ParentOID using
// sandboxed git plumbing commands and an ephemeral GIT_OBJECT_DIRECTORY + GIT_INDEX_FILE.
func (e *SubprocessExecutor) ExecCreateCommit(ctx context.Context, req CreateCommitRequest) (CreateCommitResult, error) {
	if err := validateCreateCommitRequest(req); err != nil {
		return CreateCommitResult{}, err
	}

	tmpDir, err := os.MkdirTemp("", "stravin-webcommit-*")
	if err != nil {
		return CreateCommitResult{}, fmt.Errorf("gitexec: create temp commit dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	tmpObjDir := filepath.Join(tmpDir, "objects")
	if err := os.MkdirAll(tmpObjDir, 0o700); err != nil {
		return CreateCommitResult{}, fmt.Errorf("gitexec: create temp object dir: %w", err)
	}
	tmpIndex := filepath.Join(tmpDir, "index")

	spec := SandboxSpec{Repo: req.Repo, RepoDir: req.RepoDir, ReadOnly: false}
	baseEnv := []string{
		"GIT_OBJECT_DIRECTORY=" + tmpObjDir,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(req.RepoDir, "objects"),
		"GIT_INDEX_FILE=" + tmpIndex,
	}

	if req.ParentOID != "" {
		readTreeArgs := []string{"--git-dir", req.RepoDir, "read-tree", req.ParentOID}
		if err := e.run(ctx, "read-tree", spec, req.RepoDir, readTreeArgs, baseEnv, nil, nil, nil, req.Timeout); err != nil {
			return CreateCommitResult{}, err
		}
	}

	zeroOID := strings.Repeat("0", 40)
	if len(req.ParentOID) == 64 {
		zeroOID = strings.Repeat("0", 64)
	}

	var indexBuf bytes.Buffer
	for _, f := range req.Files {
		if f.Delete {
			fmt.Fprintf(&indexBuf, "0 %s\t%s\x00", zeroOID, f.Path)
			continue
		}
		var blobOut bytes.Buffer
		hashArgs := []string{"--git-dir", req.RepoDir, "hash-object", "-w", "--stdin"}
		if err := e.run(ctx, "hash-object", spec, req.RepoDir, hashArgs, baseEnv, bytes.NewReader(f.Content), &blobOut, nil, req.Timeout); err != nil {
			return CreateCommitResult{}, err
		}
		blobOID := strings.TrimSpace(blobOut.String())
		if !IsValidHexOID(blobOID) {
			return CreateCommitResult{}, fmt.Errorf("gitexec: unexpected blob OID %q for %s", blobOID, f.Path)
		}
		mode := f.Mode
		if mode == "" {
			mode = "100644"
		}
		fmt.Fprintf(&indexBuf, "%s blob %s\t%s\x00", mode, blobOID, f.Path)
	}

	if indexBuf.Len() > 0 {
		updateIdxArgs := []string{"--git-dir", req.RepoDir, "update-index", "-z", "--index-info"}
		if err := e.run(ctx, "update-index", spec, req.RepoDir, updateIdxArgs, baseEnv, &indexBuf, nil, nil, req.Timeout); err != nil {
			return CreateCommitResult{}, err
		}
	}

	var treeOut bytes.Buffer
	writeTreeArgs := []string{"--git-dir", req.RepoDir, "write-tree"}
	if err := e.run(ctx, "write-tree", spec, req.RepoDir, writeTreeArgs, baseEnv, nil, &treeOut, nil, req.Timeout); err != nil {
		return CreateCommitResult{}, err
	}
	treeOID := strings.TrimSpace(treeOut.String())
	if !IsValidHexOID(treeOID) {
		return CreateCommitResult{}, fmt.Errorf("gitexec: unexpected tree OID %q", treeOID)
	}

	committerName := req.CommitterName
	if committerName == "" {
		committerName = req.AuthorName
	}
	committerEmail := req.CommitterEmail
	if committerEmail == "" {
		committerEmail = req.AuthorEmail
	}
	commitEnv := append(append([]string(nil), baseEnv...),
		"GIT_AUTHOR_NAME="+req.AuthorName,
		"GIT_AUTHOR_EMAIL="+req.AuthorEmail,
		"GIT_COMMITTER_NAME="+committerName,
		"GIT_COMMITTER_EMAIL="+committerEmail,
	)
	commitArgs := []string{"--git-dir", req.RepoDir, "commit-tree", treeOID}
	if req.ParentOID != "" {
		commitArgs = append(commitArgs, "-p", req.ParentOID)
	}
	var commitOut bytes.Buffer
	if err := e.run(ctx, "commit-tree", spec, req.RepoDir, commitArgs, commitEnv, strings.NewReader(req.CommitMessage), &commitOut, nil, req.Timeout); err != nil {
		return CreateCommitResult{}, err
	}
	commitOID := strings.TrimSpace(commitOut.String())
	if !IsValidHexOID(commitOID) {
		return CreateCommitResult{}, fmt.Errorf("gitexec: unexpected commit OID %q", commitOID)
	}

	revRange := commitOID
	if req.ParentOID != "" {
		revRange = req.ParentOID + ".." + commitOID
	}
	var revListOut bytes.Buffer
	revListArgs := []string{"--git-dir", req.RepoDir, "rev-list", "--objects", revRange}
	if err := e.run(ctx, "rev-list", spec, req.RepoDir, revListArgs, baseEnv, nil, &revListOut, nil, req.Timeout); err != nil {
		return CreateCommitResult{}, err
	}

	var packOut bytes.Buffer
	packArgs := []string{"--git-dir", req.RepoDir, "pack-objects", "--stdout", "--quiet"}
	if err := e.run(ctx, "pack-objects", spec, req.RepoDir, packArgs, baseEnv, &revListOut, &packOut, nil, req.Timeout); err != nil {
		return CreateCommitResult{}, err
	}
	if packOut.Len() == 0 {
		return CreateCommitResult{}, errors.New("gitexec: pack-objects produced empty packfile")
	}

	return CreateCommitResult{
		CommitOID: commitOID,
		TreeOID:   treeOID,
		PackBytes: packOut.Bytes(),
	}, nil
}

func validateCreateCommitRequest(req CreateCommitRequest) error {
	if strings.TrimSpace(req.RepoDir) == "" {
		return ErrEmptyRepoDir
	}
	if req.ParentOID != "" && !IsValidHexOID(req.ParentOID) {
		return fmt.Errorf("%w: invalid parent OID %q", ErrInvalidRequest, req.ParentOID)
	}
	if req.AuthorName == "" || strings.ContainsAny(req.AuthorName, "\x00\r\n") {
		return fmt.Errorf("%w: invalid author name", ErrInvalidRequest)
	}
	if req.AuthorEmail == "" || strings.ContainsAny(req.AuthorEmail, "\x00\r\n") {
		return fmt.Errorf("%w: invalid author email", ErrInvalidRequest)
	}
	if req.CommitterName != "" && strings.ContainsAny(req.CommitterName, "\x00\r\n") {
		return fmt.Errorf("%w: invalid committer name", ErrInvalidRequest)
	}
	if req.CommitterEmail != "" && strings.ContainsAny(req.CommitterEmail, "\x00\r\n") {
		return fmt.Errorf("%w: invalid committer email", ErrInvalidRequest)
	}
	if req.CommitMessage == "" || strings.ContainsRune(req.CommitMessage, '\x00') {
		return fmt.Errorf("%w: invalid commit message", ErrInvalidRequest)
	}
	if len(req.Files) == 0 {
		return fmt.Errorf("%w: at least one file change is required", ErrInvalidRequest)
	}
	for _, f := range req.Files {
		if f.Path == "" || strings.HasPrefix(f.Path, "/") || strings.HasSuffix(f.Path, "/") || strings.ContainsAny(f.Path, "\x00\r\n\\") {
			return fmt.Errorf("%w: invalid file path %q", ErrInvalidRequest, f.Path)
		}
		for _, seg := range strings.Split(f.Path, "/") {
			if seg == "" || seg == "." || seg == ".." || strings.EqualFold(seg, ".git") {
				return fmt.Errorf("%w: invalid file path segment in %q", ErrInvalidRequest, f.Path)
			}
		}
		if !f.Delete && f.Mode != "" && f.Mode != "100644" && f.Mode != "100755" {
			return fmt.Errorf("%w: unsupported file mode %q", ErrInvalidRequest, f.Mode)
		}
	}
	return nil
}
