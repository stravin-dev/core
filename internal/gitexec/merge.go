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

// ErrMergeConflict is wrapped by MergeConflictError when git merge-tree detects
// one or more conflicting paths.
var ErrMergeConflict = errors.New("gitexec: merge conflict")

// MergeConflictError reports conflicting paths and summary text from git merge-tree.
type MergeConflictError struct {
	Files   []string
	Message string
}

func (e *MergeConflictError) Error() string {
	if len(e.Files) > 0 {
		return fmt.Sprintf("merge conflict in %s", strings.Join(e.Files, ", "))
	}
	if e.Message != "" {
		return fmt.Sprintf("merge conflict: %s", e.Message)
	}
	return "merge conflict"
}

func (e *MergeConflictError) Unwrap() error {
	return ErrMergeConflict
}

// MergeRefsRequest configures executing a server-side merge between BaseOID and HeadOID
// against a materialized bare repository without mutating RepoDir.
type MergeRefsRequest struct {
	Repo          tenant.RepoKey
	RepoDir       string
	BaseOID       string
	HeadOID       string
	Strategy      string // "merge" | "squash" | "rebase"
	AuthorName    string
	AuthorEmail   string
	CommitMessage string
	Timeout       time.Duration
}

// MergeRefsResult returns the resulting commit OID and a self-contained packfile
// containing all newly created Git objects (empty when fast-forwarding an existing commit).
type MergeRefsResult struct {
	MergeCommitOID string
	PackBytes      []byte
}

// ExecMergeRefs computes a server-side merge, squash, or rebase using sandboxed
// git plumbing commands, writing any new objects to an ephemeral object directory
// so req.RepoDir is never mutated, and packs all newly created objects into a
// self-contained packfile.
func (e *SubprocessExecutor) ExecMergeRefs(ctx context.Context, req MergeRefsRequest) (MergeRefsResult, error) {
	strategy, err := validateMergeRefsRequest(req)
	if err != nil {
		return MergeRefsResult{}, err
	}

	tmpObjDir, err := os.MkdirTemp("", "stravin-merge-*")
	if err != nil {
		return MergeRefsResult{}, fmt.Errorf("gitexec: create temp merge object dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpObjDir) }()

	spec := SandboxSpec{Repo: req.Repo, RepoDir: req.RepoDir, ReadOnly: false}
	objEnv := []string{
		"GIT_OBJECT_DIRECTORY=" + tmpObjDir,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(req.RepoDir, "objects"),
	}

	var mergeCommitOID string
	switch strategy {
	case "merge":
		mergeCommitOID, err = e.execTwoParentMerge(ctx, spec, objEnv, req)
	case "squash":
		mergeCommitOID, err = e.execSquashMerge(ctx, spec, objEnv, req)
	case "rebase":
		mergeCommitOID, err = e.execRebaseMerge(ctx, spec, objEnv, req)
	}
	if err != nil {
		return MergeRefsResult{}, err
	}

	if mergeCommitOID == req.HeadOID || mergeCommitOID == req.BaseOID {
		return MergeRefsResult{MergeCommitOID: mergeCommitOID}, nil
	}

	packBytes, err := e.packNewMergeObjects(ctx, spec, objEnv, req, mergeCommitOID)
	if err != nil {
		return MergeRefsResult{}, err
	}
	return MergeRefsResult{
		MergeCommitOID: mergeCommitOID,
		PackBytes:      packBytes,
	}, nil
}

func validateMergeRefsRequest(req MergeRefsRequest) (string, error) {
	if strings.TrimSpace(req.RepoDir) == "" {
		return "", ErrEmptyRepoDir
	}
	if !IsValidHexOID(req.BaseOID) || !IsValidHexOID(req.HeadOID) {
		return "", fmt.Errorf("%w: invalid base or head OID", ErrInvalidRequest)
	}
	strategy := strings.ToLower(strings.TrimSpace(req.Strategy))
	if strategy == "" {
		strategy = "merge"
	}
	switch strategy {
	case "merge", "squash", "rebase":
	default:
		return "", fmt.Errorf("%w: unsupported merge strategy %q", ErrInvalidRequest, req.Strategy)
	}
	if req.AuthorName == "" || strings.ContainsAny(req.AuthorName, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid author name", ErrInvalidRequest)
	}
	if req.AuthorEmail == "" || strings.ContainsAny(req.AuthorEmail, "\x00\r\n") {
		return "", fmt.Errorf("%w: invalid author email", ErrInvalidRequest)
	}
	if req.CommitMessage == "" || strings.ContainsRune(req.CommitMessage, '\x00') {
		return "", fmt.Errorf("%w: invalid commit message", ErrInvalidRequest)
	}
	return strategy, nil
}

func (e *SubprocessExecutor) execTwoParentMerge(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	req MergeRefsRequest,
) (string, error) {
	treeOID, err := e.runMergeTree(ctx, spec, objEnv, req.RepoDir, "", req.BaseOID, req.HeadOID, req.Timeout)
	if err != nil {
		return "", err
	}
	return e.runCommitTree(ctx, spec, objEnv, req.RepoDir, treeOID, []string{req.BaseOID, req.HeadOID},
		req.AuthorName, req.AuthorEmail, "", req.AuthorName, req.AuthorEmail, req.CommitMessage, req.Timeout)
}

func (e *SubprocessExecutor) execSquashMerge(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	req MergeRefsRequest,
) (string, error) {
	treeOID, err := e.runMergeTree(ctx, spec, objEnv, req.RepoDir, "", req.BaseOID, req.HeadOID, req.Timeout)
	if err != nil {
		return "", err
	}
	return e.runCommitTree(ctx, spec, objEnv, req.RepoDir, treeOID, []string{req.BaseOID},
		req.AuthorName, req.AuthorEmail, "", req.AuthorName, req.AuthorEmail, req.CommitMessage, req.Timeout)
}

func (e *SubprocessExecutor) execRebaseMerge(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	req MergeRefsRequest,
) (string, error) {
	isAnc, err := e.isAncestor(ctx, spec, objEnv, req.RepoDir, req.BaseOID, req.HeadOID, req.Timeout)
	if err != nil {
		return "", err
	}
	if isAnc {
		return req.HeadOID, nil
	}

	commits, linear, err := e.listLinearRebaseCommits(ctx, spec, objEnv, req.RepoDir, req.BaseOID, req.HeadOID, req.Timeout)
	if err != nil {
		return "", err
	}
	if len(commits) == 0 {
		// HeadOID is already an ancestor of BaseOID.
		return req.BaseOID, nil
	}
	if !linear {
		return e.execSquashMerge(ctx, spec, objEnv, req)
	}

	tip := req.BaseOID
	for _, c := range commits {
		treeOID, err := e.runMergeTree(ctx, spec, objEnv, req.RepoDir, c.parentOID, tip, c.oid, req.Timeout)
		if err != nil {
			return "", err
		}
		meta, err := e.readCommitAuthorAndMessage(ctx, spec, objEnv, req.RepoDir, c.oid, req.Timeout)
		if err != nil {
			return "", err
		}
		authorName := meta.authorName
		if authorName == "" {
			authorName = req.AuthorName
		}
		authorEmail := meta.authorEmail
		if authorEmail == "" {
			authorEmail = req.AuthorEmail
		}
		msg := meta.message
		if msg == "" {
			msg = req.CommitMessage
		}
		tip, err = e.runCommitTree(ctx, spec, objEnv, req.RepoDir, treeOID, []string{tip},
			authorName, authorEmail, meta.authorDate, req.AuthorName, req.AuthorEmail, msg, req.Timeout)
		if err != nil {
			return "", err
		}
	}
	return tip, nil
}

func (e *SubprocessExecutor) runMergeTree(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	repoDir, mergeBaseOID, baseOID, headOID string,
	timeout time.Duration,
) (string, error) {
	args := []string{"--git-dir", repoDir, "merge-tree", "--write-tree", "--name-only"}
	if mergeBaseOID != "" {
		args = append(args, "--merge-base="+mergeBaseOID)
	}
	args = append(args, baseOID, headOID)

	var out bytes.Buffer
	err := e.run(ctx, "merge-tree", spec, repoDir, args, objEnv, nil, &out, nil, timeout)
	if err != nil {
		var execErr *ExecError
		if errors.As(err, &execErr) && execErr.ExitCode == 1 {
			return "", parseMergeTreeConflict(out.String())
		}
		return "", err
	}
	firstLine, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
	treeOID := strings.TrimSpace(firstLine)
	if !IsValidHexOID(treeOID) {
		return "", fmt.Errorf("gitexec: unexpected merge-tree OID %q", treeOID)
	}
	return treeOID, nil
}

func parseMergeTreeConflict(stdout string) *MergeConflictError {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	var files []string
	var msgLines []string
	inMessages := false
	for i, line := range lines {
		if i == 0 && IsValidHexOID(strings.TrimSpace(line)) {
			continue
		}
		if line == "" {
			inMessages = true
			continue
		}
		if inMessages {
			msgLines = append(msgLines, line)
		} else {
			files = append(files, line)
		}
	}
	return &MergeConflictError{
		Files:   files,
		Message: strings.Join(msgLines, "; "),
	}
}

func (e *SubprocessExecutor) runCommitTree(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	repoDir, treeOID string,
	parents []string,
	authorName, authorEmail, authorDate string,
	committerName, committerEmail, message string,
	timeout time.Duration,
) (string, error) {
	args := []string{"--git-dir", repoDir, "commit-tree", treeOID}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	env := make([]string, 0, len(objEnv)+5)
	env = append(env, objEnv...)
	env = append(env,
		"GIT_AUTHOR_NAME="+authorName,
		"GIT_AUTHOR_EMAIL="+authorEmail,
		"GIT_COMMITTER_NAME="+committerName,
		"GIT_COMMITTER_EMAIL="+committerEmail,
	)
	if authorDate != "" {
		env = append(env, "GIT_AUTHOR_DATE="+authorDate)
	}
	var out bytes.Buffer
	if err := e.run(ctx, "commit-tree", spec, repoDir, args, env, strings.NewReader(message), &out, nil, timeout); err != nil {
		return "", err
	}
	commitOID := strings.TrimSpace(out.String())
	if !IsValidHexOID(commitOID) {
		return "", fmt.Errorf("gitexec: unexpected commit-tree OID %q", commitOID)
	}
	return commitOID, nil
}

func (e *SubprocessExecutor) isAncestor(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	repoDir, ancestorOID, descendantOID string,
	timeout time.Duration,
) (bool, error) {
	args := []string{"--git-dir", repoDir, "merge-base", "--is-ancestor", ancestorOID, descendantOID}
	err := e.run(ctx, "merge-base", spec, repoDir, args, objEnv, nil, nil, nil, timeout)
	if err == nil {
		return true, nil
	}
	var execErr *ExecError
	if errors.As(err, &execErr) && execErr.ExitCode == 1 {
		return false, nil
	}
	return false, err
}

type rebaseCommit struct {
	oid       string
	parentOID string
}

func (e *SubprocessExecutor) listLinearRebaseCommits(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	repoDir, baseOID, headOID string,
	timeout time.Duration,
) ([]rebaseCommit, bool, error) {
	args := []string{"--git-dir", repoDir, "rev-list", "--reverse", "--parents", baseOID + ".." + headOID}
	var out bytes.Buffer
	if err := e.run(ctx, "rev-list", spec, repoDir, args, objEnv, nil, &out, nil, timeout); err != nil {
		return nil, false, err
	}
	raw := strings.TrimSpace(out.String())
	if raw == "" {
		return nil, true, nil
	}
	lines := strings.Split(raw, "\n")
	commits := make([]rebaseCommit, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			// Root commit (1 field) or merge commit (3+ fields): fall back to single merge-tree commit.
			return commits, false, nil
		}
		commits = append(commits, rebaseCommit{oid: fields[0], parentOID: fields[1]})
	}
	return commits, true, nil
}

type commitMeta struct {
	authorName  string
	authorEmail string
	authorDate  string
	message     string
}

func (e *SubprocessExecutor) readCommitAuthorAndMessage(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	repoDir, commitOID string,
	timeout time.Duration,
) (commitMeta, error) {
	args := []string{"--git-dir", repoDir, "log", "-1", "--format=%an%x00%ae%x00%aI%x00%B", commitOID}
	var out bytes.Buffer
	if err := e.run(ctx, "log", spec, repoDir, args, objEnv, nil, &out, nil, timeout); err != nil {
		return commitMeta{}, err
	}
	parts := bytes.SplitN(out.Bytes(), []byte{0}, 4)
	if len(parts) < 4 {
		return commitMeta{}, fmt.Errorf("gitexec: malformed commit metadata for %s", commitOID)
	}
	return commitMeta{
		authorName:  string(parts[0]),
		authorEmail: string(parts[1]),
		authorDate:  string(parts[2]),
		message:     strings.TrimRight(string(parts[3]), "\n"),
	}, nil
}

func (e *SubprocessExecutor) packNewMergeObjects(
	ctx context.Context,
	spec SandboxSpec,
	objEnv []string,
	req MergeRefsRequest,
	mergeCommitOID string,
) ([]byte, error) {
	var revListOut bytes.Buffer
	revListArgs := []string{
		"--git-dir", req.RepoDir,
		"rev-list", "--objects",
		mergeCommitOID, "^" + req.BaseOID, "^" + req.HeadOID,
	}
	if err := e.run(ctx, "rev-list", spec, req.RepoDir, revListArgs, objEnv, nil, &revListOut, nil, req.Timeout); err != nil {
		return nil, err
	}
	if revListOut.Len() == 0 {
		return nil, errors.New("gitexec: rev-list produced no objects for new merge commit")
	}

	var packOut bytes.Buffer
	packArgs := []string{"--git-dir", req.RepoDir, "pack-objects", "--stdout", "--quiet"}
	if err := e.run(ctx, "pack-objects", spec, req.RepoDir, packArgs, objEnv, &revListOut, &packOut, nil, req.Timeout); err != nil {
		return nil, err
	}
	if packOut.Len() == 0 {
		return nil, errors.New("gitexec: pack-objects produced empty packfile")
	}
	return packOut.Bytes(), nil
}
