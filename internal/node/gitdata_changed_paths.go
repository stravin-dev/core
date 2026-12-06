package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

const (
	// defaultMaxChangedPaths is the ADR-0007 §2.1 / core-review.md §4.2 hard ceiling.
	defaultMaxChangedPaths = 100_000
	pathLimitExceededCode  = "PATH_LIMIT_EXCEEDED"
)

var errPathLimitExceeded = errors.New(pathLimitExceededCode)

// ListChangedPaths streams path-only diff entries (old_path, new_path, change_kind)
// between req.BaseOID and req.HeadOID with zero hunk generation and zero blob reads.
func (s *GitDataServer) ListChangedPaths(ctx context.Context, req *rpc.ListChangedPathsRequest, stream rpc.GitDataChangedPathsStream) error {
	start := time.Now()
	if req == nil {
		return status.Error(codes.InvalidArgument, "gitdata: request is nil")
	}
	repoKey, err := resolveAuthorizedRepoKey(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return err
	}

	ctx = telemetry.ExtractGRPC(ctx)
	ctx, span := s.tracer.Start(ctx, "node.gitdata.list_changed_paths", trace.WithAttributes(
		telemetry.NewSpanAttrs().
			TenantID(string(repoKey.TenantID)).
			RepoID(string(repoKey.RepoID)).
			GitOperation("gitdata_changed_paths").
			Build()...,
	))
	defer span.End()

	err = s.handleListChangedPaths(ctx, repoKey, req, stream)
	s.recordMetricsAndSpan(ctx, span, "gitdata_changed_paths", start, err)
	return err
}

func (s *GitDataServer) handleListChangedPaths(
	ctx context.Context,
	repoKey tenant.RepoKey,
	req *rpc.ListChangedPathsRequest,
	stream rpc.GitDataChangedPathsStream,
) error {
	if !gitexec.IsValidHexOID(req.HeadOID) {
		return status.Errorf(codes.InvalidArgument, "gitdata: invalid head_oid %q", req.HeadOID)
	}
	if req.BaseOID != "" && !gitexec.IsValidHexOID(req.BaseOID) {
		return status.Errorf(codes.InvalidArgument, "gitdata: invalid base_oid %q", req.BaseOID)
	}

	maxPaths := req.MaxPaths
	if maxPaths == 0 || maxPaths > defaultMaxChangedPaths {
		maxPaths = defaultMaxChangedPaths
	}

	syncRes, err := s.materializer.SyncAndPin(ctx, repoKey)
	if err != nil {
		return mapSyncError(repoKey, err)
	}
	defer syncRes.Handle.Release()
	repoDir := syncRes.Handle.Path()

	if _, err := s.gitExec.ExecRevParse(ctx, gitexec.RevParseRequest{
		Repo: repoKey, RepoDir: repoDir, Rev: req.HeadOID + "^{tree}",
	}); err != nil {
		return status.Errorf(codes.NotFound, "gitdata: head_oid %s not found", req.HeadOID)
	}

	effectiveBase, _, err := s.resolveDiffBase(ctx, repoKey, repoDir, string(syncRes.Meta.EffectiveObjectFormat()), &rpc.GetDiffRequest{
		BaseOID:  req.BaseOID,
		HeadOID:  req.HeadOID,
		ThreeDot: req.ThreeDot,
	})
	if err != nil {
		return err
	}

	// Stream NUL-delimited `git diff-tree -r -M -z --no-abbrev --raw` directly into
	// a zero-hunk streaming parser so >10,000 paths stream in O(1) memory and abort
	// immediately on PATH_LIMIT_EXCEEDED.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	w := newChangedPathsStreamWriter(maxPaths, func(cp *rpc.ChangedPath) error {
		return stream.Send(cp)
	}, cancel)

	execErr := s.gitExec.ExecDiffTreeRaw(runCtx, gitexec.DiffTreeRawRequest{
		Repo:    repoKey,
		RepoDir: repoDir,
		BaseOID: effectiveBase,
		HeadOID: req.HeadOID,
		Stdout:  w,
	})
	if w.limitHit {
		return status.Errorf(codes.ResourceExhausted, "gitdata: %s: changed paths exceed limit of %d", pathLimitExceededCode, maxPaths)
	}
	if w.sendErr != nil {
		return w.sendErr
	}
	if w.parseErr != nil {
		return status.Errorf(codes.Internal, "gitdata: parse diff-tree raw: %v", w.parseErr)
	}
	if execErr != nil {
		return status.Errorf(codes.Internal, "gitdata: diff-tree raw: %v", execErr)
	}
	if err := w.Flush(); err != nil {
		if errors.Is(err, errPathLimitExceeded) {
			return status.Errorf(codes.ResourceExhausted, "gitdata: %s: changed paths exceed limit of %d", pathLimitExceededCode, maxPaths)
		}
		return status.Errorf(codes.Internal, "gitdata: flush diff-tree raw: %v", err)
	}
	return nil
}

type diffParsePhase int

const (
	phaseHeader diffParsePhase = iota
	phaseFirstPath
	phaseSecondPath
)

// changedPathsStreamWriter parses NUL-delimited `git diff-tree -r -M -z --no-abbrev --raw`
// bytes on the fly and emits rpc.ChangedPath records without buffering full output.
type changedPathsStreamWriter struct {
	maxPaths uint32
	emitted  uint32
	send     func(*rpc.ChangedPath) error
	cancel   context.CancelFunc

	buf        bytes.Buffer
	phase      diffParsePhase
	statusByte byte
	firstPath  string

	limitHit bool
	sendErr  error
	parseErr error
}

func newChangedPathsStreamWriter(maxPaths uint32, send func(*rpc.ChangedPath) error, cancel context.CancelFunc) *changedPathsStreamWriter {
	return &changedPathsStreamWriter{
		maxPaths: maxPaths,
		send:     send,
		cancel:   cancel,
	}
}

func (w *changedPathsStreamWriter) Write(p []byte) (int, error) {
	if w.limitHit {
		return 0, errPathLimitExceeded
	}
	if w.sendErr != nil {
		return 0, w.sendErr
	}
	if w.parseErr != nil {
		return 0, w.parseErr
	}
	w.buf.Write(p)
	if err := w.drainTokens(); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *changedPathsStreamWriter) Flush() error {
	if w.limitHit {
		return errPathLimitExceeded
	}
	if w.sendErr != nil {
		return w.sendErr
	}
	if w.parseErr != nil {
		return w.parseErr
	}
	if w.phase != phaseHeader || w.buf.Len() > 0 {
		return fmt.Errorf("unexpected trailing bytes in diff-tree raw stream")
	}
	return nil
}

func (w *changedPathsStreamWriter) drainTokens() error {
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, 0)
		if idx < 0 {
			return nil
		}
		tok := string(data[:idx])
		w.buf.Next(idx + 1)

		if err := w.handleToken(tok); err != nil {
			if w.cancel != nil {
				w.cancel()
			}
			return err
		}
	}
}

func (w *changedPathsStreamWriter) handleToken(tok string) error {
	switch w.phase {
	case phaseHeader:
		if tok == "" {
			return nil
		}
		if tok[0] != ':' {
			w.parseErr = fmt.Errorf("unexpected diff-tree raw token %q", tok)
			return w.parseErr
		}
		fields := strings.Fields(tok[1:])
		if len(fields) < 5 || fields[4] == "" {
			w.parseErr = fmt.Errorf("malformed diff-tree header %q", tok)
			return w.parseErr
		}
		w.statusByte = fields[4][0]
		w.phase = phaseFirstPath
		return nil

	case phaseFirstPath:
		switch w.statusByte {
		case 'R', 'C':
			w.firstPath = tok
			w.phase = phaseSecondPath
			return nil
		case 'A':
			w.phase = phaseHeader
			return w.emit(&rpc.ChangedPath{NewPath: tok, ChangeKind: "add"})
		case 'D':
			w.phase = phaseHeader
			return w.emit(&rpc.ChangedPath{OldPath: tok, ChangeKind: "delete"})
		default:
			w.phase = phaseHeader
			return w.emit(&rpc.ChangedPath{OldPath: tok, NewPath: tok, ChangeKind: "modify"})
		}

	case phaseSecondPath:
		w.phase = phaseHeader
		if w.statusByte == 'R' {
			return w.emit(&rpc.ChangedPath{OldPath: w.firstPath, NewPath: tok, ChangeKind: "rename"})
		}
		return w.emit(&rpc.ChangedPath{OldPath: w.firstPath, NewPath: tok, ChangeKind: "add"})
	}
	return nil
}

func (w *changedPathsStreamWriter) emit(cp *rpc.ChangedPath) error {
	w.emitted++
	if w.emitted > w.maxPaths {
		w.limitHit = true
		return errPathLimitExceeded
	}
	if err := w.send(cp); err != nil {
		w.sendErr = err
		return err
	}
	return nil
}
