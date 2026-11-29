package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
)

func TestMatchRefGlob(t *testing.T) {
	cases := []struct {
		pattern string
		ref     string
		want    bool
		wantErr bool
	}{
		{pattern: "refs/heads/main", ref: "refs/heads/main", want: true},
		{pattern: "refs/heads/main", ref: "refs/heads/dev", want: false},
		{pattern: "refs/heads/feature/*", ref: "refs/heads/feature/login", want: true},
		{pattern: "refs/heads/feature/*", ref: "refs/heads/feature/a/b", want: false},
		{pattern: "refs/heads/feature/*", ref: "refs/heads/main", want: false},
		{pattern: "refs/heads/feature/**", ref: "refs/heads/feature/login", want: true},
		{pattern: "refs/heads/feature/**", ref: "refs/heads/feature/a/b/c", want: true},
		{pattern: "refs/heads/**/ci", ref: "refs/heads/ci", want: true},
		{pattern: "refs/heads/**/ci", ref: "refs/heads/team/a/ci", want: true},
		{pattern: "refs/heads/**/ci", ref: "refs/heads/team/a/dev", want: false},
		{pattern: "refs/tags/v[0-9].*", ref: "refs/tags/v1.0", want: true},
		{pattern: "refs/tags/v[0-9].*", ref: "refs/tags/va.0", want: false},
		{pattern: "", ref: "refs/heads/main", wantErr: true},
		{pattern: "refs/heads/[invalid", ref: "refs/heads/main", wantErr: true},
	}

	for _, tc := range cases {
		got, err := matchRefGlob(tc.pattern, tc.ref)
		if tc.wantErr {
			if err == nil {
				t.Errorf("matchRefGlob(%q, %q) expected error, got (%v, nil)", tc.pattern, tc.ref, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("matchRefGlob(%q, %q) unexpected error: %v", tc.pattern, tc.ref, err)
			continue
		}
		if got != tc.want {
			t.Errorf("matchRefGlob(%q, %q) = %v, want %v", tc.pattern, tc.ref, got, tc.want)
		}
	}
}

func buildTestPushWire(updates []ddb.RefUpdate, caps string, packBytes []byte) []byte {
	var buf bytes.Buffer
	for i, u := range updates {
		line := fmt.Sprintf("%s %s %s", u.OldOID, u.NewOID, u.RefName)
		if i == 0 && caps != "" {
			line += "\x00" + caps
		}
		buf.Write(EncodePktLine([]byte(line + "\n")))
	}
	buf.Write(FlushPkt)
	buf.Write(packBytes)
	return buf.Bytes()
}

func TestReceivePackHandler_EnforcesRefGlobs(t *testing.T) {
	ctx := context.Background()
	zeroOID := ddb.ZeroOIDForFormat(ddb.ObjectFormatSHA1)
	commitOID, _, packBytes := buildSyntheticCommitPack(t, "hello\n", "commit\n", nil)

	runPush := func(t *testing.T, env *testReceivePackEnv, meta rpc.RequestMeta, payload []byte) (string, error) {
		t.Helper()
		pushCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderStatelessRPC, "true"))
		stream, err := env.client.OpenStream(pushCtx, meta)
		if err != nil {
			return "", err
		}
		if err := stream.Send(&rpc.Frame{Data: payload, EOF: true}); err != nil {
			return "", err
		}
		var out bytes.Buffer
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return out.String(), err
			}
			out.Write(f.Data)
			if f.EOF {
				break
			}
		}
		return out.String(), nil
	}

	// 1. Disallowed ref (refs/heads/main) rejected when RefGlobs restricts to refs/heads/feature/*.
	t.Run("rejects_disallowed_ref", func(t *testing.T) {
		env := newTestReceivePackEnv(t, "glob-reject")
		payload := buildTestPushWire(
			[]ddb.RefUpdate{{RefName: "refs/heads/main", OldOID: zeroOID, NewOID: commitOID.String()}},
			"report-status atomic",
			packBytes,
		)
		out, err := runPush(t, env, rpc.RequestMeta{
			TenantID:  env.rk.TenantID,
			RepoID:    env.rk.RepoID,
			Operation: rpc.OpReceivePack,
			RefGlobs:  []string{"refs/heads/feature/*"},
		}, payload)
		if err != nil {
			t.Fatalf("runPush: %v", err)
		}
		if !strings.Contains(out, "ng refs/heads/main ref update not permitted by token ref_globs") {
			t.Fatalf("expected ref_globs rejection in report-status, got %q", out)
		}
		if len(env.ddbStore.commitCalls) != 0 {
			t.Fatalf("expected 0 DDB commits on disallowed ref, got %d", len(env.ddbStore.commitCalls))
		}
		if env.s3Store.PutCount() != 0 {
			t.Fatalf("expected 0 S3 pack uploads on disallowed ref, got %d", env.s3Store.PutCount())
		}
	})

	// 2. Allowed ref (refs/heads/feature/foo) succeeds and commits.
	t.Run("allows_matching_ref", func(t *testing.T) {
		env := newTestReceivePackEnv(t, "glob-allow")
		payload := buildTestPushWire(
			[]ddb.RefUpdate{{RefName: "refs/heads/feature/foo", OldOID: zeroOID, NewOID: commitOID.String()}},
			"report-status atomic",
			packBytes,
		)
		out, err := runPush(t, env, rpc.RequestMeta{
			TenantID:  env.rk.TenantID,
			RepoID:    env.rk.RepoID,
			Operation: rpc.OpReceivePack,
			RefGlobs:  []string{"refs/heads/feature/*"},
		}, payload)
		if err != nil {
			t.Fatalf("runPush: %v", err)
		}
		if !strings.Contains(out, "ok refs/heads/feature/foo") {
			t.Fatalf("expected ok status for allowed ref, got %q", out)
		}
		if len(env.ddbStore.commitCalls) != 1 || env.s3Store.PutCount() != 1 {
			t.Fatalf("expected 1 DDB commit and 1 S3 put, got commits=%d puts=%d", len(env.ddbStore.commitCalls), env.s3Store.PutCount())
		}
	})

	// 3. Invalid glob pattern fails closed even if another pattern matches.
	t.Run("invalid_glob_fails_closed", func(t *testing.T) {
		env := newTestReceivePackEnv(t, "glob-invalid")
		payload := buildTestPushWire(
			[]ddb.RefUpdate{{RefName: "refs/heads/feature/foo", OldOID: zeroOID, NewOID: commitOID.String()}},
			"report-status atomic",
			packBytes,
		)
		out, err := runPush(t, env, rpc.RequestMeta{
			TenantID:  env.rk.TenantID,
			RepoID:    env.rk.RepoID,
			Operation: rpc.OpReceivePack,
			RefGlobs:  []string{"refs/heads/feature/*", "refs/heads/[bad"},
		}, payload)
		if err != nil {
			t.Fatalf("runPush: %v", err)
		}
		if !strings.Contains(out, "ng refs/heads/feature/foo invalid token ref_globs") {
			t.Fatalf("expected invalid token ref_globs rejection, got %q", out)
		}
		if len(env.ddbStore.commitCalls) != 0 {
			t.Fatalf("expected 0 DDB commits on invalid glob, got %d", len(env.ddbStore.commitCalls))
		}
	})

	// 4. Without report-status capability, disallowed ref returns PermissionDenied.
	t.Run("no_report_status_returns_permission_denied", func(t *testing.T) {
		env := newTestReceivePackEnv(t, "glob-noreport")
		payload := buildTestPushWire(
			[]ddb.RefUpdate{{RefName: "refs/heads/main", OldOID: zeroOID, NewOID: commitOID.String()}},
			"",
			packBytes,
		)
		_, err := runPush(t, env, rpc.RequestMeta{
			TenantID:  env.rk.TenantID,
			RepoID:    env.rk.RepoID,
			Operation: rpc.OpReceivePack,
			RefGlobs:  []string{"refs/heads/feature/*"},
		}, payload)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("err = %v (code %v), want PermissionDenied", err, status.Code(err))
		}
		if len(env.ddbStore.commitCalls) != 0 {
			t.Fatalf("expected 0 DDB commits, got %d", len(env.ddbStore.commitCalls))
		}
	})
}
