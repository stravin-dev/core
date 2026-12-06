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
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
)

func TestGitDataListChangedPathsRenamesDeletesAndThreeDot(t *testing.T) {
	fix := setupGitDataFixture(t)

	stream, err := fix.client.ListChangedPaths(context.Background(), &rpc.ListChangedPathsRequest{
		TenantID: string(fix.repoKey.TenantID),
		RepoID:   string(fix.repoKey.RepoID),
		BaseOID:  fix.rootCommit,
		HeadOID:  fix.secondCommit,
	})
	if err != nil {
		t.Fatalf("ListChangedPaths() error = %v", err)
	}

	var got []rpc.ChangedPath
	for {
		entry, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			t.Fatalf("stream.Recv() error = %v", recvErr)
		}
		got = append(got, *entry)
	}

	if len(got) == 0 {
		t.Fatalf("expected changed paths between rootCommit and secondCommit, got 0")
	}

	var sawDelete, sawRename, sawModify bool
	for _, cp := range got {
		switch cp.ChangeKind {
		case "delete":
			sawDelete = true
			if cp.OldPath == "" || cp.NewPath != "" {
				t.Errorf("delete entry should have old_path set and new_path empty, got %+v", cp)
			}
		case "rename":
			sawRename = true
			if cp.OldPath == "" || cp.NewPath == "" || cp.OldPath == cp.NewPath {
				t.Errorf("rename entry should have distinct old_path and new_path, got %+v", cp)
			}
		case "add":
			if cp.OldPath != "" || cp.NewPath == "" {
				t.Errorf("add entry should have old_path empty and new_path set, got %+v", cp)
			}
		case "modify":
			sawModify = true
			if cp.OldPath == "" || cp.NewPath == "" {
				t.Errorf("modify entry should have old_path and new_path set, got %+v", cp)
			}
		default:
			t.Errorf("unexpected change_kind %q in %+v", cp.ChangeKind, cp)
		}
	}
	if !sawDelete || !sawRename || !sawModify {
		t.Fatalf("expected delete=%v rename=%v modify=%v in %+v", sawDelete, sawRename, sawModify, got)
	}

	// Verify 3-dot merge-base comparison works.
	threeDotStream, err := fix.client.ListChangedPaths(context.Background(), &rpc.ListChangedPathsRequest{
		TenantID: string(fix.repoKey.TenantID),
		RepoID:   string(fix.repoKey.RepoID),
		BaseOID:  fix.mainCommit,
		HeadOID:  fix.branchCommit,
		ThreeDot: true,
	})
	if err != nil {
		t.Fatalf("ListChangedPaths(three_dot=true) error = %v", err)
	}
	var threeDotGot []rpc.ChangedPath
	for {
		entry, recvErr := threeDotStream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			t.Fatalf("threeDotStream.Recv() error = %v", recvErr)
		}
		threeDotGot = append(threeDotGot, *entry)
	}
	if len(threeDotGot) == 0 {
		t.Fatalf("expected 3-dot changed paths, got 0")
	}
}

func TestGitDataListChangedPathsLimitExceeded(t *testing.T) {
	fix := setupGitDataFixture(t)

	stream, err := fix.client.ListChangedPaths(context.Background(), &rpc.ListChangedPathsRequest{
		TenantID: string(fix.repoKey.TenantID),
		RepoID:   string(fix.repoKey.RepoID),
		BaseOID:  fix.rootCommit,
		HeadOID:  fix.secondCommit,
		MaxPaths: 1,
	})
	if err != nil {
		t.Fatalf("ListChangedPaths() open error = %v", err)
	}

	var recvErr error
	for {
		_, err := stream.Recv()
		if err != nil {
			recvErr = err
			break
		}
	}
	st, ok := status.FromError(recvErr)
	if !ok || st.Code() != codes.ResourceExhausted || !strings.Contains(st.Message(), pathLimitExceededCode) {
		t.Fatalf("expected ResourceExhausted with %s, got %v", pathLimitExceededCode, recvErr)
	}
}

func TestChangedPathsStreamWriterLarge10KPathsAndChunking(t *testing.T) {
	const totalPaths = 10_500
	var raw bytes.Buffer
	oidA := strings.Repeat("a", 40)
	oidB := strings.Repeat("b", 40)
	zero := strings.Repeat("0", 40)

	for i := 0; i < totalPaths; i++ {
		switch i % 4 {
		case 0:
			fmt.Fprintf(&raw, ":000000 100644 %s %s A\x00pkg/dir%d/added_%d.go\x00", zero, oidA, i%100, i)
		case 1:
			fmt.Fprintf(&raw, ":100644 100644 %s %s M\x00pkg/dir%d/mod_%d.go\x00", oidA, oidB, i%100, i)
		case 2:
			fmt.Fprintf(&raw, ":100644 000000 %s %s D\x00pkg/dir%d/del_%d.go\x00", oidA, zero, i%100, i)
		case 3:
			fmt.Fprintf(&raw, ":100644 100644 %s %s R100\x00pkg/dir%d/old_%d.go\x00pkg/dir%d/new_%d.go\x00", oidA, oidA, i%100, i, i%100, i)
		}
	}

	var emitted []*rpc.ChangedPath
	w := newChangedPathsStreamWriter(defaultMaxChangedPaths, func(cp *rpc.ChangedPath) error {
		emitted = append(emitted, cp)
		return nil
	}, nil)

	// Feed in small chunks to verify streaming boundary handling across NUL delimiters.
	data := raw.Bytes()
	const chunkSize = 257
	for off := 0; off < len(data); off += chunkSize {
		end := min(off+chunkSize, len(data))
		if _, err := w.Write(data[off:end]); err != nil {
			t.Fatalf("Write(off=%d) error = %v", off, err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if len(emitted) != totalPaths {
		t.Fatalf("emitted %d paths, want %d", len(emitted), totalPaths)
	}
	// Spot-check each kind.
	if emitted[0].ChangeKind != "add" || emitted[0].OldPath != "" || emitted[0].NewPath != "pkg/dir0/added_0.go" {
		t.Fatalf("unexpected add entry: %+v", emitted[0])
	}
	if emitted[1].ChangeKind != "modify" || emitted[1].OldPath != "pkg/dir1/mod_1.go" || emitted[1].NewPath != "pkg/dir1/mod_1.go" {
		t.Fatalf("unexpected modify entry: %+v", emitted[1])
	}
	if emitted[2].ChangeKind != "delete" || emitted[2].OldPath != "pkg/dir2/del_2.go" || emitted[2].NewPath != "" {
		t.Fatalf("unexpected delete entry: %+v", emitted[2])
	}
	if emitted[3].ChangeKind != "rename" || emitted[3].OldPath != "pkg/dir3/old_3.go" || emitted[3].NewPath != "pkg/dir3/new_3.go" {
		t.Fatalf("unexpected rename entry: %+v", emitted[3])
	}
}
