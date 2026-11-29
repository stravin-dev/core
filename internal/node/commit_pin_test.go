package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type spyUploadPackExecutor struct {
	mu      sync.Mutex
	reqs    []gitexec.UploadPackRequest
	stdins  [][]byte
	outData []byte
}

func (s *spyUploadPackExecutor) ExecUploadPack(ctx context.Context, req gitexec.UploadPackRequest) error {
	var inBuf bytes.Buffer
	if req.Stdin != nil {
		_, err := io.Copy(&inBuf, req.Stdin)
		if err != nil && ctx.Err() != nil {
			return ctx.Err()
		}
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, req)
	s.stdins = append(s.stdins, inBuf.Bytes())
	out := s.outData
	s.mu.Unlock()
	if req.Stdout != nil && len(out) > 0 {
		_, _ = req.Stdout.Write(out)
	}
	return nil
}

func (s *spyUploadPackExecutor) ExecIndexPack(context.Context, gitexec.IndexPackRequest) error {
	return nil
}

func (s *spyUploadPackExecutor) ExecRepack(context.Context, gitexec.RepackRequest) error {
	return nil
}

type staticBundleResolver struct {
	uri string
}

func (r staticBundleResolver) ResolveBundleURI(context.Context, tenant.RepoKey) (string, error) {
	return r.uri, nil
}

func TestCommitPinFilter_V1AndV2(t *testing.T) {
	pinned := strings.Repeat("a", 40)
	other := strings.Repeat("b", 40)

	t.Run("v1_allows_pinned_want_chunked", func(t *testing.T) {
		var dst bytes.Buffer
		f := newCommitPinFilter(pinned, false, &dst)
		var wire bytes.Buffer
		wire.Write(EncodePktLine([]byte("want " + pinned + " multi_ack\n")))
		wire.Write(FlushPkt)
		wire.Write(EncodePktLine([]byte("done\n")))

		// Write 3 bytes at a time to test partial pkt-line buffering.
		raw := wire.Bytes()
		for i := 0; i < len(raw); i += 3 {
			end := i + 3
			if end > len(raw) {
				end = len(raw)
			}
			if _, err := f.Write(raw[i:end]); err != nil {
				t.Fatalf("Write chunk: %v", err)
			}
		}
		if !bytes.Equal(dst.Bytes(), raw) {
			t.Fatalf("forwarded bytes mismatch")
		}
	})

	t.Run("v1_rejects_other_want", func(t *testing.T) {
		var dst bytes.Buffer
		f := newCommitPinFilter(pinned, false, &dst)
		_, err := f.Write(EncodePktLine([]byte("want " + other + "\n")))
		if !errors.Is(err, errCommitOIDRejected) {
			t.Fatalf("err = %v, want errCommitOIDRejected", err)
		}
		if dst.Len() != 0 {
			t.Fatalf("disallowed want must not reach dst, wrote %d bytes", dst.Len())
		}
	})

	t.Run("v2_allows_pinned_fetch", func(t *testing.T) {
		var dst bytes.Buffer
		f := newCommitPinFilter(pinned, true, &dst)
		var wire bytes.Buffer
		wire.Write(EncodePktLine([]byte("command=fetch\n")))
		wire.Write(EncodePktLine([]byte("agent=git/2.45\n")))
		wire.Write([]byte("0001"))
		wire.Write(EncodePktLine([]byte("want " + pinned + "\n")))
		wire.Write(EncodePktLine([]byte("done\n")))
		wire.Write(FlushPkt)

		if _, err := f.Write(wire.Bytes()); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if !bytes.Equal(dst.Bytes(), wire.Bytes()) {
			t.Fatalf("forwarded v2 fetch mismatch")
		}
	})

	t.Run("v2_rejects_other_want_and_want_ref_and_bundle_uri", func(t *testing.T) {
		badPayloads := [][]byte{
			// Disallowed OID in fetch
			bytes.Join([][]byte{
				EncodePktLine([]byte("command=fetch\n")),
				[]byte("0001"),
				EncodePktLine([]byte("want " + other + "\n")),
				FlushPkt,
			}, nil),
			// want-ref in fetch
			bytes.Join([][]byte{
				EncodePktLine([]byte("command=fetch\n")),
				[]byte("0001"),
				EncodePktLine([]byte("want-ref refs/heads/main\n")),
				FlushPkt,
			}, nil),
			// Disallowed bundle-uri command
			bytes.Join([][]byte{
				EncodePktLine([]byte("command=bundle-uri\n")),
				FlushPkt,
			}, nil),
			// Disallowed object-info command
			bytes.Join([][]byte{
				EncodePktLine([]byte("command=object-info\n")),
				FlushPkt,
			}, nil),
		}
		for i, payload := range badPayloads {
			var dst bytes.Buffer
			f := newCommitPinFilter(pinned, true, &dst)
			if _, err := f.Write(payload); !errors.Is(err, errCommitOIDRejected) {
				t.Errorf("case %d: err = %v, want errCommitOIDRejected", i, err)
			}
		}
	})
}

func TestServer_CommitOIDReadPinning(t *testing.T) {
	ctx := context.Background()
	rk, _ := tenant.NewRepoKey("acme", "pinned")

	pinnedCommit, _, pinnedPack := buildSyntheticCommitPack(t, "public\n", "public commit\n", nil)
	secretCommit, _, secretPack := buildSyntheticCommitPack(t, "secret\n", "secret commit\n", nil)
	pinnedOID := pinnedCommit.String()
	secretOID := secretCommit.String()

	packs := newFakePackFetcher()
	metaStore := newFakeMetadataStore()
	metaStore.PutMeta(ddb.RepoMeta{
		Repo:            rk,
		HomeRegion:      "us-east-1",
		FailoverEpoch:   1,
		RefShards:       1,
		ManifestShards:  1,
		RefVersion:      1,
		ManifestVersion: 1,
		WriteState:      lease.ModeActive,
		DefaultBranch:   "refs/heads/main",
	})

	c, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}

	installPack := func(ulid string, packBytes []byte) string {
		parsed, err := pack.Parse(bytes.NewReader(packBytes), pack.ParseOptions{
			Limits: pack.DefaultLimits(),
		})
		if err != nil {
			t.Fatalf("pack.Parse: %v", err)
		}
		idxBytes, err := pack.BuildIdx(parsed)
		if err != nil {
			t.Fatalf("pack.BuildIdx: %v", err)
		}
		sum := sha256.Sum256(packBytes)
		packID := hex.EncodeToString(sum[:])
		packs.Put(packID, packBytes, idxBytes)
		if err := c.InstallPack(rk, packID, packBytes, idxBytes); err != nil {
			t.Fatalf("InstallPack: %v", err)
		}
		shard, _ := ddb.ManifestShard(packID, 1)
		metaStore.AddManifest(rk, shard, ddb.PackManifest{
			Repo:      rk,
			ULID:      ulid,
			PackID:    packID,
			SizeBytes: int64(len(packBytes)),
		})
		return packID
	}

	pinnedPackID := installPack("01ARZ3NDEKTSV4RRFFQ69G5FA1", pinnedPack)
	secretPackID := installPack("01ARZ3NDEKTSV4RRFFQ69G5FA2", secretPack)

	metaStore.SetRefs(rk, []ddb.RefState{
		{Repo: rk, RefName: "refs/heads/main", OID: pinnedOID, PackID: pinnedPackID},
		{Repo: rk, RefName: "refs/heads/secret", OID: secretOID, PackID: secretPackID},
	})

	mat, err := NewMaterializer(MaterializerConfig{
		Meta:  metaStore,
		Packs: packs,
		Cache: c,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}

	spy := &spyUploadPackExecutor{outData: []byte("PACK-OK")}
	srv, err := NewServer(ServerConfig{
		Materializer:   mat,
		GitExecutor:    spy,
		BundleResolver: staticBundleResolver{uri: "https://example.invalid/bundle.git"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	client := startBufconnNode(t, srv)

	// 1. Protocol v1 AdvertiseRefs hides refs not pointing to pinnedOID.
	t.Run("v1_advertise_refs_filters_to_pinned_oid", func(t *testing.T) {
		advCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderAdvertiseRefs, "true"))
		stream, err := client.OpenStream(advCtx, rpc.RequestMeta{
			TenantID:  rk.TenantID,
			RepoID:    rk.RepoID,
			Operation: rpc.OpUploadPack,
			CommitOID: pinnedOID,
		})
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var out bytes.Buffer
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			out.Write(f.Data)
			if f.EOF {
				break
			}
		}
		adv := out.String()
		if !strings.Contains(adv, pinnedOID) {
			t.Fatalf("expected pinned OID in advertisement, got %q", adv)
		}
		if strings.Contains(adv, secretOID) || strings.Contains(adv, "refs/heads/secret") {
			t.Fatalf("secret ref leaked in commit-pinned advertisement: %q", adv)
		}
	})

	// 2. Protocol v2 AdvertiseCapabilities suppresses bundle-uri when CommitOID is set.
	t.Run("v2_advertise_suppresses_bundle_uri", func(t *testing.T) {
		advCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderAdvertiseRefs, "true"))
		stream, err := client.OpenStream(advCtx, rpc.RequestMeta{
			TenantID:    rk.TenantID,
			RepoID:      rk.RepoID,
			Operation:   rpc.OpUploadPack,
			GitProtocol: "version=2",
			CommitOID:   pinnedOID,
		})
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var out bytes.Buffer
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			out.Write(f.Data)
			if f.EOF {
				break
			}
		}
		if strings.Contains(out.String(), "bundle-uri") {
			t.Fatalf("bundle-uri must not be advertised for commit-pinned token: %q", out.String())
		}
	})

	// 3. Protocol v2 ls-refs filters refs to pinnedOID.
	t.Run("v2_ls_refs_filters_to_pinned_oid", func(t *testing.T) {
		lsCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderStatelessRPC, "true"))
		stream, err := client.OpenStream(lsCtx, rpc.RequestMeta{
			TenantID:    rk.TenantID,
			RepoID:      rk.RepoID,
			Operation:   rpc.OpUploadPack,
			GitProtocol: "version=2",
			CommitOID:   pinnedOID,
		})
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var reqBuf bytes.Buffer
		reqBuf.Write(EncodePktLine([]byte("command=ls-refs\n")))
		reqBuf.Write([]byte("0001"))
		reqBuf.Write(EncodePktLine([]byte("symrefs\n")))
		reqBuf.Write(FlushPkt)
		if err := stream.Send(&rpc.Frame{Data: reqBuf.Bytes(), EOF: true}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		var out bytes.Buffer
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			out.Write(f.Data)
			if f.EOF {
				break
			}
		}
		resp := out.String()
		if !strings.Contains(resp, pinnedOID) {
			t.Fatalf("expected pinned OID in ls-refs response, got %q", resp)
		}
		if strings.Contains(resp, secretOID) || strings.Contains(resp, "refs/heads/secret") {
			t.Fatalf("secret ref leaked in commit-pinned ls-refs: %q", resp)
		}
	})

	// 4. Protocol v2 fetch for pinnedOID succeeds with HideAllRefs=true and empty BundleURI.
	t.Run("v2_fetch_allows_pinned_oid", func(t *testing.T) {
		fetchCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderStatelessRPC, "true"))
		stream, err := client.OpenStream(fetchCtx, rpc.RequestMeta{
			TenantID:    rk.TenantID,
			RepoID:      rk.RepoID,
			Operation:   rpc.OpUploadPack,
			GitProtocol: "version=2",
			CommitOID:   pinnedOID,
		})
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var reqBuf bytes.Buffer
		reqBuf.Write(EncodePktLine([]byte("command=fetch\n")))
		reqBuf.Write([]byte("0001"))
		reqBuf.Write(EncodePktLine([]byte("want " + pinnedOID + "\n")))
		reqBuf.Write(EncodePktLine([]byte("done\n")))
		reqBuf.Write(FlushPkt)
		if err := stream.Send(&rpc.Frame{Data: reqBuf.Bytes(), EOF: true}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		var out bytes.Buffer
		for {
			f, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("Recv: %v", err)
			}
			out.Write(f.Data)
			if f.EOF {
				break
			}
		}
		if out.String() != "PACK-OK" {
			t.Fatalf("fetch output = %q, want PACK-OK", out.String())
		}
		spy.mu.Lock()
		lastReq := spy.reqs[len(spy.reqs)-1]
		spy.mu.Unlock()
		if !lastReq.HideAllRefs || lastReq.BundleURI != "" {
			t.Fatalf("expected HideAllRefs=true and empty BundleURI, got HideAllRefs=%v BundleURI=%q", lastReq.HideAllRefs, lastReq.BundleURI)
		}
	})

	// 5. Protocol v2 fetch for secretOID is rejected with PermissionDenied.
	t.Run("v2_fetch_rejects_unpinned_oid", func(t *testing.T) {
		fetchCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(HeaderStatelessRPC, "true"))
		stream, err := client.OpenStream(fetchCtx, rpc.RequestMeta{
			TenantID:    rk.TenantID,
			RepoID:      rk.RepoID,
			Operation:   rpc.OpUploadPack,
			GitProtocol: "version=2",
			CommitOID:   pinnedOID,
		})
		if err != nil {
			t.Fatalf("OpenStream: %v", err)
		}
		var reqBuf bytes.Buffer
		reqBuf.Write(EncodePktLine([]byte("command=fetch\n")))
		reqBuf.Write([]byte("0001"))
		reqBuf.Write(EncodePktLine([]byte("want " + secretOID + "\n")))
		reqBuf.Write(EncodePktLine([]byte("done\n")))
		reqBuf.Write(FlushPkt)
		if err := stream.Send(&rpc.Frame{Data: reqBuf.Bytes(), EOF: true}); err != nil {
			t.Fatalf("Send: %v", err)
		}
		var recvErr error
		for {
			_, err := stream.Recv()
			if err != nil {
				recvErr = err
				break
			}
		}
		if status.Code(recvErr) != codes.PermissionDenied {
			t.Fatalf("unpinned want err = %v (code %v), want PermissionDenied", recvErr, status.Code(recvErr))
		}
	})
}
