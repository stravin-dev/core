package edge

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpchealth "google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/tenant"
)

func startHealthTestNode(t *testing.T, h rpc.GitWireHandler, initialStatus grpc_health_v1.HealthCheckResponse_ServingStatus) (string, *grpc.Server, *grpchealth.Server) {
	t.Helper()
	srvOpts, err := rpc.ServerOptions(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		t.Fatalf("ServerOptions: %v", err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = lis.Close() })

	srv := grpc.NewServer(srvOpts...)
	hs := grpchealth.NewServer()
	hs.SetServingStatus("", initialStatus)
	hs.SetServingStatus(rpc.ServiceName, initialStatus)
	grpc_health_v1.RegisterHealthServer(srv, hs)
	rpc.RegisterGitWireServer(srv, h)

	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), srv, hs
}

func TestWireProxy_NotServingFailoverPreservesStdinPayload(t *testing.T) {
	var peer1Calls, peer2Calls atomic.Int32
	peer1, _, _ := startHealthTestNode(t, funcGitWireHandler(func(_ context.Context, _ rpc.RequestMeta, _ rpc.GitWireStream) error {
		peer1Calls.Add(1)
		return status.Error(codes.Unavailable, rpc.NotServingMessage)
	}), grpc_health_v1.HealthCheckResponse_NOT_SERVING)

	peer2, _, _ := startHealthTestNode(t, funcGitWireHandler(func(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error {
		peer2Calls.Add(1)
		return proxyEchoHandler{}.HandleGitWire(ctx, meta, stream)
	}), grpc_health_v1.HealthCheckResponse_SERVING)

	router := NewRendezvousRouter([]string{peer1, peer2})
	dialer, err := NewGRPCNodeDialerWithConfig(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		t.Fatalf("NewGRPCNodeDialerWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	proxy, err := NewWireProxy(dialer, WithPeerRanker(router), WithConnectRetryPolicy(2, time.Millisecond))
	if err != nil {
		t.Fatalf("NewWireProxy: %v", err)
	}

	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpReceivePack,
	}
	var stdout, stderr bytes.Buffer
	exitCode, err := proxy.ProxyStream(context.Background(), peer1, meta, strings.NewReader("full-pack-payload"), &stdout, &stderr)
	if err != nil {
		t.Fatalf("ProxyStream failover error: %v", err)
	}
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0", exitCode)
	}
	if got := stdout.String(); got != "ok:full-pack-payload" {
		t.Fatalf("stdout = %q, want %q", got, "ok:full-pack-payload")
	}
	if peer1Calls.Load() != 0 {
		t.Fatalf("peer1 HandleGitWire calls = %d, want 0 (rejected at health readiness check)", peer1Calls.Load())
	}
	if peer2Calls.Load() != 1 {
		t.Fatalf("peer2 HandleGitWire calls = %d, want 1", peer2Calls.Load())
	}
}

func TestWireProxy_NotServingBoundedRetries(t *testing.T) {
	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	}

	t.Run("recovers within retry budget when peer transitions to serving", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(ctx context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				if attempts.Add(1) <= 2 {
					return nil, status.Error(codes.Unavailable, rpc.NotServingMessage)
				}
				return &staticResponseStream{
					ctx: ctx,
					frames: []*rpc.Frame{
						{Data: []byte("recovered")},
						{EOF: true, ExitCode: 0},
					},
				}, nil
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(2, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		var stdout bytes.Buffer
		exitCode, err := proxy.ProxyStream(context.Background(), "node-1:9090", meta, strings.NewReader("req"), &stdout, nil)
		if err != nil {
			t.Fatalf("ProxyStream: %v", err)
		}
		if exitCode != 0 || stdout.String() != "recovered" {
			t.Fatalf("got exitCode=%d stdout=%q, want 0/recovered", exitCode, stdout.String())
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3", got)
		}
	})

	t.Run("stops after maxConnectRetries when peer stays NOT_SERVING", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(_ context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				attempts.Add(1)
				return nil, status.Error(codes.Unavailable, rpc.NotServingMessage)
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(2, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		_, err = proxy.ProxyStream(context.Background(), "node-1:9090", meta, strings.NewReader("req"), io.Discard, nil)
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("status.Code(err) = %v, want Unavailable", status.Code(err))
		}
		if got := attempts.Load(); got != 3 {
			t.Fatalf("attempts = %d, want 3 (1 initial + 2 retries)", got)
		}
	})

	t.Run("nil stdin retries pre-commit NOT_SERVING recv error", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(ctx context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				if attempts.Add(1) == 1 {
					return &sendEOFStream{
						ctx:      ctx,
						sendDone: make(chan struct{}),
						recvErr:  status.Error(codes.Unavailable, rpc.NotServingMessage),
					}, nil
				}
				return &staticResponseStream{
					ctx:    ctx,
					frames: []*rpc.Frame{{Data: []byte("refs")}, {EOF: true}},
				}, nil
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(2, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		var stdout bytes.Buffer
		exitCode, err := proxy.ProxyStream(context.Background(), "node-1:9090", meta, nil, &stdout, nil)
		if err != nil || exitCode != 0 || stdout.String() != "refs" {
			t.Fatalf("got exitCode=%d stdout=%q err=%v, want 0/refs/nil", exitCode, stdout.String(), err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})
}

func TestWireProxy_ZeroRetriesOncePayloadOrResponseCommitted(t *testing.T) {
	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpReceivePack,
	}

	t.Run("zero retries after stdin payload byte committed", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(ctx context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				attempts.Add(1)
				return &sendEOFStream{
					ctx:      ctx,
					sendDone: make(chan struct{}),
					recvErr:  status.Error(codes.Unavailable, rpc.NotServingMessage),
				}, nil
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(3, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		_, err = proxy.ProxyStream(context.Background(), "node-1:9090", meta, strings.NewReader("committed-pack-bytes"), io.Discard, nil)
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("status.Code(err) = %v, want Unavailable", status.Code(err))
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 (must NEVER retry after payload bytes committed)", got)
		}
	})

	t.Run("zero retries after response byte written to stdout", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(ctx context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				attempts.Add(1)
				return &partialThenErrStream{
					ctx:   ctx,
					first: &rpc.Frame{Data: []byte("partial-out")},
					err:   status.Error(codes.Unavailable, rpc.NotServingMessage),
				}, nil
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(3, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		var stdout bytes.Buffer
		_, err = proxy.ProxyStream(context.Background(), "node-1:9090", meta, nil, &stdout, nil)
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("status.Code(err) = %v, want Unavailable", status.Code(err))
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 (must NEVER retry after response bytes written)", got)
		}
		if stdout.String() != "partial-out" {
			t.Fatalf("stdout = %q, want %q", stdout.String(), "partial-out")
		}
	})

	t.Run("zero retries on non-retryable status code", func(t *testing.T) {
		var attempts atomic.Int32
		client := stubGitWireClient{
			open: func(_ context.Context, _ rpc.RequestMeta) (rpc.GitWireStream, error) {
				attempts.Add(1)
				return nil, status.Error(codes.PermissionDenied, "forbidden")
			},
		}
		proxy, err := NewWireProxy(stubDialer{client: client}, WithConnectRetryPolicy(3, time.Millisecond))
		if err != nil {
			t.Fatalf("NewWireProxy: %v", err)
		}

		_, err = proxy.ProxyStream(context.Background(), "node-1:9090", meta, strings.NewReader("req"), io.Discard, nil)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("status.Code(err) = %v, want PermissionDenied", status.Code(err))
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
	})
}

func TestGRPCNodeDialer_SingleOwnerTeardownConcurrency(t *testing.T) {
	peer, _, _ := startHealthTestNode(t, proxyEchoHandler{}, grpc_health_v1.HealthCheckResponse_SERVING)

	dialer := NewGRPCNodeDialer()

	const goroutines = 32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for j := range 20 {
				if (id+j)%3 == 0 {
					_ = dialer.Evict(peer)
				} else {
					_, _ = dialer.Client(peer)
				}
			}
		}(i)
	}
	close(start)

	// Concurrently close the dialer while callers are acquiring and evicting.
	time.Sleep(2 * time.Millisecond)
	if err := dialer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Second Close must be a safe no-op.
	if err := dialer.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	wg.Wait()

	if _, err := dialer.Client(peer); !errors.Is(err, ErrDialerClosed) {
		t.Fatalf("Client after Close err = %v, want ErrDialerClosed", err)
	}
}

func TestWireProxy_DrainFaultInjection_RealGRPCFailover(t *testing.T) {
	var draining atomic.Bool
	peer1, srv1, hs1 := startHealthTestNode(t, funcGitWireHandler(func(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error {
		if draining.Load() {
			return status.Error(codes.Unavailable, rpc.NotServingMessage)
		}
		return proxyEchoHandler{}.HandleGitWire(ctx, meta, stream)
	}), grpc_health_v1.HealthCheckResponse_SERVING)

	peer2, _, _ := startHealthTestNode(t, funcGitWireHandler(func(_ context.Context, _ rpc.RequestMeta, stream rpc.GitWireStream) error {
		for {
			f, err := stream.Recv()
			if err == io.EOF || (err == nil && f.EOF) {
				break
			}
			if err != nil {
				return err
			}
		}
		if err := stream.Send(&rpc.Frame{Data: []byte("served-by-peer2")}); err != nil {
			return err
		}
		return stream.Send(&rpc.Frame{EOF: true, ExitCode: 0})
	}), grpc_health_v1.HealthCheckResponse_SERVING)

	router := NewRendezvousRouter([]string{peer1, peer2})
	dialer, err := NewGRPCNodeDialerWithConfig(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		t.Fatalf("NewGRPCNodeDialerWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	proxy, err := NewWireProxy(dialer, WithPeerRanker(router), WithConnectRetryPolicy(2, time.Millisecond))
	if err != nil {
		t.Fatalf("NewWireProxy: %v", err)
	}

	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	}

	// 1. Warm up healthy pooled connection to peer1.
	var warmOut bytes.Buffer
	if exitCode, err := proxy.ProxyStream(context.Background(), peer1, meta, nil, &warmOut, nil); err != nil || exitCode != 0 {
		t.Fatalf("warm ProxyStream to peer1 failed: exitCode=%d err=%v", exitCode, err)
	}

	// 2. Inject active drain on peer1 (health -> NOT_SERVING, GracefulStop).
	draining.Store(true)
	hs1.Shutdown()
	srv1.GracefulStop()

	// 3. Subsequent nil-stdin stream targeting peer1 fails over cleanly to peer2.
	var out bytes.Buffer
	exitCode, err := proxy.ProxyStream(context.Background(), peer1, meta, nil, &out, nil)
	if err != nil {
		t.Fatalf("ProxyStream after peer1 drain failed: %v", err)
	}
	if exitCode != 0 || out.String() != "served-by-peer2" {
		t.Fatalf("got exitCode=%d out=%q, want 0/served-by-peer2", exitCode, out.String())
	}
}

type blockingStdinReader struct {
	enteredOnce sync.Once
	readEntered chan struct{}
	unblock     chan struct{}
	active      atomic.Int32
	maxActive   atomic.Int32
	calls       atomic.Int32
	wg          sync.WaitGroup
	// Intentionally non-atomic so go test -race catches any concurrent Read call.
	nonAtomicReads int
}

func (r *blockingStdinReader) Read(_ []byte) (int, error) {
	r.wg.Add(1)
	defer r.wg.Done()

	r.calls.Add(1)
	cur := r.active.Add(1)
	defer r.active.Add(-1)
	for {
		prev := r.maxActive.Load()
		if cur <= prev || r.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	r.nonAtomicReads++
	r.enteredOnce.Do(func() { close(r.readEntered) })
	<-r.unblock
	return 0, io.EOF
}

func TestWireProxy_WarmNotServingBlockingStdinNoRetry(t *testing.T) {
	var (
		notServing atomic.Bool
		peer1Calls atomic.Int32
		peer2Calls atomic.Int32
	)
	stdin := &blockingStdinReader{
		readEntered: make(chan struct{}),
		unblock:     make(chan struct{}),
	}
	var unblockOnce sync.Once
	unblockStdin := func() {
		unblockOnce.Do(func() { close(stdin.unblock) })
	}
	t.Cleanup(func() {
		unblockStdin()
		stdin.wg.Wait()
	})

	peer1, _, _ := startHealthTestNode(t, funcGitWireHandler(func(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error {
		if notServing.Load() {
			peer1Calls.Add(1)
			select {
			case <-stdin.readEntered:
			case <-ctx.Done():
				return ctx.Err()
			}
			return status.Error(codes.Unavailable, rpc.NotServingMessage)
		}
		return proxyEchoHandler{}.HandleGitWire(ctx, meta, stream)
	}), grpc_health_v1.HealthCheckResponse_SERVING)

	peer2, _, _ := startHealthTestNode(t, funcGitWireHandler(func(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error {
		peer2Calls.Add(1)
		return proxyEchoHandler{}.HandleGitWire(ctx, meta, stream)
	}), grpc_health_v1.HealthCheckResponse_SERVING)

	router := NewRendezvousRouter([]string{peer1, peer2})
	dialer, err := NewGRPCNodeDialerWithConfig(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		t.Fatalf("NewGRPCNodeDialerWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	proxy, err := NewWireProxy(dialer, WithPeerRanker(router), WithConnectRetryPolicy(2, time.Millisecond))
	if err != nil {
		t.Fatalf("NewWireProxy: %v", err)
	}

	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpReceivePack,
	}

	// 1. Warm up a healthy pooled connection to peer1 so readiness probe is skipped.
	var warmOut bytes.Buffer
	if exitCode, err := proxy.ProxyStream(context.Background(), peer1, meta, nil, &warmOut, nil); err != nil || exitCode != 0 {
		t.Fatalf("warm ProxyStream to peer1 failed: exitCode=%d err=%v", exitCode, err)
	}

	// 2. Peer1 begins rejecting streams with NOT_SERVING while pumpStdin is blocked in stdin.Read.
	notServing.Store(true)
	_, err = proxy.ProxyStream(context.Background(), peer1, meta, stdin, io.Discard, nil)
	unblockStdin()
	stdin.wg.Wait()

	if status.Code(err) != codes.Unavailable {
		t.Fatalf("status.Code(err) = %v (err=%v), want Unavailable", status.Code(err), err)
	}
	if got := peer1Calls.Load(); got != 1 {
		t.Fatalf("peer1Calls = %d, want 1", got)
	}
	if got := peer2Calls.Load(); got != 0 {
		t.Fatalf("peer2Calls = %d, want 0 (must not failover while stdin reader is active)", got)
	}
	if got := stdin.calls.Load(); got != 1 {
		t.Fatalf("stdin.Read calls = %d, want 1", got)
	}
	if got := stdin.maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent stdin.Read = %d, want 1", got)
	}
}

func TestRendezvousRouter_RankNodes(t *testing.T) {
	repo := tenant.RepoKey{TenantID: "acme", RepoID: "core"}
	r := NewRendezvousRouter([]string{"node-a:9090", "node-b:9090", "node-c:9090"})

	primary, err := r.SelectNode(repo)
	if err != nil {
		t.Fatalf("SelectNode: %v", err)
	}
	ranked, err := r.RankNodes(repo)
	if err != nil {
		t.Fatalf("RankNodes: %v", err)
	}
	if len(ranked) != 3 {
		t.Fatalf("len(ranked) = %d, want 3", len(ranked))
	}
	if ranked[0] != primary {
		t.Fatalf("ranked[0] = %q, want SelectNode primary %q", ranked[0], primary)
	}

	empty := NewRendezvousRouter(nil)
	if _, err := empty.RankNodes(repo); !errors.Is(err, ErrNoPeers) {
		t.Fatalf("empty RankNodes err = %v, want ErrNoPeers", err)
	}
}

type funcGitWireHandler func(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error

func (f funcGitWireHandler) HandleGitWire(ctx context.Context, meta rpc.RequestMeta, stream rpc.GitWireStream) error {
	return f(ctx, meta, stream)
}

type staticResponseStream struct {
	ctx    context.Context
	frames []*rpc.Frame
	idx    int
}

func (s *staticResponseStream) Context() context.Context { return s.ctx }
func (s *staticResponseStream) Send(*rpc.Frame) error    { return nil }
func (s *staticResponseStream) Recv() (*rpc.Frame, error) {
	if s.idx >= len(s.frames) {
		return nil, io.EOF
	}
	f := s.frames[s.idx]
	s.idx++
	return f, nil
}

type partialThenErrStream struct {
	ctx   context.Context
	first *rpc.Frame
	err   error
	sent  bool
}

func (s *partialThenErrStream) Context() context.Context { return s.ctx }
func (s *partialThenErrStream) Send(*rpc.Frame) error    { return nil }
func (s *partialThenErrStream) Recv() (*rpc.Frame, error) {
	if !s.sent {
		s.sent = true
		return s.first, nil
	}
	return nil, s.err
}
