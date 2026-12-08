package rpc_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
)

func TestKeepaliveDefaultsAreConservativeAndCompatible(t *testing.T) {
	cp := rpc.DefaultClientKeepaliveParams()
	sp := rpc.DefaultServerKeepaliveParams()
	ep := rpc.DefaultKeepaliveEnforcementPolicy()

	if err := rpc.ValidateKeepaliveParams(cp, ep); err != nil {
		t.Fatalf("ValidateKeepaliveParams(defaults): %v", err)
	}
	if cp.Time < 2*ep.MinTime {
		t.Fatalf("client Time (%v) should have >=2x headroom over enforcement MinTime (%v)", cp.Time, ep.MinTime)
	}
	if !cp.PermitWithoutStream || !ep.PermitWithoutStream {
		t.Fatalf("PermitWithoutStream must be true on both client (%v) and server policy (%v)", cp.PermitWithoutStream, ep.PermitWithoutStream)
	}
	if sp.MaxConnectionIdle != 0 || sp.MaxConnectionAge != 0 {
		t.Fatalf("server MaxConnectionIdle (%v) and MaxConnectionAge (%v) must be 0 to avoid pool churn", sp.MaxConnectionIdle, sp.MaxConnectionAge)
	}
}

func TestValidateKeepaliveParams_RejectsIncompatibleConfig(t *testing.T) {
	cases := []struct {
		name   string
		client keepalive.ClientParameters
		policy keepalive.EnforcementPolicy
	}{
		{
			name:   "zero client time",
			client: keepalive.ClientParameters{Time: 0, Timeout: time.Second},
			policy: rpc.DefaultKeepaliveEnforcementPolicy(),
		},
		{
			name:   "zero client timeout",
			client: keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 0},
			policy: rpc.DefaultKeepaliveEnforcementPolicy(),
		},
		{
			name:   "negative enforcement min time",
			client: rpc.DefaultClientKeepaliveParams(),
			policy: keepalive.EnforcementPolicy{MinTime: -time.Second, PermitWithoutStream: true},
		},
		{
			name:   "client faster than server enforcement",
			client: keepalive.ClientParameters{Time: 5 * time.Second, Timeout: time.Second, PermitWithoutStream: true},
			policy: keepalive.EnforcementPolicy{MinTime: 15 * time.Second, PermitWithoutStream: true},
		},
		{
			name:   "client permits without stream but server forbids",
			client: keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true},
			policy: keepalive.EnforcementPolicy{MinTime: 15 * time.Second, PermitWithoutStream: false},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := rpc.ValidateKeepaliveParams(tc.client, tc.policy); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

type statelessEchoHandler struct{}

func (statelessEchoHandler) HandleGitWire(_ context.Context, _ rpc.RequestMeta, stream rpc.GitWireStream) error {
	for {
		f, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if len(f.Data) > 0 {
			if err := stream.Send(&rpc.Frame{Data: f.Data}); err != nil {
				return err
			}
		}
		if f.EOF {
			return stream.Send(&rpc.Frame{EOF: true})
		}
	}
}

func TestKeepalive_HighConcurrencyNoEnhanceYourCalm(t *testing.T) {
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
	rpc.RegisterGitWireServer(srv, statelessEchoHandler{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cliOpts, err := rpc.ClientDialOptions(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		t.Fatalf("ClientDialOptions: %v", err)
	}
	cc, err := grpc.NewClient(lis.Addr().String(), cliOpts...)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	client := rpc.NewGRPCGitWireClient(cc)
	const workers = 32
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := roundTripEcho(context.Background(), client)
			if err != nil {
				errCh <- err
				return
			}
			if got != "ping" {
				errCh <- status.Errorf(codes.Internal, "unexpected echo %q", got)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent stream failed: %v", err)
	}
}

type blockingStreamHandler struct {
	started chan struct{}
	release chan struct{}
}

func (h *blockingStreamHandler) HandleGitWire(ctx context.Context, _ rpc.RequestMeta, stream rpc.GitWireStream) error {
	if _, err := stream.Recv(); err != nil && err != io.EOF {
		return err
	}
	select {
	case <-h.started:
	default:
		close(h.started)
	}
	select {
	case <-h.release:
		return stream.Send(&rpc.Frame{EOF: true})
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestKeepalive_DetectsBlackholedHalfOpenTCP(t *testing.T) {
	backendLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen backend: %v", err)
	}
	t.Cleanup(func() { _ = backendLis.Close() })

	handler := &blockingStreamHandler{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	t.Cleanup(func() { close(handler.release) })

	srv := grpc.NewServer(
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Millisecond,
			PermitWithoutStream: true,
		}),
	)
	rpc.RegisterGitWireServer(srv, handler)
	go func() { _ = srv.Serve(backendLis) }()
	t.Cleanup(srv.Stop)

	// TCP blackhole proxy: forwards bytes until blackholed=true, then drops all traffic
	// without closing TCP sockets (simulating a half-open / Toxiproxy blackhole failure).
	proxyLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = proxyLis.Close() })

	var blackholed atomic.Bool
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })

	go func() {
		for {
			c, acceptErr := proxyLis.Accept()
			if acceptErr != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer func() { _ = clientConn.Close() }()
				backendConn, dialErr := net.Dial("tcp", backendLis.Addr().String())
				if dialErr != nil {
					return
				}
				defer func() { _ = backendConn.Close() }()

				copyDrop := func(dst, src net.Conn) {
					buf := make([]byte, 32*1024)
					for {
						n, rErr := src.Read(buf)
						if n > 0 && !blackholed.Load() {
							if _, wErr := dst.Write(buf[:n]); wErr != nil {
								return
							}
						}
						if rErr != nil {
							return
						}
					}
				}
				go copyDrop(backendConn, clientConn)
				go copyDrop(clientConn, backendConn)
				<-done
			}(c)
		}
	}()

	// grpc-go enforces a 10s floor on client keepalive Time; use 10s Time with a short
	// 200ms Timeout so the blackhole is detected right after the first keepalive PING.
	cc, err := grpc.NewClient(
		proxyLis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                10 * time.Second,
			Timeout:             200 * time.Millisecond,
			PermitWithoutStream: true,
		}),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	client := rpc.NewGRPCGitWireClient(cc)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	stream, err := client.OpenStream(ctx, rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if err := stream.Send(&rpc.Frame{Data: []byte("hello"), EOF: true}); err != nil {
		t.Fatalf("Send: %v", err)
	}

	select {
	case <-handler.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server handler to start")
	}

	// Engage TCP blackhole: server never replies and TCP socket stays half-open.
	blackholed.Store(true)

	_, recvErr := stream.Recv()
	if recvErr == nil {
		t.Fatal("expected keepalive error on blackholed TCP stream, got nil")
	}
	if status.Code(recvErr) != codes.Unavailable {
		t.Fatalf("status.Code(recvErr) = %v (err=%v), want Unavailable", status.Code(recvErr), recvErr)
	}
}
