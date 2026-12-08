package edge

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"stravin.dev/core/internal/rpc"
)

func BenchmarkGRPCNodeDialer_Client_Warm(b *testing.B) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	b.Cleanup(func() { _ = lis.Close() })

	srv := grpc.NewServer()
	rpc.RegisterGitWireServer(srv, proxyEchoHandler{})
	go func() { _ = srv.Serve(lis) }()
	b.Cleanup(srv.Stop)

	dialer := NewGRPCNodeDialer()
	b.Cleanup(func() { _ = dialer.Close() })

	peer := lis.Addr().String()
	if _, err := dialer.Client(peer); err != nil {
		b.Fatalf("warm Client: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := dialer.Client(peer); err != nil {
			b.Fatalf("Client: %v", err)
		}
	}
}

func BenchmarkWireProxy_ProxyStream_Healthy(b *testing.B) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	b.Cleanup(func() { _ = lis.Close() })

	srvOpts, err := rpc.ServerOptions(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		b.Fatalf("ServerOptions: %v", err)
	}
	srv := grpc.NewServer(srvOpts...)
	rpc.RegisterGitWireServer(srv, proxyEchoHandler{})
	go func() { _ = srv.Serve(lis) }()
	b.Cleanup(srv.Stop)

	dialer, err := NewGRPCNodeDialerWithConfig(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		b.Fatalf("NewGRPCNodeDialerWithConfig: %v", err)
	}
	b.Cleanup(func() { _ = dialer.Close() })

	proxy, err := NewWireProxy(dialer)
	if err != nil {
		b.Fatalf("NewWireProxy: %v", err)
	}

	peer := lis.Addr().String()
	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	}
	ctx := context.Background()

	// Warm up the pooled connection before timing.
	var warmOut bytes.Buffer
	if _, err := proxy.ProxyStream(ctx, peer, meta, strings.NewReader("warm"), &warmOut, nil); err != nil {
		b.Fatalf("warm ProxyStream: %v", err)
	}

	var stdout bytes.Buffer
	var reader strings.Reader
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		stdout.Reset()
		reader.Reset("hello-git-wire")
		exitCode, err := proxy.ProxyStream(ctx, peer, meta, &reader, &stdout, nil)
		if err != nil || exitCode != 0 {
			b.Fatalf("ProxyStream: exitCode=%d err=%v", exitCode, err)
		}
	}
}

func BenchmarkWireProxy_ProxyStream_NilStdin_Healthy(b *testing.B) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	b.Cleanup(func() { _ = lis.Close() })

	srvOpts, err := rpc.ServerOptions(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		b.Fatalf("ServerOptions: %v", err)
	}
	srv := grpc.NewServer(srvOpts...)
	rpc.RegisterGitWireServer(srv, proxyEchoHandler{})
	go func() { _ = srv.Serve(lis) }()
	b.Cleanup(srv.Stop)

	dialer, err := NewGRPCNodeDialerWithConfig(rpc.TransportConfig{AllowInsecure: true})
	if err != nil {
		b.Fatalf("NewGRPCNodeDialerWithConfig: %v", err)
	}
	b.Cleanup(func() { _ = dialer.Close() })

	proxy, err := NewWireProxy(dialer)
	if err != nil {
		b.Fatalf("NewWireProxy: %v", err)
	}

	peer := lis.Addr().String()
	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	}
	ctx := context.Background()

	if _, err := proxy.ProxyStream(ctx, peer, meta, nil, io.Discard, nil); err != nil {
		b.Fatalf("warm ProxyStream: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		exitCode, err := proxy.ProxyStream(ctx, peer, meta, nil, io.Discard, nil)
		if err != nil || exitCode != 0 {
			b.Fatalf("ProxyStream: exitCode=%d err=%v", exitCode, err)
		}
	}
}
