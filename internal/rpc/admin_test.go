package rpc

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type stubAdminHandler struct {
	policyCalls int
	wasmCalls   int
}

func (s *stubAdminHandler) ConfigureRulesetPolicy(_ context.Context, req *ConfigureRulesetPolicyRequest) (*ConfigureRulesetPolicyResponse, error) {
	s.policyCalls++
	return &ConfigureRulesetPolicyResponse{
		TenantID:     req.TenantID,
		ScopeType:    req.ScopeType,
		ScopeID:      req.ScopeID,
		BundleSHA256: "abc",
		FailMode:     "closed",
	}, nil
}

func (s *stubAdminHandler) ConfigureWasmHook(_ context.Context, req *ConfigureWasmHookRequest) (*ConfigureWasmHookResponse, error) {
	s.wasmCalls++
	return &ConfigureWasmHookResponse{
		TenantID: req.TenantID,
		RepoID:   req.RepoID,
		HookID:   req.HookID,
	}, nil
}

func TestAdminServer_FailClosedWhenTokenEmpty(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := grpc.NewServer()
	RegisterAdminServer(srv, &stubAdminHandler{}, "")
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := NewAdminClient(conn, "anything")
	if _, err := client.ConfigureRulesetPolicy(context.Background(), &ConfigureRulesetPolicyRequest{
		TenantID: "acme", ScopeType: "repo", ScopeID: "core",
	}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated when adminToken is empty, got %v", err)
	}
}
