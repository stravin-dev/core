package rpc_test

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/tenant"
)

type fakeGateOpsHandler struct {
	gotRepoKey tenant.RepoKey
	gotActorID string
	gotReq     *rpc.AtomicRefCASRequest
}

func (h *fakeGateOpsHandler) AtomicRefCAS(ctx context.Context, req *rpc.AtomicRefCASRequest) (*rpc.AtomicRefCASResponse, error) {
	rk, err := tenant.RequireRepoKey(ctx)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	h.gotRepoKey = rk
	h.gotActorID = rpc.ActorIDFromContext(ctx)
	h.gotReq = req
	return &rpc.AtomicRefCASResponse{
		Committed: true,
		Epoch:     req.ExpectedEpoch,
		Updates:   req.Updates,
	}, nil
}

func TestGateOpsRPC_RoundTripAndTenantIsolation(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	handler := &fakeGateOpsHandler{}
	rpc.RegisterGateOpsServer(srv, handler)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cc, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	t.Cleanup(func() { _ = cc.Close() })

	client := rpc.NewGateOpsClient(cc)
	ctx := metadata.AppendToOutgoingContext(context.Background(), rpc.HeaderActorID, "svc:stravin-gate")
	resp, err := client.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID:      "acme",
		RepoID:        "core",
		ExpectedEpoch: 7,
		Updates: []rpc.RefTransition{{
			RefName: "refs/heads/main",
			OldOID:  "1111111111111111111111111111111111111111",
			NewOID:  "2222222222222222222222222222222222222222",
		}},
	})
	if err != nil {
		t.Fatalf("AtomicRefCAS: %v", err)
	}
	if !resp.Committed || resp.Epoch != 7 || len(resp.Updates) != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if handler.gotActorID != "svc:stravin-gate" {
		t.Fatalf("gotActorID = %q, want svc:stravin-gate", handler.gotActorID)
	}

	// Mismatched tenant metadata must be rejected with PermissionDenied.
	badCtx := metadata.NewOutgoingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, "other",
		rpc.HeaderRepoID, "core",
	))
	if _, err := client.AtomicRefCAS(badCtx, &rpc.AtomicRefCASRequest{
		TenantID: "acme",
		RepoID:   "core",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("mismatched tenant code = %v, want PermissionDenied", status.Code(err))
	}
}
