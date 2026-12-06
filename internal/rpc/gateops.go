package rpc

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// GateOpsServiceName is the canonical gRPC service identifier for GateOps RPCs.
	GateOpsServiceName = "stravin.core.v1.GateOps"
	// GateOpsAtomicRefCASMethod is the full gRPC method path for AtomicRefCAS.
	GateOpsAtomicRefCASMethod = "/" + GateOpsServiceName + "/AtomicRefCAS"
)

// RefTransition represents a single atomic ref CAS update in GateOps.AtomicRefCAS.
type RefTransition struct {
	RefName string `json:"ref_name"`
	OldOID  string `json:"old_oid"`
	NewOID  string `json:"new_oid"`
}

// AtomicRefCASRequest requests atomically updating up to ddb.MaxAtomicPushRefs refs
// fenced by expected_epoch and evaluated by the ruleset hook chain.
type AtomicRefCASRequest struct {
	TenantID       string          `json:"tenant_id"`
	RepoID         string          `json:"repo_id"`
	ExpectedEpoch  uint64          `json:"expected_epoch"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Updates        []RefTransition `json:"updates"`
	MergeToken     string          `json:"merge_token,omitempty"`
}

// AtomicRefCASResponse returns the committed epoch and applied ref transitions.
type AtomicRefCASResponse struct {
	Committed bool            `json:"committed"`
	Epoch     uint64          `json:"epoch"`
	Updates   []RefTransition `json:"updates"`
}

// GateOpsHandler handles incoming GateOps RPCs on stravin-node.
type GateOpsHandler interface {
	AtomicRefCAS(ctx context.Context, req *AtomicRefCASRequest) (*AtomicRefCASResponse, error)
}

// GateOpsClient invokes GateOps RPCs on stravin-node.
type GateOpsClient interface {
	AtomicRefCAS(ctx context.Context, req *AtomicRefCASRequest, opts ...grpc.CallOption) (*AtomicRefCASResponse, error)
}

// RegisterGateOpsServer registers handler on s under GateOpsServiceName.
func RegisterGateOpsServer(s grpc.ServiceRegistrar, h GateOpsHandler) {
	s.RegisterService(&grpc.ServiceDesc{
		ServiceName: GateOpsServiceName,
		HandlerType: (*GateOpsHandler)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "AtomicRefCAS",
				Handler:    gateOpsAtomicRefCASHandler,
			},
		},
		Metadata: "stravin/core/v1/gateops.proto",
	}, h)
}

func gateOpsAtomicRefCASHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(AtomicRefCASRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	handler := func(ctx context.Context, req any) (any, error) {
		r := req.(*AtomicRefCASRequest)
		authedCtx, _, err := AuthorizeGitDataContext(ctx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GateOpsHandler).AtomicRefCAS(authedCtx, r)
	}
	if interceptor == nil {
		return handler(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GateOpsAtomicRefCASMethod,
	}
	return interceptor(ctx, in, info, handler)
}

// NewGateOpsClient wraps cc as a GateOpsClient using the stravin-gitdata JSON codec.
func NewGateOpsClient(cc grpc.ClientConnInterface) GateOpsClient {
	return &grpcGateOpsClient{cc: cc}
}

type grpcGateOpsClient struct {
	cc grpc.ClientConnInterface
}

func (c *grpcGateOpsClient) AtomicRefCAS(ctx context.Context, req *AtomicRefCASRequest, opts ...grpc.CallOption) (*AtomicRefCASResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: AtomicRefCAS request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(AtomicRefCASResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GateOpsAtomicRefCASMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}
