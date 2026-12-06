package rpc

import (
	"context"
	"crypto/subtle"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// AdminServiceName is the canonical gRPC service identifier for authenticated Core Admin RPCs.
	AdminServiceName = "stravin.core.v1.AdminService"
	// AdminConfigureRulesetPolicyMethod is the full gRPC method path for ConfigureRulesetPolicy.
	AdminConfigureRulesetPolicyMethod = "/" + AdminServiceName + "/ConfigureRulesetPolicy"
	// AdminConfigureWasmHookMethod is the full gRPC method path for ConfigureWasmHook.
	AdminConfigureWasmHookMethod = "/" + AdminServiceName + "/ConfigureWasmHook"
)

// ConfigureRulesetPolicyRequest publishes a signed, data-only PolicyData envelope
// for a repo or org scope via gRPC AdminService (ADR-0007 §5.5).
type ConfigureRulesetPolicyRequest struct {
	TenantID       string `json:"tenant_id"`
	ScopeType      string `json:"scope_type"`
	ScopeID        string `json:"scope_id"`
	FailMode       string `json:"fail_mode,omitempty"`
	PolicyEnvelope []byte `json:"policy_envelope"`
}

// ConfigureRulesetPolicyResponse returns the persisted PolicyData bundle digest and S3 key.
type ConfigureRulesetPolicyResponse struct {
	TenantID     string `json:"tenant_id"`
	ScopeType    string `json:"scope_type"`
	ScopeID      string `json:"scope_id"`
	BundleSHA256 string `json:"bundle_sha256"`
	S3Key        string `json:"s3_key"`
	FailMode     string `json:"fail_mode"`
}

// ConfigureWasmHookRequest uploads and binds a custom tenant Tier 1 Wasm hook.
type ConfigureWasmHookRequest struct {
	TenantID      string `json:"tenant_id"`
	RepoID        string `json:"repo_id"`
	HookID        string `json:"hook_id"`
	WasmBytes     []byte `json:"wasm_bytes"`
	RefGlob       string `json:"ref_glob,omitempty"`
	TimeoutMS     int    `json:"timeout_ms,omitempty"`
	MemoryLimitMB int    `json:"memory_limit_mb,omitempty"`
	FailMode      string `json:"fail_mode,omitempty"`
	Append        bool   `json:"append,omitempty"`
}

// ConfigureWasmHookResponse summarizes a persisted Tier 1 Wasm hook.
type ConfigureWasmHookResponse struct {
	TenantID   string `json:"tenant_id"`
	RepoID     string `json:"repo_id"`
	HookID     string `json:"hook_id"`
	WasmSHA256 string `json:"wasm_sha256"`
	S3Key      string `json:"s3_key"`
	RefGlob    string `json:"ref_glob"`
	FailMode   string `json:"fail_mode"`
}

// AdminHandler handles authenticated Core Admin RPCs.
type AdminHandler interface {
	ConfigureRulesetPolicy(ctx context.Context, req *ConfigureRulesetPolicyRequest) (*ConfigureRulesetPolicyResponse, error)
	ConfigureWasmHook(ctx context.Context, req *ConfigureWasmHookRequest) (*ConfigureWasmHookResponse, error)
}

// AdminClient invokes authenticated Core Admin RPCs.
type AdminClient interface {
	ConfigureRulesetPolicy(ctx context.Context, req *ConfigureRulesetPolicyRequest, opts ...grpc.CallOption) (*ConfigureRulesetPolicyResponse, error)
	ConfigureWasmHook(ctx context.Context, req *ConfigureWasmHookRequest, opts ...grpc.CallOption) (*ConfigureWasmHookResponse, error)
}

type authedAdminServer struct {
	handler    AdminHandler
	adminToken string
}

func (a *authedAdminServer) ConfigureRulesetPolicy(ctx context.Context, req *ConfigureRulesetPolicyRequest) (*ConfigureRulesetPolicyResponse, error) {
	if err := a.checkAuth(ctx); err != nil {
		return nil, err
	}
	return a.handler.ConfigureRulesetPolicy(ctx, req)
}

func (a *authedAdminServer) ConfigureWasmHook(ctx context.Context, req *ConfigureWasmHookRequest) (*ConfigureWasmHookResponse, error) {
	if err := a.checkAuth(ctx); err != nil {
		return nil, err
	}
	return a.handler.ConfigureWasmHook(ctx, req)
}

// RegisterAdminServer registers h on s under AdminServiceName, requiring Bearer
// adminToken authentication in gRPC authorization metadata (fail closed if empty).
func RegisterAdminServer(s grpc.ServiceRegistrar, h AdminHandler, adminToken string) {
	wrapped := &authedAdminServer{
		handler:    h,
		adminToken: strings.TrimSpace(adminToken),
	}
	s.RegisterService(&grpc.ServiceDesc{
		ServiceName: AdminServiceName,
		HandlerType: (*AdminHandler)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "ConfigureRulesetPolicy",
				Handler:    adminConfigureRulesetPolicyHandler,
			},
			{
				MethodName: "ConfigureWasmHook",
				Handler:    adminConfigureWasmHookHandler,
			},
		},
		Metadata: "stravin/core/v1/admin.proto",
	}, wrapped)
}

func (a *authedAdminServer) checkAuth(ctx context.Context) error {
	if a.adminToken == "" {
		return status.Error(codes.Unauthenticated, "rpc: admin token not configured")
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "rpc: missing authorization metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return status.Error(codes.Unauthenticated, "rpc: missing authorization metadata")
	}
	scheme, token, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return status.Error(codes.Unauthenticated, "rpc: invalid bearer authorization header")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(a.adminToken)) != 1 {
		return status.Error(codes.Unauthenticated, "rpc: invalid admin token")
	}
	return nil
}

func adminConfigureRulesetPolicyHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ConfigureRulesetPolicyRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	handler := func(ctx context.Context, req any) (any, error) {
		return srv.(AdminHandler).ConfigureRulesetPolicy(ctx, req.(*ConfigureRulesetPolicyRequest))
	}
	if interceptor == nil {
		return handler(ctx, in)
	}
	return interceptor(ctx, in, &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: AdminConfigureRulesetPolicyMethod,
	}, handler)
}

func adminConfigureWasmHookHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ConfigureWasmHookRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	handler := func(ctx context.Context, req any) (any, error) {
		return srv.(AdminHandler).ConfigureWasmHook(ctx, req.(*ConfigureWasmHookRequest))
	}
	if interceptor == nil {
		return handler(ctx, in)
	}
	return interceptor(ctx, in, &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: AdminConfigureWasmHookMethod,
	}, handler)
}

// NewAdminClient wraps cc as an authenticated AdminClient using the stravin-gitdata JSON codec.
func NewAdminClient(cc grpc.ClientConnInterface, bearerToken string) AdminClient {
	return &grpcAdminClient{
		cc:          cc,
		bearerToken: strings.TrimSpace(bearerToken),
	}
}

type grpcAdminClient struct {
	cc          grpc.ClientConnInterface
	bearerToken string
}

func (c *grpcAdminClient) withAuth(ctx context.Context) context.Context {
	if c.bearerToken == "" {
		return ctx
	}
	var md metadata.MD
	if existing, ok := metadata.FromOutgoingContext(ctx); ok {
		md = existing.Copy()
	} else {
		md = metadata.New(nil)
	}
	md.Set("authorization", "Bearer "+c.bearerToken)
	return metadata.NewOutgoingContext(ctx, md)
}

func (c *grpcAdminClient) ConfigureRulesetPolicy(ctx context.Context, req *ConfigureRulesetPolicyRequest, opts ...grpc.CallOption) (*ConfigureRulesetPolicyResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: ConfigureRulesetPolicy request is nil")
	}
	out := new(ConfigureRulesetPolicyResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(c.withAuth(ctx), AdminConfigureRulesetPolicyMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcAdminClient) ConfigureWasmHook(ctx context.Context, req *ConfigureWasmHookRequest, opts ...grpc.CallOption) (*ConfigureWasmHookResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: ConfigureWasmHook request is nil")
	}
	out := new(ConfigureWasmHookResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(c.withAuth(ctx), AdminConfigureWasmHookMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}
