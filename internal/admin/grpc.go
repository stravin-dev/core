package admin

import (
	"context"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
)

// GRPCServer adapts *Service to rpc.AdminHandler.
type GRPCServer struct {
	svc *Service
}

var _ rpc.AdminHandler = (*GRPCServer)(nil)

// NewGRPCServer constructs an rpc.AdminHandler backed by svc.
func NewGRPCServer(svc *Service) (*GRPCServer, error) {
	if svc == nil {
		return nil, errors.New("admin: service is required")
	}
	return &GRPCServer{svc: svc}, nil
}

// ConfigureRulesetPolicy handles stravin.core.v1.AdminService/ConfigureRulesetPolicy.
func (g *GRPCServer) ConfigureRulesetPolicy(ctx context.Context, req *rpc.ConfigureRulesetPolicyRequest) (*rpc.ConfigureRulesetPolicyResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "admin: request is nil")
	}
	res, err := g.svc.ConfigureRulesetPolicy(ctx, ConfigureRulesetPolicyInput{
		TenantID:       req.TenantID,
		ScopeType:      req.ScopeType,
		ScopeID:        req.ScopeID,
		FailMode:       ddb.FailMode(req.FailMode),
		PolicyEnvelope: req.PolicyEnvelope,
	})
	if err != nil {
		return nil, mapAdminGRPCError(err)
	}
	return &rpc.ConfigureRulesetPolicyResponse{
		TenantID:     res.TenantID,
		ScopeType:    res.ScopeType,
		ScopeID:      res.ScopeID,
		BundleSHA256: res.BundleSHA256,
		S3Key:        res.S3Key,
		FailMode:     res.FailMode,
	}, nil
}

// ConfigureWasmHook handles stravin.core.v1.AdminService/ConfigureWasmHook.
func (g *GRPCServer) ConfigureWasmHook(ctx context.Context, req *rpc.ConfigureWasmHookRequest) (*rpc.ConfigureWasmHookResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "admin: request is nil")
	}
	res, err := g.svc.ConfigureWasmHook(ctx, ConfigureWasmHookInput{
		TenantID:      req.TenantID,
		RepoID:        req.RepoID,
		HookID:        req.HookID,
		WasmBytes:     req.WasmBytes,
		RefGlob:       req.RefGlob,
		TimeoutMS:     req.TimeoutMS,
		MemoryLimitMB: req.MemoryLimitMB,
		FailMode:      ddb.FailMode(req.FailMode),
		Append:        req.Append,
	})
	if err != nil {
		return nil, mapAdminGRPCError(err)
	}
	return &rpc.ConfigureWasmHookResponse{
		TenantID:   res.TenantID,
		RepoID:     res.RepoID,
		HookID:     res.HookID,
		WasmSHA256: res.WasmSHA256,
		S3Key:      res.S3Key,
		RefGlob:    res.RefGlob,
		FailMode:   res.FailMode,
	}, nil
}

func mapAdminGRPCError(err error) error {
	switch {
	case errors.Is(err, ruleset.ErrInvalidPolicy),
		errors.Is(err, ruleset.ErrInvalidEnvelope),
		errors.Is(err, ruleset.ErrInvalidSignature),
		errors.Is(err, ruleset.ErrUnsupportedAlgorithm),
		errors.Is(err, ruleset.ErrUnknownKeyID),
		errors.Is(err, ruleset.ErrScopeMismatch),
		errors.Is(err, ruleset.ErrDigestMismatch),
		errors.Is(err, ddb.ErrInvalidInput):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}
