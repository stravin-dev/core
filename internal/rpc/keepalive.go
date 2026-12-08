package rpc

import (
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

const (
	// DefaultKeepaliveClientTime is the idle interval before a client sends an HTTP/2
	// keepalive PING. Conservative (30s) to detect half-open TCP failures without
	// causing ping storms under high concurrency.
	DefaultKeepaliveClientTime = 30 * time.Second
	// DefaultKeepaliveClientTimeout is the duration a client waits for a PING ACK
	// before closing a dead/half-open connection.
	DefaultKeepaliveClientTimeout = 10 * time.Second

	// DefaultKeepaliveServerTime is the idle interval before the server pings a client.
	DefaultKeepaliveServerTime = 60 * time.Second
	// DefaultKeepaliveServerTimeout is the duration the server waits for a PING ACK.
	DefaultKeepaliveServerTimeout = 20 * time.Second

	// DefaultKeepaliveEnforcementMinTime is the minimum interval the server permits
	// between client keepalive PINGs. Set to half of DefaultKeepaliveClientTime (2x
	// headroom) so timer jitter under load never triggers ENHANCE_YOUR_CALM (GOAWAY).
	DefaultKeepaliveEnforcementMinTime = 15 * time.Second

	// NotServingMessage is the canonical gRPC Unavailable detail returned when a
	// stravin-node is not ready or actively draining.
	NotServingMessage = "NOT_SERVING: node is draining"
)

// ErrNotServing indicates a target stravin-node reported NOT_SERVING or is draining.
var ErrNotServing = errors.New("rpc: peer NOT_SERVING")

// DefaultClientKeepaliveParams returns conservative gRPC client keepalive parameters
// for persistent edge-to-node connection pools.
func DefaultClientKeepaliveParams() keepalive.ClientParameters {
	return keepalive.ClientParameters{
		Time:                DefaultKeepaliveClientTime,
		Timeout:             DefaultKeepaliveClientTimeout,
		PermitWithoutStream: true,
	}
}

// DefaultServerKeepaliveParams returns conservative gRPC server keepalive parameters
// for stravin-node. MaxConnectionIdle and MaxConnectionAge stay zero (infinity) so
// long-lived Git pack transfers and warm edge pools are never artificially churned.
func DefaultServerKeepaliveParams() keepalive.ServerParameters {
	return keepalive.ServerParameters{
		Time:    DefaultKeepaliveServerTime,
		Timeout: DefaultKeepaliveServerTimeout,
	}
}

// DefaultKeepaliveEnforcementPolicy returns the server keepalive enforcement policy
// paired with DefaultClientKeepaliveParams to prevent ENHANCE_YOUR_CALM GOAWAYs.
func DefaultKeepaliveEnforcementPolicy() keepalive.EnforcementPolicy {
	return keepalive.EnforcementPolicy{
		MinTime:             DefaultKeepaliveEnforcementMinTime,
		PermitWithoutStream: true,
	}
}

// ClientKeepaliveDialOption returns the grpc.DialOption applying DefaultClientKeepaliveParams.
func ClientKeepaliveDialOption() grpc.DialOption {
	return grpc.WithKeepaliveParams(DefaultClientKeepaliveParams())
}

// ServerKeepaliveOptions returns the grpc.ServerOption slice applying
// DefaultServerKeepaliveParams and DefaultKeepaliveEnforcementPolicy.
func ServerKeepaliveOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.KeepaliveParams(DefaultServerKeepaliveParams()),
		grpc.KeepaliveEnforcementPolicy(DefaultKeepaliveEnforcementPolicy()),
	}
}

// ValidateKeepaliveParams verifies that client keepalive settings are compatible with
// the server enforcement policy and will not trigger ENHANCE_YOUR_CALM (GOAWAY).
func ValidateKeepaliveParams(client keepalive.ClientParameters, policy keepalive.EnforcementPolicy) error {
	if client.Time <= 0 {
		return errors.New("rpc: client keepalive Time must be positive")
	}
	if client.Timeout <= 0 {
		return errors.New("rpc: client keepalive Timeout must be positive")
	}
	if policy.MinTime < 0 {
		return errors.New("rpc: server keepalive enforcement MinTime must be non-negative")
	}
	if client.Time < policy.MinTime {
		return fmt.Errorf("rpc: client keepalive Time (%v) < server EnforcementPolicy.MinTime (%v)", client.Time, policy.MinTime)
	}
	if client.PermitWithoutStream && !policy.PermitWithoutStream {
		return errors.New("rpc: client PermitWithoutStream=true requires server EnforcementPolicy.PermitWithoutStream=true")
	}
	return nil
}
