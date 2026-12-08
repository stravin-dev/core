package node

import (
	"context"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/health"
	"stravin.dev/core/internal/rpc"
)

func TestServer_HandleGitWire_RejectsWhenNotReadyOrDraining(t *testing.T) {
	probes := health.New("stravin-node")
	srv := &Server{probes: probes}
	meta := rpc.RequestMeta{
		TenantID:  "acme",
		RepoID:    "core",
		Operation: rpc.OpUploadPack,
	}

	// Not started / not ready -> NOT_SERVING.
	err := srv.HandleGitWire(context.Background(), meta, nil)
	if status.Code(err) != codes.Unavailable || status.Convert(err).Message() != rpc.NotServingMessage {
		t.Fatalf("not ready err = %v, want Unavailable %q", err, rpc.NotServingMessage)
	}

	// Ready then draining -> NOT_SERVING.
	probes.MarkReady()
	probes.SetDraining()
	err = srv.HandleGitWire(context.Background(), meta, nil)
	if status.Code(err) != codes.Unavailable || status.Convert(err).Message() != rpc.NotServingMessage {
		t.Fatalf("draining err = %v, want Unavailable %q", err, rpc.NotServingMessage)
	}
}
