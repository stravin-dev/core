package edge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/telemetry"
)

const (
	wireChunkSize = 256 * 1024

	defaultReadinessCheckTimeout = 2 * time.Second
	defaultMaxConnectRetries     = 2
	defaultRetryBaseBackoff      = 25 * time.Millisecond
	defaultRetryMaxBackoff       = 200 * time.Millisecond
)

// ErrDialerClosed is returned when acquiring a client from a closed GRPCNodeDialer.
var ErrDialerClosed = errors.New("edge: node dialer closed")

// NodeDialer returns an rpc.GitWireClient for a target stravin-node peer address.
type NodeDialer interface {
	Client(peer string) (rpc.GitWireClient, error)
}

// pooledConn wraps a single *grpc.ClientConn with single-owner teardown and a
// one-time readiness latch so warm healthy calls add zero extra RPCs or allocs.
type pooledConn struct {
	peer      string
	cc        *grpc.ClientConn
	client    rpc.GitWireClient
	ready     atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func (c *pooledConn) close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.cc.Close()
	})
	return c.closeErr
}

// GRPCNodeDialer manages pooled gRPC connections to stravin-node peers with
// conservative HTTP/2 keepalives and single-owner connection teardown.
type GRPCNodeDialer struct {
	mu               sync.RWMutex
	closed           bool
	conns            map[string]*pooledConn
	dialOpts         []grpc.DialOption
	readinessTimeout time.Duration
}

// NewGRPCNodeDialer creates a GRPCNodeDialer. Conservative keepalive parameters are
// enabled by default and can be overridden by passing grpc.WithKeepaliveParams in opts.
// If no options are provided, insecure credentials are used for local/internal cluster traffic.
func NewGRPCNodeDialer(opts ...grpc.DialOption) *GRPCNodeDialer {
	base := make([]grpc.DialOption, 0, len(opts)+2)
	base = append(base, rpc.ClientKeepaliveDialOption())
	if len(opts) == 0 {
		base = append(base, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		base = append(base, opts...)
	}
	return &GRPCNodeDialer{
		conns:            make(map[string]*pooledConn),
		dialOpts:         base,
		readinessTimeout: defaultReadinessCheckTimeout,
	}
}

// NewGRPCNodeDialerWithConfig creates a GRPCNodeDialer configured with internal gRPC
// authentication, keepalives, and TLS/mTLS options from cfg. It fails closed when cfg is incomplete.
func NewGRPCNodeDialerWithConfig(cfg rpc.TransportConfig, extraOpts ...grpc.DialOption) (*GRPCNodeDialer, error) {
	opts, err := rpc.ClientDialOptions(cfg)
	if err != nil {
		return nil, fmt.Errorf("edge: grpc client transport config: %w", err)
	}
	opts = append(opts, extraOpts...)
	return NewGRPCNodeDialer(opts...), nil
}

// Client returns a cached rpc.GitWireClient for peer, dialing lazily if needed.
func (d *GRPCNodeDialer) Client(peer string) (rpc.GitWireClient, error) {
	pc, err := d.acquire(peer)
	if err != nil {
		return nil, err
	}
	return pc.client, nil
}

func (d *GRPCNodeDialer) acquire(peer string) (*pooledConn, error) {
	if peer == "" {
		return nil, ErrNoPeers
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return nil, ErrDialerClosed
	}
	pc, ok := d.conns[peer]
	d.mu.RUnlock()
	if ok && pc.cc.GetState() != connectivity.Shutdown {
		return pc, nil
	}

	var stale *pooledConn
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, ErrDialerClosed
	}
	if existing, exists := d.conns[peer]; exists {
		if existing.cc.GetState() != connectivity.Shutdown {
			d.mu.Unlock()
			return existing, nil
		}
		stale = existing
		delete(d.conns, peer)
	}
	cc, err := grpc.NewClient(peer, d.dialOpts...)
	if err != nil {
		d.mu.Unlock()
		if stale != nil {
			_ = stale.close()
		}
		return nil, fmt.Errorf("edge: dial peer %q: %w", peer, err)
	}
	pc = &pooledConn{
		peer:   peer,
		cc:     cc,
		client: rpc.NewGRPCGitWireClient(cc),
	}
	d.conns[peer] = pc
	d.mu.Unlock()

	if stale != nil {
		_ = stale.close()
	}
	return pc, nil
}

// Evict removes peer from the pool and closes its underlying connection via single-owner teardown.
func (d *GRPCNodeDialer) Evict(peer string) error {
	d.mu.Lock()
	pc, ok := d.conns[peer]
	if ok {
		delete(d.conns, peer)
	}
	d.mu.Unlock()
	if !ok {
		return nil
	}
	return pc.close()
}

// evictConn removes target from the pool only if it is still the active entry for peer,
// preventing concurrent callers from evicting a fresh replacement connection.
func (d *GRPCNodeDialer) evictConn(peer string, target *pooledConn) {
	if target == nil {
		return
	}
	var removed *pooledConn
	d.mu.Lock()
	if cur, ok := d.conns[peer]; ok && cur == target {
		delete(d.conns, peer)
		removed = cur
	}
	d.mu.Unlock()
	if removed != nil {
		_ = removed.close()
	}
}

// checkPeerReady performs a one-time gRPC health readiness probe on a cold/newly-dialed
// pooled connection. Once marked ready, subsequent calls return immediately after a single
// atomic load, adding zero latency and zero allocations on warm healthy paths.
func (d *GRPCNodeDialer) checkPeerReady(ctx context.Context, pc *pooledConn) error {
	if pc.ready.Load() {
		return nil
	}
	timeout := d.readinessTimeout
	if timeout <= 0 {
		timeout = defaultReadinessCheckTimeout
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resp, err := grpc_health_v1.NewHealthClient(pc.cc).Check(checkCtx, &grpc_health_v1.HealthCheckRequest{
		Service: rpc.ServiceName,
	})
	if err != nil {
		if status.Code(err) == codes.Unimplemented {
			// Peer does not expose grpc.health.v1 (e.g. minimal unit-test servers).
			pc.ready.Store(true)
			return nil
		}
		if isNotServingOrDraining(err) {
			d.evictConn(pc.peer, pc)
		}
		return err
	}
	if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		d.evictConn(pc.peer, pc)
		return fmt.Errorf("%w: peer %s reported %s", rpc.ErrNotServing, pc.peer, resp.GetStatus())
	}
	pc.ready.Store(true)
	return nil
}

// Close marks the dialer closed and tears down all pooled gRPC connections exactly once.
func (d *GRPCNodeDialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	conns := d.conns
	d.conns = nil
	d.mu.Unlock()

	var errs []error
	for _, pc := range conns {
		if err := pc.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WireProxyOption configures optional WireProxy behavior such as peer failover or retry bounds.
type WireProxyOption func(*WireProxy)

// WithPeerRanker enables deterministic peer failover when a primary stravin-node
// reports NOT_SERVING or is actively draining before stream payload bytes are committed.
func WithPeerRanker(ranker PeerRanker) WireProxyOption {
	return func(p *WireProxy) {
		p.ranker = ranker
	}
}

// WithConnectRetryPolicy overrides the bounded connect-time retry count and base backoff
// used for pre-commit NOT_SERVING / draining retries.
func WithConnectRetryPolicy(maxRetries int, baseBackoff time.Duration) WireProxyOption {
	return func(p *WireProxy) {
		if maxRetries < 0 {
			maxRetries = 0
		}
		p.maxConnectRetries = maxRetries
		if baseBackoff >= 0 {
			p.retryBaseBackoff = baseBackoff
		}
	}
}

// WireProxy is the GoF Proxy that tunnels bidirectional Git wire streams to stravin-node
// over the frozen internal/rpc contract while propagating W3C traceparent and TenantID.
type WireProxy struct {
	dialer            NodeDialer
	ranker            PeerRanker
	maxConnectRetries int
	retryBaseBackoff  time.Duration
}

// NewWireProxy constructs a WireProxy backed by dialer.
func NewWireProxy(dialer NodeDialer, opts ...WireProxyOption) (*WireProxy, error) {
	if dialer == nil {
		return nil, errors.New("edge: node dialer is required")
	}
	p := &WireProxy{
		dialer:            dialer,
		maxConnectRetries: defaultMaxConnectRetries,
		retryBaseBackoff:  defaultRetryBaseBackoff,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p, nil
}

// ProxyStream opens a bidirectional GitWire stream to peer, streams stdin -> node and
// node -> stdout/stderr concurrently without unbounded buffering, and returns the remote exit code.
//
// If peer reports NOT_SERVING or is actively draining strictly BEFORE any stream payload bytes
// are committed, ProxyStream performs bounded connect-time retries / peer failover. Once any
// payload byte is sent or any response byte is written, zero retries occur.
func (p *WireProxy) ProxyStream(
	ctx context.Context,
	peer string,
	meta rpc.RequestMeta,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) (int32, error) {
	if meta.TraceParent == "" {
		meta.TraceParent = telemetry.TraceparentFromContext(ctx)
	}
	if err := meta.Validate(); err != nil {
		return 1, err
	}

	exitCode, committed, err := p.proxyAttempt(ctx, peer, meta, stdin, stdout, stderr)
	if err == nil || committed || p.maxConnectRetries == 0 || !isNotServingOrDraining(err) {
		return exitCode, err
	}

	candidates := p.failoverPeers(peer, meta)
	tried := map[string]struct{}{peer: {}}
	nextCandidateIdx := 0

	for attempt := 1; attempt <= p.maxConnectRetries; attempt++ {
		if ctx.Err() != nil {
			return 1, ctx.Err()
		}

		nextPeer := peer
		switchedPeer := false
		for nextCandidateIdx < len(candidates) {
			cand := candidates[nextCandidateIdx]
			nextCandidateIdx++
			if _, seen := tried[cand]; seen {
				continue
			}
			nextPeer = cand
			tried[cand] = struct{}{}
			switchedPeer = true
			break
		}

		// When failing over to an untried peer, dial immediately; when retrying
		// an already-tried peer, apply bounded backoff so a draining node can finish.
		if !switchedPeer && p.retryBaseBackoff > 0 {
			delay := p.retryBaseBackoff << (attempt - 1)
			if delay > defaultRetryMaxBackoff {
				delay = defaultRetryMaxBackoff
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 1, ctx.Err()
			case <-timer.C:
			}
		}

		exitCode, committed, err = p.proxyAttempt(ctx, nextPeer, meta, stdin, stdout, stderr)
		if err == nil || committed || !isNotServingOrDraining(err) {
			return exitCode, err
		}
	}

	return exitCode, err
}

func (p *WireProxy) failoverPeers(primary string, meta rpc.RequestMeta) []string {
	if p.ranker == nil {
		return nil
	}
	ranked, err := p.ranker.RankNodes(meta.RepoKey())
	if err != nil || len(ranked) <= 1 {
		return nil
	}
	out := make([]string, 0, len(ranked)-1)
	for _, cand := range ranked {
		if cand != "" && cand != primary {
			out = append(out, cand)
		}
	}
	return out
}

func (p *WireProxy) proxyAttempt(
	ctx context.Context,
	peer string,
	meta rpc.RequestMeta,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) (int32, bool, error) {
	var (
		client rpc.GitWireClient
		pc     *pooledConn
		grpcD  *GRPCNodeDialer
		err    error
	)
	if d, ok := p.dialer.(*GRPCNodeDialer); ok {
		grpcD = d
		pc, err = d.acquire(peer)
		if err != nil {
			return 1, false, err
		}
		if err = d.checkPeerReady(ctx, pc); err != nil {
			return 1, false, err
		}
		client = pc.client
	} else {
		client, err = p.dialer.Client(peer)
		if err != nil {
			return 1, false, err
		}
	}

	streamCtx, cancel := context.WithCancel(telemetry.InjectGRPC(ctx))
	defer cancel()

	stream, err := client.OpenStream(streamCtx, meta)
	if err != nil {
		if grpcD != nil && isNotServingOrDraining(err) {
			grpcD.evictConn(peer, pc)
		}
		return 1, false, fmt.Errorf("edge: open stream to %s: %w", peer, err)
	}

	var payloadCommitted *atomic.Bool
	if stdin != nil {
		payloadCommitted = new(atomic.Bool)
	}
	sendErrCh := make(chan error, 1)
	go func() {
		sendErr := pumpStdin(streamCtx, stdin, stream, payloadCommitted)
		sendErrCh <- sendErr
		if sendErr != nil {
			cancel()
		}
	}()

	var (
		exitCode          int32
		responseCommitted bool
	)
	for {
		frame, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			break
		}
		if recvErr != nil {
			cancel()
			if grpcD != nil && isNotServingOrDraining(recvErr) {
				grpcD.evictConn(peer, pc)
			}
			var (
				sendErr    error
				sendExited bool
			)
			if stdin == nil {
				// nil-stdin pumpStdin only sends an EOF frame and exits promptly;
				// wait for it so no sender goroutine lingers across retries.
				sendErr = <-sendErrCh
				sendExited = true
			} else {
				sendErr, sendExited = nonBlockingErr(sendErrCh)
			}
			// Never retry with a non-nil stdin unless pumpStdin has already exited
			// without entering stdin.Read; otherwise a retry would call Read concurrently
			// on a non-thread-safe reader or drop already-read payload bytes.
			committed := responseCommitted || (stdin != nil && (!sendExited || payloadCommitted.Load()))
			if sendErr != nil && !errors.Is(sendErr, context.Canceled) {
				return 1, committed, sendErr
			}
			return 1, committed, recvErr
		}
		if frame.ErrMessage != "" && stderr != nil {
			responseCommitted = true
			_, _ = io.WriteString(stderr, frame.ErrMessage)
		}
		if len(frame.Data) > 0 && stdout != nil {
			responseCommitted = true
			if _, wErr := stdout.Write(frame.Data); wErr != nil {
				cancel()
				return 1, true, wErr
			}
		}
		if frame.EOF {
			exitCode = frame.ExitCode
			break
		}
	}

	cancel()
	sendErr, sendExited := nonBlockingErr(sendErrCh)
	committed := responseCommitted || (stdin != nil && (!sendExited || payloadCommitted.Load()))
	if sendErr != nil && !errors.Is(sendErr, context.Canceled) {
		return 1, committed, sendErr
	}
	return exitCode, committed, nil
}

func pumpStdin(ctx context.Context, stdin io.Reader, stream rpc.GitWireStream, payloadCommitted *atomic.Bool) error {
	if stdin == nil {
		if sendErr := stream.Send(&rpc.Frame{EOF: true}); sendErr != nil && !errors.Is(sendErr, io.EOF) {
			return sendErr
		}
		return nil
	}
	buf := make([]byte, wireChunkSize)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		payloadCommitted.Store(true)
		n, readErr := stdin.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if sendErr := stream.Send(&rpc.Frame{Data: chunk}); sendErr != nil {
				// gRPC SendMsg returns io.EOF when the server terminates the stream;
				// stop sending so stream.Recv surfaces the real gRPC status error.
				if errors.Is(sendErr, io.EOF) {
					return nil
				}
				return sendErr
			}
		}
		if errors.Is(readErr, io.EOF) {
			if sendErr := stream.Send(&rpc.Frame{EOF: true}); sendErr != nil && !errors.Is(sendErr, io.EOF) {
				return sendErr
			}
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// isNotServingOrDraining reports whether err represents a peer NOT_SERVING, active drain,
// or connect-time transport teardown suitable for pre-commit retry / peer failover.
func isNotServingOrDraining(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, rpc.ErrNotServing) {
		return true
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() != codes.Unavailable {
		return false
	}
	msg := strings.ToLower(st.Message())
	return strings.Contains(msg, "not_serving") ||
		strings.Contains(msg, "draining") ||
		strings.Contains(msg, "transport is closing") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "keepalive ping failed")
}

func nonBlockingErr(ch <-chan error) (error, bool) {
	select {
	case err := <-ch:
		return err, true
	default:
		return nil, false
	}
}
