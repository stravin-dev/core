package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

const (
	sshExtTenantID               = "tenant_id"
	sshExtActorID                = "actor_id"
	sshExtRepoID                 = "repo_id"
	sshExtCommitOID              = "commit_oid"
	sshExtScopes                 = "scopes"
	sshExtRefGlobs               = "ref_globs"
	sshExtDynamicRBAC            = "dynamic_rbac"
	defaultSSHHandshakeTimeout   = 10 * time.Second
	defaultSSHExecIdleTimeout    = 15 * time.Second
	defaultSSHMaxConns           = 1024
	defaultSSHMaxSessionsPerConn = 8
)

// defaultSSHKeyExchanges pins hybrid post-quantum key exchange (mlkem768x25519-sha256)
// first so future x/crypto/ssh defaults cannot silently downgrade KEX, while keeping
// strong classical algorithms as fallback for older SSH clients.
var defaultSSHKeyExchanges = []string{
	ssh.KeyExchangeMLKEM768X25519,
	ssh.KeyExchangeCurve25519,
	"curve25519-sha256@libssh.org",
	ssh.KeyExchangeECDHP256,
	ssh.KeyExchangeECDHP384,
	ssh.KeyExchangeECDHP521,
	ssh.KeyExchangeDH14SHA256,
}

// LoadOrGenerateHostKey loads a PEM-encoded SSH host private key from path, or
// generates an ephemeral ed25519 host key when path is empty (for local dev/tests).
func LoadOrGenerateHostKey(path string) (ssh.Signer, error) {
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path) //#nosec G304 -- path comes from operator daemon configuration
		if err != nil {
			return nil, fmt.Errorf("edge: read ssh host key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("edge: parse ssh host key: %w", err)
		}
		return signer, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("edge: generate ephemeral ed25519 host key: %w", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("edge: create ssh signer: %w", err)
	}
	return signer, nil
}

// ParseSSHExecCommand parses and validates a legacy 2-segment Git SSH exec command of the form:
//
//	git-upload-pack '/{tenant}/{repo}.git'
//	git-receive-pack '/{tenant}/{repo}.git'
//
// It strictly rejects shell metacharacters, path traversal, extra arguments, and invalid IDs.
func ParseSSHExecCommand(cmd string) (rpc.Operation, tenant.RepoKey, error) {
	op, parsed, err := ParseSSHExecCommandPath(cmd, 1)
	if err != nil {
		return "", tenant.RepoKey{}, err
	}
	repoKey, err := parsed.LegacyRepoKey()
	if err != nil {
		return "", tenant.RepoKey{}, errors.New("edge: repository path must be /{tenant}/{repo}.git")
	}
	return op, repoKey, nil
}

// ParseSSHExecCommandPath parses and validates a bounded multi-segment Git SSH exec command
// of the form:
//
//	git-upload-pack '/{org_path}/{repo}.git'
//	git-receive-pack '/{org_path}/{repo}.git'
//
// It accepts 2..(maxOrgDepth+1) path segments (default 2..5) and strictly rejects shell
// metacharacters, control characters, path traversal, extra arguments, and invalid IDs.
func ParseSSHExecCommandPath(cmd string, maxOrgDepth int) (rpc.Operation, ParsedRepoPath, error) {
	for i := range len(cmd) {
		c := cmd[i]
		if c < 0x20 || c == 0x7f {
			return "", ParsedRepoPath{}, errors.New("edge: illegal control characters in ssh command")
		}
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return "", ParsedRepoPath{}, errors.New("edge: empty ssh exec command")
	}
	if strings.ContainsAny(cmd, ";|&`$()<>\n\r\x00\\") {
		return "", ParsedRepoPath{}, errors.New("edge: illegal characters in ssh command")
	}

	idx := strings.IndexByte(cmd, ' ')
	if idx <= 0 {
		return "", ParsedRepoPath{}, errors.New("edge: malformed ssh exec command")
	}
	op := rpc.Operation(cmd[:idx])
	if err := op.Validate(); err != nil {
		return "", ParsedRepoPath{}, err
	}

	arg := strings.TrimSpace(cmd[idx+1:])
	if len(arg) >= 2 {
		if (arg[0] == '\'' && arg[len(arg)-1] == '\'') || (arg[0] == '"' && arg[len(arg)-1] == '"') {
			arg = arg[1 : len(arg)-1]
		}
	}
	if strings.ContainsAny(arg, " \t'\"") {
		return "", ParsedRepoPath{}, errors.New("edge: invalid repository argument")
	}

	parsed, err := ParseRepoPath(arg, false, maxOrgDepth)
	if err != nil {
		return "", ParsedRepoPath{}, err
	}
	return op, parsed, nil
}

// SSHServer terminates Git SSH connections on :2222 and streams git-upload-pack /
// git-receive-pack sessions to stravin-node via WireProxy.
type SSHServer struct {
	sshCfg        *ssh.ServerConfig
	auth          Authenticator
	sshAuthorizer SSHRepoAuthorizer
	limiter       Limiter
	resolver      *Resolver
	routeResolver RouteResolver
	maxOrgDepth   int
	router        NodeSelector
	proxy         *WireProxy
	metrics       *Metrics
	logger        *slog.Logger

	handshakeTimeout   time.Duration
	execIdleTimeout    time.Duration
	maxSessionsPerConn int
	connSem            chan struct{}

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu             sync.Mutex
	listener       net.Listener
	conns          map[net.Conn]struct{}
	closed         bool
	wg             sync.WaitGroup
	claimsResolver PrincipalClaimsResolver
	claimsSigner   PrincipalClaimsSigner
}

// NewSSHServer constructs an SSHServer backed by one or more hostKeys and the provided collaborators.
// Accepting multiple host keys allows serving classical (e.g. Ed25519) and future PQC host keys simultaneously.
func NewSSHServer(
	hostKeys []ssh.Signer,
	auth Authenticator,
	limiter Limiter,
	resolver *Resolver,
	router NodeSelector,
	proxy *WireProxy,
	metrics *Metrics,
	logger *slog.Logger,
) (*SSHServer, error) {
	if len(hostKeys) == 0 {
		return nil, errors.New("edge: at least one ssh host key is required")
	}
	for _, hk := range hostKeys {
		if hk == nil {
			return nil, errors.New("edge: ssh host key must not be nil")
		}
	}
	if auth == nil {
		return nil, errors.New("edge: authenticator is required")
	}
	if resolver == nil {
		return nil, errors.New("edge: resolver is required")
	}
	if router == nil {
		return nil, errors.New("edge: node selector is required")
	}
	if proxy == nil {
		return nil, errors.New("edge: wire proxy is required")
	}
	if metrics == nil {
		var err error
		metrics, err = NewMetrics(nil)
		if err != nil {
			return nil, err
		}
	}
	if logger == nil {
		logger = slog.Default()
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	var sshAuthorizer SSHRepoAuthorizer
	if a, ok := auth.(SSHRepoAuthorizer); ok {
		sshAuthorizer = a
	}
	s := &SSHServer{
		auth:               auth,
		sshAuthorizer:      sshAuthorizer,
		limiter:            limiter,
		resolver:           resolver,
		maxOrgDepth:        DefaultMaxOrgDepth,
		router:             router,
		proxy:              proxy,
		metrics:            metrics,
		logger:             logger,
		handshakeTimeout:   defaultSSHHandshakeTimeout,
		execIdleTimeout:    defaultSSHExecIdleTimeout,
		maxSessionsPerConn: defaultSSHMaxSessionsPerConn,
		connSem:            make(chan struct{}, defaultSSHMaxConns),
		baseCtx:            baseCtx,
		baseCancel:         baseCancel,
		conns:              make(map[net.Conn]struct{}),
	}

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: append([]string(nil), defaultSSHKeyExchanges...),
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			principal, err := s.auth.AuthenticateSSHKey(s.baseCtx, key)
			if err != nil {
				return nil, ErrUnauthorized
			}
			exts, err := sshExtensionsFromPrincipal(principal)
			if err != nil {
				return nil, ErrUnauthorized
			}
			return &ssh.Permissions{
				Extensions: exts,
			}, nil
		},
	}
	for _, hk := range hostKeys {
		cfg.AddHostKey(hk)
	}
	s.sshCfg = cfg
	return s, nil
}

// SetRouteResolver attaches an optional Valkey-backed RouteResolver for nested
// organization Git SSH paths.
func (s *SSHServer) SetRouteResolver(r RouteResolver) {
	s.routeResolver = r
}

// SetSSHRepoAuthorizer attaches an explicit SSHRepoAuthorizer for per-repository RBAC checks.
func (s *SSHServer) SetSSHRepoAuthorizer(a SSHRepoAuthorizer) {
	s.sshAuthorizer = a
}

// SetPrincipalClaims attaches an optional Valkey-backed PrincipalClaimsResolver
// and workload PrincipalClaimsSigner for PushContext v3 claims propagation.
func (s *SSHServer) SetPrincipalClaims(resolver PrincipalClaimsResolver, signer PrincipalClaimsSigner) {
	s.claimsResolver = resolver
	s.claimsSigner = signer
}

// SetMaxOrgDepth overrides the maximum organization segment depth allowed in
// Git SSH commands (default DefaultMaxOrgDepth = 4 -> max 5 path segments).
func (s *SSHServer) SetMaxOrgDepth(depth int) {
	if depth > 0 {
		s.maxOrgDepth = depth
	}
}

// Serve accepts incoming SSH connections on ln until Shutdown or Close is called or ln fails.
func (s *SSHServer) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	s.listener = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		select {
		case s.connSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}

		if !s.trackConn(conn) {
			<-s.connSem
			_ = conn.Close()
			return nil
		}

		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() {
				s.untrackConn(c)
				<-s.connSem
			}()
			s.handleConn(c)
		}(conn)
	}
}

// Shutdown stops accepting new SSH connections, cancels server-scoped contexts, and
// waits for active handlers to drain until ctx expires, forcefully closing remaining
// connections on timeout so shutdown never hangs.
func (s *SSHServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()

	s.baseCancel()

	var lnErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			lnErr = err
		}
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return lnErr
	case <-ctx.Done():
		s.closeActiveConns()
		<-done
		if lnErr != nil {
			return lnErr
		}
		return ctx.Err()
	}
}

// Close immediately stops accepting connections, closes active connections, and waits for handlers.
func (s *SSHServer) Close() error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := s.Shutdown(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (s *SSHServer) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *SSHServer) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *SSHServer) closeActiveConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *SSHServer) handleConn(rawConn net.Conn) {
	_ = rawConn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	serverConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})

	connCtx, connCancel := context.WithCancel(s.baseCtx)
	defer func() {
		connCancel()
		_ = serverConn.Close()
	}()

	go func() {
		_ = serverConn.Wait()
		connCancel()
	}()
	go ssh.DiscardRequests(reqs)

	principal, err := principalFromSSHPerms(serverConn.Permissions)
	if err != nil {
		return
	}
	sessSem := make(chan struct{}, s.maxSessionsPerConn)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		select {
		case sessSem <- struct{}{}:
		default:
			_ = newChan.Reject(ssh.ResourceShortage, "too many open sessions")
			continue
		}

		ch, requests, err := newChan.Accept()
		if err != nil {
			<-sessSem
			return
		}
		s.wg.Add(1)
		go func(channel ssh.Channel, in <-chan *ssh.Request) {
			defer s.wg.Done()
			defer func() {
				_ = channel.Close()
				<-sessSem
			}()
			s.handleSession(connCtx, principal, channel, in)
		}(ch, requests)
	}
}

func (s *SSHServer) handleSession(connCtx context.Context, principal Principal, ch ssh.Channel, requests <-chan *ssh.Request) {
	timer := time.NewTimer(s.execIdleTimeout)
	defer timer.Stop()

	var gitProtocol string

	for {
		select {
		case <-connCtx.Done():
			return
		case <-timer.C:
			return
		case req, ok := <-requests:
			if !ok {
				return
			}
			switch req.Type {
			case "env":
				name, val, err := decodeSSHEnvPayload(req.Payload)
				if err == nil && name == "GIT_PROTOCOL" {
					if clean, valid := rpc.SanitizeGitProtocol(val); valid {
						gitProtocol = clean
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
						continue
					}
					gitProtocol = ""
				}
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			case "exec":
				cmd, err := decodeSSHExecPayload(req.Payload)
				if err != nil {
					_ = req.Reply(false, nil)
					return
				}
				_ = req.Reply(true, nil)
				code := s.executeGitCommand(connCtx, principal, cmd, gitProtocol, ch)
				sendSSHExitStatus(ch, code)
				return
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}
}

func (s *SSHServer) executeGitCommand(connCtx context.Context, principal Principal, cmd, gitProtocol string, ch ssh.Channel) uint32 {
	start := time.Now()
	op, parsedPath, err := ParseSSHExecCommandPath(cmd, s.maxOrgDepth)
	if err != nil {
		s.metrics.RecordRequest(connCtx, "ssh", "unknown", "error", "invalid_request", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: invalid git command or repository path\n")
		return 1
	}

	metricOp := "fetch"
	if op == rpc.OpReceivePack {
		metricOp = "push"
	}

	repoKey, err := ResolveRepoPath(connCtx, s.routeResolver, parsedPath)
	if err != nil {
		if errors.Is(err, ErrRouteNotFound) {
			s.metrics.RecordRequest(connCtx, "ssh", metricOp, "error", "not_found", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: repository not found\n")
			return 1
		}
		s.metrics.RecordRequest(connCtx, "ssh", metricOp, "error", "route_unavailable", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: service unavailable\n")
		return 1
	}

	ctx, span := s.metrics.StartIngressSpan(connCtx, "ssh", metricOp, string(repoKey.TenantID), string(repoKey.RepoID), "")
	defer span.End()

	if err := AuthorizeTenant(principal, repoKey.TenantID); err != nil {
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "not_found", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: repository not found\n")
		return 1
	}

	if err := AuthorizeRepoOperation(principal, repoKey, op); err != nil {
		if op == rpc.OpReceivePack && AuthorizeRepoOperation(principal, repoKey, rpc.OpUploadPack) == nil {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "forbidden", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: permission denied\n")
			return 1
		}
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "not_found", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: repository not found\n")
		return 1
	}

	if principal.DynamicRBAC {
		if s.sshAuthorizer == nil || s.sshAuthorizer.AuthorizeSSHRepo(ctx, principal, parsedPath.FullPath, op) != nil {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "not_found", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: repository not found\n")
			return 1
		}
	}

	if s.limiter != nil {
		if err := s.limiter.AllowRequest(ctx, repoKey.TenantID); err != nil {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "rate_limited", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: rate limit exceeded\n")
			return 1
		}
		if op == rpc.OpUploadPack {
			release, err := s.limiter.AcquireClone(ctx, repoKey.TenantID)
			if err != nil {
				s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "rate_limited", time.Since(start))
				_, _ = io.WriteString(ch.Stderr(), "fatal: concurrent clone limit exceeded\n")
				return 1
			}
			defer release()
		}
	}

	var homeRegion string
	if op == rpc.OpReceivePack {
		dec, err := s.resolver.ResolveWrite(ctx, repoKey)
		if err != nil {
			s.writeSSHResolveError(ctx, ch, metricOp, err, start)
			return 1
		}
		homeRegion = string(dec.HomeRegion)
	} else {
		meta, err := s.resolver.ResolveRead(ctx, repoKey)
		if err != nil {
			s.writeSSHResolveError(ctx, ch, metricOp, err, start)
			return 1
		}
		homeRegion = string(meta.HomeRegion)
	}
	span.SetAttributes(telemetry.AttrHomeRegion.String(homeRegion))

	peer, err := s.router.SelectNode(repoKey)
	if err != nil {
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "upstream", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: service unavailable\n")
		return 1
	}

	var claimsHeader string
	if op == rpc.OpReceivePack && s.claimsResolver != nil && s.claimsSigner != nil {
		claims, ok, claimsErr := s.claimsResolver.ResolvePrincipalClaims(ctx, repoKey.TenantID, principal.ActorID, repoKey.RepoID)
		if claimsErr != nil {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "auth_unavailable", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: authentication service unavailable\n")
			return 1
		}
		if ok {
			signed, signErr := s.claimsSigner.SignPrincipalClaims(repoKey.TenantID, repoKey.RepoID, claims)
			if signErr != nil {
				s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "claims_sign_error", time.Since(start))
				_, _ = io.WriteString(ch.Stderr(), "fatal: internal authentication error\n")
				return 1
			}
			claimsHeader = signed
		}
	}

	rpcMeta := rpc.RequestMeta{
		TenantID:              repoKey.TenantID,
		RepoID:                repoKey.RepoID,
		Operation:             op,
		TraceParent:           telemetry.TraceparentFromContext(ctx),
		GitProtocol:           gitProtocol,
		CommitOID:             principal.CommitOID,
		RefGlobs:              append([]string(nil), principal.RefGlobs...),
		ActorID:               principal.ActorID,
		PrincipalClaimsHeader: claimsHeader,
	}

	stdin := NewByteLimitingReader(ctx, ch, s.limiter, repoKey.TenantID)
	exitCode, err := s.proxy.ProxyStream(ctx, peer, rpcMeta, stdin, ch, ch.Stderr())
	if err != nil {
		if errors.Is(err, ErrRateLimited) {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "rate_limited", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: pack bandwidth limit exceeded\n")
			return 1
		}
		if isPermissionDenied(err) {
			s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "forbidden", time.Since(start))
			_, _ = io.WriteString(ch.Stderr(), "fatal: permission denied\n")
			return 1
		}
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "upstream", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: upstream git service error\n")
		return 1
	}

	if exitCode != 0 {
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "upstream", time.Since(start))
		return uint32(exitCode)
	}

	s.metrics.RecordRequest(ctx, "ssh", metricOp, "ok", "", time.Since(start))
	return 0
}

func (s *SSHServer) writeSSHResolveError(ctx context.Context, ch ssh.Channel, metricOp string, err error, start time.Time) {
	switch {
	case errors.Is(err, ErrRepoNotFound):
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "not_found", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: repository not found\n")
	case errors.Is(err, ErrForbidden):
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "forbidden", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: permission denied\n")
	case errors.Is(err, ErrWriteUnavailable):
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "lease_unavailable", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: repository writes temporarily unavailable\n")
	default:
		s.metrics.RecordRequest(ctx, "ssh", metricOp, "error", "upstream", time.Since(start))
		_, _ = io.WriteString(ch.Stderr(), "fatal: service unavailable\n")
	}
}

func sshExtensionsFromPrincipal(p Principal) (map[string]string, error) {
	exts := map[string]string{
		sshExtTenantID: string(p.TenantID),
		sshExtActorID:  p.ActorID,
	}
	if p.RepoID != "" {
		exts[sshExtRepoID] = string(p.RepoID)
	}
	if p.CommitOID != "" {
		exts[sshExtCommitOID] = p.CommitOID
	}
	if len(p.Scopes) > 0 {
		raw, err := json.Marshal(p.Scopes)
		if err != nil {
			return nil, err
		}
		exts[sshExtScopes] = string(raw)
	}
	if len(p.RefGlobs) > 0 {
		raw, err := json.Marshal(p.RefGlobs)
		if err != nil {
			return nil, err
		}
		exts[sshExtRefGlobs] = string(raw)
	}
	if p.DynamicRBAC {
		exts[sshExtDynamicRBAC] = "1"
	}
	return exts, nil
}

func principalFromSSHPerms(perms *ssh.Permissions) (Principal, error) {
	if perms == nil || perms.Extensions == nil {
		return Principal{}, nil
	}
	p := Principal{
		TenantID:    tenant.TenantID(perms.Extensions[sshExtTenantID]),
		ActorID:     perms.Extensions[sshExtActorID],
		RepoID:      tenant.RepoID(perms.Extensions[sshExtRepoID]),
		CommitOID:   perms.Extensions[sshExtCommitOID],
		DynamicRBAC: perms.Extensions[sshExtDynamicRBAC] == "1",
	}
	if raw := perms.Extensions[sshExtScopes]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &p.Scopes); err != nil {
			return Principal{}, fmt.Errorf("edge: invalid ssh scopes extension: %w", err)
		}
	}
	if raw := perms.Extensions[sshExtRefGlobs]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &p.RefGlobs); err != nil {
			return Principal{}, fmt.Errorf("edge: invalid ssh ref_globs extension: %w", err)
		}
	}
	return p, nil
}

func decodeSSHEnvPayload(payload []byte) (string, string, error) {
	name, rest, err := decodeSSHString(payload)
	if err != nil {
		return "", "", errors.New("edge: invalid ssh env name")
	}
	val, tail, err := decodeSSHString(rest)
	if err != nil || len(tail) != 0 {
		return "", "", errors.New("edge: invalid ssh env value")
	}
	return name, val, nil
}

func decodeSSHString(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, errors.New("edge: truncated ssh string")
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || 4+n > len(b) {
		return "", nil, errors.New("edge: invalid ssh string length")
	}
	return string(b[4 : 4+n]), b[4+n:], nil
}

func decodeSSHExecPayload(payload []byte) (string, error) {
	if len(payload) < 4 {
		return "", errors.New("edge: truncated ssh exec payload")
	}
	n := int(binary.BigEndian.Uint32(payload[:4]))
	if n < 0 || 4+n > len(payload) {
		return "", errors.New("edge: invalid ssh exec payload length")
	}
	return string(payload[4 : 4+n]), nil
}

func sendSSHExitStatus(ch ssh.Channel, code uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], code)
	_, _ = ch.SendRequest("exit-status", false, buf[:])
}
