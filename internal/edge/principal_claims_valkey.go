package edge

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/tenant"
)

const (
	// DefaultValkeyClaimsKeyPrefix matches ADR-0007 §5.1 & platform-auth.md §4.10:
	// auth:claims:{tenant_id}:{principal_id}:{claims_epoch}:{repo_id}.
	DefaultValkeyClaimsKeyPrefix = "auth:claims:"
	// DefaultValkeyClaimsEpochKeyPrefix matches ADR-0007 §5.1 & platform-auth.md §6:
	// auth:claims_epoch:{tenant_id}:{principal_id}.
	DefaultValkeyClaimsEpochKeyPrefix = "auth:claims_epoch:"
	// MaxPrincipalClaimsTTL caps Valkey claims snapshot TTL and signed header lifetime at 60s.
	MaxPrincipalClaimsTTL = 60 * time.Second
	// DefaultValkeyClaimsTimeout bounds hot-path Valkey claims lookups.
	DefaultValkeyClaimsTimeout = 50 * time.Millisecond
	defaultValkeyClaimsDial    = 200 * time.Millisecond
	defaultValkeyClaimsPool    = 16
	maxPrincipalClaimsBytes    = 64 << 10 // 64 KiB
	maxClaimsEpochValueBytes   = 64
	defaultEdgeClaimsIssuer    = "stravin-edge"
)

// PrincipalClaimsResolver resolves verified principal claims for a (tenant, principal, repo)
// tuple from stravin-edge's Valkey cache (ADR-0007 §5.1).
type PrincipalClaimsResolver interface {
	ResolvePrincipalClaims(ctx context.Context, tenantID tenant.TenantID, principalID string, repoID tenant.RepoID) (wasm.PrincipalClaims, bool, error)
}

// PrincipalClaimsSigner signs resolved principal claims into a workload-signed
// x-stravin-principal-claims header value forwarded from stravin-edge to stravin-node.
type PrincipalClaimsSigner interface {
	SignPrincipalClaims(tenantID tenant.TenantID, repoID tenant.RepoID, claims wasm.PrincipalClaims) (string, error)
}

// PrincipalClaimsFallback fetches principal claims from stravin-auth on a Valkey cache miss.
type PrincipalClaimsFallback func(ctx context.Context, tenantID tenant.TenantID, principalID string, repoID tenant.RepoID) (wasm.PrincipalClaims, error)

// SignedPrincipalClaimsPayload is the compact JWS payload carried in x-stravin-principal-claims.
type SignedPrincipalClaimsPayload struct {
	Iss       string               `json:"iss"`
	TenantID  string               `json:"tenant_id"`
	RepoID    string               `json:"repo_id"`
	IAT       int64                `json:"iat"`
	Exp       int64                `json:"exp"`
	Principal wasm.PrincipalClaims `json:"principal"`
}

// Ed25519PrincipalClaimsSigner signs x-stravin-principal-claims headers with an Ed25519 workload key.
type Ed25519PrincipalClaimsSigner struct {
	issuer string
	kid    string
	priv   ed25519.PrivateKey
	ttl    time.Duration
	now    func() time.Time
}

var _ PrincipalClaimsSigner = (*Ed25519PrincipalClaimsSigner)(nil)

// NewEd25519PrincipalClaimsSigner constructs a workload claims header signer.
// TTL is clamped to (0, MaxPrincipalClaimsTTL] (<= 60s).
func NewEd25519PrincipalClaimsSigner(kid string, priv ed25519.PrivateKey, ttl time.Duration) (*Ed25519PrincipalClaimsSigner, error) {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return nil, errors.New("edge: principal claims signer kid is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("edge: invalid ed25519 private key for principal claims signer")
	}
	if ttl <= 0 || ttl > MaxPrincipalClaimsTTL {
		ttl = MaxPrincipalClaimsTTL
	}
	return &Ed25519PrincipalClaimsSigner{
		issuer: defaultEdgeClaimsIssuer,
		kid:    kid,
		priv:   priv,
		ttl:    ttl,
		now:    time.Now,
	}, nil
}

// SignPrincipalClaims normalizes claims (128-team cap) and signs a <=60s EdDSA compact JWS
// bound to (tenantID, repoID).
func (s *Ed25519PrincipalClaimsSigner) SignPrincipalClaims(
	tenantID tenant.TenantID,
	repoID tenant.RepoID,
	claims wasm.PrincipalClaims,
) (string, error) {
	if s == nil {
		return "", errors.New("edge: nil principal claims signer")
	}
	if err := tenantID.Validate(); err != nil {
		return "", err
	}
	if err := repoID.Validate(); err != nil {
		return "", err
	}
	normalized := claims.Clone()
	if normalized == nil {
		return "", errors.New("edge: nil principal claims")
	}
	if err := normalized.Validate(); err != nil {
		return "", err
	}
	now := s.now().UTC()
	payload := SignedPrincipalClaimsPayload{
		Iss:       s.issuer,
		TenantID:  string(tenantID),
		RepoID:    string(repoID),
		IAT:       now.Unix(),
		Exp:       now.Add(s.ttl).Unix(),
		Principal: *normalized,
	}
	return jwks.SignEd25519CompactJWS(s.kid, s.priv, payload)
}

// ValkeyPrincipalClaimsConfig configures a ValkeyPrincipalClaimsCache.
type ValkeyPrincipalClaimsConfig struct {
	Addr           string
	KeyPrefix      string
	EpochKeyPrefix string
	TTL            time.Duration
	DialTimeout    time.Duration
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	PoolSize       int
	Fallback       PrincipalClaimsFallback
}

// ValkeyPrincipalClaimsCache reads and caches verified principal claims in Valkey keyed by
// auth:claims:{tenant_id}:{principal_id}:{claims_epoch}:{repo_id} (TTL <= 60s), with O(1)
// invalidation via INCR on auth:claims_epoch:{tenant_id}:{principal_id} (ADR-0007 §5.1).
type ValkeyPrincipalClaimsCache struct {
	addr           string
	keyPrefix      string
	epochKeyPrefix string
	ttl            time.Duration
	dialTimeout    time.Duration
	readTimeout    time.Duration
	writeTimeout   time.Duration
	fallback       PrincipalClaimsFallback

	mu     sync.Mutex
	closed bool
	pool   chan net.Conn
}

var _ PrincipalClaimsResolver = (*ValkeyPrincipalClaimsCache)(nil)

// NewValkeyPrincipalClaimsCache constructs a pooled RESP2 Valkey principal claims cache.
func NewValkeyPrincipalClaimsCache(cfg ValkeyPrincipalClaimsConfig) (*ValkeyPrincipalClaimsCache, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("edge: valkey claims cache address is required")
	}
	keyPrefix := cfg.KeyPrefix
	if keyPrefix == "" {
		keyPrefix = DefaultValkeyClaimsKeyPrefix
	}
	epochPrefix := cfg.EpochKeyPrefix
	if epochPrefix == "" {
		epochPrefix = DefaultValkeyClaimsEpochKeyPrefix
	}
	ttl := cfg.TTL
	if ttl <= 0 || ttl > MaxPrincipalClaimsTTL {
		ttl = MaxPrincipalClaimsTTL
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultValkeyClaimsDial
	}
	readTimeout := cfg.ReadTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultValkeyClaimsTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultValkeyClaimsTimeout
	}
	poolSize := cfg.PoolSize
	if poolSize <= 0 {
		poolSize = defaultValkeyClaimsPool
	}
	return &ValkeyPrincipalClaimsCache{
		addr:           addr,
		keyPrefix:      keyPrefix,
		epochKeyPrefix: epochPrefix,
		ttl:            ttl,
		dialTimeout:    dialTimeout,
		readTimeout:    readTimeout,
		writeTimeout:   writeTimeout,
		fallback:       cfg.Fallback,
		pool:           make(chan net.Conn, poolSize),
	}, nil
}

// Close closes all idle pooled Valkey connections.
func (c *ValkeyPrincipalClaimsCache) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.pool)
	c.mu.Unlock()

	var errs []error
	for conn := range c.pool {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ClaimsEpochKey returns auth:claims_epoch:{tenant_id}:{principal_id}.
func (c *ValkeyPrincipalClaimsCache) ClaimsEpochKey(tenantID tenant.TenantID, principalID string) string {
	return c.epochKeyPrefix + string(tenantID) + ":" + principalID
}

// ClaimsKey returns auth:claims:{tenant_id}:{principal_id}:{claims_epoch}:{repo_id}.
func (c *ValkeyPrincipalClaimsCache) ClaimsKey(tenantID tenant.TenantID, principalID string, claimsEpoch int64, repoID tenant.RepoID) string {
	return fmt.Sprintf("%s%s:%s:%d:%s", c.keyPrefix, tenantID, principalID, claimsEpoch, repoID)
}

// ResolvePrincipalClaims looks up the principal's current claims_epoch and cached
// repo-scoped claims snapshot in Valkey. On a miss, if Fallback is configured, it
// fetches fresh claims and stores them under the current claims_epoch with TTL <= 60s.
func (c *ValkeyPrincipalClaimsCache) ResolvePrincipalClaims(
	ctx context.Context,
	tenantID tenant.TenantID,
	principalID string,
	repoID tenant.RepoID,
) (wasm.PrincipalClaims, bool, error) {
	if c == nil {
		return wasm.PrincipalClaims{}, false, errors.New("edge: nil valkey claims cache")
	}
	if err := tenantID.Validate(); err != nil {
		return wasm.PrincipalClaims{}, false, err
	}
	if err := repoID.Validate(); err != nil {
		return wasm.PrincipalClaims{}, false, err
	}
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return wasm.PrincipalClaims{}, false, errors.New("edge: empty principal id")
	}

	epoch, claims, hit, err := c.getFromValkey(ctx, tenantID, principalID, repoID)
	if err != nil {
		return wasm.PrincipalClaims{}, false, err
	}
	if hit {
		claims.ClaimsEpoch = epoch
		if claims.ActorID == "" {
			claims.ActorID = principalID
		}
		claims.NormalizeTeamIDs()
		if err := claims.Validate(); err != nil {
			return wasm.PrincipalClaims{}, false, err
		}
		return claims, true, nil
	}

	if c.fallback == nil {
		return wasm.PrincipalClaims{}, false, nil
	}
	fetched, err := c.fallback(ctx, tenantID, principalID, repoID)
	if err != nil {
		return wasm.PrincipalClaims{}, false, err
	}
	fetched.ClaimsEpoch = epoch
	if fetched.ActorID == "" {
		fetched.ActorID = principalID
	}
	fetched.NormalizeTeamIDs()
	if err := fetched.Validate(); err != nil {
		return wasm.PrincipalClaims{}, false, err
	}
	_ = c.setAtEpoch(ctx, tenantID, principalID, epoch, repoID, fetched, c.ttl)
	return fetched, true, nil
}

// SetPrincipalClaims writes claims into Valkey under the principal's current claims_epoch
// with TTL clamped to <= 60s.
func (c *ValkeyPrincipalClaimsCache) SetPrincipalClaims(
	ctx context.Context,
	tenantID tenant.TenantID,
	principalID string,
	repoID tenant.RepoID,
	claims wasm.PrincipalClaims,
	ttl time.Duration,
) error {
	if c == nil {
		return errors.New("edge: nil valkey claims cache")
	}
	if err := tenantID.Validate(); err != nil {
		return err
	}
	if err := repoID.Validate(); err != nil {
		return err
	}
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return errors.New("edge: empty principal id")
	}
	epoch := claims.ClaimsEpoch
	if epoch <= 0 {
		var err error
		epoch, err = c.getClaimsEpoch(ctx, tenantID, principalID)
		if err != nil {
			return err
		}
		claims.ClaimsEpoch = epoch
	}
	if claims.ActorID == "" {
		claims.ActorID = principalID
	}
	claims.NormalizeTeamIDs()
	if err := claims.Validate(); err != nil {
		return err
	}
	return c.setAtEpoch(ctx, tenantID, principalID, epoch, repoID, claims, ttl)
}

// InvalidatePrincipalClaims increments auth:claims_epoch:{tenant_id}:{principal_id}
// in Valkey (O(1) invalidation across all repositories for this principal; no SCAN).
func (c *ValkeyPrincipalClaimsCache) InvalidatePrincipalClaims(ctx context.Context, tenantID tenant.TenantID, principalID string) (int64, error) {
	if c == nil {
		return 0, errors.New("edge: nil valkey claims cache")
	}
	if err := tenantID.Validate(); err != nil {
		return 0, err
	}
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return 0, errors.New("edge: empty principal id")
	}

	key := c.ClaimsEpochKey(tenantID, principalID)
	for attempt := range 2 {
		conn, fromPool, err := c.acquireConn(ctx)
		if err != nil {
			return 0, err
		}
		epoch, err := c.doIncr(ctx, conn, key)
		if err == nil {
			c.releaseConn(conn)
			return epoch, nil
		}
		_ = conn.Close()
		if !fromPool || attempt == 1 || ctx.Err() != nil {
			return 0, err
		}
	}
	return 0, errors.New("edge: valkey claims epoch incr failed")
}

func (c *ValkeyPrincipalClaimsCache) getFromValkey(
	ctx context.Context,
	tenantID tenant.TenantID,
	principalID string,
	repoID tenant.RepoID,
) (int64, wasm.PrincipalClaims, bool, error) {
	epochKey := c.ClaimsEpochKey(tenantID, principalID)
	for attempt := range 2 {
		conn, fromPool, err := c.acquireConn(ctx)
		if err != nil {
			return 0, wasm.PrincipalClaims{}, false, err
		}
		br := bufio.NewReader(conn)
		epoch, err := c.doGetEpoch(ctx, conn, br, epochKey)
		if err != nil {
			_ = conn.Close()
			if !fromPool || attempt == 1 || ctx.Err() != nil {
				return 0, wasm.PrincipalClaims{}, false, err
			}
			continue
		}
		claimsKey := c.ClaimsKey(tenantID, principalID, epoch, repoID)
		raw, hit, err := c.doGetBytes(ctx, conn, br, claimsKey)
		if err != nil {
			_ = conn.Close()
			if !fromPool || attempt == 1 || ctx.Err() != nil {
				return 0, wasm.PrincipalClaims{}, false, err
			}
			continue
		}
		c.releaseConn(conn)
		if !hit {
			return epoch, wasm.PrincipalClaims{}, false, nil
		}
		var parsed wasm.PrincipalClaims
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return 0, wasm.PrincipalClaims{}, false, fmt.Errorf("edge: unmarshal valkey principal claims: %w", err)
		}
		return epoch, parsed, true, nil
	}
	return 0, wasm.PrincipalClaims{}, false, errors.New("edge: valkey claims lookup failed")
}

func (c *ValkeyPrincipalClaimsCache) getClaimsEpoch(ctx context.Context, tenantID tenant.TenantID, principalID string) (int64, error) {
	epochKey := c.ClaimsEpochKey(tenantID, principalID)
	for attempt := range 2 {
		conn, fromPool, err := c.acquireConn(ctx)
		if err != nil {
			return 0, err
		}
		br := bufio.NewReader(conn)
		epoch, err := c.doGetEpoch(ctx, conn, br, epochKey)
		if err == nil {
			c.releaseConn(conn)
			return epoch, nil
		}
		_ = conn.Close()
		if !fromPool || attempt == 1 || ctx.Err() != nil {
			return 0, err
		}
	}
	return 0, errors.New("edge: valkey claims epoch lookup failed")
}

func (c *ValkeyPrincipalClaimsCache) setAtEpoch(
	ctx context.Context,
	tenantID tenant.TenantID,
	principalID string,
	epoch int64,
	repoID tenant.RepoID,
	claims wasm.PrincipalClaims,
	ttl time.Duration,
) error {
	if ttl <= 0 || ttl > MaxPrincipalClaimsTTL {
		ttl = MaxPrincipalClaimsTTL
	}
	ttlSecs := int(ttl / time.Second)
	if ttlSecs < 1 {
		ttlSecs = 1
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("edge: marshal principal claims: %w", err)
	}
	if len(payload) > maxPrincipalClaimsBytes {
		return errors.New("edge: principal claims payload exceeds max size")
	}
	key := c.ClaimsKey(tenantID, principalID, epoch, repoID)
	for attempt := range 2 {
		conn, fromPool, err := c.acquireConn(ctx)
		if err != nil {
			return err
		}
		err = c.doSetEX(ctx, conn, key, payload, ttlSecs)
		if err == nil {
			c.releaseConn(conn)
			return nil
		}
		_ = conn.Close()
		if !fromPool || attempt == 1 || ctx.Err() != nil {
			return err
		}
	}
	return errors.New("edge: valkey claims set failed")
}

func (c *ValkeyPrincipalClaimsCache) doGetEpoch(ctx context.Context, conn net.Conn, br *bufio.Reader, key string) (int64, error) {
	c.applyDeadline(ctx, conn, c.writeTimeout)
	if err := writeRESPCommand(conn, []byte("GET"), []byte(key)); err != nil {
		return 0, err
	}
	c.applyDeadline(ctx, conn, c.readTimeout)
	raw, hit, err := readRESPBulkString(br, maxClaimsEpochValueBytes)
	if err != nil {
		return 0, err
	}
	if !hit {
		return 0, nil
	}
	epoch, parseErr := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if parseErr != nil || epoch < 0 {
		return 0, fmt.Errorf("edge: invalid valkey claims_epoch %q", string(raw))
	}
	return epoch, nil
}

func (c *ValkeyPrincipalClaimsCache) doGetBytes(ctx context.Context, conn net.Conn, br *bufio.Reader, key string) ([]byte, bool, error) {
	c.applyDeadline(ctx, conn, c.writeTimeout)
	if err := writeRESPCommand(conn, []byte("GET"), []byte(key)); err != nil {
		return nil, false, err
	}
	c.applyDeadline(ctx, conn, c.readTimeout)
	return readRESPBulkString(br, maxPrincipalClaimsBytes)
}

func (c *ValkeyPrincipalClaimsCache) doSetEX(ctx context.Context, conn net.Conn, key string, val []byte, ttlSecs int) error {
	c.applyDeadline(ctx, conn, c.writeTimeout)
	if err := writeRESPCommand(conn, []byte("SET"), []byte(key), val, []byte("EX"), []byte(strconv.Itoa(ttlSecs))); err != nil {
		return err
	}
	c.applyDeadline(ctx, conn, c.readTimeout)
	return readRESPSimpleOK(bufio.NewReader(conn))
}

func (c *ValkeyPrincipalClaimsCache) doIncr(ctx context.Context, conn net.Conn, key string) (int64, error) {
	c.applyDeadline(ctx, conn, c.writeTimeout)
	if err := writeRESPCommand(conn, []byte("INCR"), []byte(key)); err != nil {
		return 0, err
	}
	c.applyDeadline(ctx, conn, c.readTimeout)
	return readRESPInteger(bufio.NewReader(conn))
}

func (c *ValkeyPrincipalClaimsCache) acquireConn(ctx context.Context) (net.Conn, bool, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, false, errors.New("edge: valkey claims cache closed")
	}
	select {
	case conn, ok := <-c.pool:
		if ok && conn != nil {
			return conn, true, nil
		}
	default:
	}
	dialer := net.Dialer{Timeout: c.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, false, fmt.Errorf("edge: dial valkey %s: %w", c.addr, err)
	}
	return conn, false, nil
}

func (c *ValkeyPrincipalClaimsCache) releaseConn(conn net.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = conn.Close()
		return
	}
	select {
	case c.pool <- conn:
	default:
		_ = conn.Close()
	}
}

func (c *ValkeyPrincipalClaimsCache) applyDeadline(ctx context.Context, conn net.Conn, opTimeout time.Duration) {
	deadline := time.Now().Add(opTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
}
