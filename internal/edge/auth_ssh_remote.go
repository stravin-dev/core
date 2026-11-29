package edge

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"golang.org/x/crypto/ssh"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/tenant"
)

const (
	defaultAuthServiceTimeout   = 5 * time.Second
	maxAuthServiceResponseBytes = 1 << 20 // 1 MiB
	tenantHeaderName            = "X-Stravin-Tenant-ID"
)

// AuthServiceSSHConfig configures remote SSH key resolution and per-repo RBAC against stravin-auth.
type AuthServiceSSHConfig struct {
	BaseURL    string
	TenantID   string
	HTTPClient *http.Client
	Timeout    time.Duration
}

// AuthServiceSSHAuthenticator resolves SSH public keys via POST /v1/auth/ssh/resolve
// and enforces per-repo RBAC via POST /v1/auth/rbac/check on stravin-auth.
type AuthServiceSSHAuthenticator struct {
	baseURL  string
	tenantID tenant.TenantID
	client   *http.Client
}

var (
	_ Authenticator     = (*AuthServiceSSHAuthenticator)(nil)
	_ SSHRepoAuthorizer = (*AuthServiceSSHAuthenticator)(nil)
)

// NewAuthServiceSSHAuthenticator validates cfg and constructs an AuthServiceSSHAuthenticator.
func NewAuthServiceSSHAuthenticator(cfg AuthServiceSSHConfig) (*AuthServiceSSHAuthenticator, error) {
	rawURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if rawURL == "" {
		return nil, errors.New("edge: stravin-auth base url is required")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("edge: invalid stravin-auth base url %q", rawURL)
	}

	rawTenant := strings.TrimSpace(cfg.TenantID)
	if rawTenant == "" {
		rawTenant = "default"
	}
	tenantID, err := tenant.ParseTenantID(rawTenant)
	if err != nil {
		return nil, fmt.Errorf("edge: stravin-auth tenant id: %w", err)
	}

	client := cfg.HTTPClient
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultAuthServiceTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	return &AuthServiceSSHAuthenticator{
		baseURL:  rawURL,
		tenantID: tenantID,
		client:   client,
	}, nil
}

// AuthenticateToken always returns ErrUnauthorized because AuthServiceSSHAuthenticator handles SSH only.
func (a *AuthServiceSSHAuthenticator) AuthenticateToken(_ context.Context, _ string) (Principal, error) {
	return Principal{}, ErrUnauthorized
}

type sshResolveRequest struct {
	FingerprintSHA256 string `json:"fingerprint_sha256"`
}

type sshResolveResponse struct {
	Key struct {
		ID                string `json:"id"`
		TenantID          string `json:"tenant_id"`
		PrincipalID       string `json:"principal_id"`
		PublicKeyMaterial string `json:"public_key_material"`
		PublicKey         string `json:"public_key"`
		Usage             string `json:"usage"`
	} `json:"key"`
	Principal struct {
		ID       string `json:"id"`
		TenantID string `json:"tenant_id"`
		Active   bool   `json:"active"`
		Status   string `json:"status"`
	} `json:"principal"`
}

// AuthenticateSSHKey resolves key against stravin-auth, verifies constant-time public key byte
// equality, checks key auth usage and principal active status, and returns a DynamicRBAC Principal.
func (a *AuthServiceSSHAuthenticator) AuthenticateSSHKey(ctx context.Context, key ssh.PublicKey) (Principal, error) {
	if key == nil {
		return Principal{}, ErrUnauthorized
	}

	var resp sshResolveResponse
	status, err := a.postJSON(ctx, "/v1/auth/ssh/resolve", string(a.tenantID), sshResolveRequest{
		FingerprintSHA256: ssh.FingerprintSHA256(key),
	}, &resp)
	if err != nil {
		return Principal{}, fmt.Errorf("%w: %w", ErrAuthUnavailable, err)
	}
	if status >= 500 {
		return Principal{}, fmt.Errorf("%w: stravin-auth returned %d", ErrAuthUnavailable, status)
	}
	if status != http.StatusOK {
		return Principal{}, ErrUnauthorized
	}

	if err := a.verifyResolvedKey(key, resp); err != nil {
		return Principal{}, ErrUnauthorized
	}

	return Principal{
		ActorID:     strings.TrimSpace(resp.Principal.ID),
		TenantID:    a.tenantID,
		DynamicRBAC: true,
	}, nil
}

func (a *AuthServiceSSHAuthenticator) verifyResolvedKey(presented ssh.PublicKey, resp sshResolveResponse) error {
	if !resp.Principal.Active {
		return errors.New("edge: principal inactive")
	}
	if status := strings.TrimSpace(resp.Principal.Status); status != "" && !strings.EqualFold(status, "active") {
		return errors.New("edge: principal status not active")
	}
	if usage := strings.TrimSpace(resp.Key.Usage); usage != "" && !strings.EqualFold(usage, "auth") {
		return errors.New("edge: ssh key not permitted for authentication")
	}

	actorID := strings.TrimSpace(resp.Principal.ID)
	if actorID == "" {
		return errors.New("edge: empty principal id")
	}
	if keyPrincipal := strings.TrimSpace(resp.Key.PrincipalID); keyPrincipal != "" &&
		subtle.ConstantTimeCompare([]byte(keyPrincipal), []byte(actorID)) != 1 {
		return errors.New("edge: key principal mismatch")
	}

	if pTenant := strings.TrimSpace(resp.Principal.TenantID); pTenant != "" &&
		subtle.ConstantTimeCompare([]byte(pTenant), []byte(a.tenantID)) != 1 {
		return errors.New("edge: principal tenant mismatch")
	}
	if kTenant := strings.TrimSpace(resp.Key.TenantID); kTenant != "" &&
		subtle.ConstantTimeCompare([]byte(kTenant), []byte(a.tenantID)) != 1 {
		return errors.New("edge: key tenant mismatch")
	}

	rawPub := strings.TrimSpace(resp.Key.PublicKeyMaterial)
	if rawPub == "" {
		rawPub = strings.TrimSpace(resp.Key.PublicKey)
	}
	if rawPub == "" {
		return errors.New("edge: empty public key material")
	}
	resolvedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rawPub))
	if err != nil {
		return fmt.Errorf("edge: parse resolved ssh key: %w", err)
	}
	if resolvedPub.Type() != presented.Type() ||
		subtle.ConstantTimeCompare(resolvedPub.Marshal(), presented.Marshal()) != 1 {
		return errors.New("edge: ssh public key bytes mismatch")
	}
	return nil
}

type rbacCheckRequest struct {
	PrincipalID string `json:"principal_id"`
	RepoID      string `json:"repo_id"`
	MinimumRole string `json:"minimum_role"`
}

type rbacCheckResponse struct {
	Allowed       bool   `json:"allowed"`
	EffectiveRole string `json:"effective_role"`
}

// AuthorizeSSHRepo enforces per-repository RBAC on stravin-auth for SSH Git operations,
// failing closed on any deny, non-200 status, or transport error.
func (a *AuthServiceSSHAuthenticator) AuthorizeSSHRepo(ctx context.Context, principal Principal, repoPath string, op rpc.Operation) error {
	if err := principal.Validate(); err != nil {
		return ErrForbidden
	}
	repoPath = strings.TrimSpace(repoPath)
	if repoPath == "" {
		return ErrForbidden
	}

	var minRole string
	switch op {
	case rpc.OpUploadPack:
		minRole = "read"
	case rpc.OpReceivePack:
		minRole = "write"
	default:
		return ErrForbidden
	}

	var resp rbacCheckResponse
	status, err := a.postJSON(ctx, "/v1/auth/rbac/check", string(principal.TenantID), rbacCheckRequest{
		PrincipalID: principal.ActorID,
		RepoID:      repoPath,
		MinimumRole: minRole,
	}, &resp)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAuthUnavailable, err)
	}
	if status >= 500 {
		return fmt.Errorf("%w: stravin-auth rbac returned %d", ErrAuthUnavailable, status)
	}
	if status != http.StatusOK || !resp.Allowed {
		return ErrForbidden
	}
	return nil
}

func (a *AuthServiceSSHAuthenticator) postJSON(ctx context.Context, path, tenantID string, payload, dst any) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(tenantHeaderName, tenantID)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	resp, err := a.client.Do(req) //#nosec G704 -- baseURL is validated operator configuration
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAuthServiceResponseBytes)).Decode(dst); err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

// CompositeAuthenticator combines a token Authenticator with one or more SSH Authenticators
// tried in order, forwarding SSHRepoAuthorizer to the first SSH authenticator that supports it.
type CompositeAuthenticator struct {
	tokenAuth Authenticator
	sshAuths  []Authenticator
}

var (
	_ Authenticator     = (*CompositeAuthenticator)(nil)
	_ SSHRepoAuthorizer = (*CompositeAuthenticator)(nil)
)

// NewCompositeAuthenticator builds a CompositeAuthenticator from tokenAuth and sshAuths.
func NewCompositeAuthenticator(tokenAuth Authenticator, sshAuths ...Authenticator) *CompositeAuthenticator {
	filtered := make([]Authenticator, 0, len(sshAuths))
	for _, a := range sshAuths {
		if a != nil {
			filtered = append(filtered, a)
		}
	}
	return &CompositeAuthenticator{
		tokenAuth: tokenAuth,
		sshAuths:  filtered,
	}
}

// AuthenticateToken delegates HTTP token verification to the configured token authenticator.
func (c *CompositeAuthenticator) AuthenticateToken(ctx context.Context, token string) (Principal, error) {
	if c.tokenAuth == nil {
		return Principal{}, ErrUnauthorized
	}
	return c.tokenAuth.AuthenticateToken(ctx, token)
}

// AuthenticateSSHKey tries each configured SSH authenticator in order until one succeeds.
func (c *CompositeAuthenticator) AuthenticateSSHKey(ctx context.Context, key ssh.PublicKey) (Principal, error) {
	var unavailableErr error
	for _, auth := range c.sshAuths {
		p, err := auth.AuthenticateSSHKey(ctx, key)
		if err == nil {
			return p, nil
		}
		if errors.Is(err, ErrAuthUnavailable) && unavailableErr == nil {
			unavailableErr = err
		}
	}
	if unavailableErr != nil {
		return Principal{}, unavailableErr
	}
	return Principal{}, ErrUnauthorized
}

// AuthorizeSSHRepo delegates per-repo SSH authorization to the first SSH authenticator
// implementing SSHRepoAuthorizer, failing closed if none is configured.
func (c *CompositeAuthenticator) AuthorizeSSHRepo(ctx context.Context, principal Principal, repoPath string, op rpc.Operation) error {
	for _, auth := range c.sshAuths {
		if authorizer, ok := auth.(SSHRepoAuthorizer); ok {
			return authorizer.AuthorizeSSHRepo(ctx, principal, repoPath, op)
		}
	}
	return ErrForbidden
}
