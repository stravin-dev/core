package admin

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/storage/ddb"
)

const maxAdminHTTPBodyBytes = 4 << 20 // 4 MiB

// HTTPHandlerConfig configures the authenticated HTTP Admin API handler.
type HTTPHandlerConfig struct {
	Service    *Service
	AdminToken string
}

// HTTPHandler serves authenticated Admin API endpoints for policy and hook management:
//   - POST /v1/admin/ruleset-policy (ConfigureRulesetPolicy)
//   - POST /v1/admin/wasm-hook      (ConfigureWasmHook)
type HTTPHandler struct {
	svc        *Service
	adminToken string
	mux        *http.ServeMux
}

// NewHTTPHandler constructs an authenticated HTTP Admin API handler.
// If AdminToken is empty, all requests fail closed with 401 Unauthorized.
func NewHTTPHandler(cfg HTTPHandlerConfig) (*HTTPHandler, error) {
	if cfg.Service == nil {
		return nil, errors.New("admin: service is required")
	}
	h := &HTTPHandler{
		svc:        cfg.Service,
		adminToken: strings.TrimSpace(cfg.AdminToken),
		mux:        http.NewServeMux(),
	}
	h.mux.HandleFunc("/v1/admin/ruleset-policy", h.requireAuth(h.handleConfigureRulesetPolicy))
	h.mux.HandleFunc("/v1/admin/wasm-hook", h.requireAuth(h.handleConfigureWasmHook))
	return h, nil
}

// ServeHTTP dispatches incoming HTTP Admin API requests.
func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mux.ServeHTTP(w, r)
}

func (h *HTTPHandler) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.isAuthorized(r.Header.Get("Authorization")) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeAdminJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (h *HTTPHandler) isAuthorized(authHeader string) bool {
	if h.adminToken == "" {
		return false
	}
	scheme, token, ok := strings.Cut(authHeader, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(h.adminToken)) == 1
}

type configureRulesetPolicyHTTPRequest struct {
	TenantID       string          `json:"tenant_id"`
	ScopeType      string          `json:"scope_type"`
	ScopeID        string          `json:"scope_id"`
	FailMode       string          `json:"fail_mode,omitempty"`
	PolicyEnvelope json.RawMessage `json:"policy_envelope"`
}

func (h *HTTPHandler) handleConfigureRulesetPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req configureRulesetPolicyHTTPRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeAdminJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := h.svc.ConfigureRulesetPolicy(r.Context(), ConfigureRulesetPolicyInput{
		TenantID:       req.TenantID,
		ScopeType:      req.ScopeType,
		ScopeID:        req.ScopeID,
		FailMode:       ddb.FailMode(req.FailMode),
		PolicyEnvelope: req.PolicyEnvelope,
	})
	if err != nil {
		writeAdminServiceError(w, err)
		return
	}
	writeAdminJSON(w, http.StatusOK, res)
}

type configureWasmHookHTTPRequest struct {
	TenantID      string `json:"tenant_id"`
	RepoID        string `json:"repo_id"`
	HookID        string `json:"hook_id"`
	WasmB64       string `json:"wasm_b64"`
	RefGlob       string `json:"ref_glob,omitempty"`
	TimeoutMS     int    `json:"timeout_ms,omitempty"`
	MemoryLimitMB int    `json:"memory_limit_mb,omitempty"`
	FailMode      string `json:"fail_mode,omitempty"`
	Append        bool   `json:"append,omitempty"`
}

func (h *HTTPHandler) handleConfigureWasmHook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAdminJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req configureWasmHookHTTPRequest
	if err := decodeAdminJSON(w, r, &req); err != nil {
		writeAdminJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	wasmBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.WasmB64))
	if err != nil {
		writeAdminJSONError(w, http.StatusBadRequest, "invalid wasm_b64 encoding")
		return
	}
	res, err := h.svc.ConfigureWasmHook(r.Context(), ConfigureWasmHookInput{
		TenantID:      req.TenantID,
		RepoID:        req.RepoID,
		HookID:        req.HookID,
		WasmBytes:     wasmBytes,
		RefGlob:       req.RefGlob,
		TimeoutMS:     req.TimeoutMS,
		MemoryLimitMB: req.MemoryLimitMB,
		FailMode:      ddb.FailMode(req.FailMode),
		Append:        req.Append,
	})
	if err != nil {
		writeAdminServiceError(w, err)
		return
	}
	writeAdminJSON(w, http.StatusOK, res)
}

func decodeAdminJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxAdminHTTPBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON payload")
	}
	return nil
}

func writeAdminServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ruleset.ErrInvalidPolicy),
		errors.Is(err, ruleset.ErrInvalidEnvelope),
		errors.Is(err, ruleset.ErrInvalidSignature),
		errors.Is(err, ruleset.ErrUnsupportedAlgorithm),
		errors.Is(err, ruleset.ErrUnknownKeyID),
		errors.Is(err, ruleset.ErrScopeMismatch),
		errors.Is(err, ruleset.ErrDigestMismatch),
		errors.Is(err, ddb.ErrInvalidInput):
		writeAdminJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeAdminJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeAdminJSON(w http.ResponseWriter, statusCode int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAdminJSONError(w http.ResponseWriter, statusCode int, msg string) {
	writeAdminJSON(w, statusCode, map[string]string{"error": msg})
}
