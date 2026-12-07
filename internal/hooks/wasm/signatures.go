package wasm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SignatureStatus is the normative outcome returned by get_signature_status_v3 (ADR-0007 §5.3).
type SignatureStatus string

const (
	SignatureVerified   SignatureStatus = "VERIFIED"
	SignatureUnverified SignatureStatus = "UNVERIFIED"
	SignatureUnknown    SignatureStatus = "UNKNOWN"

	// Revocation event names emitted by stravin-auth that evict cached signing keys.
	EventGPGKeyRevoked        = "gpg_key.revoked"
	EventSSHSigningKeyRevoked = "ssh_signing_key.revoked"

	defaultSigningKeyTTL       = 5 * time.Minute
	defaultSigningKeyCacheSize = 4096
	defaultVerifiedMemoSize    = 16384
	maxResolveResponseBytes    = 64 << 10
	tenantHeaderName           = "X-Stravin-Tenant-ID"
)

// ErrSigningKeyNotFound is returned by SigningKeyResolver when no registered key matches.
var ErrSigningKeyNotFound = errors.New("hooks/wasm: signing key not found")

// SignatureResult is the structured result of get_signature_status_v3.
type SignatureResult struct {
	CommitOID      string          `json:"commit_oid"`
	Status         SignatureStatus `json:"status"`
	KeyFingerprint string          `json:"key_fingerprint,omitempty"`
	KeyType        string          `json:"key_type,omitempty"`
	PrincipalID    string          `json:"principal_id,omitempty"`
	Reason         string          `json:"reason,omitempty"`
}

// SigningKey describes a user/app signing key resolved from stravin-auth.
type SigningKey struct {
	TenantID       string `json:"tenant_id"`
	KeyFingerprint string `json:"key_fingerprint"`
	KeyType        string `json:"key_type"` // "ssh" | "gpg"
	PublicKey      string `json:"public_key"`
	PrincipalID    string `json:"principal_id"`
	Revoked        bool   `json:"revoked"`
	RevEpoch       uint64 `json:"rev_epoch,omitempty"`
}

// SigningKeyResolver fetches signing key metadata on cache miss (backed by stravin-auth).
type SigningKeyResolver interface {
	ResolveSigningKey(ctx context.Context, tenantID, keyFingerprint, keyType string) (SigningKey, error)
}

// PGPVerifier verifies an armored OpenPGP signature against a signed payload and public key.
type PGPVerifier interface {
	VerifyPGP(signedPayload, rawSignature, publicKeyArmored string) (bool, error)
}

// PGPVerifierFunc adapts a function to PGPVerifier.
type PGPVerifierFunc func(signedPayload, rawSignature, publicKeyArmored string) (bool, error)

// VerifyPGP invokes f.
func (f PGPVerifierFunc) VerifyPGP(signedPayload, rawSignature, publicKeyArmored string) (bool, error) {
	return f(signedPayload, rawSignature, publicKeyArmored)
}

// HTTPSigningKeyResolver calls stravin-auth POST /v1/auth/signing-keys/resolve.
type HTTPSigningKeyResolver struct {
	baseURL string
	client  *http.Client
}

// NewHTTPSigningKeyResolver constructs an HTTP resolver targeting stravin-auth.
func NewHTTPSigningKeyResolver(baseURL string, client *http.Client) *HTTPSigningKeyResolver {
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	return &HTTPSigningKeyResolver{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		client:  client,
	}
}

type resolveSigningKeysRequest struct {
	Fingerprint string `json:"fingerprint"`
}

type resolvedSigningKeyWire struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"` // "gpg" | "ssh"
	PrincipalID       string `json:"principal_id"`
	Fingerprint       string `json:"fingerprint"`
	GPGKeyID          string `json:"gpg_key_id,omitempty"`
	PublicKeyMaterial string `json:"public_key_material"`
	KeyRevEpoch       int64  `json:"key_rev_epoch"`
	Revoked           bool   `json:"revoked,omitempty"`
}

type resolveSigningKeysResponse struct {
	Keys []resolvedSigningKeyWire `json:"keys"`
}

// ResolveSigningKey queries stravin-auth POST /v1/auth/signing-keys/resolve.
func (r *HTTPSigningKeyResolver) ResolveSigningKey(ctx context.Context, tenantID, keyFingerprint, keyType string) (SigningKey, error) {
	body, err := json.Marshal(resolveSigningKeysRequest{
		Fingerprint: keyFingerprint,
	})
	if err != nil {
		return SigningKey{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.baseURL+"/v1/auth/signing-keys/resolve", bytes.NewReader(body))
	if err != nil {
		return SigningKey{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(tenantHeaderName, strings.TrimSpace(tenantID))

	resp, err := r.client.Do(req)
	if err != nil {
		return SigningKey{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return SigningKey{}, ErrSigningKeyNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return SigningKey{}, fmt.Errorf("hooks/wasm: signing-keys resolve returned status %d", resp.StatusCode)
	}
	var resolved resolveSigningKeysResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResolveResponseBytes)).Decode(&resolved); err != nil {
		return SigningKey{}, fmt.Errorf("hooks/wasm: decode signing key response: %w", err)
	}
	wantType := strings.TrimSpace(keyType)
	for _, k := range resolved.Keys {
		if wantType != "" && !strings.EqualFold(strings.TrimSpace(k.Kind), wantType) {
			continue
		}
		fp := strings.TrimSpace(k.Fingerprint)
		if fp == "" {
			fp = keyFingerprint
		}
		kind := strings.ToLower(strings.TrimSpace(k.Kind))
		if kind == "" {
			kind = strings.ToLower(wantType)
		}
		var revEpoch uint64
		if k.KeyRevEpoch > 0 {
			revEpoch = uint64(k.KeyRevEpoch)
		}
		return SigningKey{
			TenantID:       strings.TrimSpace(tenantID),
			KeyFingerprint: fp,
			KeyType:        kind,
			PublicKey:      k.PublicKeyMaterial,
			PrincipalID:    k.PrincipalID,
			Revoked:        k.Revoked,
			RevEpoch:       revEpoch,
		}, nil
	}
	return SigningKey{}, ErrSigningKeyNotFound
}

// RawCommitData pairs a commit OID with its raw Git commit object bytes for batch verification.
type RawCommitData struct {
	OIDHex string
	Raw    []byte
}

// BatchSignatureResult summarizes multi-commit signature verification.
type BatchSignatureResult struct {
	Results         []SignatureResult
	AllVerified     bool
	BudgetExceeded  bool
	DeferredRuleIDs []string
}

// SignatureVerifierConfig configures SignatureVerifier's in-process caches and backends.
type SignatureVerifierConfig struct {
	Resolver        SigningKeyResolver
	PGPVerifier     PGPVerifier
	KeyTTL          time.Duration
	MaxCachedKeys   int
	MaxVerifiedMemo int
}

type signingKeyCacheKey struct {
	tenantID    string
	fingerprint string
}

type cachedSigningKey struct {
	key       SigningKey
	expiresAt time.Time
}

type verifiedMemoKey struct {
	tenantID    string
	commitOID   string
	fingerprint string
	revEpoch    uint64
}

// SignatureVerifier verifies Git commit signatures natively in Go using an in-process
// revocation-aware signing-key cache (zero Valkey dependency) and
// (tenant_id, commit_oid, key_fingerprint, key_rev_epoch) -> VERIFIED memoization (ADR-0007 §5.3).
type SignatureVerifier struct {
	resolver        SigningKeyResolver
	pgpVerifier     PGPVerifier
	keyTTL          time.Duration
	maxCachedKeys   int
	maxVerifiedMemo int

	mu           sync.RWMutex
	keyCache     map[signingKeyCacheKey]cachedSigningKey
	revEpochs    map[signingKeyCacheKey]uint64
	verifiedMemo map[verifiedMemoKey]SignatureResult
}

// NewSignatureVerifier constructs a revocation-aware native signature verifier.
func NewSignatureVerifier(cfg SignatureVerifierConfig) *SignatureVerifier {
	ttl := cfg.KeyTTL
	if ttl <= 0 {
		ttl = defaultSigningKeyTTL
	}
	maxKeys := cfg.MaxCachedKeys
	if maxKeys <= 0 {
		maxKeys = defaultSigningKeyCacheSize
	}
	maxMemo := cfg.MaxVerifiedMemo
	if maxMemo <= 0 {
		maxMemo = defaultVerifiedMemoSize
	}
	return &SignatureVerifier{
		resolver:        cfg.Resolver,
		pgpVerifier:     cfg.PGPVerifier,
		keyTTL:          ttl,
		maxCachedKeys:   maxKeys,
		maxVerifiedMemo: maxMemo,
		keyCache:        make(map[signingKeyCacheKey]cachedSigningKey),
		revEpochs:       make(map[signingKeyCacheKey]uint64),
		verifiedMemo:    make(map[verifiedMemoKey]SignatureResult),
	}
}

// HandleRevocationEvent processes gpg_key.revoked / ssh_signing_key.revoked events
// by evicting the key from the in-process cache and advancing its revocation epoch.
func (v *SignatureVerifier) HandleRevocationEvent(eventType, tenantID, keyFingerprint string) {
	switch strings.TrimSpace(eventType) {
	case EventGPGKeyRevoked, EventSSHSigningKeyRevoked:
		v.RevokeKey(tenantID, keyFingerprint)
	}
}

// RevokeKey evicts a signing key from the in-process cache and increments its key_rev_epoch
// so any previously memoized (commit_oid, key_fingerprint, key_rev_epoch) -> VERIFIED entry
// is immediately invalidated.
func (v *SignatureVerifier) RevokeKey(tenantID, keyFingerprint string) {
	k := signingKeyCacheKey{tenantID: tenantID, fingerprint: keyFingerprint}
	v.mu.Lock()
	delete(v.keyCache, k)
	v.revEpochs[k]++
	v.mu.Unlock()
}

// VerifyCommit verifies the cryptographic signature of a single raw Git commit object.
func (v *SignatureVerifier) VerifyCommit(ctx context.Context, tenantID, commitOID string, rawCommit []byte) SignatureResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnknown, Reason: "verification budget exceeded"}
	}

	rawSig, signedPayload := extractCommitSignatureHeader(rawCommit)
	if rawSig == "" {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, Reason: "commit is unsigned"}
	}
	return v.verifyArmoredPayload(ctx, tenantID, commitOID, rawSig, signedPayload)
}

// VerifyTag verifies the cryptographic signature of a single raw Git annotated tag object
// (ADR-0007 §2.2 & §5.3). Annotated tag signatures appear as an ASCII-armored PGP or SSH
// signature appended directly after the tag message.
func (v *SignatureVerifier) VerifyTag(ctx context.Context, tenantID, tagOID string, rawTag []byte) SignatureResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return SignatureResult{CommitOID: tagOID, Status: SignatureUnknown, Reason: "verification budget exceeded"}
	}

	rawSig, signedPayload := extractTagSignature(rawTag)
	if rawSig == "" {
		return SignatureResult{CommitOID: tagOID, Status: SignatureUnverified, Reason: "tag is unsigned"}
	}
	return v.verifyArmoredPayload(ctx, tenantID, tagOID, rawSig, signedPayload)
}

func (v *SignatureVerifier) verifyArmoredPayload(ctx context.Context, tenantID, objectOID, rawSig, signedPayload string) SignatureResult {
	switch {
	case strings.Contains(rawSig, "-----BEGIN SSH SIGNATURE-----"):
		return v.verifySSHCommit(ctx, tenantID, objectOID, rawSig, signedPayload)
	case strings.Contains(rawSig, "-----BEGIN PGP SIGNATURE-----"):
		return v.verifyGPGCommit(ctx, tenantID, objectOID, rawSig, signedPayload)
	default:
		return SignatureResult{CommitOID: objectOID, Status: SignatureUnverified, Reason: "unsupported signature armor"}
	}
}

// HasTagSignature reports whether rawTag contains an embedded PGP or SSH signature block.
func HasTagSignature(rawTag []byte) bool {
	rawSig, _ := extractTagSignature(rawTag)
	return rawSig != ""
}

// ParseTagTarget extracts the target object OID hex and type ("commit", "tag", "tree", "blob")
// from the header of a raw Git annotated tag object.
func ParseTagTarget(rawTag []byte) (targetOIDHex, targetType string, ok bool) {
	header := rawTag
	if idx := bytes.Index(rawTag, []byte("\n\n")); idx >= 0 {
		header = rawTag[:idx]
	}
	for _, line := range bytes.Split(header, []byte("\n")) {
		if after, found := bytes.CutPrefix(line, []byte("object ")); found {
			targetOIDHex = strings.TrimSpace(string(after))
		} else if after, found := bytes.CutPrefix(line, []byte("type ")); found {
			targetType = strings.TrimSpace(string(after))
		}
	}
	return targetOIDHex, targetType, targetOIDHex != "" && targetType != ""
}

// VerifyCommitsBatch verifies multiple commits with bounded parallelism inside pool
// and applies ADR-0007 §5.4 over-cap degradation.
func (v *SignatureVerifier) VerifyCommitsBatch(
	ctx context.Context,
	pool *ContentPool,
	tenantID string,
	commits []RawCommitData,
	isProtectedRef bool,
	ruleID string,
) (BatchSignatureResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(commits) == 0 {
		return BatchSignatureResult{AllVerified: true}, nil
	}
	if pool == nil {
		pool = NewContentPool(ContentPoolConfig{})
	}
	runCtx, cancel := context.WithTimeout(ctx, pool.EffectiveContentBudget(0))
	defer cancel()

	results := make([]SignatureResult, len(commits))
	err := pool.RunBatch(runCtx, len(commits), func(workerCtx context.Context, idx int) error {
		res := v.VerifyCommit(workerCtx, tenantID, commits[idx].OIDHex, commits[idx].Raw)
		results[idx] = res
		if workerCtx.Err() != nil {
			return workerCtx.Err()
		}
		return nil
	})
	if err != nil && isBudgetError(runCtx, err) {
		if isProtectedRef {
			return BatchSignatureResult{Results: results, BudgetExceeded: true}, fmt.Errorf("%w: %w", ErrInlineEvaluationBudgetExceeded, err)
		}
		var deferred []string
		if ruleID != "" {
			deferred = []string{ruleID}
		}
		return BatchSignatureResult{
			Results:         results,
			AllVerified:     true,
			BudgetExceeded:  true,
			DeferredRuleIDs: deferred,
		}, nil
	}
	if err != nil {
		return BatchSignatureResult{Results: results}, err
	}

	allVerified := true
	for _, r := range results {
		if r.Status != SignatureVerified {
			allVerified = false
			break
		}
	}
	return BatchSignatureResult{
		Results:     results,
		AllVerified: allVerified,
	}, nil
}

func (v *SignatureVerifier) verifySSHCommit(ctx context.Context, tenantID, commitOID, rawSig, signedPayload string) SignatureResult {
	parsed, err := parseSSHSIG(rawSig)
	if err != nil {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyType: "ssh", Reason: err.Error()}
	}
	if parsed.namespace != "git" {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyType: "ssh", Reason: "unexpected sshsig namespace"}
	}
	fp := ssh.FingerprintSHA256(parsed.pubKey)
	epoch := v.currentRevEpoch(tenantID, fp)

	if memo, ok := v.lookupVerifiedMemo(tenantID, commitOID, fp, epoch); ok {
		return memo
	}

	key, status, reason := v.resolveKey(ctx, tenantID, fp, "ssh")
	if status != SignatureVerified {
		return SignatureResult{CommitOID: commitOID, Status: status, KeyFingerprint: fp, KeyType: "ssh", Reason: reason}
	}
	// If key came back with a higher rev epoch, track it.
	effectiveEpoch := max(epoch, key.RevEpoch)

	if !verifySSHSIGPayload(parsed, []byte(signedPayload)) {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyFingerprint: fp, KeyType: "ssh", Reason: "ssh signature cryptographic verification failed"}
	}
	if key.PublicKey != "" {
		regPub, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(key.PublicKey))
		if parseErr != nil || ssh.FingerprintSHA256(regPub) != fp {
			return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyFingerprint: fp, KeyType: "ssh", Reason: "registered ssh public key mismatch"}
		}
	}

	res := SignatureResult{
		CommitOID:      commitOID,
		Status:         SignatureVerified,
		KeyFingerprint: fp,
		KeyType:        "ssh",
		PrincipalID:    key.PrincipalID,
	}
	v.storeVerifiedMemo(tenantID, commitOID, fp, effectiveEpoch, res)
	return res
}

func (v *SignatureVerifier) verifyGPGCommit(ctx context.Context, tenantID, commitOID, rawSig, signedPayload string) SignatureResult {
	fp := extractPGPKeyHint(rawSig)
	if fp == "" {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyType: "gpg", Reason: "unable to extract pgp key fingerprint"}
	}
	epoch := v.currentRevEpoch(tenantID, fp)
	if memo, ok := v.lookupVerifiedMemo(tenantID, commitOID, fp, epoch); ok {
		return memo
	}

	key, status, reason := v.resolveKey(ctx, tenantID, fp, "gpg")
	if status != SignatureVerified {
		return SignatureResult{CommitOID: commitOID, Status: status, KeyFingerprint: fp, KeyType: "gpg", Reason: reason}
	}
	if v.pgpVerifier == nil {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnknown, KeyFingerprint: fp, KeyType: "gpg", Reason: "pgp verifier not configured"}
	}
	valid, err := v.pgpVerifier.VerifyPGP(signedPayload, rawSig, key.PublicKey)
	if err != nil {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyFingerprint: fp, KeyType: "gpg", Reason: err.Error()}
	}
	if !valid {
		return SignatureResult{CommitOID: commitOID, Status: SignatureUnverified, KeyFingerprint: fp, KeyType: "gpg", Reason: "gpg signature verification failed"}
	}

	res := SignatureResult{
		CommitOID:      commitOID,
		Status:         SignatureVerified,
		KeyFingerprint: fp,
		KeyType:        "gpg",
		PrincipalID:    key.PrincipalID,
	}
	v.storeVerifiedMemo(tenantID, commitOID, fp, max(epoch, key.RevEpoch), res)
	return res
}

func (v *SignatureVerifier) resolveKey(ctx context.Context, tenantID, fp, keyType string) (SigningKey, SignatureStatus, string) {
	ck := signingKeyCacheKey{tenantID: tenantID, fingerprint: fp}
	now := time.Now()

	v.mu.RLock()
	cached, ok := v.keyCache[ck]
	v.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		if cached.key.Revoked {
			return SigningKey{}, SignatureUnverified, "signing key revoked"
		}
		return cached.key, SignatureVerified, ""
	}

	if v.resolver == nil {
		return SigningKey{}, SignatureUnknown, "signing key resolver not configured"
	}
	key, err := v.resolver.ResolveSigningKey(ctx, tenantID, fp, keyType)
	if err != nil {
		if errors.Is(err, ErrSigningKeyNotFound) {
			return SigningKey{}, SignatureUnverified, "signing key not registered"
		}
		return SigningKey{}, SignatureUnknown, fmt.Sprintf("signing key resolver error: %v", err)
	}

	v.mu.Lock()
	if len(v.keyCache) >= v.maxCachedKeys {
		clear(v.keyCache)
	}
	v.keyCache[ck] = cachedSigningKey{key: key, expiresAt: now.Add(v.keyTTL)}
	if key.RevEpoch > v.revEpochs[ck] {
		v.revEpochs[ck] = key.RevEpoch
	}
	v.mu.Unlock()

	if key.Revoked {
		return SigningKey{}, SignatureUnverified, "signing key revoked"
	}
	return key, SignatureVerified, ""
}

func (v *SignatureVerifier) currentRevEpoch(tenantID, fp string) uint64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.revEpochs[signingKeyCacheKey{tenantID: tenantID, fingerprint: fp}]
}

func (v *SignatureVerifier) lookupVerifiedMemo(tenantID, commitOID, fp string, revEpoch uint64) (SignatureResult, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	res, ok := v.verifiedMemo[verifiedMemoKey{tenantID: tenantID, commitOID: commitOID, fingerprint: fp, revEpoch: revEpoch}]
	return res, ok
}

func (v *SignatureVerifier) storeVerifiedMemo(tenantID, commitOID, fp string, revEpoch uint64, res SignatureResult) {
	ck := signingKeyCacheKey{tenantID: tenantID, fingerprint: fp}
	v.mu.Lock()
	defer v.mu.Unlock()
	if revEpoch > v.revEpochs[ck] {
		v.revEpochs[ck] = revEpoch
	}
	if len(v.verifiedMemo) >= v.maxVerifiedMemo {
		clear(v.verifiedMemo)
	}
	v.verifiedMemo[verifiedMemoKey{tenantID: tenantID, commitOID: commitOID, fingerprint: fp, revEpoch: revEpoch}] = res
}

type parsedSSHSIG struct {
	pubKey    ssh.PublicKey
	namespace string
	reserved  string
	hashAlgo  string
	sig       ssh.Signature
}

func parseSSHSIG(armor string) (parsedSSHSIG, error) {
	var b64 strings.Builder
	inBody := false
	for _, line := range strings.Split(armor, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "-----BEGIN SSH SIGNATURE-----" {
			inBody = true
			continue
		}
		if trimmed == "-----END SSH SIGNATURE-----" {
			break
		}
		if inBody && trimmed != "" {
			b64.WriteString(trimmed)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return parsedSSHSIG{}, fmt.Errorf("invalid sshsig base64: %w", err)
	}
	if len(raw) < 6 || string(raw[:6]) != "SSHSIG" {
		return parsedSSHSIG{}, errors.New("invalid sshsig magic")
	}

	var wire struct {
		Version   uint32
		PubKey    []byte
		Namespace string
		Reserved  string
		HashAlgo  string
		Signature []byte
	}
	if err := ssh.Unmarshal(raw[6:], &wire); err != nil {
		return parsedSSHSIG{}, fmt.Errorf("malformed sshsig blob: %w", err)
	}
	if wire.Version != 1 {
		return parsedSSHSIG{}, fmt.Errorf("unsupported sshsig version %d", wire.Version)
	}
	pub, err := ssh.ParsePublicKey(wire.PubKey)
	if err != nil {
		return parsedSSHSIG{}, fmt.Errorf("invalid sshsig public key: %w", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(wire.Signature, &sig); err != nil {
		return parsedSSHSIG{}, fmt.Errorf("invalid sshsig signature: %w", err)
	}
	return parsedSSHSIG{
		pubKey:    pub,
		namespace: wire.Namespace,
		reserved:  wire.Reserved,
		hashAlgo:  wire.HashAlgo,
		sig:       sig,
	}, nil
}

func verifySSHSIGPayload(p parsedSSHSIG, message []byte) bool {
	var digest []byte
	switch p.hashAlgo {
	case "sha256":
		sum := sha256.Sum256(message)
		digest = sum[:]
	case "sha512":
		sum := sha512.Sum512(message)
		digest = sum[:]
	default:
		return false
	}
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	signed.Write(ssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{
		Namespace: p.namespace,
		Reserved:  p.reserved,
		HashAlgo:  p.hashAlgo,
		Hash:      digest,
	}))
	return p.pubKey.Verify(signed.Bytes(), &p.sig) == nil
}

// extractCommitSignatureHeader extracts the raw gpgsig/gpgsig-sha256 armor and exact
// signed commit payload (with the signature header removed) from a raw Git commit object.
func extractCommitSignatureHeader(raw []byte) (rawSig, signedPayload string) {
	if len(raw) == 0 {
		return "", ""
	}
	var headerSection, bodySection []byte
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		headerSection = raw[:idx+1]
		bodySection = raw[idx+1:]
	} else {
		headerSection = raw
	}

	var (
		sigBuf     bytes.Buffer
		payloadBuf bytes.Buffer
		inSig      bool
		foundSig   bool
	)

	rem := headerSection
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl >= 0 {
			line = rem[:nl+1]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}

		if inSig {
			if len(line) > 0 && line[0] == ' ' {
				sigBuf.Write(line[1:])
				continue
			}
			inSig = false
		}

		if after, ok := bytes.CutPrefix(line, []byte("gpgsig ")); ok {
			foundSig = true
			inSig = true
			sigBuf.Write(after)
			continue
		}
		if after, ok := bytes.CutPrefix(line, []byte("gpgsig-sha256 ")); ok {
			foundSig = true
			inSig = true
			sigBuf.Write(after)
			continue
		}

		payloadBuf.Write(line)
	}

	if !foundSig {
		return "", ""
	}
	payloadBuf.Write(bodySection)
	return strings.TrimRight(sigBuf.String(), "\n"), payloadBuf.String()
}

// extractTagSignature splits a raw Git annotated tag object into its embedded
// PGP/SSH signature armor and the exact signed tag payload preceding the armor.
func extractTagSignature(raw []byte) (rawSig, signedPayload string) {
	if len(raw) == 0 {
		return "", ""
	}
	markers := [][]byte{
		[]byte("-----BEGIN SSH SIGNATURE-----"),
		[]byte("-----BEGIN PGP SIGNATURE-----"),
	}
	bestIdx := -1
	for _, m := range markers {
		if idx := bytes.Index(raw, m); idx >= 0 && (bestIdx < 0 || idx < bestIdx) {
			// Marker must start at beginning of a line (or start of buffer).
			if idx == 0 || raw[idx-1] == '\n' {
				bestIdx = idx
			}
		}
	}
	if bestIdx < 0 {
		return "", ""
	}
	return strings.TrimRight(string(raw[bestIdx:]), "\n"), string(raw[:bestIdx])
}

// extractPGPKeyHint extracts an explicit KeyID armor header when present, or parses
// the ASCII-armored RFC 4880/9580 OpenPGP signature packet for its Issuer Fingerprint
// (subpacket 33), Issuer Key ID (subpacket 16), or v3 signer key ID.
func extractPGPKeyHint(rawSig string) string {
	for _, line := range strings.Split(rawSig, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "KeyID:"); ok {
			if id := strings.TrimSpace(after); id != "" {
				return id
			}
		}
	}
	rawPacket, ok := decodePGPArmorBody(rawSig)
	if !ok {
		return ""
	}
	sigBody, ok := parseOpenPGPSignaturePacketBody(rawPacket)
	if !ok {
		return ""
	}
	return extractOpenPGPIssuerHint(sigBody)
}

func decodePGPArmorBody(armor string) ([]byte, bool) {
	var b64 strings.Builder
	inBlock := false
	inBody := false
	for _, line := range strings.Split(armor, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inBlock {
			if trimmed == "-----BEGIN PGP SIGNATURE-----" {
				inBlock = true
			}
			continue
		}
		if trimmed == "-----END PGP SIGNATURE-----" {
			break
		}
		if !inBody {
			if trimmed == "" {
				inBody = true
				continue
			}
			if strings.Contains(trimmed, ":") {
				continue
			}
			inBody = true
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "=") {
			// RFC 4880 §6.2 CRC24 line starts with '=' and terminates base64 payload.
			if strings.HasPrefix(trimmed, "=") {
				break
			}
			continue
		}
		b64.WriteString(trimmed)
	}
	if b64.Len() == 0 {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

func parseOpenPGPSignaturePacketBody(raw []byte) ([]byte, bool) {
	if len(raw) < 2 || raw[0]&0x80 == 0 {
		return nil, false
	}
	var (
		tag      byte
		bodyOff  int
		bodyLen  int
		indefLen bool
	)
	if raw[0]&0x40 != 0 {
		// New format packet header (RFC 4880 §4.2.2).
		tag = raw[0] & 0x3f
		l0 := raw[1]
		switch {
		case l0 < 192:
			bodyLen = int(l0)
			bodyOff = 2
		case l0 <= 223:
			if len(raw) < 3 {
				return nil, false
			}
			bodyLen = ((int(l0) - 192) << 8) + int(raw[2]) + 192
			bodyOff = 3
		case l0 == 255:
			if len(raw) < 6 {
				return nil, false
			}
			bodyLen = int(binary.BigEndian.Uint32(raw[2:6]))
			bodyOff = 6
		default:
			// Partial body length (224..254): first chunk length is 1 << (l0 & 0x1f).
			bodyLen = 1 << (l0 & 0x1f)
			bodyOff = 2
		}
	} else {
		// Old format packet header (RFC 4880 §4.2.1).
		tag = (raw[0] >> 2) & 0x0f
		switch raw[0] & 0x03 {
		case 0:
			bodyLen = int(raw[1])
			bodyOff = 2
		case 1:
			if len(raw) < 3 {
				return nil, false
			}
			bodyLen = int(binary.BigEndian.Uint16(raw[1:3]))
			bodyOff = 3
		case 2:
			if len(raw) < 5 {
				return nil, false
			}
			bodyLen = int(binary.BigEndian.Uint32(raw[1:5]))
			bodyOff = 5
		case 3:
			bodyOff = 1
			indefLen = true
		}
	}
	// Packet tag 2 is an OpenPGP Signature Packet.
	if tag != 2 || bodyOff > len(raw) {
		return nil, false
	}
	if indefLen || bodyOff+bodyLen > len(raw) {
		return raw[bodyOff:], true
	}
	return raw[bodyOff : bodyOff+bodyLen], true
}

func extractOpenPGPIssuerHint(sigBody []byte) string {
	if len(sigBody) == 0 {
		return ""
	}
	switch sigBody[0] {
	case 3:
		// RFC 4880 §5.2.2: version(1), hashedLen(1 == 5), sigType(1), creation(4), signerKeyID(8).
		if len(sigBody) < 15 || sigBody[1] != 5 {
			return ""
		}
		return strings.ToUpper(hex.EncodeToString(sigBody[7:15]))
	case 4:
		// RFC 4880 §5.2.3: version(1), sigType(1), pubAlgo(1), hashAlgo(1), hashedLen(2), hashedSub, unhashedLen(2), unhashedSub.
		if len(sigBody) < 6 {
			return ""
		}
		hashedLen := int(binary.BigEndian.Uint16(sigBody[4:6]))
		hashedEnd := 6 + hashedLen
		if hashedEnd > len(sigBody) {
			return ""
		}
		fp, keyID := scanOpenPGPSubpackets(sigBody[6:hashedEnd])
		if fp != "" {
			return fp
		}
		if hashedEnd+2 <= len(sigBody) {
			unhashedLen := int(binary.BigEndian.Uint16(sigBody[hashedEnd : hashedEnd+2]))
			unhashedEnd := hashedEnd + 2 + unhashedLen
			if unhashedEnd <= len(sigBody) {
				ufp, uKeyID := scanOpenPGPSubpackets(sigBody[hashedEnd+2 : unhashedEnd])
				if ufp != "" {
					return ufp
				}
				if keyID == "" {
					keyID = uKeyID
				}
			}
		}
		return keyID
	case 6:
		// RFC 9580 v6: version(1), sigType(1), pubAlgo(1), hashAlgo(1), hashedLen(4), hashedSub, unhashedLen(4), unhashedSub.
		if len(sigBody) < 8 {
			return ""
		}
		hashedLen := int(binary.BigEndian.Uint32(sigBody[4:8]))
		hashedEnd := 8 + hashedLen
		if hashedLen < 0 || hashedEnd > len(sigBody) {
			return ""
		}
		fp, keyID := scanOpenPGPSubpackets(sigBody[8:hashedEnd])
		if fp != "" {
			return fp
		}
		if hashedEnd+4 <= len(sigBody) {
			unhashedLen := int(binary.BigEndian.Uint32(sigBody[hashedEnd : hashedEnd+4]))
			unhashedEnd := hashedEnd + 4 + unhashedLen
			if unhashedLen >= 0 && unhashedEnd <= len(sigBody) {
				ufp, uKeyID := scanOpenPGPSubpackets(sigBody[hashedEnd+4 : unhashedEnd])
				if ufp != "" {
					return ufp
				}
				if keyID == "" {
					keyID = uKeyID
				}
			}
		}
		return keyID
	default:
		return ""
	}
}

func scanOpenPGPSubpackets(data []byte) (fingerprint, keyID string) {
	pos := 0
	for pos < len(data) {
		var subLen int
		l0 := data[pos]
		switch {
		case l0 < 192:
			subLen = int(l0)
			pos++
		case l0 < 255:
			if pos+1 >= len(data) {
				return fingerprint, keyID
			}
			subLen = ((int(l0) - 192) << 8) + int(data[pos+1]) + 192
			pos += 2
		default:
			if pos+4 >= len(data) {
				return fingerprint, keyID
			}
			subLen = int(binary.BigEndian.Uint32(data[pos+1 : pos+5]))
			pos += 5
		}
		if subLen <= 0 || pos+subLen > len(data) {
			return fingerprint, keyID
		}
		subType := data[pos] & 0x7f
		payload := data[pos+1 : pos+subLen]
		pos += subLen

		switch subType {
		case 33: // Issuer Fingerprint: keyVersion(1) + fingerprint bytes.
			if fingerprint == "" && len(payload) >= 21 {
				fingerprint = strings.ToUpper(hex.EncodeToString(payload[1:]))
			}
		case 16: // Issuer Key ID: 8 bytes.
			if keyID == "" && len(payload) == 8 {
				keyID = strings.ToUpper(hex.EncodeToString(payload))
			}
		}
	}
	return fingerprint, keyID
}
