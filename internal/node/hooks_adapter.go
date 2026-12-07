package node

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

// WasmBlobStore is the narrow S3 seam for fetching content-addressed Wasm hook binaries.
// *s3.Store satisfies this interface directly.
type WasmBlobStore interface {
	GetWasmHook(ctx context.Context, wasmSHA256 string) ([]byte, error)
}

// HookPolicyStore is the narrow DynamoDB seam for loading effective Tier 1 Wasm hooks.
// *ddb.Repository satisfies this interface directly.
type HookPolicyStore interface {
	GetEffectiveHooks(ctx context.Context, repo tenant.RepoKey, orgID string) ([]ddb.HookConfig, error)
}

// HookChainPolicyStore is an optional extension of HookPolicyStore for ordered
// ancestor org chain resolution [root_org, parent_orgs..., direct_org, repo].
// *ddb.Repository satisfies this interface directly.
type HookChainPolicyStore interface {
	GetEffectiveHooksChain(ctx context.Context, repo tenant.RepoKey, ancestorOrgIDs []string) ([]ddb.HookConfig, error)
}

// s3WasmLoader adapts WasmBlobStore to wasm.WasmLoader (GoF Adapter).
type s3WasmLoader struct {
	store WasmBlobStore
}

var _ wasm.WasmLoader = (*s3WasmLoader)(nil)

// NewS3WasmLoader wraps an S3 store as a wasm.WasmLoader.
func NewS3WasmLoader(store WasmBlobStore) wasm.WasmLoader {
	return &s3WasmLoader{store: store}
}

func (l *s3WasmLoader) LoadWasm(ctx context.Context, sha256Hex string) ([]byte, error) {
	if l.store == nil {
		return nil, wasm.ErrMissingArtifact
	}
	return l.store.GetWasmHook(ctx, sha256Hex)
}

// ddbHookConfigStore adapts HookPolicyStore to wasm.HookConfigStore (GoF Adapter).
type ddbHookConfigStore struct {
	store HookPolicyStore
}

var (
	_ wasm.HookConfigStore      = (*ddbHookConfigStore)(nil)
	_ wasm.HookChainConfigStore = (*ddbHookConfigStore)(nil)
)

// NewDDBHookConfigStore wraps a DynamoDB repository as a wasm.HookConfigStore.
func NewDDBHookConfigStore(store HookPolicyStore) wasm.HookConfigStore {
	return &ddbHookConfigStore{store: store}
}

const (
	defaultHookConfigCacheTTL     = 5 * time.Second
	defaultHookConfigCacheMaxSize = 4096
)

type cachedHookEntry struct {
	hooks     []wasm.HookConfig
	expiresAt time.Time
}

// CachedDDBHookConfigStore decorates ddbHookConfigStore with a bounded short-TTL
// RAM cache so warm pushes perform 0 DynamoDB reads when checking for custom Wasm
// hooks (ADR-0007 §5.2, §8.1). Errors are never cached (fail-closed).
type CachedDDBHookConfigStore struct {
	inner   *ddbHookConfigStore
	ttl     time.Duration
	maxSize int
	now     func() time.Time

	mu      sync.RWMutex
	entries map[string]cachedHookEntry
}

var (
	_ wasm.HookConfigStore      = (*CachedDDBHookConfigStore)(nil)
	_ wasm.HookChainConfigStore = (*CachedDDBHookConfigStore)(nil)
)

// NewCachedDDBHookConfigStore wraps store with a bounded TTL cache for custom
// Wasm hook lookups. If ttl <= 0, defaults to 5s matching PolicyCache refresh cadence.
func NewCachedDDBHookConfigStore(store HookPolicyStore, ttl time.Duration) *CachedDDBHookConfigStore {
	if ttl <= 0 {
		ttl = defaultHookConfigCacheTTL
	}
	return &CachedDDBHookConfigStore{
		inner:   &ddbHookConfigStore{store: store},
		ttl:     ttl,
		maxSize: defaultHookConfigCacheMaxSize,
		now:     time.Now,
		entries: make(map[string]cachedHookEntry),
	}
}

// InvalidateAll clears all cached hook-chain entries.
func (c *CachedDDBHookConfigStore) InvalidateAll() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

func (c *CachedDDBHookConfigStore) ListHooks(ctx context.Context, tenantID, repoID, orgID string) ([]wasm.HookConfig, error) {
	key := "single|" + tenantID + "|" + repoID + "|" + orgID
	if hooks, ok := c.get(key); ok {
		return hooks, nil
	}
	hooks, err := c.inner.ListHooks(ctx, tenantID, repoID, orgID)
	if err != nil {
		return nil, err
	}
	c.put(key, hooks)
	return hooks, nil
}

func (c *CachedDDBHookConfigStore) ListHooksForChain(ctx context.Context, tenantID, repoID string, ancestorOrgIDs []string) ([]wasm.HookConfig, error) {
	key := "chain|" + tenantID + "|" + repoID + "|" + strings.Join(ancestorOrgIDs, ",")
	if hooks, ok := c.get(key); ok {
		return hooks, nil
	}
	hooks, err := c.inner.ListHooksForChain(ctx, tenantID, repoID, ancestorOrgIDs)
	if err != nil {
		return nil, err
	}
	c.put(key, hooks)
	return hooks, nil
}

func (c *CachedDDBHookConfigStore) get(key string) ([]wasm.HookConfig, bool) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return entry.hooks, true
}

func (c *CachedDDBHookConfigStore) put(key string, hooks []wasm.HookConfig) {
	cloned := append([]wasm.HookConfig(nil), hooks...)
	exp := c.now().Add(c.ttl)
	c.mu.Lock()
	if len(c.entries) >= c.maxSize {
		clear(c.entries)
	}
	c.entries[key] = cachedHookEntry{hooks: cloned, expiresAt: exp}
	c.mu.Unlock()
}

func (s *ddbHookConfigStore) ListHooks(ctx context.Context, tenantID, repoID, orgID string) ([]wasm.HookConfig, error) {
	if s.store == nil {
		return nil, nil
	}
	rk, err := tenant.NewRepoKey(tenantID, repoID)
	if err != nil {
		return nil, err
	}
	ddbHooks, err := s.store.GetEffectiveHooks(ctx, rk, orgID)
	if err != nil {
		if errors.Is(err, ddb.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return convertDDBHooks(ddbHooks), nil
}

func (s *ddbHookConfigStore) ListHooksForChain(ctx context.Context, tenantID, repoID string, ancestorOrgIDs []string) ([]wasm.HookConfig, error) {
	if s.store == nil {
		return nil, nil
	}
	rk, err := tenant.NewRepoKey(tenantID, repoID)
	if err != nil {
		return nil, err
	}
	var ddbHooks []ddb.HookConfig
	if chainStore, ok := s.store.(HookChainPolicyStore); ok {
		ddbHooks, err = chainStore.GetEffectiveHooksChain(ctx, rk, ancestorOrgIDs)
	} else {
		directOrg := ""
		if len(ancestorOrgIDs) > 0 {
			directOrg = ancestorOrgIDs[len(ancestorOrgIDs)-1]
		}
		ddbHooks, err = s.store.GetEffectiveHooks(ctx, rk, directOrg)
	}
	if err != nil {
		if errors.Is(err, ddb.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return convertDDBHooks(ddbHooks), nil
}

func convertDDBHooks(ddbHooks []ddb.HookConfig) []wasm.HookConfig {
	out := make([]wasm.HookConfig, 0, len(ddbHooks))
	for _, h := range ddbHooks {
		out = append(out, wasm.HookConfig{
			HookID:        h.HookID,
			WasmSHA256:    h.WasmSHA256,
			RefGlob:       h.RefGlob,
			TimeoutMS:     h.TimeoutMS,
			MemoryLimitMB: h.MemoryLimitMB,
			FailMode:      wasm.FailMode(h.FailMode),
		})
	}
	return out
}

// packObjectReaderAdapter adapts pack.ObjectReader to wasm.ObjectReader (GoF Adapter).
type packObjectReaderAdapter struct {
	inner       pack.ObjectReader
	sigVerifier *wasm.SignatureVerifier
	tenantID    string
}

var (
	_ wasm.ObjectReader          = (*packObjectReaderAdapter)(nil)
	_ wasm.ContextDiffTreeReader = (*packObjectReaderAdapter)(nil)
	_ wasm.DualHashObjectReader  = (*packObjectReaderAdapter)(nil)
	_ wasm.NewObjectReader       = (*packObjectReaderAdapter)(nil)
	_ wasm.PagedCommitReader     = (*packObjectReaderAdapter)(nil)
	_ wasm.SignatureStatusReader = (*packObjectReaderAdapter)(nil)
)

type packContextDiffTreeReader interface {
	DiffTreeContext(ctx context.Context, oldTreeOID, newTreeOID pack.OID, limit uint32) ([]pack.TreeChange, error)
}

type packNewObjectReader interface {
	WalkNewObjects(ctx context.Context, fn func(pack.NewObjectEntry) error) error
	ListNewObjects(ctx context.Context, cursor string, limit uint32) (pack.NewObjectPage, error)
}

type packPagedCommitReader interface {
	ListNewCommitsPaged(ctx context.Context, oldOID, newOID pack.OID, cursor string, limit uint32) (pack.CommitPage, error)
}

// NewPackObjectReaderAdapter wraps a pack.ObjectReader for HookHostABI consumption.
func NewPackObjectReaderAdapter(inner pack.ObjectReader) wasm.ObjectReader {
	if inner == nil {
		return nil
	}
	return &packObjectReaderAdapter{inner: inner}
}

// NewPackObjectReaderAdapterWithSignatures wraps a pack.ObjectReader with native commit
// signature verification for HookHostABI v3 get_signature_status_v3 calls.
func NewPackObjectReaderAdapterWithSignatures(inner pack.ObjectReader, sigVerifier *wasm.SignatureVerifier, tenantID string) wasm.ObjectReader {
	if inner == nil {
		return nil
	}
	return &packObjectReaderAdapter{
		inner:       inner,
		sigVerifier: sigVerifier,
		tenantID:    tenantID,
	}
}

func (a *packObjectReaderAdapter) ListNewCommits(oldOID, newOID [20]byte, limit uint32) ([]wasm.CommitMeta, error) {
	commits, err := a.inner.ListNewCommits(pack.OIDFromSHA1(oldOID), pack.OIDFromSHA1(newOID), limit)
	if err != nil {
		return nil, err
	}
	return convertCommits(commits), nil
}

func (a *packObjectReaderAdapter) ListNewCommitsByHex(oldOIDHex, newOIDHex string, limit uint32) ([]wasm.CommitMeta, error) {
	oldOID, err := pack.ParseOID(oldOIDHex)
	if err != nil {
		return nil, err
	}
	newOID, err := pack.ParseOID(newOIDHex)
	if err != nil {
		return nil, err
	}
	commits, err := a.inner.ListNewCommits(oldOID, newOID, limit)
	if err != nil {
		return nil, err
	}
	return convertCommits(commits), nil
}

func (a *packObjectReaderAdapter) DiffTree(oldTreeOID, newTreeOID [20]byte, limit uint32) ([]wasm.TreeChange, error) {
	changes, err := a.inner.DiffTree(pack.OIDFromSHA1(oldTreeOID), pack.OIDFromSHA1(newTreeOID), limit)
	if err != nil {
		return nil, err
	}
	return convertTreeChanges(changes), nil
}

func (a *packObjectReaderAdapter) DiffTreeContext(ctx context.Context, oldTreeOID, newTreeOID [20]byte, limit uint32) ([]wasm.TreeChange, error) {
	return a.diffTreeOIDs(ctx, pack.OIDFromSHA1(oldTreeOID), pack.OIDFromSHA1(newTreeOID), limit)
}

func (a *packObjectReaderAdapter) DiffTreeByHex(ctx context.Context, oldTreeOIDHex, newTreeOIDHex string, limit uint32) ([]wasm.TreeChange, error) {
	oldOID, err := pack.ParseOID(oldTreeOIDHex)
	if err != nil {
		return nil, err
	}
	newOID, err := pack.ParseOID(newTreeOIDHex)
	if err != nil {
		return nil, err
	}
	return a.diffTreeOIDs(ctx, oldOID, newOID, limit)
}

func (a *packObjectReaderAdapter) diffTreeOIDs(ctx context.Context, oldTreeOID, newTreeOID pack.OID, limit uint32) ([]wasm.TreeChange, error) {
	var (
		changes []pack.TreeChange
		err     error
	)
	if ctxReader, ok := a.inner.(packContextDiffTreeReader); ok {
		changes, err = ctxReader.DiffTreeContext(ctx, oldTreeOID, newTreeOID, limit)
	} else {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		changes, err = a.inner.DiffTree(oldTreeOID, newTreeOID, limit)
	}
	if err != nil {
		return nil, err
	}
	return convertTreeChanges(changes), nil
}

func convertCommits(commits []pack.CommitMeta) []wasm.CommitMeta {
	out := make([]wasm.CommitMeta, 0, len(commits))
	for _, c := range commits {
		parents := make([][20]byte, 0, len(c.Parents))
		parentHexes := make([]string, 0, len(c.Parents))
		for _, p := range c.Parents {
			if raw, ok := p.SHA1Bytes(); ok {
				parents = append(parents, raw)
			}
			parentHexes = append(parentHexes, p.String())
		}
		oidRaw, _ := c.OID.SHA1Bytes()
		treeRaw, _ := c.TreeOID.SHA1Bytes()
		out = append(out, wasm.CommitMeta{
			OID:         oidRaw,
			TreeOID:     treeRaw,
			Parents:     parents,
			OIDHex:      c.OID.String(),
			TreeOIDHex:  c.TreeOID.String(),
			ParentHexes: parentHexes,
			Author: wasm.Signature{
				Name:  c.Author.Name,
				Email: c.Author.Email,
				When:  c.Author.When,
				Raw:   c.Author.Raw,
			},
			Committer: wasm.Signature{
				Name:  c.Committer.Name,
				Email: c.Committer.Email,
				When:  c.Committer.When,
				Raw:   c.Committer.Raw,
			},
			Message: c.Message,
		})
	}
	return out
}

func convertTreeChanges(changes []pack.TreeChange) []wasm.TreeChange {
	out := make([]wasm.TreeChange, 0, len(changes))
	for _, ch := range changes {
		oldRaw, _ := ch.OldOID.SHA1Bytes()
		newRaw, _ := ch.NewOID.SHA1Bytes()
		out = append(out, wasm.TreeChange{
			Path:      ch.Path,
			Kind:      wasm.ChangeKind(ch.Kind),
			OldMode:   ch.OldMode,
			NewMode:   ch.NewMode,
			OldOID:    oldRaw,
			NewOID:    newRaw,
			OldOIDHex: ch.OldOID.String(),
			NewOIDHex: ch.NewOID.String(),
			OldSize:   ch.OldSize,
			NewSize:   ch.NewSize,
		})
	}
	return out
}

func (a *packObjectReaderAdapter) ReadBlobChunk(blobOID [20]byte, offset uint64, maxBytes uint32) ([]byte, error) {
	return a.inner.ReadBlobChunk(pack.OIDFromSHA1(blobOID), offset, maxBytes)
}

func (a *packObjectReaderAdapter) ReadBlobChunkByHex(blobOIDHex string, offset uint64, maxBytes uint32) ([]byte, error) {
	oid, err := pack.ParseOID(blobOIDHex)
	if err != nil {
		return nil, err
	}
	return a.inner.ReadBlobChunk(oid, offset, maxBytes)
}

func (a *packObjectReaderAdapter) WalkNewObjects(ctx context.Context, fn func(wasm.NewObjectEntry) error) error {
	r, ok := a.inner.(packNewObjectReader)
	if !ok {
		return nil
	}
	return r.WalkNewObjects(ctx, func(e pack.NewObjectEntry) error {
		return fn(wasm.NewObjectEntry{
			OIDHex:    e.OID.String(),
			Path:      e.Path,
			Type:      e.Type.String(),
			Mode:      e.Mode,
			SizeBytes: e.SizeBytes,
		})
	})
}

func (a *packObjectReaderAdapter) ListNewObjects(ctx context.Context, cursor string, limit uint32) (wasm.NewObjectPage, error) {
	r, ok := a.inner.(packNewObjectReader)
	if !ok {
		return wasm.NewObjectPage{}, nil
	}
	page, err := r.ListNewObjects(ctx, cursor, limit)
	if err != nil {
		return wasm.NewObjectPage{}, err
	}
	objs := make([]wasm.NewObjectEntry, 0, len(page.Objects))
	for _, e := range page.Objects {
		objs = append(objs, wasm.NewObjectEntry{
			OIDHex:    e.OID.String(),
			Path:      e.Path,
			Type:      e.Type.String(),
			Mode:      e.Mode,
			SizeBytes: e.SizeBytes,
		})
	}
	return wasm.NewObjectPage{
		Objects:    objs,
		NextCursor: page.NextCursor,
		HasMore:    page.HasMore,
	}, nil
}

func (a *packObjectReaderAdapter) ListNewCommitsPaged(ctx context.Context, oldOIDHex, newOIDHex, cursor string, limit uint32) (wasm.CommitPage, error) {
	oldOID, err := pack.ParseOID(oldOIDHex)
	if err != nil {
		return wasm.CommitPage{}, err
	}
	newOID, err := pack.ParseOID(newOIDHex)
	if err != nil {
		return wasm.CommitPage{}, err
	}
	r, ok := a.inner.(packPagedCommitReader)
	if !ok {
		commits, listErr := a.inner.ListNewCommits(oldOID, newOID, limit)
		if listErr != nil {
			return wasm.CommitPage{}, listErr
		}
		return wasm.CommitPage{Commits: convertCommits(commits)}, nil
	}
	page, err := r.ListNewCommitsPaged(ctx, oldOID, newOID, cursor, limit)
	if err != nil {
		return wasm.CommitPage{}, err
	}
	return wasm.CommitPage{
		Commits:    convertCommits(page.Commits),
		NextCursor: page.NextCursor,
		HasMore:    page.HasMore,
	}, nil
}

func (a *packObjectReaderAdapter) GetSignatureStatus(ctx context.Context, objectOIDHex string) (wasm.SignatureResult, error) {
	if a.sigVerifier == nil {
		return wasm.SignatureResult{
			CommitOID: objectOIDHex,
			Status:    wasm.SignatureUnknown,
			Reason:    "signature verifier not configured",
		}, nil
	}
	return a.verifyObjectSignature(ctx, objectOIDHex, 0)
}

const maxTagPeelDepth = 8

func (a *packObjectReaderAdapter) verifyObjectSignature(ctx context.Context, objectOIDHex string, depth int) (wasm.SignatureResult, error) {
	if depth > maxTagPeelDepth {
		return wasm.SignatureResult{
			CommitOID: objectOIDHex,
			Status:    wasm.SignatureUnverified,
			Reason:    "nested tag depth exceeded",
		}, nil
	}
	oid, err := pack.ParseOID(objectOIDHex)
	if err != nil {
		return wasm.SignatureResult{}, err
	}
	typ, raw, err := a.inner.ReadObject(oid)
	if err != nil {
		return wasm.SignatureResult{
			CommitOID: objectOIDHex,
			Status:    wasm.SignatureUnknown,
			Reason:    err.Error(),
		}, nil
	}
	switch typ {
	case pack.ObjCommit:
		return a.sigVerifier.VerifyCommit(ctx, a.tenantID, objectOIDHex, raw), nil
	case pack.ObjTag:
		if wasm.HasTagSignature(raw) {
			return a.sigVerifier.VerifyTag(ctx, a.tenantID, objectOIDHex, raw), nil
		}
		// ADR-0007 §2.2: unsigned annotated tag may still satisfy required_signatures
		// if its peeled target commit carries a verified signature.
		targetOID, targetType, ok := wasm.ParseTagTarget(raw)
		if !ok || (targetType != "commit" && targetType != "tag") {
			return wasm.SignatureResult{
				CommitOID: objectOIDHex,
				Status:    wasm.SignatureUnverified,
				Reason:    "annotated tag is unsigned and has no verifiable target commit",
			}, nil
		}
		return a.verifyObjectSignature(ctx, targetOID, depth+1)
	default:
		return wasm.SignatureResult{
			CommitOID: objectOIDHex,
			Status:    wasm.SignatureUnverified,
			Reason:    "object is neither commit nor annotated tag",
		}, nil
	}
}
