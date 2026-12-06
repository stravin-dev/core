package ruleset

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultRefreshInterval is the ADR-0007 §5.2 active-working-set pointer refresh cadence.
	DefaultRefreshInterval = 5 * time.Second
	// DefaultIdleWindow bounds the active working set (ADR-0007 §5.2: 5-15 min).
	DefaultIdleWindow = 10 * time.Minute
	// DefaultMaxActiveScopes caps the number of active scopes refreshed per node.
	DefaultMaxActiveScopes = 4096
	// DefaultMaxCachedDocs caps the number of compiled PolicyData documents in RAM.
	DefaultMaxCachedDocs = 4096
	// defaultRefreshTimeout bounds each background BatchGetItem refresh cycle.
	defaultRefreshTimeout = 4 * time.Second
)

// ErrPointerNotFound indicates no RULESET_POLICY pointer exists for a scope.
var ErrPointerNotFound = errors.New("hooks/ruleset: policy pointer not found")

// PolicyPointer is the DynamoDB pointer metadata for a scope's PolicyData document.
type PolicyPointer struct {
	Scope        ScopeKey
	BundleSHA256 string
	S3Key        string
}

// PointerStore is the narrow DynamoDB seam used by PolicyCache.
type PointerStore interface {
	GetRulesetPolicy(ctx context.Context, scope ScopeKey) (PolicyPointer, error)
	BatchGetRulesetPolicies(ctx context.Context, scopes []ScopeKey) (map[ScopeKey]PolicyPointer, error)
}

// DocumentStore is the narrow S3 seam for loading signed PolicyData envelopes by bundle_sha256.
type DocumentStore interface {
	GetRulesetPolicy(ctx context.Context, bundleSHA256 string) ([]byte, error)
}

// PolicyCacheConfig configures a node-local PolicyCache.
type PolicyCacheConfig struct {
	Pointers        PointerStore
	Documents       DocumentStore
	Verifier        *EnvelopeVerifier
	RefreshInterval time.Duration
	RefreshJitter   time.Duration
	IdleWindow      time.Duration
	MaxActiveScopes int
	MaxCachedDocs   int
	Now             func() time.Time
	Logger          *slog.Logger
}

type docCacheKey struct {
	ScopeKey
	BundleSHA256 string
}

type activeScopeEntry struct {
	scope        ScopeKey
	elem         *list.Element
	lastAccessed atomic.Int64 // unix nanos; updated atomically on warm hits
	bundleSHA256 string
	compiled     *CompiledPolicy
}

type cachedDocEntry struct {
	key      docCacheKey
	elem     *list.Element
	compiled *CompiledPolicy
}

// PolicyCache caches verified, pre-compiled PolicyData documents in stravin-node RAM
// keyed by (tenant_id, scope_type, scope_id, bundle_sha256), with:
//   - 0 DynamoDB reads on warm pushes
//   - 5s background pointer refresh bounded to the active working set (LRU + idle window)
//     via batched BatchGetItem + jitter
//   - per-(tenant_id, scope_type, scope_id) singleflight on cold loads (fail closed)
type PolicyCache struct {
	pointers        PointerStore
	documents       DocumentStore
	verifier        *EnvelopeVerifier
	refreshInterval time.Duration
	refreshJitter   time.Duration
	idleWindow      time.Duration
	maxActiveScopes int
	maxCachedDocs   int
	now             func() time.Time
	logger          *slog.Logger

	mu      sync.RWMutex
	active  map[ScopeKey]*activeScopeEntry
	lru     *list.List // front = most recently inserted/refreshed
	docs    map[docCacheKey]*cachedDocEntry
	docsLRU *list.List

	flights scopeFlightGroup

	lifecycleMu sync.Mutex
	started     bool
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// NewPolicyCache constructs a validated PolicyCache. Call Start to run the
// background 5s pointer refresh loop, and Close to stop it cleanly.
func NewPolicyCache(cfg PolicyCacheConfig) (*PolicyCache, error) {
	if cfg.Pointers == nil {
		return nil, errors.New("hooks/ruleset: pointer store is required")
	}
	if cfg.Documents == nil {
		return nil, errors.New("hooks/ruleset: document store is required")
	}
	if cfg.Verifier == nil {
		return nil, errors.New("hooks/ruleset: envelope verifier is required")
	}
	refreshInterval := cfg.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = DefaultRefreshInterval
	}
	refreshJitter := cfg.RefreshJitter
	if refreshJitter < 0 {
		refreshJitter = 0
	} else if refreshJitter == 0 {
		refreshJitter = refreshInterval / 10
	}
	idleWindow := cfg.IdleWindow
	if idleWindow <= 0 {
		idleWindow = DefaultIdleWindow
	}
	maxActive := cfg.MaxActiveScopes
	if maxActive <= 0 {
		maxActive = DefaultMaxActiveScopes
	}
	maxDocs := cfg.MaxCachedDocs
	if maxDocs <= 0 {
		maxDocs = DefaultMaxCachedDocs
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &PolicyCache{
		pointers:        cfg.Pointers,
		documents:       cfg.Documents,
		verifier:        cfg.Verifier,
		refreshInterval: refreshInterval,
		refreshJitter:   refreshJitter,
		idleWindow:      idleWindow,
		maxActiveScopes: maxActive,
		maxCachedDocs:   maxDocs,
		now:             nowFn,
		logger:          logger,
		active:          make(map[ScopeKey]*activeScopeEntry),
		lru:             list.New(),
		docs:            make(map[docCacheKey]*cachedDocEntry),
		docsLRU:         list.New(),
	}, nil
}

// Start launches the background active-working-set pointer refresh loop.
// Calling Start more than once is a no-op.
func (c *PolicyCache) Start(ctx context.Context) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()
	if c.started {
		return
	}
	bgCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.started = true
	c.wg.Add(1)
	go c.refreshLoop(bgCtx)
}

// Close stops the background refresh loop and waits for it to exit.
func (c *PolicyCache) Close() error {
	c.lifecycleMu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.started = false
	c.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	c.wg.Wait()
	return nil
}

// ActiveScopeCount returns the number of scopes currently tracked in the active working set.
func (c *PolicyCache) ActiveScopeCount() int {
	c.mu.RLock()
	n := len(c.active)
	c.mu.RUnlock()
	return n
}

// GetScopePolicy returns the verified, pre-compiled PolicyData for scope.
// On a warm cache hit it performs 0 DynamoDB reads and 0 S3 reads.
// On a cold miss it deduplicates concurrent callers via per-(tenant_id, scope_id)
// singleflight and fails closed on any storage, signature, or compile error.
// Returning (nil, nil) means no policy is configured for scope.
func (c *PolicyCache) GetScopePolicy(ctx context.Context, scope ScopeKey) (*CompiledPolicy, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}

	// Fast path: warm hit with RLock + atomic timestamp touch (0 DDB reads).
	c.mu.RLock()
	if entry, ok := c.active[scope]; ok {
		entry.lastAccessed.Store(c.now().UnixNano())
		compiled := entry.compiled
		c.mu.RUnlock()
		return compiled, nil
	}
	c.mu.RUnlock()

	// Cold path: singleflight per (tenant_id, scope_type, scope_id).
	return c.flights.Do(ctx, scope, func(flightCtx context.Context) (*CompiledPolicy, error) {
		// Re-check after entering singleflight in case another flight just populated it.
		c.mu.RLock()
		if entry, ok := c.active[scope]; ok {
			entry.lastAccessed.Store(c.now().UnixNano())
			compiled := entry.compiled
			c.mu.RUnlock()
			return compiled, nil
		}
		c.mu.RUnlock()

		ptr, err := c.pointers.GetRulesetPolicy(flightCtx, scope)
		if err != nil {
			if errors.Is(err, ErrPointerNotFound) {
				c.putActiveScope(scope, "", nil)
				return nil, nil
			}
			return nil, fmt.Errorf("%w: get pointer %s/%s/%s: %w",
				ErrPolicyLoadFailed, scope.TenantID, scope.ScopeType, scope.ScopeID, err)
		}

		compiled, err := c.loadVerifiedDoc(flightCtx, scope, ptr.BundleSHA256)
		if err != nil {
			return nil, err
		}
		c.putActiveScope(scope, compiled.BundleSHA256, compiled)
		return compiled, nil
	})
}

// RefreshActive evicts scopes idle longer than IdleWindow and refreshes all
// remaining active scopes in one batched BatchGetItem call.
func (c *PolicyCache) RefreshActive(ctx context.Context) error {
	activeScopes := c.evictIdleAndSnapshotActive()
	if len(activeScopes) == 0 {
		return nil
	}

	pointers, err := c.pointers.BatchGetRulesetPolicies(ctx, activeScopes)
	if err != nil {
		return err
	}

	for _, scope := range activeScopes {
		ptr, exists := pointers[scope]
		if !exists {
			// Policy pointer was removed for this scope; clear cached policy.
			c.updateActiveScopeIfPresent(scope, "", nil)
			continue
		}

		c.mu.RLock()
		entry, ok := c.active[scope]
		var currentSHA string
		if ok {
			currentSHA = entry.bundleSHA256
		}
		c.mu.RUnlock()
		if !ok || currentSHA == ptr.BundleSHA256 {
			continue
		}

		compiled, loadErr := c.loadVerifiedDoc(ctx, scope, ptr.BundleSHA256)
		if loadErr != nil {
			// ADR-0007 / core-gate.md §7: warm nodes keep enforcing the last verified
			// document until a valid update can be loaded and verified.
			c.logger.WarnContext(ctx, "ruleset policy refresh failed; retaining last verified document",
				"tenant_id", scope.TenantID,
				"scope_type", scope.ScopeType,
				"scope_id", scope.ScopeID,
				"bundle_sha256", ptr.BundleSHA256,
				"error", loadErr,
			)
			continue
		}
		c.updateActiveScopeIfPresent(scope, compiled.BundleSHA256, compiled)
	}
	return nil
}

func (c *PolicyCache) refreshLoop(ctx context.Context) {
	defer c.wg.Done()
	for {
		wait := c.refreshInterval + jitterDuration(c.refreshJitter)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			timeout := min(defaultRefreshTimeout, c.refreshInterval)
			if timeout <= 0 {
				timeout = defaultRefreshTimeout
			}
			refreshCtx, cancel := context.WithTimeout(ctx, timeout)
			if err := c.RefreshActive(refreshCtx); err != nil && ctx.Err() == nil {
				c.logger.WarnContext(ctx, "ruleset policy batch refresh failed; retaining cached policies", "error", err)
			}
			cancel()
		}
	}
}

func (c *PolicyCache) loadVerifiedDoc(ctx context.Context, scope ScopeKey, bundleSHA256 string) (*CompiledPolicy, error) {
	key := docCacheKey{ScopeKey: scope, BundleSHA256: bundleSHA256}
	c.mu.RLock()
	if cached, ok := c.docs[key]; ok {
		compiled := cached.compiled
		c.mu.RUnlock()
		return compiled, nil
	}
	c.mu.RUnlock()

	raw, err := c.documents.GetRulesetPolicy(ctx, bundleSHA256)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch s3 policy %s: %w", ErrPolicyLoadFailed, bundleSHA256, err)
	}
	policy, verifiedSHA, err := c.verifier.Verify(ctx, raw, scope, bundleSHA256)
	if err != nil {
		return nil, err
	}
	compiled, err := CompilePolicy(policy)
	if err != nil {
		return nil, err
	}
	compiled.BundleSHA256 = verifiedSHA

	c.putDocCache(docCacheKey{ScopeKey: scope, BundleSHA256: verifiedSHA}, compiled)
	return compiled, nil
}

func (c *PolicyCache) putActiveScope(scope ScopeKey, bundleSHA256 string, compiled *CompiledPolicy) {
	nowNano := c.now().UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.active[scope]; ok {
		existing.bundleSHA256 = bundleSHA256
		existing.compiled = compiled
		existing.lastAccessed.Store(nowNano)
		c.lru.MoveToFront(existing.elem)
		return
	}

	entry := &activeScopeEntry{
		scope:        scope,
		bundleSHA256: bundleSHA256,
		compiled:     compiled,
	}
	entry.lastAccessed.Store(nowNano)
	entry.elem = c.lru.PushFront(entry)
	c.active[scope] = entry

	for len(c.active) > c.maxActiveScopes {
		tail := c.lru.Back()
		if tail == nil {
			break
		}
		evicted := tail.Value.(*activeScopeEntry)
		c.lru.Remove(tail)
		delete(c.active, evicted.scope)
	}
}

func (c *PolicyCache) updateActiveScopeIfPresent(scope ScopeKey, bundleSHA256 string, compiled *CompiledPolicy) {
	c.mu.Lock()
	if existing, ok := c.active[scope]; ok {
		existing.bundleSHA256 = bundleSHA256
		existing.compiled = compiled
	}
	c.mu.Unlock()
}

func (c *PolicyCache) evictIdleAndSnapshotActive() []ScopeKey {
	cutoffNano := c.now().Add(-c.idleWindow).UnixNano()

	c.mu.Lock()
	defer c.mu.Unlock()

	for scope, entry := range c.active {
		if entry.lastAccessed.Load() < cutoffNano {
			c.lru.Remove(entry.elem)
			delete(c.active, scope)
		}
	}

	if len(c.active) == 0 {
		return nil
	}
	out := make([]ScopeKey, 0, len(c.active))
	for scope := range c.active {
		out = append(out, scope)
	}
	return out
}

func (c *PolicyCache) putDocCache(key docCacheKey, compiled *CompiledPolicy) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.docs[key]; ok {
		existing.compiled = compiled
		c.docsLRU.MoveToFront(existing.elem)
		return
	}
	entry := &cachedDocEntry{key: key, compiled: compiled}
	entry.elem = c.docsLRU.PushFront(entry)
	c.docs[key] = entry

	for len(c.docs) > c.maxCachedDocs {
		tail := c.docsLRU.Back()
		if tail == nil {
			break
		}
		evicted := tail.Value.(*cachedDocEntry)
		c.docsLRU.Remove(tail)
		delete(c.docs, evicted.key)
	}
}

func jitterDuration(maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0
	}
	n := binary.LittleEndian.Uint64(buf[:])
	return time.Duration(n % uint64(maxJitter))
}

type scopeFlightCall struct {
	done     chan struct{}
	compiled *CompiledPolicy
	err      error
}

// scopeFlightGroup deduplicates concurrent cold loads for the same ScopeKey.
type scopeFlightGroup struct {
	mu    sync.Mutex
	calls map[ScopeKey]*scopeFlightCall
}

func (g *scopeFlightGroup) Do(ctx context.Context, key ScopeKey, fn func(context.Context) (*CompiledPolicy, error)) (*CompiledPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[ScopeKey]*scopeFlightCall)
	}
	if existing, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-existing.done:
			return existing.compiled, existing.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &scopeFlightCall{done: make(chan struct{})}
	g.calls[key] = call
	g.mu.Unlock()

	// Run loader with a detached context cancellation shield? No: propagate ctx
	// so caller timeouts work, while ensuring cleanup runs even on panic.
	defer func() {
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		close(call.done)
	}()

	call.compiled, call.err = fn(ctx)
	return call.compiled, call.err
}
