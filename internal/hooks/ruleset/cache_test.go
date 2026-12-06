package ruleset

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memPolicyBackend struct {
	mu           sync.RWMutex
	pointers     map[ScopeKey]PolicyPointer
	docs         map[string][]byte
	getCalls     atomic.Int64
	batchCalls   atomic.Int64
	s3GetCalls   atomic.Int64
	getDelay     time.Duration
	getErr       error
	batchErr     error
	lastBatchLen atomic.Int64
}

func newMemPolicyBackend() *memPolicyBackend {
	return &memPolicyBackend{
		pointers: make(map[ScopeKey]PolicyPointer),
		docs:     make(map[string][]byte),
	}
}

func (m *memPolicyBackend) put(scope ScopeKey, sha string, raw []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.docs[sha] = raw
	m.pointers[scope] = PolicyPointer{
		Scope:        scope,
		BundleSHA256: sha,
		S3Key:        "policies/" + sha + ".json",
	}
}

func (m *memPolicyBackend) GetRulesetPolicy(ctx context.Context, scope ScopeKey) (PolicyPointer, error) {
	m.getCalls.Add(1)
	if m.getDelay > 0 {
		select {
		case <-time.After(m.getDelay):
		case <-ctx.Done():
			return PolicyPointer{}, ctx.Err()
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.getErr != nil {
		return PolicyPointer{}, m.getErr
	}
	ptr, ok := m.pointers[scope]
	if !ok {
		return PolicyPointer{}, ErrPointerNotFound
	}
	return ptr, nil
}

func (m *memPolicyBackend) BatchGetRulesetPolicies(_ context.Context, scopes []ScopeKey) (map[ScopeKey]PolicyPointer, error) {
	m.batchCalls.Add(1)
	m.lastBatchLen.Store(int64(len(scopes)))
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.batchErr != nil {
		return nil, m.batchErr
	}
	out := make(map[ScopeKey]PolicyPointer, len(scopes))
	for _, sc := range scopes {
		if ptr, ok := m.pointers[sc]; ok {
			out[sc] = ptr
		}
	}
	return out, nil
}

type memDocAdapter struct {
	b *memPolicyBackend
}

func (a memDocAdapter) GetRulesetPolicy(_ context.Context, bundleSHA256 string) ([]byte, error) {
	a.b.s3GetCalls.Add(1)
	a.b.mu.RLock()
	defer a.b.mu.RUnlock()
	raw, ok := a.b.docs[bundleSHA256]
	if !ok {
		return nil, errors.New("not found in s3")
	}
	return raw, nil
}

func newTestSigner(t *testing.T) (ed25519.PrivateKey, *EnvelopeVerifier) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := NewEnvelopeVerifier(staticKeyProvider{
		"gate-test-1": {Kid: "gate-test-1", Alg: "EdDSA", PublicKey: pub},
	}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	return priv, verifier
}

func TestPolicyCache_ZeroDDBReadsOnWarmHitsAndSingleflightColdBurst(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()
	backend.getDelay = 20 * time.Millisecond

	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "payments"}
	raw, sha, err := SignPolicyEnvelopeEd25519(sampleRepoPolicy("acme", "payments"), "gate-test-1", priv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	backend.put(scope, sha, raw)

	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:  backend,
		Documents: memDocAdapter{b: backend},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}

	// Cold burst: 32 concurrent callers -> singleflight collapses to 1 DDB GetItem + 1 S3 GetObject.
	const burst = 32
	var wg sync.WaitGroup
	errs := make(chan error, burst)
	for range burst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cp, loadErr := cache.GetScopePolicy(context.Background(), scope)
			if loadErr != nil {
				errs <- loadErr
				return
			}
			if cp == nil || cp.BundleSHA256 != sha {
				errs <- errors.New("unexpected compiled policy")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("cold burst error: %v", err)
	}
	if got := backend.getCalls.Load(); got != 1 {
		t.Fatalf("cold burst DDB GetItem calls = %d, want 1 (singleflight)", got)
	}
	if got := backend.s3GetCalls.Load(); got != 1 {
		t.Fatalf("cold burst S3 GetObject calls = %d, want 1 (singleflight)", got)
	}

	// Warm pushes: 100 consecutive reads -> 0 additional DDB reads and 0 S3 reads.
	for range 100 {
		cp, err := cache.GetScopePolicy(context.Background(), scope)
		if err != nil || cp == nil || cp.BundleSHA256 != sha {
			t.Fatalf("warm GetScopePolicy failed: cp=%v err=%v", cp, err)
		}
	}
	if got := backend.getCalls.Load(); got != 1 {
		t.Fatalf("warm reads triggered DDB GetItem: calls = %d, want 1", got)
	}
	if got := backend.s3GetCalls.Load(); got != 1 {
		t.Fatalf("warm reads triggered S3 GetObject: calls = %d, want 1", got)
	}
}

func TestPolicyCache_RefreshLoopUpdatesActiveAndEvictsIdleWorkingSet(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()

	var mu sync.Mutex
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	activeScope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "active-repo"}
	idleScope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "idle-repo"}

	p1 := sampleRepoPolicy("acme", "active-repo")
	raw1, sha1, _ := SignPolicyEnvelopeEd25519(p1, "gate-test-1", priv)
	backend.put(activeScope, sha1, raw1)

	pIdle := sampleRepoPolicy("acme", "idle-repo")
	rawIdle, shaIdle, _ := SignPolicyEnvelopeEd25519(pIdle, "gate-test-1", priv)
	backend.put(idleScope, shaIdle, rawIdle)

	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:        backend,
		Documents:       memDocAdapter{b: backend},
		Verifier:        verifier,
		RefreshInterval: 25 * time.Millisecond,
		RefreshJitter:   5 * time.Millisecond,
		IdleWindow:      10 * time.Minute,
		MaxActiveScopes: 100,
		Now:             nowFn,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}

	// Warm both scopes.
	if _, err := cache.GetScopePolicy(context.Background(), activeScope); err != nil {
		t.Fatalf("warm activeScope: %v", err)
	}
	if _, err := cache.GetScopePolicy(context.Background(), idleScope); err != nil {
		t.Fatalf("warm idleScope: %v", err)
	}
	if cache.ActiveScopeCount() != 2 {
		t.Fatalf("ActiveScopeCount = %d, want 2", cache.ActiveScopeCount())
	}

	// Advance 11 minutes, touch activeScope only so idleScope expires past IdleWindow.
	advance(11 * time.Minute)
	if _, err := cache.GetScopePolicy(context.Background(), activeScope); err != nil {
		t.Fatalf("touch activeScope: %v", err)
	}

	// Publish v2 for activeScope.
	p2 := sampleRepoPolicy("acme", "active-repo")
	p2.Rulesets[0].PolicyVersion = 2
	raw2, sha2, _ := SignPolicyEnvelopeEd25519(p2, "gate-test-1", priv)
	backend.put(activeScope, sha2, raw2)

	// Start background refresh loop; activeScope must update to sha2 and idleScope must be evicted.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cache.Start(ctx)
	defer func() { _ = cache.Close() }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cp, err := cache.GetScopePolicy(context.Background(), activeScope)
		if err == nil && cp != nil && cp.BundleSHA256 == sha2 && cache.ActiveScopeCount() == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	cp, err := cache.GetScopePolicy(context.Background(), activeScope)
	if err != nil || cp == nil || cp.BundleSHA256 != sha2 {
		t.Fatalf("expected activeScope refreshed to sha2=%s, got cp=%v err=%v", sha2, cp, err)
	}
	if cache.ActiveScopeCount() != 1 {
		t.Fatalf("expected idleScope evicted from active working set, count=%d", cache.ActiveScopeCount())
	}
	if got := backend.lastBatchLen.Load(); got != 1 {
		t.Fatalf("expected BatchGetItem to query only 1 active scope, got %d", got)
	}
}

func TestPolicyCache_FailClosedColdAndRetainWarmOnCorruptRefresh(t *testing.T) {
	priv, verifier := newTestSigner(t)
	backend := newMemPolicyBackend()
	scope := ScopeKey{TenantID: "acme", ScopeType: ScopeTypeRepo, ScopeID: "payments"}

	cache, err := NewPolicyCache(PolicyCacheConfig{
		Pointers:  backend,
		Documents: memDocAdapter{b: backend},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}

	// Cold load with DDB error fails closed.
	backend.getErr = errors.New("ddb unavailable")
	if _, err := cache.GetScopePolicy(context.Background(), scope); !errors.Is(err, ErrPolicyLoadFailed) {
		t.Fatalf("cold DDB error = %v, want ErrPolicyLoadFailed", err)
	}
	backend.getErr = nil

	// Publish valid v1 and warm cache.
	raw1, sha1, _ := SignPolicyEnvelopeEd25519(sampleRepoPolicy("acme", "payments"), "gate-test-1", priv)
	backend.put(scope, sha1, raw1)
	cp1, err := cache.GetScopePolicy(context.Background(), scope)
	if err != nil || cp1 == nil || cp1.BundleSHA256 != sha1 {
		t.Fatalf("warm v1 failed: %v", err)
	}

	// Corrupt v2 published: refresh must retain last verified v1 on warm node.
	badSHA := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	backend.put(scope, badSHA, []byte(`{"envelope_version":1,"alg":"EdDSA","kid":"gate-test-1","bundle_sha256":"`+badSHA+`","signature_b64":"AAAA","payload":{}}`))
	if err := cache.RefreshActive(context.Background()); err != nil {
		t.Fatalf("RefreshActive: %v", err)
	}
	cpAfter, err := cache.GetScopePolicy(context.Background(), scope)
	if err != nil || cpAfter == nil || cpAfter.BundleSHA256 != sha1 {
		t.Fatalf("expected warm node to retain v1 (%s) after corrupt refresh, got %v err=%v", sha1, cpAfter, err)
	}
}
