package node

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

type gatedPackFetcher struct {
	mu      sync.Mutex
	packs   map[string][]byte
	idxs    map[string][]byte
	started map[string]chan struct{}
	release map[string]chan struct{}
	order   []string
}

func newGatedPackFetcher() *gatedPackFetcher {
	return &gatedPackFetcher{
		packs:   make(map[string][]byte),
		idxs:    make(map[string][]byte),
		started: make(map[string]chan struct{}),
		release: make(map[string]chan struct{}),
	}
}

func (f *gatedPackFetcher) put(packID string, gated bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.packs[packID] = []byte("PACK-" + packID[:8])
	f.idxs[packID] = []byte("IDX-" + packID[:8])
	if gated {
		f.started[packID] = make(chan struct{})
		f.release[packID] = make(chan struct{})
	}
}

func (f *gatedPackFetcher) GetPack(ctx context.Context, _ tenant.RepoKey, packSHA256 string) ([]byte, error) {
	f.mu.Lock()
	data := f.packs[packSHA256]
	started := f.started[packSHA256]
	release := f.release[packSHA256]
	f.order = append(f.order, packSHA256)
	f.mu.Unlock()

	if started != nil {
		close(started)
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return data, nil
}

func (f *gatedPackFetcher) GetIndex(_ context.Context, _ tenant.RepoKey, packSHA256 string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.idxs[packSHA256], nil
}

func (f *gatedPackFetcher) fetchOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]string, len(f.order))
	copy(cp, f.order)
	return cp
}

func TestMaterializer_InteractiveSyncPreemptsQueuedBackgroundPackFetches(t *testing.T) {
	c, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}

	metaStore := newFakeMetadataStore()
	packStore := newGatedPackFetcher()

	repoHold, _ := tenant.NewRepoKey("acme", "repo-hold")
	repoBG, _ := tenant.NewRepoKey("acme", "repo-bg")
	repoInt, _ := tenant.NewRepoKey("acme", "repo-int")

	packHold := strings.Repeat("1", 64)
	packBG := strings.Repeat("2", 64)
	packInt := strings.Repeat("3", 64)

	for _, tc := range []struct {
		rk     tenant.RepoKey
		packID string
		gated  bool
	}{
		{repoHold, packHold, true},
		{repoBG, packBG, false},
		{repoInt, packInt, false},
	} {
		metaStore.PutMeta(ddb.RepoMeta{
			Repo: tc.rk, HomeRegion: "us-east-1", FailoverEpoch: 1,
			RefShards: 1, ManifestShards: 1, WriteState: lease.ModeActive,
		})
		metaStore.AddManifest(tc.rk, 0, ddb.PackManifest{
			Repo: tc.rk, ULID: "01ARZ3NDEKTSV4RRFFQ69G5F10", PackID: tc.packID,
			Status: ddb.PackStatusActive, OriginRegion: "us-east-1",
		})
		packStore.put(tc.packID, tc.gated)
	}

	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                     metaStore,
		Packs:                    packStore,
		Cache:                    c,
		MaxConcurrentPackFetches: 1,
		PruneReconcileInterval:   time.Hour,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	t.Cleanup(mat.Close)

	bgCtx := cache.WithPriority(context.Background(), cache.PriorityBackground)
	intCtx := cache.WithPriority(context.Background(), cache.PriorityInteractive)

	holdDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(bgCtx, repoHold)
		if syncErr == nil {
			res.Handle.Release()
		}
		holdDone <- syncErr
	}()
	<-packStore.started[packHold]

	// Enqueue background repo first.
	bgDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(bgCtx, repoBG)
		if syncErr == nil {
			res.Handle.Release()
		}
		bgDone <- syncErr
	}()
	waitForPackSemQueues(t, mat.packSem, 0, 1)

	// Enqueue interactive repo second; it must jump ahead of repoBG.
	intDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(intCtx, repoInt)
		if syncErr == nil {
			res.Handle.Release()
		}
		intDone <- syncErr
	}()
	waitForPackSemQueues(t, mat.packSem, 1, 1)

	close(packStore.release[packHold])

	for name, ch := range map[string]chan error{"hold": holdDone, "bg": bgDone, "int": intDone} {
		if err := <-ch; err != nil {
			t.Fatalf("%s SyncAndPin: %v", name, err)
		}
	}

	got := packStore.fetchOrder()
	if len(got) != 3 {
		t.Fatalf("fetchOrder len = %d (%v), want 3", len(got), got)
	}
	if got[0] != packHold || got[1] != packInt || got[2] != packBG {
		t.Fatalf("fetchOrder = [%s, %s, %s], want [hold, interactive, background]",
			got[0][:8], got[1][:8], got[2][:8])
	}
}

func TestMaterializer_CoalescedInteractivePromotesActiveBackgroundPackFetches(t *testing.T) {
	c, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}

	metaStore := newFakeMetadataStore()
	packStore := newGatedPackFetcher()

	repoHold, _ := tenant.NewRepoKey("acme", "promo-hold")
	repoBG1, _ := tenant.NewRepoKey("acme", "promo-bg1")
	repoTarget, _ := tenant.NewRepoKey("acme", "promo-target")

	packHold := strings.Repeat("a", 64)
	packBG1 := strings.Repeat("b", 64)
	packTarget := strings.Repeat("c", 64)

	for _, tc := range []struct {
		rk     tenant.RepoKey
		packID string
		gated  bool
	}{
		{repoHold, packHold, true},
		{repoBG1, packBG1, false},
		{repoTarget, packTarget, false},
	} {
		metaStore.PutMeta(ddb.RepoMeta{
			Repo: tc.rk, HomeRegion: "us-east-1", FailoverEpoch: 1,
			RefShards: 1, ManifestShards: 1, WriteState: lease.ModeActive,
		})
		metaStore.AddManifest(tc.rk, 0, ddb.PackManifest{
			Repo: tc.rk, ULID: "01ARZ3NDEKTSV4RRFFQ69G5F10", PackID: tc.packID,
			Status: ddb.PackStatusActive, OriginRegion: "us-east-1",
		})
		packStore.put(tc.packID, tc.gated)
	}

	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                     metaStore,
		Packs:                    packStore,
		Cache:                    c,
		MaxConcurrentPackFetches: 1,
		PruneReconcileInterval:   time.Hour,
	})
	if err != nil {
		t.Fatalf("NewMaterializer: %v", err)
	}
	t.Cleanup(mat.Close)

	bgCtx := cache.WithPriority(context.Background(), cache.PriorityBackground)
	intCtx := cache.WithPriority(context.Background(), cache.PriorityInteractive)

	holdDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(bgCtx, repoHold)
		if syncErr == nil {
			res.Handle.Release()
		}
		holdDone <- syncErr
	}()
	<-packStore.started[packHold]

	// repoBG1 queues first in the background semaphore queue.
	bg1Done := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(bgCtx, repoBG1)
		if syncErr == nil {
			res.Handle.Release()
		}
		bg1Done <- syncErr
	}()
	waitForPackSemQueues(t, mat.packSem, 0, 1)

	// repoTarget queues second in the background semaphore queue.
	targetBGDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(bgCtx, repoTarget)
		if syncErr == nil {
			res.Handle.Release()
		}
		targetBGDone <- syncErr
	}()
	waitForPackSemQueues(t, mat.packSem, 0, 2)

	// Now an interactive caller arrives for repoTarget, joining its next-gen
	// flight and promoting repoTarget's active background flight in packSem!
	targetIntDone := make(chan error, 1)
	go func() {
		res, syncErr := mat.SyncAndPin(intCtx, repoTarget)
		if syncErr == nil {
			res.Handle.Release()
		}
		targetIntDone <- syncErr
	}()
	waitForPackSemQueues(t, mat.packSem, 1, 1)

	close(packStore.release[packHold])

	for name, ch := range map[string]chan error{
		"hold":       holdDone,
		"bg1":        bg1Done,
		"target-bg":  targetBGDone,
		"target-int": targetIntDone,
	} {
		if err := <-ch; err != nil {
			t.Fatalf("%s SyncAndPin: %v", name, err)
		}
	}

	got := packStore.fetchOrder()
	if len(got) != 3 {
		t.Fatalf("fetchOrder len = %d (%v), want 3", len(got), got)
	}
	if got[0] != packHold || got[1] != packTarget || got[2] != packBG1 {
		t.Fatalf("fetchOrder = [%s, %s, %s], want [hold, promoted-target, bg1]",
			got[0][:8], got[1][:8], got[2][:8])
	}
}

func waitForPackSemQueues(t *testing.T, sem *cache.PrioritySemaphore, wantHigh, wantLow int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		h, l := sem.QueueDepths()
		if h == wantHigh && l == wantLow {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for packSem queues (high=%d low=%d, want high=%d low=%d)", h, l, wantHigh, wantLow)
		}
		time.Sleep(time.Millisecond)
	}
}
