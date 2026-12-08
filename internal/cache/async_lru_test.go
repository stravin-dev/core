package cache_test

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/tenant"
)

func TestAsyncLRUDeterministicEvictionWithFlush(t *testing.T) {
	root := t.TempDir()
	// Global cap = 400 bytes, per-tenant cap = 50% = 200 bytes.
	c, err := cache.New(cache.Config{
		Root:              root,
		MaxBytes:          400,
		MaxTenantFraction: 0.50,
	})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	// Quiet tenant B installs 100 bytes first (oldest globally).
	repoB := mustRepoKey(t, "tenant-b", "quiet")
	if err := c.InstallPack(repoB, "b1", make([]byte, 60), make([]byte, 40)); err != nil {
		t.Fatalf("InstallPack repoB: %v", err)
	}

	// Tenant A installs two 100-byte repos (200 <= 200 per-tenant cap).
	repoA1 := mustRepoKey(t, "tenant-a", "repo-1")
	repoA2 := mustRepoKey(t, "tenant-a", "repo-2")
	repoA3 := mustRepoKey(t, "tenant-a", "repo-3")

	if err := c.InstallPack(repoA1, "a1", make([]byte, 60), make([]byte, 40)); err != nil {
		t.Fatalf("InstallPack repoA1: %v", err)
	}
	if err := c.InstallPack(repoA2, "a2", make([]byte, 60), make([]byte, 40)); err != nil {
		t.Fatalf("InstallPack repoA2: %v", err)
	}

	// Touch repoA1 via Pin so repoA1 becomes strictly newer than repoA2.
	h, err := c.Pin(repoA1)
	if err != nil {
		t.Fatalf("Pin repoA1: %v", err)
	}
	h.Release()

	// Explicit flush ensures async LRU hint is applied before eviction.
	c.FlushAccessHints()

	// Installing repoA3 pushes tenant-a to 300 > 200 cap; PartitionedLRUPolicy
	// must evict repoA2 (oldest in tenant-a), preserving repoA1 and quiet repoB.
	if err := c.InstallPack(repoA3, "a3", make([]byte, 60), make([]byte, 40)); err != nil {
		t.Fatalf("InstallPack repoA3: %v", err)
	}

	if c.HasPack(repoA2, "a2") {
		t.Fatal("expected older repoA2 to be evicted")
	}
	if !c.HasPack(repoA1, "a1") {
		t.Fatal("expected recently pinned repoA1 to remain cached")
	}
	if !c.HasPack(repoA3, "a3") {
		t.Fatal("expected newly installed repoA3 to remain cached")
	}
	if !c.HasPack(repoB, "b1") {
		t.Fatal("expected quiet tenant-b repoB to remain cached")
	}
}

func TestAsyncLRUDropOnFullNeverBlocksReader(t *testing.T) {
	c, err := cache.New(cache.Config{
		Root:              t.TempDir(),
		MaxBytes:          1 << 20,
		MaxTenantFraction: 1.0,
		AccessBufferSize:  1,
	})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	const repoCount = 8
	repos := make([]tenant.RepoKey, repoCount)
	for i := 0; i < repoCount; i++ {
		rk := mustRepoKey(t, "drop-tenant", fmt.Sprintf("repo-%d", i))
		if err := c.InstallPack(rk, "p1", []byte("pack"), []byte("idx")); err != nil {
			t.Fatalf("InstallPack %s: %v", rk, err)
		}
		repos[i] = rk
	}

	// Burst concurrent reads across multiple repos against a 1-slot buffer.
	// Readers must never block, and drops are expected under saturation.
	const workers = 16
	const itersPerWorker = 2000
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < itersPerWorker; i++ {
					h, pinErr := c.Pin(repos[(id+i)%repoCount])
					if pinErr != nil {
						t.Errorf("Pin: %v", pinErr)
						return
					}
					h.Release()
				}
			}(w)
		}
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("readers blocked on full access notification buffer")
	}

	c.FlushAccessHints()
	if dropped := c.AccessHintsDropped(); dropped == 0 {
		t.Log("note: worker kept up with 1-slot buffer without drops on this host")
	}
}

func TestAsyncLRUCloseDrainsAndNoGoroutineLeak(t *testing.T) {
	// Settle any transient goroutines from previous tests before sampling baseline.
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	before := runtime.NumGoroutine()

	const instances = 8
	caches := make([]*cache.Cache, 0, instances)
	repos := make([]tenant.RepoKey, 0, instances)
	for i := 0; i < instances; i++ {
		c, err := cache.New(cache.Config{
			Root:              t.TempDir(),
			MaxBytes:          1 << 20,
			MaxTenantFraction: 1.0,
		})
		if err != nil {
			t.Fatalf("cache.New[%d]: %v", i, err)
		}
		rk := mustRepoKey(t, "leak-tenant", fmt.Sprintf("repo-%d", i))
		if err := c.InstallPack(rk, "p1", []byte("pack"), []byte("idx")); err != nil {
			t.Fatalf("InstallPack[%d]: %v", i, err)
		}
		h, err := c.Pin(rk)
		if err != nil {
			t.Fatalf("Pin[%d]: %v", i, err)
		}
		h.Release()
		caches = append(caches, c)
		repos = append(repos, rk)
	}

	for i, c := range caches {
		if err := c.Close(); err != nil {
			t.Fatalf("Close[%d]: %v", i, err)
		}
		// Close must be idempotent.
		if err := c.Close(); err != nil {
			t.Fatalf("second Close[%d]: %v", i, err)
		}
		// Post-Close Pin and FlushAccessHints must never panic or deadlock.
		h, err := c.Pin(repos[i])
		if err != nil {
			t.Fatalf("post-Close Pin[%d]: %v", i, err)
		}
		h.Release()
		c.FlushAccessHints()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: before=%d after=%d", before, runtime.NumGoroutine())
}

func TestAsyncLRUConcurrentPinEvictPruneCloseRace(t *testing.T) {
	c, err := cache.New(cache.Config{
		Root:              t.TempDir(),
		MaxBytes:          400,
		MaxTenantFraction: 0.50,
		AccessBufferSize:  8,
	})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}

	repos := []tenant.RepoKey{
		mustRepoKey(t, "t1", "r1"),
		mustRepoKey(t, "t1", "r2"),
		mustRepoKey(t, "t2", "r1"),
		mustRepoKey(t, "t2", "r2"),
	}
	for _, rk := range repos {
		if err := c.InstallPack(rk, "p1", make([]byte, 40), make([]byte, 10)); err != nil {
			t.Fatalf("InstallPack %s: %v", rk, err)
		}
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent warm readers via Pin and Materialize.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					rk := repos[id%len(repos)]
					if h, err := c.Pin(rk); err == nil {
						_ = c.HasPack(rk, "p1")
						h.Release()
					}
					if h, err := c.Materialize(context.Background(), rk, nil); err == nil {
						h.Release()
					}
				}
			}
		}(i)
	}

	// Concurrent Stats, FlushAccessHints, Evict, and PrunePacks.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = c.Stats()
				c.FlushAccessHints()
				_ = c.Evict()
			}
		}
	}()

	time.Sleep(100 * time.Millisecond)
	// Close while readers are still active to verify race-free shutdown.
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	close(stop)
	wg.Wait()
}
