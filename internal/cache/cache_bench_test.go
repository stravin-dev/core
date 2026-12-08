package cache_test

import (
	"fmt"
	"sync/atomic"
	"testing"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/tenant"
)

func setupBenchCache(b *testing.B, repoCount int) (*cache.Cache, []tenant.RepoKey) {
	b.Helper()
	c, err := cache.New(cache.Config{
		Root:              b.TempDir(),
		MaxBytes:          1 << 30,
		MaxTenantFraction: 1.0,
	})
	if err != nil {
		b.Fatalf("cache.New: %v", err)
	}
	b.Cleanup(func() { _ = c.Close() })

	repos := make([]tenant.RepoKey, repoCount)
	packBytes := []byte("bench-pack-payload")
	idxBytes := []byte("bench-idx-payload")
	for i := 0; i < repoCount; i++ {
		rk, err := tenant.NewRepoKey("bench-tenant", fmt.Sprintf("repo-%03d", i))
		if err != nil {
			b.Fatalf("NewRepoKey: %v", err)
		}
		if err := c.InstallPack(rk, "p1", packBytes, idxBytes); err != nil {
			b.Fatalf("InstallPack: %v", err)
		}
		repos[i] = rk
	}
	return c, repos
}

func BenchmarkCacheAcquireSingle(b *testing.B) {
	c, repos := setupBenchCache(b, 1)
	repo := repos[0]

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, err := c.Pin(repo)
		if err != nil {
			b.Fatalf("Pin: %v", err)
		}
		h.Release()
	}
}

func BenchmarkCacheAcquireParallel(b *testing.B) {
	b.Run("MultiRepo", func(b *testing.B) {
		const repoCount = 64
		c, repos := setupBenchCache(b, repoCount)
		var counter atomic.Uint64

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			idx := int(counter.Add(1)-1) % repoCount
			repo := repos[idx]
			for pb.Next() {
				h, err := c.Pin(repo)
				if err != nil {
					b.Errorf("Pin: %v", err)
					return
				}
				h.Release()
			}
		})
	})

	b.Run("SingleRepo", func(b *testing.B) {
		c, repos := setupBenchCache(b, 1)
		repo := repos[0]

		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				h, err := c.Pin(repo)
				if err != nil {
					b.Errorf("Pin: %v", err)
					return
				}
				h.Release()
			}
		})
	})
}
