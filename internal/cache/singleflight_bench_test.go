package cache

import (
	"context"
	"testing"

	"stravin.dev/core/internal/tenant"
)

func mustBenchRepoKey(b *testing.B, tid, rid string) tenant.RepoKey {
	b.Helper()
	k, err := tenant.NewRepoKey(tid, rid)
	if err != nil {
		b.Fatalf("NewRepoKey(%q, %q): %v", tid, rid, err)
	}
	return k
}

func BenchmarkRepoFlightGroup_Do_Single(b *testing.B) {
	g := newRepoFlightGroup()
	repo := mustBenchRepoKey(b, "acme", "bench-single")
	ctx := context.Background()
	noop := func(context.Context) error { return nil }

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := g.Do(ctx, repo, noop); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRepoFlightGroup_Do_Contended(b *testing.B) {
	g := newRepoFlightGroup()
	repo := mustBenchRepoKey(b, "acme", "bench-contended")
	ctx := context.Background()
	noop := func(context.Context) error { return nil }

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if err := g.Do(ctx, repo, noop); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkCache_Pin_WarmFastPath(b *testing.B) {
	c, err := New(Config{Root: b.TempDir()})
	if err != nil {
		b.Fatal(err)
	}
	repo := mustBenchRepoKey(b, "acme", "bench-warm")
	h, err := c.Materialize(context.Background(), repo, nil)
	if err != nil {
		b.Fatal(err)
	}
	h.Release()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handle, err := c.Pin(repo)
		if err != nil {
			b.Fatal(err)
		}
		handle.Release()
	}
}
