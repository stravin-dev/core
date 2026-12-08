package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPriorityContextPropagation(t *testing.T) {
	if got := PriorityFromContext(context.Background()); got != PriorityInteractive {
		t.Fatalf("default priority = %v, want PriorityInteractive", got)
	}
	if got := PriorityFromContext(nil); got != PriorityInteractive { //nolint:staticcheck // testing nil context guard
		t.Fatalf("nil context priority = %v, want PriorityInteractive", got)
	}

	bgCtx := WithPriority(context.Background(), PriorityBackground)
	if got := PriorityFromContext(bgCtx); got != PriorityBackground {
		t.Fatalf("background ctx priority = %v, want PriorityBackground", got)
	}
	if PriorityBackground.String() != "background" {
		t.Fatalf("PriorityBackground.String() = %q", PriorityBackground.String())
	}
	if PriorityInteractive.String() != "interactive" {
		t.Fatalf("PriorityInteractive.String() = %q", PriorityInteractive.String())
	}

	intCtx := WithPriority(bgCtx, PriorityInteractive)
	if got := PriorityFromContext(intCtx); got != PriorityInteractive {
		t.Fatalf("overridden ctx priority = %v, want PriorityInteractive", got)
	}
}

func TestPrioritySemaphore_InteractiveJumpsAheadOfBackground(t *testing.T) {
	sem := NewPrioritySemaphore(1)
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	var orderMu sync.Mutex
	var order []string
	record := func(label string) {
		orderMu.Lock()
		order = append(order, label)
		orderMu.Unlock()
	}

	bgCtx := WithPriority(context.Background(), PriorityBackground)
	intCtx := WithPriority(context.Background(), PriorityInteractive)

	var wg sync.WaitGroup
	// Queue 2 background waiters first.
	for _, name := range []string{"bg-1", "bg-2"} {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sem.Acquire(bgCtx); err != nil {
				t.Errorf("%s Acquire: %v", name, err)
				return
			}
			record(name)
			sem.Release()
		}()
	}

	waitForSemQueues(t, sem, 0, 2)

	// Queue 2 interactive waiters after background waiters.
	for _, name := range []string{"int-1", "int-2"} {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sem.Acquire(intCtx); err != nil {
				t.Errorf("%s Acquire: %v", name, err)
				return
			}
			record(name)
			sem.Release()
		}()
	}

	waitForSemQueues(t, sem, 2, 2)

	// Release initial slot and let all waiters drain.
	sem.Release()
	wg.Wait()

	if len(order) != 4 {
		t.Fatalf("got %d acquisitions (%v), want 4", len(order), order)
	}
	if order[0] != "int-1" && order[0] != "int-2" {
		t.Fatalf("first granted = %q, want interactive waiter; order=%v", order[0], order)
	}
	if order[1] != "int-1" && order[1] != "int-2" {
		t.Fatalf("second granted = %q, want interactive waiter; order=%v", order[1], order)
	}
}

func TestPrioritySemaphore_DynamicPromotion(t *testing.T) {
	sem := NewPrioritySemaphore(1)
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	var orderMu sync.Mutex
	var order []string
	record := func(label string) {
		orderMu.Lock()
		order = append(order, label)
		orderMu.Unlock()
	}

	bgPlainCtx := WithPriority(context.Background(), PriorityBackground)
	fp := newFlightPriority(PriorityBackground)
	bgPromotableCtx := withFlightPriority(WithPriority(context.Background(), PriorityBackground), fp)

	var wg sync.WaitGroup
	// Plain background waiter queues first.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sem.Acquire(bgPlainCtx); err != nil {
			t.Errorf("bg-plain Acquire: %v", err)
			return
		}
		record("bg-plain")
		sem.Release()
	}()
	waitForSemQueues(t, sem, 0, 1)

	// Promotable background waiter queues second.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := sem.Acquire(bgPromotableCtx); err != nil {
			t.Errorf("bg-promoted Acquire: %v", err)
			return
		}
		record("bg-promoted")
		sem.Release()
	}()
	waitForSemQueues(t, sem, 0, 2)

	// Dynamically promote the second waiter's flight priority.
	if !fp.Promote(PriorityInteractive) {
		t.Fatal("expected Promote to return true")
	}
	waitForSemQueues(t, sem, 1, 1)

	sem.Release()
	wg.Wait()

	if len(order) != 2 || order[0] != "bg-promoted" || order[1] != "bg-plain" {
		t.Fatalf("order = %v, want [bg-promoted bg-plain]", order)
	}
}

func TestPrioritySemaphore_NoStarvation(t *testing.T) {
	const maxConsec = 2
	sem := NewPrioritySemaphoreWithFairness(1, maxConsec)
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	bgCtx := WithPriority(context.Background(), PriorityBackground)
	intCtx := WithPriority(context.Background(), PriorityInteractive)

	var bgAcquired atomic.Bool
	var intBeforeBG atomic.Int32

	bgDone := make(chan error, 1)
	go func() {
		err := sem.Acquire(bgCtx)
		if err == nil {
			bgAcquired.Store(true)
			sem.Release()
		}
		bgDone <- err
	}()
	waitForSemQueues(t, sem, 0, 1)

	// Queue 6 interactive waiters ahead of the background waiter.
	const numInteractive = 6
	var wg sync.WaitGroup
	for i := 0; i < numInteractive; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sem.Acquire(intCtx); err != nil {
				t.Errorf("interactive Acquire: %v", err)
				return
			}
			if !bgAcquired.Load() {
				intBeforeBG.Add(1)
			}
			sem.Release()
		}()
	}
	waitForSemQueues(t, sem, numInteractive, 1)

	sem.Release()

	if err := <-bgDone; err != nil {
		t.Fatalf("background Acquire: %v", err)
	}
	wg.Wait()

	// Background waiter must have been granted after at most maxConsec interactive grants.
	if got := intBeforeBG.Load(); got > maxConsec {
		t.Fatalf("interactive grants before background = %d, want <= %d (starvation)", got, maxConsec)
	}
}

func TestPrioritySemaphore_CancellationSafetyAndNoTokenLeak(t *testing.T) {
	sem := NewPrioritySemaphore(1)
	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatalf("initial Acquire: %v", err)
	}

	cancelCtx, cancel := context.WithCancel(WithPriority(context.Background(), PriorityBackground))
	w1Done := make(chan error, 1)
	go func() {
		w1Done <- sem.Acquire(cancelCtx)
	}()
	waitForSemQueues(t, sem, 0, 1)

	cancel()
	if err := <-w1Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter err = %v, want context.Canceled", err)
	}
	waitForSemQueues(t, sem, 0, 0)

	// Release initial token and verify semaphore still has full capacity.
	sem.Release()

	if err := sem.Acquire(context.Background()); err != nil {
		t.Fatalf("Acquire after cancel/release: %v", err)
	}
	sem.Release()
}

func waitForSemQueues(t *testing.T, sem *PrioritySemaphore, wantHigh, wantLow int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		sem.mu.Lock()
		h, l := len(sem.high), len(sem.low)
		sem.mu.Unlock()
		if h == wantHigh && l == wantLow {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for sem queues (high=%d low=%d, want high=%d low=%d)", h, l, wantHigh, wantLow)
		}
		time.Sleep(time.Millisecond)
	}
}
