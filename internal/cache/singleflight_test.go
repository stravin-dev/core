package cache

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stravin.dev/core/internal/tenant"
)

func mustTestRepoKey(t *testing.T, tid, rid string) tenant.RepoKey {
	t.Helper()
	k, err := tenant.NewRepoKey(tid, rid)
	if err != nil {
		t.Fatalf("NewRepoKey(%q, %q): %v", tid, rid, err)
	}
	return k
}

func TestRepoFlightGroup_LinearizableCoalescing(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "linearizable")

	var version atomic.Int32
	version.Store(1)

	var executions atomic.Int32
	flight1Started := make(chan struct{})
	releaseFlight1 := make(chan struct{})

	// Caller 1 starts Flight 1 while version == 1.
	var caller1Version int32
	caller1Done := make(chan error, 1)
	go func() {
		caller1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			executions.Add(1)
			v := version.Load()
			caller1Version = v
			close(flight1Started)
			<-releaseFlight1
			return nil
		})
	}()

	<-flight1Started

	// Simulate a write committing after Flight 1 started reading state.
	version.Store(2)

	// Launch 5 callers arriving during Flight 1; they must NOT get Flight 1's
	// stale result, and they MUST coalesce into a single fresh Flight 2.
	const waiters = 5
	var wg sync.WaitGroup
	errs := make(chan error, waiters)
	var flight2Observed atomic.Int32

	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := g.Do(context.Background(), repo, func(ctx context.Context) error {
				executions.Add(1)
				flight2Observed.Store(version.Load())
				return nil
			})
			errs <- err
		}()
	}

	// Wait deterministically until all waiters are queued on the next batch.
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == waiters {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d waiters to queue (got %d)", waiters, queued)
		}
		time.Sleep(time.Millisecond)
	}

	close(releaseFlight1)

	if err := <-caller1Done; err != nil {
		t.Fatalf("caller 1 error: %v", err)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("waiter error: %v", err)
		}
	}

	if caller1Version != 1 {
		t.Fatalf("caller 1 observed version %d, want 1", caller1Version)
	}
	if got := executions.Load(); got != 2 {
		t.Fatalf("total flight executions = %d, want 2 (Flight 1 + single coalesced Flight 2)", got)
	}
	if got := flight2Observed.Load(); got != 2 {
		t.Fatalf("Flight 2 observed version %d, want 2", got)
	}

	g.mu.Lock()
	remaining := len(g.states)
	g.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked %d flight state entries", remaining)
	}
}

func TestRepoFlightGroup_WaiterCancelDoesNotBlockSiblings(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "cancel-sibling")

	flight1Started := make(chan struct{})
	releaseFlight1 := make(chan struct{})
	flight1Done := make(chan error, 1)

	go func() {
		flight1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			close(flight1Started)
			<-releaseFlight1
			return nil
		})
	}()
	<-flight1Started

	// First waiter cancels while Flight 1 is still running.
	cancelCtx, cancel := context.WithCancel(context.Background())
	waiter1Done := make(chan error, 1)
	go func() {
		waiter1Done <- g.Do(cancelCtx, repo, func(ctx context.Context) error {
			t.Error("cancelled waiter callback should not execute")
			return nil
		})
	}()

	// Second waiter stays active and must still execute Flight 2 after Flight 1 finishes.
	var flight2Ran atomic.Int32
	waiter2Done := make(chan error, 1)
	go func() {
		waiter2Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			flight2Ran.Add(1)
			return nil
		})
	}()

	// Wait for both waiters to queue.
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 waiters (got %d)", queued)
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	if err := <-waiter1Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter err = %v, want context.Canceled", err)
	}

	close(releaseFlight1)
	if err := <-flight1Done; err != nil {
		t.Fatalf("flight 1 err = %v", err)
	}
	if err := <-waiter2Done; err != nil {
		t.Fatalf("waiter 2 err = %v", err)
	}
	if got := flight2Ran.Load(); got != 1 {
		t.Fatalf("flight 2 ran %d times, want 1", got)
	}

	g.mu.Lock()
	remaining := len(g.states)
	g.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked %d flight state entries", remaining)
	}
}

func TestRepoFlightGroup_AllWaitersCancelSkipsNextFlight(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "all-cancel")

	var executions atomic.Int32
	flight1Started := make(chan struct{})
	releaseFlight1 := make(chan struct{})
	flight1Done := make(chan error, 1)

	go func() {
		flight1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			executions.Add(1)
			close(flight1Started)
			<-releaseFlight1
			return nil
		})
	}()
	<-flight1Started

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	w1 := make(chan error, 1)
	w2 := make(chan error, 1)
	go func() {
		w1 <- g.Do(ctx1, repo, func(ctx context.Context) error {
			executions.Add(1)
			return nil
		})
	}()
	go func() {
		w2 <- g.Do(ctx2, repo, func(ctx context.Context) error {
			executions.Add(1)
			return nil
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for 2 waiters (got %d)", queued)
		}
		time.Sleep(time.Millisecond)
	}

	cancel1()
	cancel2()
	if err := <-w1; !errors.Is(err, context.Canceled) {
		t.Fatalf("w1 err = %v, want context.Canceled", err)
	}
	if err := <-w2; !errors.Is(err, context.Canceled) {
		t.Fatalf("w2 err = %v, want context.Canceled", err)
	}

	close(releaseFlight1)
	if err := <-flight1Done; err != nil {
		t.Fatalf("flight 1 err = %v", err)
	}
	if got := executions.Load(); got != 1 {
		t.Fatalf("executions = %d, want 1", got)
	}

	g.mu.Lock()
	remaining := len(g.states)
	g.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked %d flight state entries", remaining)
	}
}

func TestRepoFlightGroup_ErrorPropagationAndPanicSafety(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "err-panic")

	// 1. Flight 1 returns an error; queued waiters run Flight 2 and succeed.
	errBoom := errors.New("boom")
	f1Started := make(chan struct{})
	f1Release := make(chan struct{})
	f1Done := make(chan error, 1)

	go func() {
		f1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			close(f1Started)
			<-f1Release
			return errBoom
		})
	}()
	<-f1Started

	w1Done := make(chan error, 1)
	w2Done := make(chan error, 1)
	go func() {
		w1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error { return nil })
	}()
	go func() {
		w2Done <- g.Do(context.Background(), repo, func(ctx context.Context) error { return nil })
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for waiters (got %d)", queued)
		}
		time.Sleep(time.Millisecond)
	}

	close(f1Release)
	if err := <-f1Done; !errors.Is(err, errBoom) {
		t.Fatalf("flight 1 err = %v, want %v", err, errBoom)
	}
	if err := <-w1Done; err != nil {
		t.Fatalf("waiter 1 err = %v, want nil", err)
	}
	if err := <-w2Done; err != nil {
		t.Fatalf("waiter 2 err = %v, want nil", err)
	}

	// 2. Panic in a coalesced batch does not deadlock or report nil to followers.
	p1Started := make(chan struct{})
	p1Release := make(chan struct{})
	p1Done := make(chan error, 1)
	go func() {
		p1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			close(p1Started)
			<-p1Release
			return nil
		})
	}()
	<-p1Started

	var panickedCount atomic.Int32
	var followerErrCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					panickedCount.Add(1)
				}
			}()
			err := g.Do(context.Background(), repo, func(ctx context.Context) error {
				panic("simulated flight panic")
			})
			if err != nil && strings.Contains(err.Error(), "simulated flight panic") {
				followerErrCount.Add(1)
			}
		}()
	}

	deadline = time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for panic-test waiters (got %d)", queued)
		}
		time.Sleep(time.Millisecond)
	}

	close(p1Release)
	if err := <-p1Done; err != nil {
		t.Fatalf("p1 err = %v", err)
	}
	wg.Wait()

	if panickedCount.Load() != 1 || followerErrCount.Load() != 1 {
		t.Fatalf("panicked=%d followerErr=%d, want 1 and 1", panickedCount.Load(), followerErrCount.Load())
	}

	g.mu.Lock()
	remaining := len(g.states)
	g.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("leaked %d flight state entries after panic", remaining)
	}
}

func TestRepoFlightGroup_NextGenPriorityPromotionAndLinearizability(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "prio-promote")

	var version atomic.Int32
	version.Store(1)

	f1Started := make(chan struct{})
	f1Promoted := make(chan struct{})
	f1Release := make(chan struct{})
	f1Done := make(chan error, 1)

	// Flight 1 starts as PriorityBackground.
	bgCtx := WithPriority(context.Background(), PriorityBackground)
	go func() {
		f1Done <- g.Do(bgCtx, repo, func(ctx context.Context) error {
			if got := PriorityFromContext(ctx); got != PriorityBackground {
				t.Errorf("Flight 1 initial priority = %v, want PriorityBackground", got)
			}
			fp := FlightPriorityFromContext(ctx)
			if fp == nil {
				t.Errorf("Flight 1 expected non-nil FlightPriority")
			} else {
				unsub := fp.Subscribe(func(p Priority) {
					if p == PriorityInteractive {
						select {
						case <-f1Promoted:
						default:
							close(f1Promoted)
						}
					}
				})
				defer unsub()
			}
			close(f1Started)
			<-f1Release
			if got := PriorityFromContext(ctx); got != PriorityInteractive {
				t.Errorf("Flight 1 promoted priority = %v, want PriorityInteractive", got)
			}
			return nil
		})
	}()
	<-f1Started

	// Write commits after Flight 1 started.
	version.Store(2)

	// Background waiter queues first on next generation.
	var f2Runs atomic.Int32
	var f2ObservedVersion atomic.Int32
	var f2ObservedPrio atomic.Uint32

	bgWaiterDone := make(chan error, 1)
	go func() {
		bgWaiterDone <- g.Do(bgCtx, repo, func(ctx context.Context) error {
			f2Runs.Add(1)
			f2ObservedVersion.Store(version.Load())
			f2ObservedPrio.Store(uint32(PriorityFromContext(ctx)))
			return nil
		})
	}()

	waitForNextWaiters(t, g, repo, 1)

	// Interactive waiter joins the already-queued next generation.
	intCtx := WithPriority(context.Background(), PriorityInteractive)
	intWaiterDone := make(chan error, 1)
	go func() {
		intWaiterDone <- g.Do(intCtx, repo, func(ctx context.Context) error {
			f2Runs.Add(1)
			f2ObservedVersion.Store(version.Load())
			f2ObservedPrio.Store(uint32(PriorityFromContext(ctx)))
			return nil
		})
	}()

	waitForNextWaiters(t, g, repo, 2)

	// Active Flight 1 must be dynamically promoted via priority inheritance.
	select {
	case <-f1Promoted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for active Flight 1 priority inheritance promotion")
	}

	close(f1Release)

	if err := <-f1Done; err != nil {
		t.Fatalf("Flight 1 err = %v", err)
	}
	if err := <-bgWaiterDone; err != nil {
		t.Fatalf("bg waiter err = %v", err)
	}
	if err := <-intWaiterDone; err != nil {
		t.Fatalf("interactive waiter err = %v", err)
	}

	if got := f2Runs.Load(); got != 1 {
		t.Fatalf("Flight 2 runs = %d, want 1 (coalesced)", got)
	}
	if got := f2ObservedVersion.Load(); got != 2 {
		t.Fatalf("Flight 2 version = %d, want 2 (linearizability)", got)
	}
	if got := Priority(f2ObservedPrio.Load()); got != PriorityInteractive {
		t.Fatalf("Flight 2 priority = %v, want PriorityInteractive", got)
	}
}

func TestRepoFlightGroup_InteractiveWaiterCancelRevertsNextGenPriority(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "prio-revert")

	f1Started := make(chan struct{})
	f1Release := make(chan struct{})
	f1Done := make(chan error, 1)

	bgCtx := WithPriority(context.Background(), PriorityBackground)
	go func() {
		f1Done <- g.Do(bgCtx, repo, func(ctx context.Context) error {
			close(f1Started)
			<-f1Release
			return nil
		})
	}()
	<-f1Started

	var f2Prio atomic.Uint32
	bgWaiterDone := make(chan error, 1)
	go func() {
		bgWaiterDone <- g.Do(bgCtx, repo, func(ctx context.Context) error {
			f2Prio.Store(uint32(PriorityFromContext(ctx)))
			return nil
		})
	}()
	waitForNextWaiters(t, g, repo, 1)

	intCtx, cancelInt := context.WithCancel(WithPriority(context.Background(), PriorityInteractive))
	intWaiterDone := make(chan error, 1)
	go func() {
		intWaiterDone <- g.Do(intCtx, repo, func(ctx context.Context) error {
			f2Prio.Store(uint32(PriorityFromContext(ctx)))
			return nil
		})
	}()
	waitForNextWaiters(t, g, repo, 2)

	// Cancel the interactive waiter before Flight 2 begins.
	cancelInt()
	if err := <-intWaiterDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled interactive waiter err = %v, want context.Canceled", err)
	}
	waitForNextWaiters(t, g, repo, 1)

	close(f1Release)
	if err := <-f1Done; err != nil {
		t.Fatalf("Flight 1 err = %v", err)
	}
	if err := <-bgWaiterDone; err != nil {
		t.Fatalf("bg waiter err = %v", err)
	}

	if got := Priority(f2Prio.Load()); got != PriorityBackground {
		t.Fatalf("Flight 2 priority after interactive cancel = %v, want PriorityBackground", got)
	}
}

func TestRepoFlightGroup_LeaderCancelKeepsFlightAliveForRemainingWaiters(t *testing.T) {
	g := newRepoFlightGroup()
	repo := mustTestRepoKey(t, "acme", "leader-cancel")

	f1Started := make(chan struct{})
	f1Release := make(chan struct{})
	f1Done := make(chan error, 1)
	go func() {
		f1Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			close(f1Started)
			<-f1Release
			return nil
		})
	}()
	<-f1Started

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	f2Started := make(chan struct{})
	f2Release := make(chan struct{})
	var f2CtxErr atomic.Value

	fn2 := func(ctx context.Context) error {
		close(f2Started)
		<-f2Release
		if err := ctx.Err(); err != nil {
			f2CtxErr.Store(err)
			return err
		}
		return nil
	}

	w1Done := make(chan error, 1)
	w2Done := make(chan error, 1)
	go func() { w1Done <- g.Do(ctx1, repo, fn2) }()
	go func() { w2Done <- g.Do(ctx2, repo, fn2) }()
	waitForNextWaiters(t, g, repo, 2)

	// Start Flight 2 and wait until it is running.
	close(f1Release)
	if err := <-f1Done; err != nil {
		t.Fatalf("Flight 1 err = %v", err)
	}
	<-f2Started

	// Cancel W1 (whether W1 is leader or follower, Flight 2 must stay alive for W2).
	cancel1()
	if err := <-w1Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("w1 err = %v, want context.Canceled", err)
	}

	// Release Flight 2; W2 must succeed without seeing cancellation.
	close(f2Release)
	if err := <-w2Done; err != nil {
		t.Fatalf("w2 err = %v, want nil", err)
	}
	if v := f2CtxErr.Load(); v != nil {
		t.Fatalf("Flight 2 observed cancelled context while W2 was active: %v", v)
	}

	// Now verify cancelling ALL waiters on a running coalesced flight cancels fn's ctx.
	f3Started := make(chan struct{})
	f3Release := make(chan struct{})
	f3Done := make(chan error, 1)
	go func() {
		f3Done <- g.Do(context.Background(), repo, func(ctx context.Context) error {
			close(f3Started)
			<-f3Release
			return nil
		})
	}()
	<-f3Started

	a1Ctx, cancelA1 := context.WithCancel(context.Background())
	a2Ctx, cancelA2 := context.WithCancel(context.Background())
	f4Started := make(chan struct{})
	f4Canceled := make(chan struct{})
	fn4 := func(ctx context.Context) error {
		close(f4Started)
		<-ctx.Done()
		close(f4Canceled)
		return ctx.Err()
	}
	a1Done := make(chan error, 1)
	a2Done := make(chan error, 1)
	go func() { a1Done <- g.Do(a1Ctx, repo, fn4) }()
	go func() { a2Done <- g.Do(a2Ctx, repo, fn4) }()
	waitForNextWaiters(t, g, repo, 2)

	close(f3Release)
	if err := <-f3Done; err != nil {
		t.Fatalf("Flight 3 err = %v", err)
	}
	<-f4Started

	cancelA1()
	cancelA2()
	if err := <-a1Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a1 err = %v, want context.Canceled", err)
	}
	if err := <-a2Done; !errors.Is(err, context.Canceled) {
		t.Fatalf("a2 err = %v, want context.Canceled", err)
	}
	select {
	case <-f4Canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Flight 4 ctx cancellation after all waiters cancelled")
	}

	// Ensure state map cleans up once Flight 4 finishes.
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		n := len(g.states)
		g.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked %d flight state entries", n)
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForNextWaiters(t *testing.T, g *repoFlightGroup, repo tenant.RepoKey, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		g.mu.Lock()
		st := g.states[repo]
		queued := 0
		if st != nil && st.next != nil {
			queued = st.next.waiters
		}
		g.mu.Unlock()
		if queued == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d waiters (got %d)", want, queued)
		}
		time.Sleep(time.Millisecond)
	}
}
