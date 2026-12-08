package cache

import (
	"context"
	"fmt"
	"sync"

	"stravin.dev/core/internal/tenant"
)

type detachedFlight struct {
	mu            sync.Mutex
	activeWaiters int
	cancel        context.CancelFunc
	panicked      bool
	panicVal      any
}

func (d *detachedFlight) cancelWaiter() {
	d.mu.Lock()
	if d.activeWaiters > 0 {
		d.activeWaiters--
	}
	shouldCancel := d.activeWaiters == 0
	cancel := d.cancel
	d.mu.Unlock()
	if shouldCancel && cancel != nil {
		cancel()
	}
}

type flightCall struct {
	done               chan struct{}
	err                error
	flightPrio         *FlightPriority
	detached           *detachedFlight
	waiters            int
	interactiveWaiters int
	started            bool
	priority           Priority
}

type repoFlightState struct {
	active *flightCall
	next   *flightCall
}

// repoFlightGroup provides generation-batched (linearizable) singleflight
// coalescing for concurrent materialization calls sharing a RepoKey.
// Callers arriving while Flight N is already running wait for Flight N to
// complete and coalesce together into a single fresh Flight N+1 whose fn
// starts strictly after their arrival.
//
// When a PriorityInteractive caller joins an already-queued PriorityBackground
// next-generation batch, both the queued batch and any active background flight
// blocking it are dynamically promoted to PriorityInteractive without breaking
// generation-batched linearizability.
type repoFlightGroup struct {
	mu     sync.Mutex
	states map[tenant.RepoKey]*repoFlightState
}

func newRepoFlightGroup() *repoFlightGroup {
	return &repoFlightGroup{
		states: make(map[tenant.RepoKey]*repoFlightState),
	}
}

// Do guarantees every non-cancelled caller observes a flight whose fn started
// at or after its own Do call, while coalescing concurrent waiters into a
// single next-generation flight. Waiters respect ctx cancellation without
// aborting in-flight work for remaining waiters or deadlocking sibling waiters.
func (g *repoFlightGroup) Do(ctx context.Context, key tenant.RepoKey, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	callerPrio := PriorityFromContext(ctx)

	g.mu.Lock()
	st := g.states[key]
	if st == nil {
		c := &flightCall{
			done:     make(chan struct{}),
			started:  true,
			waiters:  1,
			priority: callerPrio,
		}
		if callerPrio >= PriorityInteractive {
			c.interactiveWaiters = 1
		} else {
			c.flightPrio = newFlightPriority(callerPrio)
		}
		g.states[key] = &repoFlightState{active: c}
		g.mu.Unlock()

		flightCtx := ctx
		if c.flightPrio != nil {
			flightCtx = withFlightPriority(ctx, c.flightPrio)
		}
		return g.runFlightDirect(flightCtx, key, c, fn)
	}

	if st.active == nil {
		c := st.next
		if c == nil {
			c = &flightCall{done: make(chan struct{})}
		}
		st.next = nil
		c.started = true
		c.waiters++
		if callerPrio >= PriorityInteractive {
			c.interactiveWaiters++
		}
		c.finalizeStartPriority()
		st.active = c
		return g.startFlightLocked(ctx, callerPrio, key, c, fn)
	}

	if st.next == nil {
		st.next = &flightCall{
			done:     make(chan struct{}),
			priority: callerPrio,
		}
	}
	myBatch := st.next
	myBatch.waiters++
	var activePromote *FlightPriority
	if callerPrio >= PriorityInteractive {
		myBatch.interactiveWaiters++
		myBatch.priority = PriorityInteractive
		if st.active.flightPrio != nil {
			activePromote = st.active.flightPrio
		}
	}
	activeDone := st.active.done
	g.mu.Unlock()

	if activePromote != nil {
		activePromote.Promote(PriorityInteractive)
	}

	select {
	case <-activeDone:
	case <-ctx.Done():
		g.cancelWaiter(key, myBatch, callerPrio)
		return ctx.Err()
	}

	g.mu.Lock()
	if err := ctx.Err(); err != nil {
		det := g.cancelWaiterLocked(key, myBatch, callerPrio)
		g.mu.Unlock()
		if det != nil {
			det.cancelWaiter()
		}
		return err
	}
	if !myBatch.started {
		myBatch.started = true
		myBatch.finalizeStartPriority()
		if cur := g.states[key]; cur != nil {
			if cur.next == myBatch {
				cur.next = nil
			}
			cur.active = myBatch
		} else {
			g.states[key] = &repoFlightState{active: myBatch}
		}
		return g.startFlightLocked(ctx, callerPrio, key, myBatch, fn)
	}
	det := myBatch.detached
	g.mu.Unlock()

	select {
	case <-myBatch.done:
		return myBatch.err
	case <-ctx.Done():
		if det != nil {
			det.cancelWaiter()
		}
		return ctx.Err()
	}
}

func (c *flightCall) finalizeStartPriority() {
	if c.interactiveWaiters > 0 {
		c.priority = PriorityInteractive
		return
	}
	c.priority = PriorityBackground
	if c.flightPrio == nil {
		c.flightPrio = newFlightPriority(PriorityBackground)
	}
}

func (g *repoFlightGroup) startFlightLocked(
	ctx context.Context,
	callerPrio Priority,
	key tenant.RepoKey,
	c *flightCall,
	fn func(context.Context) error,
) error {
	// Only detach from the leader's cancellation when sibling waiters share
	// this batch AND the leader's context is actually cancellable.
	if c.waiters <= 1 || ctx.Done() == nil {
		g.mu.Unlock()
		flightCtx := applyFlightPriorityContext(ctx, callerPrio, c)
		return g.runFlightDirect(flightCtx, key, c, fn)
	}

	baseCtx := applyFlightPriorityContext(context.WithoutCancel(ctx), callerPrio, c)
	flightCtx, cancel := context.WithCancel(baseCtx)
	det := &detachedFlight{
		activeWaiters: c.waiters,
		cancel:        cancel,
	}
	c.detached = det
	g.mu.Unlock()

	go g.runFlightDetached(flightCtx, key, c, det, fn)

	select {
	case <-c.done:
		if det.panicked {
			panic(det.panicVal)
		}
		return c.err
	case <-ctx.Done():
		det.cancelWaiter()
		return ctx.Err()
	}
}

func applyFlightPriorityContext(ctx context.Context, callerPrio Priority, c *flightCall) context.Context {
	if c.flightPrio != nil {
		return withFlightPriority(ctx, c.flightPrio)
	}
	if c.priority > callerPrio {
		return WithPriority(ctx, c.priority)
	}
	return ctx
}

func (g *repoFlightGroup) runFlightDirect(ctx context.Context, key tenant.RepoKey, c *flightCall, fn func(context.Context) error) error {
	defer func() {
		if r := recover(); r != nil {
			c.err = fmt.Errorf("cache: materialization flight panicked: %v", r)
			g.finishActive(key, c)
			panic(r)
		}
		g.finishActive(key, c)
	}()

	c.err = fn(ctx)
	return c.err
}

func (g *repoFlightGroup) runFlightDetached(
	ctx context.Context,
	key tenant.RepoKey,
	c *flightCall,
	det *detachedFlight,
	fn func(context.Context) error,
) {
	defer det.cancel()
	defer func() {
		if r := recover(); r != nil {
			det.panicked = true
			det.panicVal = r
			c.err = fmt.Errorf("cache: materialization flight panicked: %v", r)
		}
		g.finishActive(key, c)
	}()

	c.err = fn(ctx)
}

func (g *repoFlightGroup) finishActive(key tenant.RepoKey, c *flightCall) {
	g.mu.Lock()
	if st := g.states[key]; st != nil && st.active == c {
		st.active = nil
		if st.next == nil {
			delete(g.states, key)
		}
	}
	g.mu.Unlock()
	close(c.done)
}

func (g *repoFlightGroup) cancelWaiter(key tenant.RepoKey, batch *flightCall, callerPrio Priority) {
	g.mu.Lock()
	det := g.cancelWaiterLocked(key, batch, callerPrio)
	g.mu.Unlock()
	if det != nil {
		det.cancelWaiter()
	}
}

func (g *repoFlightGroup) cancelWaiterLocked(key tenant.RepoKey, batch *flightCall, callerPrio Priority) *detachedFlight {
	if batch.started {
		return batch.detached
	}
	batch.waiters--
	if callerPrio >= PriorityInteractive && batch.interactiveWaiters > 0 {
		batch.interactiveWaiters--
		if batch.interactiveWaiters == 0 {
			batch.priority = PriorityBackground
		}
	}
	if batch.waiters > 0 {
		return nil
	}
	if st := g.states[key]; st != nil && st.next == batch {
		st.next = nil
		if st.active == nil {
			delete(g.states, key)
		}
	}
	return nil
}
