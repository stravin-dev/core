package cache

import (
	"context"
	"sync"
	"sync/atomic"
)

// Priority classifies NVMe materialization scheduling priority.
type Priority uint8

const (
	// PriorityBackground is for lower-priority maintenance, prewarming, or
	// background synchronization reads that should yield to interactive traffic.
	PriorityBackground Priority = iota
	// PriorityInteractive is the default priority for latency-sensitive
	// human/agent fetches, clones, and RPC reads.
	PriorityInteractive
)

// String returns a human-readable label for p.
func (p Priority) String() string {
	switch p {
	case PriorityBackground:
		return "background"
	case PriorityInteractive:
		return "interactive"
	default:
		return "interactive"
	}
}

type priorityCtxKey struct{}
type flightPriorityCtxKey struct{}

// WithPriority returns a derived context carrying p for materialization
// scheduling. Callers that omit WithPriority default to PriorityInteractive.
func WithPriority(ctx context.Context, p Priority) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, priorityCtxKey{}, p)
}

// PriorityFromContext returns the effective materialization priority for ctx.
// If ctx belongs to a coalesced materialization flight that was dynamically
// promoted, the promoted priority is returned. Untagged contexts default to
// PriorityInteractive.
func PriorityFromContext(ctx context.Context) Priority {
	if ctx == nil {
		return PriorityInteractive
	}
	if fp, ok := ctx.Value(flightPriorityCtxKey{}).(*FlightPriority); ok && fp != nil {
		return fp.Priority()
	}
	if p, ok := ctx.Value(priorityCtxKey{}).(Priority); ok {
		return p
	}
	return PriorityInteractive
}

// FlightPriority tracks the live scheduling priority of an active
// materialization flight and notifies subscribed waiters (such as a
// PrioritySemaphore) when the flight is dynamically promoted.
type FlightPriority struct {
	prio atomic.Uint32

	mu       sync.Mutex
	nextID   uint64
	watchers map[uint64]func(Priority)
}

func newFlightPriority(initial Priority) *FlightPriority {
	fp := &FlightPriority{}
	fp.prio.Store(uint32(initial))
	return fp
}

// Priority returns the flight's current effective priority.
func (fp *FlightPriority) Priority() Priority {
	if fp == nil {
		return PriorityInteractive
	}
	return Priority(fp.prio.Load())
}

// Promote monotonically raises the flight's priority to at least target and
// notifies any registered watchers outside the internal lock. Returns true if
// the priority increased.
func (fp *FlightPriority) Promote(target Priority) bool {
	if fp == nil {
		return false
	}
	for {
		cur := Priority(fp.prio.Load())
		if target <= cur {
			return false
		}
		if fp.prio.CompareAndSwap(uint32(cur), uint32(target)) {
			break
		}
	}

	fp.mu.Lock()
	var callbacks []func(Priority)
	if len(fp.watchers) > 0 {
		callbacks = make([]func(Priority), 0, len(fp.watchers))
		for _, fn := range fp.watchers {
			callbacks = append(callbacks, fn)
		}
	}
	fp.mu.Unlock()

	for _, fn := range callbacks {
		fn(target)
	}
	return true
}

// Subscribe registers fn to be invoked if the flight's priority is promoted
// above PriorityBackground, returning an unsubscribe function.
func (fp *FlightPriority) Subscribe(fn func(Priority)) func() {
	if fp == nil || fn == nil || fp.Priority() >= PriorityInteractive {
		return func() {}
	}
	fp.mu.Lock()
	if fp.Priority() >= PriorityInteractive {
		fp.mu.Unlock()
		return func() {}
	}
	if fp.watchers == nil {
		fp.watchers = make(map[uint64]func(Priority), 1)
	}
	fp.nextID++
	id := fp.nextID
	fp.watchers[id] = fn
	fp.mu.Unlock()

	return func() {
		fp.mu.Lock()
		delete(fp.watchers, id)
		fp.mu.Unlock()
	}
}

// FlightPriorityFromContext returns the live *FlightPriority attached to ctx,
// or nil if ctx is not associated with a promotable background flight.
func FlightPriorityFromContext(ctx context.Context) *FlightPriority {
	if ctx == nil {
		return nil
	}
	fp, _ := ctx.Value(flightPriorityCtxKey{}).(*FlightPriority)
	return fp
}

func withFlightPriority(ctx context.Context, fp *FlightPriority) context.Context {
	return context.WithValue(ctx, flightPriorityCtxKey{}, fp)
}
