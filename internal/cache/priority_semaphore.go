package cache

import (
	"context"
	"sync"
)

const defaultMaxConsecutiveInteractive = 4

type semWaiter struct {
	ready   chan struct{}
	prio    Priority
	granted bool
	removed bool
}

// PrioritySemaphore bounds concurrent operations while preferring
// PriorityInteractive waiters over PriorityBackground waiters, supporting
// dynamic in-queue priority promotion and bounded anti-starvation fairness.
type PrioritySemaphore struct {
	capacity           int
	maxConsecutiveHigh int

	mu              sync.Mutex
	inUse           int
	consecutiveHigh int
	high            []*semWaiter
	low             []*semWaiter
}

// NewPrioritySemaphore constructs a PrioritySemaphore with capacity slots and
// the default anti-starvation fairness ratio.
func NewPrioritySemaphore(capacity int) *PrioritySemaphore {
	return NewPrioritySemaphoreWithFairness(capacity, defaultMaxConsecutiveInteractive)
}

// NewPrioritySemaphoreWithFairness constructs a PrioritySemaphore with capacity
// slots that yields one slot to a queued PriorityBackground waiter after at
// most maxConsecutiveInteractive consecutive interactive grants.
func NewPrioritySemaphoreWithFairness(capacity, maxConsecutiveInteractive int) *PrioritySemaphore {
	if capacity <= 0 {
		capacity = 1
	}
	if maxConsecutiveInteractive <= 0 {
		maxConsecutiveInteractive = defaultMaxConsecutiveInteractive
	}
	return &PrioritySemaphore{
		capacity:           capacity,
		maxConsecutiveHigh: maxConsecutiveInteractive,
	}
}

// Acquire claims one semaphore slot or blocks until a slot is granted or ctx is
// cancelled. The uncontended path performs zero heap allocations.
func (s *PrioritySemaphore) Acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	prio := PriorityFromContext(ctx)

	s.mu.Lock()
	if s.inUse < s.capacity && len(s.high) == 0 && len(s.low) == 0 {
		s.inUse++
		s.mu.Unlock()
		return nil
	}
	w := &semWaiter{
		ready: make(chan struct{}),
		prio:  prio,
	}
	if prio >= PriorityInteractive {
		s.high = append(s.high, w)
	} else {
		s.low = append(s.low, w)
	}
	s.mu.Unlock()

	if prio < PriorityInteractive {
		if fp := FlightPriorityFromContext(ctx); fp != nil {
			unsub := fp.Subscribe(func(p Priority) {
				if p >= PriorityInteractive {
					s.promoteWaiter(w)
				}
			})
			defer unsub()
			// Close race window if promotion happened before Subscribe registered.
			if fp.Priority() >= PriorityInteractive {
				s.promoteWaiter(w)
			}
		}
	}

	select {
	case <-w.ready:
		return nil
	case <-ctx.Done():
		s.mu.Lock()
		if w.granted {
			// Slot was transferred concurrently with ctx cancellation; return
			// it immediately so no semaphore capacity is leaked.
			s.mu.Unlock()
			s.Release()
			return ctx.Err()
		}
		s.removeWaiterLocked(w)
		s.mu.Unlock()
		return ctx.Err()
	}
}

// Release frees one semaphore slot, waking the highest-priority eligible waiter
// subject to bounded anti-starvation fairness.
func (s *PrioritySemaphore) Release() {
	s.mu.Lock()
	next := s.pickNextLocked()
	if next != nil {
		next.granted = true
		s.mu.Unlock()
		close(next.ready)
		return
	}
	if s.inUse > 0 {
		s.inUse--
	}
	s.mu.Unlock()
}

// QueueDepths returns the current number of waiting interactive and background
// callers queued on the semaphore.
func (s *PrioritySemaphore) QueueDepths() (interactive, background int) {
	s.mu.Lock()
	interactive, background = len(s.high), len(s.low)
	s.mu.Unlock()
	return interactive, background
}

func (s *PrioritySemaphore) promoteWaiter(w *semWaiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if w.granted || w.removed || w.prio >= PriorityInteractive {
		return
	}
	if removeSemWaiter(&s.low, w) {
		w.prio = PriorityInteractive
		s.high = append(s.high, w)
	}
}

func (s *PrioritySemaphore) removeWaiterLocked(w *semWaiter) {
	if w.removed {
		return
	}
	w.removed = true
	if w.prio >= PriorityInteractive {
		removeSemWaiter(&s.high, w)
	} else {
		removeSemWaiter(&s.low, w)
	}
}

func (s *PrioritySemaphore) pickNextLocked() *semWaiter {
	hasHigh := len(s.high) > 0
	hasLow := len(s.low) > 0
	switch {
	case !hasHigh && !hasLow:
		s.consecutiveHigh = 0
		return nil
	case hasHigh && !hasLow:
		s.consecutiveHigh = 0
		return popFrontWaiter(&s.high)
	case !hasHigh && hasLow:
		s.consecutiveHigh = 0
		return popFrontWaiter(&s.low)
	default:
		if s.consecutiveHigh >= s.maxConsecutiveHigh {
			s.consecutiveHigh = 0
			return popFrontWaiter(&s.low)
		}
		s.consecutiveHigh++
		return popFrontWaiter(&s.high)
	}
}

func popFrontWaiter(q *[]*semWaiter) *semWaiter {
	s := *q
	w := s[0]
	s[0] = nil // avoid retaining pointer in backing array
	*q = s[1:]
	if len(*q) == 0 {
		*q = nil
	}
	return w
}

func removeSemWaiter(q *[]*semWaiter, target *semWaiter) bool {
	s := *q
	for i, w := range s {
		if w == target {
			copy(s[i:], s[i+1:])
			s[len(s)-1] = nil
			*q = s[:len(s)-1]
			if len(*q) == 0 {
				*q = nil
			}
			return true
		}
	}
	return false
}
