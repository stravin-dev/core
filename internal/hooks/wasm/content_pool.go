package wasm

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
)

// Default and maximum time budgets for native content pass and hook evaluation (ADR-0007 §5.4).
const (
	DefaultHookBudget    = 250 * time.Millisecond
	DefaultContentBudget = 500 * time.Millisecond
	MaxContentBudget     = 2 * time.Second

	// InlineEvaluationBudgetExceededCode is the normative ADR-0007 §5.4 rejection code
	// returned when inline evaluation exceeds its time budget on a protected ref.
	InlineEvaluationBudgetExceededCode = "INLINE_EVALUATION_BUDGET_EXCEEDED"
)

// ErrInlineEvaluationBudgetExceeded indicates an inline push evaluation exceeded its time
// budget on a protected ref; callers should instruct the user to land the change via PR.
var ErrInlineEvaluationBudgetExceeded = errors.New(
	InlineEvaluationBudgetExceededCode + ": inline evaluation budget exceeded on protected ref; land this change through a pull request",
)

// ContentPoolConfig configures the dedicated native content-pass and signature worker pool,
// isolated from the Wasm bulkhead semaphore (ADR-0007 §5.2 & §5.4).
type ContentPoolConfig struct {
	MaxConcurrency int
	HookBudget     time.Duration
	ContentBudget  time.Duration
}

func (c ContentPoolConfig) withDefaults() ContentPoolConfig {
	if c.MaxConcurrency <= 0 {
		c.MaxConcurrency = max(1, runtime.NumCPU()/4)
	}
	if c.HookBudget <= 0 {
		c.HookBudget = DefaultHookBudget
	}
	if c.HookBudget > MaxContentBudget {
		c.HookBudget = MaxContentBudget
	}
	if c.ContentBudget <= 0 {
		c.ContentBudget = DefaultContentBudget
	}
	if c.ContentBudget > MaxContentBudget {
		c.ContentBudget = MaxContentBudget
	}
	return c
}

// ContentPool bounds concurrency and enforces ADR-0007 §5.4 time budgets for native
// content-rule evaluation and signature verification separately from the Wasm bulkhead.
type ContentPool struct {
	sem           chan struct{}
	hookBudget    time.Duration
	contentBudget time.Duration
}

// NewContentPool constructs an isolated worker pool with default 25% host vCPU concurrency.
func NewContentPool(cfg ContentPoolConfig) *ContentPool {
	norm := cfg.withDefaults()
	return &ContentPool{
		sem:           make(chan struct{}, norm.MaxConcurrency),
		hookBudget:    norm.HookBudget,
		contentBudget: norm.ContentBudget,
	}
}

// MaxConcurrency returns the bounded worker concurrency of the pool.
func (p *ContentPool) MaxConcurrency() int {
	return cap(p.sem)
}

// HookBudget returns the configured hook time budget.
func (p *ContentPool) HookBudget() time.Duration {
	return p.hookBudget
}

// EffectiveContentBudget clamps a requested tenant budget to (0, MaxContentBudget],
// falling back to the pool's default ContentBudget when requested <= 0.
func (p *ContentPool) EffectiveContentBudget(requested time.Duration) time.Duration {
	if requested <= 0 {
		return p.contentBudget
	}
	if requested > MaxContentBudget {
		return MaxContentBudget
	}
	return requested
}

// Acquire acquires one worker slot from the content pool, respecting ctx cancellation.
func (p *ContentPool) Acquire(ctx context.Context) error {
	select {
	case p.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Release releases a previously acquired worker slot.
func (p *ContentPool) Release() {
	<-p.sem
}

// RunContentPass executes fn inside the isolated content pool with a bounded time budget
// and applies ADR-0007 §5.4 over-cap degradation:
//   - Protected ref + budget exceeded -> ErrInlineEvaluationBudgetExceeded
//   - Unprotected ref + budget exceeded -> Passed=true, BudgetExceeded=true, DeferredRuleIDs=ruleIDs
func (p *ContentPool) RunContentPass(
	ctx context.Context,
	budget time.Duration,
	isProtectedRef bool,
	ruleIDs []string,
	fn func(ctx context.Context) (ContentEvalResult, error),
) (ContentEvalResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	effectiveBudget := p.EffectiveContentBudget(budget)
	runCtx, cancel := context.WithTimeout(ctx, effectiveBudget)
	defer cancel()

	if err := p.Acquire(runCtx); err != nil {
		return handleBudgetDegradation(err, isProtectedRef, ruleIDs)
	}
	defer p.Release()

	res, err := fn(runCtx)
	if err != nil {
		if isBudgetError(runCtx, err) {
			return handleBudgetDegradation(err, isProtectedRef, ruleIDs)
		}
		return ContentEvalResult{}, err
	}
	return res, nil
}

// RunBatch executes fn for indices [0, count) with bounded parallelism inside the content pool.
func (p *ContentPool) RunBatch(ctx context.Context, count int, fn func(ctx context.Context, idx int) error) error {
	if count <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workers := min(count, cap(p.sem))
	if workers <= 1 {
		for i := 0; i < count; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(ctx, i); err != nil {
				return err
			}
		}
		return nil
	}

	batchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan int, count)
	for i := 0; i < count; i++ {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if batchCtx.Err() != nil {
					return
				}
				if err := p.Acquire(batchCtx); err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
				err := fn(batchCtx, idx)
				p.Release()
				if err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

func isBudgetError(ctx context.Context, err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrInlineEvaluationBudgetExceeded) ||
		errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func handleBudgetDegradation(err error, isProtectedRef bool, ruleIDs []string) (ContentEvalResult, error) {
	if isProtectedRef {
		return ContentEvalResult{BudgetExceeded: true}, fmt.Errorf("%w: %w", ErrInlineEvaluationBudgetExceeded, err)
	}
	deferred := make([]string, len(ruleIDs))
	copy(deferred, ruleIDs)
	return ContentEvalResult{
		Passed:          true,
		BudgetExceeded:  true,
		DeferredRuleIDs: deferred,
	}, nil
}
