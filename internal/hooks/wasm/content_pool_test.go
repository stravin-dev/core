package wasm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestContentPoolIsolatedConcurrencyAndBudgets(t *testing.T) {
	pool := NewContentPool(ContentPoolConfig{
		MaxConcurrency: 2,
		HookBudget:     250 * time.Millisecond,
		ContentBudget:  500 * time.Millisecond,
	})

	var active atomic.Int32
	var maxSeen atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := pool.RunContentPass(context.Background(), 0, true, []string{"r1"}, func(_ context.Context) (ContentEvalResult, error) {
				cur := active.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				active.Add(-1)
				return ContentEvalResult{Passed: true}, nil
			})
			if err != nil {
				t.Errorf("RunContentPass error: %v", err)
			}
		}()
	}
	wg.Wait()

	if maxSeen.Load() > 2 {
		t.Fatalf("max concurrent content passes = %d, want <= 2", maxSeen.Load())
	}
}

func TestContentPoolOverCapProtectedRefRejects(t *testing.T) {
	pool := NewContentPool(ContentPoolConfig{
		MaxConcurrency: 1,
		ContentBudget:  25 * time.Millisecond,
	})

	_, err := pool.RunContentPass(context.Background(), 25*time.Millisecond, true, []string{"push-rule-1"}, func(ctx context.Context) (ContentEvalResult, error) {
		<-ctx.Done()
		return ContentEvalResult{}, ctx.Err()
	})
	if !errors.Is(err, ErrInlineEvaluationBudgetExceeded) {
		t.Fatalf("protected ref over-cap err = %v, want ErrInlineEvaluationBudgetExceeded", err)
	}
}

func TestContentPoolOverCapUnprotectedRefDefers(t *testing.T) {
	pool := NewContentPool(ContentPoolConfig{
		MaxConcurrency: 1,
		ContentBudget:  25 * time.Millisecond,
	})

	res, err := pool.RunContentPass(context.Background(), 25*time.Millisecond, false, []string{"push-rule-1", "push-rule-2"}, func(ctx context.Context) (ContentEvalResult, error) {
		<-ctx.Done()
		return ContentEvalResult{}, ctx.Err()
	})
	if err != nil {
		t.Fatalf("unprotected ref over-cap should defer without error, got %v", err)
	}
	if !res.Passed || !res.BudgetExceeded {
		t.Fatalf("expected Passed=true, BudgetExceeded=true, got %+v", res)
	}
	if len(res.DeferredRuleIDs) != 2 || res.DeferredRuleIDs[0] != "push-rule-1" || res.DeferredRuleIDs[1] != "push-rule-2" {
		t.Fatalf("DeferredRuleIDs = %v, want [push-rule-1 push-rule-2]", res.DeferredRuleIDs)
	}
}

func TestContentPoolBudgetClampedTo2Seconds(t *testing.T) {
	pool := NewContentPool(ContentPoolConfig{
		ContentBudget: 10 * time.Second,
	})
	if got := pool.EffectiveContentBudget(10 * time.Second); got != MaxContentBudget {
		t.Fatalf("EffectiveContentBudget = %v, want %v", got, MaxContentBudget)
	}
}
