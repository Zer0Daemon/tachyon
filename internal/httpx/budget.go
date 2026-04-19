package httpx

import (
	"context"
	"errors"
	"sync/atomic"
)

var ErrBudgetExceeded = errors.New("request budget exceeded")

type requestBudget struct {
	remaining atomic.Int64
}

func newRequestBudget(max int64) *requestBudget {
	var b requestBudget
	b.remaining.Store(max)
	return &b
}

func (b *requestBudget) Take(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		cur := b.remaining.Load()
		if cur <= 0 {
			return ErrBudgetExceeded
		}
		if b.remaining.CompareAndSwap(cur, cur-1) {
			return nil
		}
	}
}

