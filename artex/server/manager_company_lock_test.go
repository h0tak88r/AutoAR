package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLockCompanyCtxHonorsCancellation checks that acquiring the company gate
// returns once the request context is done instead of blocking indefinitely, so
// a slow company deletion holding the gate cannot hang task creation past its
// deadline.
func TestLockCompanyCtxHonorsCancellation(t *testing.T) {
	m := &Manager{}
	m.lockCompany() // occupy the single slot, like an in-progress company deletion
	defer m.unlockCompany()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := m.lockCompanyCtx(ctx)
	if err == nil {
		m.unlockCompany() // unexpected acquire; keep the gate balanced
		t.Fatal("lockCompanyCtx acquired a held gate; want a context error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lockCompanyCtx err = %v, want context.DeadlineExceeded", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("lockCompanyCtx blocked %v past the deadline", waited)
	}
}

// TestLockCompanyCtxAcquiresWhenFree checks the normal path: a free gate is
// acquired without error and can be released.
func TestLockCompanyCtxAcquiresWhenFree(t *testing.T) {
	t.Parallel()
	m := &Manager{}
	if err := m.lockCompanyCtx(context.Background()); err != nil {
		t.Fatalf("lockCompanyCtx on a free gate: %v", err)
	}
	m.unlockCompany()

	// The gate is a single slot: a second acquire after release still succeeds.
	if err := m.lockCompanyCtx(context.Background()); err != nil {
		t.Fatalf("lockCompanyCtx after release: %v", err)
	}
	m.unlockCompany()
}
