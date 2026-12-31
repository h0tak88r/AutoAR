package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Driver messages can include connection details or data from failed rows.
func sideRetentionLogError(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		return "SQLSTATE " + pgErr.Code
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded.Error()
	default:
		return fmt.Sprintf("%T", err)
	}
}

func (st *sideQuestionState) HasPendingCheckpoint(key string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	_, ok := st.pending[key]
	return ok
}

// Recheck and reserve in the same critical section as publish. Never hold
// the shared mutex across database I/O, even if COMMIT fails or stalls.
func (st *sideQuestionState) ReserveSideExpiry(keys []string) func() {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, key := range keys {
		if _, pending := st.pending[key]; pending || st.expiring[key] != nil {
			return nil
		}
	}
	done := make(chan struct{})
	for _, key := range keys {
		st.expiring[key] = done
	}
	return func() {
		st.mu.Lock()
		defer st.mu.Unlock()
		for _, key := range keys {
			delete(st.expiring, key)
		}
		close(done)
	}
}

func (s *Server) startSideQuestionRetention() {
	ctx, pg := s.ctx, s.m.pg
	s.sideRetentionWG.Go(func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for ctx.Err() == nil {
			n, err := pg.SweepSideQuestionRetention(ctx, s.side)
			if err != nil && ctx.Err() == nil {
				slog.Error("[btw] retention sweep failed", "deleted", n, "err", sideRetentionLogError(err))
			} else if n > 0 {
				slog.Info("[btw] retention sweep deleted sessions", "deleted", n)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}
