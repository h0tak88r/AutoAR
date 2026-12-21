package supervisor

import (
	"context"
	"fmt"
	"sync"
	"time"

	"log"
)

type WorkerHealth struct {
	Name          string    `json:"name"`
	Running       bool      `json:"running"`
	LastHeartbeat time.Time `json:"last_heartbeat,omitempty"`
	Restarts      int       `json:"restarts"`
	LastError     string    `json:"last_error,omitempty"`
	StartedAt     time.Time `json:"started_at,omitempty"`
}

type WorkerOpt func(*worker)

func WithRestart(max int) WorkerOpt {
	return func(w *worker) { w.maxRestarts = max }
}

func WithHeartbeatTimeout(d time.Duration) WorkerOpt {
	return func(w *worker) { w.heartbeatTimeout = d }
}

type worker struct {
	name             string
	fn               func(ctx context.Context)
	maxRestarts      int
	heartbeatTimeout time.Duration

	mu            sync.Mutex
	running       bool
	restarts      int
	lastHeartbeat time.Time
	lastError     string
	startedAt     time.Time
}

type Supervisor struct {
	mu      sync.Mutex
	workers map[string]*worker
	cancel  context.CancelFunc
}

func New() *Supervisor {
	return &Supervisor{workers: make(map[string]*worker)}
}

func (s *Supervisor) Register(name string, fn func(ctx context.Context), opts ...WorkerOpt) {
	w := &worker{
		name:        name,
		fn:          fn,
		maxRestarts: 3,
	}
	for _, o := range opts {
		o(w)
	}
	s.mu.Lock()
	s.workers[name] = w
	s.mu.Unlock()
}

func (s *Supervisor) Start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.workers {
		go s.run(ctx, w)
	}
}

func (s *Supervisor) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
}

func (s *Supervisor) run(ctx context.Context, w *worker) {
	for {
		w.mu.Lock()
		w.running = true
		w.startedAt = time.Now()
		w.lastHeartbeat = time.Now()
		w.mu.Unlock()

		err := s.runOnce(ctx, w)

		w.mu.Lock()
		w.running = false
		if err != nil {
			w.lastError = err.Error()
			w.restarts++
		}
		restarts := w.restarts
		maxRestarts := w.maxRestarts
		w.mu.Unlock()

		if ctx.Err() != nil {
			return
		}

		if err != nil {
			log.Printf("[WARN] supervisor: %s crashed (%d/%d): %v", w.name, restarts, maxRestarts, err)
		}

		if restarts > maxRestarts {
			log.Printf("[ERROR] supervisor: %s exceeded max restarts (%d), giving up", w.name, maxRestarts)
			return
		}

		backoff := time.Duration(restarts) * 2 * time.Second
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (s *Supervisor) runOnce(ctx context.Context, w *worker) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	w.fn(ctx)
	return nil
}

func (s *Supervisor) Heartbeat(name string) {
	s.mu.Lock()
	w, ok := s.workers[name]
	s.mu.Unlock()
	if ok {
		w.mu.Lock()
		w.lastHeartbeat = time.Now()
		w.mu.Unlock()
	}
}

func (s *Supervisor) Health() map[string]WorkerHealth {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]WorkerHealth, len(s.workers))
	for name, w := range s.workers {
		w.mu.Lock()
		out[name] = WorkerHealth{
			Name:          w.name,
			Running:       w.running,
			LastHeartbeat: w.lastHeartbeat,
			Restarts:      w.restarts,
			LastError:     w.lastError,
			StartedAt:     w.startedAt,
		}
		w.mu.Unlock()
	}
	return out
}
