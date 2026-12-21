package hunt

// Service runs Hunt Runs as background goroutines with a concurrency cap, so an
// API handler can start a run and return immediately. It is the single place the
// rest of AutoAR touches the engine: build one at boot, Start(runID) to launch,
// Stop(runID) to pause (resumable). One Service per process.

import (
	"context"
	"errors"
	"sort"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/captchasolver"
)

// NewEngine builds an Engine with the real roles: an Opus planner + validator
// and a provider-rotation worker. workerName labels this engine's frontier
// claims (informational with one process).
func NewEngine(workerName string) *Engine {
	return &Engine{
		Planner:    NewAgentPlanner(),
		Worker:     NewAgentWorker(),
		Validator:  NewAgentValidator(),
		WorkerName: workerName,
	}
}

// ErrAlreadyRunning is returned by Start when the run is already in flight.
var ErrAlreadyRunning = errors.New("hunt: run is already running")

// Service owns the running goroutines and the concurrency semaphore.
type Service struct {
	mu        sync.Mutex
	running   map[string]context.CancelFunc
	sem       chan struct{}
	newEngine func(workerName string) *Engine

	// Logf, when set, is passed to each engine and used for service-level lines.
	Logf func(format string, args ...any)
	// OnDone, when set, is called when a run goroutine finishes (after the slot
	// is released), with the terminal status and any error. Used for tests and
	// for post-run notification.
	OnDone func(runID, status string, err error)
	// OnOperatorNeeded, when set, is passed to each engine and fired when a run
	// pauses for a human operator to solve a bot-challenge (operator take-over).
	OnOperatorNeeded func(runID, message string)
	// CaptchaSolver, when set, is passed to each engine for auto-solving.
	CaptchaSolver *captchasolver.Solver
}

// NewService builds a Service that runs at most maxConcurrent runs at once
// (values <= 0 mean 1). The cap protects a shared box: extra Start calls queue
// until a slot frees.
func NewService(maxConcurrent int) *Service {
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}
	return &Service{
		running:   map[string]context.CancelFunc{},
		sem:       make(chan struct{}, maxConcurrent),
		newEngine: NewEngine,
	}
}

// Start launches runID in the background and returns immediately. If the
// concurrency cap is reached the run waits for a slot (cancellable while it
// waits). Starting a run already in flight returns ErrAlreadyRunning.
func (s *Service) Start(runID string) error {
	s.mu.Lock()
	if _, ok := s.running[runID]; ok {
		s.mu.Unlock()
		return ErrAlreadyRunning
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.running[runID] = cancel
	s.mu.Unlock()

	go func() {
		var status string
		var err error
		defer func() {
			s.mu.Lock()
			delete(s.running, runID)
			s.mu.Unlock()
			cancel()
			if s.OnDone != nil {
				s.OnDone(runID, status, err)
			}
		}()
		// Wait for a concurrency slot, or give up if cancelled while queued.
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-ctx.Done():
			return
		}
		eng := s.newEngine("engine")
		if eng.Logf == nil {
			eng.Logf = s.Logf
		}
		if eng.OnOperatorNeeded == nil {
			eng.OnOperatorNeeded = s.OnOperatorNeeded
		}
		if eng.CaptchaSolver == nil && s.CaptchaSolver != nil {
			eng.CaptchaSolver = s.CaptchaSolver
		}
		status, err = eng.Run(ctx, runID)
	}()
	return nil
}

// Stop cancels a running run, which pauses it (resumable). It reports whether a
// run was actually running.
func (s *Service) Stop(runID string) bool {
	s.mu.Lock()
	cancel, ok := s.running[runID]
	s.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

// IsRunning reports whether the run is currently in flight (queued or running).
func (s *Service) IsRunning(runID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.running[runID]
	return ok
}

// Running lists the run ids currently in flight, sorted.
func (s *Service) Running() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.running))
	for id := range s.running {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
