package utils

import (
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// ShutdownManager handles the lifecycle of the application during a termination event.
// It tracks active scans and ensures they complete (or timeout) before the process exits.
type ShutdownManager struct {
	mu              sync.RWMutex
	shutdownFlag    bool
	activeScans     int
	shutdownTimeout time.Duration
	logger          *logrus.Logger
	onShutdown      []func() error
}

var (
	// GlobalShutdownManager is the global shutdown manager
	GlobalShutdownManager *ShutdownManager
	shutdownOnce          sync.Once
)

// InitShutdownManager initializes the global singleton [ShutdownManager] instance.
func InitShutdownManager(timeout time.Duration, logger *logrus.Logger) *ShutdownManager {
	shutdownOnce.Do(func() {
		if timeout == 0 {
			timeout = 5 * time.Minute // Default 5 minutes
		}
		GlobalShutdownManager = &ShutdownManager{
			shutdownTimeout: timeout,
			logger:          logger,
			onShutdown:      make([]func() error, 0),
		}
	})
	return GlobalShutdownManager
}

// GetShutdownManager returns the global singleton [ShutdownManager] instance.
func GetShutdownManager() *ShutdownManager {
	if GlobalShutdownManager == nil {
		return InitShutdownManager(5*time.Minute, GetLogger())
	}
	return GlobalShutdownManager
}

// IsShuttingDown returns true if the shutdown process has been initiated.
func (sm *ShutdownManager) IsShuttingDown() bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.shutdownFlag
}

// IncrementActiveScans increments the active scan counter
func (sm *ShutdownManager) IncrementActiveScans() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.activeScans++
}

// DecrementActiveScans decrements the active scan counter
func (sm *ShutdownManager) DecrementActiveScans() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if sm.activeScans > 0 {
		sm.activeScans--
	}
}
