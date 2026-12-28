package db

import (
	"maps"
	"sync"
	"sync/atomic"
)

// nodeWorker is set in an AutoAR that runs one scan on a scan node. It cannot read the
// settings: it has those that came with the scan. It makes no tables, and leaves the
// result files to the AutoAR that sent the scan.
type nodeWorker struct {
	mu       sync.Mutex
	settings map[string]string
	save     func(key, value string)
}

var asNodeWorker atomic.Pointer[nodeWorker]

// WorkForNode turns this process into the worker of one scan. save gets every setting the
// scan writes.
func WorkForNode(settings map[string]string, save func(key, value string)) {
	w := &nodeWorker{settings: maps.Clone(settings), save: save}
	if w.settings == nil {
		w.settings = map[string]string{}
	}
	asNodeWorker.Store(w)
}

func (w *nodeWorker) get(key string) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.settings[key]
}

func (w *nodeWorker) all() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.settings)
}

func (w *nodeWorker) set(key, value string) {
	w.mu.Lock()
	w.settings[key] = value
	w.mu.Unlock()
	if w.save != nil {
		w.save(key, value)
	}
}
