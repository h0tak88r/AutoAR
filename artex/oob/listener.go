package oob

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxCallbackBodyDrain = 32 << 10

// Listener is the lightweight HTTP callback receiver. It is only started from
// an explicit opt-in configuration and never opens a port by itself.
type Listener struct {
	store *Store
	ln    net.Listener
	srv   *http.Server
	done  chan struct{}
}

// Start binds addr and serves OOB HTTP callbacks until Close.
func Start(store *Store, addr string) (*Listener, error) {
	if store == nil {
		return nil, errors.New("oob listener requires a store")
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, errors.New("oob listener address is required")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := &Listener{store: store, ln: ln, done: make(chan struct{})}
	l.srv = &http.Server{
		Handler:           l,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() {
		defer close(l.done)
		_ = l.srv.Serve(ln)
	}()
	return l, nil
}

// StartFromEnv starts the HTTP listener only when ConfigFromEnv reports an
// enabled HTTP configuration. Disabled or absent configuration returns
// (nil, cfg, false, nil) and opens no port.
func StartFromEnv(store *Store) (*Listener, Config, bool, error) {
	cfg, enabled, err := ConfigFromEnv()
	if err != nil || !enabled || !cfg.HTTPEnabled() {
		return nil, cfg, false, err
	}
	l, err := Start(store, cfg.Addr)
	if err != nil {
		return nil, cfg, false, err
	}
	return l, cfg, true, nil
}

// Addr returns the bound listener address.
func (l *Listener) Addr() string {
	if l == nil || l.ln == nil {
		return ""
	}
	return l.ln.Addr().String()
}

// Close stops accepting and closes active callback connections.
func (l *Listener) Close() error {
	if l == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := l.srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	if err != nil {
		_ = l.srv.Close()
	}
	_ = l.ln.Close()
	<-l.done
	return err
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := extractCallbackToken(r)
	if token == "" || !l.store.ValidToken(token) {
		http.NotFound(w, r)
		return
	}
	_, _ = io.CopyN(io.Discard, r.Body, maxCallbackBodyDrain)
	l.store.RecordCallback(token, r.Method, r.URL.RequestURI(), r.RemoteAddr)
	w.WriteHeader(http.StatusNoContent)
}

func extractCallbackToken(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	for _, seg := range strings.Split(strings.Trim(r.URL.Path, "/"), "/") {
		if canon, ok := CanonicalToken(seg); ok {
			return canon
		}
	}
	for _, v := range r.URL.Query()["token"] {
		if canon, ok := CanonicalToken(v); ok {
			return canon
		}
	}
	return ""
}

func isCallbackToken(s string) bool {
	_, ok := CanonicalToken(s)
	return ok
}
