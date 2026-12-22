package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultLLMResponseHeaderTimeout bounds how long an LLM HTTP request waits
	// for response headers before failing as a pre-header stall.
	DefaultLLMResponseHeaderTimeout = 5 * time.Minute
	// DefaultLLMStreamIdleTimeout bounds how long an open LLM response body may
	// stay silent between reads before failing as a stalled stream. Active
	// streaming resets this timer on every Read call.
	DefaultLLMStreamIdleTimeout = 3 * time.Minute

	defaultLLMDialTimeout         = 30 * time.Second
	defaultLLMTLSHandshakeTimeout = 10 * time.Second
	maxLLMTimeout                 = 24 * time.Hour
)

var (
	// ErrLLMResponseHeaderTimeout indicates the LLM endpoint stalled before
	// sending HTTP response headers.
	ErrLLMResponseHeaderTimeout = errors.New("llm response header timeout")
	// ErrLLMStreamIdleTimeout indicates an LLM response body stopped yielding
	// bytes for longer than the configured idle read timeout.
	ErrLLMStreamIdleTimeout = errors.New("llm stream idle timeout")
)

type llmTimeoutError struct {
	sentinel error
	timeout  time.Duration
	cause    error
}

func (e *llmTimeoutError) Error() string {
	return fmt.Sprintf("%s after %s", e.sentinel.Error(), e.timeout)
}

func (e *llmTimeoutError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.sentinel, context.DeadlineExceeded, e.cause}
	}
	return []error{e.sentinel, context.DeadlineExceeded}
}

func (e *llmTimeoutError) Timeout() bool   { return true }
func (e *llmTimeoutError) Temporary() bool { return true }

// LLMResponseHeaderTimeout returns the configured pre-header stall timeout from
// ARTEX_LLM_RESPONSE_HEADER_TIMEOUT, falling back to DefaultLLMResponseHeaderTimeout
// when unset, invalid, or non-positive.
func LLMResponseHeaderTimeout() time.Duration {
	return parseLLMTimeoutEnv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", DefaultLLMResponseHeaderTimeout)
}

// LLMStreamIdleTimeout returns the configured chunk-resetting idle read timeout
// from ARTEX_LLM_STREAM_IDLE_TIMEOUT, falling back to DefaultLLMStreamIdleTimeout
// when unset, invalid, or non-positive.
func LLMStreamIdleTimeout() time.Duration {
	return parseLLMTimeoutEnv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", DefaultLLMStreamIdleTimeout)
}

// LLMRequestTimeout returns the single per-request bound from
// ARTEX_LLM_REQUEST_TIMEOUT, or 0 when it is unset. Set, it replaces both the
// header and the idle timeout, so one value bounds a whole LLM HTTP request
// (headers and a stalled body alike). It is deliberately not http.Client.Timeout:
// a wall-clock whole-request deadline would abort a healthy long-running stream,
// while these two timers only fire on silence.
func LLMRequestTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("ARTEX_LLM_REQUEST_TIMEOUT"))
	if raw == "" {
		return 0
	}
	return parseLLMTimeoutEnv("ARTEX_LLM_REQUEST_TIMEOUT", 0)
}

func parseLLMTimeoutEnv(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return fallback
	}
	if d > maxLLMTimeout {
		return maxLLMTimeout
	}
	return d
}

// ApplyLLMTransportTimeouts sets bounded dial, TLS handshake, and response
// header timeouts on an owned *http.Transport without setting a wall-clock
// whole-request timeout that would abort healthy long-running streams.
func ApplyLLMTransportTimeouts(tr *http.Transport) {
	if tr == nil {
		return
	}
	if tr.DialContext == nil {
		tr.DialContext = (&net.Dialer{
			Timeout:   defaultLLMDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	if tr.TLSHandshakeTimeout <= 0 {
		tr.TLSHandshakeTimeout = defaultLLMTLSHandshakeTimeout
	}
	tr.ResponseHeaderTimeout = LLMResponseHeaderTimeout()
}

// llmTimeoutTransport wraps any http.RoundTripper to enforce a pre-header
// timeout and a chunk-resetting idle timeout on the response body while
// preserving proxy, TLS, dialer, and custom RoundTripper behavior.
type llmTimeoutTransport struct {
	base              http.RoundTripper
	headerTimeout     time.Duration
	streamIdleTimeout time.Duration
}

func newLLMTimeoutTransport(base http.RoundTripper, headerTimeout, streamIdleTimeout time.Duration) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if headerTimeout <= 0 && streamIdleTimeout <= 0 {
		return base
	}
	return &llmTimeoutTransport{
		base:              base,
		headerTimeout:     headerTimeout,
		streamIdleTimeout: streamIdleTimeout,
	}
}

func (t *llmTimeoutTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	parentCtx := req.Context()
	reqCtx, cancelReq := context.WithCancel(parentCtx)
	outReq := req.Clone(reqCtx)

	var headersDone atomic.Bool
	var headerTimer *time.Timer
	if t.headerTimeout > 0 {
		headerTimer = time.AfterFunc(t.headerTimeout, func() {
			if headersDone.CompareAndSwap(false, true) {
				cancelReq()
			}
		})
	}

	resp, err := t.base.RoundTrip(outReq)
	headerTimedOut := false
	if headerTimer != nil {
		if !headersDone.CompareAndSwap(false, true) {
			headerTimedOut = true
		}
		headerTimer.Stop()
	}

	if err != nil {
		cancelReq()
		if parentCtx.Err() == nil {
			if headerTimedOut {
				return nil, &llmTimeoutError{
					sentinel: ErrLLMResponseHeaderTimeout,
					timeout:  t.headerTimeout,
				}
			}
			if isResponseHeaderTimeoutErr(err) {
				return nil, &llmTimeoutError{
					sentinel: ErrLLMResponseHeaderTimeout,
					timeout:  t.headerTimeout,
					cause:    err,
				}
			}
		}
		return nil, err
	}

	if headerTimedOut {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		cancelReq()
		if parentCtx.Err() != nil {
			return nil, parentCtx.Err()
		}
		return nil, &llmTimeoutError{
			sentinel: ErrLLMResponseHeaderTimeout,
			timeout:  t.headerTimeout,
		}
	}

	if resp == nil || resp.Body == nil {
		cancelReq()
		return resp, nil
	}

	resp.Body = &idleTimeoutReadCloser{
		body:        resp.Body,
		parentCtx:   parentCtx,
		cancelReq:   cancelReq,
		idleTimeout: t.streamIdleTimeout,
	}
	return resp, nil
}

func isResponseHeaderTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout awaiting response headers")
}

// idleTimeoutReadCloser arms a fresh idle timer for each Read call. When the
// upstream stops sending bytes for idleTimeout, it cancels the per-request
// context so net/http unblocks Read cleanly without racing Close against Read,
// and translates the abort into ErrLLMStreamIdleTimeout when the caller's
// context is still live.
type idleTimeoutReadCloser struct {
	body        io.ReadCloser
	parentCtx   context.Context
	cancelReq   context.CancelFunc
	idleTimeout time.Duration
	timedOut    atomic.Bool
	closeOnce   sync.Once
}

func (r *idleTimeoutReadCloser) idleTimeoutErr() error {
	return &llmTimeoutError{
		sentinel: ErrLLMStreamIdleTimeout,
		timeout:  r.idleTimeout,
	}
}

func (r *idleTimeoutReadCloser) Read(p []byte) (int, error) {
	if r.timedOut.Load() {
		if parentErr := r.parentCtx.Err(); parentErr != nil {
			return 0, parentErr
		}
		return 0, r.idleTimeoutErr()
	}

	var readDone atomic.Bool
	var timer *time.Timer
	if r.idleTimeout > 0 {
		timer = time.AfterFunc(r.idleTimeout, func() {
			if readDone.CompareAndSwap(false, true) {
				r.timedOut.Store(true)
				r.cancelReq()
			}
		})
	}

	n, err := r.body.Read(p)
	fired := false
	if timer != nil {
		if !readDone.CompareAndSwap(false, true) {
			fired = true
			r.timedOut.Store(true)
		}
		timer.Stop()
	}

	if err == nil {
		if n == 0 {
			if parentErr := r.parentCtx.Err(); parentErr != nil {
				return 0, parentErr
			}
			if fired || r.timedOut.Load() {
				return 0, r.idleTimeoutErr()
			}
		}
		return n, nil
	}
	if err == io.EOF {
		if parentErr := r.parentCtx.Err(); parentErr != nil {
			return n, parentErr
		}
		if fired || r.timedOut.Load() {
			return n, r.idleTimeoutErr()
		}
		return n, io.EOF
	}
	if (fired || r.timedOut.Load()) && r.parentCtx.Err() == nil {
		return n, r.idleTimeoutErr()
	}
	return n, err
}

func (r *idleTimeoutReadCloser) Close() error {
	var err error
	r.closeOnce.Do(func() {
		err = r.body.Close()
		r.cancelReq()
	})
	return err
}
