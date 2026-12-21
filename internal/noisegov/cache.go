package noisegov

import (
	"bytes"
	"io"
	"net/http"
	"sync"
	"time"
)

// maxCachedBody bounds how large a response body may be before it is considered
// uncacheable, keeping the cache from growing without limit.
const maxCachedBody = 1 << 20 // 1 MiB

// cachedResponse is an in-memory, fully-buffered snapshot of an HTTP response
// that can be replayed any number of times.
type cachedResponse struct {
	status  int
	header  http.Header
	body    []byte
	expires time.Time
}

// toResponse materialises a fresh *http.Response, each with its own body
// reader, so callers can read and close it independently.
func (c *cachedResponse) toResponse(req *http.Request) *http.Response {
	return &http.Response{
		Status:        http.StatusText(c.status),
		StatusCode:    c.status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        c.header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(c.body)),
		ContentLength: int64(len(c.body)),
		Request:       req,
	}
}

// respCache provides an optional short-lived GET cache with singleflight
// deduplication: concurrent identical requests collapse into one upstream call,
// and a completed response is reused until it expires.
type respCache struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*cacheEntry
}

type cacheEntry struct {
	done      chan struct{}   // closed when the fetch completes
	completed bool            // true once resp/err are set
	resp      *cachedResponse // nil on error / uncacheable
	err       error
}

func newRespCache(ttl time.Duration, now func() time.Time) *respCache {
	return &respCache{ttl: ttl, now: now, entries: make(map[string]*cacheEntry)}
}

// do returns a cached response for key when a fresh one exists, waits for an
// in-flight fetch of the same key (deduplication), or otherwise runs fetch
// exactly once. fetch returns a fully-buffered cachedResponse. The result is
// cached for ttl only when it is storable (2xx–4xx except 429, within the body
// cap); failures, errors, and non-storable responses are still returned to the
// caller (and shared with in-flight waiters) but never retained.
func (c *respCache) do(key string, fetch func() (*cachedResponse, error)) (*cachedResponse, error) {
	c.mu.Lock()
	if e := c.entries[key]; e != nil {
		if !e.completed {
			// An identical request is already in flight — wait and share it.
			c.mu.Unlock()
			<-e.done
			return e.resp, e.err
		}
		if e.resp != nil && c.now().Before(e.resp.expires) {
			// Fresh cache hit.
			c.mu.Unlock()
			return e.resp, nil
		}
		// Stale or previously failed — drop it and refetch below.
		delete(c.entries, key)
	}
	e := &cacheEntry{done: make(chan struct{})}
	c.entries[key] = e
	c.mu.Unlock()

	resp, err := fetch()

	c.mu.Lock()
	e.resp, e.err, e.completed = resp, err, true
	if err == nil && resp != nil && cacheable(resp.status, len(resp.body)) {
		resp.expires = c.now().Add(c.ttl)
	} else {
		// Never retain failures or non-storable responses, but keep e populated
		// so any in-flight waiters still receive this result.
		delete(c.entries, key)
	}
	close(e.done)
	c.mu.Unlock()
	return resp, err
}

// cacheable reports whether a GET response should be stored. Server errors and
// rate-limit responses are never cached (we want to back off, not memoise
// them), and oversized bodies are skipped.
func cacheable(status int, bodyLen int) bool {
	if bodyLen > maxCachedBody {
		return false
	}
	if status == http.StatusTooManyRequests {
		return false
	}
	return status < 500
}
