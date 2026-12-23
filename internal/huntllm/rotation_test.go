package huntllm

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// severalKeys gives Command Code these keys; asked returns those it was called with.
func severalKeys(t *testing.T, r *rig, keys string, answer func(key string) http.HandlerFunc) (asked func() string) {
	t.Helper()
	var mu sync.Mutex
	var list []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		key := strings.TrimPrefix(q.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		list = append(list, key[strings.LastIndex(key, "-")+1:])
		mu.Unlock()
		answer(key)(w, q)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("COMMANDCODE_API_KEY", keys)
	others := r.provider
	r.provider = func(id string) (brain.Provider, bool) {
		p, ok := others(id)
		if id == "commandcode" {
			p = p.WithEndpoint(srv.URL)
		}
		return p, ok
	}
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		s := strings.Join(list, ",")
		list = nil
		return s
	}
}

func TestHuntsGoOnWithTheNextKey(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	asked := severalKeys(t, r, "next-1,next-2", func(key string) http.HandlerFunc {
		if key == "next-1" {
			return status(429, `{"error":{"message":"quota reached"}}`)
		}
		return status(200, okReply)
	})
	for range 2 {
		if a := r.post(t, "member", workerReq); a.status != 200 {
			t.Fatalf("status %d", a.status)
		}
	}
	if got := asked(); got != "1,2,2" || r.calls() != "" {
		t.Fatalf("keys asked %s, other providers %q", got, r.calls())
	}
	if o := r.Outages(); len(o) != 0 || len(r.noticeList()) != 0 {
		t.Fatalf("the provider works: %+v, %q", o, r.noticeList())
	}
}

func TestProviderIsLeftAloneOnceAllItsKeysRest(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	limited := func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Retry-After", "120")
		status(429, `{"error":{"message":"slow down"}}`)(w, q)
	}
	asked := severalKeys(t, r, "all-1,all-2", func(key string) http.HandlerFunc {
		if key == "all-1" {
			return limited
		}
		return status(402, `{"error":{"message":"insufficient credits"}}`)
	})
	for range 3 {
		if a := r.post(t, "member", workerReq); a.status != 200 {
			t.Fatalf("status %d", a.status)
		}
	}
	if got := asked(); got != "1,2" || r.calls() != "deepseek,deepseek,deepseek" {
		t.Fatalf("keys asked %s, other providers %q", got, r.calls())
	}
	// It is asked again when the first key is free, not after the 30 minutes of the empty one.
	o := r.Outages()["commandcode"]
	if left := time.Until(o.Until); o.Kind != Limited || left < time.Minute || left > 2*time.Minute {
		t.Fatalf("outage = %+v", o)
	}
	if n := r.noticeList(); len(n) != 0 {
		t.Fatalf("a limit passes by itself: %q", n)
	}
	// A new key is used at once.
	t.Setenv("COMMANDCODE_API_KEY", "all-1,all-2,all-3")
	r.post(t, "member", workerReq)
	if got := asked(); got != "3" {
		t.Fatalf("keys asked %s", got)
	}
}

func TestAllKeysWithoutCreditAreTold(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	severalKeys(t, r, "told-1,told-2", func(string) http.HandlerFunc { return status(402, `{}`) })
	r.post(t, "member", workerReq)
	if n := r.noticeList(); len(n) != 1 || !strings.Contains(n[0], "Command Code has no credit left. Hunts go on with DeepSeek") {
		t.Fatalf("notices = %q", n)
	}
}

// A fault of the provider is none of the key: the others are kept for later.
func TestFaultOfTheProviderKeepsTheKey(t *testing.T) {
	r := newRig(t, map[string]http.HandlerFunc{"deepseek": status(200, okReply)})
	asked := severalKeys(t, r, "down-1,down-2", func(string) http.HandlerFunc { return status(503, `{}`) })
	r.post(t, "member", workerReq)
	r.post(t, "member", workerReq)
	if got := asked(); got != "1" || r.Outages()["commandcode"].Kind != Down {
		t.Fatalf("keys asked %s, outages %+v", got, r.Outages())
	}
}

// An answer that breaks off for the key's limit: the next call has the other key.
func TestBrokenAnswerChangesTheKey(t *testing.T) {
	r := newRig(t, nil)
	asked := severalKeys(t, r, "cut-1,cut-2", func(key string) http.HandlerFunc {
		if key == "cut-2" {
			return okStream
		}
		text := `data: {"choices":[{"index":0,"delta":{"content":"par"}}]}`
		return sse(text, text, `data: {"error":{"message":"slow down","code":429}}`)
	})
	r.post(t, "member", workerStreamReq)
	if a := r.post(t, "member", workerStreamReq); a.status != 200 {
		t.Fatalf("status %d: the provider was paused with a key left", a.status)
	}
	if got := asked(); got != "1,2" {
		t.Fatalf("keys asked %s", got)
	}
}
