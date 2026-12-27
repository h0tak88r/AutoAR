package egress

import (
	"io"
	"net/http"
	"testing"
)

func TestCacheKeyIncludesReqHost(t *testing.T) {
	g := New(open)
	s := newServer(t, 0, func(_ int64, w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "vhost="+r.Host)
	})
	client := &http.Client{Transport: g.Transport("test", nil)}
	get := func(host string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(task("t1"), http.MethodGet, s.URL+"/profile", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	if got := get("tenant-a.example"); got != "vhost=tenant-a.example" {
		t.Fatalf("first body = %q, want vhost=tenant-a.example", got)
	}
	if got := get("tenant-b.example"); got != "vhost=tenant-b.example" {
		t.Fatalf("second body = %q, want vhost=tenant-b.example", got)
	}
	if hits := s.hits.Load(); hits != 2 {
		t.Fatalf("upstream hits = %d, want 2", hits)
	}
}
