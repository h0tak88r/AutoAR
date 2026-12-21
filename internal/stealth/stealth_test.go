package stealth

import (
	"net/http"
	"testing"
	"time"
)

func TestPickRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		p := PickRandom()
		if p.Name == "" {
			t.Fatal("profile has no name")
		}
		seen[p.Name] = true
	}
	if len(seen) < 2 {
		t.Errorf("expected variety, got %d unique profiles", len(seen))
	}
}

func TestPickUA(t *testing.T) {
	for _, p := range Profiles {
		ua := p.PickUA()
		if ua == "" {
			t.Errorf("%s: empty user agent", p.Name)
		}
	}
}

func TestJitter(t *testing.T) {
	p := Chrome128
	for i := 0; i < 50; i++ {
		d := p.Jitter()
		if d < p.MinDelay {
			t.Errorf("jitter %v < min %v", d, p.MinDelay)
		}
		if d > p.MaxDelay {
			t.Errorf("jitter %v > max %v", d, p.MaxDelay)
		}
	}
}

func TestTransport(t *testing.T) {
	for _, p := range Profiles {
		tr := p.Transport()
		if tr == nil {
			t.Fatalf("%s: nil transport", p.Name)
		}
		if tr.TLSClientConfig == nil {
			t.Errorf("%s: nil TLS config", p.Name)
		}
	}
}

func TestClient(t *testing.T) {
	c := Chrome128.Client(10 * time.Second)
	if c.Timeout != 10*time.Second {
		t.Errorf("timeout = %v, want 10s", c.Timeout)
	}
}

func TestSetHeaders(t *testing.T) {
	for _, p := range Profiles {
		req, _ := http.NewRequest("GET", "https://example.com", nil)
		p.SetHeaders(req)
		if req.Header.Get("User-Agent") == "" {
			t.Errorf("%s: missing User-Agent", p.Name)
		}
		if req.Header.Get("Accept") == "" {
			t.Errorf("%s: missing Accept", p.Name)
		}
		if req.Header.Get("Accept-Language") == "" {
			t.Errorf("%s: missing Accept-Language", p.Name)
		}
	}
}

func TestSetHeadersChrome(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	Chrome128.SetHeaders(req)
	if req.Header.Get("sec-ch-ua") == "" {
		t.Error("Chrome should set sec-ch-ua")
	}
	if req.Header.Get("sec-ch-ua-mobile") == "" {
		t.Error("Chrome should set sec-ch-ua-mobile")
	}
}

func TestOrderHeaders(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.com", nil)
	Chrome128.SetHeaders(req)
	ordered := Chrome128.OrderHeaders(req)
	if len(ordered) == 0 {
		t.Error("ordered headers should not be empty")
	}
	if _, ok := ordered["User-Agent"]; !ok {
		t.Error("ordered should contain User-Agent")
	}
}

func TestProfileCipherSuites(t *testing.T) {
	for _, p := range Profiles {
		if len(p.CipherSuites) == 0 {
			t.Errorf("%s: empty cipher suites", p.Name)
		}
	}
}
