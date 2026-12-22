package intercept

import (
	"net/http"
	"testing"
)

func TestIdentityCheck(t *testing.T) {
	for _, h := range []IdentityHeader{{"X-Bug-Bounty", "hunter-7"}, {"Bugcrowd-Username", "a b"}} {
		if err := (Identity{Headers: []IdentityHeader{h}}).Check(); err != nil {
			t.Errorf("%v refused: %v", h, err)
		}
	}
	for _, h := range []IdentityHeader{{"Host", "x"}, {"cookie", "a=b"}, {"Authorization", "x"}, {"Content-Length", "1"}, {"Proxy-Authorization", "x"},
		{"Transfer-Encoding", "chunked"}, {"X Bad", "x"}, {"", "x"}, {"X-A", ""}, {"X-A", "a\r\nX-B: c"}, {"User-Agent", "x"}} {
		if err := (Identity{Headers: []IdentityHeader{h}}).Check(); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
	if (Identity{UserAgent: "a\nb"}).Check() == nil || (Identity{PerSecond: -1}).Check() == nil || (Identity{Headers: make([]IdentityHeader, 9)}).Check() == nil {
		t.Error("a bad identity was accepted")
	}
}

func TestIdentityApply(t *testing.T) {
	id := Identity{Headers: []IdentityHeader{{"X-Bug-Bounty", "hunter-7"}}, UserAgent: "acme-bounty/1.0"}
	h := http.Header{"X-Bug-Bounty": {"researcher", "me"}, "User-Agent": {"curl/8.5"}}
	id.Apply(h)
	id.Apply(h) // a second time changes nothing
	if v := h.Values("X-Bug-Bounty"); len(v) != 1 || v[0] != "hunter-7" || h.Get("User-Agent") != "curl/8.5 acme-bounty/1.0" {
		t.Errorf("headers = %v", h)
	}
	h = http.Header{}
	id.Apply(h)
	if h.Get("User-Agent") != "acme-bounty/1.0" {
		t.Errorf("without a User-Agent: %v", h)
	}
	h = http.Header{"User-Agent": {"curl/8.5"}}
	(Identity{}).Apply(h)
	if len(h) != 1 || h.Get("User-Agent") != "curl/8.5" {
		t.Errorf("nothing demanded: %v", h)
	}
}
