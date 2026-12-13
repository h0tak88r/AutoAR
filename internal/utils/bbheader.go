package utils

import (
	"net/http"
	"os"
	"sync"
)

const bbHunterEnv = "BB_HUNTER_ID"

var (
	bbHunterOnce sync.Once
	bbHunterID   string
)

func loadBBHunterID() string {
	bbHunterOnce.Do(func() { bbHunterID = os.Getenv(bbHunterEnv) })
	return bbHunterID
}

type bbHeaderTransport struct {
	base http.RoundTripper
}

func (t *bbHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	id := loadBBHunterID()
	if id != "" {
		r := req.Clone(req.Context())
		r.Header.Set("X-Bug-Bounty-Hunter", id)
		return t.base.RoundTrip(r)
	}
	return t.base.RoundTrip(req)
}

// WrapWithBBHeader wraps any RoundTripper so it injects X-Bug-Bounty-Hunter
// when BB_HUNTER_ID is set.
func WrapWithBBHeader(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &bbHeaderTransport{base: rt}
}

func init() {
	http.DefaultTransport = WrapWithBBHeader(http.DefaultTransport)
}
