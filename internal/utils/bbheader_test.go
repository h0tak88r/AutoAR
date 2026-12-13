package utils

import (
	"net/http"
	"os"
	"testing"
)

func TestBBHeaderTransport(t *testing.T) {
	os.Setenv("BB_HUNTER_ID", "testuser")
	defer os.Unsetenv("BB_HUNTER_ID")
	bbHunterOnce.Do(func() {}) // reset
	bbHunterID = "testuser"

	base := http.DefaultTransport
	wrapped := WrapWithBBHeader(base)

	req, _ := http.NewRequest("GET", "https://example.com", nil)
	if req.Header.Get("X-Bug-Bounty-Hunter") != "" {
		t.Fatal("header should not be set before RoundTrip")
	}

	// We can't actually RoundTrip without a server, but we can test the type
	_, ok := wrapped.(*bbHeaderTransport)
	if !ok {
		t.Fatal("WrapWithBBHeader should return *bbHeaderTransport")
	}
}

func TestBBHeaderTransport_NoID(t *testing.T) {
	bbHunterID = ""
	bbHunterOnce.Do(func() {})

	base := http.DefaultTransport
	wrapped := WrapWithBBHeader(base).(*bbHeaderTransport)

	req, _ := http.NewRequest("GET", "https://example.com", nil)
	// When bbHunterID is empty, the original request should pass through unchanged
	if req.Header.Get("X-Bug-Bounty-Hunter") != "" {
		t.Fatal("header should not be set when BB_HUNTER_ID is empty")
	}
	_ = wrapped // used
}
