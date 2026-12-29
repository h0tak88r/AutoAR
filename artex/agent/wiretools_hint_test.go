package agent

import (
	"errors"
	"strings"
	"testing"
)

func TestRawHTTPHostMismatchHint(t *testing.T) {
	t.Parallel()
	err := errors.New(`Host header "haproxy:8001" does not match URL host "10.0.0.1:80"`)
	got := rawHTTPHostMismatchHint(err)
	if !strings.Contains(got, "desync_probe") || !strings.Contains(got, "raw_wire") {
		t.Fatalf("expected vhost/desync hint, got: %s", got)
	}
	other := errors.New("connection refused")
	if got := rawHTTPHostMismatchHint(other); got != "connection refused" {
		t.Fatalf("unexpected hint on unrelated error: %s", got)
	}
}
