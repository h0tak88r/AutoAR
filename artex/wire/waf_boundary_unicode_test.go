package wire

import (
	"strings"
	"testing"
)

func TestWAFMultipartBoundaryNonASCIIBeforeParameter(t *testing.T) {
	// The bare ";;" makes mime.ParseMediaType fail, which takes the fallback.
	contentType := "multipart/form-data;; x=" + strings.Repeat("\u023a", 16) + "; Boundary=abc"
	if got := wafMultipartBoundary(contentType); got != "abc" {
		t.Errorf("boundary = %q, want %q", got, "abc")
	}
}
