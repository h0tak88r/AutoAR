package notify

import (
	"errors"
	"strings"
	"testing"
)

// A scheme is case-insensitive, and a client library writing the failing URL
// back into an error is free to use any case. The address, and any credential
// inside it, must not reach a channel because the text said HTTP://.
func TestRedactURLsInTextMatchesAnySchemeCase(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3tValue9"
	cases := []string{
		`Get "HTTP://user:` + secret + `@hooks.example.test/path": dial tcp: timeout`,
		`Get "Https://user:` + secret + `@hooks.example.test/path": dial tcp: timeout`,
		`post https://user:` + secret + `@hooks.example.test/path failed`,
		`redirect to HTTPS://user:` + secret + `@hooks.example.test/next rejected`,
	}
	for _, in := range cases {
		out := redactURLsInText(in)
		if strings.Contains(out, secret) {
			t.Errorf("credential survived in %q -> %q", in, out)
		}
		if strings.Contains(out, "@hooks.example.test") {
			t.Errorf("address survived in %q -> %q", in, out)
		}
		if !strings.Contains(out, "hooks.example.test") {
			t.Errorf("the host was dropped entirely: %q -> %q", in, out)
		}
	}
}

// The transport-error path uses the same text fallback for errors that are not
// a *url.Error, so it inherits the fix.
func TestRedactTransportErrorMatchesAnySchemeCase(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3tValue9"
	err := errors.New(`redirect policy rejected "HTTP://user:` + secret + `@hooks.example.test/x"`)
	if out := redactTransportError(err); strings.Contains(out, secret) {
		t.Errorf("credential survived: %q", out)
	}
	// Text with no address is returned unchanged.
	if in := errors.New("dial tcp: connection refused"); redactTransportError(in) != in.Error() {
		t.Errorf("plain text changed: %q", redactTransportError(in))
	}
}
