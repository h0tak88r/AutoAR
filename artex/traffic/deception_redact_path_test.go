package traffic

import (
	"net/http"
	"strings"
	"testing"
)

// A credential in a route hint usually sits one segment after the label that
// announces it: /reset/<token>, /invite/<token>, /magic/<token>. The hint
// redactor only looked at each segment on its own, so the value went into the
// stored hint and the report in clear, while the signal template path already
// masked exactly that shape.
func TestRedactDeceptionPathMasksTheSegmentAfterItsLabel(t *testing.T) {
	const token = "9fKq2LmZ7Rt4Xv"
	for _, in := range []string{
		"/reset/" + token,
		"/reset/" + token + "/confirm",
		"/invite/" + token,
		"/magic/" + token,
		"/verify/" + token,
		"/recovery/" + token,
		"/api/v1/token/" + token,
		"/users/me/password/" + token,
	} {
		if got := redactDeceptionPath(in); strings.Contains(got, token) {
			t.Errorf("redactDeceptionPath(%q) = %q, still carries the token", in, got)
		}
	}
}

// A chain of labels is still a chain: /invite/recovery/<value> masks the
// segment after "invite" because it is the value that invitation leads to, and
// that masked segment still announces the value after it. Clearing the label
// there left the credential readable.
func TestRedactDeceptionPathMasksAValueAfterAChainedLabel(t *testing.T) {
	const token = "9fKq2LmZ7Rt4Xv"
	for _, in := range []string{
		"/invite/recovery/" + token,
		"/reset/recovery/" + token,
		"/account/verify/confirm/" + token,
	} {
		if got := redactDeceptionPath(in); strings.Contains(got, token) {
			t.Errorf("redactDeceptionPath(%q) = %q, still carries the token", in, got)
		}
	}
	if got := redactDeceptionPath("/invite/recovery/settings"); got != "/invite/[redacted]/settings" {
		t.Errorf("redactDeceptionPath(/invite/recovery/settings) = %q, want the benign action kept", got)
	}
}

// The rule has to stay inside its shape: an ordinary path segment, a benign
// sub-route action and a short value are not credentials, and masking them
// would erase the route the hint exists to name.
func TestRedactDeceptionPathKeepsOrdinaryRoutes(t *testing.T) {
	for _, in := range []string{
		"/api/v1/users/1234567",
		"/reset/ab",
		"/download/file.zip",
		"/login",
	} {
		if got := redactDeceptionPath(in); got != in {
			t.Errorf("redactDeceptionPath(%q) = %q, want it unchanged", in, got)
		}
	}
}

// The hint that reaches the caller is the redacted one, from an HTML body and
// from a JSON route list alike.
func TestExtractDeceptionRouteHintsMasksResetTokens(t *testing.T) {
	const token = "9fKq2LmZ7Rt4Xv"
	body := []byte(`<html><body>
<a href="/reset/` + token + `">reset</a>
<a href="/api/v1/users/1234567">u</a>
</body></html>`)
	hints := ExtractDeceptionRouteHints(body, http.Header{})
	if len(hints) == 0 {
		t.Fatal("no hints extracted")
	}
	var sawUserRoute, sawRedactedReset bool
	for _, h := range hints {
		if strings.Contains(h.Path, token) {
			t.Errorf("hint %q still carries the reset token", h.Path)
		}
		if strings.Contains(h.Path, "/api/v1/users/1234567") {
			sawUserRoute = true
		}
		if h.Path == "/reset/[redacted]" {
			sawRedactedReset = true
		}
	}
	if !sawUserRoute {
		t.Errorf("the ordinary user route was lost from the hints: %+v", hints)
	}
	if !sawRedactedReset {
		t.Errorf("the redacted reset route is not in the hints, so dropping it would pass this test: %+v", hints)
	}

	// The JSON list has to give the same two answers: the credential masked, and
	// the route it was on still named.
	var jsonRedacted bool
	for _, h := range ExtractDeceptionRouteHints([]byte(`{"routes":["/reset/`+token+`","/api/v1/users/1234567"]}`), http.Header{}) {
		if strings.Contains(h.Path, token) {
			t.Errorf("json hint %q still carries the reset token", h.Path)
		}
		if h.Path == "/reset/[redacted]" {
			jsonRedacted = true
		}
	}
	if !jsonRedacted {
		t.Error("the json route list lost the redacted reset route")
	}
}
