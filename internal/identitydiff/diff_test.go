package identitydiff

import (
	"strings"
	"testing"
)

// Sentinel secrets and values. Every fixture reuses these so the privacy test
// can assert none of them ever reach the report. example.com / acme are used
// throughout — no real program names.
const (
	tokenA    = "SECRET_TOKEN_AAAA_zzzz1111"
	tokenB    = "SECRET_TOKEN_BBBB_yyyy2222"
	sessA     = "SESSIONVALUE_AAAA_cookieSecret"
	sessB     = "SESSIONVALUE_BBBB_cookieSecret"
	victimPII = "victim.owner@private.example"
	victimBal = "VICTIM_SECRET_BALANCE_9999"
)

// victimBody is identity B's own object; in the IDOR case A receives the same.
const victimBody = `{"id":1002,"owner":"` + victimPII + `","balance":"` + victimBal +
	`","plan":"gold","active":true}`

func reqA(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: acme.example\r\n" +
		"Authorization: Bearer " + tokenA + "\r\nCookie: session=" + sessA + "\r\n\r\n"
}
func reqB(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: acme.example\r\n" +
		"Authorization: Bearer " + tokenB + "\r\nCookie: session=" + sessB + "\r\n\r\n"
}
func jsonResp(status, body string) string {
	return "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\n\r\n" + body
}

func TestLikelyIDOR(t *testing.T) {
	// A (attacker token) and B (owner token) both read invoice 1002 and get the
	// same populated object: A received B's data.
	rep := Compare(
		Exchange{Label: "attacker A", Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Exchange{Label: "owner B", Request: reqB("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})

	if rep.Identity.SameIdentity {
		t.Fatalf("identities must differ: %+v", rep.Identity)
	}
	if rep.Identity.A.Fingerprint == rep.Identity.B.Fingerprint || rep.Identity.A.Fingerprint == "" {
		t.Fatalf("fingerprints must be present and differ: %q %q", rep.Identity.A.Fingerprint, rep.Identity.B.Fingerprint)
	}
	if !rep.Endpoint.Same || rep.Endpoint.PathTemplateA != "/api/invoices/{id}" {
		t.Fatalf("endpoint should match as /api/invoices/{id}: %+v", rep.Endpoint)
	}
	if !rep.Response.JSON || rep.Response.Body == nil {
		t.Fatalf("response should be JSON-diffed: %+v", rep.Response)
	}
	if rep.Response.Body.Similarity != 1 {
		t.Fatalf("identical bodies should be 100%% similar: %v", rep.Response.Body.Similarity)
	}
	if rep.Signal != SignalLikely {
		t.Fatalf("expected likely, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

func TestSameIdentityNoBug(t *testing.T) {
	rep := Compare(
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if !rep.Identity.SameIdentity {
		t.Fatalf("same token should be same identity: %+v", rep.Identity)
	}
	if rep.Signal != SignalNone {
		t.Fatalf("same identity must be none, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

func TestDifferentIdentityForbidden(t *testing.T) {
	rep := Compare(
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("403 Forbidden", `{"error":"forbidden"}`)},
		Exchange{Request: reqB("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if rep.Signal != SignalNone {
		t.Fatalf("403 to the attacker must be none, got %q (%s)", rep.Signal, rep.Rationale)
	}
	if !strings.Contains(rep.Rationale, "403") {
		t.Fatalf("rationale should cite the 403: %s", rep.Rationale)
	}
}

func TestDifferentIdentityEmptyBody(t *testing.T) {
	rep := Compare(
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", `{"error":null,"data":null}`)},
		Exchange{Request: reqB("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if rep.Signal != SignalNone {
		t.Fatalf("sparse cross-identity body must be none, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

func TestPossibleWhenPartialOverlap(t *testing.T) {
	// A gets a populated body but it is mostly A's own fields, overlapping B
	// only a little.
	aBody := `{"id":1002,"owner":"attacker@example.com","balance":"MY_OWN_BAL","plan":"silver","active":false}`
	rep := Compare(
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", aBody)},
		Exchange{Request: reqB("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if rep.Signal != SignalPossible {
		t.Fatalf("partial overlap should be possible, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

func TestNonJSONResponses(t *testing.T) {
	htmlA := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Account dashboard for a substantial page of content here</body></html>"
	htmlB := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Account dashboard for a substantial page of content here</body></html>"
	rep := Compare(
		Exchange{Request: reqA("/dashboard"), Response: htmlA},
		Exchange{Request: reqB("/dashboard"), Response: htmlB},
		Options{})
	if rep.Response.JSON {
		t.Fatalf("html must not be JSON-diffed")
	}
	if rep.Response.Body != nil {
		t.Fatalf("no JSON body diff for html: %+v", rep.Response.Body)
	}
	if rep.Signal != SignalPossible {
		t.Fatalf("comparable non-JSON bodies, different identity → possible, got %q (%s)", rep.Signal, rep.Rationale)
	}
	if len(rep.Notes) == 0 {
		t.Fatalf("expected a structural note for non-JSON")
	}
}

func TestMalformedInput(t *testing.T) {
	// Must not panic and must stay conservative (none).
	for _, ex := range [][2]Exchange{
		{{Request: "", Response: ""}, {Request: "", Response: ""}},
		{{Request: "garbage with no structure", Response: "???"}, {Request: "also junk", Response: "{"}},
		{{Request: "GET", Response: "HTTP/1.1"}, {Request: "POST /x", Response: "200"}},
	} {
		rep := Compare(ex[0], ex[1], Options{})
		if rep.Signal != SignalNone {
			t.Errorf("malformed input should be none, got %q (%s)", rep.Signal, rep.Rationale)
		}
	}
}

func TestEndpointMismatch(t *testing.T) {
	rep := Compare(
		Exchange{Request: reqA("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Exchange{Request: reqB("/api/orders/55"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if rep.Endpoint.Same {
		t.Fatalf("different paths must not match: %+v", rep.Endpoint)
	}
	if rep.Signal != SignalNone {
		t.Fatalf("different endpoints must be none, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

func TestObjectIDDeltaPathAndQuery(t *testing.T) {
	a := "GET /api/invoices/1002?user_id=1002&token=" + tokenA + " HTTP/1.1\r\nHost: acme.example\r\nAuthorization: Bearer " + tokenA + "\r\n\r\n"
	b := "GET /api/invoices/1003?user_id=1003&token=" + tokenB + " HTTP/1.1\r\nHost: acme.example\r\nAuthorization: Bearer " + tokenB + "\r\n\r\n"

	// Default: names only, no values.
	rep := Compare(Exchange{Request: a, Response: jsonResp("200 OK", victimBody)},
		Exchange{Request: b, Response: jsonResp("200 OK", victimBody)}, Options{})
	byName := map[string]ObjectIDDelta{}
	for _, d := range rep.ObjectIDs {
		byName[d.Location+":"+d.Name] = d
	}
	if _, ok := byName["path:invoices/{id}"]; !ok {
		t.Fatalf("expected path id delta, got %+v", rep.ObjectIDs)
	}
	if d, ok := byName["query:user_id"]; !ok || d.Class != "different" || !d.IDLike {
		t.Fatalf("expected query user_id id-like delta, got %+v", rep.ObjectIDs)
	}
	if d, ok := byName["query:token"]; !ok || !d.Sensitive {
		t.Fatalf("token query param must be flagged sensitive, got %+v", rep.ObjectIDs)
	}
	for _, d := range rep.ObjectIDs {
		if d.ValueA != "" || d.ValueB != "" {
			t.Fatalf("no values may appear without ShowObjectIDs: %+v", d)
		}
	}

	// Opt-in: non-sensitive object ids appear, sensitive ones still never do.
	rep = Compare(Exchange{Request: a, Response: jsonResp("200 OK", victimBody)},
		Exchange{Request: b, Response: jsonResp("200 OK", victimBody)}, Options{ShowObjectIDs: true})
	for _, d := range rep.ObjectIDs {
		if d.Name == "user_id" && (d.ValueA != "1002" || d.ValueB != "1003") {
			t.Fatalf("user_id values should show when opted in: %+v", d)
		}
		if d.Sensitive && (d.ValueA != "" || d.ValueB != "") {
			t.Fatalf("sensitive param values must never show: %+v", d)
		}
	}
}

func TestAnonymousVsAuthenticated(t *testing.T) {
	anon := "GET /api/invoices/1002 HTTP/1.1\r\nHost: acme.example\r\n\r\n"
	rep := Compare(
		Exchange{Request: anon, Response: jsonResp("200 OK", victimBody)},
		Exchange{Request: reqB("/api/invoices/1002"), Response: jsonResp("200 OK", victimBody)},
		Options{})
	if rep.Identity.A.HasIdentity {
		t.Fatalf("anon request should have no identity: %+v", rep.Identity.A)
	}
	if rep.Signal != SignalLikely {
		t.Fatalf("unauth read of an authed object should be likely, got %q (%s)", rep.Signal, rep.Rationale)
	}
}

// TestPrivacyNoSecretsLeak is the hard-rule gate: with any option, no auth
// token, cookie value, or response field value may appear anywhere in the
// serialized report.
func TestPrivacyNoSecretsLeak(t *testing.T) {
	secrets := []string{tokenA, tokenB, sessA, sessB, victimPII, victimBal, "SESSIONVALUE", "SECRET_TOKEN"}

	// A rich exchange exercising every code path: identity, path+query+body ids,
	// JSON response diff.
	a := "POST /api/invoices/1002?user_id=1002&access_token=" + tokenA + " HTTP/1.1\r\n" +
		"Host: acme.example\r\nAuthorization: Bearer " + tokenA + "\r\n" +
		"Cookie: session=" + sessA + "; theme=dark\r\nContent-Type: application/json\r\n\r\n" +
		`{"id":1002,"note":"` + victimPII + `"}`
	b := "POST /api/invoices/1003?user_id=1003&access_token=" + tokenB + " HTTP/1.1\r\n" +
		"Host: acme.example\r\nAuthorization: Bearer " + tokenB + "\r\n" +
		"Cookie: session=" + sessB + "; theme=dark\r\nContent-Type: application/json\r\n\r\n" +
		`{"id":1003,"note":"other"}`

	for _, opt := range []Options{{}, {ShowObjectIDs: true}} {
		rep := Compare(
			Exchange{Label: "A", Request: a, Response: jsonResp("200 OK", victimBody)},
			Exchange{Label: "B", Request: b, Response: jsonResp("200 OK", victimBody)},
			opt)
		out := MarshalReport(rep)
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("report leaked secret %q (ShowObjectIDs=%v):\n%s", s, opt.ShowObjectIDs, out)
			}
		}
		// Fingerprints must be present but short and not equal to any token.
		for _, fp := range []string{rep.Identity.A.Fingerprint, rep.Identity.B.Fingerprint} {
			if len(fp) != fingerprintLen {
				t.Fatalf("fingerprint %q is not %d chars", fp, fingerprintLen)
			}
		}
	}
}

func TestFingerprintStableAndOneWay(t *testing.T) {
	a := summarizeIdentity(ParseRequest(reqA("/x")))
	a2 := summarizeIdentity(ParseRequest(reqA("/y"))) // same identity, different path
	if a.Fingerprint != a2.Fingerprint {
		t.Fatalf("same identity should fingerprint the same regardless of path: %q vs %q", a.Fingerprint, a2.Fingerprint)
	}
	if strings.Contains(a.Fingerprint, tokenA) || strings.Contains(a.Fingerprint, "SECRET") {
		t.Fatalf("fingerprint must not embed the token: %q", a.Fingerprint)
	}
}
