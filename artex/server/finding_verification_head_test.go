package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// assessResponse runs one bound response through the check the way
// assessFindingVerification does. The recorded status comes from head.
func assessResponse(t *testing.T, url, head string, raw []byte, quotes ...string) (status, note string) {
	t.Helper()
	store, snap := decodeSnapshot(t, head, raw)
	snap.URL = url
	bb, err := readBoundResponse(store, snap)
	if err != nil {
		t.Fatal(err)
	}
	return assessBoundQuotes(quotes, []boundBody{classifyBody(snap, bb)})
}

const (
	headURL = "https://target.example/go"
	// As the proxy records it: no reason phrase, LF, one line per value.
	proxyHead = "HTTP 302\n" +
		"Location: https://evil.example/cb?x=Set-Cookie: role=admin\n" +
		"Set-Cookie: sid=abc123; Path=/; HttpOnly\n" +
		"Set-Cookie: theme=dark\n" +
		"X-Frame-Options: DENY\n" +
		"X-Empty:\n" +
		"Content-Type: text/html\n" +
		"Content-Length: 0\n" +
		"Content-Encoding: identity\n" +
		"Transfer-Encoding: chunked\n" +
		"Connection: keep-alive\n" +
		"Keep-Alive: timeout=5\n" +
		"Date: Tue, 01 Dec 2026 10:00:00 GMT\n"
	// As a raw send records it: the bytes of the wire.
	wireHead = "HTTP/1.1 302 Moved Temporarily\r\n" +
		"LOCATION:https://evil.example/\r\n" +
		"X-Folded: first\r\n" +
		"\t second: part\r\n" +
		"X-Late:\r\n" +
		" value on the next line\r\n" +
		"no colon here\r\n" +
		"X-Injected:  yes  please \r\n" +
		"\r\n" +
		" X-Indented: not a header\r\n" +
		"X-After-Head: not a header\r\n"
)

func TestHeaderLineQuotes(t *testing.T) {
	t.Parallel()
	const location = "Location: https://evil.example/cb?x=Set-Cookie: role=admin"
	cases := []struct {
		name, head, quote string
		verified          bool
	}{
		{"redirect", proxyHead, location, true},
		{"name in other case, whitespace runs", proxyHead, "  LOCATION:   https://evil.example/cb?x=Set-Cookie:   role=admin ", true},
		{"value in other case", proxyHead, "Location: https://EVIL.example/cb?x=Set-Cookie: role=admin", false},
		{"start of the value", proxyHead, "Location: https://evil.example", false},
		{"value without the name", proxyHead, "https://evil.example/cb?x=Set-Cookie: role=admin", false},
		{"another header's name", proxyHead, "Refresh: https://evil.example/cb?x=Set-Cookie: role=admin", false},
		{"header text inside another value", proxyHead, "Set-Cookie: role=admin", false},
		{"complete cookie", proxyHead, "Set-Cookie: sid=abc123; Path=/; HttpOnly", true},
		{"cookie without its attributes", proxyHead, "Set-Cookie: sid=abc123", false},
		{"second of two equal names", proxyHead, "Set-Cookie: theme=dark", true},
		{"values of two lines joined", proxyHead, "Set-Cookie: sid=abc123; Path=/; HttpOnly, theme=dark", false},
		{"security header", proxyHead, "X-Frame-Options: DENY", true},
		{"no value", proxyHead, "X-Empty:", false},
		{"no value beside a header", proxyHead, location + "\nX-Empty: ", true},
		{"no value that is recorded beside a header", proxyHead, location + "\nX-Other:", false},
		{"value left out beside a header", proxyHead, location + "\nX-Frame-Options:", false},
		{"not a header line", proxyHead, "X-Frame-Options DENY", false},
		{"two lines", proxyHead, location + "\r\n\r\nX-Frame-Options: DENY\r\n", true},
		{"one line of two is not recorded", proxyHead, location + "\nX-Frame-Options: SAMEORIGIN", false},

		{"status line alone", proxyHead, "HTTP/1.1 302 Found", false},
		{"status line as recorded", proxyHead, "HTTP 302", false},
		{"status line and header", proxyHead, "HTTP/1.1 302 Found\n" + location, true},
		{"recorded status line and header", proxyHead, "HTTP 302\n" + location, true},
		{"wrong status", proxyHead, "HTTP/1.1 200 OK\n" + location, false},
		{"status line without a code", proxyHead, "HTTP/1.1\n" + location, false},
		{"claim in the status line", proxyHead, "HTTP 302 uid=0(root) gid=0(root)\n" + location, false},
		{"header folded into the status line", proxyHead, "HTTP 302\n\tX-Admin: true\n" + location, false},
		{"claim in the protocol", proxyHead, "HTTP/1.1,uid=0(root) 302 Found\n" + location, false},
		{"protocol of an archive", proxyHead, "HTTP/2.0 302\n" + location, true},
		{"code without a usual reason", "HTTP 419\nX-Injected: yes please\n", "HTTP/1.1 419 status code 419\r\nX-Injected: yes please", true},
		{"claim for a code without a usual reason", "HTTP 419\nX-Injected: yes please\n", "HTTP/1.1 419 uid=0(root)\r\nX-Injected: yes please", false},
		{"no reason that the proxy sends", proxyHead, "HTTP/1.1 302 status code 302\n" + location, false},
		{"status line of the wire and header", wireHead, "HTTP/1.1 302 Moved Temporarily\r\nLocation: https://evil.example/", true},
		{"status line without its reason", wireHead, "HTTP/2 302\nLocation: https://evil.example/", true},
		{"usual status line for one of the wire", wireHead, "HTTP/1.1 302 FOUND\r\nLocation: https://evil.example/", true},

		{"content type", proxyHead, "Content-Type: text/html", false},
		{"content length", proxyHead, "Content-Length: 0", false},
		{"content encoding", proxyHead, "Content-Encoding: identity", false},
		{"transfer encoding", proxyHead, "Transfer-Encoding: chunked", false},
		{"connection", proxyHead, "Connection: keep-alive", false},
		{"keep alive", proxyHead, "Keep-Alive: timeout=5", false},
		{"date", proxyHead, "date: Tue, 01 Dec 2026 10:00:00 GMT", false},
		{"status line and metadata", proxyHead, "HTTP 302\nContent-Length: 0", false},
		{"metadata beside a header", proxyHead, location + "\nContent-Length: 0", true},
		{"wrong metadata beside a header", proxyHead, location + "\nContent-Length: 7", false},

		{"CRLF head", wireHead, "Location: https://evil.example/", true},
		{"injected header", wireHead, "X-Injected: yes please", true},
		{"folded value on one line", wireHead, "X-Folded: first second: part", true},
		{"folded value as recorded", wireHead, "X-Folded: first\r\n\t second: part", true},
		{"first part of a folded value", wireHead, "X-Folded: first", false},
		{"continuation line as a header", wireHead, "second: part", false},
		{"value that starts on the next line", wireHead, "X-Late: value on the next line", true},
		{"line without a colon", wireHead, "no colon here", false},
		{"text after the head", wireHead, "X-After-Head: not a header", false},
		{"indented text after the head", wireHead, "X-Indented: not a header", false},
		{"quote with blank and indented lines", wireHead, "\n  X-Injected: yes please\n\n  Location: https://evil.example/\n", true},
		{"no head", "", location, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note := assessResponse(t, headURL, tc.head, []byte("moved"), tc.quote)
			if tc.verified {
				if status != db.VerificationVerified || note != "" {
					t.Fatalf("status=%s note=%q, want verified", status, note)
				}
			} else if status != db.VerificationUnverified || !strings.Contains(note, "not found") {
				t.Fatalf("status=%s note=%q, want unverified", status, note)
			}
		})
	}
}

// The quotes of one finding may stand in the head and in the body, but the
// lines of one quote have to stand in one head.
func TestHeaderLineQuotesAcrossResponses(t *testing.T) {
	t.Parallel()
	_, first := decodeSnapshot(t, "HTTP 302\nLocation: https://evil.example/\n", nil)
	_, second := decodeSnapshot(t, "HTTP 200\nX-Second: response\n", nil)
	bodies := []boundBody{
		{head: headLines(first.RespHead), status: 302},
		{head: headLines(second.RespHead), status: 200, text: "user admin: x7"},
	}
	for quote, want := range map[string]string{
		"X-Second: response": db.VerificationVerified,
		"Location: https://evil.example/\nX-Second: response": db.VerificationUnverified,
		"HTTP 302\nX-Second: response":                        db.VerificationUnverified,
	} {
		if status, note := assessBoundQuotes([]string{quote, "user admin: x7"}, bodies); status != want {
			t.Errorf("%q: status=%s note=%q, want %s", quote, status, note, want)
		}
	}
	if status, _ := assessBoundQuotes([]string{"X-Second: response", "absent text"}, bodies); status != db.VerificationUnverified {
		t.Errorf("a header line stood in for an absent quote: %s", status)
	}
}

func TestHeaderLineOfReceiptDoesNotVerify(t *testing.T) {
	t.Parallel()
	const callback, quote = "https://target.example/callback", "X-Request-Id: 4711-abc"
	cases := []struct {
		name, url, code, body, status string
	}{
		{"ordinary response", callback, "200", "uid=1000(admin)", db.VerificationVerified},
		{"receipt status", callback, "202", "queued", db.VerificationUnverified},
		{"acknowledgement", callback, "200", `{"accepted":true}`, db.VerificationUnverified},
		{"acknowledgement with output", callback, "200", `{"accepted":true,"result":"uid=1000(admin)"}`, db.VerificationUnverified},
		{"broken acknowledgement", callback, "200", `{"accepted":true`, db.VerificationUnverified},
		{"acknowledgement that is not text", callback, "200", "{\"accepted\":true,\"id\":\"\xff\"}", db.VerificationNotAssessed},
		{"answer without a body", callback, "200", "", db.VerificationUnverified},
		{"redirect without a body", callback, "302", "", db.VerificationVerified},
		{"redirect that is not text", callback, "302", "\xff", db.VerificationVerified},
		{"no body on another path", headURL, "200", "", db.VerificationVerified},
		{"beacon", headURL, "200", `{"hostname":"box","user":"exec","cwd":"/workspace","cmd":"id"}`, db.VerificationUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note := assessResponse(t, tc.url, "HTTP "+tc.code+"\nX-Request-Id: 4711-abc\n", []byte(tc.body), quote)
			if status != tc.status {
				t.Fatalf("status=%s note=%q, want %s", status, note, tc.status)
			}
			if status == db.VerificationUnverified && strings.Contains(note, "not found") {
				t.Fatalf("note=%q does not say that the response is a receipt", note)
			}
		})
	}
}

// The note is stored in clear, unlike the head that the cookie was copied from.
func TestNoteOfRefusedQuoteHidesCookieValue(t *testing.T) {
	t.Parallel()
	for _, quote := range []string{
		"Set-Cookie: sid=abc123",
		"HTTP 302\r\nset-cookie:sid=abc123; Path=/\r\nSet-Cookie: theme=abc123",
		// As a script prints it: spaces, quotes, lists, several cookies in one value.
		"Set-Cookie : sid=abc123",
		`"Set-Cookie": "sid=abc123; Path=/"`,
		`('set-cookie', 'sid=abc123; Path=/')`,
		"\"Set-Cookie\": [\n  \"sid=abc123\",\n  \"id=abc123\"\n]",
		"Set-Cookie: sid=abc123; Path=/, id=abc123",
		"Cookie: sid=abc123; id=abc123",
	} {
		_, note := assessResponse(t, headURL, proxyHead, nil, quote)
		if !strings.Contains(note, "not found") || !strings.Contains(note, "sid=") || strings.Contains(note, "123") {
			t.Errorf("%q: note=%q, want the cookie name without its value", quote, note)
		}
	}
}

// A header line proves itself: the body beside it may be binary or cut.
func TestHeaderLineBesideUnusableBody(t *testing.T) {
	t.Parallel()
	const head = "HTTP 200\nX-Injected: yes please\n"
	for name, body := range map[string]string{
		"binary": "PNG\x00\xff",
		"cut":    strings.Repeat("filler text ", verificationReadCap/12+1),
	} {
		if status, note := assessResponse(t, headURL, head, []byte(body), "X-Injected: yes please"); status != db.VerificationVerified {
			t.Errorf("%s body: status=%s note=%q, want verified", name, status, note)
		}
		if status, note := assessResponse(t, headURL, head, []byte(body), "X-Injected: no thanks"); status != db.VerificationNotAssessed {
			t.Errorf("%s body, absent header: status=%s note=%q, want not_assessed", name, status, note)
		}
	}
}

func TestVerificationHeaderLineQuoteThroughReport(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "redirect", nil)
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET status=302 WHERE id='redirect'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchange_bodies SET resp_head=? WHERE id='redirect'`,
		"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nSet-Cookie: theme=dark; HttpOnly\r\n"); err != nil {
		t.Fatal(err)
	}
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"redirect","role":"proof"}]}`); w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	for _, step := range []struct{ quote, want string }{
		{"Set-Cookie: theme=dark", db.VerificationUnverified},
		{"Location: https://evil.example/", db.VerificationVerified},
	} {
		msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["`+step.quote+`"]`)
		if isErr || !strings.Contains(msg, "verification: "+step.want) {
			t.Fatalf("%s: err=%v %q", step.quote, isErr, msg)
		}
		if status, _, note, _ := storedVerification(t, s, f.FindingID); status != step.want {
			t.Fatalf("%s: stored status=%s note=%q, want %s", step.quote, status, note, step.want)
		}
	}
}
