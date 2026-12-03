package api

import "testing"

// The H1 session cookie is HttpOnly, so it can only be captured by hand. Accepting
// a whole DevTools "Copy as cURL" paste is the least-friction capture that works,
// so the parser has to survive every quoting flavour operators actually paste.
func TestParseH1SessionPaste(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		wantCookie string
		wantCSRF   string
	}{
		{
			name:       "bare cookie value",
			in:         "  abc123sessionvalue  ",
			wantCookie: "abc123sessionvalue",
		},
		{
			name:       "cookie header pair",
			in:         "Cookie: __Host-session=abc123; _ga=GA1.2.3; other=x",
			wantCookie: "abc123",
		},
		{
			name:       "chrome copy-as-curl (single quotes)",
			in:         `curl 'https://hackerone.com/graphql' -H 'cookie: __cf_bm=zzz; __Host-session=SESSVALUE; _ga=1' -H 'x-csrf-token: CSRFVALUE==' --data-raw '{}'`,
			wantCookie: "SESSVALUE",
			wantCSRF:   "CSRFVALUE==",
		},
		{
			name:       "windows copy-as-curl (double quotes)",
			in:         `curl "https://hackerone.com/graphql" -H "cookie: __Host-session=SESS2" -H "x-csrf-token: TOK2"`,
			wantCookie: "SESS2",
			wantCSRF:   "TOK2",
		},
		{
			name:       "multiline paste with trailing backslashes",
			in:         "curl 'https://hackerone.com/graphql' \\\n  -H 'cookie: __Host-session=SESS3' \\\n  -H 'x-csrf-token: TOK3' \\\n",
			wantCookie: "SESS3",
			wantCSRF:   "TOK3",
		},
		{
			name:       "cookie present, no csrf header",
			in:         "__Host-session=SESS4",
			wantCookie: "SESS4",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cookie, csrf := parseH1SessionPaste(tc.in)
			if cookie != tc.wantCookie {
				t.Fatalf("cookie = %q, want %q", cookie, tc.wantCookie)
			}
			if csrf != tc.wantCSRF {
				t.Fatalf("csrf = %q, want %q", csrf, tc.wantCSRF)
			}
		})
	}
}
