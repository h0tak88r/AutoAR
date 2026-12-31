package binaryintel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func withText(t *testing.T, text []byte) *Surface {
	t.Helper()
	s, _ := read(t, elfSpec{data: text}.build())
	return s
}

func values(s *Surface, kind string) (list []string) {
	for _, e := range s.Endpoints {
		if e.Kind == kind {
			list = append(list, e.Value)
		}
	}
	return list
}

func TestEndpoints(t *testing.T) {
	for _, c := range []struct {
		text, kind string
		want       []string
	}{
		{"https://API.vendor.test/v1/Items?token=abc#frag", "url", []string{"https://api.vendor.test/v1/Items"}},
		{"see <http://vendor.test/a>, or", "url", []string{"http://vendor.test/a"}},
		{"(http://vendor.test/a).", "url", []string{"http://vendor.test/a"}},
		{"https://vendor.test/items/%s/x", "url", []string{"https://vendor.test/items/"}},
		{"https://vendor.test/a%20b", "url", []string{"https://vendor.test/a%20b"}},
		{"textwss://vendor.test:8443/live", "url", []string{"wss://vendor.test:8443/live"}},
		{"http://a.vendor.test/xhttp://b.vendor.test/y", "url", []string{"http://a.vendor.test/x", "http://b.vendor.test/y"}},
		{"redis://:hunter22@cache.vendor.test:6379/0", "url", []string{"redis://cache.vendor.test:6379/0"}},
		{"http://localhost/x", "url", []string{"http://localhost/x"}},
		{"http://backend:8080/x", "url", []string{"http://backend:8080/x"}},
		{"http://[2001:db8::1]:81/x", "url", []string{"http://[2001:db8::1]:81/x"}},
		{"http://backend/x", "url", nil},
		{"file:///etc/x", "url", nil},
		{"http://%s:%d/x", "url", nil},
		{"http://-bad-.test/x", "url", nil},
		{"http://", "url", nil},
		{"http://www.w3.org/2000/svg", "url", nil},
		{"http://schemas.microsoft.com/x", "url", nil},
		{"http://crl3.authority.test/a.crl", "url", nil},
		{"http://ocsp.authority.test", "url", nil},
		{"https://crl-admin.corp.test/a", "url", []string{"https://crl-admin.corp.test/a"}},
		{"https://crlogistics.corp.test/a", "url", []string{"https://crlogistics.corp.test/a"}},
		{"https://ocsp-ui.corp.test/a", "url", []string{"https://ocsp-ui.corp.test/a"}},
		{"redis://admin:1234/hunter22@db.vendor.test/0", "url", nil},
		{"http://backend:4873/@scope/pkg", "url", []string{"http://backend:4873/@scope/pkg"}},
		{"http://vendor.test/pkg@1.2.3", "url", []string{"http://vendor.test/pkg@1.2.3"}},
		{"http://notw3.org/x", "url", []string{"http://notw3.org/x"}},

		{"db.vendor.test:5432", "host_port", []string{"db.vendor.test:5432"}},
		{"10.0.0.7:22", "host_port", []string{"10.0.0.7:22"}},
		{"[2001:db8::1]:443", "host_port", []string{"[2001:db8::1]:443"}},
		{"localhost:3000", "host_port", []string{"localhost:3000"}},
		{"main.c:120", "host_port", nil},
		{"vendor.test:0", "host_port", nil},
		{"vendor.test:70000", "host_port", nil},
		{"listen on vendor.test:80", "host_port", nil},
		{"Error 12:34:56", "host_port", nil},

		{"192.168.10.5", "ip", []string{"192.168.10.5"}},
		{" 203.0.113.9 ", "ip", []string{"203.0.113.9"}},
		{"8.8.8.8", "ip", []string{"8.8.8.8"}},
		{"2001:db8:0::15", "ip", []string{"2001:db8:0::15"}},
		{"1.2.3.4", "ip", nil},
		{"4.0.0.0", "ip", nil},
		{"10.0.0.0", "ip", nil},
		{"0.0.0.0", "ip", nil},
		{"1.3.101.112", "ip", nil},
		{"2.5.29.137", "ip", nil},
		{"239.255.255.250", "ip", nil},
		{"0:0:0:0:0:0:0:0", "ip", nil},
	} {
		for _, wide := range []bool{false, true} {
			text := []byte(c.text)
			if wide {
				text = utf16le(c.text)
			}
			s := withText(t, append(append([]byte("\x00\x00"), text...), 0, 0))
			if got := values(s, c.kind); !slices.Equal(got, c.want) {
				t.Errorf("%q wide=%v: got %q, want %q", c.text, wide, got, c.want)
			}
		}
	}
}

func TestEndpointDetails(t *testing.T) {
	const text = "https://admin:hunter22@db.vendor.test/x\x00https://www.google-analytics.com/collect\x00"
	file := elfSpec{data: []byte(text)}.build()
	s, _ := read(t, file)
	noWarnings(t, s)
	at := int64(bytes.Index(file, []byte("https://")))
	want := []Endpoint{
		{Kind: "url", Value: "https://db.vendor.test/x", Host: "db.vendor.test", Credentials: true, Offset: at},
		{Kind: "url", Value: "https://www.google-analytics.com/collect", Host: "www.google-analytics.com", ThirdParty: true, Offset: at + 40},
	}
	if !slices.Equal(s.Endpoints, want) {
		t.Errorf("got %+v, want %+v", s.Endpoints, want)
	}
}

func fakeKey(newline string) string {
	return "-----BEGIN RSA " + "PRIVATE KEY-----" + newline + strings.Repeat("QUJD"+strings.Repeat("x", 60)+newline, 3) + "-----END RSA " + "PRIVATE KEY-----"
}

var webhookToken = strings.Repeat("0", 20) + "FAKE"

// The address of a webhook is a credential: the endpoint stays, its token does not.
func TestWebhookAddresses(t *testing.T) {
	for _, c := range []struct{ url, shown string }{
		{"https://hooks.slack.com/services/T000/B000/" + webhookToken, "https://hooks.slack.com/services/[REDACTED]"},
		{"https://discord.com/api/webhooks/123/" + webhookToken, "https://discord.com/api/webhooks/123/[REDACTED]"},
		{"https://api.telegram.org/file/bot123:" + webhookToken + "/x", "https://api.telegram.org/file/bot123:[REDACTED]"},
	} {
		s := withText(t, []byte(strings.Join([]string{c.url, "curl -d x " + c.url, strings.Repeat("y ", 200) + c.url + strings.Repeat(" y", 200), ""}, "\x00")))
		if got := values(s, "url"); !slices.Equal(got, []string{c.shown}) || len(s.Secrets) != 1 || len(s.Strings) == 0 {
			t.Errorf("%s: %q, %d secrets, notes %+v", c.shown, got, len(s.Secrets), s.Strings)
		}
		if b, _ := json.Marshal(s); bytes.Contains(b, []byte("0000000000")) {
			t.Errorf("the token is in the result: %s", b)
		}
	}
	// Without a token there is nothing to hide or to report.
	s := withText(t, []byte("https://hooks.slack.com/services/%s\x00https://api.telegram.org/bot%s/sendMessage\x00https://discord.com/api/webhooks/\x00"))
	if got := values(s, "url"); len(s.Secrets) != 0 || !slices.Equal(got, []string{"https://api.telegram.org/bot", "https://discord.com/api/webhooks/", "https://hooks.slack.com/services/"}) {
		t.Errorf("%q, %+v", got, s.Secrets)
	}
}

func TestSecrets(t *testing.T) {
	for _, c := range []struct{ kind, value, preview string }{
		{"google_api_key", "AIza" + strings.Repeat("0", 31) + "Fake", "AIza...Fake"},
		{"aws_access_key_id", "AKIA" + strings.Repeat("0", 12) + "FAKE", "AKIA...FAKE"},
		{"jwt", "eyJ" + strings.Repeat("a", 9) + "." + strings.Repeat("b", 9) + "." + strings.Repeat("c", 9), "eyJa...cccc"},
		{"slack_token", "xoxb-" + strings.Repeat("0", 10) + "-fake", "xoxb...fake"},
		{"github_token", "ghp_" + strings.Repeat("0", 32) + "FAKE", "ghp_...FAKE"},
		{"stripe_live_key", "sk_live_" + strings.Repeat("0", 20) + "FAKE", "sk_l...FAKE"},
		{"slack_webhook", "hooks.slack.com/services/T000/B000/" + webhookToken, "hook...FAKE"},
		{"slack_webhook", "hooks.slack-gov.com/workflows/T000/A000/123/" + webhookToken, "hook...FAKE"},
		{"discord_webhook", "discord.com/api/webhooks/123/" + webhookToken, "disc...FAKE"},
		{"discord_webhook", "discordapp.com/api/v10/webhooks/123/" + webhookToken, "disc...FAKE"},
		{"telegram_bot_token", "api.telegram.org/bot123:" + webhookToken, "api....FAKE"},
		{"private_key", fakeKey("\n"), "-----BEGIN RSA PRIVATE KEY-----"},
		{"private_key", fakeKey("\r\n"), "-----BEGIN RSA PRIVATE KEY-----"},
		{"private_key", fakeKey(`\n`), "-----BEGIN RSA PRIVATE KEY-----"},
	} {
		for _, wide := range []bool{false, true} {
			text, step := []byte(" "+c.value+" "), int64(1)
			if wide {
				text, step = utf16le(" "+c.value+" "), 2
			}
			file := elfSpec{data: append(text, 0, 0)}.build()
			s, _ := read(t, file)
			sum := sha256.Sum256([]byte(c.value))
			want := Secret{Kind: c.kind, Preview: c.preview, SHA256: hex.EncodeToString(sum[:]), Offset: int64(bytes.Index(file, text)) + step}
			if !slices.Equal(s.Secrets, []Secret{want}) {
				t.Errorf("wide=%v: got %+v, want %+v", wide, s.Secrets, want)
			}
			// No list may hold the value, or a body of the key.
			b, _ := json.Marshal(s)
			if bytes.Contains(b, []byte(c.value)) || bytes.Contains(b, []byte(strings.Repeat("x", 30))) {
				t.Errorf("%s: the value is in the result", c.kind)
			}
		}
	}
	for name, text := range map[string]string{
		"first line alone":  "-----BEGIN RSA PRIVATE KEY-----\x00-----END RSA PRIVATE KEY-----\x00",
		"first line in run": "-----BEGIN PRIVATE KEY-----" + strings.Repeat("abcd", 30),
		"short body":        "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n" + strings.Repeat("abcd", 30),
		"public key":        "-----BEGIN PUBLIC KEY-----\n" + strings.Repeat("abcd", 30),
		"short values":      "AKIA0000 xoxb-1 ghp_12 eyJhbGciOi.x.y sk_live_1 AIza0",
		"no webhooks":       "hooks.slack.com/services/T000/B000/XXXX discord.com/api/webhooks/1/x api.telegram.org/bot1:x",
	} {
		if s := withText(t, []byte(text)); len(s.Secrets) > 0 {
			t.Errorf("%s: %+v", name, s.Secrets)
		}
	}
	// A cut file can end inside of the key.
	if s := withText(t, []byte(fakeKey("\n")[:150]+"\x00")); len(s.Secrets) != 1 {
		t.Errorf("without a last line: %+v", s.Secrets)
	}
}

func TestNotes(t *testing.T) {
	for _, c := range []struct{ category, text string }{
		{"file_path", "/etc/shadow"}, {"file_path", "/home/app/.ssh/authorized_keys"}, {"file_path", "/tmp/agent.sock"},
		{"file_path", "server.pem"}, {"file_path", `%APPDATA%\agent\settings.json`}, {"file_path", "/opt/app/config.yaml"},
		{"command_line", "/bin/sh -c %s"}, {"command_line", "cmd.exe /c del x"}, {"command_line", "PowerShell -NoProfile"},
		{"sql", "SELECT name FROM users WHERE id = %d"}, {"sql", "select a from b where c = ?"}, {"sql", "INSERT INTO logs VALUES (?)"}, {"sql", "UPDATE users SET a = 1"},
		{"http_route", "/api/v1/users"}, {"http_route", "GET /graphql"}, {"http_route", "/.well-known/x"},
		{"debug", "/debug/pprof/"}, {"debug", "DEBUG=1"}, {"debug", "app --debug"},
		{"tls_verification_off", "verify=False"}, {"tls_verification_off", "sslmode=disable"}, {"tls_verification_off", "wget --no-check-certificate"},
	} {
		for _, wide := range []bool{false, true} {
			text := []byte(c.text)
			if wide {
				text = utf16le(c.text)
			}
			file := elfSpec{data: append(append([]byte("\x00\x00"), text...), 0, 0)}.build()
			s, _ := read(t, file)
			if want := (Note{c.category, c.text, int64(bytes.Index(file, text))}); !slices.Contains(s.Strings, want) {
				t.Errorf("wide=%v: got %+v, want %+v", wide, s.Strings, want)
			}
		}
	}
	for _, text := range []string{
		"usr/tmpfile", "/etc/passwords-help", "server.pembroke", "/home/b/.cargo/registry/src/x/tmp/", "/usr/include/x/config.json",
		"select an item from the list please, Select one from two", "Update your settings", "preselect a from b", "please select a from b",
		"xmldebug=1", "users/api/list", "/apiary", "hash -c x", "plain words only", "a\x00/tmp\x00b",
	} {
		if s := withText(t, append([]byte(text), 0)); len(s.Strings) > 0 {
			t.Errorf("%q: %+v", text, s.Strings)
		}
	}
}

func TestNotesAreRedacted(t *testing.T) {
	const value = "S3cr3t-Value-99"
	long := strings.Repeat("x ", 200)
	for _, text := range []string{
		"/bin/sh -c 'login --password=" + value + "'",
		"SELECT * FROM users WHERE token='" + value + "'",
		"curl -k https://bob:" + value + "@vendor.test/api/",
		long + "password=\"/tmp/" + value + "\"" + long,
		"DEBUG=1 api_key=" + value,
	} {
		s := withText(t, append([]byte(text), 0))
		b, _ := json.Marshal(s)
		if bytes.Contains(b, []byte(value)) {
			t.Errorf("%q leaks: %s", text, b)
		}
	}
	// The place of a note stays right when nothing was redacted before it.
	for _, wide := range []bool{false, true} {
		text, start := []byte(long+"/tmp/agent.sock and more"+long), []byte("/tmp/")
		if wide {
			text, start = utf16le(string(text)), utf16le(string(start))
		}
		file := elfSpec{data: append(text, 0, 0)}.build()
		s, _ := read(t, file)
		want := []Note{{"file_path", "/tmp/agent.sock", int64(bytes.Index(file, start))}}
		if !slices.Equal(s.Strings, want) {
			t.Errorf("wide=%v: got %+v, want %+v", wide, s.Strings, want)
		}
	}
}

// A string that lies on the edge of a window is found once and whole, in every
// position and in both encodings.
func TestWindowEdges(t *testing.T) {
	const text = "https://edge.vendor.test/path/end"
	base := elfSpec{}.build()
	for _, wide := range []bool{false, true} {
		raw := []byte(text)
		if wide {
			raw = utf16le(text)
		}
		for shift := range len(raw) + 4 {
			file := make([]byte, windowSize+4096)
			copy(file, base)
			at := windowSize - len(raw) - 2 + shift
			copy(file[at:], raw)
			s, _ := read(t, file)
			if len(s.Endpoints) != 1 || s.Endpoints[0].Value != text || s.Endpoints[0].Offset != int64(at) {
				t.Fatalf("wide=%v at %d: %+v", wide, at, s.Endpoints)
			}
		}
	}
}

// Text without an end is read in pieces. What lies on their edges is found once.
func TestLongRuns(t *testing.T) {
	const text = " sftp://piece.vendor.test/path/end " // a part of the scheme is one too
	base := elfSpec{}.build()
	for _, wide := range []bool{false, true} {
		for _, near := range []int{maxRun - runOverlap, maxRun, windowSize} {
			for shift := -37; shift < 8; shift += 7 {
				run := bytes.Repeat([]byte("a"), windowSize+5*maxRun)
				copy(run[near+shift:], text)
				step := 1
				if wide {
					run, step = utf16le(string(run)), 2
				}
				file := append(append(slices.Clone(base), 0, 0), run...)
				s, _ := read(t, file)
				at := int64(len(base) + 2 + (near+shift+1)*step)
				if len(s.Endpoints) != 1 || s.Endpoints[0].Value != strings.TrimSpace(text) || s.Endpoints[0].Offset != at {
					t.Fatalf("wide=%v near %d%+d: %+v, want place %d", wide, near, shift, s.Endpoints, at)
				}
			}
		}
	}
}

func TestStringLimits(t *testing.T) {
	var urls, notes, keys strings.Builder
	for i := range maxEndpoints + 5 {
		fmt.Fprintf(&urls, "http://h%d.vendor.test/\x00", i)
	}
	for i := range maxNotes + 5 {
		fmt.Fprintf(&notes, "/tmp/file%d\x00", i)
	}
	for i := range maxSecrets + 5 {
		fmt.Fprintf(&keys, "AKIA%016d\x00", i)
	}
	s := withText(t, []byte(urls.String()))
	if len(s.Endpoints) != maxEndpoints || !slices.Equal(s.Truncated, []string{"endpoints"}) {
		t.Errorf("%d endpoints, truncated %q", len(s.Endpoints), s.Truncated)
	}
	// One full category does not close the others.
	s = withText(t, []byte(notes.String()+"SELECT a FROM b\x00"))
	if len(s.Strings) != maxNotes+1 || !slices.Equal(s.Truncated, []string{"strings"}) {
		t.Errorf("%d notes, truncated %q", len(s.Strings), s.Truncated)
	}
	s = withText(t, []byte(keys.String()))
	if len(s.Secrets) != maxSecrets || !slices.Equal(s.Truncated, []string{"secrets"}) {
		t.Errorf("%d secrets, truncated %q", len(s.Secrets), s.Truncated)
	}
	// The same value many times is one entry and no cut.
	s = withText(t, []byte(strings.Repeat("http://h.vendor.test/a\x00/tmp/a\x00", 1000)))
	noWarnings(t, s)
	if len(s.Endpoints) != 1 || len(s.Strings) != 1 {
		t.Errorf("%d endpoints, %d notes", len(s.Endpoints), len(s.Strings))
	}
}

// A file made of near matches uses up the budget of one list only, and says so.
func TestHostileStrings(t *testing.T) {
	for _, c := range []struct{ list, text string }{
		{"strings", "select %d\x00"}, {"secrets", "eyJ!%d\x00"}, {"endpoints", "http://-%d\x00"},
	} {
		var b bytes.Buffer
		b.Write(elfSpec{}.build())
		for i := range 130000 {
			fmt.Fprintf(&b, c.text, i)
		}
		fmt.Fprintf(&b, "\x00/tmp/last\x00https://last.vendor.test\x00%s\x00", "AKIA"+strings.Repeat("0", 12)+"FAKE")
		start := time.Now()
		s, _ := read(t, b.Bytes())
		if d := time.Since(start); d > slow {
			t.Errorf("%s: took %v", c.list, d)
		}
		if !slices.Equal(s.Truncated, []string{c.list}) {
			t.Errorf("%s: truncated %q", c.list, s.Truncated)
		}
		found := map[string]bool{"strings": len(s.Strings) == 1, "secrets": len(s.Secrets) == 1, "endpoints": len(s.Endpoints) == 1}
		for list, ok := range found {
			if ok == (list == c.list) {
				t.Errorf("budget of %s: last entry of %s found: %v", c.list, list, ok)
			}
		}
	}
}

func TestListsAreSorted(t *testing.T) {
	s := withText(t, []byte("http://b.vendor.test/z\x00http://b.vendor.test/a\x00http://a.vendor.test/z\x00/tmp/b\x00/tmp/a\x00DEBUG=1\x00"))
	if got := values(s, "url"); !slices.Equal(got, []string{"http://a.vendor.test/z", "http://b.vendor.test/a", "http://b.vendor.test/z"}) {
		t.Errorf("endpoints %q", got)
	}
	var notes []string
	for _, n := range s.Strings {
		notes = append(notes, n.Category+" "+n.Value)
	}
	if !slices.Equal(notes, []string{"debug DEBUG=1", "file_path /tmp/a", "file_path /tmp/b"}) {
		t.Errorf("notes %q", notes)
	}
}

// Regression test (Major #14): tokens recognized by addSecret without word boundaries
// must also be redacted in Strings notes and Endpoint values/hosts (ASCII and UTF-16LE).
func TestNonBoundarySecretTokensAreRedacted(t *testing.T) {
	akia := "AKIA" + strings.Repeat("Q", 16)
	cases := []struct {
		name, kind, key string
	}{
		{"aws", "aws_access_key_id", akia},
		{"google", "google_api_key", "AIza" + strings.Repeat("A", 35)},
		{"jwt", "jwt", "eyJ" + strings.Repeat("a", 9) + "." + strings.Repeat("b", 9) + "." + strings.Repeat("c", 9)},
		{"slack", "slack_token", "xoxb-" + strings.Repeat("9", 12) + "-fake"},
		{"github", "github_token", "ghp_" + strings.Repeat("Z", 36)},
		{"stripe", "stripe_live_key", "sk_live_" + strings.Repeat("8", 24)},
	}
	for _, tc := range cases {
		for _, wide := range []bool{false, true} {
			noteInput := "/tmp/x" + tc.key
			urlInput := "https://api.vendor.test/x" + tc.key
			payload := strings.Join([]string{noteInput, urlInput, ""}, "\x00")
			raw := []byte("\x00\x00" + payload)
			if wide {
				raw = append([]byte{0, 0}, utf16le(payload)...)
			}
			s := withText(t, raw)
			foundSecret := false
			for _, sec := range s.Secrets {
				if sec.Kind == tc.kind {
					foundSecret = true
					break
				}
			}
			if !foundSecret {
				t.Errorf("%s wide=%v: expected secret of kind %s, got %+v", tc.name, wide, tc.kind, s.Secrets)
			}
			if len(s.Strings) == 0 {
				t.Errorf("%s wide=%v: expected redacted /tmp/ note, got none", tc.name, wide)
			}
			if len(s.Endpoints) == 0 {
				t.Errorf("%s wide=%v: expected redacted endpoint, got none", tc.name, wide)
			}
			for _, n := range s.Strings {
				if strings.Contains(n.Value, tc.key) {
					t.Errorf("%s wide=%v: raw key leaked into Strings: %+v", tc.name, wide, n)
				}
			}
			for _, e := range s.Endpoints {
				if strings.Contains(e.Value, tc.key) || strings.Contains(e.Host, tc.key) {
					t.Errorf("%s wide=%v: raw key leaked into Endpoints: %+v", tc.name, wide, e)
				}
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte(tc.key)) {
				t.Errorf("%s wide=%v: raw key present in serialized surface: %s", tc.name, wide, b)
			}
		}
	}

	// Host-embedded AKIA must not leak even after hostname lowercasing.
	for _, wide := range []bool{false, true} {
		payload := "https://x" + akia + ".vendor.test/v1\x00"
		raw := []byte("\x00\x00" + payload)
		if wide {
			raw = append([]byte{0, 0}, utf16le(payload)...)
		}
		s := withText(t, raw)
		if len(s.Secrets) != 1 || s.Secrets[0].Kind != "aws_access_key_id" {
			t.Errorf("host wide=%v: secrets = %+v", wide, s.Secrets)
		}
		b, _ := json.Marshal(s)
		if bytes.Contains(bytes.ToLower(b), bytes.ToLower([]byte(akia))) {
			t.Errorf("host wide=%v: key leaked in endpoint host: %s", wide, b)
		}
	}
}

// Regression test (Major #15): base64 body lines of a detected PEM private key
// that happen to match note literals (like /tmp/) must be removed from Strings.
func TestPrivateKeyBodyNotesRemoved(t *testing.T) {
	const keyBodyLine = "MIIE/tmp/SYNTHETICKEYBODY012345678901234567890123456789012345678"
	const outsideNote = "/tmp/benign_outside.sock"
	for _, nl := range []string{"\n", "\r\n"} {
		pem := "-----BEGIN RSA " + "PRIVATE KEY-----" + nl +
			"QUJD" + strings.Repeat("x", 60) + nl +
			keyBodyLine + nl +
			"QUJD" + strings.Repeat("y", 60) + nl +
			"-----END RSA " + "PRIVATE KEY-----"
		payload := "\x00" + pem + nl + outsideNote + "\x00"
		for _, wide := range []bool{false, true} {
			raw := []byte("\x00\x00" + payload)
			if wide {
				raw = append([]byte{0, 0}, utf16le(payload)...)
			}
			s := withText(t, raw)
			if len(s.Secrets) != 1 || s.Secrets[0].Kind != "private_key" || s.Secrets[0].Preview != "-----BEGIN RSA PRIVATE KEY-----" {
				t.Fatalf("nl=%q wide=%v: secrets = %+v", nl, wide, s.Secrets)
			}
			foundOutside := false
			for _, n := range s.Strings {
				if strings.Contains(n.Value, "SYNTHETICKEYBODY") {
					t.Errorf("nl=%q wide=%v: raw PEM key body leaked in Strings: %+v", nl, wide, n)
				}
				if n.Category == "file_path" && n.Value == outsideNote {
					foundOutside = true
				}
			}
			if !foundOutside {
				t.Errorf("nl=%q wide=%v: benign note outside key block was dropped: %+v", nl, wide, s.Strings)
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte("SYNTHETICKEYBODY")) {
				t.Errorf("nl=%q wide=%v: key body leaked in JSON: %s", nl, wide, b)
			}
		}
	}
}

// Regression test (Major #16): credential-assignment redaction context must be
// preserved across split pieces of long runs (both ASCII and UTF-16LE), while
// keeping benign notes and endpoints outside the credential boundary.
func TestLongRunAssignmentContextRedaction(t *testing.T) {
	const leak = "SYNTHETIC_CREDENTIAL_SUFFIX"
	pad6200 := strings.Repeat("a", 6200)
	pad3000 := strings.Repeat("b", 3000)

	cases := []struct {
		name      string
		payload   string
		wantNotes []string
		wantURLs  []string
	}{
		{
			name:      "quoted_password_with_benign_before_and_after",
			payload:   "/tmp/benign_before password=\"" + pad6200 + "/tmp/" + leak + " https://cred.vendor.test/" + leak + pad3000 + "\" /tmp/benign_after https://ok.vendor.test/after",
			wantNotes: []string{"/tmp/benign_before", "/tmp/benign_after"},
			wantURLs:  []string{"https://ok.vendor.test/after"},
		},
		{
			name:      "unquoted_token_with_benign_after",
			payload:   "token=" + pad6200 + "/tmp/" + leak + pad3000 + " /tmp/benign_unquoted",
			wantNotes: []string{"/tmp/benign_unquoted"},
		},
		{
			name:      "single_quoted_escaped_quote_at_piece_boundary",
			payload:   "secret='" + strings.Repeat("a", maxRun-runOverlap-len("secret='")-1) + `\'` + "/tmp/" + leak + pad3000 + "' /tmp/benign_single",
			wantNotes: []string{"/tmp/benign_single"},
		},
		{
			name:    "unclosed_quoted_password_to_end_of_run",
			payload: "password=\"" + pad6200 + "/tmp/" + leak + pad3000,
		},
		{
			name:      "prefix_straddling_piece_boundary",
			payload:   strings.Repeat("x", maxRun-runOverlap-4) + "password=\"" + pad3000 + "/tmp/" + leak + "\" /tmp/benign_straddle",
			wantNotes: []string{"/tmp/benign_straddle"},
		},
		{
			name:      "two_long_passwords_across_three_pieces",
			payload:   "/tmp/benign_p1 password=\"" + pad6200 + "/tmp/" + leak + "\" /tmp/benign_p2 password=\"" + pad6200 + "/tmp/" + leak + "\" /tmp/benign_p3",
			wantNotes: []string{"/tmp/benign_p1", "/tmp/benign_p2", "/tmp/benign_p3"},
		},
	}

	for _, tc := range cases {
		for _, wide := range []bool{false, true} {
			raw := append([]byte{0, 0}, []byte(tc.payload+"\x00")...)
			if wide {
				raw = append([]byte{0, 0}, utf16le(tc.payload+"\x00")...)
			}
			s := withText(t, raw)
			for _, n := range s.Strings {
				if strings.Contains(n.Value, leak) {
					t.Errorf("%s wide=%v: credential leaked in Strings: %+v", tc.name, wide, n)
				}
			}
			for _, e := range s.Endpoints {
				if strings.Contains(e.Value, leak) || strings.Contains(e.Host, leak) {
					t.Errorf("%s wide=%v: credential leaked in Endpoints: %+v", tc.name, wide, e)
				}
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte(leak)) {
				t.Errorf("%s wide=%v: credential leaked in JSON: %s", tc.name, wide, b)
			}
			for _, wantNote := range tc.wantNotes {
				found := false
				for _, n := range s.Strings {
					if n.Value == wantNote {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s wide=%v: benign note %q missing from Strings: %+v", tc.name, wide, wantNote, s.Strings)
				}
			}
			for _, wantURL := range tc.wantURLs {
				if !slices.Contains(values(s, "url"), wantURL) {
					t.Errorf("%s wide=%v: benign URL %q missing from Endpoints: %+v", tc.name, wide, wantURL, s.Endpoints)
				}
			}
		}
	}
}

// Regression test (Major #19): credential value spans must suppress URLs in ALL
// pieces — single-piece runs, complete assignments inside a multi-piece run,
// and final pieces — in both ASCII and UTF-16LE, while preserving benign URLs
// outside the credential.
func TestCredentialSpansSuppressURLsInAllPieces(t *testing.T) {
	const credMarker = "SYNTHETIC_CREDENTIAL_MARKER"
	const credURL = "https://credential.vendor.test/" + credMarker
	const benignURL = "https://benign.vendor.test/ok"
	pad3000 := strings.Repeat("p", 3000)

	cases := []struct {
		name    string
		payload string
	}{
		{
			name:    "single_piece_zero_leading_padding",
			payload: `password="` + credURL + pad3000 + `" ` + benignURL,
		},
		{
			name:    "single_piece_with_leading_padding",
			payload: strings.Repeat("z", 2000) + ` password="` + credURL + pad3000 + `" ` + benignURL,
		},
		{
			name:    "multi_piece_complete_assignment_in_first_piece",
			payload: strings.Repeat("z", 500) + ` password="` + credURL + pad3000 + `" ` + benignURL + " " + strings.Repeat("w", 6000),
		},
		{
			name:    "multi_piece_assignment_in_final_piece",
			payload: strings.Repeat("z", 7000) + ` password="` + credURL + pad3000 + `" ` + benignURL,
		},
		{
			name:    "unquoted_password_single_piece",
			payload: `password=` + credURL + " " + benignURL,
		},
		{
			name:    "bearer_token_single_piece",
			payload: `Authorization: Bearer ` + credURL + " " + benignURL,
		},
		{
			name:    "sensitive_header_single_piece",
			payload: benignURL + "\x00X-API-Key: " + credURL,
		},
		{
			name:    "query_signature_single_piece",
			payload: benignURL + "?sig=" + credURL,
		},
	}

	for _, tc := range cases {
		for _, wide := range []bool{false, true} {
			raw := append([]byte{0, 0}, []byte(tc.payload+"\x00")...)
			if wide {
				raw = append([]byte{0, 0}, utf16le(tc.payload+"\x00")...)
			}
			s := withText(t, raw)
			for _, e := range s.Endpoints {
				if strings.Contains(e.Value, credMarker) || strings.Contains(e.Host, "credential.vendor.test") {
					t.Errorf("%s wide=%v: credential URL leaked in Endpoints: %+v", tc.name, wide, e)
				}
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte(credMarker)) || bytes.Contains(b, []byte("credential.vendor.test")) {
				t.Errorf("%s wide=%v: credential URL leaked in JSON: %s", tc.name, wide, b)
			}
			if !slices.Contains(values(s, "url"), benignURL) {
				t.Errorf("%s wide=%v: benign URL %q missing from Endpoints: %+v", tc.name, wide, benignURL, s.Endpoints)
			}
		}
	}
}

// Regression test (Major #20): a PEM private key exceeding maxKeyBlock must
// fail closed: flag secrets truncation, omit any partial-key SHA-256 digest,
// and extend the exclusion span past maxKeyBlock so later body lines cannot
// leak into Strings or Endpoints (ASCII and UTF-16LE).
func TestOversizedPEMKeyFailsClosed(t *testing.T) {
	const afterCapNote = "/tmp/after-cap"
	const afterCapURL = "https://after-cap.vendor.test/leak"
	const outsideNote = "/tmp/outside-after-oversized-key"

	// Build a PEM body exceeding maxKeyBlock (16 KiB) with note & URL markers past the cap.
	var keyBody strings.Builder
	keyBody.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	line := "QUJD" + strings.Repeat("A", 60) + "\n"
	for keyBody.Len() < maxKeyBlock+512 {
		keyBody.WriteString(line)
	}
	keyBody.WriteString("MIIE" + afterCapNote + "01234567890123456789012345678901234567890123\n")
	keyBody.WriteString("MIIE" + afterCapURL + "\n")
	keyBody.WriteString(line)
	keyBody.WriteString("-----END RSA PRIVATE KEY-----")

	partialHash := sha256.Sum256([]byte(keyBody.String()[:maxKeyBlock]))
	partialDigest := hex.EncodeToString(partialHash[:])

	payload := "\x00" + keyBody.String() + "\n" + outsideNote + "\x00"
	for _, wide := range []bool{false, true} {
		raw := append([]byte{0, 0}, []byte(payload)...)
		if wide {
			raw = append([]byte{0, 0}, utf16le(payload)...)
		}
		s := withText(t, raw)
		if !slices.Contains(s.Truncated, "secrets") {
			t.Errorf("wide=%v: expected secrets in Truncated, got %q", wide, s.Truncated)
		}
		if len(s.Secrets) != 1 || s.Secrets[0].Kind != "private_key" || s.Secrets[0].Preview != "-----BEGIN RSA PRIVATE KEY-----" {
			t.Fatalf("wide=%v: secrets = %+v", wide, s.Secrets)
		}
		if s.Secrets[0].SHA256 != "" || s.Secrets[0].SHA256 == partialDigest {
			t.Errorf("wide=%v: oversized key reported partial SHA256 %q (partial=%q)", wide, s.Secrets[0].SHA256, partialDigest)
		}
		for _, n := range s.Strings {
			if strings.Contains(n.Value, afterCapNote) {
				t.Errorf("wide=%v: body past maxKeyBlock leaked in Strings: %+v", wide, n)
			}
		}
		for _, e := range s.Endpoints {
			if strings.Contains(e.Value, "after-cap.vendor.test") {
				t.Errorf("wide=%v: URL past maxKeyBlock leaked in Endpoints: %+v", wide, e)
			}
		}
		if b, _ := json.Marshal(s); bytes.Contains(b, []byte(afterCapNote)) || bytes.Contains(b, []byte("after-cap.vendor.test")) || bytes.Contains(b, []byte(partialDigest)) {
			t.Errorf("wide=%v: oversized key content or partial digest leaked in JSON: %s", wide, b)
		}
		foundOutside := false
		for _, n := range s.Strings {
			if n.Category == "file_path" && n.Value == outsideNote {
				foundOutside = true
				break
			}
		}
		if !foundOutside {
			t.Errorf("wide=%v: benign note %q after oversized PEM END was dropped: %+v", wide, outsideNote, s.Strings)
		}
	}
}

// Regression test (Major #24): connection URLs with passwords containing
// embedded '@' must redact the entire password up to the LAST '@' in the
// authority (ASCII and UTF-16LE).
func TestURLPasswordWithEmbeddedAtRedacted(t *testing.T) {
	const leak = "SYNTHETIC_PASSWORD_SUFFIX"
	cases := []struct {
		name    string
		payload string
		wantVal string
	}{
		{
			name:    "postgres_embedded_at",
			payload: "curl -d postgres://user:secret1@" + leak + "@host.vendor.test/db",
			wantVal: "curl -d postgres://user:[REDACTED]@host.vendor.test/db",
		},
		{
			name:    "redis_empty_user_embedded_at",
			payload: "curl -d redis://:secret1@" + leak + "@cache.vendor.test:6379/0",
			wantVal: "curl -d redis://:[REDACTED]@cache.vendor.test:6379/0",
		},
		{
			name:    "ipv6_host_embedded_at",
			payload: "curl -d http://user:p1@" + leak + "@[2001:db8::1]:8080/api",
			wantVal: "curl -d http://user:[REDACTED]@[2001:db8::1]:8080/api",
		},
	}

	for _, tc := range cases {
		for _, wide := range []bool{false, true} {
			raw := append([]byte{0, 0}, []byte(tc.payload+"\x00")...)
			if wide {
				raw = append([]byte{0, 0}, utf16le(tc.payload+"\x00")...)
			}
			s := withText(t, raw)
			for _, n := range s.Strings {
				if strings.Contains(n.Value, leak) {
					t.Errorf("%s wide=%v: password suffix leaked in Strings: %+v", tc.name, wide, n)
				}
			}
			for _, e := range s.Endpoints {
				if strings.Contains(e.Value, leak) || strings.Contains(e.Host, leak) {
					t.Errorf("%s wide=%v: password suffix leaked in Endpoints: %+v", tc.name, wide, e)
				}
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte(leak)) {
				t.Errorf("%s wide=%v: password suffix leaked in JSON: %s", tc.name, wide, b)
			}
			found := false
			for _, n := range s.Strings {
				if n.Category == "command_line" && n.Value == tc.wantVal {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s wide=%v: expected redacted note %q, got %+v", tc.name, wide, tc.wantVal, s.Strings)
			}
		}
	}

	// A username without password before a host:port must not be over-redacted.
	if got := redactURLCredentials("http://user@host.vendor.test:8080/path"); got != "http://user@host.vendor.test:8080/path" {
		t.Errorf("username without password was altered: %q", got)
	}
}

// Regression test (Minor #21): runOverlap boundary checks in addNotes must use
// original-text coordinates so redacting a secret after (or before) an
// edge-positioned note never shrinks `to` past the note.
func TestNoteAtRunOverlapEdgeRetainedWithRedactedSecret(t *testing.T) {
	const edgeNote = "/tmp/edge-note"
	akia := "AKIA" + strings.Repeat("Z", 16)
	const notePos = 6170

	// Build a run > maxRun with /tmp/edge-note at char 6170, followed by 100
	// padding chars and a non-boundary AKIA token (shrinking redacted text by 10 bytes).
	runBytes := bytes.Repeat([]byte("a"), maxRun+500)
	runBytes[notePos-1] = ' '
	copy(runBytes[notePos:], edgeNote)
	runBytes[notePos+len(edgeNote)] = ' '
	copy(runBytes[notePos+len(edgeNote)+101:], "x"+akia)

	for _, wide := range []bool{false, true} {
		raw := append([]byte{0, 0}, append(slices.Clone(runBytes), 0)...)
		step := int64(1)
		if wide {
			raw = append([]byte{0, 0}, utf16le(string(runBytes)+"\x00")...)
			step = 2
		}
		file := elfSpec{data: raw}.build()
		s, _ := read(t, file)
		wantStart := []byte(edgeNote)
		if wide {
			wantStart = utf16le(edgeNote)
		}
		wantOff := int64(bytes.Index(file, wantStart))
		found := false
		for _, n := range s.Strings {
			if n.Category == "file_path" && n.Value == edgeNote && n.Offset == wantOff {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("wide=%v (step=%d): %q at char %d (offset %d) was dropped: %+v", wide, step, edgeNote, notePos, wantOff, s.Strings)
		}
		if b, _ := json.Marshal(s); bytes.Contains(b, []byte(akia)) {
			t.Errorf("wide=%v: AKIA token leaked in JSON: %s", wide, b)
		}
		if len(s.Secrets) != 1 || s.Secrets[0].Kind != "aws_access_key_id" {
			t.Errorf("wide=%v: expected AKIA secret, got %+v", wide, s.Secrets)
		}
	}
}

// Regression test (Minor #22): each extracted note must carry its own original
// source byte span(s) rather than falling back to the whole-run span, so benign
// notes before and after an inline PEM block in the same run are preserved.
func TestInlinePEMPreservesSurroundingNotes(t *testing.T) {
	shortKey := "-----BEGIN PRIVATE KEY-----\\n" + strings.Repeat("QUJD", 16) + "\\n-----END PRIVATE KEY-----"
	cases := []struct {
		name      string
		payload   string
		wantParts []string
	}{
		{
			name:      "long_inline_pem_run",
			payload:   "/tmp/before " + fakeKey(`\n`) + " /tmp/after",
			wantParts: []string{"/tmp/before", "/tmp/after"},
		},
		{
			name:      "short_inline_pem_run",
			payload:   "/tmp/before " + shortKey + " /tmp/after",
			wantParts: []string{"/tmp/before", "/tmp/after"},
		},
		{
			name:      "multiline_pem_with_adjacent_notes",
			payload:   "/tmp/before " + fakeKey("\n") + " /tmp/after",
			wantParts: []string{"/tmp/before", "/tmp/after"},
		},
	}

	for _, tc := range cases {
		for _, wide := range []bool{false, true} {
			raw := append([]byte{0, 0}, []byte(tc.payload+"\x00")...)
			if wide {
				raw = append([]byte{0, 0}, utf16le(tc.payload+"\x00")...)
			}
			s := withText(t, raw)
			if len(s.Secrets) != 1 || s.Secrets[0].Kind != "private_key" {
				t.Fatalf("%s wide=%v: secrets = %+v", tc.name, wide, s.Secrets)
			}
			for _, want := range tc.wantParts {
				found := false
				for _, n := range s.Strings {
					if n.Category == "file_path" && strings.Contains(n.Value, want) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s wide=%v: expected note containing %q, got %+v", tc.name, wide, want, s.Strings)
				}
			}
			if b, _ := json.Marshal(s); bytes.Contains(b, []byte(strings.Repeat("x", 30))) || bytes.Contains(b, []byte("QUJDQUJD")) {
				t.Errorf("%s wide=%v: PEM key body leaked in JSON: %s", tc.name, wide, b)
			}
		}
	}
}

// Regression test (Minor #23): occurrences inside a PEM private-key block must
// not record into seen/runs or consume category caps and suppress later
// occurrences outside the key block.
func TestPrivateKeyOccurrencesDoNotSuppressOutsideNotes(t *testing.T) {
	const shared = "/tmp/shared-path"
	const outsideAfterCap = "/tmp/outside-after-key-quota"

	// Case 1: identical /tmp/shared-path inside PEM block first, then outside.
	pem := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"QUJD" + strings.Repeat("x", 60) + "\n" +
		shared + "\n" +
		"QUJD" + strings.Repeat("y", 60) + "\n" +
		"-----END RSA PRIVATE KEY-----\n" +
		shared + "\x00"

	for _, wide := range []bool{false, true} {
		raw := append([]byte{0, 0}, []byte(pem)...)
		if wide {
			raw = append([]byte{0, 0}, utf16le(pem)...)
		}
		file := elfSpec{data: raw}.build()
		s, _ := read(t, file)
		wantBytes := []byte(shared)
		if wide {
			wantBytes = utf16le(shared)
		}
		outsideOff := int64(bytes.LastIndex(file, wantBytes))
		found := false
		for _, n := range s.Strings {
			if n.Category == "file_path" && n.Value == shared && n.Offset == outsideOff {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("shared wide=%v: outside %q (offset %d) was suppressed by key occurrence: %+v", wide, shared, outsideOff, s.Strings)
		}
	}

	// Case 2: > maxNotes distinct /tmp/ lines inside a PEM block must not eat
	// file_path quota or mark strings truncated for outside notes.
	var quotaPEM strings.Builder
	quotaPEM.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	quotaPEM.WriteString("QUJD" + strings.Repeat("x", 60) + "\n")
	for i := range maxNotes + 5 {
		fmt.Fprintf(&quotaPEM, "/tmp/in-key-%02d\n", i)
	}
	quotaPEM.WriteString("-----END RSA PRIVATE KEY-----\n")
	quotaPEM.WriteString(outsideAfterCap + "\x00")

	for _, wide := range []bool{false, true} {
		raw := append([]byte{0, 0}, []byte(quotaPEM.String())...)
		if wide {
			raw = append([]byte{0, 0}, utf16le(quotaPEM.String())...)
		}
		s := withText(t, raw)
		if slices.Contains(s.Truncated, "strings") {
			t.Errorf("quota wide=%v: PEM key lines falsely triggered strings truncation: %q", wide, s.Truncated)
		}
		found := false
		for _, n := range s.Strings {
			if n.Category == "file_path" && n.Value == outsideAfterCap {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("quota wide=%v: outside note %q was suppressed by key-block lines: %+v", wide, outsideAfterCap, s.Strings)
		}
	}
}
