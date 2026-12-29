package sourceintel

import (
	"strings"
	"testing"
)

// Every credential shape in this file is assembled at runtime from pieces. A
// literal token in a test file is still a token to a secret scanner, and the
// alert it files lands on the commit, not on the intent — so the source carries
// only the pieces while the assembled value stays realistic enough to exercise
// the scrubber exactly as captured traffic would.
func assembled(parts ...string) string { return strings.Join(parts, "") }

func credentialShapes() map[string]string {
	return map[string]string{
		"session":   strings.Repeat("9f2a", 8),
		"awsSecret": assembled("wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"),
		"awsKeyID":  assembled("AK", "IA", strings.Repeat("Q7Z", 5), "X"),
		"openai":    assembled("sk-", "proj-", strings.Repeat("9aBcD", 8)),
		"anthropic": assembled("sk-", "ant-", "api03-", strings.Repeat("9aBcD", 7)),
		"gitlab":    assembled("glpat-", strings.Repeat("AbCdEfGhIj", 2)),
		"npm":       assembled("npm_", strings.Repeat("9aBcD", 6)),
		"hf":        assembled("hf_", strings.Repeat("9aBcD", 6)),
		"google":    assembled("ya29.", strings.Repeat("a0AfH6SMBx", 3)),
		"sendgrid":  assembled("SG.", strings.Repeat("9aBcD", 4), ".", strings.Repeat("9aBcD", 5)),
		"digital":   assembled("dop_v1_", strings.Repeat("a1b2c3d4", 8)),
		"shopify":   assembled("shpat_", strings.Repeat("9aBcD", 5)),
		"telegram":  assembled("123456789", ":", "AA", strings.Repeat("H9k_-", 8)),
	}
}

// A credential reaches a fact or a prompt through whatever text carried it, so
// the scrubber has to know every shape the carriers use, not only the token
// literals of one vendor. Each case below is a shape seen in captured traffic,
// source, or scanner output; the raw value must not survive and the marker must
// be present.
func TestRedactSecretsCoversEveryCredentialShape(t *testing.T) {
	t.Parallel()
	s := credentialShapes()
	cases := []struct {
		name string
		in   string
		raw  string
	}{
		{"set-cookie header", "Set-Cookie: session=" + s["session"] + "; Path=/; HttpOnly", s["session"]},
		{"cookie header", "Cookie: sid=" + s["session"] + "; theme=dark", s["session"]},
		{"unquoted query token", "GET /api/v1/me?access_token=" + s["session"] + "&page=2 HTTP/1.1", s["session"]},
		{"unquoted form password", "user=bob&password=hunter2&remember=1", "hunter2"},
		{"authorization token scheme", "Authorization: Token " + s["session"], s["session"]},
		{"authorization apikey scheme", "Authorization: ApiKey " + s["session"], s["session"]},
		{"aws sigv4 header", "Authorization: AWS4-HMAC-SHA256 Credential=" + s["awsKeyID"] + "/20261222/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=" + s["session"], s["session"]},
		{"aws secret access key assignment", "aws_secret_access_key=" + s["awsSecret"], s["awsSecret"]},
		{"x-api-key header", "X-Api-Key: " + s["session"], s["session"]},
		{"openai key", "OPENAI_API_KEY=" + s["openai"], s["openai"]},
		{"anthropic key", "key " + s["anthropic"] + " leaked", s["anthropic"]},
		{"gitlab pat", "clone https://oauth2:" + s["gitlab"] + "@gitlab.example/x.git", s["gitlab"]},
		{"npm token", "//registry.npmjs.org/:_authToken=" + s["npm"], s["npm"]},
		{"huggingface token", "use " + s["hf"] + " please", s["hf"]},
		{"google oauth token", "access " + s["google"], s["google"]},
		{"sendgrid key", "SG key " + s["sendgrid"], s["sendgrid"]},
		{"digitalocean token", "token " + s["digital"] + " here", s["digital"]},
		{"shopify token", "admin " + s["shopify"], s["shopify"]},
		{"telegram bot token", "https://api.telegram.org/bot" + s["telegram"] + "/sendMessage", s["telegram"]},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			out := RedactSecrets(c.in)
			if strings.Contains(out, c.raw) {
				t.Fatalf("credential survived redaction\n input: %s\noutput: %s", c.in, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("no redaction marker in output %q", out)
			}
		})
	}
}

// Redaction runs on text that may already have been redacted once: a fact is
// re-rendered, a snippet is re-bounded, a prompt is rebuilt. A second pass must
// be a no-op rather than mangling the marker or re-exposing neighbours.
func TestRedactSecretsIsIdempotent(t *testing.T) {
	t.Parallel()
	s := credentialShapes()
	inputs := []string{
		"Authorization: Bearer " + s["session"],
		"Set-Cookie: session=" + s["session"] + "; Path=/",
		"db_password = \"hunter2\"",
		"aws_secret_access_key=" + s["awsSecret"],
		"GET /cb?access_token=" + s["session"] + " HTTP/1.1",
	}
	for _, in := range inputs {
		once := RedactSecrets(in)
		if twice := RedactSecrets(once); twice != once {
			t.Fatalf("second pass changed the text\n once: %s\ntwice: %s", once, twice)
		}
	}
}

// A snippet is redacted before it is bounded, so a credential that straddles
// the cut can never leave a readable prefix of itself in the emitted snippet.
func TestBoundSnippetNeverLeavesACredentialPrefix(t *testing.T) {
	t.Parallel()
	secret := credentialShapes()["openai"]
	// Place the secret so the rune bound lands inside it.
	in := strings.Repeat("a", 40) + " " + secret
	for _, max := range []int{45, 50, 60, 80, 120} {
		out := BoundSnippet(in, max)
		for n := 12; n <= len(secret); n++ {
			if strings.Contains(out, secret[:n]) {
				t.Fatalf("max=%d: snippet leaks a %d-byte prefix of the credential: %q", max, n, out)
			}
		}
	}
}

// Ordinary prose and credential-free URLs must survive untouched, otherwise the
// scrubber mangles every fact it touches.
func TestRedactSecretsLeavesOrdinaryTextAlone(t *testing.T) {
	t.Parallel()
	inputs := []string{
		"the password policy is documented at /docs/security",
		"GET /api/v1/items?page=2&limit=50 HTTP/1.1",
		"Set-Cookie is documented in RFC 6265",
		"token bucket rate limiter",
		// A scheme name is an ordinary word outside an Authorization header.
		"token validation failed",
		"digest and negotiate are header schemes",
		"apikey rotation is scheduled nightly",
	}
	for _, in := range inputs {
		if out := RedactSecrets(in); out != in {
			t.Fatalf("ordinary text was rewritten\n input: %s\noutput: %s", in, out)
		}
	}
}

// A structured Authorization value is a parameter list, and a token class that
// stops at the first quote leaves the rest of it readable: the Digest response
// (the actual credential) survived that way, and a quoted key inside a Token
// scheme was consumed as the scheme's value before the quoted pass could see it.
func TestRedactSecretsStructuredAuthorizationAndQuotedKeys(t *testing.T) {
	t.Parallel()
	response := assembled(strings.Repeat("0123456789abcdef", 2))
	quoted := assembled(strings.Repeat("9f2a", 8))
	cases := []struct {
		name string
		in   string
		raw  string
	}{
		{
			"digest parameter list",
			`Authorization: Digest username="bob", nonce="n0nc3val", response="` + response + `"`,
			response,
		},
		{
			"proxy digest parameter list",
			`Proxy-Authorization: Digest username="bob", realm="proxy", response="` + response + `"`,
			response,
		},
		{
			"token scheme with a quoted key",
			`Authorization: Token api_key="` + quoted + `"`,
			quoted,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			out := RedactSecrets(c.in)
			if strings.Contains(out, c.raw) {
				t.Fatalf("credential survived redaction\n input: %s\noutput: %s", c.in, out)
			}
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("no redaction marker in output %q", out)
			}
		})
	}
}

// A comma is value text in a query string and a form body, and a parameter
// separator only in a structured Authorization list. Reading it as a boundary
// everywhere cut the value at the comma, and the prefix was too short to look
// like a credential, so the password stayed.
func TestRedactSecretsCommaInsideAQueryOrFormValue(t *testing.T) {
	t.Parallel()
	secret := "abc,def" + assembled("1234567890")
	cases := []string{
		"GET /?password=" + secret + " HTTP/1.1",
		"POST /login\n\nuser=bob&password=" + secret + "&remember=1",
	}
	for _, in := range cases {
		out := RedactSecrets(in)
		if strings.Contains(out, secret) || strings.Contains(out, "def1234567890") {
			t.Fatalf("credential survived redaction\n input: %s\noutput: %s", in, out)
		}
	}
	// A structured parameter list is redacted whole, so the comma inside it
	// never matters: the header name and the scheme stay, the value does not.
	out := RedactSecrets(`Authorization: Digest username="bob", nonce="n0nc3val"`)
	if out != "Authorization: Digest [REDACTED]" {
		t.Fatalf("structured value = %q, want the whole value redacted", out)
	}
}

// A password that qualifies by its symbol alone still has to be redacted: the
// documented rule is six bytes with a symbol, and the symbol set left out the
// punctuation a password actually carries.
func TestRedactSecretsSymbolOnlyPassword(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"password=Abcdef!",
		"password=Abcdef@",
		"password=Abcdef$",
		"db_password=S3cret!",
	} {
		out := RedactSecrets(in)
		if strings.Contains(out, "Abcdef") || strings.Contains(out, "S3cret") {
			t.Fatalf("redactSecrets(%q) = %q, still carries the value", in, out)
		}
	}
	// The ordinary-word control stays: a sentence that names a secret is prose.
	if out := RedactSecrets("the password policy is documented"); out != "the password policy is documented" {
		t.Fatalf("prose was rewritten: %q", out)
	}
}

// A header earlier on the line does not make a later query parameter part of
// its parameter list: the password after a curl -H argument is ordinary query
// text, where a comma belongs to the value.
func TestRedactSecretsAuthorizationContextStopsAtTheHeaderValue(t *testing.T) {
	t.Parallel()
	const secret = "ab,cd12345"
	for _, in := range []string{
		`curl -H "Authorization: Bearer abc" "https://h/p?password=` + secret + `"`,
		`curl -H 'Authorization: Bearer abc' 'https://h/p?password=` + secret + `'`,
		`Authorization: Bearer abc curl https://h/p?password=` + secret,
		`Authorization: Digest username=bob, nonce=n0nc3val curl https://h/p?password=` + secret,
		`Authorization:Digest,password=` + secret,
		`"Authorization: Bearer abc https://h/p?password=` + secret + `"`,
	} {
		if got := RedactSecrets(in); strings.Contains(got, secret) {
			t.Errorf("RedactSecrets(%q) = %q, still carries the password", in, got)
		}
	}
	// Direct classifier check for delimiter tracking (paramStopped) beyond the
	// earlier structured-header redaction pass in RedactSecrets.
	var cache authLineCache
	digestWithURL := "Authorization: Digest username=bob, nonce=n0nc3val curl https://h/p?password=" + secret
	if !inAuthorizationParameterList(digestWithURL, strings.Index(digestWithURL, "nonce="), &cache) {
		t.Error("expected Digest nonce parameter to be in authorization parameter list")
	}
	if inAuthorizationParameterList(digestWithURL, strings.Index(digestWithURL, "password="), &cache) {
		t.Error("expected query password after ? delimiter to stop authorization parameter list")
	}
	// The parameter list of a structured header still separates its parameters.
	if got := RedactSecrets(`Authorization: Digest username="bob", nonce="n0nc3val", response="0123456789abcdef"`); strings.Contains(got, "0123456789abcdef") {
		t.Errorf("Digest response survived: %q", got)
	}
	if got := RedactSecrets(`GET /?password=abc,def1234567890 HTTP/1.1`); strings.Contains(got, "def1234567890") {
		t.Errorf("query password with a comma survived: %q", got)
	}
}

// A key has to end with the credential word: tokenizer is an ordinary query
// key, while token and access_token are not.
func TestRedactSecretsTokenKeyMustEndWithTheWord(t *testing.T) {
	t.Parallel()
	if got := RedactSecrets(`GET /?tokenizer=cl100k_base HTTP/1.1`); got != `GET /?tokenizer=cl100k_base HTTP/1.1` {
		t.Errorf("ordinary tokenizer key rewritten: %q", got)
	}
	for _, in := range []string{
		`GET /?token=abcd1234 HTTP/1.1`,
		`GET /?access_token=abcd1234 HTTP/1.1`,
		`GET /?my_auth_token=abcd1234 HTTP/1.1`,
	} {
		if got := RedactSecrets(in); strings.Contains(got, "abcd1234") {
			t.Errorf("RedactSecrets(%q) = %q, still carries the value", in, got)
		}
	}
}

// The Authorization context is per line: a header on one line does not make a
// password on the next line a header parameter, and a line carrying thousands
// of assignments is classified from a cache rather than by rescanning its
// prefix for each one.
func TestRedactSecretsAuthorizationContextIsPerLine(t *testing.T) {
	t.Parallel()
	in := "Authorization: Bearer abcd1234\nGET /?password=ab,cd12345 HTTP/1.1"
	if got := RedactSecrets(in); strings.Contains(got, "ab,cd12345") {
		t.Errorf("a password on the next line was treated as a header parameter: %q", got)
	}
	if got := RedactSecrets("Authorization: Digest username=\"bob\", nonce=\"n0nc3val\", response=\"0123456789abcdef\""); strings.Contains(got, "0123456789abcdef") {
		t.Errorf("Digest response survived: %q", got)
	}
	// A long line of assignments still redacts every value that looks like one.
	long := strings.Repeat("password=abcd1234&", 500)
	got := RedactSecrets(long)
	if strings.Contains(got, "abcd1234") {
		t.Error("a value in a long line survived redaction")
	}
}

// A camelCase or numbered credential name is still a credential name: only the
// few ordinary keys that begin with a credential word are left alone.
func TestRedactSecretsCamelCaseCredentialNames(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"secretKey=abcd1234",
		"secretAccessKey=abcd1234",
		"tokenSecret=abcd1234",
		"password1=abcd1234",
	} {
		if got := RedactSecrets(in); strings.Contains(got, "abcd1234") {
			t.Errorf("RedactSecrets(%q) = %q, still carries the value", in, got)
		}
	}
	if got := RedactSecrets("GET /?tokenizer=cl100k_base HTTP/1.1"); got != "GET /?tokenizer=cl100k_base HTTP/1.1" {
		t.Errorf("ordinary tokenizer key rewritten: %q", got)
	}
}

// Public build metadata that merely names a signature must survive: main
// preserved it, and redacting it corrupts package manifests and SBOM output.
func TestRedactSecretsKeepsPublicSignatureMetadata(t *testing.T) {
	t.Parallel()
	digest := assembled("SHA256:", "abc123deadbeef")
	for _, in := range []string{
		"package_signature=" + digest,
		`{"package_signature":"` + digest + `"}`,
	} {
		if got := RedactSecrets(in); got != in {
			t.Errorf("RedactSecrets(%q) = %q, want it preserved", in, got)
		}
	}
}

// A Token header carries a parameter list, so its whole value is one credential:
// the marker must appear once, not once per pass.
func TestRedactSecretsCollapsesTokenHeaderMarkers(t *testing.T) {
	t.Parallel()
	secret := assembled(strings.Repeat("s3cr3t", 4))
	in := `Authorization: Token api_key="` + secret + `"`
	got := RedactSecrets(in)
	if strings.Contains(got, secret) {
		t.Fatalf("token header value survived: %q", got)
	}
	if want := "Authorization: Token [REDACTED]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A presigned URL carries its signature as a query parameter rather than a
// header, so it needs its own carrier now that `signature` is out of the global
// key pattern. Leaving it in the clear is the same leak this scrubber exists to
// stop.
func TestRedactSecretsRedactsPresignedURLSignature(t *testing.T) {
	t.Parallel()
	sig := assembled(strings.Repeat("a1b2c3d4", 8))
	for _, in := range []string{
		"https://bucket.s3.example/key?X-Amz-Credential=AK/2024&X-Amz-Signature=" + sig + "&X-Amz-Expires=60",
		`{"X-Amz-Signature":"` + sig + `"}`,
	} {
		got := RedactSecrets(in)
		if strings.Contains(got, sig) {
			t.Errorf("presigned signature survived: %q", got)
		}
		if !strings.Contains(got, "[REDACTED]") {
			t.Errorf("no marker in %q", got)
		}
	}
	if got := RedactSecrets("https://bucket.s3.example/key?X-Amz-Signature=" + sig + "&X-Amz-Expires=60"); !strings.Contains(got, "X-Amz-Expires=60") {
		t.Errorf("query parameters after the signature were lost: %q", got)
	}
}
