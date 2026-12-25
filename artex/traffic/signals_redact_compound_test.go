package traffic

import (
	"strings"
	"testing"
	"time"
)

const digestConst = "SHA256:abc123deadbeef"

// A label is a compound in every real configuration (client_secret,
// private_key, oauth_token), and the scanner tested the whole label against a
// word list, so each of those went out in clear while the bare word was
// redacted.
func TestRedactSignalTextCompoundSecretLabels(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, in := range []string{
		"client_secret=" + secret,
		"client_secret: " + secret,
		"private_key=" + secret,
		"secret_key=" + secret,
		"app_secret=" + secret,
		"signing_key=" + secret,
		"oauth_token=" + secret,
		"id_token=" + secret,
		"session_token=" + secret,
		"api key: " + secret,
		"passphrase=" + secret,
		"pass=" + secret,
	} {
		if got := redactSignalText(in); strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the secret", in, got)
		}
	}
}

// The same labels inside a JSON body: "private_key" has no bare key word in the
// field-name list, so it stayed readable while "api_key" was redacted.
func TestRedactSignalTextCompoundJSONLabels(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, in := range []string{
		`{"private_key":"` + secret + `"}`,
		`{"passphrase":"` + secret + `"}`,
		`{"config":{"signing_key":"` + secret + `"}}`,
	} {
		if got := redactSignalText(in); strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the secret", in, got)
		}
	}
}

// A password in a URL authority: the HAR path already strips it from a stored
// URL, but a signal detail is prose with the URL inside it, and that text was
// printed as captured.
func TestRedactSignalTextURLUserinfoPassword(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, tc := range []struct {
		in   string
		keep string
	}{
		{in: "https://user:" + secret + "@host.example/api", keep: "host.example/api"},
		{in: "mysql://root:" + secret + "@db.internal:3306/app", keep: "db.internal:3306/app"},
		{in: "postgres://u:" + secret + "@db/app", keep: "db/app"},
		{in: "GET http://svc:" + secret + "@10.0.0.5:8080/health", keep: "10.0.0.5:8080/health"},
	} {
		got := redactSignalText(tc.in)
		if strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the password", tc.in, got)
		}
		if !strings.Contains(got, tc.keep) {
			t.Errorf("redactSignalText(%q) = %q, lost %q", tc.in, got, tc.keep)
		}
	}
}

// An assignment whose separator is URL- or HTML-encoded is one decode away from
// a plain "password=...", and the scanner saw no '=' at all.
func TestRedactSignalTextEncodedSeparator(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, in := range []string{
		"password%3D" + secret,
		"password%3d" + secret,
		"token&#x3D;" + secret,
		"api_key&equals;" + secret,
	} {
		if got := redactSignalText(in); strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the secret", in, got)
		}
	}
}

// Widening the label test must not redact a line that only looks like an
// assignment: a host and port, a quoted fragment, and a label that merely
// contains a secret word as a syllable all stay readable.
func TestRedactSignalTextLabelWideningKeepsContext(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{in: "http://token:8080/api", want: "http://token:8080/api"},
		{in: "token:8080/api", want: "token:8080/api"},
		{in: "Host: token:8080", want: "Host: token:8080"},
		{in: `unrecognized token: "'foo"`, want: `unrecognized token: "'foo"`},
		{in: `keyboard: "us-layout"`, want: `keyboard: "us-layout"`},
		{in: "upstream monkey=banana", want: "upstream monkey=banana"},
	} {
		if got := redactSignalText(tc.in); got != tc.want {
			t.Errorf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// An Authorization header carries a credential whatever its scheme. The value
// patterns catch Bearer and Basic; a Digest response and a SigV4 signature are
// neither, and both were printed as captured.
func TestRedactSignalTextAuthorizationSchemes(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, tc := range []struct{ in, keep string }{
		{in: `Authorization: Digest username="u", response="` + secret + `"`, keep: "Digest"},
		{in: "authorization: AWS4-HMAC-SHA256 Credential=AKIA/20261223/s3, Signature=" + secret, keep: "AWS4-HMAC-SHA256"},
		{in: "GET /admin 401; authorization: Negotiate " + secret, keep: "Negotiate"},
		{in: "Proxy-Authorization: Custom " + secret, keep: "Proxy-Authorization"},
	} {
		got := redactSignalText(tc.in)
		if strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the credential", tc.in, got)
		}
		if !strings.Contains(got, tc.keep) {
			t.Errorf("redactSignalText(%q) = %q, lost the scheme %q", tc.in, got, tc.keep)
		}
	}
}

// Each of these was a real leak or a real over-redaction in the first version of
// this change: the URL userinfo pattern, the Authorization pass and the
// component rule all had an edge that the shape of a captured banner reaches.
func TestRedactSignalTextUserinfoAndAuthorizationEdges(t *testing.T) {
	const secret = "S3CRETVALUE9"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "a user name may be empty, as in a redis url",
			in:   "redis://:" + secret + "@cache.internal:6379",
			want: "redis://:[REDACTED]@cache.internal:6379",
		},
		{
			name: "a password containing @ is masked through the last @",
			in:   "https://user:p@" + secret + "@api.example.com/v1",
			want: "https://user:[REDACTED]@api.example.com/v1",
		},
		{
			name: "a query string is not userinfo",
			in:   "https://api.example.com?name:pw@example.com",
			want: "https://api.example.com?name:pw@example.com",
		},
		{
			name: "an authorization field keeps its sibling fields",
			in:   `{ authorization: "` + secret + `", upstream: "http://upstream.internal:8080/api" }`,
			want: `{ authorization: [REDACTED], upstream: "http://upstream.internal:8080/api" }`,
		},
		{
			name: "a bare authorization value is masked whole, not read as a scheme",
			in:   "Authorization: " + secret,
			want: "Authorization: [REDACTED]",
		},
		{
			name: "the scheme of a bearer value stays",
			in:   "Authorization: Bearer " + secret,
			want: "Authorization: Bearer [REDACTED]",
		},
		{
			name: "an assignment nested in a rejected label is still found",
			in:   "url=token=" + secret,
			want: "url=token=[REDACTED]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSignalText(tc.in)
			if strings.Contains(got, secret) {
				t.Fatalf("redactSignalText(%q) = %q, still carries the secret", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// Ordinary words that merely contain a credential word are not labels.
	for _, in := range []string{
		`{"bypass":"disabled","compass":"north"}`,
		"upstream monkey=banana",
	} {
		if got := redactSignalText(in); got != in {
			t.Errorf("redactSignalText(%q) = %q, want it unchanged", in, got)
		}
	}

	// The joined spellings a banner actually prints stay covered.
	for _, label := range []string{"apikey", "accesskey", "authtoken", "accesstoken", "refreshtoken", "csrftoken", "xsrftoken"} {
		for _, in := range []string{label + "=" + secret, `{"` + label + `":"` + secret + `"}`} {
			if got := redactSignalText(in); strings.Contains(got, secret) {
				t.Errorf("redactSignalText(%q) = %q, still carries the secret", in, got)
			}
		}
	}
}

// The second round of edges: a camel-case field, a quoted parameter that holds a
// brace, an empty header field, and assignments nested inside a rejected value.
func TestRedactSignalTextNestedAndCamelCase(t *testing.T) {
	const secret = "S3CRETVALUE9"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "a camel-case field is the same label as its snake form",
			in:   `{"clientSecret":"` + secret + `"}`,
			want: `{"clientSecret":"[REDACTED]"}`,
		},
		{
			name: "a brace inside a quoted authorization parameter does not end the value",
			in:   `Authorization: Custom opaque="head}` + secret + `"`,
			want: "Authorization: Custom [REDACTED]",
		},
		{
			name: "an empty authorization field does not stop the scan",
			in:   "Authorization:\nProxy-Authorization: Negotiate " + secret,
			want: "Authorization:\nProxy-Authorization: Negotiate [REDACTED]",
		},
		{
			name: "an encoded assignment nested in a rejected label",
			in:   `url%3Dtoken%3D` + secret,
			want: `url%3Dtoken%3D[REDACTED]`,
		},
		{
			name: "a quoted assignment nested in a rejected label",
			in:   `url='token="` + secret + `"'`,
			want: `url='token=[REDACTED]'`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSignalText(tc.in)
			if strings.Contains(got, secret) {
				t.Fatalf("redactSignalText(%q) = %q, still carries the secret", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// A chain of rejected assignments used to be rescanned from inside each value,
// which is quadratic on a body full of "x=". The scan now advances past the key,
// so a 16 KiB body is linear work.
func TestRedactSignalTextRejectedChainIsLinear(t *testing.T) {
	in := strings.Repeat("x=", 8000) + "z"
	start := time.Now()
	_ = redactSignalText(in)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("redactSignalText on %d bytes took %v, want it linear", len(in), d)
	}
}

// Third round: JSON whitespace, acronym and camel humps, the authorization field
// in JSON form, and values truncated mid-escape.
func TestRedactSignalTextJSONAndTruncationEdges(t *testing.T) {
	const secret = "S3CRETVALUE9"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "JSON whitespace around the colon",
			in:   "{\"token\"\n:\"" + secret + "\"}",
			want: `{"token":"[REDACTED]"}`,
		},
		{
			name: "an acronym prefix still ends in a credential word",
			in:   `{"DBPassword":"` + secret + `"}`,
			want: `{"DBPassword":"[REDACTED]"}`,
		},
		{
			name: "an authorization field in JSON form",
			in:   `{"authorization":"` + secret + `"}`,
			want: `{"authorization":"[REDACTED]"}`,
		},
		{
			name: "a value truncated mid-escape does not panic and is redacted",
			in:   `{"token":"\`,
			want: `{"token":"[REDACTED]"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSignalText(tc.in)
			if strings.Contains(got, secret) {
				t.Fatalf("redactSignalText(%q) = %q, still carries the secret", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// A truncated header value must not panic either.
	if got := redactSignalText(`Server: x="\`); got != `Server: x="\` {
		t.Errorf("redactSignalText(truncated header) = %q, want it unchanged", got)
	}
	// A base64 value with a slash keeps no tail, and a port with a path is left.
	if got := redactSignalText("token=abc/def" + secret); strings.Contains(got, secret) {
		t.Errorf("redactSignalText(token with a slash) = %q, still carries the secret", got)
	}
	if got := redactSignalText("token:8080/api"); got != "token:8080/api" {
		t.Errorf("redactSignalText(token:8080/api) = %q, want it unchanged", got)
	}
}

// A word with nothing after it is the credential, not a scheme; and a split at a
// camel hump can cut a credential word in two, so the joined pair counts too.
func TestRedactSignalTextSchemeAndSplitEdges(t *testing.T) {
	const secret = "TOPSECRET9"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"a trailing space after a bare value", "Authorization: " + secret + " ", "Authorization: [REDACTED]"},
		{"a newline after a bare value", "Authorization: " + secret + "\nnext line", "Authorization: [REDACTED]\nnext line"},
		{"a bare value at the end", "Authorization: " + secret, "Authorization: [REDACTED]"},
		{"a joined acronym label in JSON", `{"client_APIkey":"` + secret + `"}`, `{"client_APIkey":"[REDACTED]"}`},
		{"a joined acronym label with an underscore", "client_OAuth=" + secret, "client_OAuth=[REDACTED]"},
		{"a joined acronym label in camel case", "clientOAuth=" + secret, "clientOAuth=[REDACTED]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSignalText(tc.in)
			if strings.Contains(got, secret) {
				t.Fatalf("redactSignalText(%q) = %q, still carries the secret", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
	for _, in := range []string{`{"bypass":"disabled","compass":"north"}`, "upstream monkey=banana"} {
		if got := redactSignalText(in); got != in {
			t.Errorf("redactSignalText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// A JSON key may be spelled with a space, a credential component may carry a
// numeric suffix, and an encoded separator may be followed by a quoted value.
func TestRedactSignalTextLabelShapes(t *testing.T) {
	const secret = "S3CRETVALUE9"
	cases := []struct {
		in   string
		want string
	}{
		{`{"token name":"` + secret + `"}`, `{"token name":"[REDACTED]"}`},
		{`{"password1":"` + secret + `"}`, `{"password1":"[REDACTED]"}`},
		{`{"token2":"` + secret + `"}`, `{"token2":"[REDACTED]"}`},
		{`{"api_key1":"` + secret + `"}`, `{"api_key1":"[REDACTED]"}`},
		{`password%3D"` + secret + `"`, `password%3D"[REDACTED]"`},
		{`password&#x3D;"` + secret + `"`, `password&#x3D;"[REDACTED]"`},
		{`password&equals;"` + secret + `"`, `password&equals;"[REDACTED]"`},
	}
	for _, tc := range cases {
		if got := redactSignalText(tc.in); got != tc.want {
			t.Errorf("redactSignalText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Words that merely contain a credential word stay readable.
	for _, in := range []string{`{"keyboard":"x","monkey":"y"}`, `{"bypass":"disabled"}`} {
		if got := redactSignalText(in); got != in {
			t.Errorf("redactSignalText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// Public recon and build metadata that merely names a credential word stays
// readable: main preserved it, and redacting it corrupts package manifests,
// SBOMs and OAuth discovery output. The component rule that catches
// client_secret and private_key must not reach these labels.
func TestRedactSignalTextKeepsPublicMetadataLabels(t *testing.T) {
	const digest = "SHA256:abc123deadbeef"
	const key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
	for _, in := range []string{
		"package_signature=" + digest,
		`{"package_signature":"` + digest + `"}`,
		"packageSignature: " + digest,
		"public_key=" + key,
		`{"public_key":"` + key + `"}`,
		"publicKey=" + key,
		"oauth_provider=github",
		`{"oauth_provider":"github"}`,
		"oauthProvider: github",
	} {
		if got := redactSignalText(in); got != in {
			t.Errorf("redactSignalText(%q) = %q, want it preserved", in, got)
		}
	}
}

// Narrowing the compound match for public metadata must not relax the labels
// that do carry a credential: the same line, the same shapes.
func TestRedactSignalTextPublicMetadataDoesNotRelaxSecrets(t *testing.T) {
	const secret = "S3CRETVALUE9"
	for _, in := range []string{
		"client_secret=" + secret,
		"private_key=" + secret,
		"oauth_token=" + secret,
		"token=" + secret,
		`{"client_secret":"` + secret + `"}`,
		"X-Amz-Signature=" + secret,
		"Authorization: AWS4-HMAC-SHA256 Credential=AKIA/20261223/s3, Signature=" + secret,
		"Authorization: Bearer " + secret,
		"Authorization: Token api_key=\"" + secret + "\"",
		"package_signature=" + digestConst + " client_secret=" + secret,
	} {
		got := redactSignalText(in)
		if strings.Contains(got, secret) {
			t.Errorf("redactSignalText(%q) = %q, still carries the secret", in, got)
		}
	}
	// The public label beside a secret keeps its own value.
	in := "package_signature=" + digestConst + " client_secret=" + secret
	got := redactSignalText(in)
	if !strings.Contains(got, digestConst) {
		t.Errorf("redactSignalText(%q) = %q, lost the public signature", in, got)
	}
}

// A signed request carries its signature in a query parameter as often as in a
// header, and the parameter name is a provider prefix in front of the word, so
// the whole-label allowlist must not be the only thing deciding "signature".
func TestRedactSignalTextPresignedSignatureStaysRedacted(t *testing.T) {
	const sig = "deadbeefcafe1234"
	for _, in := range []string{
		"X-Amz-Signature=" + sig,
		"https://bucket.s3.amazonaws.com/obj?X-Amz-Credential=AKIA%2F20261223%2Fus-east-1&X-Amz-Expires=900&X-Amz-Signature=" + sig,
		"GET https://bucket.s3.us-west-2.amazonaws.com/o/key.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=" + sig + " HTTP/1.1",
		"X-Goog-Signature=" + sig,
		"https://storage.googleapis.com/b/o?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=" + sig + "&X-Goog-Expires=600",
	} {
		if got := redactSignalText(in); strings.Contains(got, sig) {
			t.Errorf("redactSignalText(%q) = %q, still carries the signature", in, got)
		}
	}
	in := "https://bucket.s3.amazonaws.com/obj?X-Amz-Expires=900&X-Amz-Signature=" + sig
	got := redactSignalText(in)
	if !strings.Contains(got, "X-Amz-Expires=900") || !strings.Contains(got, "bucket.s3.amazonaws.com") {
		t.Errorf("redactSignalText(%q) = %q, lost the public parts of the URL", in, got)
	}
}
