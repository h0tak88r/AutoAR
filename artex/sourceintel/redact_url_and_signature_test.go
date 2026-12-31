package sourceintel

import (
	"strings"
	"testing"
)

// A URL credential does not need a user name. redis://:secret@host,
// mongodb://:secret@host and amqp://:secret@host are the standard forms for a
// password-only connection, and every one of them used to pass through whole.
func TestRedactSecretsCoversPasswordOnlyURLCredentials(t *testing.T) {
	t.Parallel()
	const secret = "s3cr3tValue9"
	for _, in := range []string{
		"redis://:" + secret + "@cache.local:6379/0",
		"mongodb://:" + secret + "@mongo.local/app?authSource=admin",
		"amqp://:" + secret + "@broker.local:5672/",
		"connect redis://:" + secret + "@cache.local",
	} {
		out := RedactSecrets(in)
		if strings.Contains(out, secret) {
			t.Errorf("password-only URL credential survived: %q -> %q", in, out)
		}
		if !strings.Contains(out, "@") {
			t.Errorf("redaction dropped the host separator: %q -> %q", in, out)
		}
	}
	// The user:password form keeps working.
	if out := RedactSecrets("postgres://user:" + secret + "@db.local/x"); strings.Contains(out, secret) {
		t.Errorf("user:password URL credential survived: %q", out)
	}
	// A URL with no credential is untouched.
	if in := "https://example.test:8443/path"; RedactSecrets(in) != in {
		t.Errorf("a credential-free URL changed: %q", RedactSecrets(in))
	}
}

// A signature authorizes a request on its own, and the assignment vocabulary
// never recognized it, so a signed URL kept its signature in facts and prompts.
func TestRedactSecretsCoversSignatureParameters(t *testing.T) {
	t.Parallel()
	const secret = "AbCdEf0123456789"
	for _, in := range []string{
		"GET /blob?sv=2024-01-01&sig=" + secret + "&sr=b",
		"GET /download?signature=" + secret,
		"GET /x?a=1;signature=" + secret,
		"GET /obj?X-Goog-Signature=" + secret + "&X-Goog-Date=20240101",
	} {
		out := RedactSecrets(in)
		if strings.Contains(out, secret) {
			t.Errorf("signature parameter survived: %q -> %q", in, out)
		}
	}
	// Prose and ordinary parameters that merely resemble the words are untouched.
	for _, in := range []string{
		"the signature policy is documented",
		"GET /x?design=public&signal=on",
		"sig=" + secret,
	} {
		if out := RedactSecrets(in); out != in {
			t.Errorf("unrelated text changed: %q -> %q", in, out)
		}
	}
}
