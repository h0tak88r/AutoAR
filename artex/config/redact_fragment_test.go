package config

import (
	"strings"
	"testing"
)

// TestRedactKeepsTheTailOfASplitSecretOut pins a password that contains an
// unencoded '#'. A real DSN carries it as written, the URL parser splits the
// rest of the value into the fragment, and the fragment was printed verbatim
// because it does not look like a secret parameter: the tail of the password
// reached the log line Redact exists to make safe.
func TestRedactKeepsTheTailOfASplitSecretOut(t *testing.T) {
	const tail = "defSECRETTAIL"
	for _, tc := range []struct{ in, want string }{
		// Parsed URL path: the query carried the secret.
		{"postgres://u@h/db?password=abc#" + tail, "postgres://%2A%2A%2A%2A@h/db?password=%2A%2A%2A%2A#****"},
		{"postgres://h/db?sslpassword=abc#" + tail, "postgres://h/db?sslpassword=%2A%2A%2A%2A#****"},
		// Everything after the '#' is the fragment, the rest of the query included.
		{"postgres://h/db?password=abc#" + tail + "&sslmode=require", "postgres://h/db?password=%2A%2A%2A%2A#****"},
		// Unparseable URL path: the same split, through the fallback.
		// A '%' that does not parse fails closed for the whole URL.
		{"postgres://h/db?password=abc#" + tail + "%zz", "postgres://[redacted]"},
		{"postgres://u:p%zz@h/db?password=abc#" + tail, "postgres://[redacted]"},
	} {
		got := Redact(tc.in)
		if strings.Contains(got, tail) {
			t.Errorf("Redact(%q) = %q leaks the tail of the password", tc.in, got)
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestRedactKeepsAFragmentWithoutASecret keeps the fragment of an ordinary URL,
// and of a DSN whose query holds no secret, exactly as it was.
func TestRedactKeepsAFragmentWithoutASecret(t *testing.T) {
	for _, in := range []string{
		"https://example.com/path?x=1#section-2",
		"postgres://h/db?sslmode=require#section-2",
		"https://example.com/path#token=abc",
	} {
		got := Redact(in)
		if !strings.Contains(got, "#") {
			t.Errorf("Redact(%q) = %q dropped the fragment", in, got)
		}
	}
	if got, want := Redact("https://example.com/path?x=1#section-2"), "https://example.com/path?x=1#section-2"; got != want {
		t.Fatalf("Redact = %q, want %q", got, want)
	}
	// A secret that is itself a fragment parameter stays masked, and the
	// fragment is still printed with its key.
	if got, want := Redact("https://example.com/path#token=abc"), "https://example.com/path#token=****"; got != want {
		t.Fatalf("Redact = %q, want %q", got, want)
	}
}

// TestRedactKeywordSecretWithHash pins the libpq spelling: the value runs to the
// next separator, so a '#' is part of it and the whole value is masked.
func TestRedactKeywordSecretWithHash(t *testing.T) {
	if got, want := Redact("host=h user=u password=abc#defSECRETTAIL"), "host=h user=u password=****"; got != want {
		t.Fatalf("Redact = %q, want %q", got, want)
	}
	// An encoded '#' never splits the value, and is masked with it.
	if got, want := Redact("postgres://h/db?password=abc%23defSECRETTAIL"), "postgres://h/db?password=%2A%2A%2A%2A"; got != want {
		t.Fatalf("Redact = %q, want %q", got, want)
	}
}

// TestRedactFragmentAlreadyMaskedQuery covers a fallback-path query whose value
// is already "****": the output does not change, so the fragment must still be
// masked because the key says it carries a secret.
func TestRedactFragmentAlreadyMaskedQuery(t *testing.T) {
	const tail = "defSECRETTAIL"
	// A bad port fails URL parsing, so this runs through the fallback.
	in := "https://h:badport/db?token=****#" + tail
	got := Redact(in)
	if strings.Contains(got, tail) {
		t.Fatalf("Redact(%q) = %q leaks the fragment", in, got)
	}
	if !strings.HasSuffix(got, "#****") {
		t.Fatalf("Redact(%q) = %q, want the fragment masked", in, got)
	}
}
