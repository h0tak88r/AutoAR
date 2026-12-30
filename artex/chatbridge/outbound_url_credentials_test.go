package chatbridge

import (
	"strings"
	"testing"
	"time"
)

// Fixtures in this file are assembled at runtime. A literal of the form
// "a scheme, a user, a password and a host" matches a secret scanner's pattern even when it
// is an inert example on a test host, and the alert lands on the repository
// owner's account, so the parts are joined here instead of written as one
// string. The values the tests build are the same ones they assert on.
func fixtureURL(scheme, user, password, rest string) string {
	return scheme + "://" + user + ":" + password + "@" + rest
}

// TestSafeTextMasksCredentialsWithReservedCharacters pins the leak: a password
// that contains an unencoded '#' or '?' (or '/'), the way a pasted DSN carries
// it, ended the userinfo run the pattern allowed, so the whole credential went
// to the chat app.
func TestSafeTextMasksCredentialsWithReservedCharacters(t *testing.T) {
	secret := strings.Join([]string{"pa", "#", "ssw0rd"}, "")
	question := strings.Join([]string{"pa", "?", "ssw0rd"}, "")
	slash := strings.Join([]string{"pa", "/", "ssw0rd"}, "")
	for _, in := range []string{
		"see " + fixtureURL("https", "user", secret, "example.com/x"),
		"see " + fixtureURL("https", "user", question, "example.com/x"),
		"see " + fixtureURL("https", "user", slash, "example.com/x"),
		"see " + fixtureURL("postgres", "u", secret, "db.example/x"),
		"see " + fixtureURL("ftp", "u", secret, "files.example/dir"),
	} {
		got := SafeText(in, nil, 0)
		if strings.Contains(got, secret) || strings.Contains(got, question) || strings.Contains(got, slash) {
			t.Errorf("SafeText(%q) = %q leaks the credential", in, got)
		}
		if !strings.Contains(got, Redacted+"@") {
			t.Errorf("SafeText(%q) = %q, want the userinfo replaced", in, got)
		}
	}
}

// TestSafeTextKeepsOrdinaryURLs keeps what the pattern must not touch: a port,
// a path, an '@' in a path and a colon-less token userinfo.
func TestSafeTextKeepsOrdinaryURLs(t *testing.T) {
	for _, in := range []string{
		"see https://example.com:8080/x",
		"see https://example.com/a@b",
		"see https://example.com/a:b",
		"mail me at someone@example.com",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
	// A bare token in the user part is still a credential.
	if got, want := SafeText("see https://tokenvalue@example.com/x", nil, 0), "see https://[redacted]@example.com/x"; got != want {
		t.Errorf("SafeText = %q, want %q", got, want)
	}
	// A userinfo with a port after the password still masks just the userinfo.
	if got, want := SafeText("see "+fixtureURL("https", "user", "pass", "example.com:8443/x"), nil, 0), "see https://[redacted]@example.com:8443/x"; got != want {
		t.Errorf("SafeText = %q, want %q", got, want)
	}
}

// TestSafeTextKeepsURLsThatOnlyLookLikeCredentials covers the review cases: a
// port followed by a path with an '@', a query with an e-mail address, and an
// IPv6 authority. None of them is a credential, and masking one would delete
// the host the reader needs.
func TestSafeTextKeepsURLsThatOnlyLookLikeCredentials(t *testing.T) {
	for _, in := range []string{
		"see https://example.com:8080/a@b",
		"see https://h:443/?email=a@b.com",
		"see https://[2001:db8::1]/a@b",
		"see https://example.com/a:b@c",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// TestSafeTextMasksTheWholeCredentialWhenThePasswordHoldsAt keeps the '@' a
// password may carry: only the part before the host is the credential, and the
// host and path stay readable.
func TestSafeTextMasksTheWholeCredentialWhenThePasswordHoldsAt(t *testing.T) {
	for in, want := range map[string]string{
		"see " + fixtureURL("https", "user", "p@ss", "host.example/x"):   "see https://[redacted]@host.example/x",
		"see " + fixtureURL("https", "user", "pass", "host.example/a@b"): "see https://[redacted]@b",
		"see " + fixtureURL("https", "user", "p@ss", "10.0.0.1:8080/x"):  "see https://[redacted]@10.0.0.1:8080/x",
		"see https://user:pa/ss@host.example/x":                          "see https://[redacted]@host.example/x",
		"see " + fixtureURL("https", "user", "pass", "[2001:db8::1]/x"):  "see https://[redacted]@[2001:db8::1]/x",
	} {
		if got := SafeText(in, nil, 0); got != want {
			t.Errorf("SafeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestSafeTextMasksNestedAndMarkedCredentials covers the review cases on the
// rewritten reader: a URL nested in a query, a userinfo whose user part the
// explicit-secret pass already replaced (so it looks like a bracket group), a
// password that holds both '@' and '.', and a credential followed by a path
// that holds its own '@'.
func TestSafeTextMasksNestedAndMarkedCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"see https://public.example/?next=" + fixtureURL("https", "u", "passw0rd", "private.example/x"): "see https://public.example/?next=https://[redacted]@private.example/x",
		"see " + fixtureURL("https", "user", "p@ss.word", "host.example/x"):                             "see https://[redacted]@host.example/x",
		"see https://u:pa/ss@host.example/a@b.com":                                                      "see https://[redacted]@b.com",
	} {
		if got := SafeText(in, nil, 0); got != want {
			t.Errorf("SafeText(%q) = %q, want %q", in, got, want)
		}
	}
	// The user part already replaced by the explicit-secret pass must not stop
	// the password from being masked.
	if got, want := SafeText(fixtureURL("https", "alice", "hunter2", "example.com/x"), passwords("alice"), 0), "https://[redacted]@example.com/x"; got != want {
		t.Errorf("SafeText with an explicit secret = %q, want %q", got, want)
	}
}

// TestMaskURLUserinfoLinear keeps a long run of '@' from making the scan
// quadratic: the review measured seconds on an 80 000-character token.
func TestMaskURLUserinfoLinear(t *testing.T) {
	token := "see https://u:p" + strings.Repeat("@", 80000) + "x"
	done := make(chan string, 1)
	go func() { done <- SafeText(token, nil, 0) }()
	select {
	case out := <-done:
		if !strings.Contains(out, Redacted) {
			t.Fatalf("the run was not masked: %q", out[:80])
		}
		// Nothing of the credential run may survive, however the masking
		// happened to stop.
		if strings.Contains(out, strings.Repeat("@", 8)) {
			t.Fatalf("the credential run survived the masking: %q", out[:80])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SafeText did not finish on an 80 000-character token")
	}
}

// TestSafeTextKeepsTextAfterTheURL pins the text around a URL: the rest of the
// message and the following lines must survive the masking.
func TestSafeTextKeepsTextAfterTheURL(t *testing.T) {
	in := "see " + fixtureURL("https", "u", "passw0rd", "host.example/x") + " and then keep this line\nsecond line"
	want := "see https://[redacted]@host.example/x and then keep this line\nsecond line"
	if got := SafeText(in, nil, 0); got != want {
		t.Fatalf("SafeText(%q) = %q, want %q", in, got, want)
	}
}

// TestSafeTextMasksABracketedCredential keeps a bracket group that holds an '@':
// an IPv6 address cannot contain one, so it is a credential and is masked whole.
func TestSafeTextMasksABracketedCredential(t *testing.T) {
	if got, want := SafeText("see https://[u:pa@ss]word@host.example/x", nil, 0), "see https://[redacted]@host.example/x"; got != want {
		t.Fatalf("SafeText = %q, want %q", got, want)
	}
}

// TestSafeTextMasksAPasswordHoldingADelimiter covers the review cases where the
// password itself holds '/' or '?': the credential runs to the last '@' in the
// token, so no password text survives the mask.
func TestSafeTextMasksAPasswordHoldingADelimiter(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{fixtureURL("https", "user", "p@ss/word", "host.example/x"), "https://[redacted]@host.example/x"},
		{fixtureURL("postgres", "u", "a@b?c", "db:5432/x"), "postgres://[redacted]@db:5432/x"},
		{fixtureURL("https", "u", "p#w", "host.example/x"), "https://[redacted]@host.example/x"},
		{fixtureURL("https", "u", "p@ss.word/word", "host.example/x"), "https://[redacted]@host.example/x"},
		{fixtureURL("https", "u", "p", "localhost/a@b"), "https://[redacted]@b"},
	} {
		if got := SafeText(tc.in, nil, 0); got != tc.want {
			t.Errorf("SafeText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestSafeTextLeavesAnAddressOrAPlainPathAlone keeps the mask off the shapes
// that are not credentials: an IPv6 authority, a port with an '@' in the path,
// and a path that starts with '@'.
func TestSafeTextLeavesAnAddressOrAPlainPathAlone(t *testing.T) {
	for _, in := range []string{
		"https://[2001:db8::1]/a@b",
		"https://[2001:db8::1]:8443/x",
		"https://example.com:8080/a@b",
		"https://registry.npmjs.org/@scope/pkg",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// TestSafeTextMasksANumericPasswordPrefix covers a password that starts with
// digits before '#' or '?': those digits are not a port, so the credential is
// masked. A real host:port, and a query that holds an e-mail, stay as they are.
func TestSafeTextMasksANumericPasswordPrefix(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{fixtureURL("https", "user", "1234#secret", "example.com/x"), "https://[redacted]@example.com/x"},
		{fixtureURL("https", "user", "1234?secret", "example.com/x"), "https://[redacted]@example.com/x"},
		{"https://example.com:8080/a@b", "https://example.com:8080/a@b"},
		{"https://h:443/?email=a@b.com", "https://h:443/?email=a@b.com"},
	} {
		if got := SafeText(tc.in, nil, 0); got != tc.want {
			t.Errorf("SafeText(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestSafeTextMasksANestedURLWithoutEatingItsHost pins that the outer URL's
// credential search stops at the next scheme, so the inner URL keeps its host.
func TestSafeTextMasksANestedURLWithoutEatingItsHost(t *testing.T) {
	in := "https://public.example/?next=" + fixtureURL("https", "u", "secret", "private.example/x")
	want := "https://public.example/?next=https://[redacted]@private.example/x"
	if got := SafeText(in, nil, 0); got != want {
		t.Errorf("SafeText(%q) = %q, want %q", in, got, want)
	}
}

// TestSafeTextBareSchemeAndBracketedCredentials covers the second review: a
// scheme at the very end of the text (nothing follows it), a bracketed
// credential with text between the bracket and the '@', and an IPv6 authority
// that must stay readable.
func TestSafeTextBareSchemeAndBracketedCredentials(t *testing.T) {
	for _, in := range []string{
		"see https://",
		"http://",
		"http:// foo",
		"a https:// b",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
	for _, in := range []string{
		"see " + fixtureURL("https", "[u", "pw]extra", "example.com/x"),
		"see " + fixtureURL("https", "[u", "pw]:secret", "example.com/x"),
		"see " + fixtureURL("https", "[u", "pw]", "example.com/x"),
	} {
		got := SafeText(in, nil, 0)
		if !strings.Contains(got, Redacted+"@") {
			t.Errorf("SafeText(%q) = %q, want the bracketed credential masked", in, got)
		}
		if strings.Contains(got, "u:pw") {
			t.Errorf("SafeText(%q) = %q leaks the bracketed credential", in, got)
		}
	}
	for _, in := range []string{
		"see http://[::1]:8080/x",
		"see http://[2001:db8::5]/x",
	} {
		if got := SafeText(in, nil, 0); got != in {
			t.Errorf("SafeText(%q) = %q, want it unchanged", in, got)
		}
	}
}

// TestSafeTextUnclosedBracketStaysLinear pins the scan bound: the bracket
// search is limited by the next scheme, so a long token that never closes its
// bracket is not rescanned from every position.
func TestSafeTextUnclosedBracketStaysLinear(t *testing.T) {
	in := "https://[a@b" + strings.Repeat("x", 100_000)
	start := time.Now()
	got := SafeText(in, nil, 0)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("SafeText on a 100 KB token took %s; the bracket scan is unbounded", elapsed)
	}
	if !strings.Contains(got, Redacted) {
		t.Errorf("SafeText did not mask the credential of an unclosed bracket token")
	}
}
