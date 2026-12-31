package intercept

import "testing"

// A URL-shaped regular expression inside a command is not a network target.
// The authority reader cuts the URL at the `{` of a quantifier, and the
// bracketed value that follows then looks like a bracketed host. RFC 3986
// allows only an address literal between brackets, so nothing is read from it.
func TestBracketedAuthorityMustBeAnAddressLiteral(t *testing.T) {
	t.Parallel()
	noTargets := map[string]string{
		"heredoc":     "cat > /workspace/x.py <<'PY'\n('sentry_dsn', r'https://[0-9a-f]{32}@[^\\s/]{4,80}/[0-9]+')\nPY",
		"grep_quoted": `grep -E 'https://[0-9a-f]{32}@[^ ]+/[0-9]+' file.txt`,
	}
	for name, cmd := range noTargets {
		t.Run(name, func(t *testing.T) {
			if got := ExtractTargets("Bash", bashInput(cmd)); len(got) != 0 {
				t.Fatalf("expected no targets from %q, got %v", cmd, got)
			}
		})
	}

	// The same shape written with a real host still declares that host: the
	// bracketed class is dropped, the name after the userinfo is kept.
	got := ExtractTargets("Bash", bashInput(`echo 'https://[0-9a-f]{32}@host.example/path'`))
	if len(got) != 1 || got[0].Host != "host.example" || got[0].Port != 443 {
		t.Fatalf("expected only host.example:443, got %v", got)
	}
}
