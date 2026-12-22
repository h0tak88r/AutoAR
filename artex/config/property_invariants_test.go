package config

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

// Property 1: Fast findLibpqPassword scanner exact equivalence with the original
// (?i)\b((?:ssl)?password)\s*=\s* regex across 5,000 generated inputs.
func TestPropertyLibpqScannerEquivalence(t *testing.T) {
	re := regexp.MustCompile(`(?i)\b((?:ssl)?password)\s*=\s*`)
	rng := rand.New(rand.NewPCG(656, 1014))
	tokens := []string{
		"host=db", "user=u", "password=", "PASSWORD = ", "SslPassword\t=\n",
		"xpassword=1", "my_sslpassword=2", "password", "sslpassword", " ", "\t", "=", "'sec'", `"sec"`, "secret",
		// A Unicode letter that folds to an ASCII one changes the keyword's byte
		// length; the scanner must fall back to the regex on such input.
		"paſſword=", "sslpaſſword = ", "paſſword='sec'",
	}
	for range 5000 {
		var sb strings.Builder
		for range 1 + rng.IntN(6) {
			sb.WriteString(tokens[rng.IntN(len(tokens))])
		}
		s := sb.String()
		loc := re.FindStringSubmatchIndex(s)
		start, keyEnd, valStart, ok := findLibpqPassword(s)
		if loc == nil {
			if ok {
				t.Fatalf("scanner matched %q at (%d,%d,%d) but regex did not", s, start, keyEnd, valStart)
			}
			continue
		}
		if !ok || start != loc[0] || keyEnd != loc[3] || valStart != loc[1] {
			t.Fatalf("mismatch on %q: scanner=(%d,%d,%d,%v) regex=(%d,%d,%d)",
				s, start, keyEnd, valStart, ok, loc[0], loc[3], loc[1])
		}
	}
}

// Property 2: Historical bugs #656, #1014, #1019:
// High-entropy secrets with arbitrary delimiter chars (#, /, ?, @, %, ;, ', ", \, space)
// MUST NEVER appear in Redact(dsn), and Redact MUST be idempotent.
func TestPropertyRedactNonLeakageAndIdempotence(t *testing.T) {
	rng := rand.New(rand.NewPCG(1014, 1019))
	delims := []string{"#", "/", "?", "@", "%", "%ZZ", ";", "'", `"`, `\`, " ", "=", ":"}
	secretParams := []string{
		"password", "sslpassword", "token", "access_token", "access-token",
		"auth_token", "auth-token", "refresh_token", "id_token",
		"api_key", "api-key", "apikey", "secret", "client_secret", "client-secret",
	}
	randCase := func(s string) string {
		b := []byte(s)
		for i := range b {
			if b[i] >= 'a' && b[i] <= 'z' && rng.IntN(2) == 1 {
				b[i] -= 'a' - 'A'
			}
		}
		return string(b)
	}

	for i := range 1000 {
		// Secret marker split around a hostile delimiter.
		tag := fmt.Sprintf("SEC%06d", i)
		d := delims[rng.IntN(len(delims))]
		pw := "p" + d + tag
		scheme := "postgres"
		if rng.IntN(2) == 1 {
			scheme = "postgresql"
		}
		if rng.IntN(4) == 0 {
			scheme = strings.ToUpper(scheme)
		}

		// 1) Userinfo password (including split passwords with #, /, ?, @, %ZZ).
		u1 := fmt.Sprintf("%s://artex:%s@db.example:5432/app?sslmode=require", scheme, pw)
		out1 := Redact(u1)
		if strings.Contains(out1, tag) {
			t.Fatalf("userinfo secret leaked: in=%q out=%q", u1, out1)
		}
		if out1b := Redact(out1); out1b != out1 {
			t.Fatalf("Redact not idempotent on %q: once=%q twice=%q", u1, out1, out1b)
		}

		// 2) Secret query parameter (any case, optional malformed sibling).
		pk := randCase(secretParams[rng.IntN(len(secretParams))])
		u2 := fmt.Sprintf("%s://artex@db.example:5432/app?sslmode=disable&%s=%s", scheme, pk, tag)
		out2 := Redact(u2)
		if strings.Contains(out2, tag) {
			t.Fatalf("query secret leaked: in=%q out=%q", u2, out2)
		}
		if out2b := Redact(out2); out2b != out2 {
			t.Fatalf("Redact not idempotent on %q: once=%q twice=%q", u2, out2, out2b)
		}

		// 3) libpq keyword=value password / sslpassword (bare, single-quoted, double-quoted).
		kw := randCase("password")
		if rng.IntN(2) == 1 {
			kw = randCase("sslpassword")
		}
		var u3 string
		switch rng.IntN(3) {
		case 0:
			u3 = fmt.Sprintf("host=db.example %s=%s dbname=app", kw, tag)
		case 1:
			u3 = fmt.Sprintf("host=db.example %s='a\\' %s' dbname=app", kw, tag)
		default:
			u3 = fmt.Sprintf(`host=db.example %s="unterminated %s`, kw, tag)
		}
		out3 := Redact(u3)
		if strings.Contains(out3, tag) {
			t.Fatalf("libpq secret leaked: in=%q out=%q", u3, out3)
		}
		if out3b := Redact(out3); out3b != out3 {
			t.Fatalf("Redact not idempotent on %q: once=%q twice=%q", u3, out3, out3b)
		}
	}
}
