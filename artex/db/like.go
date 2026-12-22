package db

import (
	"regexp"
	"strings"
)

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// likeContains returns the LIKE/ILIKE pattern for "contains q". Backslash, %
// and _ in q match themselves instead of acting as escape and wildcards.
func likeContains(q string) string {
	return "%" + likeEscaper.Replace(q) + "%"
}

var jsonEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// jsonKeyRe finds a quoted key and its separator, as in "outcome": .
var jsonKeyRe = regexp.MustCompile(`"[^"]*"\s*:`)

// likeContainsJSON returns the patterns for "contains q" on a jsonb column read
// as text, where a string value has its backslashes and quotes escaped. When q
// holds a key and its separator, as in "outcome": "blocked", its quotes belong
// to the JSON itself, so q gets a second pattern that escapes only its
// backslashes. Without a key, a quote in q is text: read as structure, x\" would
// also match a value that ends in x\.
func likeContainsJSON(q string) []string {
	patterns := []string{likeContains(jsonEscaper.Replace(q))}
	if jsonKeyRe.MatchString(q) {
		patterns = append(patterns, likeContains(strings.ReplaceAll(q, `\`, `\\`)))
	}
	return patterns
}
