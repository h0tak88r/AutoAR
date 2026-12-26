package intercept

import (
	"regexp"
	"strings"
)

// mutatingOneLinerRe matches the language one-liners whose HTTP client is
// neither curl, wget nor HTTPie, and which therefore never reach the per-client
// method and body flags: PHP's curl extension, Ruby's Net::HTTP and Perl's
// HTTP::Request. A mutating request sent from one of them must take the per-host
// mutation lease like any other mutation; without this pattern the command was
// classified read-only and could run beside another intent's mutation of the
// same stateful host.
//
// The pattern stays on the forms that can only be a mutation:
//   - CURLOPT_POST, CURLOPT_PUT and CURLOPT_UPLOAD switch a method on, so they
//     count only with a true value: curl_setopt($c, CURLOPT_POST, false) leaves
//     the request a GET. CURLOPT_POSTFIELDS always sets a body, so it counts
//     whatever the value (a null is the only false case, and taking the lease
//     for it is the safe direction);
//   - CURLOPT_CUSTOMREQUEST is the generic method override, so it counts only
//     when it carries a mutating method (a php -r that sets GET stays a read);
//   - Net::HTTP::Post/Put/Patch/Delete are the mutating request classes;
//   - HTTP::Request->new(POST => …) and its PUT/PATCH/DELETE counterparts build
//     a mutating request, while the GET form does not.
var mutatingOneLinerRe = regexp.MustCompile(`(?i)(?:CURLOPT_POSTFIELDS\s*(?:,|=>)|CURLOPT_(?:POST|PUT|UPLOAD)\s*(?:,|=>)\s*(?:1|true)\b|CURLOPT_CUSTOMREQUEST\s*(?:,|=>)\s*["']?(?:POST|PUT|PATCH|DELETE)\b|Net::HTTP::(?:Post|Put|Patch|Delete)\b|HTTP::Request->new\s*\(\s*["']?(?:POST|PUT|PATCH|DELETE)\b)`)

// oneLinerNamesMutatingCall reports whether text names a mutating client call
// in code rather than printing the name as text. A one-liner that only echoes
// documentation is a read: php -r 'echo "CURLOPT_POSTFIELDS, the body flag"'
// names the option inside a printed string, while a real call passes it to
// curl_setopt. String quoting is not scanned, because a payload may carry an
// apostrophe in one literal and a real call after it, and Ruby's #{...}
// interpolation is code that sits inside double quotes.
func oneLinerNamesMutatingCall(text string) bool {
	for _, loc := range mutatingOneLinerRe.FindAllStringIndex(text, -1) {
		if oneLinerMatchIsPrinted(text, loc) {
			continue
		}
		if oneLinerMatchIsCode(text, loc) {
			return true
		}
	}
	return false
}

// oneLinerMatchIsPrinted reports whether the match sits inside a literal that a
// print-style keyword opened at the start of the statement, which is
// documentation text and not a call. The keyword must begin the statement: a
// URL or identifier that merely contains "echo" or "warn" is not a print, and
// PHP statements end on ';' or a brace, not on a newline. Ruby interpolation is
// the exception: a name inside #{...} is code, so an open interpolation makes
// the match a call again.
func oneLinerMatchIsPrinted(text string, loc []int) bool {
	stmt := text[:loc[0]]
	if i := strings.LastIndexAny(stmt, ";{}"); i >= 0 {
		stmt = stmt[i+1:]
	}
	trimmed := strings.TrimLeft(stmt, " \t\r\n")
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "<?php") {
		trimmed = strings.TrimLeft(trimmed[5:], " \t\r\n")
		lower = strings.ToLower(trimmed)
	}
	keyword := ""
	for _, cand := range []string{"printf", "print", "echo", "puts", "say", "warn"} {
		if strings.HasPrefix(lower, cand) {
			keyword = cand
			break
		}
	}
	if keyword == "" {
		return false
	}
	// A whole word: "printer" and "echoes" are identifiers, not the keyword.
	if rest := lower[len(keyword):]; rest != "" && isIdentifierByte(rest[0]) {
		return false
	}
	rest := trimmed[len(keyword):]
	quoted := false
	for _, q := range []string{"\"", "'", "`"} {
		if strings.Count(rest, q)%2 == 1 {
			quoted = true
			break
		}
	}
	if !quoted || !endsInsideLiteral(rest) {
		return false
	}
	return strings.Count(rest, "#{") <= strings.Count(rest, "}")
}

// endsInsideLiteral reports whether a string literal is still open at the end of
// s. A backslash inside a literal escapes the next byte, and a quote of another
// kind is text there, so "a\"b" and 'a"b' are both closed. It does not know
// regexes, heredocs or q(...), whose quotes can leave it open by mistake. The
// caller therefore also counts the quotes, and takes the lease when either check
// finds the literal closed.
func endsInsideLiteral(s string) bool {
	var open byte
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch {
		case open == 0 && (b == '"' || b == '\'' || b == '`'):
			open = b
		case open != 0 && b == '\\':
			i++
		case b == open:
			open = 0
		}
	}
	return open != 0
}

// isIdentifierByte reports whether b can be part of an identifier, so a keyword
// followed by one is a longer name rather than the keyword.
func isIdentifierByte(b byte) bool {
	return b == '_' || b == '$' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// oneLinerMatchIsCode reports whether one match of mutatingOneLinerRe is the
// call shape and not a name in a sentence.
func oneLinerMatchIsCode(text string, loc []int) bool {
	match := strings.ToLower(text[loc[0]:loc[1]])
	switch {
	case strings.HasPrefix(match, "curlopt_"):
		// A curl option is code when the statement hands it to curl_setopt.
		stmt := text[:loc[0]]
		if i := strings.LastIndexAny(stmt, ";{}"); i >= 0 {
			stmt = stmt[i+1:]
		}
		return strings.Contains(strings.ToLower(stmt), "curl_setopt")
	case strings.HasPrefix(match, "net::http::"):
		// Net::HTTP::Post is a request class when a method is called on it;
		// a sentence or a puts line names it without one.
		rest := strings.TrimLeft(text[loc[1]:], " \t\r\n")
		return strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "::")
	default:
		// HTTP::Request->new(POST => ...) already carries the call shape.
		return true
	}
}
