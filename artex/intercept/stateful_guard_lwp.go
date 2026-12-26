package intercept

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// mutatingPerlLWP reports whether the command is a mutating request from
// libwww-perl's command-line clients, which the per-client curl/wget/HTTPie
// flags never covered:
//   - the POST, PUT and DELETE programs send that method by definition, with the
//     arguments as the body;
//   - lwp-request takes the method from -m/--method.
//
// The method is read the way Getopt::Long reads it, from the arguments and not
// from the command text: bundling is on, so -um POST and -umPOST set the method,
// other value-taking short options (-b -t -i -c -C -H -p -o) consume their value
// instead of letting it be scanned as an option, -- ends the options, and the
// last -m wins because the client keeps one scalar. An attached method value
// that needs runtime expansion (-m"$M") is an unknown method and fails closed,
// read from the literal prefix of the non-literal word. A header value that merely
// contains "-m POST" (lwp-request -H 'X-Note: -m POST' …) therefore does not
// make a GET look mutating, and an explicit read method on the named programs is
// honoured: POST -m GET is a read.
//
// prog is already lower-cased and reduced to the program name.
func mutatingPerlLWP(prog string, rest []callWord) bool {
	switch prog {
	case "post", "put", "delete":
		if method, ok := lwpMethodOption(rest); ok {
			return lwpMethodMutating(method)
		}
		return true
	case "lwp-request":
		method, ok := lwpMethodOption(rest)
		return ok && lwpMethodMutating(method)
	}
	return false
}

// lwpValueShorts are lwp-request's short options that take a value.
const lwpValueShorts = "btichHCpo"

// lwpValueLongs are lwp-request's long options that take a value.
var lwpValueLongs = map[string]bool{
	"header": true, "user": true, "proxy": true, "accept": true,
	"content-type": true, "output": true, "request-timeout": true, "base": true,
}

// lwpMethodOption reads the method option of libwww-perl's clients, which spell
// it -m/--method rather than curl's -X, and returns the last one given.
func lwpMethodOption(rest []callWord) (string, bool) {
	method, found := "", false
	for i := 0; i < len(rest); i++ {
		w := rest[i]
		if !w.Literal {
			// An attached value that needs runtime expansion (-m"$M",
			// -um"$M", --method="$M") hides in a non-literal word, but its
			// literal prefix still shows the method option was given. Record
			// it as found with an unknown method so it fails closed, exactly
			// like the space-separated non-literal value below. A later
			// literal -m still wins, because the client keeps one scalar.
			if lwpAttachedUnknownMethod(w) {
				method, found = "", true
			}
			continue
		}
		v := w.Value
		if v == "--" {
			break
		}
		if strings.HasPrefix(v, "--") {
			name, val, hasVal := strings.Cut(v[2:], "=")
			switch {
			case (name == "method" || name == "m") && hasVal:
				method, found = val, true
			case name == "method" || name == "m":
				if i+1 < len(rest) {
					// A non-literal value is an unknown method: record it as
					// found with an empty value so it fails closed.
					method, found = "", true
					if rest[i+1].Literal {
						method = rest[i+1].Value
					}
					i++
				}
			case !hasVal && lwpValueLongs[name]:
				i++
			case !hasVal && len(name) == 1 && strings.IndexByte(lwpValueShorts, name[0]) >= 0:
				// A double-dash spelling of a value-taking short option (--C
				// charset) consumes the next word, so an -m there is its value
				// and not the method. If that value is not a literal word the
				// method stays unknown, which fails closed.
				// The value is unrelated to the method, so a method already
				// selected stays selected.
				if i+1 < len(rest) {
					i++
				}
			}
			continue
		}
		if !strings.HasPrefix(v, "-") || len(v) < 2 {
			continue
		}
		// A bundle of short options: scan the characters, because -um POST sets
		// the method while -H takes the next word as its value.
		for j := 1; j < len(v); j++ {
			c := v[j]
			if c == 'm' {
				if j+1 < len(v) {
					method, found = v[j+1:], true
				} else if i+1 < len(rest) {
					method, found = "", true
					if rest[i+1].Literal {
						method = rest[i+1].Value
					}
					i++
				}
				break
			}
			if strings.IndexByte(lwpValueShorts, c) >= 0 {
				if j+1 == len(v) {
					i++ // the value is the next word
				}
				break
			}
		}
	}
	return method, found
}

// lwpAttachedUnknownMethod reports whether a non-literal word's literal
// prefix already reaches the method option with an attached value the shell
// will expand: -m or a bundle containing m before any value-taking short
// option (-m"$M", -um"$M"), or the long --method= / --m= spelling. An m
// behind a value-taking short option does not count, because that option
// consumes the rest of the token as its value (-tm"$M" is a timeout, and the
// real client rejects it as one).
func lwpAttachedUnknownMethod(w callWord) bool {
	prefix := literalWordPrefix(w)
	if strings.HasPrefix(prefix, "--") {
		name, _, hasVal := strings.Cut(prefix[2:], "=")
		return hasVal && (name == "method" || name == "m")
	}
	if len(prefix) < 2 || prefix[0] != '-' {
		return false
	}
	for j := 1; j < len(prefix); j++ {
		if prefix[j] == 'm' {
			return true
		}
		if strings.IndexByte(lwpValueShorts, prefix[j]) >= 0 {
			return false
		}
	}
	return false
}

// literalWordPrefix returns the fixed text at the start of a word, up to the
// first part the shell expands at run time. callWordOf drops the value of a
// non-literal word entirely, so the prefix is rebuilt from the parsed word:
// bare and quoted literal parts contribute their unquoted text, and the
// first expansion (or a glob or brace character, which the shell also
// expands) ends the prefix.
func literalWordPrefix(w callWord) string {
	if w.word == nil {
		return ""
	}
	var sb strings.Builder
	for _, part := range w.word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if !writeBareLitPrefix(&sb, p.Value) {
				return sb.String()
			}
		case *syntax.SglQuoted:
			if p.Dollar {
				sb.WriteString(unescapeANSIC(p.Value))
			} else {
				sb.WriteString(p.Value)
			}
		case *syntax.DblQuoted:
			if p.Dollar {
				return sb.String()
			}
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					return sb.String()
				}
				sb.WriteString(unescapeDblQuotedLit(lit.Value))
			}
		default:
			return sb.String()
		}
	}
	return sb.String()
}

// writeBareLitPrefix appends the unescaped form of a bare literal, stopping
// at the first character the shell would expand (glob or brace). It reports
// whether the whole literal was fixed text.
func writeBareLitPrefix(sb *strings.Builder, s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			if i+1 >= len(s) {
				return false
			}
			i++
			if s[i] != '\n' {
				sb.WriteByte(s[i])
			}
			continue
		}
		switch c {
		case '*', '?', '[', ']', '{', '}':
			return false
		}
		sb.WriteByte(c)
	}
	return true
}

// lwpMethodMutating decides one explicit method. An empty value means the option
// was given but its value needs runtime expansion (lwp-request -m "$M"), so the
// method is unknown: that fails closed as a mutation rather than passing as a
// read, because the client will send whatever the variable holds.
func lwpMethodMutating(method string) bool {
	m := strings.TrimSpace(method)
	if m == "" {
		return true
	}
	for _, r := range m {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			// Not a literal method token: the shell or Perl expands it before
			// the client sends it, so the method is unknown and fails closed.
			return true
		}
	}
	return isMutatingHTTPMethod(m)
}
