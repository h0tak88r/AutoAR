package chatbridge

import (
	"strings"
)

// maskURLUserinfo replaces the credential part of every URL in s with Redacted.
// A password can hold an unencoded '/', '?', '#' or '@', the way a pasted DSN
// does, so the credential cannot be told from a host:port and a path by syntax
// alone. The rules pick the reading that cannot leak a password, and leave a URL
// with no credential alone:
//
//   - A '[' starts an IPv6 authority, which ends at ']': only an '@' inside it
//     is a credential. A bracket group with no ':' is not an address (the
//     explicit-secret pass leaves "[redacted]" in a userinfo), and one holding
//     an '@' is not an address either, since an address cannot contain one, so
//     both are read as a credential.
//   - With no '/', '?' or '#' before the first '@', that run is the credential.
//   - Otherwise a ':' in the authority (the part before the first '/', '?' or
//     '#') makes it a credential, unless the text after that ':' is a port
//     number, which is a host:port and not a password.
//   - The credential then ends at the last '@' whose preceding gap holds no
//     '/', '?' or '#': a delimiter before the next '@' means the credential
//     already ended and the rest is a path.
//
// Every token is scanned for further URLs, so a URL nested in a query is masked
// too, and the text after a URL is kept.
func maskURLUserinfo(s string) string {
	var b strings.Builder
	for len(s) > 0 {
		token, rest := s, ""
		if end := strings.IndexAny(s, " \t\r\n\v\f"); end >= 0 {
			token, rest = s[:end], s[end:]
		}
		b.WriteString(maskTokenCredentials(token))
		if rest == "" {
			return b.String()
		}
		b.WriteString(rest[:1])
		s = rest[1:]
	}
	return b.String()
}

// maskTokenCredentials masks the credential of every URL inside one
// whitespace-delimited token, keeping the rest of the token as it is.
func maskTokenCredentials(token string) string {
	var b strings.Builder
	for len(token) > 0 {
		loc := urlSchemeRe.FindStringIndex(token)
		if loc == nil {
			b.WriteString(token)
			return b.String()
		}
		b.WriteString(token[:loc[1]])
		body := token[loc[1]:]
		// The credential of this URL ends at the last '@' before the next
		// scheme: a nested URL carries its own credential and its own host.
		// Bounding the search by the next scheme also keeps the scan linear.
		limit := len(body)
		if len(body) > 1 {
			if next := urlSchemeRe.FindStringIndex(body[1:]); next != nil {
				limit = 1 + next[0]
			}
		}
		end := strings.LastIndexByte(body[:limit], '@')
		userinfo, ok := "", false
		if end >= 0 {
			userinfo, ok = urlCredentialAt(body, end, limit)
		}
		if !ok {
			token = body
			continue
		}
		b.WriteString(Redacted + "@")
		token = userinfo
	}
	return b.String()
}

// urlCredential returns what follows the credential of a URL token and whether
// there was one (see maskURLUserinfo).
func urlCredential(token string) (string, bool) {
	return urlCredentialAt(token, lastCredentialAt(token), len(token))
}

// urlCredentialAt is urlCredential with the credential-end offset already known,
// and with the scan bounded by limit: the '@' it was found at ends this URL's
// credential and the next scheme starts the next one. Bounding the bracket
// search by the same limit keeps a token that never closes its bracket linear.
func urlCredentialAt(token string, end, limit int) (string, bool) {
	if limit <= 0 || limit > len(token) {
		limit = len(token)
	}
	if strings.HasPrefix(token, "[") {
		if close := strings.IndexByte(token[:limit], ']'); close > 0 {
			inner := token[:close]
			// An address has a ':' and no '@', and the authority ends there: a
			// port, a path or the end of the token follows. An '@' anywhere
			// after the bracket makes it a credential, not an address, however
			// much text stands between the bracket and the '@'
			// ("[u:pw]extra@host", "[u:pw]:secret@host").
			address := strings.IndexByte(inner, ':') > 0 && strings.IndexByte(inner, '@') < 0
			if address {
				// The authority ends at the bracket; only what follows before a
				// path, query or fragment can still be a credential, so an '@'
				// in the path ("[::1]/a@b") does not turn an address into one.
				after := token[close+1 : limit]
				if cut := strings.IndexAny(after, "/?#"); cut >= 0 {
					after = after[:cut]
				}
				if strings.IndexByte(after, '@') < 0 {
					return "", false
				}
			}
		}
	}
	first := strings.IndexByte(token, '@')
	if first < 0 {
		return "", false
	}
	pre := token[:first]
	if !strings.ContainsAny(pre, "/?#") {
		// "user:pass@host", "token@host", or a password that itself holds '@'.
		return token[end+1:], true
	}
	authority, delimiter := pre, byte(0)
	if cut := strings.IndexAny(pre, "/?#"); cut >= 0 {
		authority, delimiter = pre[:cut], pre[cut]
	}
	colon := strings.IndexByte(authority, ':')
	// Digits after the ':' are a port only where a port can be: before a path,
	// or at the end. Before '#' or '?' they are the head of a password
	// ("user:1234#secret@host"), so the credential is masked.
	port := colon >= 0 && isPortNumber(authority[colon+1:]) && delimiter != '#' && delimiter != '?'
	if colon < 0 || port {
		return "", false
	}
	return token[end+1:], true
}

// lastCredentialAt returns the '@' that ends the credential: the last one in
// the token.
//
// The end cannot be found by looking for a host-like tail. "user:p@ss/word@host"
// (a password holding '/') and "user:pass@host/a@b" (a host, then a path holding
// '@') have the same shape, so any rule that stops at the first dotted or
// ported segment either leaks password text or drops a host and path. The mask
// therefore runs to the last '@': no password text survives it, and the cost is
// that a URL which carries a credential loses its host and path from the
// excerpt. A URL without a credential is not touched at all.
func lastCredentialAt(token string) int {
	return strings.LastIndexByte(token, '@')
}

// isPortNumber reports whether s is a port and nothing else: digits up to the
// end of the authority.
func isPortNumber(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
