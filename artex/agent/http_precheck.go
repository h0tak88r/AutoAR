package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// A model can send an HTTP call before it has all of its values: the URL has no
// scheme, the host is still <TARGET>, the Authorization header says {{TOKEN}}. The
// first two cannot work, and the third brings back a refusal that looks like a
// finding about the target.
//
// httpPrecheckHooks refuses such a call before any other hook sees it, so it costs
// no approval, no lease and no request. The same characters are the test input of
// many probes ({{7*7}}, ${...}, <svg>), so what looks like a placeholder is
// refused only where it cannot be a payload: anywhere in the host, but in the path,
// the query and a credential header only as a known name between delimiters. Bodies,
// raw_wire and other headers are not read, and an input the check does not
// understand is left to the tool.

const (
	httpNotSent  = "this HTTP call was not run and nothing was sent. "
	rawTestInput = "If this exact text is your test input, send it in raw_wire of RawHTTP."

	precheckMaxURL  = 16 << 10 // bytes of a path and query that are searched
	precheckMaxHost = 512
	precheckMaxName = 64 // longest placeholder, without its delimiters
)

// httpPrecheckHooks runs outside of the cut-call check, which knows better what is
// wrong with a call that lost its arguments.
type httpPrecheckHooks struct{ cutCallHooks }

func (h httpPrecheckHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if problem := httpCallProblem(name, input); problem != "" && cutCallOf(input) == nil {
		msg := httpNotSent + problem
		hookRefusalTrackerFromContext(ctx).record(name, hookRefusalPrefix+" "+msg)
		return true, msg, nil
	}
	return h.cutCallHooks.PreToolUse(ctx, name, input)
}

// httpCallPart is one request of a call. field is the path of its input object,
// with the dot that follows it.
type httpCallPart struct {
	field string
	req   *rawHTTPInput
	// The request travels on the connection of another one: its URL may be relative
	// and names no host to connect to.
	carried bool
}

// httpCallProblem says what is missing in a call of an HTTP tool, or "". The text
// is the same for the same mistake and never holds a value of the input.
func httpCallProblem(name string, input []byte) string {
	if inner, params, ok := intercept.UnwrapExtraTool(name, input); ok {
		name, input = inner, params
	}
	var parts []httpCallPart
	switch name {
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(input, &in) != nil {
			return ""
		}
		parts = []httpCallPart{{req: &rawHTTPInput{URL: in.URL}}}
	case "RawHTTP":
		parts = rawHTTPCallParts(input)
	case "RaceHTTP":
		parts = raceHTTPCallParts(input)
	}
	for _, p := range parts {
		if p.req == nil {
			continue // the tool says which request is missing
		}
		if problem := p.problem(); problem != "" {
			return problem
		}
	}
	return ""
}

// rawHTTPCallParts returns the requests of the mode RawHTTP will run. Models fill
// the other modes with empty objects, which are not judged. The tool refuses two
// modes at once, and says so itself.
func rawHTTPCallParts(input []byte) []httpCallPart {
	var in rawHTTPInput
	if json.Unmarshal(input, &in) != nil {
		return nil
	}
	var modes [][]httpCallPart
	if dp := in.DesyncProbe; !dp.isPlaceholder() {
		modes = append(modes, []httpCallPart{
			{field: "desync_probe.carrier.", req: dp.Carrier},
			{field: "desync_probe.smuggled.", req: dp.Smuggled, carried: true},
			{field: "desync_probe.follower.", req: dp.Follower, carried: true},
		})
	}
	if wd := in.WAFDifferential; !wd.isPlaceholder() {
		modes = append(modes, []httpCallPart{
			{field: "waf_differential.benign_baseline.", req: wd.BenignBaseline},
			{field: "waf_differential.blocked_probe.", req: wd.BlockedProbe},
		})
	}
	if rawHTTPRequestsActive(in.Requests) {
		modes = append(modes, listedHTTPParts(in.Requests))
	}
	if in.hasTopLevelRequestFields() || len(modes) == 0 {
		modes = append(modes, []httpCallPart{{req: &in}})
	}
	if len(modes) != 1 {
		return nil
	}
	return modes[0]
}

func raceHTTPCallParts(input []byte) []httpCallPart {
	var in raceHTTPInput
	if json.Unmarshal(input, &in) != nil || (len(in.Requests) > 0 && in.Single != nil) {
		return nil
	}
	return append(listedHTTPParts(in.Requests),
		httpCallPart{field: "single.", req: in.Single},
		httpCallPart{field: "between_rounds.", req: in.BetweenRounds})
}

func listedHTTPParts(reqs []rawHTTPInput) []httpCallPart {
	parts := make([]httpCallPart, 0, len(reqs)+2)
	for i := range reqs {
		parts = append(parts, httpCallPart{field: fmt.Sprintf("requests[%d].", i), req: &reqs[i]})
	}
	return parts
}

func (p httpCallPart) problem() string {
	target := strings.TrimSpace(p.req.URL)
	if !p.carried {
		var problem string
		if problem, target = httpHostProblem(p.field+"url", target); problem != "" {
			return problem
		}
	}
	if len(p.req.RawWire) > 0 {
		return "" // the raw bytes replace the path and the headers
	}
	target, _, _ = strings.Cut(target, "#")
	if unfilledTarget(target) {
		return p.field + "url still holds an unfilled placeholder. Put the real value there. " + rawTestInput
	}
	for _, h := range p.req.Headers {
		if !unfilledCredential(h.Name, h.Value) {
			continue
		}
		// The names are matched widely: AuthMatrix takes the same headers for credentials.
		if credential, _ := traffic.SplitAccessHeaders([]traffic.HARHeader{{Name: h.Name, Value: h.Value}}); len(credential) == 0 {
			continue
		}
		header := "a credential header"
		if name := strings.TrimSpace(h.Name); authMatrixHeaderRe.MatchString(name) {
			header = "the header " + name
		}
		return header + " in " + p.field + "headers holds a placeholder or a redaction marker instead of a credential. " +
			"Put the real value there, from the credentials of this task (list_task_credentials) or from a login you made, " +
			"or leave the header out when you want an anonymous request. " + rawTestInput
	}
	return ""
}

// httpHostProblem checks the part of a URL that names the server, and returns what
// follows it. The tools connect only to URLs that begin with http:// or https://
// and have a host.
func httpHostProblem(field, rawURL string) (problem, rest string) {
	if rawURL == "" {
		return field + " is empty. Give the absolute URL of the target, with http:// or https:// and the host.", ""
	}
	scheme, rest, _ := strings.Cut(rawURL, "://")
	if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
		return field + " does not begin with http:// or https://. Give the absolute URL of the target, with the scheme and the host.", ""
	}
	host := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host = rest[:i]
	}
	rest = rest[len(host):]
	host = host[strings.LastIndex(host, "@")+1:] // user info is the tool's to refuse
	if host == "" || host[0] == ':' {
		return field + " has no host. Give the absolute URL of the target, with the scheme and the host.", ""
	}
	if unfilledHost(host) {
		return field + " has an unfilled placeholder in place of its host or port. Put the real host of the target there.", ""
	}
	return "", rest
}

// placeholderHostRe finds the forms whose characters a host can hold: $TARGET and
// %TARGET%.
var placeholderHostRe = regexp.MustCompile(`(?i)[$%](?:target(?:[_-](?:url|host|ip))?|host(?:name)?|domain|(?:base[_-])?url|(?:your|insert|replace)[_-]\w+)(?:$|\W)`)

// unfilledHost reports whether host, which can carry a port, is not filled in. No
// host name has a bracket or a brace, except the brackets around an IP literal.
func unfilledHost(host string) bool {
	if strings.ContainsAny(host, "<>{}`") || strings.Contains(host, "$(") {
		return true
	}
	if strings.ContainsAny(host, "[]") {
		literal, _, _ := strings.Cut(strings.TrimPrefix(host, "["), "]")
		_, err := netip.ParseAddr(literal)
		return err != nil
	}
	return len(host) <= precheckMaxHost && placeholderHostRe.MatchString(host)
}

// delimiterEscapes decodes the characters that matter for a placeholder. The rest
// of a URL can hold escapes that are not valid, which are a test input too.
var delimiterEscapes = strings.NewReplacer("%3c", "<", "%3C", "<", "%3e", ">", "%3E", ">", "%7b", "{", "%7B", "{", "%7d", "}", "%7D", "}",
	"%24", "$", "%23", "#", "%25", "%", "%40", "@", "%2a", "*", "%2A", "*", "%2f", "/", "%2F", "/", "%20", " ")

// unfilledTarget reports whether a path and query hold a placeholder name between
// delimiters.
func unfilledTarget(target string) bool {
	target = target[:min(len(target), precheckMaxURL)]
	if !strings.ContainsAny(target, "<{%") {
		return false
	}
	// %TARGET% counts as it is written only. Escaped percent signs are the wildcards
	// of a LIKE, and in %20TARGET%20 the first one belongs to a space.
	if segments := strings.Split(target, "%"); len(segments) > 2 {
		for _, s := range segments[1 : len(segments)-1] {
			if s != "" && (s[0] < '0' || s[0] > '9') && !strings.ContainsAny(s, " +") && unfilledName("%", s) {
				return true
			}
		}
	}
	target = delimiterEscapes.Replace(target)
	for i := 0; i < len(target); i++ {
		open, end := "", "}"
		switch {
		case target[i] == '<':
			open, end = "<", ">"
		case strings.HasPrefix(target[i:], "{{"):
			open, end = "{{", "}}"
		case strings.HasPrefix(target[i:], "${"):
			open = "${"
		case target[i] == '{' && (i == 0 || !strings.ContainsRune("#%@*", rune(target[i-1]))): // else an expression, such as #{...}
			open = "{"
		default:
			continue
		}
		i += len(open) - 1
		rest := target[i+1:]
		name, _, ok := strings.Cut(rest[:min(len(rest), precheckMaxName+len(end))], end)
		if !ok || !unfilledName(open, name) {
			continue
		}
		if open == "<" && strings.Contains(rest, "</"+name+">") {
			continue // an XML element
		}
		return true
	}
	return false
}

// unfilledName reports whether name, found behind open in a path or query, is one
// that people write for a value to be filled in. A name that is a payload in some
// syntax does not count there: ${HOSTNAME} is a variable of every shell, <url> an
// XML element, {host} a parameter of a route template, '%HOST%' a LIKE pattern.
func unfilledName(open, name string) bool {
	words := placeholderWords(name)
	upper := name == strings.ToUpper(name)
	fill := fillInWords(words)
	switch strings.Join(words, "_") {
	case "target", "target_url", "target_host", "base_url":
		fill = true
	case "host", "hostname", "domain", "url":
		return upper && open != "${" && open != "%"
	}
	return fill && (upper || (open != "{" && open != "%"))
}

// placeholderWords splits a placeholder name into lower-case words, at separators,
// digits and the capitals of camelCase. It returns nil for text that is no name.
func placeholderWords(name string) []string {
	var b strings.Builder
	lower := false
	for _, c := range []byte(name) {
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			if lower {
				b.WriteByte(' ')
			}
			b.WriteByte(c - 'A' + 'a')
		case c >= '0' && c <= '9', strings.IndexByte("_- +", c) >= 0:
			b.WriteByte(' ')
		default:
			return nil
		}
		lower = c >= 'a' && c <= 'z'
	}
	return strings.Fields(b.String())
}

// fillInWords reports whether a name asks for a value: YOUR_ID, INSERT_HERE.
func fillInWords(words []string) bool {
	return len(words) > 1 && (words[0] == "your" || words[0] == "insert" || words[0] == "replace")
}

var (
	placeholderSecretWords = strings.Fields("token jwt session sessionid sid jsessionid phpsessid cookie key apikey password passwd " +
		"secret credential credentials creds bearer auth authorization accesstoken authtoken redacted")
	// Words that can stand next to a secret word and name nothing on their own.
	placeholderOtherWords = strings.Fields("your my the a b here insert replace with valid real actual full raw id value string base " +
		"access refresh api client csrf xsrf service app login oauth user admin victim attacker owner guest other new old low high privileged priv from for of paste put")

	placeholderDelimiters = [][2]string{{"{{", "}}"}, {"${", "}"}, {"<", ">"}, {"{", "}"}, {"[", "]"}, {"%", "%"}, {"$", ""}}
)

// unfilledCredential reports whether a header value is one placeholder, or what
// follows its scheme word, or the value of one of its cookies.
func unfilledCredential(name, value string) bool {
	if strings.EqualFold(strings.TrimSpace(name), "cookie") {
		for part := range strings.SplitSeq(value, ";") {
			if _, v, ok := strings.Cut(part, "="); ok {
				part = v
			}
			if credentialPlaceholder(part) {
				return true
			}
		}
		return false
	}
	value = strings.TrimSpace(value)
	_, credential, _ := strings.Cut(value, " ")
	return credentialPlaceholder(value) || credentialPlaceholder(credential)
}

func credentialPlaceholder(v string) bool {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if len(v) < 3 || len(v) > precheckMaxName {
		return false
	}
	if strings.Trim(v, "*") == "" {
		return true // a masked value
	}
	open, name := "", v
	for _, d := range placeholderDelimiters {
		if len(v) > len(d[0])+len(d[1]) && strings.HasPrefix(v, d[0]) && strings.HasSuffix(v, d[1]) {
			open, name = d[0], v[len(d[0]):len(v)-len(d[1])]
			break
		}
	}
	words := placeholderWords(name)
	secret := false
	for _, w := range words {
		if slices.Contains(placeholderSecretWords, w) {
			secret = true
		} else if !slices.Contains(placeholderOtherWords, w) {
			secret = false
			break
		}
	}
	switch open {
	case "":
		// In lower case it can be a guess at a key that was left at its example value.
		return secret && words[0] == "your" && name == strings.ToUpper(name)
	case "{{", "${", "$":
		// Objects that template engines define, so they are a probe.
		if name = strings.TrimSpace(name); name == "session" || name == "cookie" {
			return false
		}
	}
	return secret || fillInWords(words)
}
