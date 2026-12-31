// Package sourceintel provides deterministic, offline static extraction of web
// application source surfaces (routes, auth hints, and bounded secret-redacted
// dangerous sinks) for grey-box security assessments.
package sourceintel

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// SchemaVersion identifies the JSON document emitted and accepted by this package.
const SchemaVersion = "artex.source_surface.v1"

// AuthHint values classified on extracted routes.
const (
	AuthHintProtected = "protected"
	AuthHintPublic    = "public"
	AuthHintUnknown   = "unknown"
)

// Canonical sink kinds mapped to ARTEX risk areas.
const (
	SinkSQLi            = "sqli"
	SinkRCE             = "rce"
	SinkSSRF            = "ssrf"
	SinkPathTraversal   = "path_traversal"
	SinkDeserialization = "deserialization"
	SinkSSTI            = "ssti"
	SinkOpenRedirect    = "open_redirect"
	SinkXSS             = "xss"
	SinkHardcodedSecret = "hardcoded_secret"
	SinkMemorySafety    = "memory_safety" // unbounded copies, format strings, unsafe blocks
)

// Default safety caps for static extraction and parsing.
const (
	DefaultMaxFiles        = 2000
	DefaultMaxFileBytes    = 512 * 1024
	DefaultMaxRoutes       = 500
	DefaultMaxSinks        = 200
	DefaultMaxSnippetRunes = 160
	MaxSurfaceJSONBytes    = 8 << 20
)

// ExtractOptions bounds static directory extraction.
type ExtractOptions struct {
	RepoName        string
	RootHint        string
	MaxFiles        int
	MaxFileBytes    int64
	MaxRoutes       int
	MaxSinks        int
	MaxSnippetRunes int
	// Deadline ends the walk early when set, as MaxFiles does.
	Deadline time.Time
}

func (o ExtractOptions) withDefaults() ExtractOptions {
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxRoutes <= 0 {
		o.MaxRoutes = DefaultMaxRoutes
	}
	if o.MaxSinks <= 0 {
		o.MaxSinks = DefaultMaxSinks
	}
	if o.MaxSnippetRunes <= 0 {
		o.MaxSnippetRunes = DefaultMaxSnippetRunes
	}
	return o
}

// Surface is the versioned artex.source_surface.v1 document.
type Surface struct {
	Schema    string        `json:"schema"`
	RepoName  string        `json:"repo_name,omitempty"`
	RootHint  string        `json:"root_hint,omitempty"`
	Languages []string      `json:"languages,omitempty"`
	Routes    []SourceRoute `json:"routes,omitempty"`
	Sinks     []SourceSink  `json:"sinks,omitempty"`
	// Entrypoints is filled for the languages of moreLanguages only.
	Entrypoints []Entrypoint `json:"entrypoints,omitempty"`
	Stats       ExtractStats `json:"stats"`
	// Files is the first-party part of the files scanned. Not in the document.
	Files []SourceFile `json:"-"`
}

// SourceRoute is one statically discovered HTTP route handler.
type SourceRoute struct {
	Method    string   `json:"method"`
	Path      string   `json:"path"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Handler   string   `json:"handler,omitempty"`
	AuthHint  string   `json:"auth_hint"`
	Params    []string `json:"params,omitempty"`
	RiskHints []string `json:"risk_hints,omitempty"`
	seen      routeSeen
}

// routeSeen is what the extractor saw of a route beyond the document. Neither the
// JSON form nor SurfaceHash holds it.
type routeSeen struct {
	at    int              // line of the function that handles it, when its place tells
	whole bool             // declared on the application itself: nothing is mounted in front
	text  bool             // in a comment or a docstring
	args  map[string]input // arguments of its function that the request fills, besides the parameters of the path
}

// SourceSink is one statically discovered dangerous sink with bounded,
// secret-redacted context.
type SourceSink struct {
	Kind    string `json:"kind"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	// Function is the function the sink is in and Param the request parameter that
	// reaches it, when known. SurfaceHash leaves both out: a surface ingested before
	// they existed is still the same one.
	Function string `json:"function,omitempty"`
	Param    string `json:"param,omitempty"`
	seen     sinkSeen
}

// sinkSeen is the same for a sink.
type sinkSeen struct {
	at   int  // line of the declaration of Function
	text bool // in a comment or a docstring
	body bool // Param is read from the body of the request
}

// ExtractStats tracks bounded scan progress and truncation.
type ExtractStats struct {
	FilesScanned     int  `json:"files_scanned"`
	FilesSkipped     int  `json:"files_skipped"`
	SymlinksRejected int  `json:"symlinks_rejected,omitempty"`
	RoutesTruncated  bool `json:"routes_truncated,omitempty"`
	SinksTruncated   bool `json:"sinks_truncated,omitempty"`
	FilesTruncated   bool `json:"files_truncated,omitempty"`
	// EntrypointsTruncated: there were more than maxEntrypoints.
	EntrypointsTruncated bool `json:"entrypoints_truncated,omitempty"`
}

var (
	rePrivateKeyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reAWSAccessKey    = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHubToken     = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	reStripeKey       = regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reSlackToken      = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGoogleAPIKey    = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	reJWTToken        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAuthHeaderVal   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=:,\-]{8,}`)
	// The remaining schemes mean nothing outside an Authorization header: Token,
	// Digest, Negotiate and ApiKey are ordinary words in diagnostics ("token
	// validation failed"), so they are matched only behind the header name.
	// A SigV4 header keeps its credential inside the value rather than behind a
	// fixed prefix.
	reAuthHeaderScheme = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*:\s*)(Bearer|Basic)\s+[A-Za-z0-9._~+/=:,\-\[\]]{8,}`)
	// A structured Authorization value is a parameter list, not one token:
	// Digest carries the credential in named parameters (username, nonce,
	// response) and SigV4 in Credential and Signature. The single-token class
	// above stops at the first quote, so `Digest username="bob", nonce="...",
	// response="..."` kept the authentication response readable. The whole value
	// is redacted for those schemes, the way Proxy-Authorization already is.
	// A Token header is a parameter list too (`Token api_key="..."`), so it
	// belongs here rather than in the single-token pass: the scheme pass used to
	// consume `api_key=` and leave the quoted value behind, which produced two
	// markers for one credential.
	reAuthStructured = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*:\s*(?:Digest|Negotiate|AWS4-HMAC-SHA256|ApiKey|Mutual|Token)\s+)[^\r\n]+`)
	// Header values that are a credential by name, whatever their shape. The
	// colon is required, so prose that merely names the header is left alone.
	reSensitiveHeader = regexp.MustCompile(`(?i)\b((?:set-)?cookie|x-api-key|api-key|x-auth-token|x-amz-security-token|proxy-authorization)\s*:\s*([^\r\n]+)`)
	// A presigned URL carries its signature as a query parameter rather than a
	// header, so the named-header rule cannot see it and `signature` is no longer
	// a global key. Both carriers are covered here, header and query form.
	reAmzSignature = regexp.MustCompile(`(?i)\b(x-amz-signature["']?\s*[:=]\s*)("?)([A-Za-z0-9%._~+/=-]{8,})("?)`)
	// Vendor token shapes that are recognizable on their own, with no key and
	// no scheme in front of them: they arrive inside a URL, a log line or a
	// body, where an assignment rule never fires.
	reVendorToken      = regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9._-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dop_v1_[A-Za-z0-9]{64}|shpat_[A-Za-z0-9]{20,})`)
	reTelegramBotToken = regexp.MustCompile(`\d{8,10}:AA[A-Za-z0-9_-]{30,}\b`)
	// The user part may be empty: redis://:secret@host, mongodb://:secret@host
	// and amqp://:secret@host carry the credential with no user name, and the
	// pass used to require one character before the colon, so those leaked whole.
	reURLCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)([^/\s@]+)(@)`)
	// A signature authorizes a request on its own (Azure SAS sig=, the
	// signature= form, the Google signed-URL signature), and none of them is a
	// key the secret-assignment vocabulary recognizes. Bounded to a query or form
	// separator so ordinary prose that mentions a signature is untouched.
	reQuerySignature          = regexp.MustCompile(`(?i)([?&;](?:sig|signature|x-goog-signature|x-amz-signature)=)([^&\s"'<>]{6,})`)
	reAuthorizationHeaderName = regexp.MustCompile(`(?i)\b(?:proxy-)?authorization\s*:`)
	reSecretAssignPrefix      = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?|token)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*`)
	reSecretDetectKeyMatch    = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*`)
)

// scanQuotedLiteral scans a single-line quoted literal starting at start (which
// must point to `"`, `'`, or "`"). It matches the corresponding unescaped
// closing quote delimiter so embedded different quotes (such as an apostrophe
// inside a double-quoted password) or escaped quotes do not terminate early.
// If closed is false, closeIdx is the end of the line (or len(s)).
func scanQuotedLiteral(s string, start int) (quote byte, closeIdx int, closed bool) {
	quote = s[start]
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' {
			return quote, i, false
		}
		if c == '\\' && i+1 < len(s) && s[i+1] != '\r' && s[i+1] != '\n' {
			i++
			continue
		}
		if c == quote {
			return quote, i, true
		}
	}
	return quote, len(s), false
}

// redactSecretAssignments redacts quoted secret literal values following
// secret-like assignment keys, matching the corresponding unescaped closing
// delimiter. If a quoted literal is unclosed on the line (for example after
// prior truncation or across lines), the remainder of the line is redacted so
// raw credential suffixes never leak.
func redactSecretAssignments(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := reSecretAssignPrefix.FindStringIndex(s[pos:])
		if loc == nil {
			if b.Len() == 0 {
				return s
			}
			b.WriteString(s[pos:])
			break
		}
		valStart := pos + loc[1]
		if valStart >= len(s) {
			if b.Len() == 0 {
				return s
			}
			b.WriteString(s[pos:])
			break
		}
		c := s[valStart]
		if c != '"' && c != '\'' && c != '`' {
			b.WriteString(s[pos:valStart])
			pos = valStart
			continue
		}
		q, closeIdx, closed := scanQuotedLiteral(s, valStart)
		innerLen := closeIdx - (valStart + 1)
		if closed {
			if innerLen >= 4 {
				b.WriteString(s[pos:valStart])
				b.WriteByte(q)
				b.WriteString("[REDACTED]")
				b.WriteByte(q)
			} else {
				b.WriteString(s[pos : closeIdx+1])
			}
			pos = closeIdx + 1
			continue
		}
		// Unclosed quoted secret literal: fail closed to end of line.
		b.WriteString(s[pos:valStart])
		b.WriteByte(q)
		b.WriteString("[REDACTED]")
		pos = closeIdx
	}
	return b.String()
}

// findSecretAssignment locates a secret-like assignment with a matching
// single-line quoted literal value of at least minLen bytes.
func findSecretAssignment(line string, minLen int) (key, val string, ok bool) {
	pos := 0
	for pos < len(line) {
		loc := reSecretDetectKeyMatch.FindStringSubmatchIndex(line[pos:])
		if loc == nil {
			return "", "", false
		}
		keyStart, keyEnd := pos+loc[2], pos+loc[3]
		valStart := pos + loc[1]
		if valStart >= len(line) {
			return "", "", false
		}
		c := line[valStart]
		if c != '"' && c != '\'' && c != '`' {
			pos = valStart
			continue
		}
		_, closeIdx, closed := scanQuotedLiteral(line, valStart)
		if !closed {
			pos = closeIdx
			continue
		}
		inner := line[valStart+1 : closeIdx]
		if len(inner) >= minLen {
			return line[keyStart:keyEnd], inner, true
		}
		pos = closeIdx + 1
	}
	return "", "", false
}

// RedactSecrets replaces matched credentials, tokens, private key headers, and
// secret literal assignments with [REDACTED] so raw secrets never enter facts
// or prompts.
func RedactSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := rePrivateKeyBlock.ReplaceAllString(s, "[REDACTED]")
	out = reAWSAccessKey.ReplaceAllString(out, "[REDACTED]")
	out = reGitHubToken.ReplaceAllString(out, "[REDACTED]")
	out = reStripeKey.ReplaceAllString(out, "[REDACTED]")
	out = reSlackToken.ReplaceAllString(out, "[REDACTED]")
	out = reGoogleAPIKey.ReplaceAllString(out, "[REDACTED]")
	out = reJWTToken.ReplaceAllString(out, "[REDACTED]")
	out = reVendorToken.ReplaceAllString(out, "[REDACTED]")
	out = reTelegramBotToken.ReplaceAllString(out, "[REDACTED]")
	// The quoted-assignment pass runs before the header passes: a scheme
	// substitution would otherwise consume the key of `Authorization: Token
	// api_key="..."` (the value class stops at the quote) and the quoted value
	// would survive.
	out = redactSecretAssignments(out)
	out = reAuthStructured.ReplaceAllString(out, "$1[REDACTED]")
	out = reAuthHeaderScheme.ReplaceAllString(out, "$1$2 [REDACTED]")
	out = reAuthHeaderVal.ReplaceAllString(out, "$1 [REDACTED]")
	out = reSensitiveHeader.ReplaceAllString(out, "$1: [REDACTED]")
	out = reAmzSignature.ReplaceAllString(out, "$1$2[REDACTED]$4")
	out = reURLCreds.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reQuerySignature.ReplaceAllString(out, "${1}[REDACTED]")
	out = redactUnquotedAssignments(out)
	return out
}

// redactUnquotedAssignments redacts the value of a secret-like assignment that
// is not quoted: a query parameter, a form body, an env line, a SigV4
// Signature= field. redactSecretAssignments only knows quoted literals, so
// without this pass `?access_token=...` and `password=...` pass through whole.
//
// A value is only treated as a credential when it looks like one (six bytes or
// more, and carrying a digit or a symbol, or long enough that prose is
// unlikely). That bound is what keeps ordinary sentences that name a secret —
// "the password policy is documented" — from being rewritten.
func redactUnquotedAssignments(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	var authLines authLineCache
	pos := 0
	for pos < len(s) {
		loc := reSecretAssignPrefix.FindStringSubmatchIndex(s[pos:])
		if loc == nil {
			if b.Len() == 0 {
				return s
			}
			b.WriteString(s[pos:])
			break
		}
		// A key that merely starts with a credential word is an ordinary key:
		// `?tokenizer=cl100k_base` is not a credential, while `token`,
		// `access_token` and `my_auth_token` are.
		if key := s[pos+loc[2] : pos+loc[3]]; nonCredentialAssignKey(key) {
			b.WriteString(s[pos : pos+loc[1]])
			pos = pos + loc[1]
			continue
		}
		valStart := pos + loc[1]
		b.WriteString(s[pos:valStart])
		if valStart >= len(s) {
			pos = valStart
			break
		}
		switch s[valStart] {
		case '"', '\'', '`':
			// Quoted literals are redactSecretAssignments' job.
			pos = valStart
			continue
		}
		end := valStart
		// A comma belongs to the value in a query string or a form body, and
		// separates parameters in a structured Authorization list. Reading it as
		// a boundary everywhere cut `?password=abc,def1234567890` down to `abc`,
		// which is too short to look like a credential, so the password stayed.
		commaInValue := !inAuthorizationParameterList(s, valStart, &authLines)
		for end < len(s) && !isAssignValueStop(s[end], commaInValue) {
			end++
		}
		val := s[valStart:end]
		if credentialShaped(val) {
			b.WriteString("[REDACTED]")
		} else {
			b.WriteString(val)
		}
		pos = end
	}
	return b.String()
}

// ordinaryCredentialPrefixKeys are the ordinary keys that merely begin with a
// credential word: a tokenizer names a tokenizer, not a token. The list is short
// and explicit on purpose. Every other key that carries a credential word is
// redacted, so camelCase names (secretKey, tokenSecret) and numbered fields
// (password1) keep their value masked.
var ordinaryCredentialPrefixKeys = map[string]bool{
	"tokenizer": true, "tokenizers": true, "tokenize": true, "tokenizing": true,
}

// nonCredentialAssignKey reports an ordinary key from that list.
func nonCredentialAssignKey(key string) bool {
	return ordinaryCredentialPrefixKeys[strings.ToLower(key)]
}

// isAssignValueStop reports the bytes that end an unquoted assignment value. A
// comma ends one only when the value is not in a query or form carrier, where it
// is part of the value (see inAuthorizationParameterList).
func isAssignValueStop(c byte, commaInValue bool) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '&', ';', '"', '\'', '<', '>', ')', ']', '}', '[', '`':
		return true
	case ',':
		return !commaInValue
	}
	return false
}

// inAuthorizationParameterList reports whether the assignment at pos sits in the
// parameter list of a structured Authorization header on the same line, where a
// comma separates parameters. Everywhere else a comma is ordinary value text.
func isStructuredAuthScheme(value string) bool {
	i := 0
	for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
		i++
	}
	start := i
	for i < len(value) && value[i] != ' ' && value[i] != '\t' && value[i] != '\r' && value[i] != '\n' {
		i++
	}
	// Require whitespace right after the scheme (matching reAuthStructured) and
	// skip Lower allocation for schemes longer than aws4-hmac-sha256.
	if i == start || i-start > len("aws4-hmac-sha256") || i >= len(value) || (value[i] != ' ' && value[i] != '\t') {
		return false
	}
	switch strings.ToLower(value[start:i]) {
	case "digest", "negotiate", "aws4-hmac-sha256", "apikey", "mutual", "token":
		return true
	default:
		return false
	}
}

func inAuthorizationParameterList(s string, pos int, cache *authLineCache) bool {
	_, _, beforeDQ, beforeSQ, afterDQ, afterSQ, ok := cache.at(s, pos)
	if !ok || cache.paramStopped || !cache.schemeStructured {
		return false
	}
	// The header's own value is what counts. An earlier header on the line does
	// not make a later query parameter part of its parameter list: in
	// `curl -H "Authorization: Bearer x" "https://h/p?password=ab,cd1"` the
	// closing quote ends the header before the password starts. A header name
	// inside a quote (a curl -H argument, a JSON key) is followed by the closing
	// quote, so its value ends there; an unquoted list keeps its quotes balanced.
	if beforeDQ%2 == 1 || beforeSQ%2 == 1 {
		return afterDQ == 0 && afterSQ == 0
	}
	return afterDQ%2 == 0 && afterSQ%2 == 0
}

// authLineCache remembers, per line, the first Authorization header name on it
// and the quote counts up to the position being classified. Without it every
// assignment on a line rescanned the line prefix, which is quadratic for a line
// of thousands of `password=...&` pairs.
type authLineCache struct {
	line             int
	start            int
	nameEnd          int
	beforeDQ         int
	beforeSQ         int
	afterDQ          int
	afterSQ          int
	cursor           int
	paramStopped     bool // defense-in-depth guard stopping parameter context after query/shell delimiters
	schemeStructured bool
	hasLine          bool
	hasScan          bool
	lineStart        int
	scannedTo        int
}

// at reports where the line's Authorization name is and the quote parity before
// it and between it and pos, so the assignment at pos can be placed inside that
// header's value. The scan advances with pos, so the work is linear in the line.
func (c *authLineCache) at(s string, pos int) (start, nameEnd int, beforeDQ, beforeSQ, afterDQ, afterSQ int, ok bool) {
	// The line start advances with pos: searching backwards from pos on every
	// call is what kept the classifier quadratic after the per-line cache.
	if !c.hasScan {
		c.hasScan, c.lineStart, c.scannedTo = true, 0, 0
	}
	if pos > c.scannedTo {
		if i := strings.LastIndexByte(s[c.scannedTo:pos], '\n'); i >= 0 {
			c.lineStart = c.scannedTo + i + 1
			c.hasLine = false
		}
		c.scannedTo = pos
	}
	lineStart := c.lineStart
	if !c.hasLine || c.line != lineStart {
		c.line, c.hasLine = lineStart, true
		c.start, c.nameEnd = -1, -1
		lineEnd := len(s)
		if i := strings.IndexByte(s[lineStart:], '\n'); i >= 0 {
			lineEnd = lineStart + i
		}
		if loc := reAuthorizationHeaderName.FindStringIndex(s[lineStart:lineEnd]); loc != nil {
			c.start, c.nameEnd = lineStart+loc[0], lineStart+loc[1]
		}
		c.afterDQ, c.afterSQ = 0, 0
		c.beforeDQ, c.beforeSQ = 0, 0
		c.paramStopped = false
		c.schemeStructured = false
		c.cursor = lineStart
		if c.start >= 0 {
			c.beforeDQ, c.beforeSQ = strings.Count(s[lineStart:c.start], `"`), strings.Count(s[lineStart:c.start], "'")
			c.cursor = c.nameEnd
			c.schemeStructured = isStructuredAuthScheme(s[c.nameEnd:lineEnd])
		}
	}
	if pos > c.cursor {
		seg := s[c.cursor:pos]
		c.afterDQ += strings.Count(seg, `"`)
		c.afterSQ += strings.Count(seg, "'")
		if !c.paramStopped && strings.ContainsAny(seg, "?&;|<>`\r\n") {
			c.paramStopped = true
		}
		c.cursor = pos
	}
	if c.start < 0 || c.nameEnd > pos {
		return 0, 0, 0, 0, 0, 0, false
	}
	return c.start, c.nameEnd, c.beforeDQ, c.beforeSQ, c.afterDQ, c.afterSQ, true
}

// credentialShaped reports whether an unquoted value is a credential rather
// than a word that happens to follow a secret-like key.
func credentialShaped(val string) bool {
	if len(val) < 6 {
		return false
	}
	if len(val) >= 12 {
		return true
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c >= '0' && c <= '9' {
			return true
		}
		switch c {
		case '-', '_', '.', '+', '/', '=', ':', '!', '@', '$', '~', '^', '*', '?', '#', '%':
			return true
		}
	}
	return false
}

func normalizeSnippet(s string, maxRunes int) string {
	clean := RedactSecrets(s)
	var b strings.Builder
	b.Grow(len(clean))
	prevSpace := true
	for _, r := range clean {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	res := strings.TrimSpace(b.String())
	if maxRunes <= 0 || utf8.RuneCountInString(res) <= maxRunes {
		return res
	}
	runes := []rune(res)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

// BoundSnippet redacts secrets, strips control characters, collapses
// whitespace, and bounds the snippet to maxRunes runes.
func BoundSnippet(s string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = DefaultMaxSnippetRunes
	}
	return normalizeSnippet(s, maxRunes)
}

func sanitizeSinkSnippet(kind, raw string, maxRunes int) string {
	var snip string
	if maxRunes > 0 {
		snip = BoundSnippet(raw, maxRunes)
	} else {
		snip = normalizeSnippet(raw, 0)
	}
	if kind == SinkHardcodedSecret && snip != "" && !strings.Contains(snip, "[REDACTED]") {
		// Fail closed if the secret literal boundary could not be matched.
		return "[REDACTED]"
	}
	return snip
}

// ValidSinkKind reports whether kind is a recognized canonical sink kind.
func ValidSinkKind(kind string) bool {
	switch kind {
	case SinkSQLi, SinkRCE, SinkSSRF, SinkPathTraversal, SinkDeserialization,
		SinkSSTI, SinkOpenRedirect, SinkXSS, SinkHardcodedSecret, SinkMemorySafety:
		return true
	default:
		return false
	}
}

// NormalizeSinkKind canonicalizes a sink kind string.
func NormalizeSinkKind(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	switch k {
	case "sql_injection", "sqli":
		return SinkSQLi
	case "command_injection", "cmdi", "os_exec", "rce":
		return SinkRCE
	case "ssrf":
		return SinkSSRF
	case "lfi", "path_traversal", "directory_traversal":
		return SinkPathTraversal
	case "deserialization", "insecure_deserialization":
		return SinkDeserialization
	case "ssti", "template_injection":
		return SinkSSTI
	case "open_redirect", "redirect":
		return SinkOpenRedirect
	case "xss", "reflected_xss", "stored_xss", "dom_xss":
		return SinkXSS
	case "hardcoded_secret", "secret", "secrets", "credential":
		return SinkHardcodedSecret
	case "memory_safety", "memory_corruption", "buffer_overflow", "format_string":
		return SinkMemorySafety
	default:
		return k
	}
}

func normalizeAuthHint(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AuthHintProtected:
		return AuthHintProtected
	case AuthHintPublic:
		return AuthHintPublic
	default:
		return AuthHintUnknown
	}
}

func normalizeHTTPMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	switch m {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "ANY":
		return m
	case "ALL", "MATCH", "REQUEST", "":
		return "ANY"
	default:
		return "ANY"
	}
}

func normalizeRoutePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/"
	}
	// The ? of an optional parameter does not start a query string.
	p = reOptionalBraces.ReplaceAllString(p, "{$1}")
	// A match takes the slash that starts the next one, so /:a?/:b? needs two passes.
	for range 2 {
		p = reOptionalColon.ReplaceAllString(p, "$1$2")
	}
	// Strip query string or fragment if someone passed a route template with one.
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// Collapse duplicate slashes while preserving significant trailing slashes
	// (for example Go ServeMux subtree registrations like "/assets/").
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if p == "" {
		return "/"
	}
	return p
}

func normalizeRelFile(raw string) string {
	f := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	f = strings.TrimPrefix(f, "./")
	if f == "" {
		return ""
	}
	cleaned := path.Clean(f)
	if cleaned == "." || cleaned == "/" {
		return ""
	}
	return RedactSecrets(cleaned)
}

func dedupeSortedStrings(in []string, lower bool) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		v := strings.TrimSpace(s)
		if lower {
			v = strings.ToLower(v)
		}
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func sortedSetKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type routeKey struct {
	method, path, file string
	line               int
}

type routeAcc struct {
	key       routeKey
	handler   string
	authHint  string
	params    map[string]struct{}
	riskHints map[string]struct{}
	seen      routeSeen
}

func routeKeyLess(a, b routeKey) bool {
	if a.path != b.path {
		return a.path < b.path
	}
	if a.method != b.method {
		return a.method < b.method
	}
	if a.file != b.file {
		return a.file < b.file
	}
	return a.line < b.line
}

// routeMaxHeap orders routes with the lexicographically largest key at index 0
// so eviction removes the worst candidate in O(log K) time.
type routeMaxHeap []*routeAcc

func (h routeMaxHeap) Len() int           { return len(h) }
func (h routeMaxHeap) Less(i, j int) bool { return routeKeyLess(h[j].key, h[i].key) }
func (h routeMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *routeMaxHeap) Push(x any)        { *h = append(*h, x.(*routeAcc)) }
func (h *routeMaxHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

type boundedRouteCollector struct {
	maxItems  int // <0: unlimited, 0: suppress all, >0: bounded top-K
	byKey     map[routeKey]*routeAcc
	maxHeap   routeMaxHeap
	truncated bool
}

func newBoundedRouteCollector(maxItems int) *boundedRouteCollector {
	capHint := 0
	if maxItems > 0 {
		capHint = min(maxItems, 64)
	}
	return &boundedRouteCollector{
		maxItems: maxItems,
		byKey:    make(map[routeKey]*routeAcc, capHint),
	}
}

func mergeRouteField(dst *routeAcc, handler, authHint string, params, riskHints []string) {
	if handler != "" && (dst.handler == "" || handler < dst.handler) {
		dst.handler = handler
	}
	if authHint != AuthHintUnknown {
		if dst.authHint == AuthHintUnknown || authHint < dst.authHint {
			dst.authHint = authHint
		}
	}
	for _, p := range params {
		v := strings.TrimSpace(p)
		if v == "" {
			continue
		}
		if dst.params == nil {
			dst.params = make(map[string]struct{})
		}
		dst.params[v] = struct{}{}
	}
	for _, rh := range riskHints {
		v := strings.ToLower(strings.TrimSpace(rh))
		if v == "" {
			continue
		}
		if dst.riskHints == nil {
			dst.riskHints = make(map[string]struct{})
		}
		dst.riskHints[v] = struct{}{}
	}
}

func (c *boundedRouteCollector) add(r SourceRoute) {
	if c.maxItems == 0 {
		c.truncated = true
		return
	}
	line := r.Line
	if line < 0 {
		line = 0
	}
	k := routeKey{
		method: normalizeHTTPMethod(r.Method),
		path:   normalizeRoutePath(r.Path),
		file:   normalizeRelFile(r.File),
		line:   line,
	}
	handler := BoundSnippet(r.Handler, 80)
	authHint := normalizeAuthHint(r.AuthHint)

	if existing, ok := c.byKey[k]; ok {
		mergeRouteField(existing, handler, authHint, r.Params, r.RiskHints)
		return
	}

	if c.maxItems > 0 && len(c.maxHeap) >= c.maxItems {
		c.truncated = true
		worst := c.maxHeap[0]
		if !routeKeyLess(k, worst.key) {
			return
		}
		evicted := heap.Pop(&c.maxHeap).(*routeAcc)
		delete(c.byKey, evicted.key)
	}

	acc := &routeAcc{
		key:      k,
		authHint: AuthHintUnknown,
		seen:     r.seen,
	}
	mergeRouteField(acc, handler, authHint, r.Params, r.RiskHints)
	c.byKey[k] = acc
	if c.maxItems > 0 {
		heap.Push(&c.maxHeap, acc)
	}
}

func (c *boundedRouteCollector) finalize() ([]SourceRoute, bool) {
	if len(c.byKey) == 0 {
		return nil, c.truncated
	}
	out := make([]SourceRoute, 0, len(c.byKey))
	for _, acc := range c.byKey {
		out = append(out, SourceRoute{
			Method:    acc.key.method,
			Path:      acc.key.path,
			File:      acc.key.file,
			Line:      acc.key.line,
			Handler:   acc.handler,
			AuthHint:  acc.authHint,
			Params:    sortedSetKeys(acc.params),
			RiskHints: sortedSetKeys(acc.riskHints),
			seen:      acc.seen,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Handler < b.Handler
	})
	return out, c.truncated
}

type sinkKey struct {
	kind, file, symbol string
	line               int
}

type sinkAcc struct {
	key             sinkKey
	snippet         string
	function, param string
	seen            sinkSeen
}

// least returns the first of two strings in order, an empty one last, so that the
// result does not depend on which came first.
func least(a, b string) string {
	if a == "" || b != "" && b < a {
		return b
	}
	return a
}

// sinkKindLess orders the kinds by name, memory safety last: a program in C can have
// hundreds of these calls, and they take only the places that the others leave.
func sinkKindLess(a, b string) bool {
	if (a == SinkMemorySafety) != (b == SinkMemorySafety) {
		return b == SinkMemorySafety
	}
	return a < b
}

func sinkKeyLess(a, b sinkKey) bool {
	if a.kind != b.kind {
		return sinkKindLess(a.kind, b.kind)
	}
	if a.file != b.file {
		return a.file < b.file
	}
	if a.line != b.line {
		return a.line < b.line
	}
	return a.symbol < b.symbol
}

type sinkMaxHeap []*sinkAcc

func (h sinkMaxHeap) Len() int           { return len(h) }
func (h sinkMaxHeap) Less(i, j int) bool { return sinkKeyLess(h[j].key, h[i].key) }
func (h sinkMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *sinkMaxHeap) Push(x any)        { *h = append(*h, x.(*sinkAcc)) }
func (h *sinkMaxHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return item
}

const maxFunctionName = 80 // runes

type boundedSinkCollector struct {
	maxItems        int // <0: unlimited, 0: suppress all, >0: bounded top-K
	maxSnippetRunes int // 0: unlimited
	byKey           map[sinkKey]*sinkAcc
	maxHeap         sinkMaxHeap
	truncated       bool
}

func newBoundedSinkCollector(maxItems, maxSnippetRunes int) *boundedSinkCollector {
	capHint := 0
	if maxItems > 0 {
		capHint = min(maxItems, 64)
	}
	return &boundedSinkCollector{
		maxItems:        maxItems,
		maxSnippetRunes: maxSnippetRunes,
		byKey:           make(map[sinkKey]*sinkAcc, capHint),
	}
}

func (c *boundedSinkCollector) add(sk SourceSink) {
	kind := NormalizeSinkKind(sk.Kind)
	if !ValidSinkKind(kind) {
		return
	}
	if c.maxItems == 0 {
		c.truncated = true
		return
	}
	line := sk.Line
	if line < 0 {
		line = 0
	}
	k := sinkKey{
		kind:   kind,
		file:   normalizeRelFile(sk.File),
		symbol: BoundSnippet(sk.Symbol, 80),
		line:   line,
	}
	snip := sanitizeSinkSnippet(kind, sk.Snippet, c.maxSnippetRunes)
	function, param := BoundSnippet(sk.Function, maxFunctionName), RedactSecrets(sk.Param)
	if !reParamName.MatchString(param) {
		param = ""
	}

	if existing, ok := c.byKey[k]; ok {
		existing.snippet = least(existing.snippet, snip)
		if least(existing.function, function) != existing.function {
			existing.function, existing.seen.at = function, sk.seen.at
		}
		if least(existing.param, param) != existing.param {
			existing.param, existing.seen.body = param, sk.seen.body
		}
		return
	}

	if c.maxItems > 0 && len(c.maxHeap) >= c.maxItems {
		c.truncated = true
		worst := c.maxHeap[0]
		if !sinkKeyLess(k, worst.key) {
			return
		}
		evicted := heap.Pop(&c.maxHeap).(*sinkAcc)
		delete(c.byKey, evicted.key)
	}

	acc := &sinkAcc{
		key:      k,
		snippet:  snip,
		function: function,
		param:    param,
		seen:     sk.seen,
	}
	c.byKey[k] = acc
	if c.maxItems > 0 {
		heap.Push(&c.maxHeap, acc)
	}
}

func (c *boundedSinkCollector) finalize() ([]SourceSink, bool) {
	if len(c.byKey) == 0 {
		return nil, c.truncated
	}
	out := make([]SourceSink, 0, len(c.byKey))
	for _, acc := range c.byKey {
		out = append(out, SourceSink{
			Kind:     acc.key.kind,
			File:     acc.key.file,
			Line:     acc.key.line,
			Symbol:   acc.key.symbol,
			Snippet:  acc.snippet,
			Function: acc.function,
			Param:    acc.param,
			seen:     acc.seen,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return sinkKindLess(a.Kind, b.Kind)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Symbol != b.Symbol {
			return a.Symbol < b.Symbol
		}
		return a.Snippet < b.Snippet
	})
	return out, c.truncated
}

func (s *Surface) normalizeWithCaps(maxRoutes, maxSinks, maxSnippetRunes int) {
	if s == nil {
		return
	}
	if strings.TrimSpace(s.Schema) == "" {
		s.Schema = SchemaVersion
	}
	s.RepoName = RedactSecrets(strings.TrimSpace(s.RepoName))
	s.RootHint = RedactSecrets(strings.TrimSpace(s.RootHint))
	s.Languages = dedupeSortedStrings(s.Languages, true)

	rc := newBoundedRouteCollector(maxRoutes)
	for _, r := range s.Routes {
		rc.add(r)
	}
	routes, routesTrunc := rc.finalize()
	if routesTrunc {
		s.Stats.RoutesTruncated = true
	}
	s.Routes = routes

	sc := newBoundedSinkCollector(maxSinks, maxSnippetRunes)
	for _, sk := range s.Sinks {
		sc.add(sk)
	}
	sinks, sinksTrunc := sc.finalize()
	if sinksTrunc {
		s.Stats.SinksTruncated = true
	}
	s.Sinks = sinks

	entries, entriesTrunc := boundEntrypoints(s.Entrypoints)
	if entriesTrunc {
		s.Stats.EntrypointsTruncated = true
	}
	s.Entrypoints = entries
}

// Normalize canonicalizes, redacts, deduplicates, sorts, and bounds the Surface
// deterministically in place.
func (s *Surface) Normalize(maxRoutes, maxSinks, maxSnippetRunes int) {
	if s == nil {
		return
	}
	if maxRoutes <= 0 {
		maxRoutes = DefaultMaxRoutes
	}
	if maxSinks <= 0 {
		maxSinks = DefaultMaxSinks
	}
	if maxSnippetRunes <= 0 {
		maxSnippetRunes = DefaultMaxSnippetRunes
	}
	s.normalizeWithCaps(maxRoutes, maxSinks, maxSnippetRunes)
}

func writeHashString(h hash.Hash, s string) {
	fmt.Fprintf(h, "%d:%s;", len(s), s)
}

func writeHashInt(h hash.Hash, v int) {
	fmt.Fprintf(h, "i%d;", v)
}

func writeHashStrings(h hash.Hash, ss []string) {
	fmt.Fprintf(h, "[%d:", len(ss))
	for _, s := range ss {
		writeHashString(h, s)
	}
	_, _ = h.Write([]byte("]"))
}

// SurfaceHash returns a deterministic SHA-256 hex digest of the entire
// canonicalized retained surface (routes, sinks and entry points) using an
// unambiguous length-prefixed encoding for idempotent re-ingestion. A surface without
// entry points has the hash it had before there were any.
func (s *Surface) SurfaceHash() string {
	if s == nil {
		return ""
	}
	cp := *s
	cp.Routes = append([]SourceRoute(nil), s.Routes...)
	cp.Sinks = append([]SourceSink(nil), s.Sinks...)
	// Canonicalize identity and ordering across the full retained surface
	// without applying a second set of output caps.
	cp.normalizeWithCaps(-1, -1, 0)

	h := sha256.New()
	writeHashString(h, cp.Schema)
	writeHashInt(h, len(cp.Routes))
	for _, r := range cp.Routes {
		_, _ = h.Write([]byte("R"))
		writeHashString(h, r.Method)
		writeHashString(h, r.Path)
		writeHashString(h, r.File)
		writeHashInt(h, r.Line)
		writeHashString(h, r.Handler)
		writeHashString(h, r.AuthHint)
		writeHashStrings(h, r.Params)
		writeHashStrings(h, r.RiskHints)
	}
	writeHashInt(h, len(cp.Sinks))
	for _, sk := range cp.Sinks {
		_, _ = h.Write([]byte("S"))
		writeHashString(h, sk.Kind)
		writeHashString(h, sk.File)
		writeHashInt(h, sk.Line)
		writeHashString(h, sk.Symbol)
		writeHashString(h, sk.Snippet)
	}
	if len(cp.Entrypoints) > 0 {
		writeHashInt(h, len(cp.Entrypoints))
	}
	for _, e := range cp.Entrypoints {
		_, _ = h.Write([]byte("E"))
		writeHashString(h, e.Kind)
		writeHashString(h, e.Name)
		writeHashString(h, e.File)
		writeHashInt(h, e.Line)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParseSurfaceJSON parses, validates, redacts, and normalizes an
// artex.source_surface.v1 JSON document.
func ParseSurfaceJSON(raw []byte) (*Surface, error) {
	if len(raw) == 0 {
		return nil, errors.New("source surface JSON is empty")
	}
	if len(raw) > MaxSurfaceJSONBytes {
		return nil, fmt.Errorf("source surface JSON exceeds %d byte cap", MaxSurfaceJSONBytes)
	}
	var surf Surface
	if err := json.Unmarshal(raw, &surf); err != nil {
		return nil, fmt.Errorf("parse source surface JSON: %w", err)
	}
	if surf.Schema != SchemaVersion {
		return nil, fmt.Errorf("unsupported source surface schema %q (want %s)", surf.Schema, SchemaVersion)
	}
	surf.Normalize(DefaultMaxRoutes, DefaultMaxSinks, DefaultMaxSnippetRunes)
	return &surf, nil
}
