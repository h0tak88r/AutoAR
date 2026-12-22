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
	Stats     ExtractStats  `json:"stats"`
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
}

// SourceSink is one statically discovered dangerous sink with bounded,
// secret-redacted context.
type SourceSink struct {
	Kind    string `json:"kind"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

// ExtractStats tracks bounded scan progress and truncation.
type ExtractStats struct {
	FilesScanned     int  `json:"files_scanned"`
	FilesSkipped     int  `json:"files_skipped"`
	SymlinksRejected int  `json:"symlinks_rejected,omitempty"`
	RoutesTruncated  bool `json:"routes_truncated,omitempty"`
	SinksTruncated   bool `json:"sinks_truncated,omitempty"`
	FilesTruncated   bool `json:"files_truncated,omitempty"`
}

var (
	rePrivateKeyBlock      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reAWSAccessKey         = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHubToken          = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)
	reStripeKey            = regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reSlackToken           = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGoogleAPIKey         = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	reJWTToken             = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAuthHeaderVal        = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reURLCreds             = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)
	reSecretAssignPrefix   = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?|token)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*`)
	reSecretDetectKeyMatch = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?key|jwt[_-]?secret|db[_-]?pass(?:word)?)[a-z0-9_.-]*)\b["']?\s*(?::=|=|:)\s*`)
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
	out = reAuthHeaderVal.ReplaceAllString(out, "$1 [REDACTED]")
	out = reURLCreds.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = redactSecretAssignments(out)
	return out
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
		SinkSSTI, SinkOpenRedirect, SinkXSS, SinkHardcodedSecret:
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
	key     sinkKey
	snippet string
}

func sinkKeyLess(a, b sinkKey) bool {
	if a.kind != b.kind {
		return a.kind < b.kind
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

	if existing, ok := c.byKey[k]; ok {
		if snip != "" && (existing.snippet == "" || snip < existing.snippet) {
			existing.snippet = snip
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
		key:     k,
		snippet: snip,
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
			Kind:    acc.key.kind,
			File:    acc.key.file,
			Line:    acc.key.line,
			Symbol:  acc.key.symbol,
			Snippet: acc.snippet,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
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
// canonicalized retained surface (routes and sinks) using an unambiguous
// length-prefixed encoding for idempotent re-ingestion.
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
