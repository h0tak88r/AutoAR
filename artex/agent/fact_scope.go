package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

const (
	factScopeMaxHost       = 253
	factScopeMaxPath       = 512
	factScopeMaxMethod     = 16
	factScopeMaxActor      = 128
	factScopeMaxDimLen     = 120
	factScopeMaxDimensions = 10
)

// FactObservationScope records the concrete conditions under which a fact was
// observed so downstream workers and the planner do not over-generalize a
// conditional negative (for example, a 403 as anon on GET /admin) into a
// blanket claim that the endpoint is unreachable for all actors or methods.
type FactObservationScope struct {
	Host               string   `json:"host,omitempty"`
	Path               string   `json:"path,omitempty"`
	Method             string   `json:"method,omitempty"`
	Actor              string   `json:"actor,omitempty"`
	StatusCode         *int     `json:"status_code,omitempty"`
	UntestedDimensions []string `json:"untested_dimensions,omitempty"`
}

func factObservationScopeSchema() map[string]any {
	schema := obj(map[string]any{
		"host":   str("Target host or authority tested (e.g. api.example.com)."),
		"path":   str("Endpoint path or route tested (e.g. /api/v1/admin)."),
		"method": str("HTTP method or protocol operation tested (e.g. GET, POST, PUT)."),
		"actor":  str("Identity, role, or auth state used (e.g. anon, user_a, admin)."),
		"status_code": map[string]any{
			"type":        "integer",
			"minimum":     100,
			"maximum":     599,
			"description": "HTTP status code observed under these conditions (100-599).",
		},
		"untested_dimensions": map[string]any{
			"type":        "array",
			"maxItems":    factScopeMaxDimensions,
			"items":       map[string]any{"type": "string"},
			"description": "Dimensions not yet tested under this observation (e.g. other_roles, POST_method, alternate_headers).",
		},
	})
	schema["description"] = "Optional tested conditions for this fact (strongly recommended when outcome=negative). Records the exact host, path, method, actor, status_code, and untested_dimensions so other actors/methods are not prematurely pruned."
	schema["additionalProperties"] = false
	return schema
}

// exactObservationScopeFields enforces case-sensitive field names inside
// observation_scope to match exactFactFields.
func exactObservationScopeFields(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return fmt.Errorf("observation_scope must be an object: %w", err)
	}
	if fields == nil {
		return nil
	}
	for name := range fields {
		switch name {
		case "host", "path", "method", "actor", "status_code", "untested_dimensions":
		default:
			return fmt.Errorf("unknown field observation_scope.%q (field names are case-sensitive)", name)
		}
	}
	return nil
}

func foldScopeLine(s string, maxRunes int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return s
}

func normalizeFactObservationScope(in *FactObservationScope) (*FactObservationScope, error) {
	if in == nil {
		return nil, nil
	}
	out := &FactObservationScope{
		Host:   strings.TrimRight(strings.ToLower(foldScopeLine(in.Host, factScopeMaxHost)), "."),
		Path:   foldScopeLine(in.Path, factScopeMaxPath),
		Method: strings.ToUpper(foldScopeLine(in.Method, factScopeMaxMethod)),
		Actor:  foldScopeLine(in.Actor, factScopeMaxActor),
	}
	if in.StatusCode != nil {
		sc := *in.StatusCode
		if sc < 100 || sc > 599 {
			return nil, fmt.Errorf("observation_scope.status_code must be between 100 and 599 (got %d)", sc)
		}
		out.StatusCode = &sc
	}
	if len(in.UntestedDimensions) > 0 {
		seen := make(map[string]bool, len(in.UntestedDimensions))
		dims := make([]string, 0, min(len(in.UntestedDimensions), factScopeMaxDimensions))
		for _, raw := range in.UntestedDimensions {
			d := foldScopeLine(raw, factScopeMaxDimLen)
			if d == "" {
				continue
			}
			key := strings.ToLower(d)
			if seen[key] {
				continue
			}
			seen[key] = true
			dims = append(dims, d)
			if len(dims) == factScopeMaxDimensions {
				break
			}
		}
		if len(dims) > 0 {
			out.UntestedDimensions = dims
		}
	}
	if out.Host == "" && out.Path == "" && out.Method == "" && out.Actor == "" &&
		out.StatusCode == nil && len(out.UntestedDimensions) == 0 {
		return nil, nil
	}
	return out, nil
}

func factScopeWarning(outcome string, scope *FactObservationScope) string {
	if !strings.EqualFold(strings.TrimSpace(outcome), "negative") {
		return ""
	}
	hasActor := scope != nil && strings.TrimSpace(scope.Actor) != ""
	hasMethod := scope != nil && strings.TrimSpace(scope.Method) != ""
	switch {
	case !hasActor && !hasMethod:
		return "unscoped_negative: actor and method not recorded (other identities/methods remain untested)"
	case !hasActor:
		return "unscoped_negative: actor not recorded (other identities/roles remain untested)"
	case !hasMethod:
		return "unscoped_negative: method not recorded (other methods remain untested)"
	default:
		return ""
	}
}

func decodePayloadScope(payload json.RawMessage) (outcome string, scope *FactObservationScope) {
	var p struct {
		Outcome          string                `json:"outcome"`
		ObservationScope *FactObservationScope `json:"observation_scope"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return "", nil
	}
	norm, err := normalizeFactObservationScope(p.ObservationScope)
	if err != nil {
		norm = nil
	}
	return strings.TrimSpace(p.Outcome), norm
}

func decodePayloadNegationAudit(payload json.RawMessage) (negationScope, riskClass string, openCells int) {
	var p struct {
		NegationScope     string `json:"negation_scope"`
		NegationRiskClass string `json:"negation_risk_class"`
		OpenCellsForClass int    `json:"open_cells_for_class"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return "", "", 0
	}
	if strings.TrimSpace(p.NegationScope) != negationScopeLocalOnly {
		return "", "", 0
	}
	rc := strings.ToLower(strings.TrimSpace(p.NegationRiskClass))
	if !isSafeNegationRiskClass(rc) {
		rc = ""
	}
	if p.OpenCellsForClass < 0 {
		p.OpenCellsForClass = 0
	}
	return negationScopeLocalOnly, rc, p.OpenCellsForClass
}

// attachCompactFactScope enriches a compact fact map (used by recent_facts,
// list_facts, and task_brief) with outcome, sanitized observation_scope, a
// visible scope_warning whenever a negative fact omits actor or method, and
// local-only negation audit metadata when present.
func attachCompactFactScope(m map[string]any, n *db.Node) {
	if n == nil {
		return
	}
	outcome, scope := decodePayloadScope(n.Payload)
	validOutcome := validFactOutcome(outcome)
	if validOutcome != "" {
		m["outcome"] = validOutcome
	}
	if safe := sanitizeFactObservationScopeForDisplay(scope); safe != nil {
		m["observation_scope"] = safe
	}
	if warn := factScopeWarning(validOutcome, scope); warn != "" {
		m["scope_warning"] = warn
	}
	if negScope, negClass, openCells := decodePayloadNegationAudit(n.Payload); negScope != "" {
		m["negation_scope"] = negScope
		if negClass != "" {
			m["negation_risk_class"] = negClass
		}
		if openCells > 0 {
			m["open_cells_for_class"] = openCells
		}
	}
}

const scopeRedactedValue = "[redacted]"

var (
	scopePrivateKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	scopeAuthHeaderRe = regexp.MustCompile(`(?i)\b(?:(?:proxy-)?authorization|(?:set-)?cookie|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))\s*[:=\s]\s*\S+`)
	scopeBearerRe     = regexp.MustCompile(`(?i)\b(?:bearer|basic|digest)\b(?:\s+|[:=])\S+`)
	scopeJWTRe        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?`)
	scopeAPIKeyRe     = regexp.MustCompile(`\b(?:(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|(?:sk|pk|rk|ak|ek)[_-][A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[abposr]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{8,}|npm_[A-Za-z0-9]{8,}|pypi-[A-Za-z0-9_-]{8,}|SG\.[A-Za-z0-9_-]{8,}|artex_[A-Za-z0-9_-]{8,})\b`)
	scopeLongHexRe    = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	scopeSecretWordRe = regexp.MustCompile(`(?i)\b(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|x-api-key|x-auth-token|x-access-token|x-session-token|password|passwd|passphrase|pwd|secret|token|cookie|session[_-]?id|sessid|credential|bearer|basic|digest|jwt)\s*[:=\s]\s*\S+`)
	scopeSecretKVRe   = regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|tok|key|auth|cred|cookie|sess|sid|jwt|bearer|basic|sig|hmac|priv|cert|otp|totp|pin)[a-z0-9_.-]*\s*[:=]\s*\S+`)
	scopeUserinfoRe   = regexp.MustCompile(`[^\s/?#@:]+:[^\s/?#@]+@`)
)

var safeScopeActorNamespaces = map[string]bool{
	"role":    true,
	"group":   true,
	"tenant":  true,
	"org":     true,
	"env":     true,
	"tier":    true,
	"scope":   true,
	"service": true,
	"svc":     true,
	"app":     true,
	"pkg":     true,
	"android": true,
}

// validFactOutcome returns raw trimmed if it is one of the admitted record_fact
// outcomes, or empty string for missing or unknown legacy values.
func validFactOutcome(raw string) string {
	switch s := strings.TrimSpace(raw); s {
	case "verified", "negative", "blocked", "incomplete":
		return s
	default:
		return ""
	}
}

// sanitizeFactObservationScopeForDisplay returns a prompt-safe copy of in with
// authority credentials, query parameters, fragments, bearer/cookie tokens, and
// key-like values stripped or redacted. Internal scope matching must use the
// raw normalized scope so redacted entries never collide.
func sanitizeFactObservationScopeForDisplay(in *FactObservationScope) *FactObservationScope {
	if in == nil {
		return nil
	}
	out := &FactObservationScope{
		Host:   sanitizeScopeHost(in.Host),
		Path:   sanitizeScopePath(in.Path),
		Method: sanitizeScopeMethod(in.Method),
		Actor:  sanitizeScopeActor(in.Actor),
	}
	if in.StatusCode != nil && *in.StatusCode >= 100 && *in.StatusCode <= 599 {
		sc := *in.StatusCode
		out.StatusCode = &sc
	}
	if len(in.UntestedDimensions) > 0 {
		seen := make(map[string]bool, len(in.UntestedDimensions))
		dims := make([]string, 0, len(in.UntestedDimensions))
		for _, raw := range in.UntestedDimensions {
			d := sanitizeScopeDimension(raw)
			if d == "" {
				continue
			}
			k := strings.ToLower(d)
			if seen[k] {
				continue
			}
			seen[k] = true
			dims = append(dims, d)
		}
		if len(dims) > 0 {
			out.UntestedDimensions = dims
		}
	}
	if out.Host == "" && out.Path == "" && out.Method == "" && out.Actor == "" &&
		out.StatusCode == nil && len(out.UntestedDimensions) == 0 {
		return nil
	}
	return out
}

func isValidURLScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		digit := c >= '0' && c <= '9'
		if i == 0 && !alpha {
			return false
		}
		if !alpha && !digit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func isValidScopePort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func isValidScopeHostLabel(host string) bool {
	if host == "" || len(host) > factScopeMaxHost {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") ||
		strings.Contains(host, "..") {
		return false
	}
	hasAlphaNum := false
	for i := 0; i < len(host); i++ {
		c := host[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if isLower || isDigit {
			hasAlphaNum = true
			continue
		}
		if c != '.' && c != '-' && c != '_' {
			return false
		}
	}
	if !hasAlphaNum {
		return false
	}
	return !scopeAPIKeyRe.MatchString(host) && !scopeJWTRe.MatchString(host) && !scopeLongHexRe.MatchString(host)
}

func isSafeScopeHost(authority string) bool {
	if authority == "" || strings.ContainsAny(authority, " \t\r\n/?#@=;'\"\\") {
		return false
	}
	if strings.HasPrefix(authority, "[") {
		if host, port, err := net.SplitHostPort(authority); err == nil {
			return net.ParseIP(host) != nil && isValidScopePort(port)
		}
		if strings.HasSuffix(authority, "]") {
			return net.ParseIP(authority[1:len(authority)-1]) != nil
		}
		return false
	}
	colons := strings.Count(authority, ":")
	if colons == 1 {
		host, port, err := net.SplitHostPort(authority)
		if err != nil || !isValidScopePort(port) {
			return false
		}
		return net.ParseIP(host) != nil || isValidScopeHostLabel(host)
	}
	if colons > 1 {
		return net.ParseIP(authority) != nil
	}
	return net.ParseIP(authority) != nil || isValidScopeHostLabel(authority)
}

func sanitizeScopeHost(raw string) string {
	s := foldScopeLine(raw, factScopeMaxHost)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx > 0 && isValidURLScheme(s[:idx]) {
		s = s[idx+3:]
	}
	cut := strings.IndexAny(s, "/?# \t\r\n")
	authority := s
	tail := ""
	if cut >= 0 {
		authority = s[:cut]
		tail = s[cut:]
	}
	if strings.Contains(tail, "@") {
		return ""
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		authority = authority[at+1:]
	}
	authority = strings.TrimRight(strings.ToLower(strings.TrimSpace(authority)), ".")
	if !isSafeScopeHost(authority) {
		return ""
	}
	return authority
}

func sanitizeScopePath(raw string) string {
	s := foldScopeLine(raw, factScopeMaxPath)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "://"); idx > 0 && isValidURLScheme(s[:idx]) {
		rest := s[idx+3:]
		cut := strings.IndexAny(rest, "/?# \t\r\n")
		if cut < 0 || strings.Contains(rest[cut:], "@") || rest[cut] != '/' {
			return ""
		}
		s = rest[cut:]
	} else if !strings.HasPrefix(s, "/") {
		if at := strings.IndexByte(s, '@'); at >= 0 {
			slash := strings.IndexByte(s[at+1:], '/')
			if slash < 0 {
				return ""
			}
			s = s[at+1+slash:]
		}
	}
	if i := strings.IndexAny(s, "#?;"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if decoded, err := url.PathUnescape(s); err == nil && decoded != s {
		if strings.ContainsAny(decoded, "?#;") || containsSensitiveScopeValue(decoded) {
			return ""
		}
	}
	if containsSensitiveScopeValue(s) || strings.Contains(s, "=") {
		if !strings.HasPrefix(s, "/") {
			return ""
		}
		return redactScopePathSegments(s)
	}
	return s
}

func redactScopePathSegments(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if seg == "" || seg == scopeRedactedValue {
			continue
		}
		if containsSensitiveScopeValue(seg) || strings.Contains(seg, "=") {
			parts[i] = scopeRedactedValue
		}
	}
	return strings.Join(parts, "/")
}

func sanitizeScopeMethod(raw string) string {
	s := strings.ToUpper(foldScopeLine(raw, factScopeMaxMethod))
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return ""
		}
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return ""
		}
	}
	return s
}

func sanitizeScopeActor(raw string) string {
	s := foldScopeLine(raw, factScopeMaxActor)
	if s == "" {
		return ""
	}
	if s == scopeRedactedValue {
		return scopeRedactedValue
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "?#=") || containsSensitiveScopeValue(s) {
		return scopeRedactedValue
	}
	if strings.Contains(s, ":") {
		prefix, rest, _ := strings.Cut(s, ":")
		if !safeScopeActorNamespaces[strings.ToLower(strings.TrimSpace(prefix))] ||
			strings.Contains(rest, ":") || containsSensitiveScopeValue(rest) {
			return scopeRedactedValue
		}
	}
	return s
}

func sanitizeScopeDimension(raw string) string {
	s := foldScopeLine(raw, factScopeMaxDimLen)
	if s == "" {
		return ""
	}
	if s == scopeRedactedValue {
		return scopeRedactedValue
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "?#=") || containsSensitiveScopeValue(s) {
		return scopeRedactedValue
	}
	return s
}

func containsSensitiveScopeValue(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") && scopePrivateKeyRe.MatchString(s) {
		return true
	}
	if strings.Contains(s, "eyJ") && scopeJWTRe.MatchString(s) {
		return true
	}
	if strings.Contains(s, "@") && strings.Contains(s, ":") && scopeUserinfoRe.MatchString(s) {
		return true
	}
	if strings.ContainsAny(s, ":=") && scopeSecretKVRe.MatchString(s) {
		return true
	}
	return scopeAuthHeaderRe.MatchString(s) ||
		scopeBearerRe.MatchString(s) ||
		scopeAPIKeyRe.MatchString(s) ||
		scopeLongHexRe.MatchString(s) ||
		scopeSecretWordRe.MatchString(s)
}
