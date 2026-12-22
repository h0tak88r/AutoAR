package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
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
	if raw := n.Payload; len(raw) > 0 {
		var p struct {
			VerifiedScope     string         `json:"verified_scope"`
			VerifiedScopeData *VerifiedScope `json:"verified_scope_data"`
		}
		if json.Unmarshal(raw, &p) == nil {
			if strings.TrimSpace(p.VerifiedScope) != "" {
				m["verified_scope"] = p.VerifiedScope
			} else if p.VerifiedScopeData != nil {
				m["verified_scope"] = p.VerifiedScopeData.Label()
			}
		}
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
	if strings.HasPrefix(s, "/") {
		return redactScopePathSegments(s)
	}
	return s
}

var sensitiveScopePathParents = map[string]bool{
	"reset":          true,
	"reset-password": true,
	"token":          true,
	"tokens":         true,
	"session":        true,
	"sessions":       true,
	"secret":         true,
	"secrets":        true,
	"auth":           true,
	"key":            true,
	"keys":           true,
	"apikey":         true,
	"api-key":        true,
	"magic":          true,
	"invite":         true,
	"verify":         true,
	"credential":     true,
	"credentials":    true,
	"password":       true,
	"passwd":         true,
	"oauth":          true,
}

func decodeScopeSegmentForCheck(seg string) string {
	cur := seg
	for i := 0; i < 2; i++ {
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		cur = next
	}
	return cur
}

func redactScopePathSegments(p string) string {
	parts := strings.Split(p, "/")
	prevSensitive := false
	for i, seg := range parts {
		if seg == "" || seg == scopeRedactedValue {
			prevSensitive = false
			continue
		}
		decoded := decodeScopeSegmentForCheck(seg)
		if prevSensitive || containsSensitiveScopeValue(seg) || containsSensitiveScopeValue(decoded) || strings.Contains(seg, "=") || strings.Contains(decoded, "=") {
			parts[i] = scopeRedactedValue
			prevSensitive = false
			continue
		}
		prevSensitive = sensitiveScopePathParents[strings.ToLower(seg)] || sensitiveScopePathParents[strings.ToLower(decoded)]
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

// VerifiedScope is the compact, secret-free description of the conditions
// under which an HTTP observation was verified. It is attached to negative
// debrief claims and blocking facts so the planner only prunes the exact
// (principal, mode, method, route) tuple that was actually tested.
type VerifiedScope struct {
	Principal     string `json:"principal"`
	Mode          string `json:"mode"`
	Method        string `json:"method,omitempty"`
	Status        int    `json:"status,omitempty"`
	RouteTemplate string `json:"route_template,omitempty"`
	Host          string `json:"host,omitempty"`
}

const (
	VerifiedModeSequential = "sequential"
	VerifiedModeRace       = "race"
	VerifiedModeRawDesync  = "raw_desync"
)

// Label renders the deterministic planner-visible tag. It intentionally omits
// host/route (which stay in the data envelope elsewhere) and never includes
// raw authentication material.
func (s VerifiedScope) Label() string {
	method := strings.TrimSpace(s.Method)
	if method == "" {
		method = "-"
	}
	status := "-"
	if s.Status > 0 {
		status = strconv.Itoa(s.Status)
	}
	principal := s.Principal
	if principal == "" {
		principal = "anon"
	}
	mode := s.Mode
	if mode == "" {
		mode = VerifiedModeSequential
	}
	return fmt.Sprintf("[verified_scope: principal=%s mode=%s method=%s status=%s]", principal, mode, method, status)
}

// TaskTrafficScopeLookup is an optional richer host recorder contract. When
// implemented it can supply a VerifiedScope for a cited exchange ID directly;
// otherwise the agent derives the scope from recorded worker tool activity.
type TaskTrafficScopeLookup interface {
	TrafficScopeForTask(ctx context.Context, taskID int64, trafficID string) (VerifiedScope, bool, error)
}

var verifiedScopeLabelRe = regexp.MustCompile(`\[verified_scope:\s*principal=([^\s\]]+)\s+mode=([^\s\]]+)\s+method=([^\s\]]+)\s+status=([^\s\]]+)\]`)

func parseVerifiedScopeLabel(raw string) (VerifiedScope, bool) {
	m := verifiedScopeLabelRe.FindStringSubmatch(raw)
	if len(m) != 5 {
		return VerifiedScope{}, false
	}
	st := 0
	if m[4] != "-" {
		n, err := strconv.Atoi(m[4])
		if err != nil {
			return VerifiedScope{}, false
		}
		st = n
	}
	method := m[3]
	if method == "-" {
		method = ""
	}
	return VerifiedScope{Principal: m[1], Mode: m[2], Method: strings.ToUpper(method), Status: st}, true
}

func verifiedAuthHeaderName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "cookie", "authorization", "proxy-authorization", "x-api-key", "x-auth-token",
		"x-access-token", "x-session-token", "x-csrf-token", "x-secret", "x-token":
		return true
	}
	return strings.HasSuffix(n, "-session") || strings.HasSuffix(n, "-auth")
}

func normalizeAuthHeaderValue(name, value string) string {
	v := foldScopeLine(value, 2048)
	if v == "" {
		return ""
	}
	if strings.EqualFold(strings.TrimSpace(name), "cookie") {
		parts := strings.Split(v, ";")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		sort.Strings(parts)
		v = strings.Join(parts, "; ")
	}
	return v
}

func authMaterialsFromHeaders(headers []wireCoverageHeader) []string {
	var out []string
	for _, h := range headers {
		if !verifiedAuthHeaderName(h.Name) {
			continue
		}
		if v := normalizeAuthHeaderValue(h.Name, h.Value); v != "" {
			out = append(out, strings.ToLower(strings.TrimSpace(h.Name))+"="+v)
		}
	}
	return out
}

func parseRawWireRequest(raw string) (method, path, host string, auth []string, ambiguous bool) {
	if strings.TrimSpace(raw) == "" {
		return "", "", "", nil, false
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		fields := strings.Fields(lines[0])
		if len(fields) >= 2 {
			method = strings.ToUpper(fields[0])
			path = fields[1]
		}
	}
	clCount := 0
	hasTE := false
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.Contains(line, "\v") || strings.Contains(line, "\f") || strings.Contains(line, "\t:") || strings.Contains(line, " :") {
			ambiguous = true
		}
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(strings.TrimRight(line[:idx], " \t\v\f"))
		value := strings.TrimSpace(line[idx+1:])
		if idx > 0 && line[idx-1] == ' ' {
			ambiguous = true
		}
		switch strings.ToLower(name) {
		case "content-length":
			clCount++
			if clCount > 1 {
				ambiguous = true
			}
		case "transfer-encoding":
			hasTE = true
		case "host":
			if host == "" {
				host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
			}
		}
		if verifiedAuthHeaderName(name) {
			if v := normalizeAuthHeaderValue(name, value); v != "" {
				auth = append(auth, strings.ToLower(name)+"="+v)
			}
		}
	}
	if clCount > 0 && hasTE {
		ambiguous = true
	}
	return method, path, host, auth, ambiguous
}

func canonicalWireHost(raw string) string {
	h := sanitizeScopeHost(raw)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		} else if strings.HasSuffix(h, "]") {
			h = h[1 : len(h)-1]
		}
	} else if strings.Count(h, ":") == 1 {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
	}
	return strings.TrimSuffix(strings.TrimSpace(h), ".")
}

func canonicalRouteTemplate(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	p = sanitizeScopePath(p)
	if p == "" {
		return ""
	}
	if u, err := url.Parse(p); err == nil && u.Path != "" {
		p = u.Path
	} else if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = foldScopeLine(p, factScopeMaxPath)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = redactScopePathSegments(p)
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if isDynamicRouteSegment(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func isDynamicRouteSegment(seg string) bool {
	if seg == "" || seg == "{id}" || seg == "{}" {
		return seg != ""
	}
	allDigits := true
	for _, r := range seg {
		if !unicode.IsDigit(r) {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	hexOnly := len(seg) >= 8
	for _, r := range seg {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == '-') {
			hexOnly = false
			break
		}
	}
	return hexOnly
}

func principalFromMaterials(materials []string) string {
	var clean []string
	for _, m := range materials {
		m = strings.TrimSpace(m)
		if m != "" {
			clean = append(clean, m)
		}
	}
	if len(clean) == 0 {
		return "anon"
	}
	sort.Strings(clean)
	sum := sha256.Sum256([]byte(strings.Join(clean, "\n")))
	return "auth:" + hex.EncodeToString(sum[:])[:8]
}

func principalFromActor(actor string) string {
	a := foldScopeLine(actor, factScopeMaxActor)
	if a == "" {
		return "anon"
	}
	switch strings.ToLower(a) {
	case "anon", "anonymous", "guest", "public", "unauthenticated", "none":
		return "anon"
	}
	if verifiedAuthHeaderName(a) || strings.Contains(a, "=") || strings.HasPrefix(strings.ToLower(a), "bearer ") || strings.HasPrefix(strings.ToLower(a), "basic ") {
		return principalFromMaterials([]string{strings.ToLower(a)})
	}
	return principalFromMaterials([]string{"actor:" + strings.ToLower(a)})
}

func verifiedScopeFromObservation(scope *FactObservationScope) VerifiedScope {
	out := VerifiedScope{Principal: "anon", Mode: VerifiedModeSequential}
	if scope == nil {
		return out
	}
	out.Principal = principalFromActor(scope.Actor)
	out.Method = strings.ToUpper(strings.TrimSpace(scope.Method))
	out.RouteTemplate = canonicalRouteTemplate(scope.Path)
	out.Host = canonicalWireHost(scope.Host)
	if scope.StatusCode != nil {
		out.Status = *scope.StatusCode
	}
	return out
}

type sessionScopeObservation struct {
	ExchangeID string
	Scope      VerifiedScope
}

func scopeFromWirePart(part *wireCoveragePart, mode string, status int, baseURL, overrideHost string) VerifiedScope {
	out := VerifiedScope{Principal: "anon", Mode: mode}
	if out.Mode == "" {
		out.Mode = VerifiedModeSequential
	}
	if part == nil {
		return out
	}
	method := strings.ToUpper(strings.TrimSpace(part.Method))
	host := ""
	path := ""
	if u, err := url.Parse(strings.TrimSpace(part.URL)); err == nil {
		if u.IsAbs() {
			host = canonicalWireHost(u.Host)
			path = u.EscapedPath()
		} else if baseURL != "" {
			if base, err := url.Parse(baseURL); err == nil {
				if r := base.ResolveReference(u); r != nil {
					host = canonicalWireHost(r.Host)
					path = r.EscapedPath()
				}
			}
		} else if u.Path != "" {
			path = u.Path
		}
	}
	if baseURL != "" && host == "" {
		if base, err := url.Parse(baseURL); err == nil {
			host = canonicalWireHost(base.Host)
		}
	}
	var materials []string
	if strings.TrimSpace(part.RawWire) != "" {
		// BuildRequest sends raw_wire verbatim and ignores structured method/headers.
		rm, rp, rh, ra, amb := parseRawWireRequest(part.RawWire)
		method = rm
		if rp != "" {
			path = rp
		}
		if host == "" && rh != "" {
			host = canonicalWireHost(rh)
		}
		materials = ra
		if amb && mode == VerifiedModeSequential {
			out.Mode = VerifiedModeRawDesync
		}
	} else {
		materials = authMaterialsFromHeaders(part.Headers)
	}
	if method == "" {
		method = "GET"
	}
	if strings.TrimSpace(overrideHost) != "" {
		host = canonicalWireHost(overrideHost)
	}
	out.Principal = principalFromMaterials(materials)
	out.Method = method
	out.Status = status
	out.RouteTemplate = canonicalRouteTemplate(path)
	out.Host = host
	return out
}

func parsedRawWireAmbiguous(raw string) bool {
	_, _, _, _, amb := parseRawWireRequest(raw)
	return amb
}

func scopesFromWireCall(tool, input, result string) []sessionScopeObservation {
	tool = strings.TrimSpace(tool)
	raw := stripWireToolPrefix(tool, input)
	if raw == "" {
		return nil
	}
	switch {
	case strings.EqualFold(tool, "RaceHTTP"):
		var root struct {
			Requests      []wireCoveragePart `json:"requests"`
			Single        *wireCoveragePart  `json:"single"`
			BetweenRounds *wireCoveragePart  `json:"between_rounds"`
		}
		var rr struct {
			Attempts []struct {
				Index      int    `json:"index"`
				Status     int    `json:"status"`
				ExchangeID string `json:"exchange_id"`
			} `json:"attempts"`
			BetweenAttempts []struct {
				Status     int    `json:"status"`
				ExchangeID string `json:"exchange_id"`
			} `json:"between_attempts"`
		}
		if json.Unmarshal([]byte(raw), &root) != nil || json.Unmarshal([]byte(result), &rr) != nil {
			return nil
		}
		var out []sessionScopeObservation
		for i, a := range rr.Attempts {
			if strings.TrimSpace(a.ExchangeID) == "" {
				continue
			}
			var req *wireCoveragePart
			if len(root.Requests) > 0 {
				req = &root.Requests[i%len(root.Requests)]
			} else if root.Single != nil {
				req = root.Single
			}
			if req == nil {
				continue
			}
			out = append(out, sessionScopeObservation{ExchangeID: a.ExchangeID, Scope: scopeFromWirePart(req, VerifiedModeRace, a.Status, "", "")})
		}
		for _, b := range rr.BetweenAttempts {
			if strings.TrimSpace(b.ExchangeID) == "" || root.BetweenRounds == nil {
				continue
			}
			out = append(out, sessionScopeObservation{ExchangeID: b.ExchangeID, Scope: scopeFromWirePart(root.BetweenRounds, VerifiedModeRace, b.Status, "", "")})
		}
		return out
	case strings.EqualFold(tool, "RawHTTP"):
		var root wireCoveragePart
		if json.Unmarshal([]byte(raw), &root) != nil {
			return nil
		}
		if root.DesyncProbe != nil {
			var rr struct {
				Baseline struct {
					Status     int    `json:"status"`
					ExchangeID string `json:"exchange_id"`
				} `json:"baseline"`
				Variants []struct {
					CarrierExchangeID  string `json:"carrier_exchange_id"`
					SmuggledExchangeID string `json:"smuggled_exchange_id"`
					FollowerExchangeID string `json:"follower_exchange_id"`
					FollowerStatus     int    `json:"follower_status"`
				} `json:"variants"`
			}
			if json.Unmarshal([]byte(result), &rr) != nil {
				return nil
			}
			d := root.DesyncProbe
			base := strings.TrimSpace(root.URL)
			if d.Carrier != nil && strings.TrimSpace(d.Carrier.URL) != "" {
				base = strings.TrimSpace(d.Carrier.URL)
			}
			var out []sessionScopeObservation
			if rr.Baseline.ExchangeID != "" && d.Follower != nil {
				out = append(out, sessionScopeObservation{ExchangeID: rr.Baseline.ExchangeID, Scope: scopeFromWirePart(d.Follower, VerifiedModeRawDesync, rr.Baseline.Status, base, "")})
			}
			for _, v := range rr.Variants {
				if v.CarrierExchangeID != "" && d.Carrier != nil {
					out = append(out, sessionScopeObservation{ExchangeID: v.CarrierExchangeID, Scope: scopeFromWirePart(d.Carrier, VerifiedModeRawDesync, 0, base, "")})
				}
				if v.SmuggledExchangeID != "" && d.Smuggled != nil {
					out = append(out, sessionScopeObservation{ExchangeID: v.SmuggledExchangeID, Scope: scopeFromWirePart(d.Smuggled, VerifiedModeRawDesync, 0, base, d.SmuggledHost)})
				}
				if v.FollowerExchangeID != "" && d.Follower != nil {
					out = append(out, sessionScopeObservation{ExchangeID: v.FollowerExchangeID, Scope: scopeFromWirePart(d.Follower, VerifiedModeRawDesync, v.FollowerStatus, base, "")})
				}
			}
			return out
		}
		if root.WAFDifferential != nil {
			var rr struct {
				Baseline struct {
					Status     int    `json:"status"`
					ExchangeID string `json:"exchange_id"`
				} `json:"baseline"`
				BlockedProbe struct {
					Status     int    `json:"status"`
					ExchangeID string `json:"exchange_id"`
				} `json:"blocked_probe"`
				Variants []struct {
					Variant    string `json:"variant"`
					Status     int    `json:"status"`
					ExchangeID string `json:"exchange_id"`
				} `json:"variants"`
			}
			if json.Unmarshal([]byte(result), &rr) != nil {
				return nil
			}
			w := root.WAFDifferential
			base := strings.TrimSpace(root.URL)
			if w.BlockedProbe != nil && strings.TrimSpace(w.BlockedProbe.URL) != "" {
				base = strings.TrimSpace(w.BlockedProbe.URL)
			}
			var out []sessionScopeObservation
			if strings.TrimSpace(rr.Baseline.ExchangeID) != "" && w.BenignBaseline != nil {
				out = append(out, sessionScopeObservation{ExchangeID: rr.Baseline.ExchangeID, Scope: scopeFromWirePart(w.BenignBaseline, VerifiedModeSequential, rr.Baseline.Status, base, "")})
			}
			if strings.TrimSpace(rr.BlockedProbe.ExchangeID) != "" && w.BlockedProbe != nil {
				out = append(out, sessionScopeObservation{ExchangeID: rr.BlockedProbe.ExchangeID, Scope: scopeFromWirePart(w.BlockedProbe, VerifiedModeRawDesync, rr.BlockedProbe.Status, base, "")})
			}
			for _, v := range rr.Variants {
				if strings.TrimSpace(v.ExchangeID) == "" || w.BlockedProbe == nil {
					continue
				}
				out = append(out, sessionScopeObservation{ExchangeID: v.ExchangeID, Scope: scopeFromWirePart(w.BlockedProbe, VerifiedModeRawDesync, v.Status, base, "")})
			}
			return out
		}
		if len(root.Requests) > 0 {
			var rr struct {
				Responses []struct {
					Status     int    `json:"status"`
					ExchangeID string `json:"exchange_id"`
				} `json:"responses"`
			}
			if json.Unmarshal([]byte(result), &rr) != nil {
				return nil
			}
			var out []sessionScopeObservation
			for i, r := range rr.Responses {
				if i >= len(root.Requests) || strings.TrimSpace(r.ExchangeID) == "" {
					continue
				}
				out = append(out, sessionScopeObservation{ExchangeID: r.ExchangeID, Scope: scopeFromWirePart(&root.Requests[i], VerifiedModeRawDesync, r.Status, "", "")})
			}
			return out
		}
		var rr struct {
			Status     int    `json:"status"`
			ExchangeID string `json:"exchange_id"`
		}
		if json.Unmarshal([]byte(result), &rr) != nil || strings.TrimSpace(rr.ExchangeID) == "" {
			return nil
		}
		mode := VerifiedModeSequential
		if parsedRawWireAmbiguous(root.RawWire) {
			mode = VerifiedModeRawDesync
		}
		return []sessionScopeObservation{{ExchangeID: rr.ExchangeID, Scope: scopeFromWirePart(&root, mode, rr.Status, "", "")}}
	case strings.EqualFold(tool, "WebFetch"), strings.EqualFold(tool, "Bash"):
		return scopesFromGenericTool(tool, raw, result)
	}
	return nil
}

var sessionExchangeIDRe = regexp.MustCompile(`\b[0-9]{10}-[0-9]{4}\b`)
var sessionURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)
var sessionStatusRe = regexp.MustCompile(`(?i)(?:HTTP/\d(?:\.\d)?\s+|status[^0-9]{0,8})([1-5][0-9]{2})\b`)

func scopesFromGenericTool(tool, input, result string) []sessionScopeObservation {
	var payload struct {
		URL     string `json:"url"`
		Command string `json:"command"`
	}
	_ = json.Unmarshal([]byte(input), &payload)
	text := payload.URL + " " + payload.Command
	u := sessionURLRe.FindString(text)
	if u == "" {
		return nil
	}
	method := "GET"
	if m := regexp.MustCompile(`(?i)(?:-X|--request)[= ]+([A-Za-z]+)`).FindStringSubmatch(text); len(m) == 2 {
		method = strings.ToUpper(m[1])
	}
	var headers []wireCoverageHeader
	for _, m := range regexp.MustCompile(`(?i)(?:-H|--header)[= ]+['"]?([A-Za-z0-9-]+):\s*([^'"\n]+)`).FindAllStringSubmatch(text, -1) {
		if len(m) == 3 {
			headers = append(headers, wireCoverageHeader{Name: m[1], Value: strings.TrimSpace(m[2])})
		}
	}
	materials := authMaterialsFromHeaders(headers)
	status := 0
	if m := sessionStatusRe.FindStringSubmatch(result + " " + input); len(m) == 2 {
		status, _ = strconv.Atoi(m[1])
	}
	part := &wireCoveragePart{Method: method, URL: u, Headers: headers}
	scope := scopeFromWirePart(part, VerifiedModeSequential, status, "", "")
	if len(materials) > 0 {
		scope.Principal = principalFromMaterials(materials)
	}
	// Only a structured exchange_id in the tool result may bind this scope to
	// a captured exchange; arbitrary text mentioning an exchange ID (for example
	// a printf/echo command or quoted output) must not create or replace one.
	var structured struct {
		ExchangeID string `json:"exchange_id"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(result)), &structured) != nil || strings.TrimSpace(structured.ExchangeID) == "" {
		return nil
	}
	return []sessionScopeObservation{{ExchangeID: structured.ExchangeID, Scope: scope}}
}

func sessionScopesFromStore(ts *db.ExplorationStore, limit int) map[string]VerifiedScope {
	out := map[string]VerifiedScope{}
	for _, ob := range sessionScopeObservationsFromStore(ts, limit) {
		if ob.ExchangeID != "" {
			if _, exists := out[ob.ExchangeID]; !exists {
				out[ob.ExchangeID] = ob.Scope
			}
		}
	}
	return out
}

func sessionScopeObservationsForFact(ts *db.ExplorationStore, intent, activityID int64) []sessionScopeObservation {
	if ts == nil || (intent <= 0 && activityID <= 0) {
		return nil
	}
	return sessionScopeObservationsFiltered(ts, 800, intent, activityID)
}

func sessionScopeObservationsFromStore(ts *db.ExplorationStore, limit int) []sessionScopeObservation {
	return sessionScopeObservationsFiltered(ts, limit, 0, 0)
}

func sessionScopeObservationsFiltered(ts *db.ExplorationStore, limit int, intent, activityID int64) []sessionScopeObservation {
	var out []sessionScopeObservation
	if ts == nil {
		return out
	}
	if limit <= 0 {
		limit = 400
	}
	maxID, err := ts.ActivityMaxID()
	if err != nil || maxID <= 0 {
		return out
	}
	since := maxID - int64(limit)
	if since < 0 {
		since = 0
	}
	acts, _, err := ts.ActivityList(nil, since, limit+200)
	if err != nil {
		return out
	}
	type pair struct {
		use, result *db.Activity
	}
	pairs := map[string]*pair{}
	var order []string
	for i := range acts {
		a := acts[i]
		if a.ToolUseID == "" {
			continue
		}
		p, ok := pairs[a.ToolUseID]
		if !ok {
			p = &pair{}
			pairs[a.ToolUseID] = p
			order = append(order, a.ToolUseID)
		}
		if a.Kind == "tool_use" {
			cp := a
			p.use = &cp
		} else if a.Kind == "tool_result" {
			cp := a
			p.result = &cp
		}
	}
	for _, useID := range order {
		p := pairs[useID]
		if p.use == nil || p.result == nil {
			continue
		}
		if intent > 0 && (p.use.NodeID == nil || *p.use.NodeID != intent) {
			continue
		}
		if activityID > 0 && p.use.ID != activityID && p.result.ID != activityID {
			continue
		}
		useDetail, _ := ts.ActivityDetail(p.use.ID)
		resDetail, _ := ts.ActivityDetail(p.result.ID)
		if useDetail == "" {
			useDetail = p.use.Summary
		}
		if resDetail == "" {
			resDetail = p.result.Summary
		}
		for _, ob := range scopesFromWireCall(p.use.Tool, useDetail, resDetail) {
			if ob.ExchangeID != "" {
				out = append(out, ob)
			}
		}
	}
	return out
}

var positiveBypassOrSuccessRe = regexp.MustCompile(`(?i)\b(?:bypass(?:ed|es|ing)?|not\s+blocked|unblocked|not\s+denied|not\s+rejected|succeeded|succeeds|exploitable|vulnerable|access\s+granted|returned\s+20[0-9]|status\s*[:=]?\s*20[0-9]|takeover|rce|sqli\s+confirmed|xss\s+confirmed|ssrf\s+confirmed)\b`)

func isPositiveBypassOrSuccessText(text string) bool {
	if !positiveBypassOrSuccessRe.MatchString(text) {
		return false
	}
	// Avoid treating explicit negated phrases like "not vulnerable" or "not exploitable" as positive.
	lower := strings.ToLower(text)
	for _, neg := range []string{"not vulnerable", "not exploitable", "bypass failed", "failed to bypass", "unable to bypass", "no bypass"} {
		if strings.Contains(lower, neg) {
			return false
		}
	}
	return true
}

func isNegativeOrBlockingFact(outcome, summary, detail string, audit factNegationAudit, textAudit NegationAuditResult) bool {
	o := strings.ToLower(strings.TrimSpace(outcome))
	if o == "verified" {
		return false
	}
	if o == "negative" || o == "blocked" || o == "incomplete" {
		return true
	}
	if audit.Result.Overbroad || textAudit.Overbroad {
		return true
	}
	text := strings.ToLower(summary + " " + detail)
	if isPositiveBypassOrSuccessText(text) {
		return false
	}
	for _, marker := range []string{"403", "401", "access denied", "denied", "forbidden", "refused", "blocked", "not injectable", "no entry", "port closed", "not vulnerable", "not exploitable", "unreachable", "rejected"} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

func factVerifiedScope(scope *FactObservationScope, sessionScopes []sessionScopeObservation) VerifiedScope {
	fallback := verifiedScopeFromObservation(scope)
	if len(sessionScopes) == 0 {
		return fallback
	}
	var matches []sessionScopeObservation
	for _, ob := range sessionScopes {
		s := ob.Scope
		if scope != nil {
			if strings.TrimSpace(scope.Host) != "" && canonicalWireHost(scope.Host) != "" && canonicalWireHost(scope.Host) != s.Host {
				continue
			}
			if strings.TrimSpace(scope.Method) != "" && !strings.EqualFold(strings.TrimSpace(scope.Method), s.Method) {
				continue
			}
			if strings.TrimSpace(scope.Path) != "" && canonicalRouteTemplate(scope.Path) != s.RouteTemplate {
				continue
			}
			if scope.StatusCode != nil && s.Status > 0 && *scope.StatusCode != s.Status {
				continue
			}
		}
		matches = append(matches, ob)
	}
	if len(matches) > 0 {
		chosen := matches[len(matches)-1].Scope
		if scope != nil {
			if chosen.Method == "" {
				chosen.Method = fallback.Method
			}
			if chosen.Status == 0 && scope.StatusCode != nil {
				chosen.Status = *scope.StatusCode
			}
			if chosen.RouteTemplate == "" {
				chosen.RouteTemplate = fallback.RouteTemplate
			}
			if chosen.Host == "" {
				chosen.Host = fallback.Host
			}
		}
		return chosen
	}
	return fallback
}

func formatVerifiedScopes(scopes []VerifiedScope) string {
	seen := map[string]bool{}
	var labels []string
	for _, s := range scopes {
		l := s.Label()
		if seen[l] {
			continue
		}
		seen[l] = true
		labels = append(labels, l)
		if len(labels) == 4 {
			break
		}
	}
	return strings.Join(labels, " ")
}

// VerifiedScopeFromCapturedExchange builds a secret-free VerifiedScope from a
// captured HTTP exchange record (host, method, url, raw request head, status).
// All authentication headers are irreversibly hashed into auth:<8-hex> and
// hosts/paths are sanitized so no raw credentials or secret URL segments escape.
func VerifiedScopeFromCapturedExchange(host, method, rawURL, reqHead string, status int, mode string) VerifiedScope {
	out := VerifiedScope{Principal: "anon", Mode: strings.TrimSpace(mode)}
	if out.Mode == "" {
		out.Mode = VerifiedModeSequential
	}
	rm, rp, rh, auth, amb := parseRawWireRequest(reqHead)
	if amb && out.Mode == VerifiedModeSequential {
		out.Mode = VerifiedModeRawDesync
	}
	effMethod := strings.ToUpper(strings.TrimSpace(method))
	if effMethod == "" {
		effMethod = rm
	}
	if effMethod == "" {
		effMethod = "GET"
	}
	effHost := canonicalWireHost(host)
	effPath := ""
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
		if effHost == "" && u.Host != "" {
			effHost = canonicalWireHost(u.Host)
		}
		if u.EscapedPath() != "" {
			effPath = u.EscapedPath()
		} else if u.Path != "" {
			effPath = u.Path
		}
	}
	if effHost == "" && rh != "" {
		effHost = canonicalWireHost(rh)
	}
	if effPath == "" && rp != "" {
		effPath = rp
	}
	out.Principal = principalFromMaterials(auth)
	out.Method = effMethod
	if status >= 100 && status <= 599 {
		out.Status = status
	}
	out.Host = effHost
	out.RouteTemplate = canonicalRouteTemplate(effPath)
	return out
}

func dedupeVerifiedScopes(scopes []VerifiedScope, capMax int) []VerifiedScope {
	if len(scopes) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(scopes))
	out := make([]VerifiedScope, 0, len(scopes))
	for _, sc := range scopes {
		if sc.Principal == "" {
			sc.Principal = "anon"
		}
		if sc.Mode == "" {
			sc.Mode = VerifiedModeSequential
		}
		sc.Host = canonicalWireHost(sc.Host)
		sc.RouteTemplate = canonicalRouteTemplate(sc.RouteTemplate)
		sc.Method = strings.ToUpper(strings.TrimSpace(sc.Method))
		key := sc.Label() + "|" + sc.Host + "|" + sc.RouteTemplate
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, sc)
		if capMax > 0 && len(out) >= capMax {
			break
		}
	}
	return out
}

// matchDebriefClaimScopes deterministically correlates a falsified claim's
// text/evidence against verified candidate scopes. When the claim names a host,
// route, method, or status, only candidates matching every named hint are
// returned. When no hint is present and allowUnambiguousSingle is true, a scope
// is returned only if all candidates agree on a single unique scope tuple.
func matchDebriefClaimScopes(claim, evidence string, candidates []VerifiedScope, allowUnambiguousSingle bool) []VerifiedScope {
	// Never truncate before checking uniqueness so an extra matching principal
	// beyond any display cap cannot be hidden.
	unique := dedupeVerifiedScopes(candidates, 0)
	if len(unique) == 0 {
		return nil
	}
	text := strings.TrimSpace(claim + " " + evidence)
	host, route, method, status := compactHeaderRouteFromText(text)
	hasHint := host != "" || route != "" || method != "" || status > 0
	if hasHint {
		var matched []VerifiedScope
		for _, sc := range unique {
			if host != "" && sc.Host != "" && sc.Host != host {
				continue
			}
			if route != "" && sc.RouteTemplate != "" && sc.RouteTemplate != route {
				continue
			}
			if method != "" && sc.Method != "" && !strings.EqualFold(sc.Method, method) {
				continue
			}
			if status > 0 && sc.Status > 0 && sc.Status != status {
				continue
			}
			// Require at least one concrete positive field overlap so a hint
			// like method=GET does not match a completely unrelated route.
			overlaps := (host != "" && sc.Host == host) ||
				(route != "" && sc.RouteTemplate == route) ||
				(method != "" && strings.EqualFold(sc.Method, method)) ||
				(status > 0 && sc.Status == status)
			if !overlaps {
				continue
			}
			matched = append(matched, sc)
		}
		if len(matched) == 1 {
			return matched
		}
		return nil
	}
	if allowUnambiguousSingle && len(unique) == 1 {
		return unique
	}
	return nil
}
