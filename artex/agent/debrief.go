package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	debriefMaxText     = 400
	debriefMaxEvidence = 300
	debriefMaxField    = 120
	debriefMaxItems    = 32
	debriefMaxIDs      = 16
)

// Debrief is the structured end-of-run contract a worker writes after its
// conclusion. It records which hypotheses were falsified, which observable
// deltas were seen, and which adjacent directions remain worth testing.
type Debrief struct {
	FalsifiedClaims     []DebriefClaim `json:"falsified_claims"`
	ObservedDeltas      []DebriefDelta `json:"observed_deltas"`
	AdjacentPivots      []DebriefPivot `json:"adjacent_pivots"`
	ExcludedEntries     int            `json:"excluded_entries,omitempty"`
	ExcludedExchangeIDs int            `json:"excluded_exchange_ids,omitempty"`
}

// DebriefClaim is one falsified hypothesis.
type DebriefClaim struct {
	Claim          string          `json:"claim"`
	Evidence       string          `json:"evidence,omitempty"`
	ExchangeIDs    []string        `json:"exchange_ids,omitempty"`
	ScopeWarning   string          `json:"scope_warning,omitempty"`
	VerifiedScopes []VerifiedScope `json:"verified_scopes,omitempty"`
	invalid        bool
}

// DebriefDelta is one observed state change on an endpoint or parameter.
type DebriefDelta struct {
	Delta       string   `json:"delta"`
	Field       string   `json:"field,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
	invalid     bool
}

// DebriefPivot is one adjacent direction suggested by the worker.
type DebriefPivot struct {
	Pivot       string   `json:"pivot"`
	Reason      string   `json:"reason,omitempty"`
	ExchangeIDs []string `json:"exchange_ids,omitempty"`
	invalid     bool
}

// workerDebriefBlock is the code-owned DEBRIEF contract appended to every
// worker system prompt. It is not stored in agent_prompts, so a DB prompt
// override cannot remove it.
func workerDebriefBlock() string {
	return `

**Debrief contract (code-owned)**:
End your final answer with a DEBRIEF block using exactly these three section names. Keep one bullet per item and never include secret values, tokens, cookies, or raw request or response bodies; cite only exchange_id values recorded for this task.
DEBRIEF
FALSIFIED_CLAIMS:
- claim: <hypothesis and the observed result that falsifies it> | evidence: <short non-secret summary> | exchange_ids: <id1, id2>
OBSERVED_DELTAS:
- delta: <observable state change> | field: <status, header, cookie, redirect, or field path> | exchange_ids: <id1, id2>
ADJACENT_PIVOTS:
- pivot: <next testable direction> | reason: <short reason>
Write [] after a section name, or - none, when that section is empty (for example an immediate resolution or a mission with no HTTP traffic).`
}

const (
	debriefHeaderValue = `(?:(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\\[\s\S]|[^\s"'\\|;&<>])*|(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\\[\s\S]|[^|\n])+)`
	debriefSchemeValue = `(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\\[\s\S]|&[^\s&|;'"><]|[^\s;|&"'<>])+`
)

var (
	debriefHeaderRe           = regexp.MustCompile(`(?i)^(FALSIFIED_CLAIMS|OBSERVED_DELTAS|ADJACENT_PIVOTS)(?:\s*:\s*(.*))?$`)
	debriefMarkerRe           = regexp.MustCompile(`(?i)^DEBRIEF\s*:?\s*$`)
	debriefBulletRe           = regexp.MustCompile(`^\s*(?:[-*•]|\d+[.)])\s+(.*)$`)
	debriefKeyRe              = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 _-]{0,30}):\s*(.*)$`)
	debriefExchangeIDRe       = regexp.MustCompile(`\b[0-9]{10}-[0-9]{4}\b`)
	debriefIDTokenRe          = regexp.MustCompile(`^[0-9]{10}-[0-9]{4}$`)
	debriefPrivKeyRe          = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	debriefJWTRe              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?`)
	debriefAPIKeyRe           = regexp.MustCompile(`\b(?:(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|(?:sk|pk|rk|ak|ek)[_-][A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[abposr]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{8,}|npm_[A-Za-z0-9]{8,}|pypi-[A-Za-z0-9_-]{8,}|SG\.[A-Za-z0-9_-]{8,}|artex_[A-Za-z0-9_-]{8,})\b`)
	debriefQuotedAuthSingleRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])'(?:authorization|proxy-authorization|(?:set-)?cookie|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))\s*[:=]\s*(?:[^'\n\\]|\\.)*'(?:"(?:[^"\n\\]|\\.)*"|'(?:[^'\n\\]|\\.)*'|\\[\s\S]|[^\s"'\\|;&<>])*`)
	debriefQuotedAuthDoubleRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])"(?:authorization|proxy-authorization|(?:set-)?cookie|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))\s*[:=]\s*(?:[^"\n\\]|\\.)*"(?:"(?:[^"\n\\]|\\.)*"|'(?:[^'\n\\]|\\.)*'|\\[\s\S]|[^\s"'\\|;&<>])*`)
	debriefDigestAuthRe       = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?(?:authorization|proxy-authorization|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))["']?\s*[:=]\s*digest\s+(?:[a-z0-9_-]+\s*=\s*(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s,;|]+)\s*(?:,\s*)?)+`)
	debriefAuthSchemeRe       = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?(?:authorization|proxy-authorization|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))["']?\s*[:=]\s*(?:bearer|basic|digest)\s+` + debriefSchemeValue)
	debriefAuthRe             = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?(?:authorization|proxy-authorization|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token))["']?\s*[:=]\s*` + debriefHeaderValue)
	debriefCookieRe           = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?(?:set-)?cookie["']?\s*[:=]\s*` + debriefHeaderValue)
	debriefKVRe               = regexp.MustCompile(`(?i)(^|[^a-z0-9_.-])["']?[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|credential|session[_-]?id|sessid|jwt|bearer|auth|cookie)["']?\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s|]+)`)
	debriefBearerRe           = regexp.MustCompile(`(?i)\b(?:bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{8,}`)
	debriefUserinfoRe         = regexp.MustCompile(`[^\s/?#@:]+:[^\s/?#@]+@`)
	debriefLongHexRe          = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

func isDebriefEmptyMarker(s string) bool {
	s = strings.ReplaceAll(s, "**", "")
	s = strings.TrimSpace(strings.Trim(s, "`"))
	s = strings.TrimSpace(strings.TrimSuffix(s, "."))
	switch strings.ToLower(s) {
	case "", "[]", "- []", "* []", "none", "- none", "* none", "n/a", "(none)", "- (none)", "null":
		return true
	default:
		return false
	}
}

func normalizeDebriefHeader(line string) string {
	s := strings.TrimSpace(line)
	s = strings.ReplaceAll(s, "**", "")
	s = strings.TrimSpace(strings.TrimLeft(s, "#"))
	return strings.TrimSpace(s)
}

func debriefSection(line string) (section, inline string, ok bool) {
	n := normalizeDebriefHeader(line)
	if m := debriefHeaderRe.FindStringSubmatch(n); m != nil {
		return strings.ToLower(m[1]), strings.TrimSpace(m[2]), true
	}
	return "", "", false
}

func cleanDebriefText(s string, max int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	s = redactDebriefText(s)
	s = quoteHookRefusals(s)
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "..."
	}
	return strings.TrimSpace(s)
}

var debriefJSONHeaderKeyRe = regexp.MustCompile(`(?i)([{,])(\s*)["'](?:authorization|proxy-authorization|x-(?:api-key|auth-token|access-token|session-token|csrf-token|secret|token)|(?:set-)?cookie)["']\s*:\s*`)

// redactJSONHeaderFields masks header values that appear as fields of a JSON
// object, including array and object values, while keeping the fields after
// them intact.
func redactJSONHeaderFields(s string) string {
	var b strings.Builder
	last := 0
	for _, m := range debriefJSONHeaderKeyRe.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < last {
			continue
		}
		keyStart, valueStart := m[5], m[1]
		valueEnd := debriefJSONValueEnd(s, valueStart)
		if valueEnd <= valueStart {
			continue
		}
		b.WriteString(s[last:keyStart])
		b.WriteString("[redacted]")
		last = valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func debriefJSONValueEnd(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '"', '\'':
		quote := s[i]
		for j := i + 1; j < len(s); j++ {
			if s[j] == '\\' {
				j++
				continue
			}
			if s[j] == quote {
				return j + 1
			}
		}
		return len(s)
	case '[', '{':
		var stack []byte
		var quote byte
		escaped := false
		for j := i; j < len(s); j++ {
			c := s[j]
			if quote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == quote {
					quote = 0
				}
				continue
			}
			switch c {
			case '"', '\'':
				quote = c
			case '[':
				stack = append(stack, ']')
			case '{':
				stack = append(stack, '}')
			case ']', '}':
				if len(stack) > 0 && c == stack[len(stack)-1] {
					stack = stack[:len(stack)-1]
					if len(stack) == 0 {
						return j + 1
					}
				}
			}
		}
		return len(s)
	default:
		j := i
		for j < len(s) && s[j] != '}' && s[j] != ']' && s[j] != '\n' {
			if s[j] == '"' || s[j] == '\'' {
				j = debriefQuotedEnd(s, j)
				continue
			}
			if s[j] == ',' && !debriefParamFollows(s, j+1) {
				break
			}
			j++
		}
		for j > i && (s[j-1] == ' ' || s[j-1] == '\t' || s[j-1] == '\r') {
			j--
		}
		return j
	}
}

func debriefQuotedEnd(s string, i int) int {
	quote := s[i]
	for j := i + 1; j < len(s); j++ {
		if s[j] == '\\' {
			j++
			continue
		}
		if s[j] == quote {
			return j + 1
		}
	}
	return i + 1
}

func debriefParamFollows(s string, i int) bool {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	start := i
	for i < len(s) && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-') {
		i++
	}
	if i == start {
		return false
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
		i++
	}
	return i < len(s) && s[i] == '='
}

func redactDebriefText(s string) string {
	if strings.Contains(s, "PRIVATE KEY") && debriefPrivKeyRe.MatchString(s) {
		return "[redacted]"
	}
	s = redactJSONHeaderFields(s)
	s = debriefQuotedAuthSingleRe.ReplaceAllString(s, "${1}'[redacted]'")
	s = debriefQuotedAuthDoubleRe.ReplaceAllString(s, `${1}"[redacted]"`)
	for _, re := range []*regexp.Regexp{debriefDigestAuthRe, debriefAuthSchemeRe, debriefAuthRe, debriefCookieRe, debriefKVRe} {
		s = re.ReplaceAllString(s, "${1}[redacted]")
	}
	for _, re := range []*regexp.Regexp{
		debriefJWTRe,
		debriefAPIKeyRe,
		debriefBearerRe,
		debriefUserinfoRe,
		debriefLongHexRe,
	} {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

func parseDebriefIDs(value string) (ids []string, invalid bool) {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, "[]()\"'`")
	if isDebriefEmptyMarker(value) || strings.EqualFold(value, "none") {
		return nil, false
	}
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	for _, token := range tokens {
		token = strings.Trim(token, "[]()\"'`")
		if token == "" {
			continue
		}
		if !debriefIDTokenRe.MatchString(token) {
			invalid = true
			continue
		}
		before := len(ids)
		ids = appendDebriefUnique(ids, token)
		if len(ids) > debriefMaxIDs {
			ids = ids[:debriefMaxIDs]
			invalid = true
		} else if len(ids) == before {
			// Duplicate token: nothing new to retain.
		}
	}
	return ids, invalid
}

func appendDebriefUnique(dst []string, values ...string) []string {
	for _, v := range values {
		seen := false
		for _, existing := range dst {
			if existing == v {
				seen = true
				break
			}
		}
		if !seen {
			dst = append(dst, v)
		}
	}
	return dst
}

func parseDebriefItem(section, raw string) (text, field, evidence, reason string, ids []string, invalid bool) {
	if isDebriefEmptyMarker(raw) {
		return "", "", "", "", nil, false
	}
	var bare string
	for _, segment := range strings.Split(raw, "|") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		m := debriefKeyRe.FindStringSubmatch(segment)
		if m == nil {
			if bare == "" {
				bare = segment
			}
			continue
		}
		key := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(m[1]), " ", "_"))
		value := strings.TrimSpace(m[2])
		switch section {
		case "falsified_claims":
			switch key {
			case "claim", "statement", "hypothesis", "text":
				if text == "" {
					text = value
				}
			case "evidence", "observed", "observation", "basis":
				if evidence == "" {
					evidence = value
				}
			case "field", "axis", "surface":
				if field == "" {
					field = value
				}
			case "exchange_ids", "exchange_id", "exchanges", "traffic_ids", "traffic_id":
				got, bad := parseDebriefIDs(value)
				ids = appendDebriefUnique(ids, got...)
				invalid = invalid || bad
			default:
				if bare == "" {
					bare = segment
				}
			}
		case "observed_deltas":
			switch key {
			case "delta", "observed", "observation", "change", "text":
				if text == "" {
					text = value
				}
			case "field", "axis", "path":
				if field == "" {
					field = value
				}
			case "evidence", "detail", "basis":
				if evidence == "" {
					evidence = value
				}
			case "exchange_ids", "exchange_id", "exchanges", "traffic_ids", "traffic_id":
				got, bad := parseDebriefIDs(value)
				ids = appendDebriefUnique(ids, got...)
				invalid = invalid || bad
			default:
				if bare == "" {
					bare = segment
				}
			}
		case "adjacent_pivots":
			switch key {
			case "pivot", "next", "next_step", "direction", "text":
				if text == "" {
					text = value
				}
			case "reason", "why":
				if reason == "" {
					reason = value
				}
			case "evidence", "detail":
				if evidence == "" {
					evidence = value
				}
			case "exchange_ids", "exchange_id", "exchanges", "traffic_ids", "traffic_id":
				got, bad := parseDebriefIDs(value)
				ids = appendDebriefUnique(ids, got...)
				invalid = invalid || bad
			default:
				if bare == "" {
					bare = segment
				}
			}
		}
	}
	if text == "" {
		text = bare
	}
	for _, id := range debriefExchangeIDRe.FindAllString(raw, -1) {
		ids = appendDebriefUnique(ids, id)
		if len(ids) > debriefMaxIDs {
			ids = ids[:debriefMaxIDs]
			invalid = true
		}
	}
	if len(ids) > debriefMaxIDs {
		ids = ids[:debriefMaxIDs]
		invalid = true
	}
	return text, field, evidence, reason, ids, invalid
}

func parseDebriefLine(d *Debrief, section, raw string) {
	text, field, evidence, reason, ids, invalid := parseDebriefItem(section, raw)
	text = cleanDebriefText(text, debriefMaxText)
	if text == "" {
		return
	}
	evidence = cleanDebriefText(evidence, debriefMaxEvidence)
	field = cleanDebriefText(field, debriefMaxField)
	reason = cleanDebriefText(reason, debriefMaxEvidence)
	switch section {
	case "falsified_claims":
		if len(d.FalsifiedClaims) >= debriefMaxItems {
			return
		}
		claim := DebriefClaim{Claim: text, Evidence: evidence, ExchangeIDs: ids, invalid: invalid}
		audit := AuditNegationClaim(claim.Claim)
		if !audit.Overbroad && claim.Evidence != "" {
			audit = AuditNegationClaim(claim.Evidence)
		}
		if audit.Overbroad {
			claim.ScopeWarning = audit.ScopeNote
		}
		d.FalsifiedClaims = append(d.FalsifiedClaims, claim)
	case "observed_deltas":
		if len(d.ObservedDeltas) >= debriefMaxItems {
			return
		}
		d.ObservedDeltas = append(d.ObservedDeltas, DebriefDelta{Delta: text, Field: field, Evidence: evidence, ExchangeIDs: ids, invalid: invalid})
	case "adjacent_pivots":
		if len(d.AdjacentPivots) >= debriefMaxItems {
			return
		}
		d.AdjacentPivots = append(d.AdjacentPivots, DebriefPivot{Pivot: text, Reason: reason, ExchangeIDs: ids, invalid: invalid})
	}
}

// ParseDebrief extracts the structured DEBRIEF sections from a worker's final
// answer. It tolerates marker formatting, [] and - none empty lists, and
// ignores prose outside the sections. found is true when a DEBRIEF marker or
// any section header is present.
func ParseDebrief(text string) (Debrief, bool) {
	d := Debrief{
		FalsifiedClaims: []DebriefClaim{},
		ObservedDeltas:  []DebriefDelta{},
		AdjacentPivots:  []DebriefPivot{},
	}
	section := ""
	found := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		normalized := normalizeDebriefHeader(trimmed)
		if debriefMarkerRe.MatchString(normalized) {
			found = true
			section = ""
			continue
		}
		if sec, inline, ok := debriefSection(trimmed); ok {
			found = true
			section = sec
			if inline != "" && !isDebriefEmptyMarker(inline) {
				parseDebriefLine(&d, section, inline)
			}
			continue
		}
		if section == "" {
			continue
		}
		isBullet := debriefBulletRe.MatchString(trimmed)
		if !isBullet && (strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "```") || debriefKeyRe.MatchString(normalized)) {
			section = ""
			continue
		}
		if m := debriefBulletRe.FindStringSubmatch(trimmed); m != nil {
			content := strings.TrimSpace(m[1])
			if !isDebriefEmptyMarker(content) {
				parseDebriefLine(&d, section, content)
			}
			continue
		}
		if isDebriefEmptyMarker(trimmed) {
			continue
		}
	}
	if !found {
		return Debrief{}, false
	}
	return d, true
}

func attachDebriefMetadata(ctx context.Context, taskID int64, recorder FindingRecorder, a db.Activity, session ...*db.ExplorationStore) db.Activity {
	if a.Kind != "result" {
		return a
	}
	text := a.Detail
	if strings.TrimSpace(text) == "" {
		text = a.Summary
	}
	d, found := ParseDebrief(text)
	if !found {
		return a
	}
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var intentID int64
	if a.NodeID != nil && *a.NodeID > 0 {
		intentID = *a.NodeID
	}
	d = verifyDebriefTrafficForIntent(checkCtx, taskID, intentID, recorder, d, session...)
	a.Metadata = mergeDebriefMetadata(a.Metadata, d)
	return a
}

func verifyDebriefTraffic(ctx context.Context, taskID int64, recorder FindingRecorder, d Debrief, session ...*db.ExplorationStore) Debrief {
	return verifyDebriefTrafficForIntent(ctx, taskID, 0, recorder, d, session...)
}

func verifyDebriefTrafficForIntent(ctx context.Context, taskID, intentID int64, recorder FindingRecorder, d Debrief, session ...*db.ExplorationStore) Debrief {
	var checker TaskTrafficCaptureChecker
	var scopeLookup TaskTrafficScopeLookup
	if recorder != nil {
		checker, _ = recorder.(TaskTrafficCaptureChecker)
		scopeLookup, _ = recorder.(TaskTrafficScopeLookup)
	}
	var ts *db.ExplorationStore
	if len(session) > 0 && session[0] != nil {
		ts = session[0]
	}
	scopeByExchange := map[string]VerifiedScope{}
	if ts != nil {
		for id, scope := range sessionScopesFromStore(ts, 600) {
			scopeByExchange[id] = scope
		}
	}
	verified := map[string]bool{}
	rejectedIDs := map[string]struct{}{}
	check := func(id string) bool {
		if ok, seen := verified[id]; seen {
			return ok
		}
		ok := false
		if checker != nil && taskID > 0 {
			exists, err := checker.TrafficExistsForTask(ctx, taskID, id)
			if err == nil {
				ok = exists
			}
		}
		if ok && scopeLookup != nil && taskID > 0 {
			if _, exists := scopeByExchange[id]; !exists {
				if scope, found, err := scopeLookup.TrafficScopeForTask(ctx, taskID, id); err == nil && found {
					scopeByExchange[id] = scope
				}
			}
		}
		verified[id] = ok
		return ok
	}
	verify := func(ids []string, invalid bool) ([]string, bool) {
		if len(ids) == 0 {
			return nil, invalid
		}
		allOK := !invalid
		for _, id := range ids {
			if invalid || !check(id) {
				allOK = false
				rejectedIDs[id] = struct{}{}
			}
		}
		if !allOK {
			return nil, true
		}
		return ids, false
	}
	out := Debrief{
		FalsifiedClaims: []DebriefClaim{},
		ObservedDeltas:  []DebriefDelta{},
		AdjacentPivots:  []DebriefPivot{},
	}
	// Verify deltas and pivots first so all verified exchange IDs cited anywhere
	// in this debrief are resolved into scopeByExchange before scoping claims.
	var debriefScopes []VerifiedScope
	collectVerified := func(ids []string) {
		for _, id := range ids {
			if sc, ok := scopeByExchange[id]; ok {
				debriefScopes = append(debriefScopes, sc)
			}
		}
	}
	for _, delta := range d.ObservedDeltas {
		ids, drop := verify(delta.ExchangeIDs, delta.invalid)
		if drop {
			out.ExcludedEntries++
			continue
		}
		delta.ExchangeIDs = ids
		collectVerified(ids)
		out.ObservedDeltas = append(out.ObservedDeltas, delta)
	}
	for _, p := range d.AdjacentPivots {
		ids, drop := verify(p.ExchangeIDs, p.invalid)
		if drop {
			out.ExcludedEntries++
			continue
		}
		p.ExchangeIDs = ids
		collectVerified(ids)
		out.AdjacentPivots = append(out.AdjacentPivots, p)
	}
	survivingClaims := make([]DebriefClaim, 0, len(d.FalsifiedClaims))
	for _, c := range d.FalsifiedClaims {
		ids, drop := verify(c.ExchangeIDs, c.invalid)
		if drop {
			out.ExcludedEntries++
			continue
		}
		c.ExchangeIDs = ids
		collectVerified(ids)
		survivingClaims = append(survivingClaims, c)
	}

	var intentCandidates []VerifiedScope
	if ts != nil && intentID > 0 {
		// Use only exchange-backed executed wire observations for this intent
		// (never observation-only fallbacks from unverified facts), and avoid
		// truncating before the uniqueness check.
		for _, ob := range sessionScopeObservationsForFact(ts, intentID, 0) {
			intentCandidates = append(intentCandidates, ob.Scope)
		}
		intentCandidates = dedupeVerifiedScopes(intentCandidates, 0)
	}

	for _, c := range survivingClaims {
		var scopes []VerifiedScope
		for _, id := range c.ExchangeIDs {
			if scope, ok := scopeByExchange[id]; ok {
				scopes = append(scopes, scope)
			}
		}
		scopes = dedupeVerifiedScopes(scopes, 4)
		if len(scopes) == 0 && len(debriefScopes) > 0 {
			scopes = matchDebriefClaimScopes(c.Claim, c.Evidence, debriefScopes, intentID == 0 && len(c.ExchangeIDs) == 0)
		}
		if len(scopes) == 0 && len(intentCandidates) > 0 {
			scopes = matchDebriefClaimScopes(c.Claim, c.Evidence, intentCandidates, true)
		}
		c.VerifiedScopes = scopes
		out.FalsifiedClaims = append(out.FalsifiedClaims, c)
	}
	out.ExcludedExchangeIDs = len(rejectedIDs)
	return out
}

func mergeDebriefMetadata(existing json.RawMessage, d Debrief) json.RawMessage {
	fields := map[string]json.RawMessage{}
	if len(existing) > 0 {
		var current map[string]json.RawMessage
		if json.Unmarshal(existing, &current) == nil && current != nil {
			fields = current
		}
	}
	if raw, err := json.Marshal(d); err == nil {
		fields["debrief"] = raw
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return nil
	}
	return out
}

func debriefFromMetadata(raw json.RawMessage) *Debrief {
	if len(raw) == 0 {
		return nil
	}
	var wrapper struct {
		Debrief *Debrief `json:"debrief"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil || wrapper.Debrief == nil {
		return nil
	}
	return wrapper.Debrief
}

func formatDebriefSummary(d *Debrief) string {
	if d == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("DEBRIEF:")
	writeIDs := func(ids []string) {
		if len(ids) > 0 {
			b.WriteString(" | exchange_ids: ")
			b.WriteString(strings.Join(ids, ", "))
		}
	}
	b.WriteString("\nFALSIFIED_CLAIMS:")
	if len(d.FalsifiedClaims) == 0 {
		b.WriteString(" []")
	} else {
		for _, c := range d.FalsifiedClaims {
			b.WriteString("\n- ")
			b.WriteString(c.Claim)
			if c.Evidence != "" {
				b.WriteString(" | evidence: ")
				b.WriteString(c.Evidence)
			}
			writeIDs(c.ExchangeIDs)
			if len(c.VerifiedScopes) > 0 {
				b.WriteString(" ")
				b.WriteString(formatVerifiedScopes(c.VerifiedScopes))
			}
			if c.ScopeWarning != "" {
				b.WriteString(" ")
				b.WriteString(debriefLocalOnlyTag)
			}
		}
	}
	b.WriteString("\nOBSERVED_DELTAS:")
	if len(d.ObservedDeltas) == 0 {
		b.WriteString(" []")
	} else {
		for _, delta := range d.ObservedDeltas {
			b.WriteString("\n- ")
			b.WriteString(delta.Delta)
			if delta.Field != "" {
				b.WriteString(" | field: ")
				b.WriteString(delta.Field)
			}
			if delta.Evidence != "" {
				b.WriteString(" | evidence: ")
				b.WriteString(delta.Evidence)
			}
			writeIDs(delta.ExchangeIDs)
		}
	}
	b.WriteString("\nADJACENT_PIVOTS:")
	if len(d.AdjacentPivots) == 0 {
		b.WriteString(" []")
	} else {
		for _, p := range d.AdjacentPivots {
			b.WriteString("\n- ")
			b.WriteString(p.Pivot)
			if p.Reason != "" {
				b.WriteString(" | reason: ")
				b.WriteString(p.Reason)
			}
			writeIDs(p.ExchangeIDs)
		}
	}
	if d.ExcludedEntries > 0 || d.ExcludedExchangeIDs > 0 {
		fmt.Fprintf(&b, "\n(excluded entries: %d; rejected exchange ids: %d)", d.ExcludedEntries, d.ExcludedExchangeIDs)
	}
	return b.String()
}

// latestWorkerOutputActivity returns the newest result activity and newest
// text fallback for an intent. The local task uses two bounded indexed queries;
// only an inherited source node falls back to one bounded source-aware page.
func latestWorkerOutputActivity(ts *db.ExplorationStore, id int64, withSources bool) (result, text *db.Activity, err error) {
	if ts == nil || id <= 0 {
		return nil, nil, nil
	}
	result, text, err = ts.LatestWorkerOutput(id)
	if err != nil || result != nil || text != nil || !withSources {
		return result, text, err
	}
	acts, _, err := ts.ActivityListWithSources(id, 0, 1000)
	if err != nil {
		return nil, nil, err
	}
	for i := range acts {
		a := acts[i]
		switch a.Kind {
		case "result":
			cp := a
			result = &cp
		case "text":
			cp := a
			text = &cp
		}
	}
	return result, text, nil
}

// workerDebriefSummary returns the formatted debrief stored on the latest
// KindResult activity for an intent, or empty when none was recorded.
func workerDebriefSummary(ts *db.ExplorationStore, id int64) string {
	result, _, err := latestWorkerOutputActivity(ts, id, false)
	if err != nil || result == nil {
		return ""
	}
	return formatDebriefSummary(debriefFromMetadata(result.Metadata))
}

// workerOutputMap builds the JSON payload returned by get_worker_output. It is
// separated so the debrief projection and quoting rules can be tested without
// a store.
func workerOutputMap(id int64, intentNode *db.Node, pick *db.Activity, detail string) map[string]any {
	result := map[string]any{
		"intent_id": id, "final_text": quoteHookRefusals(detail),
		"summary": quoteHookRefusals(pick.Summary), "is_error": pick.IsError,
	}
	if pick.Kind == "result" {
		if d := debriefFromMetadata(pick.Metadata); d != nil {
			result["debrief"] = *d
		}
	}
	if intentNode != nil && intentNode.Inherited {
		inheritedMap(result, intentNode.SourceTaskID)
	}
	return result
}
