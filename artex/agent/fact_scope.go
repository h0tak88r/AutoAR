package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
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

// attachCompactFactScope enriches a compact fact map (used by recent_facts,
// list_facts, and task_brief) with outcome, observation_scope, and a visible
// scope_warning whenever a negative fact omits actor or method.
func attachCompactFactScope(m map[string]any, n *db.Node) {
	if n == nil {
		return
	}
	outcome, scope := decodePayloadScope(n.Payload)
	if outcome != "" {
		m["outcome"] = outcome
	}
	if scope != nil {
		m["observation_scope"] = scope
	}
	if warn := factScopeWarning(outcome, scope); warn != "" {
		m["scope_warning"] = warn
	}
}
