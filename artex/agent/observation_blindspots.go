package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	observationBlindspotScanLimit     = 500
	observationBlindspotMaxItems      = 12
	observationBlindspotMaxDims       = 8
	observationBlindspotMaxHostRunes  = 80
	observationBlindspotMaxPathRunes  = 96
	observationBlindspotMaxActorRunes = 48
	observationBlindspotMaxDimRunes   = 48
	observationBlindspotMaxBodyBytes  = 1600
)

// ObservationBlindspot is one scoped observation that still names
// untested dimensions in its record_fact observation_scope.
type ObservationBlindspot struct {
	FactID      int64
	Outcome     string
	Host        string
	Path        string
	Method      string
	Actor       string
	StatusCode  *int
	Untested    []string
	OmittedDims int
}

// observationScopeKey returns the internal deduplication key for a normalized
// raw scope and reports whether the scope is determinate enough for a newer
// observation to supersede or resolve an older one. Host and method are
// normalized case-insensitively while path and actor keep their original case
// (matching normalizeFactObservationScope). Scopes lacking both host and path
// are indeterminate and keep their per-fact identity instead of colliding.
func observationScopeKey(scope *FactObservationScope) (string, bool) {
	if scope == nil {
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(scope.Host))
	path := strings.TrimSpace(scope.Path)
	method := strings.ToUpper(strings.TrimSpace(scope.Method))
	actor := strings.TrimSpace(scope.Actor)
	if host == "" && path == "" {
		return "", false
	}
	return strings.Join([]string{host, path, method, actor}, "\x00"), true
}

// observationBlindspots reads recent facts and returns the newest unique
// observation_scope entries that still list untested_dimensions. The list is
// advisory control state: it keeps a scoped negative visible after it leaves the
// recent-facts window, without pretending that a summary closed the untested
// dimensions.
func observationBlindspots(ts *db.ExplorationStore, limit int) []ObservationBlindspot {
	items, _ := collectObservationBlindspots(ts, limit)
	return items
}

func collectObservationBlindspots(ts *db.ExplorationStore, limit int) ([]ObservationBlindspot, int) {
	if ts == nil || limit <= 0 {
		return nil, 0
	}
	facts, err := ts.ListByKind(db.KindFact, observationBlindspotScanLimit)
	if err != nil {
		return nil, 0
	}
	return collectObservationBlindspotsFromNodes(facts, limit)
}

func collectObservationBlindspotsFromNodes(facts []*db.Node, limit int) ([]ObservationBlindspot, int) {
	if limit <= 0 || len(facts) == 0 {
		return nil, 0
	}
	seenScope := map[string]bool{}
	out := make([]ObservationBlindspot, 0, limit)
	omittedItems := 0
	for _, n := range facts {
		if n == nil || n.State == "superseded" || n.State == "dismissed" || n.State == "deleted" {
			continue
		}
		var payload struct {
			Outcome          string                `json:"outcome"`
			ObservationScope *FactObservationScope `json:"observation_scope"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		scope, err := normalizeFactObservationScope(payload.ObservationScope)
		if err != nil || scope == nil {
			continue
		}
		outcome := validFactOutcome(payload.Outcome)
		key, comparable := observationScopeKey(scope)
		if len(scope.UntestedDimensions) == 0 {
			// Only a confirmed verified observation on a comparable scope resolves
			// older blind spots. Blocked, incomplete, untyped, or indeterminate
			// observations must not erase open blind spots.
			if comparable && outcome == "verified" {
				seenScope[key] = true
			}
			continue
		}
		if comparable {
			if seenScope[key] {
				continue
			}
			// A newer conclusive observation (negative or verified) carrying an
			// explicit untested_dimensions update supersedes older entries for the
			// same scope. Blocked, incomplete, or untyped observations do not
			// suppress older blind spots.
			if outcome == "verified" || outcome == "negative" {
				seenScope[key] = true
			}
		}
		safe := sanitizeFactObservationScopeForDisplay(scope)
		if safe == nil || len(safe.UntestedDimensions) == 0 {
			continue
		}
		if len(out) >= limit {
			omittedItems++
			continue
		}
		dims := safe.UntestedDimensions
		omittedDims := 0
		if len(dims) > observationBlindspotMaxDims {
			omittedDims = len(dims) - observationBlindspotMaxDims
			dims = dims[:observationBlindspotMaxDims]
		}
		out = append(out, ObservationBlindspot{
			FactID:      n.ID,
			Outcome:     outcome,
			Host:        safe.Host,
			Path:        safe.Path,
			Method:      safe.Method,
			Actor:       safe.Actor,
			StatusCode:  safe.StatusCode,
			Untested:    append([]string(nil), dims...),
			OmittedDims: omittedDims,
		})
	}
	return out, omittedItems
}

func formatObservationBlindspotLine(b ObservationBlindspot) string {
	rawScope := &FactObservationScope{
		Host:               b.Host,
		Path:               b.Path,
		Method:             b.Method,
		Actor:              b.Actor,
		StatusCode:         b.StatusCode,
		UntestedDimensions: b.Untested,
	}
	safe := sanitizeFactObservationScopeForDisplay(rawScope)
	if safe == nil || len(safe.UntestedDimensions) == 0 {
		return ""
	}
	omittedDims := b.OmittedDims
	dims := safe.UntestedDimensions
	if len(dims) > observationBlindspotMaxDims {
		omittedDims += len(dims) - observationBlindspotMaxDims
		dims = dims[:observationBlindspotMaxDims]
	}

	var scope []string
	if safe.Host != "" {
		h, _ := truncateScopeRunes(safe.Host, observationBlindspotMaxHostRunes)
		scope = append(scope, "host="+h)
	}
	if safe.Path != "" {
		p, _ := truncateScopeRunes(safe.Path, observationBlindspotMaxPathRunes)
		scope = append(scope, "path="+p)
	}
	if safe.Method != "" {
		scope = append(scope, "method="+safe.Method)
	}
	if safe.Actor != "" {
		a, _ := truncateScopeRunes(safe.Actor, observationBlindspotMaxActorRunes)
		scope = append(scope, "actor="+a)
	}
	if safe.StatusCode != nil {
		scope = append(scope, fmt.Sprintf("status=%d", *safe.StatusCode))
	}
	if outcome := validFactOutcome(b.Outcome); outcome != "" {
		scope = append(scope, "outcome="+outcome)
	}

	renderedDims := make([]string, 0, len(dims))
	for _, d := range dims {
		rd, _ := truncateScopeRunes(d, observationBlindspotMaxDimRunes)
		renderedDims = append(renderedDims, rd)
	}

	line := fmt.Sprintf("- fact #%d", b.FactID)
	if len(scope) > 0 {
		line += " (" + strings.Join(scope, ", ") + ")"
	}
	line += ": untested: " + strings.Join(renderedDims, "; ")
	if omittedDims > 0 {
		line += fmt.Sprintf(" (+%d more dims)", omittedDims)
	}
	return line
}

func truncateScopeRunes(s string, maxRunes int) (string, bool) {
	if maxRunes <= 0 {
		return "", s != ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s, false
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes]), true
	}
	return strings.TrimRight(string(runes[:maxRunes-3]), " ") + "...", true
}

func truncateScopeUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "..."
	if maxBytes <= len(ellipsis) {
		return ellipsis[:maxBytes]
	}
	limit := maxBytes - len(ellipsis)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return strings.TrimRight(s[:limit], " ;,") + ellipsis
}

func renderObservationBlindspots(items []ObservationBlindspot, env dataEnvelope) string {
	return renderObservationBlindspotsWithOmitted(items, 0, env)
}

func renderObservationBlindspotsWithOmitted(items []ObservationBlindspot, omittedItems int, env dataEnvelope) string {
	if len(items) == 0 {
		return ""
	}
	if omittedItems < 0 {
		omittedItems = 0
	}

	formatted := make([]string, 0, min(len(items), observationBlindspotMaxItems))
	for _, b := range items {
		line := formatObservationBlindspotLine(b)
		if line == "" {
			continue
		}
		if len(formatted) >= observationBlindspotMaxItems {
			omittedItems++
			continue
		}
		// Neutralize before measuring so env.wrap never expands past the byte cap.
		formatted = append(formatted, dataMarkerNeutraliser.Replace(line))
	}
	if len(formatted) == 0 {
		return ""
	}

	const footerReserve = 96
	softLimit := observationBlindspotMaxBodyBytes - footerReserve

	lines := make([]string, 0, len(formatted)+1)
	usedBytes := 0
	budgetTruncated := false
	omittedByBudget := 0

	for i, line := range formatted {
		if len(lines) == 0 {
			if len(line) > softLimit {
				line = truncateScopeUTF8Bytes(line, softLimit)
				budgetTruncated = true
			}
			lines = append(lines, line)
			usedBytes = len(line)
			continue
		}
		if usedBytes+1+len(line) > softLimit {
			budgetTruncated = true
			omittedByBudget = len(formatted) - i
			break
		}
		lines = append(lines, line)
		usedBytes += 1 + len(line)
	}

	totalOmitted := omittedItems + omittedByBudget
	if totalOmitted > 0 {
		footer := fmt.Sprintf("... (+%d more omitted in scanned window; capped at %d items / %dB)",
			totalOmitted, observationBlindspotMaxItems, observationBlindspotMaxBodyBytes)
		lines = append(lines, footer)
	} else if budgetTruncated {
		footer := fmt.Sprintf("... (truncated to %dB cap)", observationBlindspotMaxBodyBytes)
		lines = append(lines, footer)
	}

	body := strings.Join(lines, "\n")
	header := fmt.Sprintf(
		"\n\n[Scoped observation blind spots (from up to %d recent facts; max %d items, %d dims/item, %dB; declared observation_scope.untested_dimensions only, not reconciled against coverage ledger)]:\n",
		observationBlindspotScanLimit, observationBlindspotMaxItems, observationBlindspotMaxDims, observationBlindspotMaxBodyBytes,
	)
	return header + env.wrap("observation_blindspots", body)
}

func observationBlindspotBlock(ts *db.ExplorationStore, env dataEnvelope) string {
	items, omitted := collectObservationBlindspots(ts, observationBlindspotMaxItems)
	return renderObservationBlindspotsWithOmitted(items, omitted, env)
}
