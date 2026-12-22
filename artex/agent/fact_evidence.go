package agent

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// quoteJoin is what models put between two output lines they quote on one line.
var quoteJoin = regexp.MustCompile(`\s+(?:\||/|\.{3})\s+|\s*…\s*|;\s+`)

// splitJoinedQuotes puts quotes joined on one line on lines of their own. Each of
// them must then be in the tool output, so nothing gets easier to claim.
func splitJoinedQuotes(evidence string) string {
	parts := quoteJoin.Split(strings.TrimSpace(evidence), -1)
	kept := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "\n")
}

// unprovenFact is a claimed observation whose evidence did not hold.
type unprovenFact struct{ key, why string }

// unprovenKey names a fact in ToolSet.unproven.
func unprovenKey(intent int64, summary string) string {
	return strconv.FormatInt(intent, 10) + " " + strings.TrimSpace(summary)
}

const unprovenInstruction = "These facts are saved, but nothing can be concluded from them, so their check would be repeated. If the tool output shows it, send that item once more with the same summary and, as evidence, one to three lines copied exactly from ONE output, each on a line of its own, without labels or comments. It replaces the saved fact."

// replaceFact gives the unproven fact id the evidence of payload. What only the
// first version said stays.
func (t *ToolSet) replaceFact(id int64, payload map[string]any) error {
	n, err := t.ts.GetNode(id)
	if err != nil {
		return err
	}
	var merged map[string]any
	if n == nil || json.Unmarshal(n.Payload, &merged) != nil || merged == nil {
		merged = map[string]any{}
	}
	for _, k := range []string{"evidence", "confidence", "provenance_activity_id", "provenance_note"} {
		delete(merged, k)
	}
	for k, v := range payload {
		merged[k] = v
	}
	raw, err := json.Marshal(merged)
	if err != nil {
		return err
	}
	return t.ts.UpdateNodePayload(id, raw)
}
