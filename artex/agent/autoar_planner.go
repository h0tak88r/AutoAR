package agent

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// What AutoAR changes in the planner's view of its work, and in the order of that work.

// ownPlanning is off until AutoAR's server sets it: ARTEX's tests describe ARTEX's overview.
var ownPlanning atomic.Bool

// SetOwnPlanning switches AutoAR's overview and its order of follow-ups on.
func SetOwnPlanning(on bool) { ownPlanning.Store(on) }

const (
	queueShown = 500 // waiting checks in one overview, far more than a hunt had so far
	queueText  = 120 // characters of the text of each

	overviewRoom = 28_000 // bytes; an answer is cut at 30,000, its frame included
	breakOver    = 24_000 // longer answers may end up in a file, which is read by lines
	lineRoom     = 1_500  // the reader of such a file shows 2,000 characters of a line
)

// overviewOrder is what the planner needs first, down to what is closed. Fields that are
// not listed come after it.
var overviewOrder = []string{
	"frontier_ready", "frontier_open", "done_intents_total", "findings_total", "facts",
	"running_intents", "open_intents", "paused_intents", "paused_intents_total", "paused_intents_error", "paused_work_instruction",
	"hints", "agent_hints", "goals", "goals_total", "open_goals_total", "goals_order", "goals_count_error",
	"open_hypotheses", "open_hypotheses_total", "finding_list",
	"stagnation_warning", "hypothesis_reassessment", "unlocked_chains",
	"recent_facts", "recent_facts_unverified_left_out", "recent_done_intents", "prior_observed_deltas", "prior_falsified_claims",
	"host_cooldowns", "host_budget", "mutation_leases", "planning_continuations", "planning_continuations_error", "coverage",
	"task", "task_credentials", "task_credentials_note", "agent_credentials",
	"capabilities_held", "capabilities_held_total", "capabilities_required", "capabilities_required_total",
	"attack_state", "source_exposure", "related_tasks", "gate_constants", "gate_constants_total",
	"cold_digests", "cold_digests_more", "endpoint_state_digests",
	"capabilities_closed", "capabilities_closed_total", "closed_hypotheses", "closed_hypotheses_total",
}

// overviewShare is the room a field gets before the others had their turn, and overviewText
// how long one text in it may be. A credential is never shortened: half a token is none.
var (
	overviewShare = map[string]int{
		"open_intents": 14_000, "running_intents": 2_500, "hints": 2_500, "goals": 2_000, "open_hypotheses": 2_000, "finding_list": 2_000,
	}
	overviewText = map[string]int{
		"running_intents": 300, "hints": 400, "goals": 300, "task": 600, "stagnation_warning": 800, "hypothesis_reassessment": 800,
		"unlocked_chains": 400, "paused_work_instruction": 400, "task_credentials_note": 600, "task_credentials": 8_000, "agent_credentials": 8_000,
	}
)

const (
	overviewShareElse = 1_500
	overviewTextElse  = 200
	overviewLeftNote  = "entries of these fields that had no place in this answer; node_detail and the list tools have them in full"
)

func orderedKeys[V any](m map[string]V) []string {
	place := func(k string) int {
		if i := slices.Index(overviewOrder, k); i >= 0 {
			return i
		}
		return len(overviewOrder)
	}
	return slices.SortedFunc(maps.Keys(m), func(a, b string) int {
		if d := place(a) - place(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
}

// overviewJSON is one block of the overview in the planner's first message.
func overviewJSON(m map[string]any) ([]byte, error) {
	if !ownPlanning.Load() {
		return json.Marshal(m)
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range orderedKeys(m) {
		raw, err := json.Marshal(m[k])
		if err != nil {
			return nil, err
		}
		if i > 0 {
			b.WriteString(",\n")
		}
		writeKey(&b, k)
		b.Write(raw)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func writeKey(b *bytes.Buffer, key string) {
	name, _ := json.Marshal(key)
	b.Write(name)
	b.WriteByte(':')
}

// overviewFields brings the framed fields of the first message into the same order.
func overviewFields(fields []string) []string {
	if !ownPlanning.Load() {
		return fields
	}
	seen := make(map[string]bool, len(fields))
	for _, f := range fields {
		seen[f] = true
	}
	return orderedKeys(seen)
}

// wholeQueue adds the waiting checks behind the first ones, each with its priority and the
// start of its text: what the planner does not see here, it hands out a second time.
func (t *ToolSet) wholeQueue(out map[string]any, first []*db.Node) {
	shown, ok := out["open_intents"].([]map[string]any)
	if !ownPlanning.Load() || !ok || len(first) == 0 || len(shown) != len(first) {
		return
	}
	for i, n := range first {
		shown[i]["priority"] = n.Priority
	}
	last := first[len(first)-1]
	rest, err := t.ts.FrontierAfter(last.Priority, last.ID, queueShown)
	if err != nil {
		return // frontier_open still has the true number
	}
	for _, n := range rest {
		shown = append(shown, map[string]any{"id": n.ID, "priority": n.Priority, "summary": checkText(graphSummaryOf(n), queueText)})
	}
	out["open_intents"] = shown
}

func graphSummaryOf(n *db.Node) string {
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Summary
}

// goalsNamedRe finds the words with which most checks begin and which tell nothing about them.
var goalsNamedRe = regexp.MustCompile(`(?i)\(?\bserves? goals?\s*#?\d+(?:\s*(?:,|/|&|\(?and)\s*#?\d+\)?)*\s*[;:,—–-]*\s*`)

func checkText(s string, limit int) string {
	return shortText(strings.TrimSpace(goalsNamedRe.ReplaceAllString(s, "")), limit)
}

func shortText(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + "…"
}

func shortTexts(v any, limit int) any {
	switch x := v.(type) {
	case string:
		return shortText(x, limit)
	case []any:
		for i := range x {
			x[i] = shortTexts(x[i], limit)
		}
	case map[string]any:
		for k := range x {
			x[k] = shortTexts(x[k], limit)
		}
	}
	return v
}

// overviewResult answers graph_overview. ARTEX's answer was several times as long as an
// answer may be, and what was cut off were the checks and the hints. Ours stays below that
// length, has them first and says what it left out.
func overviewResult(data map[string]any) (actool.Result, error) {
	if !ownPlanning.Load() {
		return jsonResult(data)
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(fitOverview(fields, overviewRoom)), nil
}

func fitOverview(fields map[string]any, room int) string {
	keys := orderedKeys(fields)
	texts, missing := make([]string, len(keys)), make([]int, len(keys))
	room -= 1_000 // the brackets, and the list of what was left out
	place := func(i, share int) {
		text, left := fitJSON(fields[keys[i]], min(share, room))
		if text == "" {
			missing[i] = left
			return
		}
		texts[i], missing[i] = text, left
		room -= len(text) + len(keys[i]) + len(`"":,`+"\n")
	}
	for i, k := range keys {
		share, ok := overviewShare[k]
		if !ok {
			share = overviewShareElse
		}
		if k == "open_intents" {
			fields[k] = queueRows(fields[k], min(share, room))
		} else {
			limit, ok := overviewText[k]
			if !ok {
				limit = overviewTextElse
			}
			fields[k] = shortTexts(fields[k], limit)
		}
		place(i, share)
	}
	// What the others did not need goes to those that did not fit, in the same order.
	for i := range keys {
		if missing[i] > 0 && room > 200 {
			if texts[i] != "" {
				room += len(texts[i]) + len(keys[i]) + len(`"":,`+"\n")
			}
			place(i, room)
		}
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	left := map[string]any{}
	for i, k := range keys {
		if missing[i] > 0 {
			left[k] = missing[i]
		}
		if texts[i] != "" {
			writeKey(&b, k)
			b.WriteString(texts[i])
			b.WriteString(",\n")
		}
	}
	if len(left) > 0 {
		left["note"] = overviewLeftNote
	}
	writeKey(&b, "left_out")
	raw, _ := json.Marshal(left)
	b.Write(raw)
	b.WriteString("\n}")
	return b.String()
}

// queueRows makes the texts of the waiting checks as short as it takes to name every one.
func queueRows(v any, room int) any {
	checks, _ := v.([]any)
	rows := make([]any, 0, len(checks))
	for _, limit := range []int{queueText, 80, 40, 0} {
		rows = rows[:0]
		size := 0
		for _, c := range checks {
			check, _ := c.(map[string]any)
			row := map[string]any{"id": check["id"], "priority": check["priority"]}
			if text, _ := check["summary"].(string); limit > 0 {
				row["summary"] = checkText(text, limit)
			}
			raw, _ := json.Marshal(row)
			size += len(raw) + len(",\n")
			rows = append(rows, row)
		}
		if size < room {
			break
		}
	}
	return rows
}

// fitJSON writes v in at most room bytes, with one entry of a long list or object on each
// line, and counts the entries that did not fit. No text means that nothing did.
func fitJSON(v any, room int) (string, int) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", 1
	}
	if len(raw) <= min(room, lineRoom) {
		return string(raw), 0
	}
	var b bytes.Buffer
	left, wrote := 0, false
	next := func() {
		if wrote {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
		wrote = true
	}
	switch x := v.(type) {
	case []any:
		b.WriteByte('[')
		for _, e := range x {
			one, err := json.Marshal(e)
			if err != nil || b.Len()+len(one)+len(",\n\n]") > room {
				left++
				continue
			}
			next()
			b.Write(one)
		}
		b.WriteString("\n]")
	case map[string]any:
		b.WriteByte('{')
		for _, k := range orderedKeys(x) {
			text, n := fitJSON(x[k], room-b.Len()-len(k)-len(`,"":`+"\n\n}"))
			left += n
			if text == "" {
				continue
			}
			next()
			writeKey(&b, k)
			b.WriteString(text)
		}
		b.WriteString("\n}")
	default:
		if len(raw) <= room {
			return string(raw), 0
		}
	}
	if !wrote {
		return "", max(left, 1)
	}
	return b.String(), left
}

// ownLines breaks a long answer into lines, one entry on each: it goes to a file, and the
// agent that reads it back sees only the start of a long line.
func ownLines(raw []byte) []byte {
	if !ownPlanning.Load() || len(raw) <= breakOver {
		return raw
	}
	var b bytes.Buffer
	breakLines(&b, raw)
	return b.Bytes()
}

func breakLines(b *bytes.Buffer, raw []byte) {
	if len(raw) <= lineRoom || raw[0] != '{' && raw[0] != '[' {
		b.Write(raw)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	b.WriteByte(raw[0])
	for first := true; dec.More(); first = false {
		if !first {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
		if raw[0] == '{' {
			key, _ := dec.Token()
			name, _ := key.(string)
			writeKey(b, name)
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return // not reached: the text comes from json.Marshal
		}
		breakLines(b, v)
	}
	b.WriteByte('\n')
	b.WriteByte(raw[len(raw)-1])
}

// workUnderway is how many checks run or wait from which "too shallow" says nothing: what
// looks like jumping between surfaces is then only the work of several workers side by side.
const workUnderway = 4

func enoughUnderway(active []*db.Node) bool {
	n := 0
	for _, in := range active {
		if in != nil && (in.State == "open" || in.State == "running") {
			n++
		}
	}
	return n >= workUnderway
}

// orVerifiedFact counts a fact that a worker verified as a result, as the other warning does.
func orVerifiedFact(in ReassessmentInput, found func(intentID int64, host string) bool) func(int64, string) bool {
	var last int64
	verified := map[int64]bool{}
	for _, f := range in.Facts {
		var p map[string]any
		if isInactiveChainNode(f) || json.Unmarshal(f.Payload, &p) != nil || isNonObservationFact(f, p) || isUntrustedFactProvenance(f, p) {
			continue
		}
		if outcome, _ := p["outcome"].(string); strings.EqualFold(strings.TrimSpace(outcome), "verified") {
			verified[f.ID], last = true, max(last, f.ID)
		}
	}
	return func(intentID int64, host string) bool {
		return last > intentID || found(intentID, host) ||
			slices.ContainsFunc(in.YieldsOf[intentID], func(id int64) bool { return verified[id] })
	}
}

// oneWarning leaves "go deeper" out while "go elsewhere" stands.
func oneWarning(r *HypothesisReassessment, elsewhere bool) *HypothesisReassessment {
	if elsewhere && r != nil && r.Mode == reassessmentModeShallowSwitching {
		return nil
	}
	return r
}

const (
	followUpFloor    = 8 // least priority of a check that comes from a finding
	followUpsWaiting = 3 // such checks that wait at a time, for each finding
)

// followUpPriority is the priority of a new check. One that comes from a finding of this
// hunt goes before ordinary work, since the next bug is most often beside the last one; only
// a few at a time for each finding, so that one finding does not take the whole queue. One that
// was put aside as no bug, a duplicate or not wanted lifts nothing.
func (t *ToolSet) followUpPriority(parents []int64, priority int) int {
	if !ownPlanning.Load() || priority >= followUpFloor {
		return priority
	}
	for _, id := range parents {
		n, err := t.ts.GetNode(id) // of this hunt only
		if err != nil || n == nil || n.Kind != db.KindFinding || findingTriageBlocksGoal(findingPayloadStatus(n)) {
			continue
		}
		if waiting, err := t.ts.WaitingFollowUps(id, followUpFloor); err == nil && waiting < followUpsWaiting {
			return followUpFloor
		}
	}
	return priority
}
