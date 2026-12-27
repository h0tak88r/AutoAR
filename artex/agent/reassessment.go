package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	reassessmentWindowSize          = 8
	reassessmentFixationMinAttempts = 3
	reassessmentFixationRecency     = 3
	reassessmentShallowMinRun       = 4
	reassessmentMaxFalsifiedClaims  = 2
	reassessmentMaxAlternatives     = 3
	reassessmentMaxLeads            = 3
	reassessmentMaxBytes            = 800
	reassessmentFrontierFetchLimit  = 25
)

const (
	reassessmentModeSingleRouteFixation = "single_route_fixation"
	reassessmentModeShallowSwitching    = "shallow_switching"
)

// HypothesisReassessment is a compact, strictly bounded advisory signal emitted
// in planner graph_overview snapshots when recent completed intents exhibit
// non-convergence: either single-route fixation or shallow-switching past
// unpursued worker debrief leads. It never stops or kills a task automatically.
type HypothesisReassessment struct {
	Mode               string   `json:"mode"`
	Host               string   `json:"host,omitempty"`
	Route              string   `json:"route,omitempty"`
	Vector             string   `json:"vector,omitempty"`
	Attempts           int      `json:"attempts"`
	FalsifiedClaims    []string `json:"falsified_claims,omitempty"`
	OrthogonalFrontier []string `json:"orthogonal_frontier,omitempty"`
	UnpursuedLeads     []string `json:"unpursued_leads,omitempty"`
	Directive          string   `json:"directive"`
}

// ReassessmentInput holds the authoritative graph snapshot inputs needed to
// detect planner fixation or shallow-switching.
type ReassessmentInput struct {
	DoneIntents    []*db.Node
	ActiveIntents  []*db.Node
	Facts          []*db.Node
	Findings       []*db.Node
	Debriefs       map[int64]*Debrief
	ParentsOf      map[int64][]int64
	YieldsOf       map[int64][]int64
	FrontierCells  []db.FrontierCell
	ViewIncomplete bool
}

type intentSignature struct {
	Host   string
	Route  string
	Vector string
}

func (s intentSignature) key() string {
	rv := s.routeOrVector()
	if rv == "" {
		return ""
	}
	return s.Host + "\x00" + rv
}

func (s intentSignature) routeOrVector() string {
	switch {
	case s.Route != "" && s.Vector != "":
		return s.Route + "|" + s.Vector
	case s.Route != "":
		return s.Route
	case s.Vector != "":
		return s.Vector
	default:
		return ""
	}
}

type reassessmentIntentEntry struct {
	node             *db.Node
	summary          string
	lowSummary       string
	sig              intentSignature
	sigKey           string
	producedNewDelta bool
}

var (
	reassessmentUUIDRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reassessmentHexRe     = regexp.MustCompile(`^[0-9a-f]{16,}$`)
	reassessmentNumericRe = regexp.MustCompile(`^[0-9]+$`)
)

var reassessmentNonRoutePrefixes = []string{
	"/opt/", "/usr/", "/bin/", "/sbin/", "/dev/", "/tmp/", "/var/tmp/", "/proc/", "/sys/",
}

var reassessmentGenericTokens = map[string]bool{
	"this": true, "that": true, "with": true, "from": true, "into": true, "over": true,
	"when": true, "then": true, "than": true, "have": true, "were": true, "been": true,
	"only": true, "also": true, "same": true, "more": true, "less": true, "some": true,
	"test": true, "check": true, "probe": true, "verify": true, "inspect": true, "target": true,
	"route": true, "path": true, "endpoint": true, "request": true, "response": true,
	"status": true, "code": true, "header": true, "headers": true, "body": true,
	"cookie": true, "cookies": true, "redirect": true, "field": true, "value": true,
	"values": true, "param": true, "parameter": true, "parameters": true, "changed": true,
	"change": true, "returned": true, "returns": true, "observed": true, "delta": true,
	"pivot": true, "next": true, "step": true, "http": true, "https": true, "json": true,
	"html": true, "text": true, "server": true, "client": true, "error": true,
	"different": true, "baseline": true, "input": true, "output": true, "attempt": true,
}

func isCompletedReassessmentState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "done", "blocked", "exhausted":
		return true
	}
	return false
}

func isActiveReassessmentState(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "open", "running", "paused":
		return true
	}
	return false
}

// detectHypothesisReassessment evaluates recent completed intents for
// single-route fixation (Mode 1) and shallow-switching (Mode 2).
// It returns nil when the authoritative view is incomplete or no trigger holds.
func detectHypothesisReassessment(in ReassessmentInput) *HypothesisReassessment {
	if in.ViewIncomplete {
		return nil
	}

	// Collect active completed intents sorted chronologically (oldest -> newest).
	doneNodes := make([]*db.Node, 0, len(in.DoneIntents))
	for _, n := range in.DoneIntents {
		if isInactiveChainNode(n) || !isCompletedReassessmentState(n.State) {
			continue
		}
		doneNodes = append(doneNodes, n)
	}
	if len(doneNodes) < reassessmentFixationMinAttempts {
		return nil
	}
	sort.Slice(doneNodes, func(i, j int) bool { return doneNodes[i].ID < doneNodes[j].ID })
	if len(doneNodes) > reassessmentWindowSize {
		doneNodes = doneNodes[len(doneNodes)-reassessmentWindowSize:]
	}

	// Build actionable verified progress points (confirmed actionable findings
	// and verified held capabilities with trusted provenance).
	type gainPoint struct {
		id   int64
		host string
	}
	var gains []gainPoint
	gainIDs := map[int64]bool{}
	for _, fd := range in.Findings {
		if isInactiveChainNode(fd) {
			continue
		}
		var p map[string]any
		if json.Unmarshal(fd.Payload, &p) != nil {
			continue
		}
		if st, _ := p["status"].(string); st == "false_positive" || st == "duplicate" || st == "ignored" {
			continue
		}
		if isUntrustedFactProvenance(fd, p) {
			continue
		}
		summ, _ := p["summary"].(string)
		gains = append(gains, gainPoint{id: fd.ID, host: extractFindingHost(p, summ)})
		gainIDs[fd.ID] = true
	}
	for _, f := range in.Facts {
		if isInactiveChainNode(f) {
			continue
		}
		capP, ok := isCapabilityNode(f)
		if !ok || capP.Status != "held" || !capP.Verified {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		if isUntrustedFactProvenance(f, p) {
			continue
		}
		gains = append(gains, gainPoint{id: f.ID, host: extractFirstHost(capP.Object + " " + capP.Evidence)})
		gainIDs[f.ID] = true
	}

	intentYieldedGain := func(intentID int64) bool {
		for _, yid := range in.YieldsOf[intentID] {
			if gainIDs[yid] {
				return true
			}
		}
		return false
	}
	hasFindingSince := func(intentID int64, host string) bool {
		if intentYieldedGain(intentID) {
			return true
		}
		for _, g := range gains {
			if g.id <= intentID {
				continue
			}
			if host == "" || g.host == "" || g.host == host {
				return true
			}
		}
		return false
	}

	// Build chronological window entries and track genuine new ObservedDeltas.
	window := make([]reassessmentIntentEntry, 0, len(doneNodes))
	seenDeltas := map[string]bool{}
	for _, n := range doneNodes {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summ, _ := p["summary"].(string)
		sig := extractIntentSignature(p, summ)
		sigKey := sig.key()
		if sigKey == "" {
			if hypID := extractIntentHypothesisID(p); hypID > 0 {
				sigKey = fmt.Sprintf("%s\x00hyp:%d", sig.Host, hypID)
			} else if fp := normalizeDirection(summ); fp != "" {
				sigKey = sig.Host + "\x00" + fp
			}
		}
		entry := reassessmentIntentEntry{
			node:       n,
			summary:    summ,
			lowSummary: strings.ToLower(summ),
			sig:        sig,
			sigKey:     sigKey,
		}
		if d := in.Debriefs[n.ID]; d != nil {
			for _, delta := range d.ObservedDeltas {
				key := normalizeDeltaKey(delta)
				if key == "" {
					continue
				}
				if !seenDeltas[key] {
					seenDeltas[key] = true
					entry.producedNewDelta = true
				}
			}
		}
		window = append(window, entry)
	}

	// Mode 1: single_route_fixation.
	if res := detectSingleRouteFixation(window, in, hasFindingSince); res != nil {
		return boundHypothesisReassessment(res, reassessmentMaxBytes)
	}

	// Mode 2: shallow_switching.
	if res := detectShallowSwitching(window, in, orVerifiedFact(in, hasFindingSince)); res != nil { // AutoAR
		return boundHypothesisReassessment(res, reassessmentMaxBytes)
	}

	return nil
}

func detectSingleRouteFixation(window []reassessmentIntentEntry, in ReassessmentInput, hasFindingSince func(int64, string) bool) *HypothesisReassessment {
	type groupEntry struct {
		idx   int
		entry reassessmentIntentEntry
	}
	groups := map[string][]groupEntry{}
	var order []string
	for idx, e := range window {
		if e.sigKey == "" {
			continue
		}
		if _, ok := groups[e.sigKey]; !ok {
			order = append(order, e.sigKey)
		}
		groups[e.sigKey] = append(groups[e.sigKey], groupEntry{idx: idx, entry: e})
	}

	type candidate struct {
		sigKey       string
		sig          intentSignature
		unproductive []reassessmentIntentEntry
		lastIdx      int
	}
	var best *candidate
	minRecentIdx := len(window) - reassessmentFixationRecency
	if minRecentIdx < 0 {
		minRecentIdx = 0
	}

	for _, key := range order {
		items := groups[key]
		if len(items) < reassessmentFixationMinAttempts {
			continue
		}
		// Count trailing unproductive attempts on this canonical signature.
		var trailing []reassessmentIntentEntry
		for i := len(items) - 1; i >= 0; i-- {
			it := items[i].entry
			if it.producedNewDelta {
				break
			}
			if hasFindingSince(it.node.ID, it.sig.Host) {
				break
			}
			trailing = append(trailing, it)
		}
		if len(trailing) < reassessmentFixationMinAttempts {
			continue
		}
		lastIdx := items[len(items)-1].idx
		if lastIdx < minRecentIdx {
			// The planner already moved away from this route several intents ago.
			continue
		}
		cand := &candidate{
			sigKey:       key,
			sig:          items[len(items)-1].entry.sig,
			unproductive: trailing, // newest first
			lastIdx:      lastIdx,
		}
		if best == nil ||
			cand.lastIdx > best.lastIdx ||
			(cand.lastIdx == best.lastIdx && len(cand.unproductive) > len(best.unproductive)) ||
			(cand.lastIdx == best.lastIdx && len(cand.unproductive) == len(best.unproductive) && cand.sigKey < best.sigKey) {
			best = cand
		}
	}
	if best == nil {
		return nil
	}

	// Collect deduplicated falsified claims from the unproductive intents' debriefs (newest first).
	claims := make([]string, 0, reassessmentMaxFalsifiedClaims)
	seenClaims := map[string]bool{}
	for _, it := range best.unproductive {
		d := in.Debriefs[it.node.ID]
		if d == nil {
			continue
		}
		for _, fc := range d.FalsifiedClaims {
			txt := sanitizeReassessmentText(fc.Claim, 110)
			if txt == "" || isDebriefEmptyMarker(txt) {
				continue
			}
			norm := strings.ToLower(txt)
			if seenClaims[norm] {
				continue
			}
			seenClaims[norm] = true
			claims = append(claims, txt)
			if len(claims) >= reassessmentMaxFalsifiedClaims {
				break
			}
		}
		if len(claims) >= reassessmentMaxFalsifiedClaims {
			break
		}
	}

	orthogonal := selectOrthogonalFrontierCells(in.FrontierCells, best.sig, reassessmentMaxAlternatives)
	directive := fmt.Sprintf("Reassess hypothesis: %d unproductive attempts on this route/vector; pause this angle, review falsified claims, and pivot to a distinct surface, actor, or vulnerability class.", len(best.unproductive))
	if len(orthogonal) > 0 {
		directive = fmt.Sprintf("Reassess hypothesis: %d unproductive attempts on this route/vector; pause this angle, review falsified claims, and pivot to an orthogonal open frontier cell.", len(best.unproductive))
	}

	return &HypothesisReassessment{
		Mode:               reassessmentModeSingleRouteFixation,
		Host:               sanitizeReassessmentText(best.sig.Host, 80),
		Route:              sanitizeReassessmentText(best.sig.Route, 80),
		Vector:             sanitizeReassessmentText(best.sig.Vector, 40),
		Attempts:           len(best.unproductive),
		FalsifiedClaims:    claims,
		OrthogonalFrontier: orthogonal,
		Directive:          directive,
	}
}

func detectShallowSwitching(window []reassessmentIntentEntry, in ReassessmentInput, hasFindingSince func(int64, string) bool) *HypothesisReassessment {
	if len(window) < reassessmentShallowMinRun || enoughUnderway(in.ActiveIntents) { // AutoAR
		return nil
	}

	// Count trailing consecutive completed intents with distinct signatures and 0 findings.
	seenSigs := map[string]bool{}
	streakStart := len(window)
	for i := len(window) - 1; i >= 0; i-- {
		e := window[i]
		if e.sigKey == "" || seenSigs[e.sigKey] {
			break
		}
		if hasFindingSince(e.node.ID, "") {
			break
		}
		seenSigs[e.sigKey] = true
		streakStart = i
	}
	streakLen := len(window) - streakStart
	if streakLen < reassessmentShallowMinRun {
		return nil
	}

	// Prepare active intents for follow-up detection.
	activeEntries := make([]reassessmentIntentEntry, 0, len(in.ActiveIntents))
	for _, n := range in.ActiveIntents {
		if isInactiveChainNode(n) || !isActiveReassessmentState(n.State) {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		summ, _ := p["summary"].(string)
		sig := extractIntentSignature(p, summ)
		activeEntries = append(activeEntries, reassessmentIntentEntry{
			node:       n,
			summary:    summ,
			lowSummary: strings.ToLower(summ),
			sig:        sig,
			sigKey:     sig.key(),
		})
	}

	type leadCandidate struct {
		isDelta    bool
		wasSkipped bool
		hasTraffic bool
		srcID      int64
		order      int
		label      string
		dedupKey   string
	}
	var candidates []leadCandidate
	orderSeq := 0

	for idx, src := range window {
		d := in.Debriefs[src.node.ID]
		if d == nil {
			continue
		}
		followUps := make([]reassessmentIntentEntry, 0, len(window)-idx-1+len(activeEntries))
		for j := idx + 1; j < len(window); j++ {
			followUps = append(followUps, window[j])
		}
		for _, act := range activeEntries {
			if act.node.ID == 0 || act.node.ID > src.node.ID {
				followUps = append(followUps, act)
			}
		}
		wasSkipped := idx < len(window)-1

		for _, delta := range d.ObservedDeltas {
			if strings.TrimSpace(delta.Delta) == "" || isDebriefEmptyMarker(delta.Delta) {
				continue
			}
			if isDebriefLeadPursued(src, true, delta.Delta, delta.Field, delta.Evidence, followUps, in.ParentsOf, in.YieldsOf) {
				continue
			}
			cleanDelta := sanitizeReassessmentText(delta.Delta, 95)
			if cleanDelta == "" {
				continue
			}
			cleanField := sanitizeReassessmentText(delta.Field, 40)
			label := fmt.Sprintf("[delta #%d] %s", src.node.ID, cleanDelta)
			if cleanField != "" {
				label += " (field: " + cleanField + ")"
			}
			orderSeq++
			candidates = append(candidates, leadCandidate{
				isDelta:    true,
				wasSkipped: wasSkipped,
				hasTraffic: len(delta.ExchangeIDs) > 0,
				srcID:      src.node.ID,
				order:      orderSeq,
				label:      label,
				dedupKey:   "delta\x00" + strings.ToLower(cleanDelta) + "\x00" + strings.ToLower(cleanField),
			})
		}

		for _, pivot := range d.AdjacentPivots {
			if strings.TrimSpace(pivot.Pivot) == "" || isDebriefEmptyMarker(pivot.Pivot) {
				continue
			}
			if isDebriefLeadPursued(src, false, pivot.Pivot, "", pivot.Reason, followUps, in.ParentsOf, in.YieldsOf) {
				continue
			}
			cleanPivot := sanitizeReassessmentText(pivot.Pivot, 105)
			if cleanPivot == "" {
				continue
			}
			label := fmt.Sprintf("[pivot #%d] %s", src.node.ID, cleanPivot)
			orderSeq++
			candidates = append(candidates, leadCandidate{
				isDelta:    false,
				wasSkipped: wasSkipped,
				hasTraffic: len(pivot.ExchangeIDs) > 0,
				srcID:      src.node.ID,
				order:      orderSeq,
				label:      label,
				dedupKey:   "pivot\x00" + strings.ToLower(cleanPivot),
			})
		}
	}

	if len(candidates) == 0 {
		return nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].isDelta != candidates[j].isDelta {
			return candidates[i].isDelta
		}
		if candidates[i].wasSkipped != candidates[j].wasSkipped {
			return candidates[i].wasSkipped
		}
		if candidates[i].hasTraffic != candidates[j].hasTraffic {
			return candidates[i].hasTraffic
		}
		if candidates[i].srcID != candidates[j].srcID {
			return candidates[i].srcID > candidates[j].srcID
		}
		return candidates[i].order < candidates[j].order
	})

	leads := make([]string, 0, reassessmentMaxLeads)
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c.dedupKey] {
			continue
		}
		seen[c.dedupKey] = true
		leads = append(leads, c.label)
		if len(leads) >= reassessmentMaxLeads {
			break
		}
	}
	if len(leads) == 0 {
		return nil
	}

	return &HypothesisReassessment{
		Mode:           reassessmentModeShallowSwitching,
		Attempts:       streakLen,
		UnpursuedLeads: leads,
		Directive:      fmt.Sprintf("Reassess hypothesis: %d consecutive single-shot switches yielded 0 findings while recorded deltas/pivots remain unpursued; deepen one lead above instead of switching surfaces again.", streakLen),
	}
}

func isDebriefLeadPursued(
	src reassessmentIntentEntry,
	isDelta bool,
	primaryText, fieldText, secondaryText string,
	followUps []reassessmentIntentEntry,
	parentsOf, yieldsOf map[int64][]int64,
) bool {
	if len(followUps) == 0 {
		return false
	}

	// Build ancestor set anchored to src (src itself and any fact/node yielded by src).
	srcNodes := map[int64]bool{src.node.ID: true}
	for _, yid := range yieldsOf[src.node.ID] {
		srcNodes[yid] = true
	}

	combined := strings.TrimSpace(primaryText + " " + fieldText + " " + secondaryText)
	leadHost := extractFirstHost(combined)
	if leadHost == "" {
		leadHost = src.sig.Host
	}
	leadRoute := extractRouteFromText(primaryText + " " + fieldText)
	if leadRoute == "" && isDelta {
		// Observed deltas are anchored to the source intent's route when not
		// naming a different path explicitly.
		leadRoute = src.sig.Route
	}
	fieldLeaf := extractSpecificFieldLeaf(fieldText)
	leadTokens := extractDistinctiveTokens(primaryText + " " + fieldText)

	for _, fu := range followUps {
		for _, pid := range parentsOf[fu.node.ID] {
			if srcNodes[pid] {
				return true
			}
		}
		if leadHost != "" && fu.sig.Host != "" && leadHost != fu.sig.Host {
			continue
		}
		if leadRoute != "" && fu.sig.Route != "" && leadRoute == fu.sig.Route {
			return true
		}
		if fieldLeaf != "" && strings.Contains(fu.lowSummary, fieldLeaf) {
			return true
		}
		if len(leadTokens) > 0 {
			matches := 0
			for _, tok := range leadTokens {
				if strings.Contains(fu.lowSummary, tok) {
					matches++
				}
			}
			needed := 2
			if len(leadTokens) == 1 {
				needed = 1
			}
			if matches >= needed {
				return true
			}
		}
	}
	return false
}

func selectOrthogonalFrontierCells(cells []db.FrontierCell, fixated intentSignature, limit int) []string {
	if len(cells) == 0 || limit <= 0 {
		return nil
	}
	type rankedCell struct {
		score int
		label string
	}
	var ranked []rankedCell
	seen := map[string]bool{}
	for _, c := range cells {
		if strings.ToLower(strings.TrimSpace(c.State)) != db.FrontierStateUntested {
			continue
		}
		cellHost := extractFirstHost(c.Surface)
		if cellHost == "" {
			cellHost = normalizeChainHost(c.Surface)
		}
		cellRoute := extractRouteFromText(c.Surface)
		cellVector := classifyVectorFamily(c.RiskArea + " " + c.Vector)
		if cellVector == "" {
			cellVector = normalizeMetadataVector(c.RiskArea)
		}

		sameHost := fixated.Host == "" || cellHost == "" || cellHost == fixated.Host
		sameRoute := fixated.Route != "" && cellRoute != "" && cellRoute == fixated.Route
		sameVector := fixated.Vector != "" && cellVector != "" && cellVector == fixated.Vector

		// Skip cells that match the fixated (host, route/vector) angle.
		if sameHost {
			if fixated.Route != "" && sameRoute && (fixated.Vector == "" || cellVector == "" || sameVector) {
				continue
			}
			if fixated.Route == "" && sameVector {
				continue
			}
		}

		// Rank orthogonal cells: prefer non-stalled cells that differ in both
		// risk class and route/surface, then different risk class, then different route.
		score := 0
		if !c.Stalled && c.StagnationCount == 0 {
			score += 10
		}
		if !sameVector && cellVector != "" {
			score += 4
		}
		if !sameRoute && cellRoute != "" {
			score += 3
		}
		if !sameHost && cellHost != "" {
			score += 1
		}

		label := formatCompactFrontierCell(c)
		if label == "" {
			continue
		}
		dedup := strings.ToLower(label)
		if seen[dedup] {
			continue
		}
		seen[dedup] = true
		ranked = append(ranked, rankedCell{score: score, label: label})
	}
	if len(ranked) == 0 {
		return nil
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].label < ranked[j].label
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	out := make([]string, len(ranked))
	for i, r := range ranked {
		out[i] = r.label
	}
	return out
}

func formatCompactFrontierCell(c db.FrontierCell) string {
	risk := sanitizeReassessmentText(c.RiskArea, 32)
	surf := sanitizeReassessmentText(c.Surface, 64)
	if risk == "" && surf == "" {
		return ""
	}
	base := risk
	if surf != "" {
		if base != "" {
			base += " @ " + surf
		} else {
			base = surf
		}
	}
	if vec := sanitizeReassessmentText(c.Vector, 24); vec != "" {
		base += " [" + vec + "]"
	}
	if actor := sanitizeReassessmentText(c.Actor, 20); actor != "" {
		base += " [actor=" + actor + "]"
	}
	return base
}

func extractIntentSignature(p map[string]any, summary string) intentSignature {
	host := extractIntentHost(p, summary)
	route := extractIntentRoute(p, summary)
	vector := extractIntentVector(p, summary)
	return intentSignature{
		Host:   host,
		Route:  route,
		Vector: vector,
	}
}

func extractIntentHypothesisID(p map[string]any) int64 {
	if p == nil {
		return 0
	}
	switch v := p["hypothesis_id"].(type) {
	case float64:
		if v > 0 {
			return int64(v)
		}
	case int64:
		if v > 0 {
			return v
		}
	case int:
		if v > 0 {
			return int64(v)
		}
	}
	return 0
}

func extractIntentRoute(p map[string]any, summary string) string {
	if p != nil {
		if scopeMap, ok := p["observation_scope"].(map[string]any); ok {
			if raw, _ := scopeMap["path"].(string); raw != "" {
				if norm := normalizeRoutePath(raw); norm != "" {
					return norm
				}
			}
		}
		for _, key := range []string{"path", "route", "endpoint", "surface", "url"} {
			if raw, _ := p[key].(string); raw != "" {
				if norm := extractRouteFromText(raw); norm != "" {
					return norm
				}
				if strings.HasPrefix(strings.TrimSpace(raw), "/") {
					if norm := normalizeRoutePath(raw); norm != "" {
						return norm
					}
				}
			}
		}
	}
	return extractRouteFromText(summary)
}

func extractRouteFromText(text string) string {
	fields := strings.Fields(text)
	// Pass 1: explicit URL with scheme.
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				if norm := normalizeRoutePath(u.Path); norm != "" {
					return norm
				}
			}
		}
	}
	// Pass 2: schemeless host/path token (e.g. router.test/wifi_settings).
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if parseSchemelessHostToken(tok) != "" {
			if slash := strings.IndexByte(tok, '/'); slash >= 0 {
				if norm := normalizeRoutePath(tok[slash:]); norm != "" {
					return norm
				}
			}
		}
	}
	// Pass 3: standalone /path token (excluding local tool/system paths).
	for _, raw := range fields {
		tok := strings.Trim(raw, ".,;:'\"()[]{}")
		if !strings.HasPrefix(tok, "/") || len(tok) < 2 {
			continue
		}
		if strings.HasPrefix(tok, "//") {
			continue
		}
		low := strings.ToLower(tok)
		skip := false
		for _, pref := range reassessmentNonRoutePrefixes {
			if strings.HasPrefix(low, pref) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if norm := normalizeRoutePath(tok); norm != "" {
			return norm
		}
	}
	return ""
}

func normalizeRoutePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if cut := strings.IndexAny(s, "?#"); cut >= 0 {
		s = s[:cut]
	}
	s = strings.TrimRight(s, ".,;:'\"()[]{}")
	if s == "" || !strings.HasPrefix(s, "/") {
		return ""
	}
	parts := strings.Split(s, "/")
	norm := make([]string, 0, len(parts))
	for _, rawSeg := range parts {
		if rawSeg == "" {
			continue
		}
		lowSeg := strings.ToLower(rawSeg)
		switch {
		case reassessmentNumericRe.MatchString(lowSeg),
			reassessmentUUIDRe.MatchString(lowSeg),
			reassessmentHexRe.MatchString(lowSeg):
			norm = append(norm, ":id")
		default:
			// Redact before case-folding so case-sensitive credential patterns
			// (such as AKIA/ASIA access keys) are caught prior to display.
			norm = append(norm, strings.ToLower(redactDebriefText(rawSeg)))
		}
	}
	if len(norm) == 0 {
		return "/"
	}
	return "/" + strings.Join(norm, "/")
}

func extractIntentVector(p map[string]any, summary string) string {
	if p != nil {
		for _, key := range []string{"risk_area", "vector", "vulnclass", "vuln_class", "category"} {
			if raw, _ := p[key].(string); strings.TrimSpace(raw) != "" {
				if cls := classifyVectorFamily(raw); cls != "" {
					return cls
				}
				if norm := normalizeMetadataVector(raw); norm != "" {
					return norm
				}
			}
		}
	}
	return classifyVectorFamily(summary)
}

func normalizeMetadataVector(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || genericVulnClasses[s] {
		return ""
	}
	s = strings.ReplaceAll(s, " ", "_")
	s = strings.ReplaceAll(s, "-", "_")
	return s
}

func classifyVectorFamily(text string) string {
	low := stripNonConfirmedRCEMentions(strings.ToLower(strings.TrimSpace(text)))
	if low == "" {
		return ""
	}
	switch {
	case containsWord(low, "ssrf") || containsAny(low, "server-side request forgery", "server_side_request_forgery", "dns rebinding", "metadata pivot"):
		return "ssrf"
	case containsWord(low, "sqli") || containsAny(low, "sql injection", "sql_injection", "nosql injection", "nosql_injection"):
		return "sqli"
	case containsWord(low, "lfi", "xxe") || containsAny(low, "path traversal", "path_traversal", "directory traversal", "directory_traversal", "arbitrary file read", "file_read", "file read", "xml external entity"):
		return "file_read"
	case containsWord(low, "rce", "cmdi", "ssti") || containsAny(low, "command injection", "command_injection", "code execution", "code_execution", "template injection", "template_injection", "deserialization"):
		return "rce"
	case containsWord(low, "xss") || containsAny(low, "cross-site scripting", "cross_site_scripting"):
		return "xss"
	case containsWord(low, "bola", "idor", "bfla") || containsAny(low, "broken object", "broken_object", "broken function", "broken_function", "cross-tenant", "cross_tenant", "idor_bola"):
		return "bola"
	case containsWord(low, "csrf", "xsrf") || containsAny(low, "cross-site request forgery", "cross_site_request_forgery"):
		return "csrf"
	case containsAny(low, "file upload", "file_upload", "unrestricted file", "unrestricted_file", "webshell", "polyglot") || containsWord(low, "upload"):
		return "upload"
	case containsWord(low, "jwt", "oauth", "mfa", "authn") || containsAny(low, "auth bypass", "authn_bypass", "authentication bypass", "session forge", "session hijack", "login bypass", "password reset", "privilege escalation", "priv_esc"):
		return "authn"
	case containsWord(low, "graphql") || containsAny(low, "introspection"):
		return "graphql"
	case containsWord(low, "toctou") || containsAny(low, "race condition", "race_condition"):
		return "race"
	case containsAny(low, "request smuggling", "request_smuggling", "http desync", "cl.te", "te.cl"):
		return "smuggling"
	case containsWord(low, "rag", "llm", "mcp") || containsAny(low, "prompt injection", "prompt_injection"):
		return "ai_prompt"
	case containsWord(low, "cors") || containsAny(low, "cross-origin"):
		return "cors"
	case containsAny(low, "open redirect", "open_redirect"):
		return "open_redirect"
	case containsAny(low, "route_discovery", "route discovery", "directory enum", "wordlist", "fingerprint", "port scan", "subdomain"):
		return "recon"
	default:
		return ""
	}
}

func normalizeDeltaKey(d DebriefDelta) string {
	txt := strings.ToLower(strings.Join(strings.Fields(d.Delta), " "))
	if txt == "" || isDebriefEmptyMarker(txt) {
		return ""
	}
	field := strings.ToLower(strings.Join(strings.Fields(d.Field), " "))
	return txt + "\x00" + field
}

func extractSpecificFieldLeaf(field string) string {
	s := strings.ToLower(strings.TrimSpace(field))
	if s == "" {
		return ""
	}
	// Strip prefixes such as "header:", "json:", "cookie:", "query:", "body:".
	if idx := strings.LastIndexAny(s, ":."); idx >= 0 && idx+1 < len(s) {
		s = strings.TrimSpace(s[idx+1:])
	}
	s = strings.Trim(s, "[]()\"'`")
	if len(s) < 3 || reassessmentGenericTokens[s] {
		return ""
	}
	return s
}

func extractDistinctiveTokens(text string) []string {
	low := strings.ToLower(text)
	raw := strings.FieldsFunc(low, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' && r != '/'
	})
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, tok := range raw {
		tok = strings.Trim(tok, "-_/")
		if len(tok) < 4 || reassessmentGenericTokens[tok] || seen[tok] {
			continue
		}
		if reassessmentNumericRe.MatchString(tok) {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func sanitizeReassessmentText(s string, maxRunes int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	s = redactDebriefText(s)
	s = dataMarkerNeutraliser.Replace(s)
	s = quoteHookRefusals(s)
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		s = string([]rune(s)[:maxRunes]) + "..."
		s = dataMarkerNeutraliser.Replace(s)
	}
	return strings.TrimSpace(s)
}

// boundHypothesisReassessment enforces a hard upper bound on the serialized
// JSON size of HypothesisReassessment so the advisory block stays compact.
func boundHypothesisReassessment(r *HypothesisReassessment, maxBytes int) *HypothesisReassessment {
	if r == nil || maxBytes <= 0 {
		return r
	}
	fits := func() bool {
		b, err := json.Marshal(r)
		return err == nil && len(b) <= maxBytes
	}
	if fits() {
		return r
	}
	// Step 1: tighten item lengths while preserving all primary items.
	trimSlice := func(xs []string, capRunes int) {
		for i, x := range xs {
			if utf8.RuneCountInString(x) > capRunes {
				xs[i] = sanitizeReassessmentText(x, capRunes)
			}
		}
	}
	for _, capRunes := range []int{72, 48, 32} {
		trimSlice(r.FalsifiedClaims, capRunes)
		trimSlice(r.OrthogonalFrontier, capRunes)
		trimSlice(r.UnpursuedLeads, capRunes)
		if fits() {
			return r
		}
	}
	// Step 2: drop secondary entries while retaining at least 1 primary item if present.
	for len(r.FalsifiedClaims) > 1 && !fits() {
		r.FalsifiedClaims = r.FalsifiedClaims[:len(r.FalsifiedClaims)-1]
	}
	for len(r.OrthogonalFrontier) > 1 && !fits() {
		r.OrthogonalFrontier = r.OrthogonalFrontier[:len(r.OrthogonalFrontier)-1]
	}
	for len(r.UnpursuedLeads) > 1 && !fits() {
		r.UnpursuedLeads = r.UnpursuedLeads[:len(r.UnpursuedLeads)-1]
	}
	if fits() {
		return r
	}
	// Step 3: drop optional falsified claims / shorten directive if still over cap.
	if len(r.FalsifiedClaims) > 0 {
		r.FalsifiedClaims = nil
		if fits() {
			return r
		}
	}
	if len(r.Directive) > 96 {
		r.Directive = sanitizeReassessmentText(r.Directive, 96)
	}
	if !fits() && len(r.OrthogonalFrontier) > 0 {
		r.OrthogonalFrontier = nil
	}
	if !fits() && len(r.UnpursuedLeads) > 0 {
		trimSlice(r.UnpursuedLeads, 24)
	}
	if !fits() {
		return nil
	}
	return r
}

// buildHypothesisReassessment loads the authoritative recent completed-intent
// window, debriefs, and open coverage frontier cells for graph_overview and
// runs detectHypothesisReassessment. Any query failure or truncation covering
// the recent window fails closed (returns nil) so incomplete views never emit
// false reassessment signals.
func (t *ToolSet) buildHypothesisReassessment(
	activeIntents, factNodes, vulnNodes []*db.Node,
	factTruncated, vulnTruncated bool,
	factErr, vulnErr error,
	activeIncomplete bool,
	parentsOf, yieldsOf map[int64][]int64,
) *HypothesisReassessment {
	if t == nil || t.ts == nil || activeIncomplete || factErr != nil || vulnErr != nil {
		return nil
	}
	doneWindow, _, doneErr := t.ts.NodesPage(db.NodeFilter{
		Kinds:  []string{db.KindIntent},
		States: []string{"done", "blocked", "exhausted"},
	}, 1, reassessmentWindowSize)
	if doneErr != nil || len(doneWindow) < reassessmentFixationMinAttempts {
		return nil
	}

	var minWindowID int64
	for _, n := range doneWindow {
		if n == nil {
			continue
		}
		if minWindowID == 0 || n.ID < minWindowID {
			minWindowID = n.ID
		}
	}
	if vulnTruncated && (len(vulnNodes) == 0 || vulnNodes[len(vulnNodes)-1].ID > minWindowID) {
		return nil
	}
	if factTruncated && (len(factNodes) == 0 || factNodes[len(factNodes)-1].ID > minWindowID) {
		return nil
	}

	debriefs := make(map[int64]*Debrief, len(doneWindow))
	for _, in := range doneWindow {
		if in == nil || isInactiveChainNode(in) {
			continue
		}
		resAct, _, err := t.ts.LatestWorkerOutput(in.ID)
		if err != nil {
			return nil
		}
		if resAct != nil {
			if d := debriefFromMetadata(resAct.Metadata); d != nil {
				debriefs[in.ID] = d
			}
		}
	}

	var frontierCells []db.FrontierCell
	if !t.coverageDisabled {
		if rep, err := t.loadWorkerCoverageFrontier(reassessmentFrontierFetchLimit); err == nil && rep != nil {
			frontierCells = rep.TopUncovered
		}
	}

	return detectHypothesisReassessment(ReassessmentInput{
		DoneIntents:   doneWindow,
		ActiveIntents: activeIntents,
		Facts:         factNodes,
		Findings:      vulnNodes,
		Debriefs:      debriefs,
		ParentsOf:     parentsOf,
		YieldsOf:      yieldsOf,
		FrontierCells: frontierCells,
	})
}
