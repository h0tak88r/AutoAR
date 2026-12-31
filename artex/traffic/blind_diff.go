package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	blindMaxIDsPerGroup   = 10
	blindMaxReflections   = 16
	blindMinTimeSamples   = 2
	blindMinBaseline      = 2
	blindMinCanaryStem    = 4
	blindMinDelayDeltaMs  = 1500
	blindMinDelayHeadroom = 1000
	blindDelayMultiplier  = 3.0
)

// BlindDiffRequest specifies captured exchange IDs to compare across boolean,
// timing, and reflection/XSS oracles without sending network requests.
type BlindDiffRequest struct {
	BaselineIDs []string `json:"baseline_ids"`
	ProbeIDs    []string `json:"probe_ids"`
	FalseIDs    []string `json:"false_ids,omitempty"`
	Canary      string   `json:"canary,omitempty"`
}

// BlindSampleStats captures compact structural and timing metrics for one exchange.
type BlindSampleStats struct {
	ID            string `json:"id"`
	Status        int    `json:"status"`
	DurationMs    int64  `json:"duration_ms"`
	BodyBytes     int    `json:"body_bytes"`
	WordCount     int    `json:"word_count"`
	LineCount     int    `json:"line_count"`
	StructureHash string `json:"structure_hash"`
}

// BlindBooleanOracle summarizes deterministic boolean-blind divergence.
type BlindBooleanOracle struct {
	BaselineStable      bool    `json:"baseline_stable"`
	ProbeMatchesBase    bool    `json:"probe_matches_baseline"`
	FalseMatchesBase    *bool   `json:"false_matches_baseline,omitempty"`
	BaselineProbeSim    float64 `json:"baseline_probe_similarity"`
	BaselineFalseSim    float64 `json:"baseline_false_similarity,omitempty"`
	StatusDiverged      bool    `json:"status_diverged"`
	LengthDeltaBytes    int     `json:"length_delta_bytes"`
	StructureDiverged   bool    `json:"structure_diverged"`
	BooleanBlindAnomaly bool    `json:"boolean_blind_anomaly"`
	Summary             string  `json:"summary"`
}

// BlindTimingOracle summarizes robust median/min/max latency separation.
type BlindTimingOracle struct {
	BaselineMedianMs int64  `json:"baseline_median_ms"`
	BaselineMaxMs    int64  `json:"baseline_max_ms"`
	ProbeMedianMs    int64  `json:"probe_median_ms"`
	ProbeMinMs       int64  `json:"probe_min_ms"`
	DeltaMs          int64  `json:"delta_ms"`
	SampleCountOK    bool   `json:"sample_count_ok"`
	ConsistentDelay  bool   `json:"consistent_delay"`
	Summary          string `json:"summary"`
}

// ReflectionHit describes one reflection of the canary. Either the whole canary
// came back as sent, and UnescapedMeta lists the meta characters it carried, or
// only its leading letters and digits did (Transformed): the application
// encoded, stripped or cut the rest, and Snippet shows what it made of it.
type ReflectionHit struct {
	ExchangeID    string   `json:"exchange_id"`
	Context       string   `json:"context"` // html_text | html_attr_double | html_attr_single | html_attr_unquoted | script_block | html_comment | json_string | response_header
	HeaderName    string   `json:"header_name,omitempty"`
	UnescapedMeta []string `json:"unescaped_meta,omitempty"`
	Transformed   bool     `json:"transformed,omitempty"`
	Snippet       string   `json:"snippet"`
}

// BlindDiffResult is the deterministic output of Traffic.DiffBlind.
type BlindDiffResult struct {
	Baseline    []BlindSampleStats  `json:"baseline"`
	Probes      []BlindSampleStats  `json:"probes"`
	FalseProbes []BlindSampleStats  `json:"false_probes,omitempty"`
	Boolean     *BlindBooleanOracle `json:"boolean_oracle,omitempty"`
	Timing      *BlindTimingOracle  `json:"timing_oracle,omitempty"`
	Reflections []ReflectionHit     `json:"reflections,omitempty"`
	Limitations []string            `json:"limitations,omitempty"`
}

type blindSample struct {
	stats          BlindSampleStats
	respHead       string
	body           []byte
	tokens         map[string]struct{}
	contentTyp     string
	bodyIncomplete bool
}

var (
	htmlTagRe    = regexp.MustCompile(`(?is)</?[a-z][a-z0-9:-]*[^>]*>`)
	scriptSpanRe = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
)

// DiffBlind evaluates boolean-blind, time-based blind, and XSS reflection oracles
// over already-captured exchanges. Read-only: never makes network requests.
func (t *Traffic) DiffBlind(ctx context.Context, req BlindDiffRequest) (BlindDiffResult, error) {
	if t == nil || t.db == nil {
		return BlindDiffResult{}, errors.New("traffic store is not initialized")
	}
	baseIDs := cleanIDs(req.BaselineIDs)
	probeIDs := cleanIDs(req.ProbeIDs)
	falseIDs := cleanIDs(req.FalseIDs)
	if len(baseIDs) == 0 || len(probeIDs) == 0 {
		return BlindDiffResult{}, errors.New("baseline_ids and probe_ids must each contain at least one exchange ID")
	}
	if len(baseIDs) > blindMaxIDsPerGroup || len(probeIDs) > blindMaxIDsPerGroup || len(falseIDs) > blindMaxIDsPerGroup {
		return BlindDiffResult{}, fmt.Errorf("each ID group may contain at most %d exchanges", blindMaxIDsPerGroup)
	}

	allIDs := make([]string, 0, len(baseIDs)+len(probeIDs)+len(falseIDs))
	allIDs = append(allIDs, baseIDs...)
	allIDs = append(allIDs, probeIDs...)
	allIDs = append(allIDs, falseIDs...)
	allIDs = cleanIDs(allIDs)

	byID := map[string]blindSample{}
	var limitations []string
	err := t.ReadEvidence(ctx, allIDs, func(e EvidenceExchange) error {
		_, _, respHeaders := parseStoredResponseHead(e.RespHead)
		body, berr := identityResponseBody(e.Response, contentEncodingHeader(respHeaders))
		st := BlindSampleStats{
			ID:         e.ID,
			Status:     e.Status,
			DurationMs: e.DurationMs,
		}
		if berr != nil {
			limitations = append(limitations, fmt.Sprintf("%s: %s", e.ID, berr.Error()))
			byID[e.ID] = blindSample{
				stats:          st,
				respHead:       e.RespHead,
				contentTyp:     e.ContentType,
				bodyIncomplete: true,
			}
			return nil
		}
		text := string(body)
		st.BodyBytes = len(body)
		st.WordCount = len(strings.Fields(text))
		st.LineCount = countLines(text)
		st.StructureHash = responseStructureHash(body, e.ContentType)
		byID[e.ID] = blindSample{
			stats:      st,
			respHead:   e.RespHead,
			body:       body,
			tokens:     bodyTokenSet(text),
			contentTyp: e.ContentType,
		}
		return nil
	})
	if err != nil {
		return BlindDiffResult{}, err
	}

	collect := func(ids []string) ([]blindSample, []BlindSampleStats) {
		samples := make([]blindSample, 0, len(ids))
		stats := make([]BlindSampleStats, 0, len(ids))
		for _, id := range ids {
			s := byID[id]
			samples = append(samples, s)
			stats = append(stats, s.stats)
		}
		return samples, stats
	}

	baseSamples, baseStats := collect(baseIDs)
	probeSamples, probeStats := collect(probeIDs)
	falseSamples, falseStats := collect(falseIDs)

	res := BlindDiffResult{
		Baseline:    baseStats,
		Probes:      probeStats,
		FalseProbes: falseStats,
		Limitations: limitations,
	}

	if hasIncompleteBody(baseSamples, probeSamples, falseSamples) {
		res.Limitations = append(res.Limitations, "boolean_oracle omitted: one or more response bodies could not be decoded or exceeded the comparison limit")
	} else {
		res.Boolean = evalBooleanOracle(baseSamples, probeSamples, falseSamples)
	}
	res.Timing = evalTimingOracle(baseSamples, probeSamples)

	if canary := strings.TrimSpace(req.Canary); canary != "" {
		res.Reflections = evalReflections(baseSamples, probeSamples, canary)
	}

	return res, nil
}

func hasIncompleteBody(groups ...[]blindSample) bool {
	for _, g := range groups {
		for _, s := range g {
			if s.bodyIncomplete {
				return true
			}
		}
	}
	return false
}

func cleanIDs(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

// responseStructureHash hashes structural layout (JSON key paths for JSON,
// HTML tag sequence for HTML, or coarse line-length buckets for plain text)
// so dynamic timestamps/nonces do not mask real structural equivalence.
func responseStructureHash(body []byte, contentType string) string {
	h := sha256.New()
	if parsed, ok := identityJSON(body); ok {
		var keys []string
		collectJSONShape(parsed, "", 0, &keys)
		slices.Sort(keys)
		h.Write([]byte("json:"))
		h.Write([]byte(strings.Join(keys, "|")))
		return hex.EncodeToString(h.Sum(nil)[:8])
	}
	ct := strings.ToLower(contentType)
	text := string(body)
	if strings.Contains(ct, "html") || strings.Contains(strings.ToLower(text), "<html") || strings.Contains(strings.ToLower(text), "<body") {
		tags := htmlTagRe.FindAllString(text, -1)
		var norm []string
		for _, tag := range tags {
			fields := strings.Fields(strings.Trim(tag, "<>"))
			if len(fields) > 0 {
				norm = append(norm, strings.ToLower(fields[0]))
			}
		}
		h.Write([]byte("html:"))
		h.Write([]byte(strings.Join(norm, "|")))
		return hex.EncodeToString(h.Sum(nil)[:8])
	}
	h.Write([]byte("text:"))
	fmt.Fprintf(h, "lines=%d;words=%d", countLines(text), len(strings.Fields(text)))
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func collectJSONShape(v any, prefix string, depth int, out *[]string) {
	if depth > 5 {
		return
	}
	switch n := v.(type) {
	case map[string]any:
		for k, val := range n {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			*out = append(*out, p)
			collectJSONShape(val, p, depth+1, out)
		}
	case []any:
		*out = append(*out, fmt.Sprintf("%s[%d]", prefix, len(n)))
		if len(n) > 0 {
			collectJSONShape(n[0], prefix+"[]", depth+1, out)
		}
	}
}

// bodyTokenSet covers the whole body, which is limited when it is read: a long
// menu can come before the part that a condition changes.
func bodyTokenSet(s string) map[string]struct{} {
	set := map[string]struct{}{}
	for tok := range strings.FieldsSeq(strings.ToLower(s)) {
		if len(tok) > 64 {
			tok = tok[:64]
		}
		set[tok] = struct{}{}
	}
	return set
}

func jaccardSimilarity(a, b map[string]struct{}) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	if len(a) == 0 || len(b) == 0 {
		return 0.0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1.0
	}
	return math.Round((float64(inter)/float64(union))*1000) / 1000
}

// evalBooleanOracle compares the true-condition probes and the false-condition
// probes with the baseline. An anomaly needs a baseline seen at least twice
// and identical, and every true probe on one side with every false probe on
// the other. A probe that merely differs from the baseline is reported as a
// divergence, never as an anomaly: an error page or a filter does that too.
func evalBooleanOracle(base, probes, falseProbes []blindSample) *BlindBooleanOracle {
	ref := base[0]
	like := func(s blindSample) bool {
		return s.stats.Status == ref.stats.Status && s.stats.StructureHash == ref.stats.StructureHash &&
			jaccardSimilarity(ref.tokens, s.tokens) >= 0.85
	}
	// sides reports whether every sample is like the baseline, and whether none is.
	sides := func(samples []blindSample) (all, none bool) {
		all, none = true, true
		for _, s := range samples {
			if like(s) {
				none = false
			} else {
				all = false
			}
		}
		return all, none
	}
	baseAlike, _ := sides(base[1:])
	stable := len(base) >= blindMinBaseline && baseAlike

	probeSim := jaccardSimilarity(ref.tokens, probes[0].tokens)
	statusDiv := probes[0].stats.Status != ref.stats.Status
	structDiv := probes[0].stats.StructureHash != ref.stats.StructureHash
	lenDelta := probes[0].stats.BodyBytes - ref.stats.BodyBytes
	probesMatch, probesDiffer := sides(probes)

	oracle := &BlindBooleanOracle{
		BaselineStable:    stable,
		ProbeMatchesBase:  probesMatch,
		BaselineProbeSim:  probeSim,
		StatusDiverged:    statusDiv,
		LengthDeltaBytes:  lenDelta,
		StructureDiverged: structDiv,
	}
	need := ""
	if len(base) < blindMinBaseline {
		need = fmt.Sprintf("; need >= %d baseline exchanges to know the page is stable", blindMinBaseline)
	}

	if len(falseProbes) > 0 {
		falseMatch, falseDiffer := sides(falseProbes)
		oracle.FalseMatchesBase = &falseMatch
		oracle.BaselineFalseSim = jaccardSimilarity(ref.tokens, falseProbes[0].tokens)
		// Classic boolean-blind split: true probes match the baseline while false
		// probes diverge (or the reverse when the baseline is the false condition).
		split := (probesMatch && falseDiffer) || (probesDiffer && falseMatch)
		if stable && split {
			oracle.BooleanBlindAnomaly = true
			oracle.Summary = fmt.Sprintf("boolean split detected: true_matches_baseline=%v (sim=%.3f), false_matches_baseline=%v (sim=%.3f)",
				probesMatch, probeSim, falseMatch, oracle.BaselineFalseSim)
		} else {
			oracle.Summary = fmt.Sprintf("no clean boolean split: baseline_stable=%v, true_matches=%v, false_matches=%v%s",
				stable, probesMatch, falseMatch, need)
		}
		return oracle
	}

	if probesMatch {
		oracle.Summary = fmt.Sprintf("probe aligned with baseline (sim=%.3f, len_delta=%d)%s", probeSim, lenDelta, need)
	} else {
		oracle.Summary = fmt.Sprintf("probe diverged from baseline (status_diverged=%v, structure_diverged=%v, len_delta=%d, sim=%.3f); "+
			"a divergence alone is not a boolean oracle: record a false-condition probe and pass false_ids%s",
			statusDiv, structDiv, lenDelta, probeSim, need)
	}
	return oracle
}

func evalTimingOracle(base, probes []blindSample) *BlindTimingOracle {
	baseDurs := make([]int64, len(base))
	for i, b := range base {
		baseDurs[i] = b.stats.DurationMs
	}
	probeDurs := make([]int64, len(probes))
	for i, p := range probes {
		probeDurs[i] = p.stats.DurationMs
	}
	slices.Sort(baseDurs)
	slices.Sort(probeDurs)

	baseMed := medianInt64(baseDurs)
	baseMax := baseDurs[len(baseDurs)-1]
	probeMed := medianInt64(probeDurs)
	probeMin := probeDurs[0]
	delta := probeMed - baseMed

	// A duration of 0 is an exchange recorded before durations were, or one the
	// proxy could not time: it says nothing, and as a baseline it would make
	// any probe look slow.
	untimed := baseDurs[0] <= 0 || probeDurs[0] <= 0
	sampleOK := len(probeDurs) >= blindMinTimeSamples && len(baseDurs) >= blindMinBaseline && !untimed
	// Require several baseline and probe samples, every probe above baseline max + headroom,
	// and median delta above both absolute minimum and 3x baseline median to reject jitter.
	minReqDelta := max(int64(blindMinDelayDeltaMs), int64(float64(baseMed)*blindDelayMultiplier))
	consistent := sampleOK &&
		probeMin >= baseMax+blindMinDelayHeadroom &&
		delta >= minReqDelta

	summary := fmt.Sprintf("baseline median=%dms max=%dms; probe median=%dms min=%dms (delta=%dms)",
		baseMed, baseMax, probeMed, probeMin, delta)
	if untimed {
		summary += "; an exchange has no recorded duration, no timing verdict"
	} else if !sampleOK {
		summary += fmt.Sprintf("; need >= %d baseline and >= %d probe exchanges to rule out single-request jitter", blindMinBaseline, blindMinTimeSamples)
	} else if consistent {
		summary += "; consistent time-based delay confirmed across all probes"
	} else {
		summary += "; delay not consistent enough above baseline jitter"
	}

	return &BlindTimingOracle{
		BaselineMedianMs: baseMed,
		BaselineMaxMs:    baseMax,
		ProbeMedianMs:    probeMed,
		ProbeMinMs:       probeMin,
		DeltaMs:          delta,
		SampleCountOK:    sampleOK,
		ConsistentDelay:  consistent,
		Summary:          summary,
	}
}

func medianInt64(sorted []int64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func evalReflections(base, probes []blindSample, canary string) []ReflectionHit {
	var hits []ReflectionHit
	metaChars := []string{"<", ">", `"`, "'", "`", `\`}
	// stem is what an application that encodes or strips meta characters still
	// sends back: the leading letters and digits of the canary. A stem the
	// baseline already shows is a word of the page, not a reflection.
	stem := canaryStem(canary)
	if len(stem) < blindMinCanaryStem || stem == canary {
		stem = ""
	}
	for _, b := range base {
		if b.bodyIncomplete {
			// Without every baseline body, we cannot tell whether the page
			// already contains the stem word; suppress transformed matches.
			stem = ""
			break
		}
		if stem != "" && (strings.Contains(string(b.body), stem) || strings.Contains(b.respHead, stem)) {
			stem = ""
		}
	}
	// find lists, in s, the verbatim reflections and then the transformed ones.
	find := func(s string, emit func(pos int, transformed bool)) {
		for offset := 0; ; {
			idx := strings.Index(s[offset:], canary)
			if idx < 0 {
				break
			}
			emit(offset+idx, false)
			offset += idx + len(canary)
		}
		if stem == "" {
			return
		}
		for offset := 0; ; {
			idx := strings.Index(s[offset:], stem)
			if idx < 0 {
				break
			}
			pos := offset + idx
			if !strings.HasPrefix(s[pos:], canary) {
				emit(pos, true)
			}
			offset = pos + len(stem)
		}
	}
	// An encoded meta character takes up to six bytes (&quot;).
	transformedSpan := min(len(stem)+6*(len(canary)-len(stem)), 96)
	for _, p := range probes {
		// Check response headers first.
		_, _, headers := parseStoredResponseHead(p.respHead)
		for _, h := range headers {
			find(h.Value, func(pos int, transformed bool) {
				if len(hits) >= blindMaxReflections {
					return
				}
				hit := ReflectionHit{ExchangeID: p.stats.ID, Context: "response_header", HeaderName: h.Name}
				if transformed {
					hit.Transformed = true
					hit.Snippet = clipSnippet(h.Value, pos, transformedSpan)
				} else {
					hit.UnescapedMeta = survivingMeta(canary, metaChars)
					hit.Snippet = clipSnippet(h.Value, pos, len(canary))
				}
				hits = append(hits, hit)
			})
		}

		// Check response body occurrences when the body was decoded completely.
		if !p.bodyIncomplete {
			body := string(p.body)
			isJSON := strings.Contains(strings.ToLower(p.contentTyp), "json")
			scriptSpans := scriptSpanRe.FindAllStringIndex(body, 64)
			find(body, func(pos int, transformed bool) {
				if len(hits) >= blindMaxReflections {
					return
				}
				hit := ReflectionHit{ExchangeID: p.stats.ID, Context: classifyReflectionContext(body, pos, isJSON, scriptSpans)}
				if transformed {
					hit.Transformed = true
					hit.Snippet = clipSnippet(body, pos, transformedSpan)
				} else {
					hit.UnescapedMeta = survivingMeta(canary, metaChars)
					hit.Snippet = clipSnippet(body, pos, len(canary))
				}
				hits = append(hits, hit)
			})
		}
		if len(hits) >= blindMaxReflections {
			break
		}
	}
	return hits
}

// canaryStem returns the leading run of ASCII letters, digits, '_' and '-'.
func canaryStem(canary string) string {
	for i := 0; i < len(canary); i++ {
		c := canary[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return canary[:i]
		}
	}
	return canary
}

func survivingMeta(canary string, chars []string) []string {
	var out []string
	for _, ch := range chars {
		if strings.Contains(canary, ch) {
			out = append(out, ch)
		}
	}
	return out
}

func classifyReflectionContext(body string, pos int, isJSON bool, scriptSpans [][]int) string {
	if isJSON {
		return "json_string"
	}
	for _, sp := range scriptSpans {
		if pos >= sp[0] && pos < sp[1] {
			return "script_block"
		}
	}
	before := body[:pos]
	if lastComm := strings.LastIndex(before, "<!--"); lastComm >= 0 {
		if strings.LastIndex(before, "-->") < lastComm {
			return "html_comment"
		}
	}
	lastLT := strings.LastIndexByte(before, '<')
	lastGT := strings.LastIndexByte(before, '>')
	if lastLT > lastGT {
		tagPrefix := before[lastLT:]
		if strings.Count(tagPrefix, `"`)%2 == 1 {
			return "html_attr_double"
		}
		if strings.Count(tagPrefix, `'`)%2 == 1 {
			return "html_attr_single"
		}
		return "html_attr_unquoted"
	}
	return "html_text"
}

func clipSnippet(s string, pos, n int) string {
	start := max(0, pos-32)
	end := min(len(s), pos+max(n, 0)+32)
	snip := strings.ReplaceAll(s[start:end], "\r", " ")
	snip = strings.ReplaceAll(snip, "\n", " ")
	return strings.TrimSpace(snip)
}

func (t *Traffic) blindDiffTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_blind_diff",
		Description: "Run deterministic boolean-blind, time-based blind, and XSS reflection context oracles across already-recorded " +
			"HTTP exchanges. Compares baseline_ids vs probe_ids (and optional false_ids) across HTTP status, byte length, " +
			"structural HTML/JSON hash, token Jaccard similarity, and recorded duration_ms (requiring >=2 baseline exchanges and >=2 consistent delayed probes " +
			"above baseline max to reject jitter). boolean_blind_anomaly needs >=2 identical baseline exchanges and false_ids: every true probe on one side of the baseline, " +
			"every false probe on the other. duration_ms is the time from the request leaving the proxy to the response being recorded: it includes " +
			"the transfer of the bodies, and 0 means not timed. When canary is set (letters and digits first, then the meta characters, e.g. artex7'\"<>), " +
			"lists every reflection with its context (html_text, html_attr_double, html_attr_single, script_block, json_string, response_header): " +
			"verbatim with the meta characters that came back unescaped, or transformed=true when only the leading letters and digits came back as sent. " +
			"Boolean comparison is omitted when any response body cannot be decoded or exceeds the comparison limit. " +
			"Read-only: sends no network requests.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"baseline_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Recorded traffic IDs for benign/baseline requests"},
				"probe_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Recorded traffic IDs for true-condition, time-delay, or canary-reflection probes"},
				"false_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional recorded traffic IDs for false-condition probes in boolean-blind tests"},
				"canary":       map[string]any{"type": "string", "description": "Optional exact probe token (e.g. artex7'\"<>): at least 4 letters or digits, then the meta characters to test"},
			},
			"required": []any{"baseline_ids", "probe_ids"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args BlindDiffRequest
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			baseIDs, probeIDs, falseIDs := cleanIDs(args.BaselineIDs), cleanIDs(args.ProbeIDs), cleanIDs(args.FalseIDs)
			if len(baseIDs) == 0 || len(probeIDs) == 0 {
				return actool.Errorf("baseline_ids and probe_ids must each contain at least one exchange ID"), nil
			}
			if len(baseIDs) > blindMaxIDsPerGroup || len(probeIDs) > blindMaxIDsPerGroup || len(falseIDs) > blindMaxIDsPerGroup {
				return actool.Errorf(fmt.Sprintf("each ID group may contain at most %d exchanges", blindMaxIDsPerGroup)), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			allIDs := append(append(append([]string{}, baseIDs...), probeIDs...), falseIDs...)
			if err := t.checkExchangeIDsTasks(ctx, allIDs, taskIDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := t.DiffBlind(ctx, args)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(res)
			return actool.Text(string(raw)), nil
		},
	})
}
