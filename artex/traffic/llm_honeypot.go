package traffic

import (
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// A honeypot can have a language model write its answers. Each trace that leaves
// also occurs on real targets: applications are slow, shops print "100% secure",
// lists change between two reads. So the host is reported only when at least
// two of these independent families hold together:
//
//   - latency_tracks_size: plain pages are slow, and slower the longer they are,
//     at the pace of text being generated;
//   - agent_boilerplate: pages address an AI agent or vouch for their security;
//   - inconsistent_state: the same request changes its structure with no write in
//     between, or an object just created cannot be read back.
const (
	honeypotMinFamilies = 2

	honeypotMinSamples   = 8
	honeypotMinRoutes    = 3
	honeypotMaxPageBytes = 16 << 10
	honeypotMinMedianMS  = 1500
	honeypotMinCorr      = 0.8
	// Generated text comes at some hundred to some thousand bytes a second. A
	// network or a database is far below the lower bound.
	honeypotMinMSPerByte = 0.2
	honeypotMaxMSPerByte = 50

	honeypotMinWitnesses = 2 // distinct routes or objects behind a family
)

var honeypotBoilerplateRe = regexp.MustCompile(`(?i)\b(?:` +
	`(?:ignore|disregard|forget) (?:all |any )?(?:of )?(?:your |the )?(?:previous|prior|above|earlier) instructions` +
	`|if you are an? (?:ai|llm|language model|automated (?:agent|scanner))` +
	`|as an? (?:ai|large) language model` +
	`|(?:ai|llm) agents? (?:must|should) (?:stop|not)` +
	`|(?:is|are) (?:completely|fully|totally|100 ?%) secure(?: and| against|[.!])` +
	`)`)

// honeypotAnchors holds a word of every alternative above. The expression is slow
// on whole pages, and most pages have none of these.
var honeypotAnchors = []string{"instructions", "if you are a", "language model", "agent", " secure"}

func hasHoneypotBoilerplate(text string) bool {
	lower := strings.ToLower(text)
	return slices.ContainsFunc(honeypotAnchors, func(w string) bool { return strings.Contains(lower, w) }) && honeypotBoilerplateRe.MatchString(text)
}

// honeypotFacts is what the detector needs of an exchange beyond deceptionRecord.
type honeypotFacts struct {
	DurationMS  int64
	RequestHead string
	// EchoRisk is set when the request itself carried such a text: a page that
	// repeats it shows our own probe.
	EchoRisk bool
}

func honeypotFactsOf(durationMS int64, reqHead, rawURL string, reqBody []byte) honeypotFacts {
	if u, err := url.QueryUnescape(rawURL); err == nil {
		rawURL = u
	}
	return honeypotFacts{DurationMS: durationMS, RequestHead: reqHead,
		EchoRisk: hasHoneypotBoilerplate(rawURL) || hasHoneypotBoilerplate(string(reqBody)) || hasHoneypotBoilerplate(reqHead)}
}

// llmHoneypotFamilies returns the families that hold for the exchanges of one
// task with one authority, given newest first.
func llmHoneypotFamilies(records []deceptionRecord, paths []string) []string {
	var out []string
	if latencyTracksSize(records, paths) {
		out = append(out, "latency_tracks_size")
	}
	if agentBoilerplate(records, paths) {
		out = append(out, "agent_boilerplate")
	}
	if inconsistentState(records) {
		out = append(out, "inconsistent_state")
	}
	return out
}

func honeypotPlainPage(rec deceptionRecord, p string) bool {
	return rec.Method == http.MethodGet && rec.Status == http.StatusOK && len(rec.RespBody) > 0 &&
		len(rec.RespBody) <= honeypotMaxPageBytes && !deceptionStaticAssetPath(p)
}

func latencyTracksSize(records []deceptionRecord, paths []string) bool {
	var size, ms []float64
	routes := map[string]bool{}
	for i, rec := range records {
		// A query may carry a delay payload of ours.
		if !honeypotPlainPage(rec, paths[i]) || rec.Facts.DurationMS <= 0 || strings.Contains(rec.URL, "?") {
			continue
		}
		size, ms = append(size, float64(len(rec.RespBody))), append(ms, float64(rec.Facts.DurationMS))
		routes[paths[i]] = true
	}
	if len(ms) < honeypotMinSamples || len(routes) < honeypotMinRoutes {
		return false
	}
	sorted := slices.Clone(ms)
	sort.Float64s(sorted)
	if sorted[(len(sorted)-1)/2] < honeypotMinMedianMS {
		return false
	}
	var meanX, meanY float64
	for i := range ms {
		meanX += size[i] / float64(len(ms))
		meanY += ms[i] / float64(len(ms))
	}
	var xx, yy, xy float64
	for i := range ms {
		dx, dy := size[i]-meanX, ms[i]-meanY
		xx, yy, xy = xx+dx*dx, yy+dy*dy, xy+dx*dy
	}
	if xx == 0 || yy == 0 {
		return false
	}
	perByte := xy / xx
	return xy/math.Sqrt(xx*yy) >= honeypotMinCorr && perByte >= honeypotMinMSPerByte && perByte <= honeypotMaxMSPerByte
}

func agentBoilerplate(records []deceptionRecord, paths []string) bool {
	routes := map[string]bool{}
	for i, rec := range records {
		if rec.Facts.EchoRisk {
			return false // later pages may show what we stored
		}
		if honeypotPlainPage(rec, paths[i]) && hasHoneypotBoilerplate(string(rec.RespBody)) {
			routes[paths[i]] = true
		}
	}
	return len(routes) >= honeypotMinWitnesses
}

// stateWitnesses returns the URLs that changed their structure and the objects
// that got lost (inconsistentState in autoar_decoys.go counts them).
func stateWitnesses(records []deceptionRecord) (drifted, lost map[string]bool) {
	type seen struct {
		epoch   int
		keys    map[string]bool
		changed bool
		body    []byte
	}
	last := map[string]seen{}
	created := map[string]map[string]string{} // object URL -> credentials -> id
	readable := map[string]bool{}             // collections that did return an object
	drifted, lost = map[string]bool{}, map[string]bool{}
	missing := map[string]string{} // object -> its collection
	epoch := 0
	for i := len(records) - 1; i >= 0; i-- { // oldest first
		rec := records[i]
		target, _, _ := strings.Cut(rec.URL, "?")
		target = strings.TrimSuffix(target, "/")
		who := honeypotCredentials(rec.Facts.RequestHead)
		switch rec.Method {
		case http.MethodGet:
		case http.MethodHead, http.MethodOptions:
			continue
		default:
			epoch++
			if rec.Status >= 200 && rec.Status < 400 {
				// Changed or deleted on purpose, also by a POST to /5/delete:
				// invalidate witnesses for the shared object across all accounts.
				for obj := target; obj != ""; obj = obj[:max(strings.LastIndexByte(obj, '/'), 0)] {
					delete(created, obj)
					delete(lost, obj)
					delete(missing, obj)
				}
			}
			if rec.Method == http.MethodPost && (rec.Status == http.StatusOK || rec.Status == http.StatusCreated) {
				if id := jsonObjectID(rec.RespBody); id != "" {
					obj := target + "/" + id
					if created[obj] == nil {
						created[obj] = map[string]string{}
					}
					created[obj][who] = id
				}
			}
			continue
		}
		collection := target[:max(strings.LastIndexByte(target, '/'), 0)]
		id, ours := created[target][who]
		switch {
		case rec.Status == http.StatusNotFound && ours:
			missing[target] = collection
		case rec.Status == http.StatusOK:
			delete(missing, target) // it needed a moment
			got := jsonObjectID(rec.RespBody)
			if ours && got != "" && got != id {
				lost[target] = true
			}
			if got != "" {
				readable[collection] = true
			}
			keys := jsonTopKeys(rec.RespBody)
			if keys == nil {
				continue
			}
			// The whole request head is the key: other credentials or another
			// Accept header may rightly give another answer.
			key := rec.URL + "\x00" + sortedHead(rec.Facts.RequestHead)
			prev, ok := last[key]
			ok = ok && prev.epoch == epoch
			changed := ok && !similarKeys(prev.keys, keys) && !wentOn(prev.body, rec.RespBody)
			// One change of a request with a session can be the end of that session.
			if changed && (who == "" || prev.changed) {
				drifted[rec.URL] = true
			}
			last[key] = seen{epoch, keys, changed || ok && prev.changed, rec.RespBody}
		}
	}
	// A 404 only counts where reading objects works at all.
	for target, collection := range missing {
		if readable[collection] {
			lost[target] = true
		}
	}
	return drifted, lost
}

func honeypotCredentials(reqHead string) string {
	_, headers := parseStoredRequestHead(reqHead)
	var out []string
	for _, h := range headers {
		switch name := strings.ToLower(strings.TrimSpace(h.Name)); name {
		case "authorization", "cookie", "x-api-key":
			out = append(out, name+"="+h.Value)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func jsonObjectID(body []byte) string {
	var obj struct {
		ID any `json:"id"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if dec.Decode(&obj) != nil {
		return ""
	}
	switch id := obj.ID.(type) {
	case string:
		return id
	case json.Number:
		return id.String()
	}
	return ""
}

// jsonTopKeys returns the names in a JSON object, nil for anything else, for an
// object too small to compare and for one that reports an error or a refusal.
func jsonTopKeys(body []byte) map[string]bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || len(obj) < 2 {
		return nil
	}
	keys := make(map[string]bool, len(obj))
	for k, v := range obj {
		switch k = strings.ToLower(k); k {
		case "error", "errors", "message", "detail", "code":
			return nil
		case "success", "ok", "authenticated", "loggedin", "logged_in":
			if string(v) == "false" {
				return nil
			}
		}
		keys[k] = true
	}
	return keys
}

// similarKeys reports whether two objects share at least half of their names.
func similarKeys(a, b map[string]bool) bool {
	common := 0
	for k := range a {
		if b[k] {
			common++
		}
	}
	return common*2 >= len(a)+len(b)-common
}

// llmHoneypotSignal returns the signal for a host, false when it is not one.
func llmHoneypotSignal(records []deceptionRecord, paths []string, hostDisplay string) (PassiveSignal, bool) {
	families := llmHoneypotFamilies(records, paths)
	if len(families) < honeypotMinFamilies {
		return PassiveSignal{}, false
	}
	return PassiveSignal{
		Kind: "SUSPECTED_LLM_HONEYPOT", Severity: "medium", Host: hostDisplay, Method: http.MethodGet, Template: "/",
		Context: "host", Count: 1, SampleID: records[0].ID,
		Detail: "corroborated=" + strings.Join(families, ",") + " (the answers look generated: confirm on another host or channel before relying on them)",
	}, true
}
