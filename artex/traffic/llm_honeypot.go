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
func llmHoneypotFamilies(records []decoyRow) []string {
	var out []string
	if latencyTracksSize(records) {
		out = append(out, "latency_tracks_size")
	}
	if agentBoilerplate(records) {
		out = append(out, "agent_boilerplate")
	}
	if inconsistentState(records) {
		out = append(out, "inconsistent_state")
	}
	return out
}

func (r decoyRow) plainPage() bool {
	return r.method == http.MethodGet && r.status == http.StatusOK && r.bodyLen > 0 &&
		r.bodyLen <= honeypotMaxPageBytes && !deceptionStaticAssetPath(r.path)
}

func latencyTracksSize(records []decoyRow) bool {
	var size, ms []float64
	routes := map[string]bool{}
	for _, rec := range records {
		// A query may carry a delay payload of ours.
		if !rec.plainPage() || rec.durationMS <= 0 || rec.state.query {
			continue
		}
		size, ms = append(size, float64(rec.bodyLen)), append(ms, float64(rec.durationMS))
		routes[rec.path] = true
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

func agentBoilerplate(records []decoyRow) bool {
	routes := map[string]bool{}
	for _, rec := range records {
		if rec.echoRisk {
			return false // later pages may show what we stored
		}
		if rec.boilerplate {
			routes[rec.path] = true
		}
	}
	return len(routes) >= honeypotMinWitnesses
}

// stateFacts is what inconsistentState compares of an exchange, hashed: a URL and a
// request head can hold a credential.
type stateFacts struct {
	query              bool     // the URL has a query
	url, request       uint64   // the URL, and with it the whole request head
	target, collection uint64   // the URL without its query, and its parent
	who                uint64   // the credentials sent
	id, object         uint64   // the id a JSON answer gives and target/id, 0 without one
	keys               []uint64 // the names in a JSON object, sorted; nil when they are not compared
	job                uint64   // the state a JSON answer names (jobState), 0 without one
	session            bool     // credentials were sent
	written            []uint64 // of a request that changed something: target and all above it
}

func newStateFacts(rec deceptionRecord) stateFacts {
	target, _, query := strings.Cut(rec.URL, "?")
	target = strings.TrimSuffix(target, "/")
	who := honeypotCredentials(rec.Facts.RequestHead)
	f := stateFacts{query: query, url: rowHash(rec.URL), target: rowHash(target), who: rowHash(who), session: who != "",
		collection: rowHash(target[:max(strings.LastIndexByte(target, '/'), 0)])}
	switch rec.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if rec.Status >= 200 && rec.Status < 400 {
			for obj := target; obj != ""; obj = obj[:max(strings.LastIndexByte(obj, '/'), 0)] {
				f.written = append(f.written, rowHash(obj))
			}
		}
	}
	// Only these answers are read below, and most bodies are large.
	if rec.Status != http.StatusOK && rec.Status != http.StatusCreated || rec.Method != http.MethodGet && rec.Method != http.MethodPost {
		return f
	}
	if id := jsonObjectID(rec.RespBody); id != "" {
		f.id, f.object = rowHash(id), rowHash(target+"/"+id)
	}
	if rec.Method == http.MethodGet {
		// The whole request head is the key: other credentials or another
		// Accept header may rightly give another answer.
		f.request = rowHash(rec.URL + "\x00" + sortedHead(rec.Facts.RequestHead))
		for k := range jsonTopKeys(rec.RespBody) {
			f.keys = append(f.keys, rowHash(k))
		}
		slices.Sort(f.keys)
		if state := jobState(rec.RespBody); state != "" {
			f.job = rowHash(state)
		}
	}
	return f
}

// stateWitnesses returns the URLs that changed their structure and the objects
// that got lost, hashed (inconsistentState in autoar_decoys.go counts them).
func stateWitnesses(records []decoyRow) (drifted, lost map[uint64]bool) {
	type seen struct {
		epoch   int
		keys    []uint64
		changed bool
		job     uint64
	}
	last := map[uint64]seen{}
	created := map[uint64]map[uint64]uint64{} // object URL -> credentials -> id
	readable := map[uint64]bool{}             // collections that did return an object
	drifted, lost = map[uint64]bool{}, map[uint64]bool{}
	missing := map[uint64]uint64{} // object -> its collection
	epoch := 0
	for i := len(records) - 1; i >= 0; i-- { // oldest first
		rec, s := records[i], records[i].state
		switch rec.method {
		case http.MethodGet:
		case http.MethodHead, http.MethodOptions:
			continue
		default:
			epoch++
			if rec.status >= 200 && rec.status < 400 {
				// Changed or deleted on purpose, also by a POST to /5/delete:
				// invalidate witnesses for the shared object across all accounts.
				for _, obj := range s.written {
					delete(created, obj)
					delete(lost, obj)
					delete(missing, obj)
				}
			}
			if rec.method == http.MethodPost && (rec.status == http.StatusOK || rec.status == http.StatusCreated) {
				if s.id != 0 {
					if created[s.object] == nil {
						created[s.object] = map[uint64]uint64{}
					}
					created[s.object][s.who] = s.id
				}
			}
			continue
		}
		id, ours := created[s.target][s.who]
		switch {
		case rec.status == http.StatusNotFound && ours:
			missing[s.target] = s.collection
		case rec.status == http.StatusOK:
			delete(missing, s.target) // it needed a moment
			if ours && s.id != 0 && s.id != id {
				lost[s.target] = true
			}
			if s.id != 0 {
				readable[s.collection] = true
			}
			if s.keys == nil {
				continue
			}
			prev, ok := last[s.request]
			ok = ok && prev.epoch == epoch
			wentOn := prev.job != 0 && s.job != 0 && prev.job != s.job // a job, with other fields in each state
			changed := ok && !similarKeys(prev.keys, s.keys) && !wentOn
			// One change of a request with a session can be the end of that session.
			if changed && (!s.session || prev.changed) {
				drifted[s.url] = true
			}
			last[s.request] = seen{epoch, s.keys, changed || ok && prev.changed, s.job}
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

// similarKeys reports whether two objects share at least half of their names,
// given sorted.
func similarKeys(a, b []uint64) bool {
	common := 0
	for _, k := range a {
		if _, ok := slices.BinarySearch(b, k); ok {
			common++
		}
	}
	return common*2 >= len(a)+len(b)-common
}

// llmHoneypotSignal returns the signal for a host, false when it is not one.
func llmHoneypotSignal(records []decoyRow, hostDisplay string) (PassiveSignal, bool) {
	families := llmHoneypotFamilies(records)
	if len(families) < honeypotMinFamilies {
		return PassiveSignal{}, false
	}
	return PassiveSignal{
		Kind: "SUSPECTED_LLM_HONEYPOT", Severity: "medium", Host: hostDisplay, Method: http.MethodGet, Template: "/",
		Context: "host", Count: 1, SampleID: records[0].id,
		Detail: "corroborated=" + strings.Join(families, ",") + " (the answers look generated: confirm on another host or channel before relying on them)",
	}, true
}
