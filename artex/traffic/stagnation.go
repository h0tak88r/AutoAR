package traffic

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/html"
)

const (
	// StagnationRepeatEnv configures the first stagnation tier. Successive
	// warning tiers are triangular multiples of it: R, 3R, 6R, 10R, ...
	StagnationRepeatEnv     = "ARTEX_STAGNATION_REPEAT"
	defaultStagnationRepeat = 25
	maxTrackedEndpoints     = 4096
	maxChangedFields        = 32
	maxDiffDepth            = 8
	// maxRetainedBodyBytes bounds the response bodies kept for the value
	// oracles. maxTrackedEndpoints bounds how many endpoints are tracked, not
	// how much they hold: every endpoint may keep the observer's whole body cap
	// (64 KiB), so the count alone lets one wide scan pin a quarter of a
	// gigabyte in a detector that only ever compares consecutive answers.
	// Endpoints are given up least recently observed first, so a burst of new
	// ones cannot drop the state of an endpoint that is still being probed.
	maxRetainedBodyBytes = 32 << 20
)

// StagnationRepeat returns the first tier from ARTEX_STAGNATION_REPEAT,
// defaulting to 25 when unset or invalid.
func StagnationRepeat() int {
	raw := strings.TrimSpace(os.Getenv(StagnationRepeatEnv))
	if raw == "" {
		return defaultStagnationRepeat
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 100000 {
		return defaultStagnationRepeat
	}
	return n
}

// StagnationThreshold returns the warning threshold of one 1-based tier:
// tier 1 is base, tier 2 is 3*base, tier 3 is 6*base, and so on.
func StagnationThreshold(base, tier int) int {
	if base < 1 {
		base = defaultStagnationRepeat
	}
	if tier < 1 {
		return 0
	}
	return base * tier * (tier + 1) / 2
}

// EndpointKey names one endpoint as one intent of a task observes it. IntentID is
// 0 for the samples that no intent could be found for; they share one streak.
type EndpointKey struct {
	TaskID   string
	IntentID int64
	Host     string
	Method   string
	Template string
}

// Signature is the presence tuple whose repetition is stagnation.
type Signature struct {
	StatusClass int
	Skeleton    string
	HeaderFP    string
}

// StagnationSample is one captured response handed to a tracker.
type StagnationSample struct {
	TaskID        string
	IntentID      int64
	Host          string
	Method        string
	Template      string
	ExchangeID    string
	StatusCode    int
	Skeleton      string
	HeaderFP      string
	ContentType   string
	Body          []byte
	BodyTruncated bool
	DurationMS    int64
}

// ValueDelta records scalar/type/length changes between two 200 responses
// with the same skeleton. ChangedFields holds paths and change kinds only;
// no response value is included.
type ValueDelta struct {
	ChangedFields      []string
	Truncated          bool
	PreviousExchangeID string
}

// StagnationEvent is what Observe reports for one sample. Warn is true only
// on the warning tiers (base, 3*base, 6*base, ...).
type StagnationEvent struct {
	Key           EndpointKey
	ExchangeID    string
	StatusCode    int
	Signature     Signature
	Consecutive   int
	Tier          int // threshold crossed when Warn is true
	Warn          bool
	Novelty       bool
	Delta         ValueDelta
	OracleChanged bool
	gen           uint64
}

type stagnationEndpoint struct {
	current           Signature
	hasCurrent        bool
	gen               uint64
	streak            int
	level             int // warning tiers already crossed
	lastStatus        int
	lastSeq           uint64 // observation order, for eviction
	lastBody          []byte
	lastContentType   string
	lastBodyTruncated bool
	lastExchangeID    string
	durations         []int64 // newest last
}

// StagnationTracker counts consecutive responses without a new
// (status_class, skeleton, header_fp) per (task, intent, host, method, template),
// with oracle protection for changing 200 scalar fields and for answers whose
// delay alternates between two speeds.
type StagnationTracker struct {
	mu            sync.Mutex
	base          int
	nextGen       uint64
	seq           uint64
	retainedBytes int
	endpoints     map[EndpointKey]*stagnationEndpoint
}

// NewStagnationTracker builds a tracker; base <= 0 reads StagnationRepeat().
func NewStagnationTracker(base int) *StagnationTracker {
	if base <= 0 {
		base = StagnationRepeat()
	}
	return &StagnationTracker{base: base, endpoints: map[EndpointKey]*stagnationEndpoint{}}
}

// EventCurrent reports whether ev still describes the endpoint's current
// stagnation streak. A later novel response or changed 200 oracle resets the
// endpoint and makes a queued warning stale before it can veto the next call.
func (t *StagnationTracker) EventCurrent(ev StagnationEvent) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	ep := t.endpoints[ev.Key]
	return ep != nil && ep.hasCurrent && ep.gen == ev.gen && ep.current == ev.Signature && ep.level > 0 && ep.streak >= ev.Tier
}

// ForgetIntent drops the streaks of one intent of a task (0 for the samples
// without one). A warning still queued for them is no longer current.
func (t *StagnationTracker) ForgetIntent(taskID string, intentID int64) {
	if t == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, ep := range t.endpoints {
		if key.TaskID == taskID && key.IntentID == intentID {
			t.retainedBytes -= cap(ep.lastBody)
			delete(t.endpoints, key)
		}
	}
}

func (t *StagnationTracker) nextSeqLocked() uint64 {
	t.seq++
	return t.seq
}

// storeBodyLocked replaces the body kept for an endpoint. The copy is fresh so
// the old buffer is not charged to the new body, and it is charged at its
// capacity: the allocator rounds a body up to a size class, and the budget is
// about the memory held, not the bytes asked for.
func (t *StagnationTracker) storeBodyLocked(ep *stagnationEndpoint, body []byte) {
	t.retainedBytes -= cap(ep.lastBody)
	ep.lastBody = append([]byte(nil), body...)
	t.retainedBytes += cap(ep.lastBody)
}

// evictLocked gives up endpoints until both bounds hold, least recently
// observed first, and never the endpoint the caller just observed. A tracker
// holding nothing but the observed endpoint stays over budget rather than
// forgetting the answer it was asked about.
//
// The candidates are ordered once: several endpoints may have to go, and one
// scan per eviction would repeat the whole map inside the observation lock.
func (t *StagnationTracker) evictLocked(keep EndpointKey) {
	if len(t.endpoints) <= maxTrackedEndpoints && t.retainedBytes <= maxRetainedBodyBytes {
		return
	}
	type candidate struct {
		key EndpointKey
		seq uint64
	}
	candidates := make([]candidate, 0, len(t.endpoints))
	for k, v := range t.endpoints {
		if k == keep {
			continue
		}
		candidates = append(candidates, candidate{key: k, seq: v.lastSeq})
	}
	slices.SortFunc(candidates, func(a, b candidate) int { return cmp.Compare(a.seq, b.seq) })
	for _, c := range candidates {
		if len(t.endpoints) <= maxTrackedEndpoints && t.retainedBytes <= maxRetainedBodyBytes {
			return
		}
		ep := t.endpoints[c.key]
		if ep == nil {
			continue
		}
		t.retainedBytes -= cap(ep.lastBody)
		delete(t.endpoints, c.key)
	}
}

// isStaticAssetSample reports whether s is a read-only static asset response
// (scripts, stylesheets, images, fonts, media, source maps, or wasm) that must
// not accumulate stagnation streaks or consume retained body memory.
func isStaticAssetSample(s StagnationSample) bool {
	method := strings.ToUpper(strings.TrimSpace(s.Method))
	if method != "GET" && method != "HEAD" {
		return false
	}
	switch s.StatusCode {
	case 200, 206, 304:
	default:
		return false
	}
	mediaType := normalizeMediaType(s.ContentType)
	if isStaticAssetMediaType(mediaType) {
		return true
	}
	if !hasStaticAssetExtension(s.Template) {
		return false
	}
	// A static-looking path such as /api/config.js still tracks stagnation when
	// the server answers with a dynamic content type (HTML, JSON, XML, plain
	// text, etc.); only treat it as static when Content-Type is absent or
	// generic binary.
	return mediaType == "" || mediaType == "application/octet-stream"
}

func normalizeMediaType(ct string) string {
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = ct[:semi]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func isStaticAssetMediaType(mediaType string) bool {
	switch mediaType {
	case "text/css",
		"text/javascript",
		"application/javascript",
		"application/x-javascript",
		"application/ecmascript",
		"application/wasm",
		"application/font-woff",
		"application/font-woff2",
		"application/x-font-woff",
		"application/x-font-ttf",
		"application/font-sfnt",
		"application/vnd.ms-fontobject":
		return true
	}
	return strings.HasPrefix(mediaType, "image/") ||
		strings.HasPrefix(mediaType, "font/") ||
		strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "video/")
}

func hasStaticAssetExtension(template string) bool {
	p := strings.TrimSpace(template)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if idx := strings.Index(p, "://"); idx >= 0 {
		rest := p[idx+3:]
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			return false
		}
		p = rest[slash:]
	}
	slash := strings.LastIndexByte(p, '/')
	base := p[slash+1:]
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 || dot == len(base)-1 {
		return false
	}
	switch strings.ToLower(base[dot:]) {
	case ".css", ".js", ".mjs", ".cjs", ".map",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
		".woff", ".woff2", ".ttf", ".otf", ".eot", ".wasm":
		return true
	}
	return false
}

// Observe records one response and returns its stagnation event.
func (t *StagnationTracker) Observe(s StagnationSample) StagnationEvent {
	if t == nil || isStaticAssetSample(s) {
		return StagnationEvent{}
	}
	if t.base <= 0 {
		t.base = defaultStagnationRepeat
	}
	key := EndpointKey{
		TaskID:   strings.TrimSpace(s.TaskID),
		IntentID: s.IntentID,
		Host:     strings.ToLower(strings.TrimSpace(s.Host)),
		Method:   strings.ToUpper(strings.TrimSpace(s.Method)),
		Template: strings.TrimSpace(s.Template),
	}
	statusClass := s.StatusCode / 100
	if s.StatusCode < 100 || s.StatusCode >= 600 {
		statusClass = 0
	}
	sig := Signature{StatusClass: statusClass, Skeleton: s.Skeleton, HeaderFP: s.HeaderFP}
	ev := StagnationEvent{
		Key: key, ExchangeID: s.ExchangeID, StatusCode: s.StatusCode, Signature: sig,
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	// Eviction runs after the observation so the endpoint just seen is never the
	// one given up, whatever the map order is.
	defer t.evictLocked(key)
	if t.endpoints == nil {
		t.endpoints = map[EndpointKey]*stagnationEndpoint{}
	}
	ep := t.endpoints[key]
	if ep == nil {
		ep = &stagnationEndpoint{}
		t.endpoints[key] = ep
	}
	ep.lastSeq = t.nextSeqLocked()
	ep.durations = appendBoundedDuration(ep.durations, s.DurationMS, bashPreemptDurationKeep)
	if !ep.hasCurrent || sig != ep.current {
		t.nextGen++
		ep.gen = t.nextGen
		ep.current = sig
		ep.hasCurrent = true
		ep.streak = 1
		ep.level = 0
		ep.lastStatus = s.StatusCode
		t.storeBodyLocked(ep, s.Body)
		ep.lastContentType = s.ContentType
		ep.lastBodyTruncated = s.BodyTruncated
		ep.lastExchangeID = s.ExchangeID
		ev.Novelty = true
		ev.Consecutive = ep.streak
		ev.gen = ep.gen
		advanceStagnationTier(ep, &ev, t.base)
		return ev
	}

	oracleStatus := (s.StatusCode >= 200 && s.StatusCode < 300) || (s.StatusCode >= 400 && s.StatusCode < 600)
	if oracleStatus && s.StatusCode == ep.lastStatus && ep.current.Skeleton == s.Skeleton {
		delta := CompactOKValues(ep.lastBody, s.Body, s.ContentType)
		delta.PreviousExchangeID = ep.lastExchangeID
		ev.Delta = delta
		if len(delta.ChangedFields) == 0 && (s.BodyTruncated || ep.lastBodyTruncated) {
			// The observer only saw a bounded prefix; identical prefixes cannot
			// prove the full responses are equal. Treat the response as live and
			// do not advance the streak or block the worker.
			delta.Truncated = true
		}
		if len(delta.ChangedFields) > 0 || delta.Truncated {
			// A changing or incompletely comparable 2xx/4xx/5xx value is a live
			// oracle: reset the streak and let the worker continue instead of blocking it.
			t.nextGen++
			ep.gen = t.nextGen
			ev.OracleChanged = true
			ev.gen = ep.gen
			ep.streak = 0
			ep.level = 0
			ep.current = sig
			ep.lastStatus = s.StatusCode
			t.storeBodyLocked(ep, s.Body)
			ep.lastContentType = s.ContentType
			ep.lastBodyTruncated = s.BodyTruncated
			ep.lastExchangeID = s.ExchangeID
			return ev
		}
	}

	ep.streak++
	ep.current = sig
	ep.lastStatus = s.StatusCode
	t.storeBodyLocked(ep, s.Body)
	ep.lastContentType = s.ContentType
	ep.lastBodyTruncated = s.BodyTruncated
	ep.lastExchangeID = s.ExchangeID
	if ep.streak >= StagnationThreshold(t.base, ep.level+1) {
		// Before a warning: the delay of a time-based extraction is its answer, so
		// only the answers since it last changed speed are identical.
		if run, oracle := latencyRun(ep.durations); oracle && run < ep.streak {
			t.nextGen++
			ep.gen = t.nextGen
			ep.streak = run
			ep.level = 0
			ev.OracleChanged = true
		}
	}
	ev.Consecutive = ep.streak
	ev.gen = ep.gen
	advanceStagnationTier(ep, &ev, t.base)
	return ev
}

func advanceStagnationTier(ep *stagnationEndpoint, ev *StagnationEvent, base int) {
	for {
		next := ep.level + 1
		threshold := StagnationThreshold(base, next)
		if ep.streak < threshold {
			break
		}
		ep.level = next
		ev.Tier = threshold
		ev.Warn = true
	}
}

// CompactOKValues compares two 200 response bodies and reports field paths
// whose scalar value, type or length changed. It handles JSON documents and
// HTML trees; paths and change kinds only are returned, never a raw value.
func CompactOKValues(prev, curr []byte, contentType string) ValueDelta {
	if bytes.Equal(prev, curr) {
		return ValueDelta{}
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	trimmed := bytes.TrimSpace(curr)
	if strings.Contains(ct, "json") || (hasJSONPrefix(bytes.TrimSpace(prev)) && hasJSONPrefix(trimmed)) {
		if fields, truncated, ok := jsonValueDiff(prev, curr); ok {
			if len(fields) == 0 && truncated && !jsonValuesEqual(prev, curr) {
				fields = []string{"body:truncated_value"}
			}
			return ValueDelta{ChangedFields: fields, Truncated: truncated}
		}
	}
	if strings.Contains(ct, "html") || bytes.HasPrefix(bytes.ToLower(trimmed), []byte("<")) {
		if fields, truncated, ok := htmlValueDiff(prev, curr); ok {
			return ValueDelta{ChangedFields: fields, Truncated: truncated}
		}
	}
	if len(prev) != len(curr) {
		return ValueDelta{ChangedFields: []string{"body:length"}}
	}
	return ValueDelta{ChangedFields: []string{"body:value"}}
}

func hasJSONPrefix(b []byte) bool {
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

func decodeJSONValue(body []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	return v, true
}

func jsonValuesEqual(prev, curr []byte) bool {
	a, okA := decodeJSONValue(prev)
	b, okB := decodeJSONValue(curr)
	return okA && okB && reflect.DeepEqual(a, b)
}

func jsonValueDiff(prev, curr []byte) ([]string, bool, bool) {
	a, okA := decodeJSONValue(prev)
	b, okB := decodeJSONValue(curr)
	if !okA || !okB {
		return nil, false, false
	}
	var out []string
	truncated := false
	var walk func(path string, left, right any, depth int)
	walk = func(path string, left, right any, depth int) {
		if len(out) >= maxChangedFields {
			truncated = true
			return
		}
		if depth > maxDiffDepth {
			truncated = true
			return
		}
		if left == nil || right == nil {
			if left != right {
				addChanged(&out, path+":type")
			}
			return
		}
		if lm, ok := left.(map[string]any); ok {
			rm, ok := right.(map[string]any)
			if !ok {
				addChanged(&out, path+":type")
				return
			}
			keys := make([]string, 0, len(lm)+len(rm))
			seen := map[string]bool{}
			for k := range lm {
				seen[k] = true
				keys = append(keys, k)
			}
			for k := range rm {
				if !seen[k] {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			for _, k := range keys {
				lv, lok := lm[k]
				rv, rok := rm[k]
				child := path + "." + displayKey(k)
				if !lok || !rok {
					addChanged(&out, child+":type")
					continue
				}
				walk(child, lv, rv, depth+1)
			}
			return
		}
		if la, ok := left.([]any); ok {
			ra, ok := right.([]any)
			if !ok {
				addChanged(&out, path+":type")
				return
			}
			if len(la) != len(ra) {
				addChanged(&out, path+":length")
			}
			limit := len(la)
			if len(ra) < limit {
				limit = len(ra)
			}
			if limit > 64 {
				limit = 64
				truncated = true
			}
			for i := 0; i < limit; i++ {
				walk(fmt.Sprintf("%s[%d]", path, i), la[i], ra[i], depth+1)
			}
			return
		}
		if ls, ok := left.(string); ok {
			rs, ok := right.(string)
			if !ok {
				addChanged(&out, path+":type")
				return
			}
			if len(ls) != len(rs) {
				addChanged(&out, path+":length")
			} else if ls != rs {
				addChanged(&out, path+":value")
			}
			return
		}
		if ln, ok := left.(json.Number); ok {
			rn, ok := right.(json.Number)
			if !ok {
				addChanged(&out, path+":type")
				return
			}
			if ln.String() != rn.String() {
				addChanged(&out, path+":value")
			}
			return
		}
		// bool and any other scalar types
		if fmt.Sprintf("%T:%v", left, left) != fmt.Sprintf("%T:%v", right, right) {
			addChanged(&out, path+":value")
		}
	}
	walk("$", a, b, 0)
	sort.Strings(out)
	return out, truncated, true
}

func displayKey(k string) string {
	k = strings.ToValidUTF8(k, "?")
	if len(k) > 64 {
		k = k[:64]
	}
	return k
}

func addChanged(out *[]string, field string) {
	if len(*out) >= maxChangedFields {
		return
	}
	field = strings.ToValidUTF8(field, "?")
	if len(field) > 160 {
		field = field[:160]
	}
	for _, existing := range *out {
		if existing == field {
			return
		}
	}
	*out = append(*out, field)
}

type htmlScalar struct {
	kind string
	text string
}

func htmlValueDiff(prev, curr []byte) ([]string, bool, bool) {
	a, errA := html.Parse(bytes.NewReader(prev))
	b, errB := html.Parse(bytes.NewReader(curr))
	if errA != nil || errB != nil {
		return nil, false, false
	}
	left := map[string]htmlScalar{}
	right := map[string]htmlScalar{}
	collectHTMLScalars(a, "", left)
	collectHTMLScalars(b, "", right)
	var out []string
	truncated := false
	seen := map[string]bool{}
	keys := make([]string, 0, len(left)+len(right))
	for k := range left {
		seen[k] = true
		keys = append(keys, k)
	}
	for k := range right {
		if !seen[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		lv, lok := left[k]
		rv, rok := right[k]
		if !lok || !rok {
			addChanged(&out, k+":type")
			continue
		}
		if lv.kind != rv.kind {
			addChanged(&out, k+":type")
			continue
		}
		if len(lv.text) != len(rv.text) {
			addChanged(&out, k+":length")
		} else if lv.text != rv.text {
			addChanged(&out, k+":value")
		}
	}
	if len(out) >= maxChangedFields {
		truncated = true
	}
	return out, truncated, true
}

func collectHTMLScalars(n *html.Node, path string, out map[string]htmlScalar) {
	if n == nil {
		return
	}
	if n.Type == html.ElementNode {
		tag := strings.ToLower(n.Data)
		nodePath := tag
		if path != "" {
			nodePath = path + ">" + tag
		}
		collectHTMLNode(n, nodePath, out)
		return
	}
	walkHTMLChildren(n, path, out)
}

func collectHTMLNode(n *html.Node, nodePath string, out map[string]htmlScalar) {
	attrs := make([]string, 0, len(n.Attr))
	vals := map[string]string{}
	for _, a := range n.Attr {
		name := strings.ToLower(a.Key)
		attrs = append(attrs, name)
		vals[name] = a.Val
	}
	sort.Strings(attrs)
	for _, name := range attrs {
		out[nodePath+"/@"+name] = htmlScalar{kind: "attr", text: vals[name]}
	}
	walkHTMLChildren(n, nodePath, out)
}

func walkHTMLChildren(n *html.Node, nodePath string, out map[string]htmlScalar) {
	counts := map[string]int{}
	textIdx := 0
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		switch c.Type {
		case html.ElementNode:
			tag := strings.ToLower(c.Data)
			idx := counts[tag]
			counts[tag]++
			child := fmt.Sprintf("%s[%d]", tag, idx)
			if nodePath != "" {
				child = nodePath + ">" + child
			}
			collectHTMLNode(c, child, out)
		case html.TextNode:
			text := strings.Join(strings.Fields(c.Data), " ")
			if text == "" {
				continue
			}
			key := fmt.Sprintf("text()[%d]", textIdx)
			if nodePath != "" {
				key = nodePath + "/" + key
			}
			textIdx++
			out[key] = htmlScalar{kind: "text", text: text}
		default:
			walkHTMLChildren(c, nodePath, out)
		}
	}
}
