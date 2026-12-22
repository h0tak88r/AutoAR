package traffic

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/jepa"
	"golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

const (
	causalMaxTasks             = 128
	causalMaxSessionsPerTask   = 256
	causalMaxReadsPerSession   = 64
	causalMaxDirtyHostsPerSess = 32
	causalMaxSignalsPerTask    = 128
	causalMaxAssetsPerTask     = 64
	causalMaxTimingPerTask     = 128
	causalMaxBannersPerAsset   = 12
	causalMaxErrorSigsPerAsset = 8
	causalMaxVhostsPerAsset    = 24
	causalMaxBannerLen         = 160
	causalMaxVhostLen          = 253
	causalMaxTimingWindow      = 32
	causalTimingWarmup         = 8
	causalTimingMinMAD         = 20  // floor for scheduling/GC jitter dispersion (ms)
	causalTimingMinDelta       = 750 // single-response outlier delta (ms)
	causalTimingConfirmSamples = 2   // repeated exceedances needed without a large delta
	causalMaxFingerprintBody   = 16 << 10
	causalMaxFingerprintScan   = 64 << 10
	causalMaxTopologyBodyScan  = 16 << 10
	causalDirtyDetailMaxLen    = 240
)

// ProxyStack is the bounded passive topology observed for one (task, asset):
// distinct response banners, 400/403/502 error-page signatures and candidate
// virtual-host authorities reflected in request/response data.
type ProxyStack struct {
	Asset           string   `json:"asset"`
	Banners         []string `json:"banners,omitempty"`
	ErrorSignatures []string `json:"error_signatures,omitempty"`
	CandidateVhosts []string `json:"candidate_vhosts,omitempty"`
	// TestedVhosts are candidate virtual hosts already exercised by a recorded
	// RawHTTP/RaceHTTP call. Filled by the server before rendering the planner
	// topology block; never persisted in the causal analyzer.
	TestedVhosts []string `json:"tested_vhosts,omitempty"`
	// VhostCoverageUnknown is set when the server could not read a complete wire
	// call history (timeout, query failure or bounded-window truncation). The
	// renderer then leaves candidate hosts unclassified instead of reactivating
	// already-tested work as untested.
	VhostCoverageUnknown bool `json:"vhost_coverage_unknown,omitempty"`
}

type causalEndpointKey struct {
	host, method, template string
	resource               string // hash of concrete path + query: keeps distinct resources apart
}

type causalReadFingerprint struct {
	status      int
	skeleton    string
	body        []byte
	contentType string
	exchangeID  string
	lastSeq     uint64
	baselineSeq uint64
}

type causalDirtyMutator struct {
	exchangeID string
	method     string
	host       string
	template   string
	status     int
	at         time.Time
	seq        uint64
}

type causalSessionState struct {
	lastSeq uint64
	reads   map[causalEndpointKey]*causalReadFingerprint
	dirty   map[string]*causalDirtyMutator // pending failed/rejected request per host
}

type causalTopologyState struct {
	lastSeq   uint64
	banners   []string
	errorSigs []string
	vhosts    []string
}

type causalTimingKey struct {
	host, method, template string
}

type causalTimingState struct {
	lastSeq   uint64
	durations []int64
	outliers  int // observations above threshold on this template
}

type causalTaskState struct {
	lastSeq  uint64
	sessions map[string]*causalSessionState
	signals  []PassiveSignal
	topology map[string]*causalTopologyState
	timing   map[causalTimingKey]*causalTimingState
}

// CausalAnalyzer is an in-memory, bounded, deterministic passive analyzer fed
// from the traffic.Observed stream. It never performs I/O and never stores raw
// cookies, credentials or request headers.
type CausalAnalyzer struct {
	mu    sync.Mutex
	seq   uint64
	tasks map[string]*causalTaskState
}

// NewCausalAnalyzer builds an empty analyzer with strict cardinality bounds.
func NewCausalAnalyzer() *CausalAnalyzer {
	return &CausalAnalyzer{tasks: map[string]*causalTaskState{}}
}

// CausalAnalyzer returns the Traffic store's analyzer, creating it lazily.
func (t *Traffic) CausalAnalyzer() *CausalAnalyzer {
	if t == nil {
		return nil
	}
	if a := t.causal.Load(); a != nil {
		return a
	}
	a := NewCausalAnalyzer()
	if t.causal.CompareAndSwap(nil, a) {
		return a
	}
	return t.causal.Load()
}

// CausalSignalsForTask returns the passive signals currently retained for one
// task (dirty-state mutations, timing anomalies and proxy-stack topology).
func (t *Traffic) CausalSignalsForTask(taskID int64) []PassiveSignal {
	a := t.CausalAnalyzer()
	if a == nil || taskID <= 0 {
		return nil
	}
	return a.SignalsForTask(strconv.FormatInt(taskID, 10))
}

// ProxyStacksForTask returns the bounded passive topology for one task.
func (t *Traffic) ProxyStacksForTask(taskID int64) []ProxyStack {
	a := t.CausalAnalyzer()
	if a == nil || taskID <= 0 {
		return nil
	}
	return a.ProxyStacksForTask(strconv.FormatInt(taskID, 10))
}

func (a *CausalAnalyzer) nextSeqLocked() uint64 {
	a.seq++
	return a.seq
}

func (a *CausalAnalyzer) taskLocked(taskID string) *causalTaskState {
	if a.tasks == nil {
		a.tasks = map[string]*causalTaskState{}
	}
	t := a.tasks[taskID]
	if t == nil {
		if len(a.tasks) >= causalMaxTasks {
			var oldKey string
			var oldSeq uint64
			for k, v := range a.tasks {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			delete(a.tasks, oldKey)
		}
		t = &causalTaskState{
			sessions: map[string]*causalSessionState{},
			topology: map[string]*causalTopologyState{},
			timing:   map[causalTimingKey]*causalTimingState{},
		}
		a.tasks[taskID] = t
	}
	t.lastSeq = a.nextSeqLocked()
	return t
}

func (a *CausalAnalyzer) sessionLocked(task *causalTaskState, key string) *causalSessionState {
	s := task.sessions[key]
	if s == nil {
		if len(task.sessions) >= causalMaxSessionsPerTask {
			var oldKey string
			var oldSeq uint64
			for k, v := range task.sessions {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			delete(task.sessions, oldKey)
		}
		s = &causalSessionState{
			reads: map[causalEndpointKey]*causalReadFingerprint{},
			dirty: map[string]*causalDirtyMutator{},
		}
		task.sessions[key] = s
	}
	s.lastSeq = a.nextSeqLocked()
	return s
}

func causalDetailLimit(kind string) int {
	if strings.EqualFold(strings.TrimSpace(kind), "DIRTY_STATE_MUTATION") {
		return causalDirtyDetailMaxLen
	}
	return signalMaxDetailLen
}

func (a *CausalAnalyzer) addSignalLocked(task *causalTaskState, sig PassiveSignal) {
	if sig.Kind == "" || sig.Key == "" {
		return
	}
	sig.Template = sanitizeSignalTemplate(sig.Template)
	sig.Detail = cleanSignalDetailLimit(redactSignalText(sig.Detail), causalDetailLimit(sig.Kind))
	if sig.Severity == "" {
		sig.Severity = "high"
	}
	for i := range task.signals {
		if task.signals[i].Key != sig.Key {
			continue
		}
		task.signals[i].Count++
		if severityRank(sig.Severity) <= severityRank(task.signals[i].Severity) {
			task.signals[i].Severity = sig.Severity
			task.signals[i].Detail = sig.Detail
			task.signals[i].SampleID = sig.SampleID
		}
		return
	}
	if len(task.signals) >= causalMaxSignalsPerTask {
		copy(task.signals, task.signals[1:])
		task.signals = task.signals[:len(task.signals)-1]
	}
	if sig.Count == 0 {
		sig.Count = 1
	}
	task.signals = append(task.signals, sig)
}

// Observe consumes one observed exchange. It is safe on the capture path: it
// precomputes fingerprints, session hashes, and topology extractions before
// acquiring the in-memory mutex and performs no I/O.
func (a *CausalAnalyzer) Observe(o Observed) {
	if a == nil || strings.TrimSpace(o.TaskID) == "" || o.Transport || o.ID == "" {
		return
	}
	taskID := strings.TrimSpace(o.TaskID)
	now := o.At
	if now.IsZero() {
		now = time.Now()
	}
	method := strings.ToUpper(strings.TrimSpace(o.Method))
	if method == "" {
		method = "GET"
	}
	host := canonicalCausalHost(o.URL, o.Host)
	template := strings.TrimSpace(o.Template)
	if template == "" {
		if u, err := url.Parse(strings.TrimSpace(o.URL)); err == nil {
			template = u.EscapedPath()
			if template == "" {
				template = "/"
			}
		}
	}
	mime := ""
	if o.RespHeader != nil {
		mime = o.RespHeader.Get("Content-Type")
	}
	sh := jepa.ShapeOf(o.Status, mime, causalJepaHeaders(o.RespHeader), o.RespBody, nil)
	displayTemplate := sanitizeSignalTemplate(template)

	topo := precomputeCausalTopology(o, host, sh)
	sessionHash := causalSessionHash(o.ReqHeader)
	var (
		dirty        bool
		dirtyScope   string
		curBody      []byte
		resourceHash string
	)
	if sessionHash != "" {
		dirty = causalDirtyRequest(o, mime)
		dirtyScope = causalDirtyScopeKey(host, o.ReqHost)
		if causalReadMethod(method) {
			curBody = causalFingerprintBody(o.RespBody, mime)
			resourceHash = causalResourceHash(o.URL, displayTemplate)
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	seq := a.nextSeqLocked()
	task := a.taskLocked(taskID)
	a.observeTopologyLocked(task, topo)
	a.observeTimingLocked(task, o, host, method, displayTemplate)
	a.observeDirtyStateLocked(task, o, host, dirtyScope, method, displayTemplate, mime, sh, sessionHash, dirty, curBody, resourceHash, now, seq)
}

// Reset discards all in-memory causal state. It runs when recorded traffic is
// deleted so no later lead cites an exchange that no longer exists.
func (a *CausalAnalyzer) Reset() {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.tasks = map[string]*causalTaskState{}
	a.mu.Unlock()
}

// invalidateCausalState bumps the observation generation and drops retained
// causal state. Traffic deletion calls it under the traffic write lock; the
// mutex also serializes it with an in-flight observation publication so a
// stale exchange cannot be reinserted after its rows are gone.
func (t *Traffic) invalidateCausalState() {
	if t == nil {
		return
	}
	t.causalPublishMu.Lock()
	t.causalGen.Add(1)
	if a := t.causal.Load(); a != nil {
		a.Reset()
	}
	t.causalPublishMu.Unlock()
}

func causalFormatChangedFields(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	joined := strings.Join(fields, ",")
	if len(fields) <= 2 && len(joined) <= 56 {
		return joined
	}
	first := fields[0]
	if len(first) > 48 {
		first = truncateUTF8([]byte(first), 48)
	}
	if len(fields) == 1 {
		return first
	}
	return fmt.Sprintf("%s(+%d)", first, len(fields)-1)
}

func (a *CausalAnalyzer) observeDirtyStateLocked(task *causalTaskState, o Observed, host, scopeKey, method, template, mime string, sh jepa.Shape, sessionHash string, dirty bool, curBody []byte, resourceHash string, now time.Time, seq uint64) {
	if sessionHash == "" || scopeKey == "" {
		return
	}
	if causalReadMethod(method) {
		sess := a.sessionLocked(task, sessionHash)
		key := causalEndpointKey{host: scopeKey, method: method, template: template, resource: resourceHash}
		prev := sess.reads[key]
		changed, fields := causalReadChanged(prev, o, mime, sh, curBody)
		mut := sess.dirty[scopeKey]
		emit := prev != nil && changed && mut != nil && prev.baselineSeq < mut.seq && seq > mut.seq
		if emit {
			detail := fmt.Sprintf("%s %s (%d) -> %s %s; changed_fields=%s; before_exchange_id=%s mutator_exchange_id=%s after_exchange_id=%s",
				mut.method, mut.template, mut.status, method, template,
				causalFormatChangedFields(fields), prev.exchangeID, mut.exchangeID, o.ID)
			a.addSignalLocked(task, PassiveSignal{
				Key:      fmt.Sprintf("DIRTY_STATE_MUTATION|%s|%s|%s|%s|%s|%s|%s", o.TaskID, scopeKey, method, template, prev.exchangeID, mut.exchangeID, o.ID),
				Kind:     "DIRTY_STATE_MUTATION",
				Severity: "high",
				Host:     host,
				Method:   method,
				Template: template,
				Context:  "read_changed_after_failed_mutation",
				Detail:   detail,
				Count:    1,
				SampleID: o.ID,
			})
			delete(sess.dirty, scopeKey)
		}
		if prev == nil {
			if len(sess.reads) >= causalMaxReadsPerSession {
				var oldKey causalEndpointKey
				var oldSeq uint64
				found := false
				for k, v := range sess.reads {
					if !found || v.lastSeq < oldSeq {
						oldKey, oldSeq, found = k, v.lastSeq, true
					}
				}
				if found {
					delete(sess.reads, oldKey)
				}
			}
			prev = &causalReadFingerprint{}
			sess.reads[key] = prev
		}
		preserveBaseline := prev.baselineSeq != 0 && mut != nil && !changed && !emit && prev.baselineSeq < mut.seq && seq > mut.seq
		prev.lastSeq = seq
		if !preserveBaseline {
			prev.status = o.Status
			prev.skeleton = sh.Skeleton
			prev.body = append(prev.body[:0], curBody...)
			prev.contentType = mime
			prev.exchangeID = o.ID
			prev.baselineSeq = seq
		}
		if dirty {
			// Do not let a failed safe read (e.g. GET /favicon.ico 404)
			// overwrite a pending failed mutating request (POST/PUT/PATCH/DELETE).
			if existing := sess.dirty[scopeKey]; existing == nil || !causalMutationMethod(existing.method) {
				a.setDirtyHostLocked(sess, scopeKey, &causalDirtyMutator{
					exchangeID: o.ID, method: method, host: host, template: template,
					status: o.Status, at: now, seq: seq,
				})
			}
		}
		return
	}
	if dirty {
		sess := a.sessionLocked(task, sessionHash)
		a.setDirtyHostLocked(sess, scopeKey, &causalDirtyMutator{
			exchangeID: o.ID, method: method, host: host, template: template,
			status: o.Status, at: now, seq: seq,
		})
		return
	}
	if causalMutationMethod(method) {
		sess := a.sessionLocked(task, sessionHash)
		delete(sess.dirty, scopeKey)
	}
}

func (a *CausalAnalyzer) setDirtyHostLocked(sess *causalSessionState, host string, mut *causalDirtyMutator) {
	if sess == nil || mut == nil {
		return
	}
	if sess.dirty == nil {
		sess.dirty = map[string]*causalDirtyMutator{}
	}
	if _, exists := sess.dirty[host]; !exists && len(sess.dirty) >= causalMaxDirtyHostsPerSess {
		var oldHost string
		var oldSeq uint64
		first := true
		for h, m := range sess.dirty {
			if first || m.seq < oldSeq {
				oldHost, oldSeq, first = h, m.seq, false
			}
		}
		if !first {
			delete(sess.dirty, oldHost)
		}
	}
	sess.dirty[host] = mut
}

func causalReadChanged(prev *causalReadFingerprint, o Observed, mime string, sh jepa.Shape, curBody []byte) (bool, []string) {
	if prev == nil {
		return false, nil
	}
	var fields []string
	if prev.status != o.Status {
		fields = append(fields, "status")
	}
	if prev.skeleton != sh.Skeleton {
		fields = append(fields, "skeleton")
	}
	delta := CompactOKValues(prev.body, curBody, mime)
	if len(delta.ChangedFields) > 0 {
		fields = append(fields, delta.ChangedFields...)
	} else if delta.Truncated {
		fields = append(fields, "body:truncated")
	}
	return len(fields) > 0, fields
}

func causalResourceHash(rawURL, template string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u != nil {
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		raw := path
		if u.RawQuery != "" {
			raw += "?" + u.RawQuery
		}
		sum := sha256.Sum256([]byte("artex-causal-resource-v1\x00" + raw))
		return hex.EncodeToString(sum[:16])
	}
	return template
}

func causalShortHash(domain, value string) string {
	sum := sha256.Sum256([]byte(domain + "\x00" + value))
	return hex.EncodeToString(sum[:16])
}

// causalFingerprintBody returns a bounded, credential-free comparison
// fingerprint. JSON structures keep their field paths with every scalar value
// replaced by a deterministic hash, so a changed scalar is still reported by
// CompactOKValues without retaining token, cookie or password bytes. Other
// bodies keep only a bounded digest.
func causalFingerprintBody(body []byte, mime string) []byte {
	// The observer caps decoded bodies at 64 KiB. Use the whole bounded body for
	// the fallback digest so a change after the first 16 KiB still changes the
	// fingerprint; keep JSON canonicalization on the smaller parse budget.
	full := body
	if len(full) > causalMaxFingerprintScan {
		full = full[:causalMaxFingerprintScan]
	}
	lowerMime := strings.ToLower(mime)
	if strings.Contains(lowerMime, "html") || bytes.HasPrefix(bytes.TrimSpace(full), []byte("<")) {
		if canonical, ok := causalFingerprintHTML(full); ok {
			if len(canonical) <= causalMaxFingerprintBody {
				return canonical
			}
			sum := sha256.Sum256(canonical)
			return []byte("h:" + hex.EncodeToString(sum[:]))
		}
	}
	if len(full) <= causalMaxFingerprintBody {
		trimmed := bytes.TrimSpace(full)
		looksJSON := strings.Contains(lowerMime, "json") ||
			(len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))
		if looksJSON {
			dec := json.NewDecoder(bytes.NewReader(full))
			dec.UseNumber()
			var v any
			if err := dec.Decode(&v); err == nil {
				if canonical, err := json.Marshal(causalHashJSONValues(v)); err == nil {
					if len(canonical) <= causalMaxFingerprintBody {
						return canonical
					}
					sum := sha256.Sum256(canonical)
					return []byte("h:" + hex.EncodeToString(sum[:]))
				}
			}
		}
	}
	sum := sha256.Sum256(full)
	return []byte("h:" + hex.EncodeToString(sum[:]))
}

var causalHTMLVoid = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true,
}

func causalFingerprintHTML(body []byte) ([]byte, bool) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, false
	}
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		switch n.Type {
		case html.ElementNode:
			tag := strings.ToLower(strings.TrimSpace(n.Data))
			if tag == "" {
				return
			}
			b.WriteString("<")
			b.WriteString(tag)
			attrs := append([]html.Attribute(nil), n.Attr...)
			sort.SliceStable(attrs, func(i, j int) bool {
				li := strings.ToLower(strings.TrimSpace(attrs[i].Key))
				lj := strings.ToLower(strings.TrimSpace(attrs[j].Key))
				if li != lj {
					return li < lj
				}
				return attrs[i].Val < attrs[j].Val
			})
			for _, a := range attrs {
				name := strings.ToLower(strings.TrimSpace(a.Key))
				if name == "" {
					continue
				}
				b.WriteString(" ")
				b.WriteString(name)
				b.WriteString(`="a:`)
				b.WriteString(causalShortHash("html-attr:"+name, a.Val))
				b.WriteString(`"`)
			}
			b.WriteString(">")
			if !causalHTMLVoid[tag] {
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					walk(c)
				}
				b.WriteString("</")
				b.WriteString(tag)
				b.WriteString(">")
			}
		case html.TextNode:
			text := strings.Join(strings.Fields(n.Data), " ")
			if text != "" {
				b.WriteString("t:")
				b.WriteString(causalShortHash("html-text", text))
			}
		default:
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
	}
	walk(doc)
	return []byte(b.String()), true
}

func causalHashJSONKey(k string) string {
	if k == "" {
		return k
	}
	return "k:" + causalShortHash("json-key", k)
}

func causalHashJSONValues(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, child := range x {
			out[causalHashJSONKey(k)] = causalHashJSONValues(child)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, child := range x {
			out[i] = causalHashJSONValues(child)
		}
		return out
	case string:
		return "s:" + causalShortHash("string", x)
	case json.Number:
		return "n:" + causalShortHash("number", x.String())
	case bool:
		if x {
			return "b:1"
		}
		return "b:0"
	case nil:
		return nil
	default:
		return "z:" + causalShortHash(fmt.Sprintf("%T", x), fmt.Sprint(x))
	}
}

func causalReadMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func causalMutationMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

var causalErrorMarkers = []string{
	"error", "invalid", "denied", "forbidden", "failed", "failure", "unauthorized",
	"not allowed", "not permitted", "rejected", "incorrect", "wrong password",
	"access denied", "exception", "traceback", "stack trace", "csrf", "bad request",
}

func causalDirtyRequest(o Observed, mime string) bool {
	if o.Status >= 400 && o.Status < 600 {
		return true
	}
	if !causalMutationMethod(o.Method) || (o.Status >= 300 && o.Status < 400) {
		return false
	}
	_ = mime
	raw := o.RespBody
	if len(raw) > causalMaxTopologyBodyScan {
		raw = raw[:causalMaxTopologyBodyScan]
	}
	body := strings.ToLower(string(raw))
	for _, marker := range causalErrorMarkers {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

func causalSessionHash(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var tokens []string
	for _, raw := range h.Values("Cookie") {
		for _, part := range strings.Split(raw, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			value = strings.TrimSpace(value)
			if value != "" && isSessionCookieName(name) {
				tokens = append(tokens, "cookie:"+name+"="+value)
			}
		}
	}
	if auth := strings.TrimSpace(h.Get("Authorization")); auth != "" {
		tokens = append(tokens, "authorization:"+auth)
	}
	if key := strings.TrimSpace(h.Get("X-Api-Key")); key != "" {
		tokens = append(tokens, "x-api-key:"+key)
	}
	if len(tokens) == 0 {
		return ""
	}
	sort.Strings(tokens)
	sum := sha256.Sum256([]byte("artex-causal-session-v1\x00" + strings.Join(tokens, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func causalJepaHeaders(h http.Header) []jepa.Header {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []jepa.Header
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, jepa.Header{Name: k, Value: v})
		}
	}
	return out
}

func (a *CausalAnalyzer) observeTimingLocked(task *causalTaskState, o Observed, host, method, template string) {
	if o.DurationMS <= 0 || host == "" {
		return
	}
	key := causalTimingKey{host: host, method: method, template: template}
	st := task.timing[key]
	if st == nil {
		if len(task.timing) >= causalMaxTimingPerTask {
			var oldKey causalTimingKey
			var oldSeq uint64
			found := false
			for k, v := range task.timing {
				if !found || v.lastSeq < oldSeq {
					oldKey, oldSeq, found = k, v.lastSeq, true
				}
			}
			if found {
				delete(task.timing, oldKey)
			}
		}
		st = &causalTimingState{}
		task.timing[key] = st
	}
	st.lastSeq = a.nextSeqLocked()
	if len(st.durations) >= causalTimingWarmup {
		med := causalMedian(st.durations)
		mad := causalMAD(st.durations, med)
		threshold, effectiveMAD := causalTimingThreshold(med, mad)
		if o.DurationMS > threshold {
			st.outliers++
			delta := o.DurationMS - med
			if delta >= causalTimingMinDelta || st.outliers >= causalTimingConfirmSamples {
				a.addSignalLocked(task, PassiveSignal{
					Key:      fmt.Sprintf("TIMING_ANOMALY|%s|%s|%s|%s", o.TaskID, host, method, template),
					Kind:     "TIMING_ANOMALY",
					Severity: "high",
					Host:     host,
					Method:   method,
					Template: template,
					Context:  "duration_ms_outlier",
					Detail: fmt.Sprintf("duration_ms=%d exceeded median_ms=%d + 6*MAD_ms=%d (effective_mad_ms=%d) and median*4 (threshold_ms=%d) over %d warm-up samples; exchange_id=%s",
						o.DurationMS, med, mad, effectiveMAD, threshold, len(st.durations), o.ID),
					Count:    1,
					SampleID: o.ID,
				})
			}
		}
	}
	if len(st.durations) >= causalMaxTimingWindow {
		copy(st.durations, st.durations[1:])
		st.durations = st.durations[:len(st.durations)-1]
	}
	st.durations = append(st.durations, o.DurationMS)
}

// causalTimingThreshold computes the duration floor for one timing template.
// A tiny local MAD is scheduling/GC jitter, not a signal: the dispersion is
// floored so low-ms medians do not turn a sub-second pause into an outlier.
func causalTimingThreshold(median, mad int64) (threshold, effectiveMAD int64) {
	effectiveMAD = mad
	if effectiveMAD < causalTimingMinMAD {
		effectiveMAD = causalTimingMinMAD
	}
	threshold = median * 4
	if alt := median + 6*effectiveMAD; alt > threshold {
		threshold = alt
	}
	return threshold, effectiveMAD
}

func causalMedian(values []int64) int64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]int64(nil), values...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func causalMAD(values []int64, median int64) int64 {
	if len(values) == 0 {
		return 0
	}
	dev := make([]int64, len(values))
	for i, v := range values {
		d := v - median
		if d < 0 {
			d = -d
		}
		dev[i] = d
	}
	return causalMedian(dev)
}

var (
	causalURLRe           = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>` + "`" + `(){},;]+`)
	causalURLUserinfoRe   = regexp.MustCompile(`(?i)(https?://)[^\s"'<>` + "`" + `(){},;/@]+@`)
	causalDirectiveHostRe = regexp.MustCompile(`(?i)\b(?:(?:x-(?:forwarded|original|backend)-)?host\s*[:=]\s*|(?:upstream|backend|proxy_pass)\s*(?:[:=]\s*|\s+))["']?(?:https?://)?([^\s"'<>` + "`" + `(){},;/?#]+)`)
	causalDomainRe        = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::[0-9]{1,5})?)\b`)
	causalServerNameRe    = regexp.MustCompile(`(?i)\bServer_?Name\s+["']?(?:https?://)?([^\s"'<>` + "`" + `(){},;/?#]+)`)
	causalServerAtRe      = regexp.MustCompile(`(?i)\bServer\s+at\s+["']?([^\s"'<>` + "`" + `(){},;/?#]+)\s+Port\s+([0-9]{1,5})\b`)
	causalXMLNSAttrRe     = regexp.MustCompile(`(?i)\bxmlns(?::[a-z0-9_.-]+)?\s*=\s*(?:"[^"]*"|'[^']*')`)
)

var causalRejectedExtensions = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "ts": true, "css": true, "map": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true,
	"woff": true, "woff2": true, "ttf": true, "eot": true, "html": true, "htm": true,
	"xml": true, "json": true, "txt": true, "pdf": true, "zip": true, "gz": true,
	"wasm": true, "php": true, "asp": true, "aspx": true, "jsp": true,
}

var causalInternalIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT / internal overlay ranges
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking / fake-IP routing ranges
}

var causalRejectedPrefixes = []string{
	"window.", "document.", "console.", "object.", "array.",
	"string.", "number.", "math.", "json.",
}

func splitCausalHostPort(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u != nil && u.Host != "" {
			if hp := canonicalURLHostPort(u); hp != "" {
				if h, p, splitErr := net.SplitHostPort(hp); splitErr == nil {
					return h, p
				}
			}
			s = u.Host
		}
	}
	var h, p string
	if sh, sp, err := net.SplitHostPort(s); err == nil {
		h, p = sh, sp
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	} else {
		h = s
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return "", ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		h = addr.Unmap().String()
	}
	p = strings.TrimSpace(p)
	if p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return "", ""
		}
		p = strconv.Itoa(n)
	}
	return h, p
}

func canonicalCausalHost(rawURL, rawHost string) string {
	if trimmedURL := strings.TrimSpace(rawURL); trimmedURL != "" {
		if u, err := url.Parse(trimmedURL); err == nil && u != nil && u.Host != "" {
			if hp := canonicalURLHostPort(u); hp != "" {
				return hp
			}
		}
	}
	raw := strings.TrimSpace(rawHost)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u != nil && u.Host != "" {
			if hp := canonicalURLHostPort(u); hp != "" {
				return hp
			}
		}
	}
	host, port := splitCausalHostPort(raw)
	if host == "" {
		return ""
	}
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func causalDirtyScopeKey(canonicalHost, reqHost string) string {
	if canonicalHost == "" {
		return ""
	}
	normReq := normalizeCausalAuthority(reqHost)
	if normReq == "" || normReq == canonicalHost {
		return canonicalHost
	}
	urlH, urlP := splitCausalHostPort(canonicalHost)
	reqH, reqP := splitCausalHostPort(normReq)
	if reqH != "" && reqH == urlH && (reqP == "" || reqP == urlP) {
		return canonicalHost
	}
	return canonicalHost + "|vhost=" + normReq
}

func isPureNumericHost(s string) bool {
	if s == "" {
		return false
	}
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if c != '.' {
			return false
		}
	}
	return hasDigit
}

func isAlphaOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func normalizeCausalAuthority(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "\"'<>(){}.,;")
	if trimmed == "" || strings.Contains(trimmed, "@") {
		return ""
	}
	if i := strings.IndexAny(trimmed, "/?#"); i >= 0 {
		trimmed = trimmed[:i]
	}
	if trimmed == "" || strings.Contains(trimmed, "@") {
		return ""
	}
	if looksLikeJWTSegment(trimmed) {
		return ""
	}
	s := strings.ToLower(trimmed)
	if strings.HasPrefix(s, "[") && !strings.Contains(s, "]") {
		return ""
	}
	if !strings.HasPrefix(s, "[") {
		s = strings.TrimRight(s, "]")
	}
	if s == "" || len(s) > causalMaxVhostLen || strings.ContainsAny(s, " \t\r\n\\\"'<>`@") {
		return ""
	}

	var host, port string
	if strings.HasPrefix(s, "[") {
		closeIdx := strings.IndexByte(s, ']')
		if closeIdx <= 1 {
			return ""
		}
		addrStr := s[1:closeIdx]
		rest := s[closeIdx+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return ""
			}
			port = rest[1:]
		}
		addr, err := netip.ParseAddr(addrStr)
		if err != nil {
			return ""
		}
		canonIP := addr.Unmap().String()
		if port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n <= 0 || n > 65535 {
				return ""
			}
			return net.JoinHostPort(canonIP, strconv.Itoa(n))
		}
		if strings.Contains(canonIP, ":") {
			return "[" + canonIP + "]"
		}
		return canonIP
	}

	if strings.Count(s, ":") > 1 {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return ""
		}
		canonIP := addr.Unmap().String()
		if strings.Contains(canonIP, ":") {
			return "[" + canonIP + "]"
		}
		return canonIP
	}

	if strings.Contains(s, ":") {
		h, p, err := net.SplitHostPort(s)
		if err != nil || p == "" {
			return ""
		}
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return ""
		}
		host, port = h, strconv.Itoa(n)
	} else {
		host = s
	}

	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > causalMaxVhostLen {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		canonIP := addr.Unmap().String()
		if port != "" {
			return net.JoinHostPort(canonIP, port)
		}
		return canonIP
	}

	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	if isPureNumericHost(host) {
		return ""
	}
	for _, pfx := range causalRejectedPrefixes {
		if strings.HasPrefix(host, pfx) {
			return ""
		}
	}
	if strings.HasPrefix(host, "eyj") && (len(host) >= 12 || strings.Contains(host, ".")) {
		return ""
	}

	labels := strings.Split(host, ".")
	if len(labels) == 1 {
		if len(labels[0]) > 40 || strings.HasPrefix(labels[0], "-") || strings.HasSuffix(labels[0], "-") {
			return ""
		}
	} else {
		tld := labels[len(labels)-1]
		if tld == "" || len(tld) > 24 || isPureNumericHost(tld) || strings.Contains(tld, "_") || causalRejectedExtensions[tld] {
			return ""
		}
		validAlphaTLD := len(tld) >= 2 && len(tld) <= 15 && isAlphaOnly(tld)
		for _, lbl := range labels {
			if lbl == "" || len(lbl) > 63 || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
				return ""
			}
			if len(lbl) > 40 {
				if !validAlphaTLD || strings.Contains(lbl, "_") || !strings.Contains(lbl, "-") {
					return ""
				}
			}
		}
	}

	if port != "" {
		return host + ":" + port
	}
	return host
}

func addCausalUnique(list *[]string, value string, max int) {
	if value == "" {
		return
	}
	for _, v := range *list {
		if v == value {
			return
		}
	}
	if max > 0 && len(*list) >= max {
		return
	}
	*list = append(*list, value)
}

func cleanCausalValue(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return ""
	}
	s = redactSignalText(s)
	if max > 0 && len(s) > max {
		s = truncateUTF8([]byte(s), max)
	}
	return s
}

func parseCausalURLHost(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	for strings.HasSuffix(s, ".") || strings.HasSuffix(s, ":") {
		s = s[:len(s)-1]
	}
	for strings.HasSuffix(s, "]") && strings.Count(s, "[") < strings.Count(s, "]") {
		s = s[:len(s)-1]
	}
	if u, err := url.Parse(s); err == nil && u != nil && u.Host != "" {
		return u.Host
	}
	// Fallback for malformed URLs (e.g. unescaped '@' inside password):
	// strip scheme, isolate authority before '/?#', discard everything through last '@'.
	idx := strings.Index(s, "://")
	if idx < 0 {
		return ""
	}
	rest := s[idx+3:]
	if cut := strings.IndexAny(rest, "/?#"); cut >= 0 {
		rest = rest[:cut]
	}
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest = rest[at+1:]
	}
	return rest
}

func causalRequestSecrets(h http.Header) []string {
	if len(h) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		v := strings.ToLower(strings.TrimSpace(raw))
		if len(v) < 4 || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, raw := range h.Values("Cookie") {
		for _, part := range strings.Split(raw, ";") {
			if _, val, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				add(val)
			}
		}
	}
	for _, raw := range h.Values("Authorization") {
		trimmed := strings.TrimSpace(raw)
		add(trimmed)
		if fields := strings.Fields(trimmed); len(fields) >= 2 {
			add(fields[len(fields)-1])
		}
	}
	for _, name := range []string{"X-Api-Key", "Api-Key", "X-Auth-Token", "X-Access-Token", "X-Session-Token", "X-Csrf-Token", "X-Xsrf-Token"} {
		for _, raw := range h.Values(name) {
			add(raw)
		}
	}
	return out
}

func causalMatchesRequestSecret(candidate string, secrets []string) bool {
	if candidate == "" || len(secrets) == 0 {
		return false
	}
	cand := strings.ToLower(candidate)
	for _, sec := range secrets {
		if cand == sec {
			return true
		}
		if len(cand) >= 6 && !strings.Contains(sec, "://") && strings.Contains(sec, cand) {
			return true
		}
	}
	return false
}

func extractCausalAuthorities(text string, allowRawDomains bool, add func(string)) {
	text = causalPrepareTopologyText(text)
	for _, rawURL := range causalURLRe.FindAllString(text, -1) {
		if host := parseCausalURLHost(rawURL); host != "" {
			add(normalizeCausalAuthority(host))
		}
	}
	scrubbed := causalURLUserinfoRe.ReplaceAllString(text, "$1")
	for _, m := range causalDirectiveHostRe.FindAllStringSubmatch(scrubbed, -1) {
		if len(m) <= 1 {
			continue
		}
		norm := normalizeCausalAuthority(m[1])
		if norm == "" {
			continue
		}
		if !allowRawDomains && !strings.ContainsAny(norm, ".:") {
			continue
		}
		add(norm)
	}
	if !allowRawDomains {
		return
	}
	for _, idx := range causalDomainRe.FindAllStringSubmatchIndex(scrubbed, -1) {
		if len(idx) < 4 || idx[2] < 0 || idx[3] < 0 {
			continue
		}
		start, end := idx[2], idx[3]
		if start > 0 && scrubbed[start-1] == '@' {
			continue
		}
		if end < len(scrubbed) && scrubbed[end] == '@' {
			continue
		}
		add(normalizeCausalAuthority(scrubbed[start:end]))
	}
}

func causalPrepareTopologyText(text string) string {
	text = strings.ToValidUTF8(text, "?")
	const redactPad = 1024
	if len(text) > causalMaxTopologyBodyScan+redactPad {
		text = text[:causalMaxTopologyBodyScan+redactPad]
	}
	// Redact secrets before scanning or truncating so secrets crossing the scan
	// boundary never leave partial tokens behind.
	text = redactSignalText(text)
	if len(text) > causalMaxTopologyBodyScan {
		text = text[:causalMaxTopologyBodyScan]
	}
	return text
}

// causalBodyVhostAllowed keeps response-body URL hosts that are routing
// clues: private/internal/non-ICANN names and the target's own domain/subdomains.
// Public third-party HTML/XML references (xmlns, CDN scripts/styles) are noise.
func causalBodyVhostAllowed(candidate, asset string) bool {
	ch, _ := splitCausalHostPort(candidate)
	if ch == "" {
		return false
	}
	ah, _ := splitCausalHostPort(asset)
	if ah != "" {
		if ch == ah {
			return true
		}
		if _, err := netip.ParseAddr(ah); err != nil {
			scope := ah
			if root, err := publicsuffix.EffectiveTLDPlusOne(ah); err == nil && root != "" {
				scope = root
			}
			if ch == scope || strings.HasSuffix(ch, "."+scope) {
				return true
			}
		}
	}
	if addr, err := netip.ParseAddr(ch); err == nil {
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
			addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalMulticast() ||
			addr.IsInterfaceLocalMulticast() {
			return true
		}
		for _, prefix := range causalInternalIPPrefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
		return false
	}
	if !strings.Contains(ch, ".") {
		return true
	}
	tld := ch[strings.LastIndexByte(ch, '.')+1:]
	switch tld {
	case "localhost", "local", "internal", "lan", "home", "corp", "intranet", "test", "example", "invalid", "arpa":
		return true
	}
	_, icann := publicsuffix.PublicSuffix("a." + tld)
	return !icann
}

// extractCausalBodyAuthorities restricts response-body extraction to explicit
// routing/vhost directives and body URL hosts that pass causalBodyVhostAllowed.
func extractCausalBodyAuthorities(text, asset string, add func(string)) {
	text = causalPrepareTopologyText(text)
	text = causalXMLNSAttrRe.ReplaceAllString(text, " ")
	scrubbed := causalURLUserinfoRe.ReplaceAllString(text, "$1")
	for _, rawURL := range causalURLRe.FindAllString(scrubbed, -1) {
		host := parseCausalURLHost(rawURL)
		norm := normalizeCausalAuthority(host)
		if norm != "" && causalBodyVhostAllowed(norm, asset) {
			add(norm)
		}
	}
	for _, m := range causalDirectiveHostRe.FindAllStringSubmatch(scrubbed, -1) {
		if len(m) > 1 {
			if norm := normalizeCausalAuthority(m[1]); norm != "" {
				add(norm)
			}
		}
	}
	for _, m := range causalServerNameRe.FindAllStringSubmatch(scrubbed, -1) {
		if len(m) > 1 {
			if norm := normalizeCausalAuthority(m[1]); norm != "" {
				add(norm)
			}
		}
	}
	for _, m := range causalServerAtRe.FindAllStringSubmatch(scrubbed, -1) {
		if len(m) < 3 {
			continue
		}
		host, _ := splitCausalHostPort(m[1])
		if host == "" {
			continue
		}
		authority := m[1]
		if port := strings.TrimSpace(m[2]); port != "" {
			authority = net.JoinHostPort(host, port)
		}
		if norm := normalizeCausalAuthority(authority); norm != "" {
			add(norm)
		}
	}
}

type causalPrecomputedTopology struct {
	asset    string
	banners  []string
	errorSig string
	vhosts   []string
}

// causalHTTPProtocolToken rejects bare HTTP header names/protocol values that
// occasional body text (for example "Connection: keep-alive") leaks as if they
// were hostnames. Authorities with a dot or a valid host:port stay eligible.
func causalHTTPProtocolToken(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || strings.Contains(s, ".") {
		return false
	}
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" && p != "" {
		if n, perr := strconv.Atoi(p); perr == nil && n >= 1 && n <= 65535 {
			return false
		}
	}
	switch s {
	case "connection", "keep-alive", "close", "upgrade", "chunked", "te", "host",
		"proxy-connection", "transfer-encoding", "content-length", "expect", "trailer":
		return true
	}
	return false
}

func sameCausalAssetAuthority(candidate, asset string) bool {
	if candidate == "" || asset == "" {
		return false
	}
	if candidate == asset {
		return true
	}
	ah, ap := splitCausalHostPort(asset)
	ch, cp := splitCausalHostPort(candidate)
	if ah == "" || ch == "" || ch != ah {
		return false
	}
	return cp == "" || cp == ap
}

func precomputeCausalTopology(o Observed, host string, sh jepa.Shape) causalPrecomputedTopology {
	asset := host
	if asset == "" {
		asset = canonicalCausalHost("", o.ReqHost)
	}
	if asset == "" {
		return causalPrecomputedTopology{}
	}
	res := causalPrecomputedTopology{asset: asset}
	if o.RespHeader != nil {
		for _, name := range []string{"Server", "Via", "X-Powered-By"} {
			for _, headerVal := range o.RespHeader.Values(name) {
				for _, part := range strings.Split(headerVal, ",") {
					if v := cleanCausalValue(part, causalMaxBannerLen); v != "" {
						addCausalUnique(&res.banners, v, causalMaxBannersPerAsset)
					}
				}
			}
		}
	}
	if o.Status == 400 || o.Status == 403 || o.Status == 502 {
		res.errorSig = fmt.Sprintf("%d:%s:%s", o.Status, sh.Kind, sh.Skeleton)
	}
	reqSecrets := causalRequestSecrets(o.ReqHeader)
	addVhost := func(v string, fromBody bool) {
		if v == "" || (fromBody && causalHTTPProtocolToken(v)) || sameCausalAssetAuthority(v, asset) || causalMatchesRequestSecret(v, reqSecrets) {
			return
		}
		addCausalUnique(&res.vhosts, v, causalMaxVhostsPerAsset)
	}
	if v := normalizeCausalAuthority(o.ReqHost); v != "" {
		addVhost(v, false)
	}
	if o.RespHeader != nil {
		for _, name := range []string{"Location", "Content-Location", "X-Forwarded-Host", "X-Original-Host", "X-Backend-Host", "Host", "Link", "Refresh"} {
			for _, val := range o.RespHeader.Values(name) {
				extractCausalAuthorities(val, true, func(v string) { addVhost(v, false) })
			}
		}
	}
	if len(o.RespBody) > 0 {
		extractCausalBodyAuthorities(string(o.RespBody), asset, func(v string) { addVhost(v, true) })
	}
	return res
}

func (a *CausalAnalyzer) observeTopologyLocked(task *causalTaskState, pre causalPrecomputedTopology) {
	if pre.asset == "" {
		return
	}
	topo := task.topology[pre.asset]
	if topo == nil {
		if len(task.topology) >= causalMaxAssetsPerTask {
			var oldKey string
			var oldSeq uint64
			for k, v := range task.topology {
				if oldKey == "" || v.lastSeq < oldSeq {
					oldKey, oldSeq = k, v.lastSeq
				}
			}
			if oldKey != "" {
				delete(task.topology, oldKey)
			}
		}
		topo = &causalTopologyState{}
		task.topology[pre.asset] = topo
	}
	topo.lastSeq = a.nextSeqLocked()
	for _, b := range pre.banners {
		addCausalUnique(&topo.banners, b, causalMaxBannersPerAsset)
	}
	if pre.errorSig != "" {
		addCausalUnique(&topo.errorSigs, pre.errorSig, causalMaxErrorSigsPerAsset)
	}
	for _, v := range pre.vhosts {
		addCausalUnique(&topo.vhosts, v, causalMaxVhostsPerAsset)
	}
}

// SignalsForTask returns a deterministic copy of the task's dirty-state,
// timing and topology signals.
func (a *CausalAnalyzer) SignalsForTask(taskID string) []PassiveSignal {
	if a == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	a.mu.Lock()
	defer a.mu.Unlock()
	task := a.tasks[taskID]
	if task == nil {
		return nil
	}
	out := make([]PassiveSignal, 0, len(task.signals)+len(task.topology))
	for _, sig := range task.signals {
		cp := sig
		out = append(out, cp)
	}
	for _, stack := range a.stacksLocked(task) {
		if len(stack.Banners) == 0 && len(stack.ErrorSignatures) == 0 && len(stack.CandidateVhosts) == 0 {
			continue
		}
		detail := "banners=" + strings.Join(stack.Banners, ",") +
			" error_signatures=" + strings.Join(stack.ErrorSignatures, ",") +
			" candidate_vhosts=" + strings.Join(stack.CandidateVhosts, ",")
		out = append(out, PassiveSignal{
			Key:      "PROXY_STACK|" + taskID + "|" + stack.Asset + "|" + causalTopologyVersion(stack),
			Kind:     "PROXY_STACK",
			Severity: "medium",
			Host:     stack.Asset,
			Context:  "passive_topology",
			Detail:   cleanSignalDetail(redactSignalText(detail)),
			Count:    1,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// causalTopologyVersion folds the bounded topology contents into a
// deterministic version so the planner sees a changed stack under a new key
// while an unchanged one stays deduplicated.
func causalTopologyVersion(stack ProxyStack) string {
	parts := []string{
		stack.Asset,
		"b=" + strings.Join(stack.Banners, "\x1f"),
		"e=" + strings.Join(stack.ErrorSignatures, "\x1f"),
		"v=" + strings.Join(stack.CandidateVhosts, "\x1f"),
	}
	return causalShortHash("topology", strings.Join(parts, "\x1e"))
}

// causalSignalsForTasks returns every causal signal for the given task IDs
// (all tasks when none are given, matching the unscoped traffic tool catalog).
func (a *CausalAnalyzer) causalSignalsForTasks(taskIDs []int64) []PassiveSignal {
	if a == nil {
		return nil
	}
	var keys []string
	if len(taskIDs) == 0 {
		a.mu.Lock()
		for key := range a.tasks {
			keys = append(keys, key)
		}
		a.mu.Unlock()
	} else {
		for _, id := range positiveTaskIDs(taskIDs) {
			keys = append(keys, strconv.FormatInt(id, 10))
		}
	}
	sort.Strings(keys)
	var out []PassiveSignal
	for _, key := range keys {
		out = append(out, a.SignalsForTask(key)...)
	}
	return out
}

func causalSignalHostMatches(rawHost, hostName, port string, includeSub bool) bool {
	sigHost, sigPort := splitCausalHostPort(rawHost)
	if sigHost == "" {
		return false
	}
	queryHost, queryPort := splitCausalHostPort(hostName)
	if queryHost == "" {
		return false
	}
	wantPort := strings.TrimSpace(port)
	if wantPort == "" {
		wantPort = queryPort
	}
	if wantPort != "" {
		if sigPort != "" && sigPort != wantPort {
			return false
		}
		if sigPort == "" && wantPort != "80" && wantPort != "443" {
			return false
		}
	}
	if sigHost == queryHost {
		return true
	}
	return includeSub && strings.HasSuffix(sigHost, "."+queryHost)
}

// causalSignalsForSignalTool exposes the live causal analyzer leads through
// traffic_signals, matching its host filter and task scope, so the planner's
// advertised retrieval path returns the same causal evidence.
func (t *Traffic) causalSignalsForSignalTool(taskIDs []int64, hostName, port string, includeSub bool) []PassiveSignal {
	if t == nil {
		return nil
	}
	a := t.CausalAnalyzer()
	if a == nil {
		return nil
	}
	var out []PassiveSignal
	for _, sig := range a.causalSignalsForTasks(taskIDs) {
		if causalSignalHostMatches(sig.Host, hostName, port, includeSub) {
			out = append(out, sig)
		}
	}
	return out
}

func mergeCausalSignalReport(rep SignalReport, causal []PassiveSignal, limit int) SignalReport {
	if len(causal) == 0 {
		return rep
	}
	byKey := make(map[string]PassiveSignal, len(rep.Signals)+len(causal))
	for _, sig := range rep.Signals {
		byKey[sig.Key] = sig
	}
	total := rep.SignalCount
	for _, sig := range causal {
		sig.Template = sanitizeSignalTemplate(sig.Template)
		sig.Detail = cleanSignalDetailLimit(redactSignalText(sig.Detail), causalDetailLimit(sig.Kind))
		if prev, ok := byKey[sig.Key]; ok {
			if sig.Count > prev.Count {
				prev.Count = sig.Count
			}
			if severityRank(sig.Severity) < severityRank(prev.Severity) {
				prev.Severity = sig.Severity
				prev.Detail = sig.Detail
				prev.SampleID = sig.SampleID
			}
			byKey[sig.Key] = prev
			continue
		}
		if sig.Count == 0 {
			sig.Count = 1
		}
		byKey[sig.Key] = sig
		total++
	}
	all := make([]PassiveSignal, 0, len(byKey))
	for _, sig := range byKey {
		all = append(all, sig)
	}
	sort.SliceStable(all, func(i, j int) bool {
		ri, rj := severityRank(all[i].Severity), severityRank(all[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		if all[i].Host != all[j].Host {
			return all[i].Host < all[j].Host
		}
		return all[i].Key < all[j].Key
	})
	if limit <= 0 {
		limit = signalDefaultLimit
	}
	if limit > signalMaxLimit {
		limit = signalMaxLimit
	}
	truncated := rep.SignalTruncated || total > len(all)
	if len(all) > limit {
		all = all[:limit]
		truncated = true
	}
	copied := make([]PassiveSignal, len(all))
	copy(copied, all)
	return SignalReport{
		Host:            rep.Host,
		Scanned:         rep.Scanned,
		ScanTruncated:   rep.ScanTruncated,
		SignalCount:     total,
		SignalTruncated: truncated,
		Signals:         copied,
	}
}

func (a *CausalAnalyzer) stacksLocked(task *causalTaskState) []ProxyStack {
	assets := make([]string, 0, len(task.topology))
	for asset := range task.topology {
		assets = append(assets, asset)
	}
	sort.Strings(assets)
	out := make([]ProxyStack, 0, len(assets))
	for _, asset := range assets {
		topo := task.topology[asset]
		if topo == nil || (len(topo.banners) == 0 && len(topo.errorSigs) == 0 && len(topo.vhosts) == 0) {
			continue
		}
		out = append(out, ProxyStack{
			Asset:           asset,
			Banners:         append([]string(nil), topo.banners...),
			ErrorSignatures: append([]string(nil), topo.errorSigs...),
			CandidateVhosts: append([]string(nil), topo.vhosts...),
		})
	}
	return out
}

// ProxyStacksForTask returns a deterministic copy of the task's bounded
// passive topology per asset.
func (a *CausalAnalyzer) ProxyStacksForTask(taskID string) []ProxyStack {
	if a == nil {
		return nil
	}
	taskID = strings.TrimSpace(taskID)
	a.mu.Lock()
	defer a.mu.Unlock()
	task := a.tasks[taskID]
	if task == nil {
		return nil
	}
	return a.stacksLocked(task)
}
