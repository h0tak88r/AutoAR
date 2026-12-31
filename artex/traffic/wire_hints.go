package traffic

import (
	"fmt"
	"hash/maphash"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
)

const (
	hintRefusals = 3    // different refused requests of an intent on one endpoint
	hintRaceRuns = 3    // changing requests of an intent on a route that invites a race
	hintMaxPages = 4096 // endpoints remembered, per map
	hintMaxSent  = 256  // different requests remembered per endpoint or Bash call
	hintMaxText  = 64 << 10
	hintMaxQuery = 8 << 10 // how much of a request is searched for a payload
)

// hintTracker sees when an intent does by hand, in Bash, what RawHTTP and
// RaceHTTP do exactly. It adds one short text to the result of the command, once
// per intent (and per endpoint for a WAF). It never stops or changes a command.
type hintTracker struct {
	mu       sync.Mutex
	seed     maphash.Seed
	answered map[hintPage]string // last exchange of the task that answered a request without a payload
	runs     map[hintRun]*hintState
}

type hintPage struct{ taskID, host, method, template string }

type hintRun struct {
	taskID   string
	intentID int64
}

type hintState struct {
	told    map[string]struct{}
	refused map[hintPage]map[uint64]struct{} // different refused requests
	races   map[hintPage]int
	wrote   bool // a command held code that sends requests in parallel
}

func newHintTracker() *hintTracker {
	return &hintTracker{seed: maphash.MakeSeed(), answered: map[hintPage]string{}, runs: map[hintRun]*hintState{}}
}

func (h *hintTracker) runLocked(taskID string, intentID int64) *hintState {
	key := hintRun{taskID, intentID}
	r := h.runs[key]
	if r == nil {
		r = &hintState{told: map[string]struct{}{}, refused: map[hintPage]map[uint64]struct{}{}, races: map[hintPage]int{}}
		h.runs[key] = r
	}
	return r
}

func (h *hintTracker) forgetIntent(taskID string, intentID int64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.runs, hintRun{taskID, intentID})
}

// makeRoom drops an arbitrary entry of a full map before key is added.
func makeRoom[K comparable, V any](m map[K]V, key K, limit int) {
	if _, ok := m[key]; ok || len(m) < limit {
		return
	}
	for k := range m {
		delete(m, k)
		return
	}
}

// tellLocked adds a hint to an active call, unless the intent already had it.
func (h *hintTracker) tellLocked(g *BashLoopGuard, r *hintState, taskID, callToken, key, text string) {
	if _, ok := r.told[key]; !ok && g.addNote(taskID, callToken, "hint "+key, text) {
		r.told[key] = struct{}{}
	}
}

// hintHeaderValue matches the rest of a header line written by hand.
const hintHeaderValue = `[^\n"':]{0,6}:[ \t]*(?:[^\s"'(][^"'\n]*?(?:\\r|\\n|\n|$|["']\s*[,\]"'])|["']\s*\+[^\n]*?\\r)`

var (
	// A Bash command that sends requests in parallel.
	hintParallelRe = regexp.MustCompile(`\bxargs\b[^\n|]*\s(?:-P\s*|--max-procs[= ])(?:0|[2-9]|[1-9]\d)` +
		`|\bparallel\s+(?:-|:::)|\bcurl\b[^\n]*\s(?:--parallel\b|-Z\b)` +
		`|ThreadPoolExecutor|ProcessPoolExecutor|asyncio\.(?:gather|TaskGroup)|threading\.(?:Thread|Barrier)|multiprocessing|\bgevent\b|grequests|Promise\.all`)
	hintBackgroundRe = regexp.MustCompile(`[^&>|]&(?:\s|\)|$)`)
	hintWaitRe       = regexp.MustCompile(`(?:^|[\s;&)])wait(?:$|[\s;)])`)
	hintScriptRe     = regexp.MustCompile(`\b(?:python[0-9.]*|node|bash|sh|ruby|perl)\s+[^\s|;&<>]+|(?:^|[\s;&(])\./\S+`)

	// A route whose state is spent or moved once, where a race pays.
	hintRaceRouteRe = regexp.MustCompile(`(?i:redeem|redemption|coupon|voucher|transfer|withdraw|checkout)|(?i:balance)s?(?:[^a-z]|$)` +
		`|(?:^|[^a-zA-Z])(?i:upvote|downvote|vote|claim)s?(?:[^a-z]|$)`)

	// HTTP bytes written by hand, and the two framing headers in them. A header
	// counts when it is written as a line: its value ends the line or a quoted item
	// of a list, or is added to the string. A parser of the answer names it only.
	hintRawSenderRe = regexp.MustCompile(`(?:^|[\s;|&(])(?:nc|ncat|netcat|socat|telnet)\s|openssl\s+s_client|/dev/tcp/|socket\.(?:socket|create_connection)|net\.(?:Dial|connect|createConnection)|asyncio\.open_connection`)
	hintHeadEndRe   = regexp.MustCompile(`HTTP/1\.[01]|\\r\\n\\r\\n|\\n\\n|\r?\n\r?\n`)
	hintGrepRe      = regexp.MustCompile(`\b[ef]?grep\s+(?:-\S+\s+)*(?:'[^']*'|"[^"]*"|\S+)`)
	hintLengthRe    = regexp.MustCompile(`(?i)content-length` + hintHeaderValue)
	hintEncodingRe  = regexp.MustCompile(`(?i)transfer-encoding` + hintHeaderValue)
	hintCurlRe      = regexp.MustCompile(`\bcurl\s`)
	hintCurlTERe    = regexp.MustCompile(`(?i)(?:-H|--header)[= ]*\$?['"]?\s*transfer-encoding`)
	hintCurlCLRe    = regexp.MustCompile(`(?i)(?:-H|--header)[= ]*\$?['"]?\s*content-length`)

	// The refusal page of a known WAF.
	hintWAFPageRe = regexp.MustCompile(`(?i)mod_?security|web application firewall|attention required! \| cloudflare|sorry, you have been blocked|sucuri website firewall|incapsula incident|wordfence|the requested url was rejected\. please consult`)
	// What an attack payload holds and an ordinary value or an object id does not.
	hintPayloadRe = regexp.MustCompile("(?i)'|`" + `|<[a-z/!?%]|\.\./|\.\.\\|\$[({]|\{\{|\{%|/etc/|[;|]\s*(?:id|cat|ls|whoami|sleep|curl|wget|ping)\b` +
		`|\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|\b(?:sleep|benchmark|extractvalue|updatexml|load_file)\s*\(|\b(?:or|and)\b\s+["\d(]+\s*=|\bon(?:error|load|mouseover)\s*=|javascript:|php://|file://`)
)

const (
	raceHintAdvice = " If you test a race, use RaceHTTP: commands and threads start at different times and miss the window, while RaceHTTP releases 2 to 32 requests together (the last byte of each HTTP/1.1 request, or one HTTP/2 packet with \"mode\":\"h2_single_packet\") and groups the answers. " +
		`Minimal call: {"single":{"method":"POST","url":"<url>","headers":[{"name":"Cookie","value":"<session>"}],"body":"<body>"},"count":20}. Add "rounds" and "between_rounds" to repeat it from a clean state. If this is no race test, go on.`
	desyncHintAdvice = " If you test request smuggling or a parsing difference between two servers, use RawHTTP desync_probe: it compiles the CL.TE, TE.CL, obfuscated TE and double Content-Length variants, sends each with a follow-up request on one connection, compares them with a baseline and records every exchange. " +
		`Minimal call: {"desync_probe":{"carrier":{"method":"POST","url":"<url>"},"smuggled":{"method":"GET","url":"<url of a path that does not exist>"},"follower":{"method":"GET","url":"<url>"}}}. For other exact bytes use RawHTTP raw_wire. If this is no framing test, go on.`
	wafHintAdvice = " If a WAF refuses the payload, do not change it again in curl: call RawHTTP once with waf_differential {benign_baseline, blocked_probe} (copy both requests from traffic_get). It sends at most 24 fixed encodings of the refused request, compares each answer with the normal one and records every exchange. If the refusal is a missing right or a lost session, this does not apply."
)

// ObserveBashCommand reads the text of a Bash command that an intent starts.
func (t *Traffic) ObserveBashCommand(call *BashLoopCall, command string) {
	if t == nil || t.hints == nil || call == nil {
		return
	}
	if len(command) > hintMaxText {
		command = command[:hintMaxText]
	}
	g := call.guard
	intentID := g.IntentOf(call.taskID, call.token)
	if intentID == 0 {
		return
	}
	parallel := hintParallelRe.MatchString(command) || hintBackgroundRe.MatchString(command) && hintWaitRe.MatchString(command)
	framing := handmadeFraming(command)

	h := t.hints
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.runLocked(call.taskID, intentID)
	r.wrote = r.wrote || parallel
	// A script written by an earlier command runs in this one.
	call.setParallel(parallel || r.wrote && hintScriptRe.MatchString(command))
	if framing != "" {
		h.tellLocked(g, r, call.taskID, call.token, "desync", "[ARTEX tool hint] "+framing+desyncHintAdvice)
	}
}

// handmadeFraming says how a command writes conflicting HTTP framing by hand, ""
// when it does not. Raw HTTP alone is no sign of a framing test, whatever answers.
func handmadeFraming(command string) string {
	sent := hintGrepRe.ReplaceAllString(command, "")
	for _, curl := range hintCurlRe.Split(sent, -1)[1:] {
		if framingConflict(curl, hintCurlTERe, hintCurlCLRe) {
			return "This curl command sends conflicting Transfer-Encoding or Content-Length headers, and curl may change them."
		}
	}
	if !hintRawSenderRe.MatchString(sent) {
		return ""
	}
	for _, head := range hintHeadEndRe.Split(sent, -1) {
		if framingConflict(head, hintEncodingRe, hintLengthRe) {
			return "This command writes ambiguous HTTP framing by hand on a raw socket."
		}
	}
	return ""
}

// framingConflict reports whether the headers of one request frame its body twice:
// Transfer-Encoding with Content-Length, or one of them more than once.
func framingConflict(head string, encoding, length *regexp.Regexp) bool {
	return len(encoding.FindAllString(head, 2))+len(length.FindAllString(head, 2)) > 1
}

// observeHints reads one recorded answer to an unchanged request. callToken is ""
// for an exchange that no Bash call sent.
func (t *Traffic) observeHints(id, taskID, callToken string, rq requestView, rs responseView) {
	if t.hints == nil || id == "" || taskID == "" || rq.url == nil || rq.unavailable || rs.status < 200 {
		return
	}
	hostHdr := rq.rawHost
	if hostHdr == "" {
		hostHdr = rq.header.Get("Host")
	}
	method := strings.ToUpper(rq.method)
	page := hintPage{taskID, reconHostLabel(rq.url, hostHdr), method, db.TemplatePath(rq.url.EscapedPath())}
	g := t.bashLoopGuardIfSet()
	intentID := g.IntentOf(taskID, callToken)
	payload, named, blocked := hintPayload(rq), false, false
	if rs.status == http.StatusForbidden || rs.status == http.StatusNotAcceptable {
		// A rate limit or a bot check is told by the backoff.
		page := observedBody(rs.header, rs.body)
		blocked = !egress.RateLimited(rs.status, rs.header, page)
		named = hintWAFPageRe.Match(page)
	}
	changes := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete

	h := t.hints
	h.mu.Lock()
	defer h.mu.Unlock()
	if rs.status < 400 && !payload {
		makeRoom(h.answered, page, hintMaxPages)
		h.answered[page] = id
	}
	normal := h.answered[page]
	// Another 403 than the page of a WAF is a missing right, unless the route
	// answers and the refused request holds a payload.
	refused := blocked && (named || payload && normal != "")
	if intentID == 0 || !refused && !changes {
		return
	}
	r := h.runLocked(taskID, intentID)
	name := boundedOneLine(method, 16) + " " + boundedOneLine(page.host, 120) + boundedOneLine(page.template, 120)
	body := rq.body[:min(len(rq.body), hintMaxText)]
	sent := maphash.String(h.seed, method+"\n"+rq.url.String()+"\n"+strconv.Itoa(len(rq.body))+"\n"+string(body))
	if refused {
		makeRoom(r.refused, page, hintMaxPages)
		if r.refused[page] == nil {
			r.refused[page] = map[uint64]struct{}{}
		}
		if len(r.refused[page]) < hintRefusals {
			r.refused[page][sent] = struct{}{}
		}
		if len(r.refused[page]) >= hintRefusals {
			text := fmt.Sprintf("[ARTEX tool hint] %d different requests to %s were refused (HTTP %d, blocked exchange %s)", hintRefusals, name, rs.status, boundedOneLine(id, 32))
			if normal != "" {
				text += fmt.Sprintf(", while a normal request got an answer (exchange %s)", boundedOneLine(normal, 32))
			}
			h.tellLocked(g, r, taskID, callToken, "waf "+name, text+"."+wafHintAdvice)
		}
	}
	if !changes {
		return
	}
	if g.countSent(taskID, callToken, sent) > 1 {
		h.tellLocked(g, r, taskID, callToken, "race", fmt.Sprintf("[ARTEX tool hint] This command sent the same %s more than once, from code that runs jobs in parallel.", name)+raceHintAdvice)
	}
	if hintRaceRouteRe.MatchString(rq.url.Path) {
		makeRoom(r.races, page, hintMaxPages)
		if r.races[page]++; r.races[page] >= hintRaceRuns {
			h.tellLocked(g, r, taskID, callToken, "race", fmt.Sprintf("[ARTEX tool hint] %d requests of this intent went to %s with Bash. Such a route often checks a state and changes it in two steps.", r.races[page], name)+raceHintAdvice)
		}
	}
}

// hintPayload reports whether the query or the body of a request holds an attack
// payload.
func hintPayload(rq requestView) bool {
	body := observedBody(rq.header, rq.body)
	text := rq.url.RawQuery + "\n" + string(body[:min(len(body), hintMaxQuery)])
	for range 2 { // payloads are often encoded twice
		if plain, err := url.QueryUnescape(text); err == nil {
			text = plain
		}
	}
	return hintPayloadRe.MatchString(text)
}

func (c *BashLoopCall) setParallel(on bool) {
	c.guard.mu.Lock()
	defer c.guard.mu.Unlock()
	c.parallel = on
}

// countSent counts one request of an active Bash call that sends in parallel, and
// returns how often the call sent it, 0 for any other call.
func (g *BashLoopGuard) countSent(taskID, callToken string, sent uint64) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	call := g.calls[taskID][callToken]
	if call == nil || !call.parallel {
		return 0
	}
	if call.sent == nil {
		call.sent = map[uint64]int{}
	}
	makeRoom(call.sent, sent, hintMaxSent)
	call.sent[sent]++
	return call.sent[sent]
}

// signalNextSteps names the tool that tests a kind of lead, once per report.
func signalNextSteps(signals []PassiveSignal) []string {
	var steps []string
	for _, step := range []struct{ kind, text string }{
		{"DIRTY_STATE_MUTATION", "DIRTY_STATE_MUTATION: a worker tests it with RaceHTTP (rounds and between_rounds, or a few writes and many reads in one requests call), not with parallel curl or threads."},
		{"PROXY_STACK", "PROXY_STACK: when a hypothesis depends on two servers reading one request differently, a worker tests it with RawHTTP desync_probe, not with nc, a socket or curl."},
		{"js_chunk_manifest", "js_chunk_manifest: compare the listed pages with traffic_surface; a worker requests the ones without a recorded route, with and without a session."},
		{"browser_only_routes", "browser_only_routes: traffic_surface lists them under browser_only; no exchange exists, so a worker has to request the route to see an answer."},
		{"postmessage_no_origin_check", "postmessage_no_origin_check: open the script with traffic_get and read the handler at the named byte; it is a lead until a page of another origin reaches it."},
		{"postmessage_wildcard_target", "postmessage_wildcard_target: read what is sent and to which window; it matters only when another origin can hold that window."},
	} {
		for _, s := range signals {
			if s.Kind == step.kind {
				steps = append(steps, step.text)
				break
			}
		}
	}
	return steps
}
