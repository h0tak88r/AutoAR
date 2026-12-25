package traffic

import (
	"bytes"
	"fmt"
	"hash/maphash"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/jepa"
)

const (
	// NotFoundStormEnv sets how many "not found" answers in a row, on varied
	// paths of one host and without a new route, an intent gets before its Bash
	// result says so. "0" or "off" turns the detection off.
	NotFoundStormEnv     = "ARTEX_NOT_FOUND_STORM"
	defaultNotFoundStorm = 400
	// notFoundStopFactor times the threshold stops the commands that go on. It
	// leaves room for a common wordlist (a few thousand words) whose hits are
	// far apart.
	notFoundStopFactor = 4

	reconSamePath    = 3  // answers of one path template that count in one run
	reconCatchAllRun = 20 // paths in a row with one same answer: a catch-all
	reconStopMin     = 50 // not-found answers that make a command part of a storm
	reconMaxShapes   = 8  // other 404 pages that restart a run, per host
	reconPrefixMin   = 50 // tested paths that make a prefix covered (agent.MinDiscoveryWordlistEntries)
	reconListed      = 12 // prefixes listed per task

	reconMaxHosts    = 256
	reconMaxPaths    = 20000
	reconMaxPrefixes = 512

	blockedRunMin   = 10 // refusals in a row of pages that worked before
	blockedRunPages = 3  // distinct pages among them
)

// NotFoundStorm returns ARTEX_NOT_FOUND_STORM, 0 when turned off and 400 when
// unset or invalid.
func NotFoundStorm() int {
	raw := strings.TrimSpace(os.Getenv(NotFoundStormEnv))
	if raw == "0" || strings.EqualFold(raw, "off") {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000000 {
		return n
	}
	return defaultNotFoundStorm
}

// ReconCoverage is a path prefix of a host on which a task already tested many
// names.
type ReconCoverage struct {
	Host     string `json:"host"`
	Prefix   string `json:"prefix"`
	NotFound int    `json:"not_found"` // distinct paths directly below it that do not exist
	Routes   int    `json:"routes"`    // distinct paths directly below it that answered
}

type reconHostKey struct{ taskID, host string }

// reconHost is what a task knows of the paths of one host.
type reconHost struct {
	routes   map[uint64]bool // path template that answered; true when with 2xx or 3xx
	missing  map[uint64]struct{}
	prefixes map[string]*ReconCoverage
	shapes   map[string]struct{} // structures of the 404 pages
	catchAll reconAnswer         // the answer the host gives to any unknown path
	runs     map[int64]*reconRun // per intent

	blocked      int
	blockedPages map[uint64]struct{}
}

// reconRun is the current run of not-found answers of one intent on one host.
type reconRun struct {
	count   int
	seen    map[uint64]int
	calls   map[string]int // answers per Bash call
	noticed bool

	last     reconAnswer // same answer on the paths since, a possible catch-all
	lastSeen map[uint64]string
}

func (r *reconRun) restart() {
	r.count, r.noticed = 0, false
	r.seen, r.calls = map[uint64]int{}, map[string]int{}
}

// reconAnswer identifies an answer other than a 404: its status, and its body
// and Location as sent and without the requested path in them.
type reconAnswer struct {
	status        int
	raw, stripped uint64
}

func (a reconAnswer) same(b reconAnswer) bool {
	return a.status != 0 && a.status == b.status && (a.raw == b.raw || a.stripped == b.stripped)
}

// reconVerdict is what one answer changes for the intent that got it.
type reconVerdict struct {
	notice  int      // not-found answers in a row, when the intent must be told
	stop    int      // the same, when the commands in calls must be stopped
	calls   []string // tokens of these commands
	blocked bool     // the host refuses pages that worked before
}

// reconTracker watches which paths a task tests on each host. It tells a sweep
// that finds nothing from one that finds routes, and remembers what was covered.
// It lives in memory: a restart of the panel starts it afresh.
type reconTracker struct {
	mu        sync.Mutex
	threshold int
	seed      maphash.Seed
	hosts     map[reconHostKey]*reconHost
}

func newReconTracker(threshold int) *reconTracker {
	return &reconTracker{threshold: threshold, seed: maphash.MakeSeed(), hosts: map[reconHostKey]*reconHost{}}
}

// reconSample is one answer of the target to a task.
type reconSample struct {
	taskID    string
	intentID  int64
	callToken string
	method    string
	url       *url.URL
	hostHdr   string
	status    int
	header    http.Header
	body      []byte
	truncated bool
}

// reconHostLabel names the site a request asks for: another Host header on the
// same address is another site.
func reconHostLabel(u *url.URL, hostHdr string) string {
	host := egress.HostKey(u)
	hostHdr = strings.TrimSpace(hostHdr)
	if hostHdr == "" || strings.EqualFold(hostHdr, u.Host) {
		return host
	}
	if named := egress.HostKey(&url.URL{Scheme: u.Scheme, Host: hostHdr}); named != host {
		return host + " (Host: " + strings.ToLower(hostHdr) + ")"
	}
	return host
}

// reconPrefix is the directory of a path template.
func reconPrefix(template string) string {
	template = strings.TrimSuffix(template, "/")
	if template == "" {
		return "/"
	}
	return template[:strings.LastIndexByte(template, '/')+1]
}

func (t *reconTracker) hostLocked(key reconHostKey) *reconHost {
	h := t.hosts[key]
	if h != nil {
		return h
	}
	if len(t.hosts) >= reconMaxHosts {
		// The least explored one goes first: a sweep of Host names leaves many
		// hosts with one path each.
		var drop reconHostKey
		least := -1
		for k, o := range t.hosts {
			if n := len(o.routes) + len(o.missing); least < 0 || n < least {
				drop, least = k, n
			}
		}
		delete(t.hosts, drop)
	}
	h = &reconHost{routes: map[uint64]bool{}, missing: map[uint64]struct{}{}, prefixes: map[string]*ReconCoverage{},
		shapes: map[string]struct{}{}, runs: map[int64]*reconRun{}, blockedPages: map[uint64]struct{}{}}
	t.hosts[key] = h
	return h
}

func (h *reconHost) prefix(host, prefix string) *ReconCoverage {
	p := h.prefixes[prefix]
	if p == nil {
		p = &ReconCoverage{Host: host, Prefix: prefix}
		if len(h.prefixes) < reconMaxPrefixes {
			h.prefixes[prefix] = p
		}
	}
	return p
}

func (t *reconTracker) answer(s reconSample) reconAnswer {
	body := append([]byte(strconv.Itoa(s.status)+"\n"+s.header.Get("Location")+"\n"), s.body...)
	a := reconAnswer{status: s.status, raw: maphash.Bytes(t.seed, body)}
	stripped := body
	for _, path := range []string{s.url.RequestURI(), url.QueryEscape(s.url.Path), s.url.EscapedPath(), s.url.Path} {
		if len(path) > 1 {
			stripped = bytes.ReplaceAll(stripped, []byte(path), nil)
		}
	}
	a.stripped = maphash.Bytes(t.seed, stripped)
	return a
}

// observe records one answer. A route that is new to the task restarts the run
// of the intent. An answer that says nothing about a path (a rate limit, a
// gateway error) is ignored, and so is another answer of a known route.
func (t *reconTracker) observe(s reconSample) (v reconVerdict) {
	if t == nil || s.taskID == "" || s.url == nil || s.status < 200 {
		return v
	}
	switch s.status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return v
	}
	template := db.TemplatePath(s.url.EscapedPath())
	if !strings.HasPrefix(template, "/") {
		return v // "OPTIONS *"
	}
	host := reconHostLabel(s.url, s.hostHdr)
	notFound := s.status == http.StatusNotFound || s.status == http.StatusGone
	page := maphash.String(t.seed, template)

	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.hostLocked(reconHostKey{s.taskID, host})
	r := h.runs[s.intentID]
	if r == nil {
		r = &reconRun{lastSeen: map[uint64]string{}}
		r.restart()
		h.runs[s.intentID] = r
	}
	worked, known := h.routes[page]
	v.blocked = h.refused(s, page, worked)

	prefix := reconPrefix(template)
	if !notFound {
		if known {
			h.routes[page] = worked || s.status < 400
			return v
		}
		a := reconAnswer{}
		if !s.truncated {
			a = t.answer(s)
		}
		if !h.catchAll.same(a) {
			if !r.last.same(a) {
				r.last, r.lastSeen = a, map[uint64]string{}
			}
			r.lastSeen[page] = prefix
			if len(h.routes) < reconMaxPaths {
				h.routes[page] = s.status < 400
			}
			h.prefix(host, prefix).Routes++
			if len(r.lastSeen) < reconCatchAllRun {
				r.restart()
				return v
			}
			// These paths are no routes: the host answers so to any path.
			h.catchAll = a
			r.restart()
			for p, dir := range r.lastSeen {
				delete(h.routes, p)
				h.prefix(host, dir).Routes--
				h.miss(host, dir, p)
				r.seen[p] = 1
				r.count++
				r.calls[s.callToken]++
			}
			r.last, r.lastSeen = reconAnswer{}, map[uint64]string{}
			return t.verdict(r, v)
		}
	} else {
		r.last, r.lastSeen = reconAnswer{}, map[uint64]string{}
		if known {
			return v
		}
		shape := jepa.ShapeOf(s.status, s.header.Get("Content-Type"), nil, s.body, strings.Split(s.url.Path, "/")).Skeleton
		if _, ok := h.shapes[shape]; !ok && len(h.shapes) < reconMaxShapes {
			// Another 404 page than the usual one: another part of the
			// application answers below this path.
			if h.shapes[shape] = struct{}{}; len(h.shapes) > 1 {
				r.restart()
			}
		}
	}
	h.miss(host, prefix, page)
	if r.seen[page] < reconSamePath {
		r.seen[page]++
		r.count++
		r.calls[s.callToken]++
	}
	return t.verdict(r, v)
}

func (h *reconHost) miss(host, prefix string, page uint64) {
	if _, ok := h.missing[page]; ok || len(h.missing) >= reconMaxPaths {
		return
	}
	h.missing[page] = struct{}{}
	h.prefix(host, prefix).NotFound++
}

func (t *reconTracker) verdict(r *reconRun, v reconVerdict) reconVerdict {
	switch {
	case t.threshold <= 0:
	case r.count >= notFoundStopFactor*t.threshold:
		v.stop = r.count
		for token, n := range r.calls {
			if token != "" && n >= reconStopMin {
				v.calls = append(v.calls, token)
			}
		}
		r.restart()
	case r.count >= t.threshold && !r.noticed:
		r.noticed = true
		v.notice = r.count
	}
	return v
}

// refused reports that the host now refuses, one after the other, pages that
// worked for this task: the sign of a ban of the address, of a WAF that closed,
// or of a lost session. Only plain reads count, since a payload in a query or a
// body is refused for itself.
func (h *reconHost) refused(s reconSample, page uint64, worked bool) bool {
	if s.status != http.StatusForbidden && s.status != http.StatusNotAcceptable {
		if s.status < 400 || s.status == http.StatusNotFound {
			h.blocked, h.blockedPages = 0, map[uint64]struct{}{}
		}
		return false
	}
	if !worked || s.url.RawQuery != "" || (s.method != http.MethodGet && s.method != http.MethodHead) {
		return false
	}
	h.blocked++
	h.blockedPages[page] = struct{}{}
	if h.blocked < blockedRunMin || len(h.blockedPages) < blockedRunPages {
		return false
	}
	h.blocked, h.blockedPages = 0, map[uint64]struct{}{}
	return true
}

// forgetIntent drops the runs of an intent that starts or ends. What the task
// covered stays.
func (t *reconTracker) forgetIntent(taskID string, intentID int64) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, h := range t.hosts {
		if k.taskID == taskID {
			delete(h.runs, intentID)
		}
	}
}

func (t *reconTracker) coverage(taskID string) []ReconCoverage {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []ReconCoverage
	for k, h := range t.hosts {
		if k.taskID != taskID {
			continue
		}
		for _, p := range h.prefixes {
			if p.NotFound >= reconPrefixMin {
				out = append(out, *p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.NotFound != b.NotFound {
			return a.NotFound > b.NotFound
		}
		return a.Host+a.Prefix < b.Host+b.Prefix
	})
	if len(out) > reconListed {
		out = out[:reconListed]
	}
	for i := range out {
		out[i].Host, out[i].Prefix = boundedOneLine(out[i].Host, 120), boundedOneLine(out[i].Prefix, 120)
	}
	return out
}

// ReconCoverage lists the path prefixes on which the task already tested many
// names, most tested first.
func (t *Traffic) ReconCoverage(taskID string) []ReconCoverage {
	if t == nil {
		return nil
	}
	return t.recon.coverage(taskID)
}

// ForgetReconRuns starts the not-found runs and the tool hints of an intent
// afresh.
func (t *Traffic) ForgetReconRuns(taskID string, intentID int64) {
	if t != nil {
		t.recon.forgetIntent(taskID, intentID)
		t.hints.forgetIntent(taskID, intentID)
	}
}

// observeLimits slows the requests to a host that answers with a rate limit. It
// reads what the target answered, before any response rule.
func (t *Traffic) observeLimits(taskID, callToken string, rq requestView, rs responseView) {
	if t.backoff == nil || rq.url == nil || rs.status == 0 {
		return
	}
	host := egress.HostKey(rq.url)
	var body []byte
	if rs.status == http.StatusForbidden || rs.status == http.StatusServiceUnavailable {
		body = observedBody(rs.header, rs.body)
	}
	if !egress.RateLimited(rs.status, rs.header, body) {
		t.backoff.Answered(host)
		return
	}
	t.backoff.Limited(host, rs.header)
	t.bashLoopGuardIfSet().addNote(taskID, callToken, "limit "+host,
		fmt.Sprintf("[ARTEX target backoff] %s answered with a rate limit or a bot check (HTTP %d).", boundedOneLine(host, 120), rs.status)+backoffAdvice)
}

const backoffAdvice = " ARTEX now holds the requests to this host for a while and lets them through one by one, then returns to normal speed as the host answers again. Until then, a request can wait up to 30 seconds here: give your tools a longer timeout, do not read response times as a signal, use fewer threads and a lower rate, and send only the requests you need."

// observeRecon feeds one recorded answer of an unchanged request to the recon
// tracker and applies its verdict to the Bash calls of the intent that got it.
func (t *Traffic) observeRecon(taskID, callToken string, rq requestView, rs responseView) {
	if t.recon == nil || taskID == "" || rq.url == nil || rq.unavailable {
		return
	}
	g := t.bashLoopGuardIfSet()
	intentID := g.IntentOf(taskID, callToken)
	hostHdr := rq.rawHost
	if hostHdr == "" {
		hostHdr = rq.header.Get("Host")
	}
	body, truncated := observedBodyWithTruncation(rs.header, rs.body)
	v := t.recon.observe(reconSample{taskID: taskID, intentID: intentID, callToken: callToken, method: strings.ToUpper(rq.method),
		url: rq.url, hostHdr: hostHdr, status: rs.status, header: rs.header, body: body, truncated: truncated})
	host := egress.HostKey(rq.url)
	shown := boundedOneLine(reconHostLabel(rq.url, hostHdr), 160)
	if v.blocked && t.backoff != nil {
		t.backoff.Limited(host, nil)
		g.addNote(taskID, callToken, "limit "+host,
			fmt.Sprintf("[ARTEX target backoff] %s now refuses pages that worked before (HTTP %d, %d times in a row): a WAF or a ban, or a lost session. Check one of them with your session before anything else.", shown, rs.status, blockedRunMin)+backoffAdvice)
	}
	if intentID == 0 || t.relaxedTask(taskID) {
		return // no single intent to tell, and none to stop, or a task without this rule
	}
	const advice = " Read the HTML, the scripts, the manifests and the API description of the application for its routes, and check recon_covered in task_brief. Do not start another wordlist on a prefix it lists; a new prefix or a new identity is a fresh start."
	switch {
	case v.stop > 0:
		text := fmt.Sprintf("[ARTEX not-found storm] The last %d answers of %s were \"not found\" on varied paths, without one new route, so ARTEX stopped this command.", v.stop, shown)
		for _, token := range v.calls {
			g.stopCall(taskID, token, host, text+advice)
		}
	case v.notice > 0:
		g.addNote(taskID, callToken, "storm "+host,
			fmt.Sprintf("[ARTEX not-found storm] %d answers in a row of %s were \"not found\" on varied paths, without one new route.", v.notice, shown)+advice)
	}
}
