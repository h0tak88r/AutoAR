package traffic

import (
	"bytes"
	"hash/fnv"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
)

// A host can ban this client for minutes or hours. egress.Backoff paces the
// requests to a host that rate limits, for 30 seconds at most per request; it
// does not stop the work on a host that will answer nothing for much longer.
// The target-health tracker therefore keeps a ban per (task, host:port): while
// it lasts, the engine starts no work on the host, and one light request at its
// end decides whether it is over. Nothing here tries to pass a ban.

const (
	// BanMinRetryAfter is the shortest Retry-After that counts as a ban. A
	// per-minute rate limit stays below it and is left to egress.Backoff.
	BanMinRetryAfter = 2 * time.Minute
	// BanMaxCooldown bounds a Retry-After. The host is asked again after it.
	BanMaxCooldown = 24 * time.Hour
	// BanFirstCooldown is the first cooldown when the host gives no end. It
	// doubles after each refused check, up to BanMaxStep.
	BanFirstCooldown = time.Minute
	BanMaxStep       = 30 * time.Minute

	// A stated ban needs a long Retry-After on banStatedRoutes routes, one of
	// them a page that a plain read opened before: a login or reset route that
	// limits its own attempts is not a ban of the host. A host that never
	// answered, as after a restart in the middle of a ban, needs one route more.
	banStatedRoutes   = 2
	banUnprovenRoutes = 3

	// A ban without a stated end needs the same refusal (status and body) on
	// plain reads of pages that opened before, this many times in a row, on
	// this many routes in this many directories.
	banRefusals     = 10
	banRefusedPages = 4
	banRefusedDirs  = 2
	banMaxBody      = 16 << 10

	// banDismissed is how long a refusal that turned out not to be a ban (the
	// first check of the host was answered) cannot start another one.
	banDismissed = 30 * time.Minute

	maxBanPages = 512
)

// BanStep is what a target-health event says about a ban.
type BanStep string

const (
	BanStarted  BanStep = "started"
	BanCheckDue BanStep = "check_due" // the cooldown is over: ask the host once
	BanPauseDue BanStep = "pause_due" // set by the server, never by the tracker
	BanLifted   BanStep = "lifted"
)

// TargetBan is a snapshot of an active ban.
type TargetBan struct {
	Host    string // host:port
	Since   time.Time
	Until   time.Time
	Status  int
	Stated  bool
	Outage  uint64
	NoPause bool // the operator resumed the task during this ban
}

type targetBan struct {
	id       uint64
	since    time.Time
	until    time.Time
	refusal  banRefusal
	stated   bool
	level    int // refused checks so far
	checking bool
	noPause  bool
}

type banRefusal struct {
	status int
	body   uint64
}

type banEvidence struct {
	answered bool                // the host answered normally at least once
	root     bool                // "/" answered an anonymous plain read
	worked   map[string]struct{} // routes that a plain read opened

	stated     map[string]struct{} // routes refused with a long Retry-After, in a row
	statedOpen bool                // one of them is in worked

	refusal banRefusal // the refusal that repeats
	count   int
	pages   map[string]struct{}
	dirs    map[string]struct{}

	dismissed      banRefusal
	dismissedUntil time.Time
}

// forgetRuns drops the refusals in a row and keeps what the host is known to answer.
func (e *banEvidence) forgetRuns() {
	e.stated, e.statedOpen = nil, false
	e.refusal, e.count, e.pages, e.dirs = banRefusal{}, 0, nil, nil
}

func addBounded(m *map[string]struct{}, k string) {
	if *m == nil {
		*m = map[string]struct{}{}
	}
	if len(*m) < maxBanPages {
		(*m)[k] = struct{}{}
	}
}

func banRefusalStatus(status int) bool {
	return status == http.StatusForbidden || status == http.StatusNotAcceptable || status == http.StatusTooManyRequests
}

// banNormalAnswer reports an answer that a banned client does not get. A 5xx says
// nothing either way.
func banNormalAnswer(status int) bool {
	return status >= 200 && status < 500 && !banRefusalStatus(status)
}

// statedBan returns the Retry-After of a 429 or 503, bounded, when it is long
// enough to be a ban.
func statedBan(status int, header http.Header, now time.Time) (time.Duration, bool) {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
		return 0, false
	}
	d, ok := egress.RetryAfter(header, now)
	return min(d, BanMaxCooldown), ok && d >= BanMinRetryAfter
}

// banVariableRe matches what a ban page changes from one answer to the next:
// numbers, times and request ids.
var banVariableRe = regexp.MustCompile(`[0-9a-f-]*[0-9][0-9a-f-]*`)

func banBodyHash(body []byte) uint64 {
	h := fnv.New64a()
	h.Write(banVariableRe.ReplaceAll(bytes.ToLower(body), []byte("#")))
	return h.Sum64()
}

func anonymousRequest(h http.Header) bool {
	for name := range h {
		name = strings.ToLower(name)
		if name != "user-agent" && !strings.HasPrefix(name, "sec-") && accessCredentialHeaderRe.MatchString(name) {
			return false
		}
	}
	return true
}

// observeBanLocked reads one answer for a ban. The event is set when a ban starts
// or when a normal answer ends one. t.mu is held.
func (t *TargetHealthTracker) observeBanLocked(key targetHealthKey, st *targetHealthState, s TargetHealthSample, now time.Time) (TargetHealthEvent, bool) {
	run := &st.run
	route := strings.TrimSpace(s.Template)
	if route == "" {
		route = "/"
	}
	method := strings.ToUpper(strings.TrimSpace(s.Method))
	// Only a plain read says something about the host: a payload in a query or a
	// body is refused for itself.
	plain := method == http.MethodGet && !s.Query && !s.ReqBody

	if banNormalAnswer(s.StatusCode) {
		run.answered = true
		run.forgetRuns()
		if plain && s.StatusCode < 400 {
			addBounded(&run.worked, route)
		}
		if plain && s.Path == "/" && anonymousRequest(s.ReqHeader) {
			run.root = true
		}
		// The answer to a request sent before the ban does not end it.
		if st.ban != nil && now.Add(-s.Duration).After(st.ban.since) {
			return t.liftLocked(key, st), true
		}
		return TargetHealthEvent{}, false
	}

	hold, stated := statedBan(s.StatusCode, s.Header, now)
	if st.ban != nil {
		if until := now.Add(hold); plain && stated && until.After(st.ban.until) {
			st.ban.until, st.ban.stated = until, true
		}
		return TargetHealthEvent{}, false
	}
	_, opened := run.worked[route]
	if stated {
		if !plain {
			return TargetHealthEvent{}, false
		}
		addBounded(&run.stated, route)
		run.statedOpen = run.statedOpen || opened
		if len(run.stated) >= banStatedRoutes && run.statedOpen ||
			len(run.stated) >= banUnprovenRoutes && !run.answered {
			return t.banLocked(key, st, s, now, hold, true), true
		}
		return TargetHealthEvent{}, false
	}
	if !banRefusalStatus(s.StatusCode) || !plain || !opened || !run.root || s.Truncated || len(s.Body) > banMaxBody {
		return TargetHealthEvent{}, false
	}
	refusal := banRefusal{status: s.StatusCode, body: banBodyHash(s.Body)}
	if refusal == run.dismissed && now.Before(run.dismissedUntil) {
		return TargetHealthEvent{}, false
	}
	if refusal != run.refusal {
		run.refusal, run.count, run.pages, run.dirs = refusal, 0, nil, nil
	}
	run.count++
	addBounded(&run.pages, route)
	addBounded(&run.dirs, path.Dir(route))
	if run.count < banRefusals || len(run.pages) < banRefusedPages || len(run.dirs) < banRefusedDirs {
		return TargetHealthEvent{}, false
	}
	return t.banLocked(key, st, s, now, BanFirstCooldown, false), true
}

func (t *TargetHealthTracker) banLocked(key targetHealthKey, st *targetHealthState, s TargetHealthSample, now time.Time, hold time.Duration, stated bool) TargetHealthEvent {
	t.nextOutage++
	st.ban = &targetBan{
		id: t.nextOutage, since: now, until: now.Add(hold), stated: stated,
		refusal: banRefusal{status: s.StatusCode, body: banBodyHash(s.Body)},
	}
	st.run.forgetRuns()
	return banEventLocked(key, st, BanStarted)
}

func (t *TargetHealthTracker) liftLocked(key targetHealthKey, st *targetHealthState) TargetHealthEvent {
	ev := banEventLocked(key, st, BanLifted)
	st.ban = nil
	return ev
}

func banEventLocked(key targetHealthKey, st *targetHealthState, step BanStep) TargetHealthEvent {
	return TargetHealthEvent{
		TaskID: key.taskID, Host: key.host, Outage: st.ban.id, LastStatusCode: st.ban.refusal.status,
		LastExchangeID: st.lastExchangeID, Scheme: st.scheme,
		Ban: step, Until: st.ban.until, Stated: st.ban.stated,
	}
}

// BannedTasks lists the tasks with an active ban.
func (t *TargetHealthTracker) BannedTasks() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for key, st := range t.hosts {
		if st.ban != nil && !seen[key.taskID] {
			seen[key.taskID] = true
			out = append(out, key.taskID)
		}
	}
	sort.Strings(out)
	return out
}

// Bans lists the active bans of a task, and the hosts that answer it: those with
// a normal answer, without a ban or an outage now.
func (t *TargetHealthTracker) Bans(taskID string) (bans []TargetBan, answering []string) {
	if t == nil {
		return nil, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, st := range t.hosts {
		switch {
		case key.taskID != taskID:
		case st.ban != nil:
			b := st.ban
			bans = append(bans, TargetBan{Host: key.host, Since: b.since, Until: b.until, Status: b.refusal.status,
				Stated: b.stated, Outage: b.id, NoPause: b.noPause})
		case st.run.answered && !st.warned && !st.transportWarned:
			answering = append(answering, key.host)
		}
	}
	sort.Slice(bans, func(i, j int) bool { return bans[i].Host < bans[j].Host })
	sort.Strings(answering)
	return bans, answering
}

// DueBanChecks returns the bans of a task whose cooldown is over. Each one is
// handed out once: the caller asks the host and reports to FinishBanCheck.
func (t *TargetHealthTracker) DueBanChecks(taskID string) []TargetHealthEvent {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowTime()
	var out []TargetHealthEvent
	for key, st := range t.hosts {
		if key.taskID != taskID || st.ban == nil || st.ban.checking || now.Before(st.ban.until) {
			continue
		}
		st.ban.checking = true
		out = append(out, banEventLocked(key, st, BanCheckDue))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// BanCheck is the answer of a host to the one request sent at the end of a
// cooldown. Status 0 means that no answer came.
type BanCheck struct {
	Status int
	Header http.Header
	Body   []byte
	// NotSent is set when a rule of the operator or the setup kept the request
	// from being sent. The ban then ends, so that it cannot last forever; the next
	// request of a worker shows whether the host still refuses.
	NotSent bool
}

// FinishBanCheck ends the ban when the host answered, else starts the next
// cooldown: the Retry-After of the answer, or a step that doubles up to
// BanMaxStep. ok is false when the ban of ev is no longer the current one.
func (t *TargetHealthTracker) FinishBanCheck(ev TargetHealthEvent, c BanCheck) (out TargetHealthEvent, ok bool) {
	if t == nil {
		return TargetHealthEvent{}, false
	}
	key := targetHealthKey{taskID: ev.TaskID, host: ev.Host}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[key]
	if st == nil || st.ban == nil || st.ban.id != ev.Outage || !st.ban.checking {
		return TargetHealthEvent{}, false
	}
	b, now := st.ban, t.nowTime()
	b.checking = false
	refusal := banRefusal{status: c.Status, body: banBodyHash(c.Body)}
	hold, stated := statedBan(c.Status, c.Header, now)
	// A 403 that is not the refusal of the ban is the answer of the application
	// to an anonymous reader, so it does not keep the ban. Neither does a 500.
	refused := c.Status == 0 || c.Status > http.StatusNotImplemented || c.Status == http.StatusTooManyRequests || refusal == b.refusal
	if c.NotSent || !refused {
		if !c.NotSent && !b.stated && b.level == 0 {
			// The host never refused a check: a lost session, for example.
			st.run.dismissed, st.run.dismissedUntil = b.refusal, now.Add(banDismissed)
		}
		return t.liftLocked(key, st), true
	}
	b.level++
	b.stated = stated
	if !stated {
		hold = BanMaxStep
		if b.level < 5 {
			hold = BanFirstCooldown << b.level
		}
	}
	b.until = now.Add(hold)
	return banEventLocked(key, st, BanStarted), true
}

// CancelBanCheck releases an in-flight check that was not sent (for example
// because the task paused while the check was queued) without lifting the ban
// or extending its cooldown, so the check stays due when the task resumes.
func (t *TargetHealthTracker) CancelBanCheck(ev TargetHealthEvent) bool {
	if t == nil {
		return false
	}
	key := targetHealthKey{taskID: ev.TaskID, host: ev.Host}
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.hosts[key]
	if st == nil || st.ban == nil || st.ban.id != ev.Outage || !st.ban.checking {
		return false
	}
	st.ban.checking = false
	return true
}

// RecheckBans makes every ban of a task due now and keeps the task from being
// paused for one of them again. It is called when the operator resumes the task.
func (t *TargetHealthTracker) RecheckBans(taskID string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.nowTime()
	for key, st := range t.hosts {
		if key.taskID == taskID && st.ban != nil {
			st.ban.until, st.ban.noPause = now, true
		}
	}
}
