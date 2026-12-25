package traffic

import (
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	banTask = "7"
	banHost = "app.example.test:443"
	banPage = "<html><h1>Access denied</h1>Ref 7c1e22af90</html>"
)

type banRig struct {
	t   *testing.T
	tr  *TargetHealthTracker
	now time.Time
}

func newBanRig(t *testing.T) *banRig {
	r := &banRig{t: t, tr: NewTargetHealthTracker(), now: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)}
	r.tr.now = func() time.Time { return r.now }
	return r
}

type banAnswer struct {
	method, route, body, retry string
	status                     int
	query, reqBody, truncated  bool
	reqHeader                  http.Header
	took                       time.Duration
	host                       string
}

// send records one answer, a second after the last one.
func (r *banRig) send(a banAnswer) (TargetHealthEvent, bool) {
	r.now = r.now.Add(time.Second)
	if a.method == "" {
		a.method = "GET"
	}
	if a.host == "" {
		a.host = banHost
	}
	h := http.Header{}
	if a.retry != "" {
		h.Set("Retry-After", a.retry)
	}
	return r.tr.Observe(TargetHealthSample{TaskID: banTask, Host: a.host, Method: a.method, Template: a.route, Path: a.route,
		StatusCode: a.status, Query: a.query, ReqBody: a.reqBody, ReqHeader: a.reqHeader, Header: h, Body: []byte(a.body), Truncated: a.truncated,
		Duration: a.took, Scheme: "https", ExchangeID: "x1", At: r.now})
}

func (r *banRig) quiet(a banAnswer) {
	r.t.Helper()
	if ev, ok := r.send(a); ok {
		r.t.Fatalf("%+v raised %+v", a, ev)
	}
}

func (r *banRig) open(routes ...string) {
	r.t.Helper()
	for _, route := range routes {
		r.quiet(banAnswer{route: route, status: 200, body: "page " + route})
	}
}

func (r *banRig) bans() []TargetBan {
	b, _ := r.tr.Bans(banTask)
	return b
}

func (r *banRig) mustBan(a banAnswer) TargetHealthEvent {
	r.t.Helper()
	ev, ok := r.send(a)
	if !ok || ev.Ban != BanStarted || ev.Host != banHost || ev.TaskID != banTask {
		r.t.Fatalf("event %+v ok=%v, want a ban", ev, ok)
	}
	if !r.tr.EventCurrent(ev) {
		r.t.Fatal("the event of a new ban is not current")
	}
	return ev
}

var banRoutes = []string{"/", "/login", "/shop/items", "/shop/cart", "/help"}

// stated opens the known pages and gets a long Retry-After on two of them.
func (r *banRig) stated(retry string) TargetHealthEvent {
	r.t.Helper()
	r.open(banRoutes...)
	r.quiet(banAnswer{route: "/login", status: 429, retry: retry})
	return r.mustBan(banAnswer{route: "/help", status: 429, retry: retry})
}

// refuse sends n plain refusals over the known pages. It returns the event of the last.
func (r *banRig) refuse(n int, body string) (ev TargetHealthEvent, ok bool) {
	r.t.Helper()
	for i := range n {
		if ok {
			r.t.Fatalf("refusal %d of %d raised %+v", i, n, ev)
		}
		ev, ok = r.send(banAnswer{route: banRoutes[i%len(banRoutes)], status: 403, body: body})
	}
	return ev, ok
}

func TestBanStatedByTheHost(t *testing.T) {
	r := newBanRig(t)
	ev := r.stated("2388")
	want := []TargetBan{{Host: banHost, Since: r.now, Until: r.now.Add(2388 * time.Second), Status: 429, Stated: true, Outage: ev.Outage}}
	if got := r.bans(); !reflect.DeepEqual(got, want) {
		t.Fatalf("bans = %+v, want %+v", got, want)
	}
	if !ev.Until.Equal(want[0].Until) || !ev.Stated || ev.LastStatusCode != 429 || ev.Scheme != "https" || ev.Unreachable || ev.Transport {
		t.Fatalf("event = %+v", ev)
	}
	if got := r.tr.BannedTasks(); !reflect.DeepEqual(got, []string{banTask}) {
		t.Fatalf("banned tasks = %v", got)
	}

	// The order of the two plain routes (opened vs unopened) does not matter.
	second := newBanRig(t)
	second.open(banRoutes...)
	second.quiet(banAnswer{route: "/search", status: 429, retry: "600"})
	second.mustBan(banAnswer{route: "/login", status: 429, retry: "600"})

	// More refusals say nothing new, a later plain end moves it, an earlier or
	// non-plain one does not.
	r.quiet(banAnswer{route: "/", status: 429, retry: "130"})
	if got := r.bans()[0].Until; !got.Equal(want[0].Until) {
		t.Fatalf("an earlier end moved the ban to %v", got)
	}
	for _, nonPlain := range []banAnswer{
		{route: "/", reqBody: true, status: 429, retry: "86400"},
		{route: "/", query: true, status: 429, retry: "86400"},
		{method: "POST", route: "/", status: 429, retry: "86400"},
	} {
		r.quiet(nonPlain)
		if got := r.bans()[0].Until; !got.Equal(want[0].Until) {
			t.Fatalf("non-plain refusal %+v moved the ban to %v", nonPlain, got)
		}
	}
	r.quiet(banAnswer{route: "/", status: 503, retry: "7200"})
	if got := r.bans()[0].Until; !got.Equal(r.now.Add(2 * time.Hour)) {
		t.Fatalf("until = %v after a later Retry-After", got)
	}
	// Its 503 answers are the ban, not an outage of the service.
	for range 3 * TargetHealthMinFailures {
		r.quiet(banAnswer{route: "/a", status: 503})
		r.quiet(banAnswer{route: "/b", status: 503})
	}
}

func TestBanRetryAfterForms(t *testing.T) {
	date := func(d time.Duration) string {
		// The second refusal comes 7 seconds after the start.
		return time.Date(2026, 12, 24, 10, 0, 7, 0, time.UTC).Add(d).Format(http.TimeFormat)
	}
	for v, want := range map[string]time.Duration{
		"":                        0,
		"0":                       0,
		"60":                      0,
		"119":                     0,
		"120":                     2 * time.Minute,
		"-600":                    0,
		"soon":                    0,
		"86400":                   24 * time.Hour,
		"86401":                   24 * time.Hour,
		"315360000":               24 * time.Hour,
		"99999999999999999999999": 24 * time.Hour,
		date(119 * time.Second):   0,
		date(10 * time.Minute):    10 * time.Minute,
		date(-time.Hour):          0,
		date(1000 * time.Hour):    24 * time.Hour,
	} {
		r := newBanRig(t)
		r.open(banRoutes...)
		r.send(banAnswer{route: "/login", status: 429, retry: v})
		r.send(banAnswer{route: "/help", status: 429, retry: v})
		var got time.Duration
		if b := r.bans(); len(b) > 0 {
			got = b[0].Until.Sub(b[0].Since)
		}
		if got != want {
			t.Errorf("Retry-After %q: cooldown %v, want %v", v, got, want)
		}
	}
}

// Every case is ordinary behaviour of an application or of a filter on one request.
func TestNoBanOnOrdinaryRefusals(t *testing.T) {
	jar := http.Header{"Cookie": {"sid=1"}}
	for name, run := range map[string]func(r *banRig){
		"one route limits its own attempts": func(r *banRig) {
			for range 40 {
				r.quiet(banAnswer{method: "POST", route: "/login", status: 429, retry: "900"})
			}
		},
		"two routes limit their attempts": func(r *banRig) {
			for range 20 {
				r.quiet(banAnswer{method: "POST", route: "/login", status: 429, retry: "900"})
				r.quiet(banAnswer{method: "POST", route: "/reset", status: 429, retry: "900"})
			}
		},
		"limited routes among pages that answer": func(r *banRig) {
			for range 20 {
				r.quiet(banAnswer{route: "/login", status: 429, retry: "900"})
				r.open("/")
				r.quiet(banAnswer{route: "/help", status: 429, retry: "900"})
				r.open("/shop/items")
			}
		},
		"payloads refused with a long Retry-After": func(r *banRig) {
			for i := range 20 {
				r.quiet(banAnswer{route: banRoutes[i%5], query: true, status: 429, retry: "900"})
			}
		},
		"short rate limit": func(r *banRig) {
			for i := range 9 {
				r.quiet(banAnswer{route: banRoutes[i%5], status: 429, retry: "60"})
			}
		},
		"payloads refused": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%5], query: true, status: 403, body: banPage})
				r.quiet(banAnswer{route: banRoutes[i%5], reqBody: true, status: 403, body: banPage})
				r.quiet(banAnswer{method: "POST", route: banRoutes[i%5], status: 403, body: banPage})
			}
		},
		"GET with body refused with a long Retry-After": func(r *banRig) {
			for i := range 20 {
				r.quiet(banAnswer{route: banRoutes[i%5], reqBody: true, status: 429, retry: "900"})
			}
		},
		"plain 429 then non-plain 429 on another route": func(r *banRig) {
			r.quiet(banAnswer{route: "/login", status: 429, retry: "900"})
			r.quiet(banAnswer{route: "/help", reqBody: true, status: 429, retry: "900"})
			r.quiet(banAnswer{method: "POST", route: "/submit", status: 429, retry: "900"})
			r.quiet(banAnswer{route: "/search", query: true, status: 429, retry: "900"})
		},
		"pages that never opened": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: fmt.Sprintf("/admin%d/x", i), status: 403, body: banPage})
			}
		},
		"pages that were not found": func(r *banRig) {
			pages := []string{"/a/a", "/a/b", "/b/a", "/b/b", "/c/c"}
			for _, page := range pages {
				r.quiet(banAnswer{route: page, status: 404})
			}
			for i := range 40 {
				r.quiet(banAnswer{route: pages[i%5], status: 403, body: banPage})
			}
		},
		"pages that opened for a search only": func(r *banRig) {
			pages := []string{"/a/a", "/a/b", "/b/a", "/b/b", "/c/c"}
			for _, page := range pages {
				r.quiet(banAnswer{route: page, status: 200, query: true})
			}
			for i := range 40 {
				r.quiet(banAnswer{route: pages[i%5], status: 403, body: banPage})
			}
		},
		"one forbidden page": func(r *banRig) {
			for range 40 {
				r.quiet(banAnswer{route: "/login", status: 403, body: banPage})
			}
		},
		"three forbidden pages": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%3], status: 403, body: banPage})
			}
		},
		"one forbidden section": func(r *banRig) {
			pages := []string{"/adm/a", "/adm/b", "/adm/c", "/adm/d", "/adm/e"}
			r.open(pages...)
			for i := range 40 {
				r.quiet(banAnswer{route: pages[i%5], status: 403, body: banPage})
			}
		},
		"refused pages among pages that answer": func(r *banRig) {
			for range 10 {
				r.refuse(banRefusals-1, banPage)
				r.quiet(banAnswer{route: "/other", status: 404})
			}
		},
		"unauthorized everywhere": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%5], status: 401, body: banPage})
			}
		},
		"refusals that differ": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%5], status: 403, body: "no right to " + strings.Repeat("x", 1+i%5)})
			}
		},
		"statuses that differ": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%5], status: []int{403, 406}[i%2], body: banPage})
			}
		},
		"large pages": func(r *banRig) {
			for i := range 40 {
				r.quiet(banAnswer{route: banRoutes[i%5], status: 403, body: strings.Repeat("x", banMaxBody+1)})
				r.quiet(banAnswer{route: banRoutes[i%5], status: 403, body: banPage, truncated: true})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newBanRig(t)
			r.open(banRoutes...)
			run(r)
			if b := r.bans(); len(b) != 0 {
				t.Fatalf("banned: %+v", b)
			}
		})
	}

	// Without an anonymous answer of "/" the check at the end could not tell a ban
	// from a lost session.
	r := newBanRig(t)
	for _, route := range banRoutes {
		r.quiet(banAnswer{route: route, status: 200, reqHeader: jar})
	}
	if ev, ok := r.refuse(40, banPage); ok {
		t.Fatalf("ban without a known anonymous page: %+v", ev)
	}
	r = newBanRig(t)
	r.open("/login", "/shop/items", "/shop/cart", "/help", "/a/b")
	r.quiet(banAnswer{route: "/", status: 200, query: true})
	for i := range 40 {
		r.quiet(banAnswer{route: []string{"/login", "/shop/items", "/shop/cart", "/help", "/a/b"}[i%5], status: 403, body: banPage})
	}
}

func TestBanWithoutRetryAfter(t *testing.T) {
	r := newBanRig(t)
	for _, route := range banRoutes {
		r.quiet(banAnswer{route: route, status: 200, reqHeader: http.Header{"User-Agent": {"curl"}, "Sec-Fetch-User": {"?1"}}})
	}
	if _, ok := r.refuse(banRefusals-1, banPage); ok {
		t.Fatal("ban one refusal too early")
	}
	// Payloads in between neither count nor break the run.
	r.quiet(banAnswer{route: "/login", query: true, status: 403, body: "other"})
	r.quiet(banAnswer{route: "/login", status: 500})
	// The page differs from the others by its reference only.
	ev := r.mustBan(banAnswer{route: "/", status: 403, body: strings.Replace(banPage, "7c1e22af90", "00AB4C", 1)})
	if ev.Stated || !ev.Until.Equal(r.now.Add(BanFirstCooldown)) || ev.LastStatusCode != 403 {
		t.Fatalf("event = %+v", ev)
	}

	for name, routes := range map[string][]string{
		"four pages in two directories": {"/", "/login", "/help", "/shop/items"},
	} {
		r := newBanRig(t)
		r.open(routes...)
		for i := range banRefusals {
			ev, ok := r.send(banAnswer{route: routes[i%4], status: 406, body: banPage})
			if ok != (i == banRefusals-1) {
				t.Fatalf("%s: refusal %d: %+v %v", name, i, ev, ok)
			}
		}
	}
}

// After a restart in the middle of a ban nothing is known of the host.
func TestBanStatedByAHostThatNeverAnswered(t *testing.T) {
	r := newBanRig(t)
	r.quiet(banAnswer{route: "/a", status: 429, retry: "600"})
	r.quiet(banAnswer{route: "/b", status: 429, retry: "600"})
	r.quiet(banAnswer{method: "POST", route: "/c", status: 429, retry: "600"})
	r.mustBan(banAnswer{route: "/c", status: 429, retry: "600"})

	r = newBanRig(t)
	r.quiet(banAnswer{route: "/a", status: 404})
	for i := range 20 {
		r.quiet(banAnswer{route: fmt.Sprintf("/x%d", i), status: 429, retry: "600"})
	}
}

func TestBanEndsOnANormalAnswer(t *testing.T) {
	r := newBanRig(t)
	started := r.stated("600")
	since := r.now
	r.quiet(banAnswer{route: "/", status: 200, took: 10 * time.Second}) // sent before the ban
	r.quiet(banAnswer{route: "/", status: 500})
	r.quiet(banAnswer{route: "/", status: 403})
	if len(r.bans()) != 1 {
		t.Fatal("the ban ended without a normal answer")
	}
	ev, ok := r.send(banAnswer{route: "/none", status: 404, took: time.Second})
	if !ok || ev.Ban != BanLifted || ev.Outage != started.Outage || !r.now.After(since) {
		t.Fatalf("event = %+v ok=%v, want the end of the ban", ev, ok)
	}
	if len(r.bans()) != 0 || len(r.tr.BannedTasks()) != 0 || r.tr.EventCurrent(started) {
		t.Fatal("the ban is still there")
	}
	if _, answering := r.tr.Bans(banTask); !reflect.DeepEqual(answering, []string{banHost}) {
		t.Fatalf("answering = %v", answering)
	}
	// The next ban is a new one and needs its own two refusals.
	r.quiet(banAnswer{route: "/login", status: 429, retry: "600"})
	if again := r.mustBan(banAnswer{route: "/help", status: 429, retry: "600"}); again.Outage == started.Outage {
		t.Fatal("the second ban has the number of the first")
	}
}

func TestBanCheckAtTheEnd(t *testing.T) {
	r := newBanRig(t)
	r.stated("600")
	if due := r.tr.DueBanChecks(banTask); len(due) != 0 {
		t.Fatalf("check due during the cooldown: %+v", due)
	}
	r.now = r.now.Add(600 * time.Second)
	if due := r.tr.DueBanChecks("8"); len(due) != 0 {
		t.Fatalf("check of another task: %+v", due)
	}
	due := r.tr.DueBanChecks(banTask)
	if len(due) != 1 || due[0].Ban != BanCheckDue || due[0].Host != banHost || due[0].Scheme != "https" {
		t.Fatalf("due = %+v", due)
	}
	if again := r.tr.DueBanChecks(banTask); len(again) != 0 {
		t.Fatalf("the same check was handed out twice: %+v", again)
	}

	// Refused with a new end.
	ev, ok := r.tr.FinishBanCheck(due[0], BanCheck{Status: 429, Header: http.Header{"Retry-After": {"900"}}})
	if !ok || ev.Ban != BanStarted || !ev.Until.Equal(r.now.Add(15*time.Minute)) || !ev.Stated {
		t.Fatalf("after a refused check: %+v %v", ev, ok)
	}
	if _, ok := r.tr.FinishBanCheck(due[0], BanCheck{Status: 200}); ok {
		t.Fatal("a second result of one check was taken")
	}
	// Then without one: the step doubles up to its bound.
	for _, want := range []time.Duration{4, 8, 16, 30, 30, 30} {
		r.now = ev.Until
		due = r.tr.DueBanChecks(banTask)
		if len(due) != 1 {
			t.Fatalf("no check due at %v", r.now)
		}
		if ev, ok = r.tr.FinishBanCheck(due[0], BanCheck{Status: 429}); !ok || ev.Stated || ev.Until.Sub(r.now) != want*time.Minute {
			t.Fatalf("next cooldown = %v, want %d minutes", ev.Until.Sub(r.now), want)
		}
	}
	r.now = ev.Until
	due = r.tr.DueBanChecks(banTask)
	if ev, ok = r.tr.FinishBanCheck(due[0], BanCheck{Status: 200}); !ok || ev.Ban != BanLifted || len(r.bans()) != 0 {
		t.Fatalf("after an answered check: %+v %v", ev, ok)
	}
	if _, ok := r.tr.FinishBanCheck(due[0], BanCheck{Status: 429}); ok {
		t.Fatal("a result after the end of the ban was taken")
	}
	// The next ban needs its own two refusals. A late result of the old one is not its.
	r.quiet(banAnswer{route: "/login", status: 429, retry: "600"})
	r.mustBan(banAnswer{route: "/help", status: 429, retry: "600"})
	r.now = r.now.Add(600 * time.Second)
	r.tr.DueBanChecks(banTask)
	if _, ok := r.tr.FinishBanCheck(due[0], BanCheck{Status: 200}); ok || len(r.bans()) != 1 {
		t.Fatal("the result of the old ban ended the new one")
	}
}

func TestBanCheckVerdict(t *testing.T) {
	statedBan := func(r *banRig) TargetHealthEvent { return r.stated("600") }
	silentBan := func(r *banRig) TargetHealthEvent {
		r.open(banRoutes...)
		ev, _ := r.refuse(banRefusals, banPage)
		return ev
	}
	for _, tc := range []struct {
		name  string
		start func(*banRig) TargetHealthEvent
		check BanCheck
		ends  bool
	}{
		{"stated, page", statedBan, BanCheck{Status: 200}, true},
		{"stated, redirect to a login", statedBan, BanCheck{Status: 302}, true},
		{"stated, unauthorized", statedBan, BanCheck{Status: 401}, true},
		{"stated, the 403 of the application", statedBan, BanCheck{Status: 403}, true},
		{"stated, error page", statedBan, BanCheck{Status: 500}, true},
		{"stated, not implemented", statedBan, BanCheck{Status: 501}, true},
		{"stated, bad gateway", statedBan, BanCheck{Status: 502}, false},
		{"stated, unavailable", statedBan, BanCheck{Status: 503}, false},
		{"stated, no answer", statedBan, BanCheck{}, false},
		{"stated, not sent", statedBan, BanCheck{NotSent: true}, true},
		{"silent, same refusal", silentBan, BanCheck{Status: 403, Body: []byte(strings.Replace(banPage, "7c1e", "9", 1))}, false},
		{"silent, another refusal", silentBan, BanCheck{Status: 403, Body: []byte("members only")}, true},
		{"silent, same page with another status", silentBan, BanCheck{Status: 401, Body: []byte(banPage)}, true},
		{"silent, rate limit", silentBan, BanCheck{Status: 429}, false},
	} {
		r := newBanRig(t)
		r.now = tc.start(r).Until
		due := r.tr.DueBanChecks(banTask)
		if len(due) != 1 {
			t.Fatalf("%s: due = %+v", tc.name, due)
		}
		ev, ok := r.tr.FinishBanCheck(due[0], tc.check)
		if !ok || (ev.Ban == BanLifted) != tc.ends || (len(r.bans()) == 0) != tc.ends {
			t.Errorf("%s: %+v ok=%v, want the end of the ban: %v", tc.name, ev, ok, tc.ends)
		}
	}
}

// A refusal that the first check does not see is not a ban of the host, so it does not
// hold the task again and again.
func TestRefusalThatWasNoBanIsDismissed(t *testing.T) {
	r := newBanRig(t)
	r.open(banRoutes...)
	finish := func(c BanCheck) {
		t.Helper()
		r.now = r.bans()[0].Until
		if ev, ok := r.tr.FinishBanCheck(r.tr.DueBanChecks(banTask)[0], c); !ok || ev.Ban == "" {
			t.Fatalf("check: %+v %v", ev, ok)
		}
	}
	if _, ok := r.refuse(banRefusals, banPage); !ok {
		t.Fatal("no ban")
	}
	finish(BanCheck{Status: 200})
	r.open(banRoutes...)
	if ev, ok := r.refuse(40, banPage); ok {
		t.Fatalf("the dismissed refusal raised %+v", ev)
	}
	if _, ok := r.refuse(banRefusals, "another ban page"); !ok {
		t.Fatal("another refusal does not count any more")
	}
	finish(BanCheck{Status: 403, Body: []byte("another ban page")})
	finish(BanCheck{Status: 200})
	// This one was confirmed by a check, so it can come back at once.
	if _, ok := r.refuse(banRefusals, "another ban page"); !ok {
		t.Fatal("a confirmed ban page was dismissed")
	}
	finish(BanCheck{NotSent: true})
	if _, ok := r.refuse(banRefusals, "another ban page"); !ok {
		t.Fatal("a check that was not sent dismissed the refusal")
	}
	finish(BanCheck{Status: 200})
	r.now = r.now.Add(banDismissed)
	if _, ok := r.refuse(banRefusals, "another ban page"); !ok {
		t.Fatal("a refusal stays dismissed for good")
	}
}

func TestRecheckBansAfterAResume(t *testing.T) {
	r := newBanRig(t)
	r.stated("7200")
	r.tr.RecheckBans("8")
	if len(r.tr.DueBanChecks(banTask)) != 0 || r.bans()[0].NoPause {
		t.Fatal("the resume of another task changed the ban")
	}
	r.tr.RecheckBans(banTask)
	due := r.tr.DueBanChecks(banTask)
	if len(due) != 1 || !r.bans()[0].NoPause {
		t.Fatalf("due = %+v, bans = %+v", due, r.bans())
	}
	r.tr.FinishBanCheck(due[0], BanCheck{Status: 429, Header: http.Header{"Retry-After": {"7200"}}})
	if b := r.bans(); len(b) != 1 || !b[0].NoPause || !b[0].Until.Equal(r.now.Add(2*time.Hour)) {
		t.Fatalf("bans = %+v", b)
	}
}

// Bans are per task and per host, and an outage is not an answering host.
func TestBansPerHost(t *testing.T) {
	r := newBanRig(t)
	const other, down = "api.example.test:443", "old.example.test:443"
	for _, h := range []string{other, down} {
		r.quiet(banAnswer{host: h, route: "/", status: 200})
	}
	for i := range 2 * TargetHealthMinFailures {
		r.send(banAnswer{host: down, route: "/" + strconv.Itoa(i%3), status: 502})
	}
	const refusing = "new.example.test:443"
	r.quiet(banAnswer{host: refusing, route: "/", status: 403})
	const gone = "gone.example.test:443"
	r.quiet(banAnswer{host: gone, route: "/", status: 200})
	for i := range TargetHealthTransportMinFailures {
		r.now = r.now.Add(time.Second)
		r.tr.ObserveTransport(transportSample(banTask, gone, "proxy", strconv.Itoa(i), r.now))
	}
	r.stated("600")
	bans, answering := r.tr.Bans(banTask)
	if len(bans) != 1 || bans[0].Host != banHost || !reflect.DeepEqual(answering, []string{other}) {
		t.Fatalf("bans = %+v, answering = %v", bans, answering)
	}
	if bans, answering := r.tr.Bans("8"); bans != nil || answering != nil {
		t.Fatalf("task 8: %v %v", bans, answering)
	}
}

func TestCancelBanCheckKeepsBanDue(t *testing.T) {
	r := newBanRig(t)
	started := r.stated("600")
	r.now = started.Until
	due := r.tr.DueBanChecks(banTask)
	if len(due) != 1 {
		t.Fatalf("due = %+v", due)
	}
	if !r.tr.CancelBanCheck(due[0]) {
		t.Fatal("CancelBanCheck returned false for an active check")
	}
	if r.tr.CancelBanCheck(due[0]) {
		t.Fatal("CancelBanCheck succeeded twice")
	}
	// Ban stays active with the same cooldown deadline and becomes due again immediately.
	bans := r.bans()
	if len(bans) != 1 || !bans[0].Until.Equal(started.Until) || bans[0].Outage != started.Outage {
		t.Fatalf("bans after cancel = %+v", bans)
	}
	again := r.tr.DueBanChecks(banTask)
	if len(again) != 1 || again[0].Outage != started.Outage {
		t.Fatalf("due after cancel = %+v", again)
	}
	// Stale outage cannot cancel the current check.
	stale := again[0]
	stale.Outage++
	if r.tr.CancelBanCheck(stale) {
		t.Fatal("CancelBanCheck accepted a stale outage")
	}
}

func TestBanNilTracker(t *testing.T) {
	var tr *TargetHealthTracker
	tr.RecheckBans("7")
	bans, answering := tr.Bans("7")
	_, ok := tr.FinishBanCheck(TargetHealthEvent{}, BanCheck{})
	if bans != nil || answering != nil || ok || tr.CancelBanCheck(TargetHealthEvent{}) || tr.BannedTasks() != nil || tr.DueBanChecks("7") != nil {
		t.Fatal("a nil tracker reports bans")
	}
}
