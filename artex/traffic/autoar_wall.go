package traffic

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/Autumn-27/artex/egress"
)

// A host that refuses everything an agent sends, always with the same answer, is closed to this
// client. After wallRefusals such answers in a row the recorder answers the agents of that hunt
// itself, and lets one request a minute through to see whether the host opened. Any other answer
// ends it. A quick loop over many objects as a user without rights is refused as evenly: only
// after wallLasts without another answer, also to the other checks, is it the host. Browsers of
// people, other hosts and other hunts are not concerned, and nothing here tries to get past a refusal.
const (
	wallRefusals = 100
	wallLasts    = 2 * time.Minute
	wallCheck    = time.Minute
	wallHostsMax = 2048
)

type wallKey struct{ task, host string }

type wall struct {
	refusal banRefusal
	count   int
	since   time.Time
	asked   time.Time // when a request last went out
	seen    time.Time
}

func (w *wall) closed() bool { return w.count >= wallRefusals && w.seen.Sub(w.since) >= wallLasts }

type wallGuard struct {
	mu    sync.Mutex
	hosts map[wallKey]*wall
	now   func() time.Time // tests
}

func (g *wallGuard) time() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// wallStatus tells whether an answer can be the one of a closed host.
func wallStatus(status int) bool {
	return banRefusalStatus(status) || status == http.StatusServiceUnavailable
}

// observe reads one answer. body is only called for a refusal.
func (g *wallGuard) observe(task, host, method string, status int, body func() []byte) {
	if task == "" || host == "" || status == 0 || strings.EqualFold(method, http.MethodHead) && wallStatus(status) {
		return
	}
	key := wallKey{task, host}
	var refusal banRefusal
	if wallStatus(status) {
		refusal = banRefusal{status: status, body: banBodyHash(body())}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.hosts[key]
	if refusal.status == 0 {
		if w != nil && w.closed() {
			slog.Info("[traffic] the host answers again", "task", task, "host", host)
		}
		delete(g.hosts, key)
		return
	}
	now := g.time()
	if w == nil || w.refusal != refusal {
		if g.hosts == nil {
			g.hosts = map[wallKey]*wall{}
		}
		if w == nil && len(g.hosts) >= wallHostsMax {
			g.dropOldest()
		}
		w = &wall{refusal: refusal, since: now}
		g.hosts[key] = w
	}
	was := w.closed()
	w.seen = now
	if w.count++; !was && w.closed() {
		w.asked = now
		slog.Info("[traffic] the host refuses everything, requests of the hunt are answered here", "task", task, "host", host, "status", status)
	}
}

func (g *wallGuard) dropOldest() {
	var oldest wallKey
	var at time.Time
	for k, w := range g.hosts {
		if at.IsZero() || w.seen.Before(at) {
			oldest, at = k, w.seen
		}
	}
	delete(g.hosts, oldest)
}

// refuse returns what an agent is told instead of sending n requests, "" when they may go out,
// and the time until the next one may.
func (g *wallGuard) refuse(task, host string, n int) (string, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.hosts[wallKey{task, host}]
	if w == nil || !w.closed() {
		return "", 0
	}
	now := g.time()
	wait := wallCheck - now.Sub(w.asked)
	if wait <= 0 && n == 1 {
		w.asked = now
		return "", 0
	}
	wait = max(wait, 0).Round(time.Second)
	return fmt.Sprintf("not sent: the last %d answers of %s in this hunt were all the same refusal (HTTP %d). One request a minute goes out to see whether it opened, the next in %d seconds. "+
		"This host is blocked for this client: record it as blocked, not as tested, and go on elsewhere.", w.count, host, w.refusal.status, int(wait.Seconds())), wait
}

// holdAtWall answers a request of an agent to a closed host. It reports whether it did.
func (t *Traffic) holdAtWall(f *mproxy.Flow) bool {
	if t == nil || t.bypassRewritesForFlow(f) {
		return false
	}
	attr, _ := t.flowTasks.Load(keyOf(f))
	flow, _ := attr.(flowAttribution)
	if flow.taskID == "" || t.relaxedTask(flow.taskID) {
		return false
	}
	host := boundedOneLine(egress.HostKey(f.Request.URL), 120)
	why, wait := t.walls.refuse(flow.taskID, host, 1)
	if why == "" {
		return false
	}
	t.bashLoopGuardIfSet().addNote(flow.taskID, flow.bashCallToken, "wall "+host, "[AutoAR] "+why)
	t.refuseRequest(f, http.StatusTooManyRequests, "[AutoAR] "+why)
	f.Response.Header.Set("Retry-After", fmt.Sprint(max(int(wait.Seconds()), 1)))
	return true
}

// wireAtWall is holdAtWall for the tools that open their own connection.
func (t *Traffic) wireAtWall(reqs []WireExchange, times int) error {
	perHost := map[wallKey]int{}
	for _, w := range reqs {
		if u, err := url.Parse(strings.TrimSpace(w.URL)); err == nil && u.Host != "" && w.TaskID != "" && !t.relaxedTask(w.TaskID) {
			perHost[wallKey{w.TaskID, boundedOneLine(egress.HostKey(u), 120)}] += max(times, 1)
		}
	}
	for k, n := range perHost {
		if why, _ := t.walls.refuse(k.task, k.host, n); why != "" {
			return fmt.Errorf("[AutoAR] %s", why)
		}
	}
	return nil
}
