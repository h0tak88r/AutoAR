package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/egress"
)

// The login guard keeps the agents from locking an account the operator gave a
// task. After loginMaxFailures refused logins in a row for such an account, the
// recording proxy and the wire tools send no other login for it, whatever its
// password, until a pause is over or the operator stores another password.
// Accounts the agents registered themselves, and names that are nobody's
// predefined account, are never held.
const (
	loginMaxFailures = 2
	loginPause       = 30 * time.Minute
	// loginWaitMax bounds the time a login waits for the answer to an earlier
	// one, loginPendingMax the time an unanswered login counts as under way.
	loginWaitMax     = 30 * time.Second
	loginPendingMax  = time.Minute
	loginStoredFor   = 5 * time.Second
	loginMaxBody     = 64 << 10
	loginMaxValues   = 128
	loginMaxTasks    = 256
	loginMaxAccounts = 256
	loginMaxVerified = 64
)

// loginSecretFieldRe matches the field that carries the password of a login.
var loginSecretFieldRe = regexp.MustCompile(`(?i)pass|pwd|secret|^pin$|kennwort|senha|contrase`)

// TaskLogin is an account stored with a task. Predefined accounts come from the
// operator, the others from the agents.
type TaskLogin struct {
	Username, Password string
	Predefined         bool
}

type loginSecret [sha256.Size]byte

// loginSecretKey is new in every process, so that the marks of the passwords it
// makes say nothing about them to anybody else.
var loginSecretKey = []byte(rand.Text())

// loginSecretOf is the mark the guard keeps of a password: enough to see whether
// two are the same.
func loginSecretOf(password string) loginSecret {
	mac := hmac.New(sha256.New, loginSecretKey)
	mac.Write([]byte(password))
	return loginSecret(mac.Sum(nil))
}

type loginGuard struct {
	stored func(taskID int64) ([]TaskLogin, error)
	now    func() time.Time

	mu    sync.Mutex
	tasks map[string]*loginTask
}

type loginTask struct {
	read, used time.Time
	names      map[string][]loginSecret // predefined account -> its stored passwords
	accounts   map[string]*loginAccount // site + "\x00" + account
}

// loginAccount is what the logins for one account on one site led to.
type loginAccount struct {
	failures int
	last     time.Time                   // of the last failure
	pending  map[*loginAttempt]time.Time // sent, not answered yet
	verified map[string]loginSecret      // host -> password it last accepted
	answered chan struct{}               // closed when a pending login ends
}

// loginAttempt is one request that carries a predefined account and a password.
type loginAttempt struct {
	taskID, name, site, host string
	secret                   loginSecret
	basic                    bool
	acc                      *loginAccount // account state active at admission (nil for un-admitted observations)
	full                     bool          // the guard had no room to track this login's task
}

// SetTaskLogins gives the guard the accounts stored with a task. Without it no
// login is held.
func (t *Traffic) SetTaskLogins(stored func(taskID int64) ([]TaskLogin, error)) {
	t.logins.Store(&loginGuard{stored: stored, now: time.Now, tasks: map[string]*loginTask{}})
}

// task returns the state of a task with its stored accounts, nil when it has no
// predefined one or when the guard has no room to track another task.
func (g *loginGuard) task(taskID string) *loginTask {
	t, _, _ := g.taskRoom(taskID)
	return t
}

// taskRoom is task with the reason it came back empty: full reports a task map
// at loginMaxTasks that nothing can be evicted from, and names then carries the
// task's stored accounts, so the caller can tell a login it has to hold from
// ordinary traffic it does not have to guard.
func (g *loginGuard) taskRoom(taskID string) (t *loginTask, names map[string][]loginSecret, full bool) {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil, false
	}
	now := g.now()
	g.mu.Lock()
	t = g.tasks[taskID]
	fresh := t != nil && now.Sub(t.read) < loginStoredFor
	g.mu.Unlock()
	if !fresh {
		list, err := g.stored(id)
		if err != nil {
			slog.Warn("[traffic] accounts of the task could not be read, login guard keeps the last ones", "task", taskID, "err", err)
		}
		g.mu.Lock()
		if t = g.tasks[taskID]; t == nil {
			if len(g.tasks) >= loginMaxTasks {
				g.dropOldestTask()
				if len(g.tasks) >= loginMaxTasks {
					// Nothing to evict: every tracked task has a login the
					// guard cannot forget without giving back a refusal. The
					// new task is refused rather than tracked past the bound,
					// and the caller holds the login instead of sending it
					// unguarded.
					g.mu.Unlock()
					return nil, loginNames(list), true
				}
			}
			t = &loginTask{names: map[string][]loginSecret{}, accounts: map[string]*loginAccount{}}
			g.tasks[taskID] = t
		}
		t.read = now
		if err == nil {
			t.update(list)
		}
		g.mu.Unlock()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t.used = now
	if len(t.names) == 0 {
		return nil, nil, false
	}
	return t, nil, false
}

// hasPending reports whether a login of this task is still under way. A login
// nobody answered is under way only until loginPendingMax, the same window
// judge() gives it: an abandoned one would otherwise pin the task forever and
// take the task bound with it.
func (t *loginTask) hasPending(now time.Time) bool {
	for _, acc := range t.accounts {
		for _, sent := range acc.pending {
			if sent.IsZero() || now.Sub(sent) < loginPendingMax {
				return true
			}
		}
	}
	return false
}

// holdsFailure reports whether one of the task's accounts has a counted failure
// recent enough to still be counted: forgetting the task would start that
// account from zero, and an agent that cycles task ids could then try a
// predefined password without limit.
func (t *loginTask) holdsFailure(now time.Time) bool {
	for _, acc := range t.accounts {
		if acc.failures > 0 && now.Sub(acc.last) < loginPause {
			return true
		}
	}
	return false
}

func (g *loginGuard) dropOldestTask() {
	if len(g.tasks) < loginMaxTasks {
		return
	}
	now := g.now()
	oldest := ""
	for id, t := range g.tasks {
		if t.hasPending(now) || t.holdsFailure(now) {
			continue
		}
		if oldest == "" || t.used.Before(g.tasks[oldest].used) {
			oldest = id
		}
	}
	if oldest != "" {
		delete(g.tasks, oldest)
	}
}

// update takes over the stored accounts. Another password of the operator clears
// what is known about the account. An agent that saves a password for it changes
// nothing: it could be a guess.
func (t *loginTask) update(list []TaskLogin) {
	names := map[string][]loginSecret{}
	for _, l := range list {
		if name := loginAccountName(l.Username); name != "" && l.Predefined {
			names[name] = append(names[name], loginSecretOf(l.Password))
		}
	}
	for _, l := range list {
		name := loginAccountName(l.Username)
		if old, known := t.names[name]; known && names[name] == nil {
			names[name] = old
		}
	}
	maps.DeleteFunc(t.accounts, func(key string, acc *loginAccount) bool {
		_, name, _ := strings.Cut(key, "\x00")
		if names[name] == nil || !slices.Equal(names[name], t.names[name]) {
			acc.wake()
			return true
		}
		return false
	})
	t.names = names
}

func loginAccountName(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// loginNames reads the predefined account names of a stored login list. It is
// what a task the guard has no room to track is still known by: enough to tell
// a login the guard must hold from a request that only looks like one.
func loginNames(list []TaskLogin) map[string][]loginSecret {
	names := map[string][]loginSecret{}
	for _, l := range list {
		if name := loginAccountName(l.Username); name != "" && l.Predefined {
			names[name] = append(names[name], sha256.Sum256([]byte(l.Password)))
		}
	}
	return names
}

// attempt reads the predefined account a request logs in with, nil when it
// carries none.
func (g *loginGuard) attempt(taskID string, u *url.URL, header http.Header, body []byte) *loginAttempt {
	if g == nil || u == nil || u.Hostname() == "" || taskID == "" {
		return nil
	}
	user, pass, basic := (&http.Request{Header: header}).BasicAuth()
	var fields [][2]string
	if !basic {
		if fields = loginFields(u, header, body); len(fields) < 2 {
			return nil
		}
	}
	t, stored, full := g.taskRoom(taskID)
	if t == nil && !full {
		return nil
	}
	a := &loginAttempt{taskID: taskID, site: loginSite(u.Hostname()), host: egress.HostKey(u), basic: basic}
	g.mu.Lock()
	defer g.mu.Unlock()
	names := stored
	if t != nil {
		names = t.names
	}
	// Classify before deciding: a task the guard cannot track still has traffic
	// that is not a login at all, and holding that back would be a refusal the
	// guard has no reason to give.
	if basic {
		a.name, a.secret = loginAccountName(user), loginSecretOf(pass)
		if _, ok := names[a.name]; !ok {
			return nil
		}
	} else {
		at := slices.IndexFunc(fields, func(f [2]string) bool {
			_, ok := names[loginAccountName(f[1])]
			return ok && !loginSecretFieldRe.MatchString(f[0])
		})
		if at < 0 {
			return nil
		}
		a.name = loginAccountName(fields[at][1])
		found := false
		for i, f := range fields {
			a.secret = loginSecretOf(f[1])
			if i != at && f[1] != "" && (loginSecretFieldRe.MatchString(f[0]) || slices.Contains(names[a.name], a.secret)) {
				found = true
				break
			}
		}
		if !found {
			return nil
		}
	}
	a.full = full
	return a
}

// loginSite is the registrable domain of a host: the services of one company
// often check the same directory. An address stands for itself.
func loginSite(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if site, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return site
	}
	return host
}

// loginFields lists the names and values of the query and of a form or JSON body.
func loginFields(u *url.URL, header http.Header, body []byte) (out [][2]string) {
	add := func(name, value string) {
		if len(out) < loginMaxValues {
			out = append(out, [2]string{name, value})
		}
	}
	values := func(v url.Values) {
		for name, list := range v {
			// user[password] is the field password.
			if i := strings.LastIndex(name, "["); i >= 0 && strings.HasSuffix(name, "]") {
				name = name[i+1 : len(name)-1]
			}
			for _, s := range list {
				add(name, s)
			}
		}
	}
	values(u.Query())
	if len(body) == 0 || len(body) > loginMaxBody {
		return out
	}
	kind, params, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if kind == "multipart/form-data" {
		r := multipart.NewReader(strings.NewReader(string(body)), params["boundary"])
		for {
			part, err := r.NextPart()
			if err != nil {
				return out
			}
			if part.FileName() == "" {
				value, _ := io.ReadAll(part)
				add(part.FormName(), string(value))
			}
		}
	}
	var doc any
	if json.Unmarshal(body, &doc) == nil {
		loginWalk("", doc, 0, add)
		return out
	}
	if form, err := url.ParseQuery(string(body)); err == nil {
		values(form)
	}
	return out
}

func loginWalk(name string, v any, depth int, add func(name, value string)) {
	switch v := v.(type) {
	case string:
		add(name, v)
	case float64:
		add(name, strconv.FormatFloat(v, 'f', -1, 64))
	case map[string]any:
		for k, x := range v {
			if depth < 4 {
				loginWalk(k, x, depth+1, add)
			}
		}
	case []any:
		for _, x := range v {
			if depth < 4 {
				loginWalk(name, x, depth+1, add)
			}
		}
	}
}

// account returns the state for an attempt, nil when the task or the account is
// no longer known. Callers hold g.mu.
// account returns the state of a login's account, nil when the task does not
// track that name or when its map is full and the login has to be refused.
func (g *loginGuard) account(a *loginAttempt) *loginAccount {
	acc, _ := g.accountFor(a, g.now())
	return acc
}

// accountFor is account with the reason it came back empty: full reports a task
// map that is at loginMaxAccounts with nothing left to reclaim, which a caller
// admits on and therefore has to refuse rather than ignore.
func (g *loginGuard) accountFor(a *loginAttempt, now time.Time) (acc *loginAccount, full bool) {
	t := g.tasks[a.taskID]
	if t == nil {
		return nil, false
	}
	if _, ok := t.names[a.name]; !ok {
		return nil, false
	}
	key := a.site + "\x00" + a.name
	if acc = t.accounts[key]; acc != nil {
		return acc, false
	}
	if len(t.accounts) >= loginMaxAccounts {
		// A reservation past loginPendingMax is not one the guard acts on any
		// more: judge() drops it for the account it judges and hasPending()
		// stops counting it, so it must not keep the account in the cache
		// either. Purging first leaves only reservations that still hold a slot,
		// a live one or a wire reservation with no timestamp yet.
		for _, x := range t.accounts {
			maps.DeleteFunc(x.pending, func(_ *loginAttempt, sent time.Time) bool {
				return !sent.IsZero() && now.Sub(sent) >= loginPendingMax
			})
		}
		// An account that accepted a password and has nothing outstanding
		// remembers nothing the guard acts on, so it goes first.
		maps.DeleteFunc(t.accounts, func(_ string, x *loginAccount) bool { return x.failures == 0 && len(x.pending) == 0 })
		if len(t.accounts) >= loginMaxAccounts {
			// Nothing left to reclaim: every entry holds a refusal that still
			// limits what may be sent to it. Taking one to make room would hand
			// the agent loginMaxFailures more attempts at the account this
			// guard exists to keep unlocked, so the new account is refused and
			// the bound holds.
			return nil, true
		}
	}
	acc = &loginAccount{pending: map[*loginAttempt]time.Time{}, verified: map[string]loginSecret{}, answered: make(chan struct{})}
	t.accounts[key] = acc
	return acc, false
}

// loginGuardWhy is the reason every refusal ends with: the guard exists for the
// operator's own account, not for the agent's.
const loginGuardWhy = "This account was given by the operator and must not get locked."

type loginVerdict int

const (
	loginSend loginVerdict = iota
	loginWait
	loginRefuse
)

// wake notifies every login waiting on acc and arms a fresh channel. Callers
// hold g.mu.
func (acc *loginAccount) wake() {
	close(acc.answered)
	acc.answered = make(chan struct{})
}

func (acc *loginAccount) accepted(a *loginAttempt) bool {
	secret, ok := acc.verified[a.host]
	return ok && secret == a.secret
}

// judge says what becomes of n more logins. A password this host accepted last
// time cannot lock the account and always passes.
func (acc *loginAccount) judge(a *loginAttempt, n int, now time.Time) loginVerdict {
	maps.DeleteFunc(acc.pending, func(_ *loginAttempt, sent time.Time) bool {
		return !sent.IsZero() && now.Sub(sent) >= loginPendingMax
	})
	if acc.accepted(a) {
		return loginSend
	}
	left := loginMaxFailures - acc.failures
	if left <= 0 {
		if now.Sub(acc.last) < loginPause {
			return loginRefuse
		}
		left = 1 // one login after the pause
	}
	switch {
	case n > left:
		return loginRefuse
	case len(acc.pending)+n > left:
		return loginWait
	}
	return loginSend
}

// currentAccount returns the live state for an attempt without creating one.
// Callers hold g.mu.
func (g *loginGuard) currentAccount(a *loginAttempt) *loginAccount {
	t := g.tasks[a.taskID]
	if t == nil {
		return nil
	}
	if _, ok := t.names[a.name]; !ok {
		return nil
	}
	return t.accounts[a.site+"\x00"+a.name]
}

// admit lets a login through, holds it while earlier ones are unanswered and
// could already be the last allowed, or returns why it is not sent.
func (g *loginGuard) admit(ctx context.Context, a *loginAttempt) string {
	if a.full {
		return loginTaskFullRefusal()
	}
	ctx, cancel := context.WithTimeout(ctx, loginWaitMax)
	defer cancel()
	for {
		g.mu.Lock()
		now := g.now()
		acc, full := g.accountFor(a, now)
		if acc == nil {
			g.mu.Unlock()
			if full {
				return loginFullRefusal(a)
			}
			return ""
		}
		verdict := acc.judge(a, 1, now)
		if verdict == loginSend {
			a.acc = acc
			if !acc.accepted(a) {
				acc.pending[a] = now
			}
		}
		why, answered := g.refusal(a, acc, 1, verdict), acc.answered
		g.mu.Unlock()
		if verdict != loginWait {
			return why
		}
		select {
		case <-answered:
		case <-ctx.Done():
			return why
		}
	}
}

func (g *loginGuard) refusal(a *loginAttempt, acc *loginAccount, n int, v loginVerdict) string {
	const why = loginGuardWhy
	switch {
	case v == loginSend:
		return ""
	case v == loginWait:
		return fmt.Sprintf("login not sent: earlier logins of the predefined account %s on %s have no answer yet. %s Send one login at a time.", a.name, a.site, why)
	case acc.failures < loginMaxFailures || g.now().Sub(acc.last) >= loginPause:
		return fmt.Sprintf("not sent: %d logins at once for the predefined account %s, whose password %s has not accepted yet. %s Send one login first; once it is accepted there is no limit for that password.", n, a.name, a.host, why)
	}
	return fmt.Sprintf("login not sent: the predefined account %s was refused %d times in a row on %s. %s The next login can be sent after %s UTC, or as soon as the operator stores another password. Do not try other passwords for it: go on with what needs no login or with another account, and report that this one is refused.",
		a.name, acc.failures, a.site, why, acc.last.Add(loginPause).UTC().Format("15:04"))
}

// loginFullRefusal explains a login the guard did not send because the task
// already holds the maximum number of accounts it watches and none of them can
// be reclaimed without forgetting a refusal.
func loginFullRefusal(a *loginAttempt) string {
	return fmt.Sprintf("login not sent: this task already tracks the maximum of %d predefined accounts, and none of them can be forgotten: each holds a refusal the guard still acts on, or a login whose answer has not arrived. %s Log in with an account the task already tracks. Storing another password for %s frees room only when the task already tracks %s on another site.", loginMaxAccounts, loginGuardWhy, a.name, a.name)
}

// loginTaskFullRefusal explains a login held because the guard could not take
// on another task: its task map is full of tasks it cannot forget.
func loginTaskFullRefusal() string {
	return fmt.Sprintf("login not sent: the guard already tracks the maximum of %d tasks, and every one of them holds a login it cannot forget: one whose answer has not arrived, or a counted failure from the last %s. %s Wait for the logins in flight to be answered, or for a tracked failure to be older than that, and the room frees itself.", loginMaxTasks, loginPause, loginGuardWhy)
}

// observe takes the answer to a login. A refusal counts, an accepted login
// clears the count, anything else says nothing about the password. HTTP Basic
// authentication answers 403 to a password it accepted.
func (g *loginGuard) observe(a *loginAttempt, status int) {
	if g == nil || a == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var acc *loginAccount
	if a.acc != nil {
		// Always clear any pending slot on the admitted state and wake waiters,
		// even if an operator password refresh replaced the account meanwhile.
		if _, ok := a.acc.pending[a]; ok {
			delete(a.acc.pending, a)
			a.acc.wake()
		}
		cur := g.currentAccount(a)
		if cur != a.acc {
			return
		}
		acc = cur
	} else {
		acc = g.account(a)
		if acc == nil {
			return
		}
	}
	switch {
	case status >= 200 && status < 300:
		acc.failures = 0
		if len(acc.verified) >= loginMaxVerified {
			clear(acc.verified)
		}
		acc.verified[a.host] = a.secret
	case status == http.StatusUnauthorized, status == http.StatusForbidden && !a.basic:
		acc.failures++
		acc.last = g.now()
		if acc.failures >= loginMaxFailures && acc.accepted(a) {
			delete(acc.verified, a.host)
		}
	}
	if a.acc == nil {
		if _, ok := acc.pending[a]; ok {
			delete(acc.pending, a)
			acc.wake()
		}
	}
}

// holdLogin applies the guard to a proxied request. It returns the answer for a
// login that is not sent.
func (t *Traffic) holdLogin(f *mproxy.Flow) *mproxy.Response {
	g := t.logins.Load()
	attr, _ := t.flowTasks.Load(keyOf(f))
	flow, _ := attr.(flowAttribution)
	if g == nil || flow.taskID == "" {
		return nil
	}
	a := g.attempt(flow.taskID, f.Request.URL, f.Request.Header, f.Request.Body)
	if a == nil {
		return nil
	}
	ctx := context.Background()
	if raw := f.Request.Raw(); raw != nil {
		ctx = raw.Context()
	}
	why := g.admit(ctx, a)
	if why == "" {
		t.loginFlows.Store(keyOf(f), a)
		return nil
	}
	slog.Info("[traffic] login of a predefined account not sent", "task", flow.taskID, "site", a.site)
	t.bashLoopGuardIfSet().addNote(flow.taskID, flow.bashCallToken, "login "+a.site+" "+a.name, "[ARTEX login guard] "+why)
	return proxyRefusal("[ARTEX-PROXY: " + why + "]")
}

// loginAnswered passes the status of a proxied login on, 0 when it has none.
func (t *Traffic) loginAnswered(f *mproxy.Flow, status int) {
	if a, ok := t.loginFlows.LoadAndDelete(keyOf(f)); ok {
		t.logins.Load().observe(a.(*loginAttempt), status)
	}
}

// WireLoginAdmission holds the login-guard account identity admitted for a
// single wire request before it was sent, together with its reservation release
// hook. Passing it on WireExchange.LoginAdmission lets RecordWireExchange
// report the outcome against the exact account generation that admitted the
// request and ignore stale outcomes after replacement.
type WireLoginAdmission struct {
	g           *loginGuard
	attempt     *loginAttempt
	release     func()
	observeOnce sync.Once
}

// Release frees any login-guard reservation held by this admission. It is safe
// to call multiple times or on a nil receiver.
func (a *WireLoginAdmission) Release() {
	if a != nil && a.release != nil {
		a.release()
	}
}

func (a *WireLoginAdmission) observe(status int) {
	if a == nil || a.g == nil || a.attempt == nil {
		return
	}
	a.observeOnce.Do(func() {
		// Refresh cached credentials if the TTL elapsed so an operator password
		// rotation while the request was in flight retires the old account
		// before this stale outcome is applied.
		_ = a.g.task(a.attempt.taskID)
		a.g.observe(a.attempt, status)
	})
}

// AdmitWireLogin checks and reserves login-guard capacity for a single wire
// request and returns a WireLoginAdmission carrying the admitted account
// identity for RecordWireExchange. Callers must invoke Release on the returned
// admission after recording the response or abandoning the send.
func (t *Traffic) AdmitWireLogin(req WireExchange) (*WireLoginAdmission, error) {
	g, attempts, release, err := t.admitWireLogins([]WireExchange{req}, 1)
	if err != nil {
		return nil, err
	}
	var admitted *loginAttempt
	if len(attempts) > 0 {
		admitted = attempts[0]
	}
	return &WireLoginAdmission{g: g, attempt: admitted, release: release}, nil
}

// CheckWireLogins refuses requests of the wire tools, each sent times times,
// that the login guard would hold, and atomically reserves their login capacity
// so concurrent wire or proxy logins cannot oversubscribe the budget. Callers
// must invoke the returned release function after all responses are recorded or
// when the send is abandoned. Only the task, URL, head and body are read.
func (t *Traffic) CheckWireLogins(reqs []WireExchange, times int) (func(), error) {
	_, _, release, err := t.admitWireLogins(reqs, times)
	return release, err
}

func (t *Traffic) admitWireLogins(reqs []WireExchange, times int) (*loginGuard, []*loginAttempt, func(), error) {
	noop := func() {}
	if t == nil {
		return nil, nil, noop, nil
	}
	if err := t.wireAtWall(reqs, times); err != nil { // AutoAR
		return nil, nil, noop, err
	}
	g := t.logins.Load()
	if g == nil || len(reqs) == 0 || times <= 0 {
		return g, nil, noop, nil
	}
	attempts := make([]*loginAttempt, len(reqs))
	hasAny := false
	for i, w := range reqs {
		if a := g.wireAttempt(w); a != nil {
			attempts[i] = a
			hasAny = true
		}
	}
	if !hasAny {
		return g, nil, noop, nil
	}
	type group struct {
		acc   *loginAccount
		first *loginAttempt
		n     int
	}
	type reservation struct {
		acc      *loginAccount
		attempts []*loginAttempt
	}
	var reserved []reservation
	g.mu.Lock()
	now := g.now()
	groups := map[string]*group{}
	order := make([]string, 0, len(attempts))
	for i, a := range attempts {
		if a == nil {
			continue
		}
		if a.full {
			g.mu.Unlock()
			return nil, nil, nil, errors.New(loginTaskFullRefusal())
		}
		acc, full := g.accountFor(a, now)
		if full {
			g.mu.Unlock()
			return nil, nil, nil, errors.New(loginFullRefusal(a))
		}
		if acc == nil {
			attempts[i] = nil
			continue
		}
		// Retain the admitted account generation even for previously accepted
		// credentials so late outcomes after a password rotation are ignored
		// instead of being charged to a replacement account.
		a.acc = acc
		if acc.accepted(a) {
			continue
		}
		key := a.site + "\x00" + a.name
		gr := groups[key]
		if gr == nil {
			gr = &group{acc: acc, first: a}
			groups[key] = gr
			order = append(order, key)
		}
		gr.n += times
	}
	for _, key := range order {
		gr := groups[key]
		verdict := gr.acc.judge(gr.first, gr.n, now)
		if why := g.refusal(gr.first, gr.acc, gr.n, verdict); why != "" {
			g.mu.Unlock()
			return nil, nil, nil, fmt.Errorf("%s", why)
		}
		slots := make([]*loginAttempt, gr.n)
		for i := range slots {
			slot := *gr.first
			slots[i] = &slot
		}
		reserved = append(reserved, reservation{acc: gr.acc, attempts: slots})
	}
	for _, r := range reserved {
		for _, slot := range r.attempts {
			// Zero timestamp marks a wire reservation: held until release()
			// rather than expiring at loginPendingMax while a long call runs.
			r.acc.pending[slot] = time.Time{}
		}
	}
	g.mu.Unlock()
	if len(reserved) == 0 {
		return g, attempts, noop, nil
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			for _, r := range reserved {
				removed := false
				for _, slot := range r.attempts {
					if _, ok := r.acc.pending[slot]; ok {
						delete(r.acc.pending, slot)
						removed = true
					}
				}
				if removed {
					r.acc.wake()
				}
			}
		})
	}
	return g, attempts, release, nil
}

func (g *loginGuard) wireAttempt(w WireExchange) *loginAttempt {
	u, err := url.Parse(strings.TrimSpace(w.URL))
	if g == nil || err != nil {
		return nil
	}
	header := rawHeadHeader(w.RequestHead)
	return g.attempt(strings.TrimSpace(w.TaskID), u, header, wireBodyView(header, w.RequestBody))
}
