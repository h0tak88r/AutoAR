package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// The saved sign-ins of test accounts. Somebody signs in once in the browser of a run, a
// person or the agent, and saves it. AutoAR keeps it, sealed (its file
// internal/api/hunt_signins.go), and a later run starts its browser with it. Before a run
// relies on one, the page that showed the account when it was saved has to show it again.
//
// Nothing here writes a value into a log, an error or an answer to a person.

const (
	signInsPath    = "/internal/hunt/sign-ins/"
	signInWait     = 15 * time.Second
	signInMax      = 1 << 20          // bytes of what a browser holds
	signInFresh    = time.Hour        // so long after a check commands can use it
	signInSecrets  = 400              // values hidden from members
	signInStorage  = 40 << 10         // bytes of storage that an agent is shown
	signInShowsMin = 4                // characters of the text that shows who is signed in
	signInShowsMax = 200              //
	signInLooks    = 60 * time.Second // for reading the pages of a browser
)

// signIn is what AutoAR seals. It reads Marker and Secrets, the rest is for the engine.
type signIn struct {
	Marker    string                       `json:"marker"`               // the page shows it when the account is signed in
	Secrets   []string                     `json:"secrets"`              // the values that sign in
	URL       string                       `json:"url"`                  // of that page
	AsksLogin bool                         `json:"asks_login,omitempty"` // it asks for a password all the same, to change it
	UserAgent string                       `json:"user_agent,omitempty"`
	Exit      string                       `json:"exit,omitempty"` // the proxy it was made through; empty is the server's own address
	State     browserState                 `json:"state"`
	Session   map[string]map[string]string `json:"session,omitempty"` // sessionStorage by origin
}

// browserState is the storage state of Playwright.
type browserState struct {
	Cookies []browserCookie `json:"cookies"`
	Origins []browserOrigin `json:"origins"`
}

type browserCookie map[string]any

func (k browserCookie) text(field string) string {
	s, _ := k[field].(string)
	return s
}

func (k browserCookie) expired(now time.Time) bool {
	at, _ := k["expires"].(float64)
	return at > 0 && int64(at) <= now.Unix()
}

// sentTo reports whether the browser sends the cookie to host.
func (k browserCookie) sentTo(host string) bool {
	domain, all := strings.CutPrefix(k.text("domain"), ".")
	if strings.EqualFold(domain, host) {
		return true
	}
	_, err := netip.ParseAddr(host)
	return all && err != nil && strings.HasSuffix(host, "."+strings.ToLower(domain))
}

type browserOrigin struct {
	Origin       string           `json:"origin"`
	LocalStorage []storedItem     `json:"localStorage"`
	IndexedDB    []map[string]any `json:"indexedDB,omitempty"`
}

type storedItem struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// botCheckCookie names the cookies of checks for bots. They belong to the browser that passed
// the check and are left out: a check that comes up is for a person.
var botCheckCookie = regexp.MustCompile(`(?i)^(?:aws-waf-token|cf_clearance|__cf_bm|_cfuvid|datadome|_abck|bm_.+|ak_bmsc|akm_bm.*|_px.*|KP_.+|x-kpsdk.*|incap_ses_.+|visid_incap_.+|nlbi_.+|reese84)$`)

// firebaseSignIn is the one database of a page that is kept: Firebase has its sign-in there.
const firebaseSignIn = "firebaseLocalStorageDb"

// only leaves what goes to the hosts that ok names. A cookie of a domain above them stays
// when the browser sends it to one of them: many sign-ins are cookies of example.com, for
// app.example.com.
func (in *signIn) only(ok func(host string) bool, now time.Time) {
	var hosts []string
	see := func(host string) bool {
		if host == "" || !ok(host) {
			return false
		}
		hosts = append(hosts, host)
		return true
	}
	see(hostOnly(in.URL))
	in.State.Origins = slices.DeleteFunc(in.State.Origins, func(o browserOrigin) bool { return !see(hostOnly(o.Origin)) })
	for i, o := range in.State.Origins {
		in.State.Origins[i].IndexedDB = slices.DeleteFunc(o.IndexedDB, func(d map[string]any) bool { return d["name"] != firebaseSignIn })
	}
	for origin := range in.Session {
		if !see(hostOnly(origin)) {
			delete(in.Session, origin)
		}
	}
	for _, k := range in.State.Cookies {
		see(strings.ToLower(strings.TrimPrefix(k.text("domain"), ".")))
	}
	in.State.Cookies = slices.DeleteFunc(in.State.Cookies, func(k browserCookie) bool {
		return k.expired(now) || botCheckCookie.MatchString(k.text("name")) || !slices.ContainsFunc(hosts, k.sentTo)
	})
	if in.State.Cookies == nil {
		in.State.Cookies = []browserCookie{}
	}
	if in.State.Origins == nil {
		in.State.Origins = []browserOrigin{}
	}
	in.Secrets = in.secrets()
}

// tokens are the values in the storage of the pages that look like tokens.
func (in *signIn) tokens() []string {
	var out []string
	have := map[string]bool{}
	var walk func(name string, v any, depth int)
	walk = func(name string, v any, depth int) {
		if depth > 8 || len(out) >= signInSecrets {
			return
		}
		switch v := v.(type) {
		case map[string]any:
			for k, one := range v {
				walk(k, one, depth+1)
			}
		case []any:
			for _, one := range v {
				walk(name, one, depth+1)
			}
		case string:
			var inner any // pages store JSON as text, also in JSON
			if strings.ContainsAny(v[:min(len(v), 1)], `{["`) && json.Unmarshal([]byte(v), &inner) == nil {
				walk(name, inner, depth+1)
			} else if !have[v] && looksLikeToken(name, v) {
				have[v] = true
				out = append(out, v)
			}
		}
	}
	for _, o := range in.State.Origins {
		for _, i := range o.LocalStorage {
			walk(i.Name, i.Value, 0)
		}
		for _, d := range o.IndexedDB {
			walk("", d, 0)
		}
	}
	for _, items := range in.Session {
		for name, value := range items {
			walk(name, value, 0)
		}
	}
	return out
}

var (
	tokenText = regexp.MustCompile(`^[\w.~+/=|:%-]{20,}$`)
	tokenName = regexp.MustCompile(`(?i)token|secret|session|auth|jwt|bearer`)
	plainUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// looksLikeToken is stricter than sessionSecret: a page stores much that signs nobody in, such
// as ids and addresses.
func looksLikeToken(name, v string) bool {
	return len(v) <= 8192 && tokenText.MatchString(v) && strings.ContainsFunc(v, unicode.IsDigit) && strings.ContainsFunc(v, unicode.IsLetter) &&
		!strings.Contains(v, "://") && !sitePlain.MatchString(v) && (!plainUUID.MatchString(v) || tokenName.MatchString(name))
}

func (in *signIn) secrets() []string {
	out := []string{}
	for _, k := range in.State.Cookies {
		if v := strings.Trim(k.text("value"), `"`); sessionSecret(v) {
			out = append(out, v)
		}
	}
	out = append(out, in.tokens()...)
	return out[:min(len(out), signInSecrets)]
}

// giveSignIn notes the values of a sign-in before a browser or an agent gets them, as
// hideSessions does: from then on they are in the recordings of the run.
func (s *Server) giveSignIn(ctx context.Context, taskID int64, login string, in signIn) error {
	if err := s.m.PG().HideTaskSecrets(ctx, taskID, login, in.Secrets, 0); err != nil {
		log.Printf("[autoar] hide a saved sign-in: %v", err)
		return errors.New("the sign-in cannot be used right now")
	}
	type session struct {
		Account       string       `json:"account"`
		Cookies       []storedItem `json:"cookies,omitempty"`
		Authorization string       `json:"authorization,omitempty"`
	}
	all := []session{{Account: login}}
	for _, k := range in.State.Cookies {
		all[0].Cookies = append(all[0].Cookies, storedItem{Name: k.text("name"), Value: k.text("value")})
	}
	for _, token := range in.tokens() {
		all = append(all, session{Account: login, Authorization: "Bearer " + token})
	}
	raw, _ := json.Marshal(map[string]any{"sessions": all})
	s.linked.keep(taskID, raw)
	return nil
}

// ── AutoAR's side ────────────────────────────────────────────────────────────

// signInRow is a saved sign-in of an account of the hunt.
type signInRow struct {
	Host      string `json:"host"` // where the hunt has the account
	Login     string `json:"login"`
	Site      string `json:"site"`
	State     string `json:"state"`      // ok or expired
	SavedAt   int64  `json:"saved_at"`   // says which one it is
	CheckedAt int64  `json:"checked_at"` // unix seconds
}

func (r signInRow) names() map[string]any {
	return map[string]any{"host": r.Host, "login": r.Login, "site": r.Site}
}

// huntSignIns are the saved sign-ins of the accounts that the hunt has.
func (s *Server) huntSignIns(ctx context.Context, taskID int64) ([]signInRow, error) {
	creds, err := s.m.PG().TaskCredentialsContext(ctx, taskID)
	if err != nil {
		return nil, errors.New("the accounts of this task cannot be read right now")
	}
	if len(creds) == 0 {
		return nil, nil
	}
	accounts := make([]map[string]string, 0, len(creds))
	for _, c := range creds {
		accounts = append(accounts, map[string]string{"host": c.Domain, "login": c.Username})
	}
	var out struct {
		SignIns []signInRow `json:"sign_ins"`
	}
	err = s.autoar.callAutoAR(ctx, signInWait, http.MethodPost, signInsPath+"list", map[string]any{"accounts": accounts}, &out)
	return out.SignIns, err
}

// openSignIn gets a sign-in from AutoAR, with what the hunt may reach.
func (s *Server) openSignIn(ctx context.Context, taskID int64, row signInRow) (in signIn, savedAt int64, err error) {
	ask := row.names()
	ask["task"] = taskID
	var out struct {
		SignIn  signIn `json:"sign_in"`
		SavedAt int64  `json:"saved_at"`
	}
	if err = s.autoar.callAutoAR(ctx, signInWait, http.MethodPost, signInsPath+"open", ask, &out); err != nil {
		return in, 0, err
	}
	p, err := s.scopeOf(scopeguard.Owner{TaskID: taskID}, s.neverAddrs())
	if err != nil {
		return in, 0, err
	}
	if p.CheckName(ctx, hostOnly(out.SignIn.URL), sandbox.AnyPort) != nil {
		return in, 0, fmt.Errorf("%s is not in the scope of this hunt", row.Site)
	}
	in = out.SignIn
	in.only(func(host string) bool { return p.CheckName(ctx, host, sandbox.AnyPort) == nil }, time.Now())
	return in, out.SavedAt, s.giveSignIn(ctx, taskID, row.Login, in)
}

// saveSignIn has AutoAR keep a sign-in. by is the person, or empty for an agent.
func (s *Server) saveSignIn(ctx context.Context, taskID int64, by, host, login string, in signIn) error {
	if err := s.giveSignIn(ctx, taskID, login, in); err != nil {
		return err
	}
	var out struct{}
	return s.autoar.callAutoAR(ctx, signInWait, http.MethodPost, signInsPath+"save",
		map[string]any{"task": taskID, "by": by, "host": host, "login": login, "site": hostOnly(in.URL), "sign_in": in}, &out)
}

// exitLabel names the proxy that the requests of the hunts leave through.
func (s *Server) exitLabel() string {
	proxy, entry := s.globalProxyView()
	if proxy == "" {
		return ""
	}
	label, _ := entry["label"].(string)
	return cmp.Or(label, "a proxy")
}

// ── The browser's side ───────────────────────────────────────────────────────

// seenPage is what the code below answers about a page.
type seenPage struct {
	URL       string                       `json:"url"`
	Title     string                       `json:"title"`
	AsksLogin bool                         `json:"asksLogin"` // a field for one is visible
	Shown     []bool                       `json:"shown"`     // which of the texts that were asked for
	Status    int                          `json:"status"`    // of the answer, 0 without one
	Refused   int                          `json:"refused"`   // requests of the page answered with 401
	UserAgent string                       `json:"user_agent"`
	Session   map[string]map[string]string `json:"session"`
	state     *browserState                // when it was kept
}

// signInCode is what both programs below use. Playwright runs it beside the page, where only
// some globals exist. look says which texts a page shows; keep writes what the browser holds
// into a file.
const signInCode = `
  const within = (page, work) => Promise.race([work.catch(() => null), page.waitForTimeout(5000).then(() => null).catch(() => null)]);
  const read = wants => {
    const visible = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
    const asksLogin = [...document.querySelectorAll('input[type=password]')].some(visible);
    let text = document.body ? document.body.innerText : '';
    if (!asksLogin) for (const i of document.querySelectorAll('input:not([type=password]),textarea')) if (visible(i)) text += '\n' + i.value;
    text = text.toLowerCase();
    return {asksLogin, shown: wants.map(w => text.includes(w.toLowerCase()))};
  };
  const look = async (page, wants) => {
    const seen = {url: page.url(), title: await within(page, page.title()) || '', asksLogin: false, shown: wants.map(() => false)};
    for (const frame of page.frames().slice(0, 20)) {
      const one = await within(page, frame.evaluate(read, wants));
      if (one) { seen.asksLogin = seen.asksLogin || one.asksLogin; one.shown.forEach((yes, i) => { seen.shown[i] = seen.shown[i] || yes; }); }
    }
    return seen;
  };
  const keep = async (page, path) => {
    const context = page.context(), session = {};
    await context.storageState({path, indexedDB: true}).catch(() => context.storageState({path}));
    for (const p of [page, ...context.pages().filter(p => p !== page)].slice(0, 20)) {
      const one = await within(p, p.evaluate(() => [location.origin, {...sessionStorage}]));
      if (one && one[0] !== 'null' && !session[one[0]]) session[one[0]] = one[1];
    }
    return {session, user_agent: await within(page, page.evaluate(() => navigator.userAgent)) || ''};
  };
`

// findSignInCode finds the page that shows one of the texts, best without a field for a
// password, and keeps what its browser holds. Tabs can be in contexts of their own.
const findSignInCode = `async (page) => {` + signInCode + `
  const {wants, path} = ARGS;
  const first = page.context(), all = first.browser() ? first.browser().contexts() : [first];
  const pages = [page, ...[first, ...all.filter(c => c !== first)].flatMap(c => c.pages()).filter(p => p !== page)].slice(0, 30);
  let best = null;
  for (const p of pages) {
    const seen = await look(p, wants);
    const rank = seen.shown.some(Boolean) ? (seen.asksLogin ? 1 : 2) : 0;
    if (!best || rank > best.rank) best = {rank, p, seen};
    if (rank === 2) break;
  }
  return {...best.seen, ...await keep(best.p, path)};
}`

// openSignInCode opens the page that showed the account and looks for it again. A page can
// show a name it remembers before its server says that nobody is signed in, so it is looked
// at twice. The sessionStorage goes in on an empty page, which is not asked for on the net.
const openSignInCode = `async (page) => {` + signInCode + `
  const {wants, path, url, asksLogin, session} = ARGS;
  const context = page.context();
  for (const [origin, items] of Object.entries(session)) {
    const blank = route => route.fulfill({contentType: 'text/html', body: '<!doctype html><title></title>'});
    await context.route(origin + '/**', blank);
    await page.goto(origin + '/').catch(() => null);
    await page.evaluate(([origin, items]) => { if (location.origin === origin) for (const [k, v] of Object.entries(items)) sessionStorage.setItem(k, v); }, [origin, items]).catch(() => null);
    await context.unroute(origin + '/**', blank);
    await page.goto('about:blank').catch(() => null); // else an address that differs after # alone loads nothing
  }
  let refused = 0, status = 0; // goto has no answer for an error without a text
  const count = answer => {
    if (answer.status() === 401) refused++;
    if (answer.request().isNavigationRequest() && answer.frame() === page.mainFrame()) status = answer.status();
  };
  page.on('response', count);
  const answer = await page.goto(url, {waitUntil: 'domcontentloaded', timeout: 60000}).catch(() => null);
  let seen, right = false;
  for (let i = 0, again = false; i < 15 && !right; i++) {
    seen = await look(page, wants);
    const now = seen.shown[0] && (asksLogin || !seen.asksLogin);
    right = now && again;
    if (now && !again) await page.waitForLoadState('networkidle', {timeout: 5000}).catch(() => null);
    again = now;
    if (!right) await page.waitForTimeout(1500);
  }
  page.off('response', count);
  return {...seen, status: answer ? answer.status() : status, refused, ...(right ? await keep(page, path) : {})};
}`

// runCode has Playwright run one of them. What it says about an error can hold a value, so it
// is not passed on.
func (p *browserProc) runCode(ctx context.Context, code string, args map[string]any) (seen seenPage, err error) {
	if p.code == nil {
		return seen, errors.New("this browser cannot save or open a sign-in")
	}
	name := "sign-in-" + rand.Text() + ".json"
	home := filepath.Join(p.dir, "home")
	args["path"] = filepath.Join(home, name)
	raw, err := json.Marshal(args)
	if err != nil {
		return seen, err
	}
	in, _ := json.Marshal(map[string]string{"code": strings.Replace(code, "ARGS", string(raw), 1)})
	defer os.Remove(filepath.Join(home, name))
	res, err := p.code.Call(ctx, in, &actool.ToolContext{MaxOutputChars: 4 * signInMax})
	if ctx.Err() != nil {
		return seen, cmp.Or(context.Cause(ctx), ctx.Err())
	}
	_, text, ok := strings.Cut(res.Flatten(), "### Result\n")
	if err != nil || res.IsError || !ok || json.NewDecoder(strings.NewReader(text)).Decode(&seen) != nil || len(seen.Shown) == 0 {
		return seen, errors.New("the page did not answer. When it shows a dialog, answer that first")
	}
	seen.state, err = readBrowserState(home, name)
	return seen, err
}

// readBrowserState reads the file that a browser wrote, nil when it wrote none. The directory
// is the browser's, so a link in it leads nowhere else.
func readBrowserState(dir, name string) (*browserState, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("the browser has ended")
	}
	defer root.Close()
	f, err := root.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	unreadable := errors.New("what the browser holds cannot be read")
	if err != nil {
		return nil, unreadable
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 32*signInMax))
	out := &browserState{}
	if err != nil || json.Unmarshal(raw, out) != nil {
		return nil, unreadable
	}
	return out, nil
}

// kept is the sign-in that a page of the browser shows, from the hosts that ok names.
func (seen seenPage) kept(marker, exit string, ok func(host string) bool) (signIn, error) {
	in := signIn{Marker: marker, URL: pageAddress(seen.URL), AsksLogin: seen.AsksLogin, UserAgent: seen.UserAgent, Exit: exit, Session: seen.Session}
	if seen.state != nil {
		in.State = *seen.state
	}
	in.only(ok, time.Now())
	if len(in.Secrets) == 0 {
		return in, errors.New("the browser holds no sign-in for the hosts in scope")
	}
	if raw, err := json.Marshal(in); err != nil || len(raw) > signInMax {
		return in, errors.New("what the page stores is too large to be saved")
	}
	return in, nil
}

var (
	onceInAddress = regexp.MustCompile(`(?i)^(?:code|state|nonce|ticket|otp|sig|signature|key|.*(?:token|session|secret).*)$`)
	signInPath    = regexp.MustCompile(`(?i)(?:^|[/._-])(?:log[-_]?in|sign[-_]?in|sign[-_]?up|sso|auth|oauth2?|saml2?|account[-_]?chooser)(?:[/._-]|$)`)
)

// pageAddress is the address of a page without what works only once.
func pageAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	u.User = nil
	q := u.Query()
	had := len(q)
	for name := range q {
		if onceInAddress.MatchString(name) {
			q.Del(name)
		}
	}
	if len(q) != had {
		u.RawQuery = q.Encode()
	}
	if strings.Contains(u.Fragment, "=") {
		u.Fragment, u.RawFragment = "", ""
	}
	return u.String()
}

// shortAddress is the address without its parameters, to be shown.
func shortAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// sameArea reports whether the page that opened is where the account was seen before, and no
// page to sign in: that one can show the name too.
func sameArea(want, got string) bool {
	a, errA := url.Parse(want)
	b, errB := url.Parse(got)
	return errA == nil && errB == nil && strings.EqualFold(a.Host, b.Host) && (a.Path == b.Path || !signInPath.MatchString(b.Path))
}

// runsBrowser is the browser of an agent run that is not over, nil when it has none.
func runsBrowser(holder string) (out *runBrowser) {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	for _, b := range runBrowsers.open {
		if b.holder == holder && b.waits.IsZero() && (out == nil || b.created.After(out.created)) {
			out = b
		}
	}
	return out
}

// usedAs notes the account whose sign-in the browser holds, for the case that it has to be
// started again.
type usedAs struct {
	login string
	state browserState
}

// withCode runs f with the browser like a call of the agent. With start it is a new browser
// that holds as.
func (b *runBrowser) withCode(ctx context.Context, start bool, as *usedAs, f func(ctx context.Context, p *browserProc) (seenPage, error)) (seenPage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(b.ctx, func() { cancel(errors.New("this run is over")) })()
	defer b.view.onTakeOver(func() { cancel(errBrowserTaken) })()
	ctx, done := context.WithTimeout(ctx, browserCallLimit)
	defer done()
	if refusal := b.view.AgentGate(ctx, b.holder, b.label, "saved_sign_in"); refusal != "" {
		return seenPage{}, errors.New(refusal)
	}
	if start {
		b.stop()
		b.lost, b.as = "", as
	} else if b.proc == nil {
		return seenPage{}, errors.New("the browser of this work has no page open. Sign in there first")
	}
	p, err := b.running(ctx)
	if err != nil {
		return seenPage{}, err
	}
	p.idle.Stop()
	seen, err := f(ctx, p)
	if err != nil && ctx.Err() == nil && !p.answers(ctx) {
		b.lost = "ended unexpectedly"
		b.stop()
		return seen, errors.New("the browser ended unexpectedly")
	}
	p.idle.Reset(browserIdleLimit)
	return seen, err
}

// asPerson runs f with the browser that the person who has control uses.
func (b *runBrowser) asPerson(ctx context.Context, who string, f func(ctx context.Context, p *browserProc) (seenPage, error)) (seenPage, error) {
	b.mu.Lock() // a call of the agent returned when the person took over
	defer b.mu.Unlock()
	if !b.view.heldBy(who) {
		return seenPage{}, errors.New("take control of this browser first")
	}
	if b.proc == nil {
		return seenPage{}, errors.New("this browser has ended")
	}
	b.proc.saving.Store(true)
	defer b.proc.saving.Store(false)
	return f(ctx, b.proc)
}

// heldBy reports whether this person has control now.
func (b *sharedBrowser) heldBy(who string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.operatorActiveLocked(b.now()) && b.person == who
}

// setUsedAs notes the account after a sign-in was saved from the browser.
func (b *runBrowser) setUsedAs(login string, in signIn) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.as = &usedAs{login: login, state: in.State}
}

// ── The tool of the workers ──────────────────────────────────────────────────

// signInTools is the tool saved_sign_in for the workers of a hunt. Like signup_mail it is in
// no list of tools.
func (s *Server) signInTools(ctx context.Context) []actool.CoreTool {
	run := agent.RunInfoFrom(ctx)
	if s.autoar == nil || s.autoar.origin == nil || run.TaskID <= 0 || run.IntentID <= 0 || !s.runsOwnBrowsers() {
		return nil
	}
	return []actool.CoreTool{wrTool("saved_sign_in", "Start the browser of this work signed in as a test account of this task, and save a sign-in for later works and hunts. A CAPTCHA or a code is then needed once per account, not in every work. "+
		"action=list shows which accounts have a saved sign-in and whether it worked at the last check. "+
		"action=use starts your browser anew with the saved sign-in of `account` and checks on a page of the target that this account is signed in. One browser is one account: to act as another one, use that one, which starts the browser anew. To be signed out, use action=none. "+
		"action=save keeps the sign-in that your browser holds now for `account`, which has to be among list_task_credentials. Do it after every sign-in, and when a page shows who is signed in: `shows` is a text on that page that only this account has, such as its e-mail address, name or user id. "+
		"When a sign-in has expired, sign in once with the password of the account and save it again. When that does not work or a CAPTCHA or code comes up, ask with ask_operator. Never test what an account may reach while it is not signed in: every answer would look clean. "+
		"For requests of commands call browser_session after action=use. Never sign out with a saved sign-in: that ends it for everybody."+mcpUntrustedNote,
		objSchema(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"list", "use", "none", "save"}},
			"account": strParam("For use and save: the user name of the account, as in list_task_credentials."),
			"host":    strParam("Only when the account has a sign-in on more than one site: which one."),
			"shows":   strParam("For save: the text on the page that shows who is signed in."),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Action  string `json:"action"`
				Account string `json:"account"`
				Host    string `json:"host"`
				Shows   string `json:"shows"`
			}
			_ = json.Unmarshal(in, &req)
			req.Account, req.Shows = strings.TrimSpace(req.Account), strings.TrimSpace(req.Shows)
			if s.noAccountsHunt(run.TaskID) {
				return actool.Text(noAccountsReply), nil
			}
			var text string
			var err error
			switch req.Action {
			case "list":
				text, err = s.listSignIns(ctx, run)
			case "use":
				text, err = s.useSignIn(ctx, run, req.Account, hostOnly(req.Host))
			case "none":
				text, err = s.useNoSignIn(ctx, run)
			case "save":
				text, err = s.agentSavesSignIn(ctx, run, req.Account, req.Shows)
			default:
				err = errors.New("action is list, use, none or save")
			}
			if err != nil {
				return actool.Errorf("saved_sign_in: " + err.Error()), nil
			}
			return actool.Text(text), nil
		})}
}

var errNoRunBrowser = errors.New("this work has no browser now")

func (s *Server) listSignIns(ctx context.Context, run agent.RunInfo) (string, error) {
	rows, err := s.huntSignIns(ctx, run.TaskID)
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "No account of this task has a saved sign-in. Sign in, then save it with action=save.", nil
	}
	var out strings.Builder
	for _, r := range rows {
		state := "worked at the last check"
		if r.State != "ok" {
			state = "has expired: sign in with the password once and save it again, or ask with ask_operator"
		}
		fmt.Fprintf(&out, "%s on %s: %s (%s)\n", r.Login, r.Site, state, time.Unix(cmp.Or(r.CheckedAt, r.SavedAt/1_000_000), 0).UTC().Format("2006-01-02 15:04 UTC"))
	}
	return out.String(), nil
}

// pickSignIn is the one sign-in that an agent named.
func pickSignIn(rows []signInRow, account, host string) (signInRow, error) {
	if account == "" {
		return signInRow{}, errors.New("name the account")
	}
	fits := slices.DeleteFunc(slices.Clone(rows), func(r signInRow) bool {
		return !strings.EqualFold(r.Login, account) || host != "" && r.Site != host && hostOnly(r.Host) != host
	})
	switch len(fits) {
	case 0:
		return signInRow{}, fmt.Errorf("%s has no saved sign-in here. Sign in with its password, then save it with action=save. Without a password, ask with ask_operator", account)
	case 1:
		return fits[0], nil
	}
	var sites []string
	for _, r := range fits {
		sites = append(sites, r.Site)
	}
	return signInRow{}, fmt.Errorf("%s has a sign-in on %s. Say which one in host", account, strings.Join(sites, " and "))
}

func (s *Server) useSignIn(ctx context.Context, run agent.RunInfo, account, host string) (string, error) {
	rows, err := s.huntSignIns(ctx, run.TaskID)
	if err != nil {
		return "", err
	}
	row, err := pickSignIn(rows, account, host)
	if err != nil {
		return "", err
	}
	holder, _ := browserRunHolder(run, "")
	b := runsBrowser(holder)
	if b == nil {
		return "", errNoRunBrowser
	}
	in, savedAt, err := s.openSignIn(ctx, run.TaskID, row)
	if err != nil {
		return "", err
	}
	exit := s.exitLabel()
	moved := ""
	if exit != in.Exit {
		moved = fmt.Sprintf(" It was saved over another exit address (%s, now %s), and some sites end a sign-in for that.", cmp.Or(in.Exit, "the server's own"), cmp.Or(exit, "the server's own"))
	}
	if in.Session == nil {
		in.Session = map[string]map[string]string{}
	}
	seen, err := b.withCode(ctx, true, &usedAs{login: row.Login, state: in.State}, func(ctx context.Context, p *browserProc) (seenPage, error) {
		return p.runCode(ctx, openSignInCode, map[string]any{"wants": []string{in.Marker}, "url": in.URL, "asksLogin": in.AsksLogin, "session": in.Session})
	})
	if err != nil {
		return "", fmt.Errorf("%w. It is not known whether %s is signed in: test nothing as this account before action=use has worked", err, row.Login)
	}
	checked := row.names()
	checked["task"], checked["saved_at"] = run.TaskID, savedAt
	works := seen.state != nil && sameArea(in.URL, seen.URL)
	if !works && (seen.Status == 0 || seen.Status == 403 || seen.Status == 429 || seen.Status >= 500) {
		return "", fmt.Errorf("the sign-in of %s could not be checked: %s answered %s. Test nothing as this account now. Try again later. When a CAPTCHA or a block stands in the way, ask with ask_operator",
			row.Login, row.Site, cmp.Or(strings.TrimPrefix(fmt.Sprintf("HTTP %d", seen.Status), "HTTP 0"), "nothing"))
	}
	if checked["works"] = works; works {
		// What the site renewed is kept: the old one may not work a second time.
		if fresh, err := s.renewed(ctx, run.TaskID, in, seen, exit); err == nil && s.giveSignIn(ctx, run.TaskID, row.Login, fresh) == nil {
			checked["sign_in"] = fresh
			b.setUsedAs(row.Login, fresh)
		}
	} else {
		b.forgetUsedAs()
	}
	var ok struct{}
	if err := s.autoar.callAutoAR(ctx, signInWait, http.MethodPost, signInsPath+"checked", checked, &ok); err != nil {
		log.Printf("[autoar] note the check of a saved sign-in: %v", err)
	}
	if !works {
		return "", fmt.Errorf("the saved sign-in of %s has expired: %s does not show %q any more, the browser is at %s.%s "+
			"%s is NOT signed in now, so test nothing as this account: every answer would look clean. Sign in with its password once and save that with action=save. When it has none, or that does not work, or a CAPTCHA or code comes up, ask with ask_operator",
			row.Login, shortAddress(in.URL), in.Marker, shortAddress(seen.URL), moved, row.Login)
	}
	text := fmt.Sprintf("%s is signed in. The browser of this work was started anew with the saved sign-in and is at %s, which shows %q.%s", row.Login, shortAddress(seen.URL), in.Marker, moved)
	if seen.Refused > 0 {
		text += fmt.Sprintf(" But %d requests of the page were answered with 401: make sure with one request that only this account can send before you rely on it.", seen.Refused)
	}
	return text + " For requests of commands call browser_session with the host.", nil
}

// renewed is the sign-in after its page was opened: with what the browser holds now.
func (s *Server) renewed(ctx context.Context, taskID int64, was signIn, seen seenPage, exit string) (signIn, error) {
	p, err := s.scopeOf(scopeguard.Owner{TaskID: taskID}, s.neverAddrs())
	if err != nil {
		return was, err
	}
	in, err := seen.kept(was.Marker, exit, func(host string) bool { return p.CheckName(ctx, host, sandbox.AnyPort) == nil })
	in.URL, in.AsksLogin = was.URL, was.AsksLogin
	return in, err
}

func (b *runBrowser) forgetUsedAs() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.as = nil
}

// useNoSignIn ends the browser: the next call starts an empty one.
func (s *Server) useNoSignIn(ctx context.Context, run agent.RunInfo) (string, error) {
	holder, _ := browserRunHolder(run, "")
	b := runsBrowser(holder)
	if b == nil {
		return "", errNoRunBrowser
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if refusal := b.view.AgentGate(ctx, b.holder, b.label, "saved_sign_in"); refusal != "" {
		return "", errors.New(refusal)
	}
	b.stop()
	b.lost, b.as = "", nil
	return "The browser of this work was closed. The next call starts an empty one, where nobody is signed in.", nil
}

// checkShows says why a text does not tell who is signed in.
func checkShows(shows string, seen seenPage) error {
	switch lower := strings.ToLower(shows); {
	case utf8.RuneCountInString(shows) < signInShowsMin || utf8.RuneCountInString(shows) > signInShowsMax:
		return fmt.Errorf("the text that shows who is signed in needs %d to %d characters", signInShowsMin, signInShowsMax)
	case seen.URL != "" && (strings.Contains(hostOnly(seen.URL), lower) || strings.Contains(strings.ToLower(seen.Title), lower) && !strings.ContainsFunc(shows, unicode.IsDigit) && !strings.Contains(shows, "@")):
		return fmt.Errorf("%q is a name of the site or the page. Give a text that only this account shows, such as its e-mail address", shows)
	}
	return nil
}

// findSignIn reads what the browser holds and which page shows the account.
func findSignIn(shows string) func(ctx context.Context, p *browserProc) (seenPage, error) {
	return func(ctx context.Context, p *browserProc) (seenPage, error) {
		ctx, cancel := context.WithTimeout(ctx, signInLooks)
		defer cancel()
		seen, err := p.runCode(ctx, findSignInCode, map[string]any{"wants": []string{shows}})
		switch {
		case err != nil:
			return seen, err
		case !seen.Shown[0]:
			return seen, fmt.Errorf("no open page shows %q. Open a page of the target that shows who is signed in", shows)
		case seen.AsksLogin:
			return seen, fmt.Errorf("the page that shows %q asks for a password. Open another page of the target that shows who is signed in", shows)
		}
		return seen, checkShows(shows, seen)
	}
}

// credentialAt is the account on the host, or the first when it is noted for another one.
func credentialAt(creds []db.TaskCredential, host string) db.TaskCredential {
	return creds[max(0, slices.IndexFunc(creds, func(c db.TaskCredential) bool { return hostOnly(c.Domain) == host }))]
}

func (s *Server) agentSavesSignIn(ctx context.Context, run agent.RunInfo, account, shows string) (string, error) {
	if err := checkShows(shows, seenPage{}); err != nil {
		return "", err
	}
	creds, err := s.m.PG().TaskCredentialsContext(ctx, run.TaskID)
	if err != nil {
		return "", errors.New("the accounts of this task cannot be read right now")
	}
	creds = slices.DeleteFunc(creds, func(c db.TaskCredential) bool { return !strings.EqualFold(c.Username, account) })
	if account == "" || len(creds) == 0 {
		return "", errors.New("name an account of this task (list_task_credentials). Save a new one with save_task_credential first")
	}
	holder, _ := browserRunHolder(run, "")
	b := runsBrowser(holder)
	if b == nil {
		return "", errNoRunBrowser
	}
	seen, err := b.withCode(ctx, false, nil, findSignIn(shows))
	if err != nil {
		return "", err
	}
	in, _, err := s.signInOf(ctx, run.TaskID, seen, shows, nil)
	if err != nil {
		return "", err
	}
	c := credentialAt(creds, hostOnly(in.URL))
	if err := s.saveSignIn(ctx, run.TaskID, "", c.Domain, c.Username, in); err != nil {
		return "", err
	}
	b.setUsedAs(c.Username, in)
	return fmt.Sprintf("Saved: later works and hunts can start signed in as %s on %s with action=use.", c.Username, hostOnly(in.URL)), nil
}

// signInOf is the sign-in to save. A host that the operator opened for this hunt besides its
// scope counts only when a person names it in also; opened are those that have a part in it.
func (s *Server) signInOf(ctx context.Context, taskID int64, seen seenPage, marker string, also []string) (in signIn, opened []string, err error) {
	p, err := s.scopeOf(scopeguard.Owner{TaskID: taskID}, s.neverAddrs())
	if err != nil {
		return in, nil, err
	}
	own := *p
	own.Approved = nil
	in0 := func(host string) bool { return own.CheckName(ctx, host, sandbox.AnyPort) == nil }
	for _, a := range p.Approved {
		if in0(a.Host) || slices.Contains(opened, a.Host) || p.CheckName(ctx, a.Host, sandbox.AnyPort) != nil || seen.state == nil {
			continue
		}
		if slices.ContainsFunc(seen.state.Cookies, func(k browserCookie) bool { return k.sentTo(a.Host) }) ||
			slices.ContainsFunc(seen.state.Origins, func(o browserOrigin) bool { return hostOnly(o.Origin) == a.Host }) {
			opened = append(opened, a.Host)
		}
	}
	if !in0(hostOnly(seen.URL)) {
		return in, opened, fmt.Errorf("the page that shows the account is on %s, which is not in the scope of this hunt. Open a page of the target that shows it", cmp.Or(hostOnly(seen.URL), "no site"))
	}
	in, err = seen.kept(marker, s.exitLabel(), func(host string) bool {
		return in0(host) || slices.Contains(also, host) && slices.Contains(opened, host)
	})
	return in, opened, err
}

// ── For commands ─────────────────────────────────────────────────────────────

// savedSession is what a browser with a saved sign-in sends to a host, in the shape of a
// linked browser (AutoAR's browserSentTo).
type savedSession struct {
	Account        string            `json:"account"`
	Cookie         string            `json:"cookie,omitempty"`
	Cookies        []browserCookie   `json:"cookies"`
	LocalStorage   map[string]string `json:"local_storage,omitempty"`
	SessionStorage map[string]string `json:"session_storage,omitempty"`
	UserAgent      string            `json:"user_agent,omitempty"`
}

func (in signIn) sessionFor(login, host string) (out savedSession, ok bool) {
	out = savedSession{Account: login, Cookies: []browserCookie{}, UserAgent: in.UserAgent}
	var header []string
	for _, k := range in.State.Cookies {
		if !k.sentTo(host) {
			continue
		}
		out.Cookies = append(out.Cookies, k)
		if path := k.text("path"); path == "" || path == "/" {
			header = append(header, strings.TrimPrefix(k.text("name")+"="+k.text("value"), "="))
		}
	}
	out.Cookie = strings.Join(header, "; ")
	room := signInStorage
	put := func(to *map[string]string, name, value string) {
		if room -= len(name) + len(value); room >= 0 {
			if *to == nil {
				*to = map[string]string{}
			}
			(*to)[name] = value
		}
	}
	for _, o := range in.State.Origins {
		if hostOnly(o.Origin) == host {
			for _, i := range o.LocalStorage {
				put(&out.LocalStorage, i.Name, i.Value)
			}
		}
	}
	for origin, items := range in.Session {
		if hostOnly(origin) == host {
			for name, value := range items {
				put(&out.SessionStorage, name, value)
			}
		}
	}
	return out, len(out.Cookies)+len(out.LocalStorage)+len(out.SessionStorage) > 0
}

// addSavedSessions puts the saved sign-ins of the hunt's accounts beside what the linked
// browsers sent to host. One whose last check is long ago is only
// named: an agent that tests with an expired one takes every answer for clean.
func (s *Server) addSavedSessions(ctx context.Context, taskID int64, host, account string, linked json.RawMessage) json.RawMessage {
	rows, err := s.huntSignIns(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] saved sign-ins of task #%d: %v", taskID, err)
		return linked
	}
	var sessions []any
	var unchecked []map[string]string
	for _, r := range rows {
		if account != "" && !strings.EqualFold(r.Login, strings.TrimSpace(account)) {
			continue
		}
		if r.State != "ok" || time.Since(time.Unix(r.CheckedAt, 0)) > signInFresh {
			unchecked = append(unchecked, map[string]string{"account": r.Login, "site": r.Site, "next": "check it with saved_sign_in action=use, then ask here again"})
			continue
		}
		in, _, err := s.openSignIn(ctx, taskID, r)
		if err != nil {
			continue // of a site that is not in the scope of this hunt, or gone since
		}
		if one, ok := in.sessionFor(r.Login, host); ok {
			sessions = append(sessions, one)
		}
	}
	out := map[string]json.RawMessage{}
	if len(sessions)+len(unchecked) == 0 || json.Unmarshal(linked, &out) != nil {
		return linked
	}
	var all []any
	var before []json.RawMessage
	_ = json.Unmarshal(out["sessions"], &before)
	for _, one := range before {
		all = append(all, one)
	}
	plain := func(v any) json.RawMessage { // an agent copies the values: & stays &
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return bytes.TrimSpace(b.Bytes())
	}
	if all = append(all, sessions...); len(all) > 0 {
		out["sessions"] = plain(all)
	}
	if len(unchecked) > 0 {
		out["unchecked"] = plain(unchecked)
	}
	return plain(out)
}
