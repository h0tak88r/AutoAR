package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// signInSite is a site that keeps a sign-in in three places: a cookie that it renews with every
// page, the localStorage and the sessionStorage. Its page shows who is signed in only with all
// of them. It wants a CAPTCHA before anybody signs in, which only the test passes.
type signInSite struct {
	valid map[string]string // cookie to login
	n     int
	down  bool
}

func (s *signInSite) sign(w http.ResponseWriter, login string) {
	s.n++
	for v, who := range s.valid {
		if who == login {
			delete(s.valid, v) // the old one works no more
		}
	}
	value := fmt.Sprintf("fake-cookie-%d-of-%s", s.n, strings.Split(login, "@")[0])
	s.valid[value] = login
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: value, Path: "/", HttpOnly: true})
}

func (s *signInSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	who := ""
	if k, err := r.Cookie("sid"); err == nil {
		who = s.valid[k.Value]
	}
	switch r.URL.Path {
	case "/captcha-passed": // and signed in
		who = r.URL.Query().Get("as")
		http.SetCookie(w, &http.Cookie{Name: "cf_clearance", Value: "fake-clearance-1", Path: "/"})
		s.sign(w, who)
		fmt.Fprintf(w, `<script>localStorage.setItem('token','fake-stored-token-0123456789');sessionStorage.setItem('tab','open');location='/home'</script>`)
	case "/home":
		if who == "" {
			http.Redirect(w, r, "/login?as=one@example.com", http.StatusFound)
			return
		}
		s.sign(w, who)
		fmt.Fprintf(w, `<title>Pretend shop</title><p id=who></p><script>
if (localStorage.getItem('token') === 'fake-stored-token-0123456789' && sessionStorage.getItem('tab') === 'open') setTimeout(() => { who.textContent = 'Signed in as %s' }, 300);</script>`, who)
	case "/login":
		fmt.Fprintf(w, `<title>Sign in</title><p>Welcome back %s</p><input type=password>`, r.URL.Query().Get("as"))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestRealBrowserSavedSignIn(t *testing.T) {
	r := newRealBrowsers(t)
	f := newFakeSignIns(t)
	agent.SetNetworkGuard(&agent.NetworkGuard{})
	t.Cleanup(func() { agent.SetNetworkGuard(nil) })
	site := &signInSite{valid: map[string]string{}}
	r.page = site.ServeHTTP
	do := func(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

	const scope = `{"kind":"cidr","value":"203.0.113.10/32","reason":"program"}`
	const host = "203.0.113.10"
	r.s.autoar = nil // the hunts are made as in the original
	first, _ := r.linkedHunt(t, scope)
	second, _ := r.linkedHunt(t, scope)
	t.Cleanup(func() { r.s.autoar = nil })
	r.s.autoar = testAutoARMode(f.URL)
	for _, hunt := range []int64{first, second} {
		r.account(t, hunt, host, "one@example.com", "")
		r.account(t, hunt, host, "two@example.com", "")
	}
	tool := func(task int64, args string) string {
		t.Helper()
		ctx := signInWorker(task)
		tools := r.s.signInTools(ctx)
		if len(tools) != 1 {
			t.Fatal("no tool saved_sign_in")
		}
		res, err := tools[0].Call(ctx, json.RawMessage(args), &actool.ToolContext{})
		if err != nil {
			t.Fatal(err)
		}
		if out := res.Flatten(); !res.IsError {
			return out
		} else {
			return "refused: " + out
		}
	}
	shows := func(b *runBrowser) string {
		t.Helper()
		return r.use(b, "evaluate", `{"function":"() => document.body.innerText + ' | ' + document.cookie + ' | ' + JSON.stringify(localStorage) + JSON.stringify(sessionStorage)"}`)
	}

	// The agent of the first hunt signs in once and saves it.
	a, end := r.worker("Hunt A", first)
	r.use(a, "navigate", `{"url":"`+realSite+`/login"}`)
	if out := tool(first, `{"action":"save","account":"one@example.com","shows":"one@example.com"}`); !strings.HasPrefix(out, "refused: ") || !strings.Contains(out, "one@example.com") {
		t.Errorf("saved on a page that asks for a password: %s", out)
	}
	r.use(a, "navigate", `{"url":"`+realSite+`/captcha-passed?as=one@example.com"}`)
	eventually(t, "signed in", func() bool { return strings.Contains(shows(a), "Signed in as one@example.com") })
	if out := tool(first, `{"action":"save","account":"one@example.com","shows":"two@example.com"}`); !strings.Contains(out, "no open page shows") {
		t.Errorf("saved as somebody else: %s", out)
	}
	if out := tool(first, `{"action":"save","account":"one@example.com","shows":"one@example.com"}`); !strings.HasPrefix(out, "Saved: ") || strings.Contains(out, "fake-") {
		t.Fatalf("save: %s", out)
	}
	kept := f.look("one@example.com", host)
	if raw := string(kept.in); !strings.Contains(raw, "fake-cookie-") || !strings.Contains(raw, "fake-stored-token") || !strings.Contains(raw, `"tab":"open"`) || strings.Contains(raw, "fake-clearance") || strings.Contains(raw, realSite+"/login") {
		t.Fatalf("kept: %s", raw)
	}
	end()
	eventually(t, "the first browser is gone", func() bool { return runBrowserByID(a.id) == nil })

	// The next hunt starts signed in, and what the site renewed is kept.
	b, _ := r.worker("Hunt B", second)
	if out := tool(second, `{"action":"use","account":"one@example.com"}`); !strings.HasPrefix(out, "one@example.com is signed in.") || strings.Contains(out, "fake-") {
		t.Fatalf("use: %s", out)
	}
	if out := shows(b); !strings.Contains(out, "Signed in as one@example.com") || strings.Contains(out, "fake-clearance") {
		t.Errorf("the page: %s", out)
	}
	if now := f.look("one@example.com", host); string(now.in) == string(kept.in) || now.state != "ok" {
		t.Error("the renewed sign-in is not kept")
	}

	// The other account is another browser: nothing of the first is in it.
	if out := tool(second, `{"action":"none"}`); !strings.Contains(out, "nobody is signed in") {
		t.Errorf("none: %s", out)
	}
	r.use(b, "navigate", `{"url":"`+realSite+`/home"}`)
	if out := shows(b); strings.Contains(out, "Signed in") || strings.Contains(out, "fake-") {
		t.Errorf("an empty browser: %s", out)
	}

	// A person takes over, signs in as the second account and hands back.
	id := b.id
	r.must("mona", "POST", "/api/browser/control?id="+id, `{"action":"take"}`)
	if out := r.must("mona", "GET", "/api/browser/sign-in?id="+id, ""); strings.Contains(out, `"offer":true`) {
		t.Errorf("offered with nobody signed in: %s", out)
	}
	r.must("mona", "POST", "/api/browser/control?id="+id, `{"action":"goto","target":"`+realSite+`/captcha-passed?as=two@example.com"}`)
	var offer signInOffer
	eventually(t, "the offer to save", func() bool {
		offer = signInOffer{}
		_ = json.Unmarshal([]byte(r.must("mona", "GET", "/api/browser/sign-in?id="+id, "")), &offer)
		return offer.Offer && len(offer.Accounts) == 2 && offer.Accounts[1].Shown
	})
	if offer.Site != host || offer.Accounts[0].Shown || offer.Accounts[1].Login != "two@example.com" || len(offer.Opened) != 0 {
		t.Errorf("offer: %+v", offer)
	}
	body := `{"login":"two@example.com","host":"` + host + `","shows":"two@example.com","also":["` + outsideHost + `"]}`
	if code, out := r.ask("ali", "POST", "/api/browser/sign-in?id="+id, body); code != 409 || !strings.Contains(out, "take control") {
		t.Errorf("who has no control saves: %d %s", code, out)
	}
	if out := r.must("mona", "POST", "/api/browser/sign-in?id="+id, body); strings.Contains(out, "fake-") {
		t.Errorf("save: %s", out)
	}
	if two := f.look("two@example.com", host); two.state != "ok" || !strings.Contains(string(two.in), "-of-two") || strings.Contains(string(two.in), "-of-one") || f.savedBy != "mona" {
		t.Errorf("the second account: by %q %s", f.savedBy, two.in)
	}
	if out := r.must("mona", "GET", "/api/browser/sign-in?id="+id, ""); strings.Contains(out, `"offer":true`) {
		t.Errorf("offered a second time: %s", out)
	}
	r.must("mona", "POST", "/api/browser/control?id="+id, `{"action":"release"}`)
	if out := tool(second, `{"action":"use","account":"one@example.com"}`); !strings.HasPrefix(out, "one@example.com is signed in.") {
		t.Errorf("back to the first: %s", out)
	}
	if out := shows(b); strings.Contains(out, "two") {
		t.Errorf("two accounts in one browser: %s", out)
	}

	// A site that is down says nothing about the sign-in. One that forgot it ends it.
	do(func() { site.down = true })
	if out := tool(second, `{"action":"use","account":"two@example.com"}`); !strings.Contains(out, "could not be checked") || !strings.Contains(out, "HTTP 503") {
		t.Errorf("the site is down: %s", out)
	}
	do(func() { site.down, site.valid = false, map[string]string{} })
	if out := tool(second, `{"action":"use","account":"two@example.com"}`); !strings.Contains(out, "has expired") || !strings.Contains(out, "NOT signed in") {
		t.Errorf("expired: %s", out)
	}
	if one, two := f.look("one@example.com", host), f.look("two@example.com", host); one.state != "ok" || two.state != "expired" {
		t.Errorf("states: %s %s", one.state, two.state)
	}
	if out := tool(second, `{"action":"list"}`); !strings.Contains(out, "two@example.com on "+host+": has expired") {
		t.Errorf("list: %s", out)
	}

	// Nothing of it is left on the disk or in what members read.
	if out := r.saved(b); strings.Contains(out, "fake-") {
		t.Error("a value is in the files of the hunt")
	}
	mask, err := r.s.membersMask(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace(string(kept.in)); strings.Contains(got, "fake-cookie") || strings.Contains(got, "fake-stored-token") {
		t.Errorf("a member reads %s", got)
	}
}
