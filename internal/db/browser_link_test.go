package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// A browser that is linked before its hunt goes on to the hunt with all it has sent, and so
// does a code nobody has used yet. One that waits for a day in vain is gone.
func TestBrowserPlans(t *testing.T) {
	testDB(t)
	now := time.Unix(1_800_000_000, 0)
	mine := BrowserPlan{By: "ann", Platform: "h1", Handle: "acme"}
	plan, err := PlanBrowserHunt(mine, now)
	if err != nil || !plan.Planned() || plan.Created != now.Unix() {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if again, err := PlanBrowserHunt(mine, now.Add(time.Hour)); err != nil || again != plan {
		t.Errorf("the second code is for %+v, not %+v: %v", again, plan, err)
	}
	for _, b := range []BrowserPlan{{"bob", "h1", "acme"}, {"ann", "h1", "beta"}, {"ann", "bc", "acme"}} {
		if h, ok, err := PlannedBrowserHunt(b); ok || err != nil {
			t.Errorf("%+v has the plan %+v, %v", b, h, err)
		}
	}
	if b, ok, err := GetBrowserPlan(plan); !ok || err != nil || b != mine {
		t.Errorf("plan: %+v %v %v", b, ok, err)
	}
	if _, ok, _ := GetBrowserPlan(BrowserHunt{plan.Task, 1}); ok {
		t.Error("another plan with the number")
	}
	link := func(h BrowserHunt, name string) (string, BrowserLink) {
		t.Helper()
		code, _, err := NewBrowserLinkCode(h, "ann", now)
		if err != nil {
			t.Fatal(err)
		}
		token, l, err := ClaimBrowserLink(code, name, "Chrome", now)
		if err != nil || l.Hunt != h {
			t.Fatalf("link: %+v %v", l, err)
		}
		if err := SaveBrowserLinkSite(l.ID, BrowserLinkSite{Host: "app.example.com", Sealed: "x", Cookies: 1, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		return token, l
	}
	token, before := link(plan, "attacker")
	unused, _, _ := NewBrowserLinkCode(plan, "ann", now)
	hunt := BrowserHunt{Task: 7, Created: 1_700_000_000}
	if err := StartBrowserHunt(plan, hunt); err != nil {
		t.Fatal(err)
	}
	if l, ok, err := UseBrowserLink(token, now); !ok || err != nil || l.Hunt != hunt {
		t.Errorf("the link after the start: %+v %v %v", l, ok, err)
	}
	if err := EndBrowserLink(before); err != nil { // by somebody who read it before the start
		t.Error(err)
	}
	if ls, err := BrowserLinksOf(hunt, now); err != nil || len(ls) != 1 || len(ls[0].Sites) != 1 {
		t.Errorf("links of the hunt: %+v %v", ls, err)
	}
	if h, ok, _ := BrowserLinkCodeHunt(unused, now); !ok || h != hunt {
		t.Errorf("the unused code is for %+v", h)
	}
	if _, ok, _ := PlannedBrowserHunt(mine); ok {
		t.Error("the plan is still there")
	}

	next, _ := PlanBrowserHunt(mine, now)
	if next == plan {
		t.Error("the next hunt has the plan of the last one")
	}
	link(next, "victim")
	if err := DropIdleBrowserLinks(now.Add(23 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ls, _ := BrowserLinksOf(next, now); len(ls) != 1 {
		t.Errorf("before the day is over: %+v", ls)
	}
	if err := DropIdleBrowserLinks(now.Add(25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ls, _ := BrowserLinks(); len(ls) != 1 || ls[0].Hunt != hunt {
		t.Errorf("after it: %+v", ls)
	}
}

// However many browsers use one code at once, it links one. The rows hold neither the code
// nor the token, and with a link goes what it sent.
func TestBrowserLinks(t *testing.T) {
	testDB(t)
	now := time.Unix(1_800_000_000, 0)
	hunt := BrowserHunt{Task: 7, Created: 1_700_000_000}
	code, expires, err := NewBrowserLinkCode(hunt, "ann", now)
	if err != nil || !expires.Equal(now.Add(10*time.Minute)) {
		t.Fatalf("code: %v %v", expires, err)
	}
	if h, ok, err := BrowserLinkCodeHunt(strings.ToLower(code), now.Add(9*time.Minute)); err != nil || !ok || h != hunt {
		t.Errorf("hunt of the code: %+v %v %v", h, ok, err)
	}
	if _, ok, _ := BrowserLinkCodeHunt(code, now.Add(10*time.Minute)); ok {
		t.Error("the code works after ten minutes")
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var tokens []string
	for i := range 10 {
		wg.Go(func() {
			token, _, err := ClaimBrowserLink(code, fmt.Sprintf("user %d", i), "Chrome", now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				tokens = append(tokens, token)
			} else if !errors.Is(err, ErrBrowserLinkGone) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(tokens) != 1 {
		t.Fatalf("one code linked %d browsers", len(tokens))
	}
	p, err := browserLinkDB()
	if err != nil {
		t.Fatal(err)
	}
	clear := 0
	if err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM browser_links WHERE token_hash = $1 OR length(token_hash) <> 64`, tokens[0]).Scan(&clear); err != nil || clear != 0 {
		t.Errorf("tokens that are no hashes: %d %v", clear, err)
	}

	l, ok, err := UseBrowserLink(tokens[0], now.Add(6*24*time.Hour))
	if err != nil || !ok || l.Hunt != hunt || l.LinkedBy != "ann" {
		t.Fatalf("link: %+v %v %v", l, ok, err)
	}
	if _, ok, _ := UseBrowserLink(tokens[0], now.Add(12*24*time.Hour)); !ok {
		t.Error("a link in use ended")
	}
	if _, ok, _ := UseBrowserLink(tokens[0], now.Add(19*24*time.Hour)); ok {
		t.Error("a link works after seven days without use")
	}
	if list, err := BrowserLinksOf(BrowserHunt{Task: 7, Created: 1}, now); err != nil || len(list) != 0 {
		t.Errorf("another hunt with the number has %+v %v", list, err)
	}

	site := BrowserLinkSite{Host: "app.example.com", Sealed: "sealed", Cookies: 2, UpdatedAt: now}
	if err := SaveBrowserLinkSite(l.ID, site); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false} {
		if first, err := TakeBrowserLinkHint(l.ID, site.Host); err != nil || first != want {
			t.Errorf("hint %d: %v %v", i, first, err)
		}
	}
	site.Cookies = 3
	if err := SaveBrowserLinkSite(l.ID, site); err != nil {
		t.Fatal(err)
	}
	if first, _ := TakeBrowserLinkHint(l.ID, site.Host); first {
		t.Error("a refresh asks for another hint")
	}
	if list, err := BrowserLinksOf(hunt, now); err != nil || len(list) != 1 || len(list[0].Sites) != 1 || list[0].Sites[0] != site {
		t.Errorf("links: %+v %v", list, err)
	}
	if err := DropBrowserLink(l.ID); err != nil {
		t.Fatal(err)
	}
	left := 0
	if err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM browser_link_sites`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sites are left: %v", left, err)
	}
	if err := SaveBrowserLinkSite(l.ID, site); !errors.Is(err, ErrBrowserLinkGone) {
		t.Errorf("a sign-in for a link that has ended: %v", err)
	}
}
