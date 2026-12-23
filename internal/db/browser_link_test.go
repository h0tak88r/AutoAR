package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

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
