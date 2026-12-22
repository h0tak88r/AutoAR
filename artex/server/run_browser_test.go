package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// What the agent opened is told each time, what a page asked for once, and what
// the browser asks for itself not at all.
func TestRunBrowserRefusalNote(t *testing.T) {
	told := map[string]bool{}
	rs := []scopeguard.Refusal{{Host: "third.test", Reason: "no"}, {Host: "tracker.test", Background: true}, {Host: "update.googleapis.com", Background: true}}
	first, second := browserRefusals(rs, told), browserRefusals(rs, told)
	if !strings.Contains(first, "third.test") || !strings.Contains(first, "tracker.test") || strings.Contains(first, "googleapis") {
		t.Errorf("first note %q", first)
	}
	if !strings.Contains(second, "third.test") || strings.Contains(second, "tracker.test") {
		t.Errorf("second note %q", second)
	}
}

func TestRunBrowserStartsNothingAfterItsRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newRunBrowser(ctx, &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, "", "")
	cancel()
	res, err := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "this run is over") {
		t.Errorf("a call after the run: %q, %v", res.Flatten(), err)
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

func TestRunBrowserFailedStartGivesItsPlaceBack(t *testing.T) {
	b := newRunBrowser(context.Background(), &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{}, "", "")
	defer b.Close()
	start := time.Now()
	res, _ := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if !res.IsError || time.Since(start) > 30*time.Second {
		t.Errorf("%q after %s", res.Flatten(), time.Since(start))
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

// The refusals of a hunt's browsers are kept for all of them. A new browser reports
// what happens from now on, not what others were refused hours ago.
func TestRunBrowserReportsNoOldRefusals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := time.Now()
	if b := newRunBrowser(ctx, &db.MCPServer{Name: "browser"}, ExecPrivilege{}, "", ""); b.noted.Before(before) {
		t.Errorf("the first answer lists every refusal since %v", b.noted)
	}
}
