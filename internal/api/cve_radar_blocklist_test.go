package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func resetPoCBlocklistCache(t *testing.T) {
	t.Helper()
	pocBlockMu.Lock()
	pocBlockCache, pocBlockLoaded = nil, time.Time{}
	pocBlockMu.Unlock()
	t.Cleanup(func() {
		pocBlockMu.Lock()
		pocBlockCache, pocBlockLoaded = nil, time.Time{}
		pocBlockMu.Unlock()
	})
}

func TestParsePoCBlockInput(t *testing.T) {
	ok := []struct{ in, kind, value, wantKind string }{
		{"https://x.com/FakePoCGuy/status/1867", "", "fakepocguy", "author"},
		{"https://twitter.com/fakepocguy", "", "fakepocguy", "author"},
		{"@FakePoCGuy", "", "fakepocguy", "author"},
		{"https://github.com/lure-dev/CVE-2026-1234-PoC", "", "lure-dev", "author"},
		{"github.com/lure-dev", "", "lure-dev", "author"},
		{"lure-dev", "", "lure-dev", "author"},
		{"https://www.Exploit-Shop.io/buy/cve-2026-1", "", "exploit-shop.io", "domain"},
		{"exploit-shop.io", "domain", "exploit-shop.io", "domain"},
	}
	for _, c := range ok {
		e, err := parsePoCBlockInput(c.in, c.kind)
		if err != nil || e.Value != c.value || e.Kind != c.wantKind {
			t.Errorf("parse(%q,%q) = %+v, %v; want %s/%s", c.in, c.kind, e, err, c.wantKind, c.value)
		}
	}
	bad := []string{"", "https://github.com/", "https://x.com", "projectdiscovery", "https://github.com/rapid7/metasploit-framework",
		"sploitus.com", "https://sploitus.com/exploit?id=1", "news.ycombinator.com", "bad name!", "evil.medium.com"}
	for _, in := range bad {
		if e, err := parsePoCBlockInput(in, ""); err == nil {
			t.Errorf("parse(%q) accepted as %+v", in, e)
		}
	}
}

func TestPoCBlocklistFiltersPoCs(t *testing.T) {
	withTestSQLite(t)
	resetPoCBlocklistCache(t)
	now := time.Now()
	repo := func(owner string) cveRadarGHRepo {
		r := cveRadarGHRepo{FullName: owner + "/CVE-2026-1111", HTMLURL: "https://github.com/" + owner + "/CVE-2026-1111", Stars: 50, CreatedAt: now.Add(-72 * time.Hour)}
		r.Owner.Login = owner
		return r
	}
	if ok, _ := cveRadarPoCRepoVerdict(repo("Lure-Dev"), now); !ok {
		t.Fatal("repo should pass before blocking")
	}
	for _, in := range []string{"https://github.com/lure-dev", "@fakepocguy", "exploit-shop.io"} {
		if _, added, err := pocBlocklistAdd(in, "", "test", "tester"); err != nil || !added {
			t.Fatalf("add %s: %v %v", in, added, err)
		}
	}
	if _, added, _ := pocBlocklistAdd("LURE-DEV", "", "", "tester"); added {
		t.Error("duplicate add reported as new")
	}
	// GitHub verdict (per-CVE search + firehose).
	if ok, _ := cveRadarPoCRepoVerdict(repo("Lure-Dev"), now); ok {
		t.Error("blocked owner's repo still counts as a PoC")
	}
	if ok, _ := cveRadarPoCRepoVerdict(repo("honest-researcher"), now); !ok {
		t.Error("unblocked owner rejected")
	}
	display, _, _ := cveRadarPoCFromRepos([]cveRadarGHRepo{repo("lure-dev"), repo("honest-researcher")}, now)
	if len(display) != 1 || !strings.Contains(display[0], "honest-researcher") {
		t.Errorf("PoC picks = %v", display)
	}
	// Feed links.
	for link, want := range map[string]bool{
		"https://x.com/FakePoCGuy/status/1":            true,
		"<https://twitter.com/fakepocguy>":             true,
		"https://shop.exploit-shop.io/item":            true,
		"https://raw.githubusercontent.com/lure-dev/x": true,
		"https://x.com/realresearcher/status/2":        false,
		"https://github.com/honest-researcher/poc":     false,
		"https://notexploit-shop.io/":                  false,
	} {
		if _, got := pocBlockedLink(link); got != want {
			t.Errorf("blocked(%s) = %v, want %v", link, got, want)
		}
	}
	hits := pocFilterFeedHits(map[string]string{
		"CVE-2026-0001": "Hacker News: <https://x.com/fakepocguy/status/9>",
		"CVE-2026-0002": "Sploitus: <https://sploitus.com/exploit?id=1>",
	})
	if _, ok := hits["CVE-2026-0001"]; ok || hits["CVE-2026-0002"] == "" {
		t.Errorf("filtered hits = %v", hits)
	}
	// Remove.
	if removed, _ := pocBlocklistRemove("lure-dev", "", "tester"); !removed {
		t.Fatal("remove failed")
	}
	if ok, _ := cveRadarPoCRepoVerdict(repo("lure-dev"), now); !ok {
		t.Error("unblocked owner still rejected")
	}
}

func TestPoCBlocklistMCPRoles(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	resetPoCBlocklistCache(t)
	_, memberTok := mcpMemberIssue(t, "blocklist-member")
	call := func(tok string, args map[string]any) (string, bool) {
		_, out := mcpCall(t, r, tok, "tools/call", map[string]any{"name": "poc_blocklist", "arguments": args}, 1)
		return mcpRPCText(t, out)
	}
	if text, isErr := call(memberTok, map[string]any{"action": "add", "value": "https://x.com/AdSpammer/status/5", "reason": "sells exploits"}); isErr || !strings.Contains(text, "adspammer") {
		t.Fatalf("member add: %v %s", isErr, text)
	}
	if text, isErr := call(memberTok, map[string]any{"action": "list"}); isErr || !strings.Contains(text, "adspammer") || !strings.Contains(text, "mcp-member:blocklist-member") {
		t.Fatalf("member list: %v %s", isErr, text)
	}
	if text, isErr := call(memberTok, map[string]any{"action": "remove", "value": "adspammer"}); !isErr {
		t.Fatalf("member remove allowed: %s", text)
	}
	if text, isErr := call(adminTok, map[string]any{"action": "add", "value": "projectdiscovery"}); !isErr {
		t.Fatalf("trusted owner blocked: %s", text)
	}
	if text, isErr := call(adminTok, map[string]any{"action": "remove", "value": "adspammer"}); isErr {
		t.Fatalf("admin remove: %s", text)
	}
	if len(loadPoCBlocklist()) != 0 {
		t.Error("entry not removed")
	}
}

func TestPoCBlocklistHTTP(t *testing.T) {
	withTestSQLite(t)
	resetPoCBlocklistCache(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_sub", "admin"); c.Set("auth_role", "admin") })
	r.GET("/b", apiPoCBlocklistList)
	r.POST("/b", apiPoCBlocklistAdd)
	r.DELETE("/b", apiPoCBlocklistRemove)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
		return w
	}
	if w := do("POST", "/b", `{"value":"https://github.com/lure-dev/repo","reason":"<img src=x onerror=alert(1)>"}`); w.Code != 200 {
		t.Fatalf("add: %d %s", w.Code, w.Body.String())
	}
	if w := do("POST", "/b", `{"value":"sploitus.com"}`); w.Code != http.StatusBadRequest {
		t.Errorf("protected domain: %d", w.Code)
	}
	var out struct{ Entries []pocBlockEntry }
	_ = json.Unmarshal(do("GET", "/b", "").Body.Bytes(), &out)
	if len(out.Entries) != 1 || out.Entries[0].Value != "lure-dev" {
		t.Fatalf("list = %+v", out.Entries)
	}
	if w := do("DELETE", "/b?value=lure-dev&kind=author", ""); w.Code != 200 {
		t.Errorf("delete: %d", w.Code)
	}
	if w := do("DELETE", "/b?value=lure-dev", ""); w.Code != http.StatusNotFound {
		t.Errorf("second delete: %d", w.Code)
	}
}
