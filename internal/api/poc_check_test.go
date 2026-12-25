package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

func pocLinksOf(t *testing.T, cve string) (*db.CVERecord, []db.CVEPoCLink) {
	t.Helper()
	rec, err := db.GetCVE(cve)
	if err != nil {
		t.Fatal(err)
	}
	var links []db.CVEPoCLink
	if err := json.Unmarshal([]byte(rec.PoCLinks), &links); err != nil {
		t.Fatal(err)
	}
	return rec, links
}

// stubGitHubRepo serves one repo's listing, README and files to the reader.
func stubGitHubRepo(t *testing.T, files map[string]string, listErr error) {
	t.Helper()
	oldGet, oldRaw := pocdayGitHubGet, pocdayRawGet
	t.Cleanup(func() { pocdayGitHubGet, pocdayRawGet = oldGet, oldRaw })
	pocdayGitHubGet = func(u string) ([]byte, error) {
		if listErr != nil {
			return nil, listErr
		}
		if !strings.Contains(u, "/git/trees/") {
			return []byte(`{"default_branch":"main"}`), nil
		}
		type node struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int    `json:"size"`
		}
		var tree []node
		for p, body := range files {
			tree = append(tree, node{p, "blob", len(body)})
		}
		b, _ := json.Marshal(map[string]any{"tree": tree})
		return b, nil
	}
	pocdayRawGet = func(u string) ([]byte, error) {
		for p, body := range files {
			if strings.HasSuffix(u, "/"+p) {
				return []byte(body), nil
			}
		}
		return nil, errors.New("not served")
	}
}

// What needs no AI: a repo that is gone, has no commit, or holds a README
// without a single request. A README with the request is material for the AI,
// and a rate limit is no verdict.
func TestPoCCheckReadsARepoByRule(t *testing.T) {
	const link = "https://github.com/acme-research/poc"
	for _, tc := range []struct {
		name  string
		files map[string]string
		err   error
		kind  string
	}{
		{"deleted", nil, errors.New("https://api.github.com/repos/acme-research/poc/git -> 404"), "gone"},
		{"taken down", nil, errors.New("https://api.github.com/repos/acme-research/poc -> 451"), "gone"},
		{"no commit", nil, errors.New("https://api.github.com/repos/acme-research/poc -> 409"), "empty"},
		{"README only", map[string]string{"README.md": "# CVE-2026-4242\nCritical RCE in Acme. PoC coming soon."}, nil, "empty"},
		{"README with a command", map[string]string{"README.md": "# CVE-2026-4242\n\ncurl -d 'x=1' https://target.example/api/run"}, nil, ""},
		{"README with a raw request", map[string]string{"README.md": "# CVE-2026-4242\n\nPOST /api/run HTTP/1.1\nHost: target.example"}, nil, ""},
		{"README and pictures", map[string]string{"README.md": "# CVE-2026-4242\nWorks!", "shots/proof.png": "x", "LICENSE": "MIT"}, nil, "empty"},
		{"code the reader cannot show", map[string]string{"README.md": "# CVE-2026-4242", "Exploit.cs": "class X {}"}, nil, ""},
		{"code", map[string]string{"README.md": "# CVE-2026-4242", "exploit.py": "import requests\nrequests.post(u + '/api/run')"}, nil, ""},
	} {
		stubGitHubRepo(t, tc.files, tc.err)
		read, err := pocCheckReadLink("CVE-2026-4242", link)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if read.Kind != tc.kind || (tc.kind == "") != (read.Source != nil) {
			t.Errorf("%s: kind %q source %v, want kind %q", tc.name, read.Kind, read.Source != nil, tc.kind)
		}
	}
	// A commit in a repo that was deleted since.
	stubGitHubRepo(t, nil, errors.New("https://api.github.com/x -> 404"))
	if read, err := pocCheckReadLink("CVE-2026-4242", link+"/commit/0123456789abcdef0123456789abcdef01234567"); err != nil || read.Kind != "gone" {
		t.Errorf("commit of a deleted repo: %+v %v", read, err)
	}
	stubGitHubRepo(t, nil, errCVERadarRateLimited)
	if read, err := pocCheckReadLink("CVE-2026-4242", link); err == nil || read.Kind != "" {
		t.Errorf("a rate limit gave a verdict: %+v %v", read, err)
	}
}

// Every turned-down kind leaves the CVE unconfirmed with its link kept, and the
// same link is not offered again; a real PoC confirms it later. A version-only
// one confirms it with its label.
func TestPoCVerdictsDecideWhatConfirmsACVE(t *testing.T) {
	withTestDB(t)
	pocRejectedForget()
	now := time.Now()
	for i, kind := range []string{"fake", "empty", "gone", "advert", "reference"} {
		id := "CVE-2026-800" + string(rune('0'+i))
		link := "https://github.com/acme-research/" + kind
		if err := db.UpsertCVE(db.CVERecord{CVEID: id, CVSSScore: 9.8, FirstSeenAt: 1, LastSeenAt: 1}); err != nil {
			t.Fatal(err)
		}
		item := cveRadarItem{ID: id, CVSS: 9.8, Tags: cveRadarTags{Surface: "web", PoC: kind, Note: "why"},
			PoCs: []cveRadarPoC{{Source: "github", Link: link, Tags: cveRadarTags{Surface: "web", PoC: kind, Note: "why"}}}}
		ok, no := cveRadarAcceptPoCs([]cveRadarItem{item}, now)
		if len(ok) != 0 || len(no) != 1 {
			t.Fatalf("%s was accepted: %v %v", kind, ok, no)
		}
		rec, links := pocLinksOf(t, id)
		if rec.PoCPublished || len(links) != 1 || links[0].Kind != kind || links[0].Note != "why" || links[0].CheckedAt == 0 {
			t.Fatalf("%s: %+v %+v", kind, rec, links)
		}
		if !pocLinkRejected(id, link+"/") || !pocLinkRejected(strings.ToLower(id), strings.ToUpper(link[:8])+link[8:]+".git") {
			t.Errorf("%s: the link would be offered again", kind)
		}
		if pocLinkRejected(id, "https://github.com/acme-research/other") {
			t.Errorf("%s: another repo is refused too", kind)
		}
		cveRadarFilterProofs(rec)
		if rec.PoCLinks != "[]" || !strings.HasPrefix(rec.PoCRejected, pocRejectedWhy[kind]) {
			t.Errorf("%s on the page: links %s, reason %q", kind, rec.PoCLinks, rec.PoCRejected)
		}
	}

	// An empty repo may be read again a day later.
	if err := pocSaveVerdict("CVE-2026-8001", "github", "https://github.com/acme-research/empty", cveRadarTags{PoC: "empty"}, now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if pocLinkRejected("CVE-2026-8001", "https://github.com/acme-research/empty") {
		t.Error("an empty repo is refused for good")
	}

	good := cveRadarItem{ID: "CVE-2026-8000", CVSS: 9.8, Tags: cveRadarTags{Surface: "web", PoC: "version-only"},
		PoCs: []cveRadarPoC{{Source: "github", Link: "https://github.com/acme-research/check", Tags: cveRadarTags{PoC: "version-only", Note: "Compares the banner."}}}}
	if ok, no := cveRadarAcceptPoCs([]cveRadarItem{good}, now); len(ok) != 1 || len(no) != 0 {
		t.Fatalf("a version-only PoC was refused: %v %v", ok, no)
	}
	rec, links := pocLinksOf(t, "CVE-2026-8000")
	if !rec.PoCPublished || rec.PoCKind != "version-only" || len(links) != 2 {
		t.Fatalf("version-only: %+v %+v", rec, links)
	}
	rows, _, err := db.ListCVEs(db.CVEFilter{PoCKind: "version-only"})
	if err != nil || len(rows) != 1 || rows[0].CVEID != "CVE-2026-8000" {
		t.Fatalf("version-only filter: %v %v", rows, err)
	}
	// A real exploit outranks it.
	if err := pocSaveVerdict("CVE-2026-8000", "github", "https://github.com/acme-research/rce", cveRadarTags{PoC: "exploit"}, now); err != nil {
		t.Fatal(err)
	}
	if rec, _ = pocLinksOf(t, "CVE-2026-8000"); rec.PoCKind != "exploit" {
		t.Fatalf("best kind: %q", rec.PoCKind)
	}
}

// The background check goes through the CVEs already listed: it judges the
// links without a verdict, notices repos that were taken down, leaves removed
// CVEs alone, and stops asking a provider that fails.
func TestPoCCheckGoesThroughListedCVEs(t *testing.T) {
	s := stubReview(t)
	if err := db.SetSetting("GITHUB_TOKEN", "test-only"); err != nil {
		t.Fatal(err)
	}
	oldUp, oldAfter, oldNext := pocCheckUp, pocCheckAIAfter, pocCheckNext
	t.Cleanup(func() { pocCheckUp, pocCheckAIAfter, pocCheckNext = oldUp, oldAfter, oldNext })
	pocCheckAIAfter, pocCheckNext = time.Time{}, map[string]time.Time{}
	pocCheckUp = func(_, repo string) (string, error) {
		if repo == "old" {
			return "gone", nil
		}
		return "", nil
	}
	now := time.Now()
	for i, id := range []string{"CVE-2026-8101", "CVE-2026-8102", "CVE-2026-8103", "CVE-2026-8104"} {
		if err := db.MarkCVEPoC(id, 9.8, "github", "https://github.com/acme-research/r"+id, now.Unix()-int64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.MarkCVEPoC("CVE-2026-8105", 9.8, "github", "https://github.com/acme-research/old", 5); err != nil {
		t.Fatal(err)
	}
	if err := pocSaveVerdict("CVE-2026-8105", "github", "https://github.com/acme-research/old", cveRadarTags{PoC: "exploit"}, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RemoveCVEs([]string{"CVE-2026-8104"}, "", "tester"); err != nil {
		t.Fatal(err)
	}
	s.reply = func(_ int, _, user string, _ brain.Options) (string, error) {
		switch {
		case strings.Contains(user, "CVE-2026-8101"):
			return `{"surface":"web","poc":"fake","note":"Talks to its own mock server."}`, nil
		case strings.Contains(user, "CVE-2026-8102"):
			return `{"surface":"web","poc":"version-only","note":"Compares versions."}`, nil
		}
		return "", errors.New("provider down")
	}
	pocCheckTick(now)
	if s.calls != 3 {
		t.Fatalf("AI calls = %d, want 3 (the removed CVE is not checked)", s.calls)
	}
	want := map[string][2]any{"CVE-2026-8101": {false, ""}, "CVE-2026-8102": {true, "version-only"}, "CVE-2026-8103": {true, ""}, "CVE-2026-8105": {false, ""}}
	for id, w := range want {
		rec, links := pocLinksOf(t, id)
		if rec.PoCPublished != w[0] || rec.PoCKind != w[1] || len(links) != 1 {
			t.Errorf("%s: confirmed=%v kind=%q links=%+v, want %v", id, rec.PoCPublished, rec.PoCKind, links, w)
		}
	}
	if _, links := pocLinksOf(t, "CVE-2026-8105"); links[0].Kind != "gone" {
		t.Errorf("a taken-down repo: %+v", links)
	}
	pocCheckTick(now.Add(time.Minute))
	if s.calls != 3 {
		t.Fatalf("the failing provider was asked again within the pause (%d calls)", s.calls)
	}
	s.reply = func(int, string, string, brain.Options) (string, error) {
		return `{"surface":"web","poc":"exploit","note":"Real."}`, nil
	}
	pocCheckTick(now.Add(time.Hour))
	if rec, _ := pocLinksOf(t, "CVE-2026-8103"); rec.PoCKind != "exploit" {
		t.Fatalf("the link was not checked after the pause: %+v", rec)
	}
}

// A CVE whose best PoC is good is accepted, and the turned-down one is not in
// the alert; past the AI budget the rules still apply.
func TestCVERadarReviewTurnsDownFakes(t *testing.T) {
	s := stubReview(t)
	read := map[string]pocRead{
		"https://github.com/a/fake": {Kind: "gone", Note: "The repo no longer exists on GitHub."},
		"https://github.com/a/good": {Source: &pocdaySource{URL: "https://github.com/a/good", Kind: "repo", Text: "exploit"}},
	}
	pocCheckRead = func(_, link string) (pocRead, error) { return read[link], nil }
	s.reply = func(int, string, string, brain.Options) (string, error) {
		return `{"surface":"web","poc":"exploit","note":"Real."}`, nil
	}
	it := cveRadarItem{ID: "CVE-2026-8201", CVSS: 9.8}
	it.setRepoPoCs([]string{"a/fake ★1", "a/good ★2"}, []string{"https://github.com/a/fake", "https://github.com/a/good"})
	items := []cveRadarItem{it}
	cveRadarReview(items)
	if items[0].Tags.PoC != "exploit" || items[0].Proof != "a/good ★2" {
		t.Fatalf("tags %+v proof %q", items[0].Tags, items[0].Proof)
	}
	var many []cveRadarItem
	for i := 0; i < cveRadarReviewMaxPerCycle+3; i++ {
		x := cveRadarItem{ID: "CVE-2026-82" + string(rune('a'+i)), CVSS: 9.8}
		link := "https://github.com/a/good"
		if i > cveRadarReviewMaxPerCycle {
			link = "https://github.com/a/fake"
		}
		x.setRepoPoCs([]string{"x"}, []string{link})
		many = append(many, x)
	}
	cveRadarReview(many)
	if got := many[len(many)-1].Tags.PoC; got != "gone" {
		t.Fatalf("past the AI budget a deleted repo is %q", got)
	}
}

// Removing CVEs over the API and MCP is final: the start-up check, a new PoC
// and a deleted row do not bring them back. Restore does.
func TestRemovedCVEsStayRemoved(t *testing.T) {
	withTestDB(t)
	r := flagRouter()
	r.POST("/api/cves/remove", apiRemoveCVEs)
	r.POST("/api/cves/restore", apiRestoreCVEs)
	for _, id := range []string{"CVE-2026-8301", "CVE-2026-8302", "CVE-2026-8303", "CVE-2026-8304"} {
		trackCVE(t, id, "Network", 9.8)
	}
	for _, bad := range []string{`{}`, `{"cves":[]}`, `{"cves":["CVE-2026-8301","x' OR 1=1"]}`} {
		if w, _ := doJSON(r, http.MethodPost, "/api/cves/remove", bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	w, out := doJSON(r, http.MethodPost, "/api/cves/remove", `{"cves":["cve-2026-8301","CVE-2026-8301","CVE-2026-8302"],"reason":"fake"}`)
	if w.Code != http.StatusOK || out["removed"] != float64(2) {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}
	if res := mcpCallTool("cves", map[string]any{"action": "remove", "cves": []any{"CVE-2026-8303"}}); !strings.Contains(mcpJSON(res), "1 CVE(s) removed") {
		t.Fatalf("mcp remove: %v", res)
	}
	if res := mcpCallTool("cves", map[string]any{"action": "remove"}); res["isError"] != true {
		t.Fatalf("mcp remove without ids: %v", res)
	}

	// One is deleted straight from the database, one was before this version.
	if err := db.SetSetting(cveRadarPoCLogKey, `[{"cve":"CVE-2026-8304"},{"cve":"CVE-2026-8305"}]`); err != nil {
		t.Fatal(err)
	}
	if _, err := dbtest.SQL(t).Exec(`DELETE FROM cves WHERE cve_id = 'CVE-2026-8304'`); err != nil {
		t.Fatal(err)
	}
	CVERadarBackfill()
	set := flaggedCVESet()
	for _, id := range []string{"CVE-2026-8301", "CVE-2026-8302", "CVE-2026-8303", "CVE-2026-8304", "CVE-2026-8305"} {
		if !set[id] {
			t.Errorf("%s is not removed: %v", id, set)
		}
	}
	// Whatever writes a removed CVE later, it stays off the list.
	if err := db.MarkCVEPoC("CVE-2026-8304", 9.8, "github", "https://github.com/acme-research/new", 9); err != nil {
		t.Fatal(err)
	}
	if ids, _ := listedCVEs(t, r, ""); len(ids) != 0 {
		t.Fatalf("still listed: %v", ids)
	}
	if ids, _ := listedCVEs(t, r, "?flagged=only"); len(ids) != 4 {
		t.Fatalf("the Removed filter lists %v", ids)
	}

	if w, out := doJSON(r, http.MethodPost, "/api/cves/restore", `{"cves":["CVE-2026-8301","CVE-2026-8302"]}`); w.Code != http.StatusOK || out["restored"] != float64(2) {
		t.Fatalf("restore: %d %s", w.Code, w.Body.String())
	}
	if ids, _ := listedCVEs(t, r, ""); len(ids) != 2 {
		t.Fatalf("after restore: %v", ids)
	}
}
