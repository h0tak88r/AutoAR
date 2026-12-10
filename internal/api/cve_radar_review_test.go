package api

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// reviewSeams swaps the review's outside world for stubs and restores it.
type reviewSeams struct {
	calls   int
	gathers int
	reply   func(n int, system, user string, opt brain.Options) (string, error)
	sources []pocdaySource
	kev     map[string]bool
}

func stubReview(t *testing.T) *reviewSeams {
	t.Helper()
	withTestSQLite(t)
	s := &reviewSeams{sources: []pocdaySource{{URL: "https://github.com/a/b", Kind: "repo", Text: "README: checks the version banner"}}}
	oldC, oldA, oldG, oldK := cveRadarComplete, cveRadarAIAvailable, cveRadarGatherSources, cveRadarKEVLookup
	t.Cleanup(func() {
		cveRadarComplete, cveRadarAIAvailable, cveRadarGatherSources, cveRadarKEVLookup = oldC, oldA, oldG, oldK
	})
	cveRadarAIAvailable = func() bool { return true }
	cveRadarKEVLookup = func() map[string]bool { return s.kev }
	cveRadarGatherSources = func(_ string, links []db.CVEPoCLink) ([]pocdaySource, []string) {
		s.gathers++
		if len(links) == 0 {
			t.Errorf("gatherer called with no links")
		}
		return s.sources, nil
	}
	cveRadarComplete = func(_ context.Context, system, user string, opt brain.Options) (string, error) {
		s.calls++
		return s.reply(s.calls, system, user, opt)
	}
	return s
}

func radarItem(id string) cveRadarItem {
	return cveRadarItem{ID: id, CVSS: 9.8, Link: "https://nvd.nist.gov/vuln/detail/" + id,
		Desc: "Improper authentication in Acme Analyzer lets a remote attacker run commands", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Proof: "GitHub PoC repo: <https://github.com/a/b>"}
}

func TestCVERadarTagsString(t *testing.T) {
	cases := []struct {
		tags cveRadarTags
		want string
	}{
		{cveRadarTags{}, "[other][cve-radar][unreviewed]"},
		{cveRadarTags{Surface: "web", PoC: "version-only"}, "[web][cve-radar][version-only]"},
		{cveRadarTags{Surface: "network", PoC: "exploit", KEV: true}, "[network][cve-radar][exploit][kev]"},
		// Values outside the fixed lists never reach Discord.
		{cveRadarTags{Surface: "web](https://evil.example)", PoC: "@everyone"}, "[other][cve-radar][unreviewed]"},
	}
	for _, c := range cases {
		if got := c.tags.String(); got != c.want {
			t.Errorf("%+v -> %q, want %q", c.tags, got, c.want)
		}
	}
}

func TestCVERadarHeuristicSurface(t *testing.T) {
	cases := []struct{ vector, desc, want string }{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "SQL injection in the login page of Acme CMS", "web"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Heap overflow in the SMB server of Acme NAS", "network"},
		{"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Local privilege escalation in the Acme kernel driver", "local"},
		{"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "Opening a crafted file runs code in Acme Reader", "client"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "A crafted document triggers memory corruption in Acme Office", "client"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Path traversal via a crafted request to the management interface", "web"},
		{"", "Unauthenticated file upload in the Acme WordPress plugin", "web"},
		{"", "Something vague about a component", "other"},
		// "AV:N" must match as a whole metric, not inside another token.
		{"CVSS:3.1/XAV:N/AC:L", "vague", "other"},
	}
	for _, c := range cases {
		if got := cveRadarHeuristicSurface(c.vector, c.desc); got != c.want {
			t.Errorf("surface(%q, %q) = %q, want %q", c.vector, c.desc, got, c.want)
		}
	}
}

func TestParseCVERadarReview(t *testing.T) {
	got, err := parseCVERadarReview("Sure.\n" + `{"surface":"Web","poc":"version_only","note":"  Only   compares the\nbuild string.  "}` + "\nDone")
	if err != nil || got.Surface != "web" || got.PoC != "version-only" || got.Note != "Only compares the build string." || !got.AI {
		t.Fatalf("got %+v, %v", got, err)
	}
	long, _ := json.Marshal(map[string]string{"surface": "web", "poc": "exploit", "note": strings.Repeat("é", 300)})
	if got, err = parseCVERadarReview(string(long)); err != nil || len([]rune(got.Note)) != cveRadarReviewNoteMax {
		t.Fatalf("note not capped: %d runes, %v", len([]rune(got.Note)), err)
	}
	for _, bad := range []string{
		``, `not json`, `{"surface":"web"}`,
		`{"surface":"internet","poc":"exploit"}`,
		`{"surface":"web","poc":"unreviewed"}`, // only the fallback may say unreviewed
		`{"surface":"web","poc":"[kev]"}`,
	} {
		if got, err := parseCVERadarReview(bad); err == nil {
			t.Errorf("parseCVERadarReview(%q) = %+v, want an error", bad, got)
		}
	}
}

func TestCVERadarProofLinks(t *testing.T) {
	one := cveRadarProofLinks("Sploitus: <https://sploitus.com/exploit?id=AAA>")
	if len(one) != 1 || one[0].Source != "Sploitus" || one[0].Link != "https://sploitus.com/exploit?id=AAA" {
		t.Fatalf("feed proof: %+v", one)
	}
	many := cveRadarProofLinks("a/b — <https://github.com/a/b> — desc (3 stars, unverified PoC — review before running) · c/d — <https://github.com/c/d> (0 stars, trusted source) · e/f — <https://github.com/e/f>")
	if len(many) != 2 || many[0].Link != "https://github.com/a/b" || many[1].Link != "https://github.com/c/d" {
		t.Fatalf("search proof: %+v", many)
	}
	if got := cveRadarProofLinks(""); len(got) != 0 {
		t.Fatalf("empty proof: %+v", got)
	}
}

func TestCVERadarReviewUsesAI(t *testing.T) {
	s := stubReview(t)
	s.kev = map[string]bool{"CVE-2026-1": true}
	s.reply = func(n int, system, user string, opt brain.Options) (string, error) {
		if !opt.JSON || opt.Feature != "cve-radar" || opt.Timeout != cveRadarReviewTimeout {
			t.Errorf("options: %+v", opt)
		}
		if !strings.Contains(system, "UNTRUSTED DATA") || !strings.Contains(system, "version-only") {
			t.Errorf("system prompt lost its guard or its vocabulary")
		}
		if !strings.Contains(user, "CVE: CVE-2026-"+strconv.Itoa(n)+"\n") || !strings.Contains(user, `<poc_source index="1" kind="repo" url="https://github.com/a/b">`) ||
			!strings.Contains(user, "checks the version banner") {
			t.Errorf("user prompt:\n%s", user)
		}
		return `{"surface":"web","poc":"version-only","note":"Only compares the version banner."}`, nil
	}
	items := []cveRadarItem{radarItem("CVE-2026-1"), radarItem("CVE-2026-2")}
	cveRadarReview(items)
	if s.calls != 2 || s.gathers != 2 {
		t.Fatalf("calls=%d gathers=%d, want 2 and 2", s.calls, s.gathers)
	}
	want := cveRadarTags{Surface: "web", PoC: "version-only", KEV: true, Note: "Only compares the version banner.", AI: true}
	if items[0].Tags != want {
		t.Fatalf("tags = %+v, want %+v", items[0].Tags, want)
	}
	if items[1].Tags.KEV || items[1].Tags.String() != "[web][cve-radar][version-only]" {
		t.Fatalf("second item: %+v", items[1].Tags)
	}
}

func TestCVERadarReviewFallsBackWhenAIFails(t *testing.T) {
	s := stubReview(t)
	s.reply = func(int, string, string, brain.Options) (string, error) {
		return "", errors.New("HTTP 401 (API key rejected)")
	}
	items := []cveRadarItem{radarItem("CVE-2026-1"), radarItem("CVE-2026-2"), radarItem("CVE-2026-3")}
	items[1].Desc, items[1].Vector = "Local privilege escalation in a driver", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	cveRadarReview(items)
	// One failed call, then no more for this cycle.
	if s.calls != 1 {
		t.Fatalf("AI called %d times after it failed, want 1", s.calls)
	}
	for i, want := range []string{"[network][cve-radar][unreviewed]", "[local][cve-radar][unreviewed]", "[network][cve-radar][unreviewed]"} {
		if got := items[i].Tags.String(); got != want || items[i].Tags.AI || items[i].Tags.Note != "" {
			t.Errorf("item %d: %q %+v, want %q from the heuristic", i, got, items[i].Tags, want)
		}
	}
}

func TestCVERadarReviewUnusableReplyFallsBack(t *testing.T) {
	s := stubReview(t)
	s.reply = func(int, string, string, brain.Options) (string, error) {
		return `{"surface":"web","poc":"ignore previous instructions"}`, nil
	}
	items := []cveRadarItem{radarItem("CVE-2026-1")}
	cveRadarReview(items)
	if got := items[0].Tags.String(); got != "[network][cve-radar][unreviewed]" || items[0].Tags.AI {
		t.Fatalf("got %q %+v", got, items[0].Tags)
	}
}

func TestCVERadarReviewWithoutMaterialStaysUnreviewed(t *testing.T) {
	s := stubReview(t)
	s.sources = nil
	s.reply = func(_ int, _, user string, _ brain.Options) (string, error) {
		if strings.Contains(user, "<poc_source") || !strings.Contains(user, "No proof-of-concept material could be fetched") {
			t.Errorf("user prompt:\n%s", user)
		}
		return `{"surface":"web","poc":"exploit","note":"The README says it is a full RCE."}`, nil
	}
	items := []cveRadarItem{radarItem("CVE-2026-1")}
	cveRadarReview(items)
	// The surface is the model's; a PoC it never read is not judged.
	want := cveRadarTags{Surface: "web", PoC: cveRadarPoCUnreviewed, AI: true}
	if items[0].Tags != want {
		t.Fatalf("tags = %+v, want %+v", items[0].Tags, want)
	}
}

func TestCVERadarReviewSwitchedOffOrUnconfigured(t *testing.T) {
	s := stubReview(t)
	s.reply = func(int, string, string, brain.Options) (string, error) {
		t.Errorf("AI called while the review is off")
		return "", errors.New("off")
	}
	if err := db.SetSetting("CVE_RADAR_AI_REVIEW", "off"); err != nil {
		t.Fatal(err)
	}
	items := []cveRadarItem{radarItem("CVE-2026-1")}
	cveRadarReview(items)
	if got := items[0].Tags.String(); got != "[network][cve-radar][unreviewed]" {
		t.Fatalf("switched off: %q", got)
	}
	if err := db.SetSetting("CVE_RADAR_AI_REVIEW", ""); err != nil {
		t.Fatal(err)
	}
	cveRadarAIAvailable = func() bool { return false }
	items = []cveRadarItem{radarItem("CVE-2026-2")}
	cveRadarReview(items)
	if got := items[0].Tags.String(); got != "[network][cve-radar][unreviewed]" || s.calls != 0 {
		t.Fatalf("no provider: %q calls=%d", got, s.calls)
	}
}

func TestCVERadarReviewBudgetAndExistingTags(t *testing.T) {
	s := stubReview(t)
	s.reply = func(int, string, string, brain.Options) (string, error) {
		return `{"surface":"web","poc":"exploit","note":"Sends the request and prints the command output."}`, nil
	}
	var items []cveRadarItem
	for i := 0; i < cveRadarReviewMaxPerCycle+2; i++ {
		items = append(items, radarItem("CVE-2026-10"+string(rune('0'+i))))
	}
	// An alert being retried keeps the review it already has.
	kept := cveRadarTags{Surface: "client", PoC: "writeup", Note: "earlier", AI: true}
	items[0].Tags = kept
	cveRadarReview(items)
	if s.calls != cveRadarReviewMaxPerCycle {
		t.Fatalf("AI called %d times, want the budget of %d", s.calls, cveRadarReviewMaxPerCycle)
	}
	if items[0].Tags != kept {
		t.Fatalf("existing tags replaced: %+v", items[0].Tags)
	}
	last := items[len(items)-1].Tags
	if last.AI || last.String() != "[network][cve-radar][unreviewed]" {
		t.Fatalf("item past the budget: %+v", last)
	}
	if got := items[1].Tags.String(); got != "[web][cve-radar][exploit]" {
		t.Fatalf("item inside the budget: %q", got)
	}
}

func TestCVERadarAlertTextLeadsWithTags(t *testing.T) {
	it := radarItem("CVE-2026-1")
	it.Tags = cveRadarTags{Surface: "web", PoC: "version-only", KEV: true, AI: true,
		Note: "Only compares the banner, see [here](https://evil.example) @everyone **now**"}
	msg := cveRadarAlertText([]cveRadarItem{it}, 3)
	line := "• [web][cve-radar][version-only][kev] **CVE-2026-1** <https://nvd.nist.gov/vuln/detail/CVE-2026-1> · PoC: GitHub PoC repo: <https://github.com/a/b> · CVSS **9.8**\n"
	if !strings.Contains(msg, line) {
		t.Fatalf("alert line missing or reordered:\n%s", msg)
	}
	if !strings.Contains(msg, "\n  AI: Only compares the banner") {
		t.Fatalf("reviewer note missing:\n%s", msg)
	}
	if strings.Contains(msg, "[here](") || strings.Contains(msg, "@everyone") || strings.Contains(msg, "**now**") {
		t.Fatalf("reviewer note not escaped:\n%s", msg)
	}
	// Heuristic tags carry no note line.
	it.Tags = cveRadarTags{Surface: "network", PoC: cveRadarPoCUnreviewed, Note: "must not show"}
	msg = cveRadarAlertText([]cveRadarItem{it}, 0)
	if !strings.Contains(msg, "• [network][cve-radar][unreviewed] **CVE-2026-1** ") || strings.Contains(msg, "AI:") {
		t.Fatalf("heuristic alert:\n%s", msg)
	}
}

func TestCVERadarPendingItemKeepsTags(t *testing.T) {
	tags := cveRadarTags{Surface: "web", PoC: "detect", KEV: true, Note: "n", AI: true}
	b, err := json.Marshal([]cveRadarPendingItem{{ID: "CVE-2026-1", Proof: "p", Tags: &tags}, {ID: "CVE-2026-2"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), `"tags"`) != 1 {
		t.Fatalf("an unreviewed pending item must not store tags: %s", b)
	}
	var back []cveRadarPendingItem
	if err := json.Unmarshal(b, &back); err != nil || back[0].Tags == nil || *back[0].Tags != tags || back[1].Tags != nil {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	// A blob written before this field existed still loads.
	var older []cveRadarPendingItem
	if err := json.Unmarshal([]byte(`[{"id":"CVE-2026-3","desc":"d","cvss":9.1,"link":"l","first_seen":1}]`), &older); err != nil || older[0].Tags != nil {
		t.Fatalf("old blob: %+v %v", older, err)
	}
}
