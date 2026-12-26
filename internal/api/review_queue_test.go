package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const lowHTTPTemplate = `id: example-low
info:
  name: low test
  severity: low
http:
  - method: GET
    path:
      - "{{BaseURL}}/x"
`

func TestNucleiWatchHoldReason(t *testing.T) {
	withTestDB(t)
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN_DRAFTS", "")
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", "")
	t.Setenv("CVE_SCAN_APPROVAL", "")

	merged := func(sev, raw string) pdcpTemplate {
		return pdcpTemplate{ID: "CVE-2026-1111", Severity: sev, Raw: raw}
	}
	draft := pdcpTemplate{ID: "CVE-2026-2222", Severity: "critical", IsDraft: true, Raw: safeHTTPTemplate}

	// Merged medium and up run, even with CVE_SCAN_APPROVAL on (the default).
	for _, sev := range []string{"medium", "high", "critical", "HIGH"} {
		if why := nucleiWatchHoldReason(merged(sev, safeHTTPTemplate), true); why != "" {
			t.Errorf("merged %s held: %q", sev, why)
		}
	}
	held := map[string]struct {
		t    pdcpTemplate
		want string
	}{
		"low":         {merged("low", lowHTTPTemplate), "low severity"},
		"info":        {merged("info", safeHTTPTemplate), "info severity"},
		"none":        {merged("", safeHTTPTemplate), "no severity set"},
		"odd":         {merged("<@everyone>", safeHTTPTemplate), "_everyone_ severity"},
		"draft":       {draft, "community PR, not merged yet"},
		"unsafe":      {merged("high", "id: a\ncode:\n  - engine: [sh]\n    source: id\n"), "held: uses the code protocol"},
		"autorun off": {merged("critical", safeHTTPTemplate), "auto-run is off"},
	}
	for name, c := range held {
		why := nucleiWatchHoldReason(c.t, name != "autorun off")
		if !strings.Contains(why, c.want) {
			t.Errorf("%s: hold reason %q, want it to say %q", name, why, c.want)
		}
	}

	// Drafts run only when asked for AND the approval gate is off.
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN_DRAFTS", "on")
	if why := nucleiWatchHoldReason(draft, true); why == "" {
		t.Fatal("a draft ran while CVE_SCAN_APPROVAL is on")
	}
	t.Setenv("CVE_SCAN_APPROVAL", "off")
	if why := nucleiWatchHoldReason(draft, true); why != "" {
		t.Fatalf("draft with drafts on and approval off held: %q", why)
	}

	// The floor is a setting: the DB value wins over env.
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", "low")
	if why := nucleiWatchHoldReason(merged("low", lowHTTPTemplate), true); why != "" {
		t.Fatalf("low held with the floor at low: %q", why)
	}
	if err := db.SetSetting("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", "high"); err != nil {
		t.Fatal(err)
	}
	if why := nucleiWatchHoldReason(merged("medium", safeHTTPTemplate), true); !strings.Contains(why, "medium severity, below high") {
		t.Fatalf("medium with the floor at high: %q", why)
	}
	if err := db.SetSetting("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", "bogus"); err != nil {
		t.Fatal(err)
	}
	if got := nucleiTemplateAutoRunMinSeverity(); got != "low" {
		t.Fatalf("unknown floor saved = %q, want the server's low", got)
	}
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", "bogus")
	if got := nucleiTemplateAutoRunMinSeverity(); got != "medium" {
		t.Fatalf("unknown floor = %q, want medium", got)
	}
}

func TestNucleiWatchReviewItem(t *testing.T) {
	m := pdcpTemplate{ID: "CVE-2026-1111", Name: "Acme\nPanel  RCE", Severity: "high", URI: "http/cves/2026/CVE-2026-1111.yaml"}
	m.Class.CVEs = []string{"CVE-2026-1111"}
	it := nucleiWatchReviewItem(m, "held: x")
	if it.Key != "tpl:CVE-2026-1111" || it.Priority != "high" ||
		it.Text != "CVE-2026-1111 · Acme Panel RCE [HIGH]" ||
		it.Note != "held: x · https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-1111.yaml" {
		t.Fatalf("merged item = %+v", it)
	}
	d := pdcpTemplate{ID: "acme-detect", Name: "Acme", Severity: "info", IsDraft: true, URI: "x.yaml"}
	d.Class.CVEs = []string{"CVE-2026-3333"}
	it = nucleiWatchReviewItem(d, "community PR, not merged yet")
	if it.Key != "tpl:acme-detect#draft" || it.Priority != "low" || !strings.HasSuffix(it.Text, "[INFO] · CVE-2026-3333") ||
		!strings.Contains(it.Note, "github.com/search?q=repo%3Aprojectdiscovery%2Fnuclei-templates+acme-detect") {
		t.Fatalf("draft item = %+v", it)
	}
	if it := nucleiWatchReviewItem(pdcpTemplate{ID: "x", Severity: "medium", URI: "../evil yaml"}, "r"); it.Priority != "normal" ||
		it.Note != "r · "+nucleiWatchRepoURL {
		t.Fatalf("hostile uri item = %+v", it)
	}
}

func reviewCards(t *testing.T, kind string) []TaskEngagement {
	t.Helper()
	list, err := loadTasks()
	if err != nil {
		t.Fatal(err)
	}
	var out []TaskEngagement
	for _, e := range list {
		if strings.HasPrefix(e.Source, "auto:"+kind+":") {
			out = append(out, e)
		}
	}
	return out
}

func TestReviewQueueAdd(t *testing.T) {
	withTestDB(t)
	t.Setenv("REVIEW_QUEUE", "")
	day := taskNow().Format("2006-01-02")
	a := reviewItem{Key: "tpl:a", Text: "a · A [LOW]", Priority: "low", Note: "low severity · https://example.com/a"}
	b := reviewItem{Key: "tpl:b", Text: "b · B [INFO]", Priority: "low", Note: "info severity"}

	if n, err := reviewQueueAdd(reviewQueueTemplates, []reviewItem{a, b, a}); err != nil || n != 2 {
		t.Fatalf("first add = %d, %v; want 2", n, err)
	}
	cards := reviewCards(t, reviewQueueTemplates)
	if len(cards) != 1 {
		t.Fatalf("cards = %d, want 1", len(cards))
	}
	c := cards[0]
	if c.Name != "New nuclei templates to review · "+day || c.Kind != "task" || c.Platform != "other" ||
		c.Source != "auto:templates:"+day || strings.Join(c.Tags, ",") != "auto,templates" || len(c.Checklist) != 2 {
		t.Fatalf("card = %+v", c)
	}
	if s := c.Checklist[0]; s.Text != a.Text || s.Priority != "low" || s.Note != a.Note || s.Done {
		t.Fatalf("step = %+v", s)
	}

	// Re-reading the same batch adds nothing; a new item joins the same card.
	cItem := reviewItem{Key: "tpl:c", Text: "c · C [LOW]", Priority: "bogus"}
	if n, err := reviewQueueAdd(reviewQueueTemplates, []reviewItem{a, b, cItem}); err != nil || n != 1 {
		t.Fatalf("second add = %d, %v; want 1", n, err)
	}
	if got := taskStored(t, c.ID); len(got.Checklist) != 3 || got.Checklist[2].Priority != "" {
		t.Fatalf("after second add: %+v", got.Checklist)
	}

	// A card marked done gets a sibling instead of new steps.
	if _, err := taskMutate(c.ID, func(e *TaskEngagement, now time.Time) error {
		return taskApply(e, taskPatch{Status: taskStr("done")}, now)
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := reviewQueueAdd(reviewQueueTemplates, []reviewItem{{Key: "tpl:d", Text: "d"}}); err != nil || n != 1 {
		t.Fatalf("add after done = %d, %v", n, err)
	}
	cards = reviewCards(t, reviewQueueTemplates)
	if len(cards) != 2 || cards[1].Source != "auto:templates:"+day+"#2" || !strings.HasSuffix(cards[1].Name, "(2)") || len(cards[1].Checklist) != 1 {
		t.Fatalf("sibling card = %+v", cards)
	}

	// The kill switch adds nothing; other kinds get their own card.
	t.Setenv("REVIEW_QUEUE", "off")
	if n, _ := reviewQueueAdd(reviewQueueCVEPoCs, []reviewItem{{Key: "cve:x", Text: "x"}}); n != 0 {
		t.Fatalf("queue off added %d", n)
	}
	t.Setenv("REVIEW_QUEUE", "")
	if n, _ := reviewQueueAdd(reviewQueueCVEPoCs, []reviewItem{{Key: "cve:x", Text: "x"}}); n != 1 {
		t.Fatal("cve-poc step not added")
	}
	if cv := reviewCards(t, reviewQueueCVEPoCs); len(cv) != 1 || cv[0].Priority != "high" || !strings.HasPrefix(cv[0].Name, "CVEs with a verified public PoC") {
		t.Fatalf("cve card = %+v", cv)
	}
	if _, err := reviewQueueAdd("nope", []reviewItem{{Key: "k", Text: "t"}}); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestReviewQueueOverflowsToSibling(t *testing.T) {
	withTestDB(t)
	items := make([]reviewItem, tasksMaxChecklist+5)
	for i := range items {
		items[i] = reviewItem{Key: "tpl:" + strings.Repeat("x", i+1), Text: "step"}
	}
	if n, err := reviewQueueAdd(reviewQueueTemplates, items); err != nil || n != len(items) {
		t.Fatalf("add = %d, %v; want %d", n, err, len(items))
	}
	cards := reviewCards(t, reviewQueueTemplates)
	if len(cards) != 2 || len(cards[0].Checklist) != tasksMaxChecklist || len(cards[1].Checklist) != 5 {
		t.Fatalf("overflow: %d cards", len(cards))
	}
}

func TestCVERadarQueueVerified(t *testing.T) {
	withTestDB(t)
	items := []cveRadarItem{
		{ID: "CVE-2026-0001", CVSS: 9.8, Desc: "Acme RCE", Proof: "github: https://github.com/example/poc-1",
			Tags: cveRadarTags{Surface: "web", PoC: "exploit", AI: true, Note: "sends the payload and reads the output"}},
		{ID: "CVE-2026-0002", CVSS: 7.5, Proof: "1 repo(s) — https://github.com/example/poc-2",
			Tags: cveRadarTags{Surface: "network", PoC: "detect", AI: true}},
		{ID: "CVE-2026-0003", CVSS: 9.0, Tags: cveRadarTags{Surface: "web", PoC: "exploit"}},              // heuristic, no AI
		{ID: "CVE-2026-0004", CVSS: 9.0, Tags: cveRadarTags{Surface: "web", PoC: "writeup", AI: true}},    // no runnable PoC
		{ID: "CVE-2026-0005", CVSS: 9.0, Tags: cveRadarTags{Surface: "web", PoC: "fake", AI: true}},       // fake
		{ID: "CVE-2026-0006", CVSS: 9.0, Tags: cveRadarTags{Surface: "web", PoC: "unreviewed", AI: true}}, // nothing read
	}
	cveRadarQueueVerified(items)
	cards := reviewCards(t, reviewQueueCVEPoCs)
	if len(cards) != 1 || len(cards[0].Checklist) != 2 {
		t.Fatalf("cards = %+v", cards)
	}
	s := cards[0].Checklist
	if s[0].Text != "CVE-2026-0001 · CVSS 9.8 · web · exploit — Acme RCE" || s[0].Priority != "high" ||
		s[0].Note != "sends the payload and reads the output · PoC: https://github.com/example/poc-1" {
		t.Fatalf("exploit step = %+v", s[0])
	}
	if !strings.HasPrefix(s[1].Text, "CVE-2026-0002 · CVSS 7.5 · network · detect") || s[1].Priority != "normal" ||
		s[1].Note != "PoC: https://github.com/example/poc-2" {
		t.Fatalf("detect step = %+v", s[1])
	}
	// The next radar cycle alerting the same CVE adds nothing.
	cveRadarQueueVerified(items[:1])
	if got := reviewCards(t, reviewQueueCVEPoCs); len(got[0].Checklist) != 2 {
		t.Fatal("a CVE was queued twice")
	}
}

// One watcher cycle: merged medium+ templates are the sweep's, the rest land
// in Tasks, and a re-read of the same batch queues nothing twice.
func TestNucleiWatchCycleQueuesHeldTemplates(t *testing.T) {
	withTestDB(t)
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	t.Setenv("NUCLEI_TEMPLATE_IGNORE", "ignored-one")
	t.Setenv("CVE_SCAN_APPROVAL", "")
	t.Setenv("RACE_PASS", "off")
	now := time.Now().UTC()
	docs := []map[string]any{
		{"id": "tpl-low", "name": "Low one", "severity": "low", "created_at": now.Format(time.RFC3339), "uri": "http/a.yaml", "raw": lowHTTPTemplate},
		{"id": "tpl-draft", "name": "Draft one", "severity": "critical", "created_at": now.Add(-time.Minute).Format(time.RFC3339), "is_draft": true, "raw": safeHTTPTemplate},
		{"id": "ignored-one", "name": "Ignored", "severity": "low", "created_at": now.Add(-2 * time.Minute).Format(time.RFC3339), "raw": lowHTTPTemplate},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("offset") != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": docs})
	}))
	defer srv.Close()
	saved := nucleiWatchSearchEndpoint
	nucleiWatchSearchEndpoint = srv.URL
	t.Cleanup(func() { nucleiWatchSearchEndpoint = saved })
	withTplRepo(t)
	if err := db.SetSetting(nucleiWatchWatermarkKey, now.Add(-time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	nucleiTemplateWatchCycle()
	cards := reviewCards(t, reviewQueueTemplates)
	if len(cards) != 1 || len(cards[0].Checklist) != 2 {
		t.Fatalf("cards = %+v", cards)
	}
	got := map[string]TaskCheckItem{}
	for _, s := range cards[0].Checklist {
		got[strings.SplitN(s.Text, " ", 2)[0]] = s
	}
	if s, ok := got["tpl-low"]; !ok || !strings.HasPrefix(s.Note, "low severity, below medium ·") || s.Priority != "low" {
		t.Fatalf("low step = %+v", got)
	}
	if s, ok := got["tpl-draft"]; !ok || !strings.HasPrefix(s.Note, "community PR, not merged yet") || s.Priority != "high" {
		t.Fatalf("draft step = %+v", got)
	}
	if nucleiWatchSweepBusy.Load() {
		t.Fatal("a sweep started with nothing runnable")
	}

	// Same batch again (a deferred retry): no new steps.
	_ = db.SetSetting(nucleiWatchWatermarkKey, now.Add(-time.Hour).Format(time.RFC3339))
	nucleiTemplateWatchCycle()
	if cards := reviewCards(t, reviewQueueTemplates); len(cards) != 1 || len(cards[0].Checklist) != 2 {
		t.Fatalf("re-read added steps: %+v", cards)
	}
}

// withPDCPDocs serves docs (newest first) as the PDCP template search and records
// every batch the watcher would sweep instead of sweeping it.
func withPDCPDocs(t *testing.T, docs []map[string]any) *[][]string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		from = min(from, len(docs))
		_ = json.NewEncoder(w).Encode(map[string]any{"results": docs[from:min(from+limit, len(docs))]})
	}))
	t.Cleanup(srv.Close)
	if strings.HasPrefix(nucleiTplRepoAPI, "https://") {
		withTplRepo(t) // the watch reads it too
	}
	savedURL, savedLaunch := nucleiWatchSearchEndpoint, nucleiWatchLaunch
	t.Cleanup(func() { nucleiWatchSearchEndpoint, nucleiWatchLaunch = savedURL, savedLaunch })
	nucleiWatchSearchEndpoint = srv.URL
	var swept [][]string
	nucleiWatchLaunch = func(batch []pdcpTemplate) {
		var ids []string
		for _, tpl := range batch {
			ids = append(ids, tpl.ID)
		}
		swept = append(swept, ids)
	}
	return &swept
}

// An is_early document is a template merged into main but not in a release
// yet: it runs like any merged template. Only is_draft documents are PRs.
func TestNucleiWatchRunsEarlyTemplates(t *testing.T) {
	withTestDB(t)
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	t.Setenv("CVE_SCAN_APPROVAL", "")
	t.Setenv("RACE_PASS", "off")
	early := pdcpTemplate{ID: "x", Severity: "high", IsEarly: true, Raw: safeHTTPTemplate}
	if !early.merged() {
		t.Fatal("an is_early template must count as merged")
	}
	if why := nucleiWatchHoldReason(early, true); why != "" {
		t.Fatalf("an is_early high template was held: %q", why)
	}
	now := time.Now().UTC()
	swept := withPDCPDocs(t, []map[string]any{
		{"id": "tpl-early", "name": "Early one", "severity": "high", "created_at": now.Format(time.RFC3339), "is_early": true, "uri": "http/a.yaml", "raw": safeHTTPTemplate},
		{"id": "tpl-draft", "name": "Draft one", "severity": "critical", "created_at": now.Add(-time.Minute).Format(time.RFC3339), "is_draft": true, "raw": safeHTTPTemplate},
	})
	if err := db.SetSetting(nucleiWatchWatermarkKey, now.Add(-time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	nucleiTemplateWatchCycle()
	if len(*swept) != 1 || strings.Join((*swept)[0], ",") != "tpl-early" {
		t.Fatalf("swept %v, want only the early template", *swept)
	}
	cards := reviewCards(t, reviewQueueTemplates)
	if len(cards) != 1 || len(cards[0].Checklist) != 1 || !strings.HasPrefix(cards[0].Checklist[0].Text, "tpl-draft ") {
		t.Fatalf("Tasks = %+v, want only the draft", cards)
	}
}

// The one-time catch-up sweeps the early templates the old rule held as pull
// requests (below the watermark by now), and nothing else; it runs once.
func TestNucleiWatchEarlyCatchupRunsOnce(t *testing.T) {
	withTestDB(t)
	t.Setenv("NUCLEI_TEMPLATE_AUTORUN", "")
	t.Setenv("CVE_SCAN_APPROVAL", "")
	t.Setenv("RACE_PASS", "off")
	now := time.Now().UTC()
	swept := withPDCPDocs(t, []map[string]any{
		{"id": "tpl-early", "severity": "high", "created_at": now.Add(-2 * time.Hour).Format(time.RFC3339), "is_early": true, "uri": "http/a.yaml", "raw": safeHTTPTemplate},
		{"id": "tpl-released", "severity": "high", "created_at": now.Add(-3 * time.Hour).Format(time.RFC3339), "uri": "http/b.yaml", "raw": safeHTTPTemplate},
		{"id": "tpl-draft", "severity": "critical", "created_at": now.Add(-4 * time.Hour).Format(time.RFC3339), "is_draft": true, "raw": safeHTTPTemplate},
		{"id": "tpl-early-low", "severity": "low", "created_at": now.Add(-5 * time.Hour).Format(time.RFC3339), "is_early": true, "raw": lowHTTPTemplate},
	})
	// Nothing newer than the watermark, and the old catch-up already ran.
	if err := db.SetSetting(nucleiWatchWatermarkKey, now.Add(-time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(nucleiWatchCatchupKey, "1"); err != nil {
		t.Fatal(err)
	}
	nucleiTemplateWatchCycle()
	if len(*swept) != 1 || strings.Join((*swept)[0], ",") != "tpl-early" {
		t.Fatalf("catch-up swept %v, want only tpl-early", *swept)
	}
	if v, _ := db.GetSetting(nucleiWatchEarlyCatchupKey); strings.TrimSpace(v) == "" {
		t.Fatal("catch-up not marked done")
	}
	nucleiTemplateWatchCycle()
	if len(*swept) != 1 {
		t.Fatalf("catch-up ran twice: %v", *swept)
	}
}
