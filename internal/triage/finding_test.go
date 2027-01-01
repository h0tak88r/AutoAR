package triage

import (
	"fmt"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"reflect"
)

func TestParseNucleiLine(t *testing.T) {
	line := `{"template-id":"CVE-2024-1234","info":{"name":"Acme RCE","severity":"critical","tags":"cve,rce","reference":["https://a"],"classification":{"cve-id":["CVE-2024-1234"],"cvss-score":9.8,"cvss-metrics":"CVSS:3.1/AV:N"}},"type":"http","host":"https://app.acme.com:8443","matched-at":"https://app.acme.com:8443/api?x=1","extracted-results":["uid=0"],"request":"GET /api?x=1 HTTP/1.1","matcher-status":true}`
	f, ok := ParseNucleiLine([]byte(line), "s9")
	if !ok || f.Host != "app.acme.com" || f.Severity != "critical" || len(f.Tags) != 2 || f.CVE[0] != "CVE-2024-1234" || !strings.HasPrefix(f.CVSS, "9.8") {
		t.Fatalf("parsed %+v ok=%v", f, ok)
	}
	if _, ok := ParseNucleiLine([]byte(`{"template-id":"x","matcher-status":false,"matched-at":"h"}`), ""); ok {
		t.Fatal("non-match events must be skipped")
	}
}

func TestFindingCardEscapesUntrustedText(t *testing.T) {
	c := FindingCard(&db.Finding{ID: 12, Title: "@everyone [click](https://evil)", Host: "<@123>", Severity: "high", MatchedAt: "https://h/x"})
	all := fmt.Sprint(c)
	if strings.Contains(all, "@everyone") || strings.Contains(all, "<@123>") || strings.Contains(all, "[click](https") {
		t.Fatalf("unescaped content: %s", all)
	}
	if c.URL != "/findings?id=12" {
		t.Fatalf("link = %q", c.URL)
	}
}

// The card says what the finding is, in plain words, and only what is known.
func TestFindingCard(t *testing.T) {
	c := FindingCard(&db.Finding{ID: 7, Title: "Exposed .env", Severity: "medium", Host: "app.acme.com", Platform: "h1", Program: "acme",
		MatchedAt: "https://app.acme.com/.env", TemplateID: "exposed-env",
		AI: &db.FindingAI{Severity: "high", Verdict: "true_positive", Confidence: 92, Reason: "DB_PASSWORD in body."}})
	want := utils.DiscordCard{Title: "Exposed .env", URL: "/findings?id=7", Level: "high", Fields: []utils.DiscordField{
		{Name: "Severity", Value: "high"}, {Name: "Host", Value: "app.acme.com"}, {Name: "Program", Value: "h1 acme"},
		{Name: "Address", Value: "https://app.acme.com/.env"}, {Name: "Template", Value: "exposed-env"}}}
	if !reflect.DeepEqual(c, want) {
		t.Fatalf("got\n%+v\nwant\n%+v", c, want)
	}
	if c = FindingCard(&db.Finding{ID: 8, Title: "Note", Platform: "h1"}); c.Title != "Note" || len(c.Fields) != 0 {
		t.Fatalf("got %+v", c)
	}
}

func TestAIReviewLabel(t *testing.T) {
	for look, want := range map[string]string{
		db.LookConfirmed:  AIReviewValid,
		db.LookNotThisBug: AIReviewDP,
		db.LookUndecided:  AIReviewNotSure,
		db.LookNone:       AIReviewNotSure,
		"":                AIReviewNotSure,
		"error":           AIReviewNotSure,
		"timeout":         AIReviewNotSure,
	} {
		if got := AIReviewLabel(look); got != want {
			t.Errorf("AIReviewLabel(%q) = %q, want %q", look, got, want)
		}
	}
}

func TestScanCard(t *testing.T) {
	scan := &db.ScanRecord{ScanID: "s-1", ScanType: "nuclei", Target: "acme.com"}
	fs := []*db.Finding{
		{ID: 12, Title: "Exposed .env", Severity: "high", Host: "app.acme.com"},
		{ID: 13, Title: "[Open](https://evil) redirect @everyone", Severity: "medium", Host: "www.acme.com"},
	}
	c := ScanCard(scan, 7, fs, "https://autoar.example.com", nil)
	want := "**high** [Exposed .env](https://autoar.example.com/findings?id=12) · app.acme.com · Ai-Review: Not-Sure\n" +
		"**medium** [\\[Open\\]\\(https://evil\\) redirect @\u200beveryone](https://autoar.example.com/findings?id=13) · www.acme.com · Ai-Review: Not-Sure\n" +
		"and 5 more"
	if c.Text != want || c.Title != "7 new findings, medium and up" || c.URL != "/scans/s-1" || c.Level != "high" || c.Fields[0].Value != "nuclei acme.com" {
		t.Fatalf("got\n%+v\nwant\n%s", c, want)
	}
	scan.Name = "Weekly acme"
	if c = ScanCard(scan, 1, fs[:1], "", nil); c.Title != "1 new finding, medium and up" || c.Text != "**high** Exposed .env · app.acme.com · Ai-Review: Not-Sure" || c.Fields[0].Value != "Weekly acme" {
		t.Fatalf("got %+v", c)
	}

	// Every hit in the message carries what the AI said about it.
	reviewed := []*db.Finding{
		{ID: 21, Title: "Confirmed", Severity: "high", Host: "a.acme.com"},
		{ID: 22, Title: "Not this bug", Severity: "medium", Host: "b.acme.com"},
		{ID: 23, Title: "No answer", Severity: "medium", Host: "c.acme.com"},
	}
	c = ScanCard(scan, 3, reviewed, "", map[int64]string{
		21: AIReviewValid, 22: AIReviewDP, 23: AIReviewNotSure,
	})
	for _, want := range []string{
		"**high** Confirmed · a.acme.com · Ai-Review: valid",
		"**medium** Not this bug · b.acme.com · Ai-Review: DP",
		"**medium** No answer · c.acme.com · Ai-Review: Not-Sure",
	} {
		if !strings.Contains(c.Text+"\n", want+"\n") {
			t.Errorf("card has no %q:\n%s", want, c.Text)
		}
	}

	// Long titles never make a second message.
	var many []*db.Finding
	for i := range 25 {
		many = append(many, &db.Finding{ID: int64(i), Title: strings.Repeat("*", 200), Severity: "critical", Host: strings.Repeat("a", 200)})
	}
	got := ScanCard(scan, 4000, many, "https://autoar.example.com", nil).Text
	if n := strings.Count(got, "**critical**"); len(got) > 3100 || n < 3 || !strings.Contains(got, fmt.Sprintf("\nand %d more", 4000-n)) || !strings.Contains(got, "Ai-Review: Not-Sure") {
		t.Fatalf("%d bytes: %s", len(got), got)
	}
}

func TestFindingCardHasTheReview(t *testing.T) {
	for want, f := range map[string]db.Finding{
		AIReviewValid: {AILook: db.LookConfirmed}, AIReviewDP: {AILook: db.LookConfirmed, BugStatus: "false_positive", BugStatusSet: true}, AIReviewNotSure: {AILook: db.LookUndecided}, "": {},
	} {
		got := ""
		for _, field := range FindingCard(&f).Fields {
			if field.Name == AIReviewField {
				got = field.Value
			}
		}
		if got != want {
			t.Errorf("%+v: %q, want %q", f, got, want)
		}
	}
}
