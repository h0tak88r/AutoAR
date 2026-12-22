package triage

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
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

func TestDiscordMessageEscapesUntrustedText(t *testing.T) {
	msg := DiscordMessage(&db.Finding{ID: 12, Title: "@everyone [click](https://evil)", Host: "<@123>", Severity: "high",
		MatchedAt: "https://h/x"}, false, "https://autoar.example.com")
	if strings.Contains(msg, "@everyone") || strings.Contains(msg, "<@123>") || strings.Contains(msg, "[click](https") {
		t.Fatalf("unescaped content: %s", msg)
	}
	if !strings.Contains(msg, "<https://autoar.example.com/findings?id=12>") {
		t.Fatalf("missing link: %s", msg)
	}
}

// The message says what the finding is, in plain words, and only what is known.
func TestDiscordMessageText(t *testing.T) {
	f := &db.Finding{ID: 7, Title: "Exposed .env", Severity: "medium", Host: "app.acme.com", Platform: "h1", Program: "acme",
		MatchedAt: "https://app.acme.com/.env", TemplateID: "exposed-env",
		AI: &db.FindingAI{Severity: "high", Verdict: "true_positive", Confidence: 92, Reason: "DB_PASSWORD in body."}}
	want := "**Exposed .env**\nSeverity: high\nHost: app.acme.com\nProgram: h1 acme\n" +
		"Address: https://app.acme.com/.env\nTemplate: exposed-env\n<https://autoar.example.com/findings?id=7>\nReport attached."
	if got := DiscordMessage(f, true, "https://autoar.example.com"); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if got := DiscordMessage(&db.Finding{ID: 8, Title: "Note", Platform: "h1"}, false, ""); got != "**Note**\n" {
		t.Fatalf("got %q", got)
	}
}
