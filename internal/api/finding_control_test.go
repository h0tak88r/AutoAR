package api

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/triage"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

func TestFalseHost(t *testing.T) {
	for _, c := range []struct {
		template, host string
		want           bool
	}{
		{"CVE-2026-162896", "https://www.taobao.com/public/..;/protected/admin", true}, {"cve-2026-162896", "alibaba.com", true}, {"CVE-2026-162896", "a.b.aliexpress.com:8443", true},
		{"CVE-2026-162896", "nottaobao.com", false}, {"CVE-2026-162896", "taobao.com.acme.example", false}, {"CVE-2026-1", "www.taobao.com", false},
	} {
		if got := falseHost(c.template, c.host); got != c.want {
			t.Errorf("%s on %s: %v", c.template, c.host, got)
		}
	}
}

func TestControlOf(t *testing.T) {
	noSuchPage(t)
	for at, want := range map[string]string{
		"https://a.example/api/users":           "https://a.example/api/no-such-page",
		"https://a.example/x/config.php":        "https://a.example/x/no-such-page.php",
		"https://a.example/find?q=%27":          "https://a.example/find",
		"https://a.example/public/..;/admin":    "https://a.example/no-such-page",
		"https://a.example/a/%2e%2e/etc/passwd": "https://a.example/no-such-page",
		"https://a.example:8443/.git/config":    "https://a.example:8443/.git/no-such-page",
		"https://a.example/":                    "",
		"https://a.example":                     "",
	} {
		c, is, ok := controlOf(writeup.Exchange{Method: "GET", URL: at, ReqHead: "GET /old HTTP/1.1\nHost: a.example\nX-Test: 1"}, hitRule{})
		if c.URL != want || ok != (want != "") || ok && is == "" {
			t.Errorf("%s: %q %q %v", at, c.URL, is, ok)
		}
		if ok && (!strings.HasPrefix(c.ReqHead, "GET /") || strings.Contains(c.ReqHead, "/old") || !strings.HasSuffix(c.ReqHead, "HTTP/1.1\nHost: a.example\nX-Test: 1")) {
			t.Errorf("%s: request %q", at, c.ReqHead)
		}
	}
}

// answerAll has every request of a report answered with one status and page.
func answerAll(t *testing.T, answer func(r *http.Request) (int, string)) {
	t.Helper()
	noSuchPage(t)
	oldURL, oldClient := retestValidateURL, retestClient
	t.Cleanup(func() { retestValidateURL, retestClient = oldURL, oldClient })
	retestValidateURL, retestClient = func(string) error { return nil }, func() *http.Client {
		return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			code, body := answer(r)
			return &http.Response{StatusCode: code, Status: http.StatusText(code), Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
	}
}

// The protected address tells whether there was a login to get around.
func TestOAuth2ProxyHitNeedsALogin(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	hit := func(key string) *db.Finding {
		at := "https://" + key + ".acme.example/public/..;/protected/admin"
		return hitFinding(t, key, "critical", "nuclei", at, func(ev *triage.Finding) {
			ev.TemplateID, ev.Curl = "CVE-2026-162896", ""
			ev.Request = "GET /public/..;/protected/admin HTTP/1.1\r\nHost: " + key + ".acme.example\r\n\r\n"
			ev.Response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>shell</html>"
		})
	}
	asked := hitAI(t, func(string) string { return hitWritten })
	answerAll(t, func(*http.Request) (int, string) { return 200, "<html>shell</html>" })
	open := hit("open")
	if got := aiReview(t.Context(), open); got != triage.AIReviewDP || len(*asked) != 0 {
		t.Errorf("without a login: %s, asked %d times", got, len(*asked))
	}
	if f := reportOf(t, open.ID); f.AILook != db.LookNotThisBug || !strings.Contains(f.AILookWhy, "no login was bypassed") {
		t.Errorf("%q %q", f.AILook, f.AILookWhy)
	}
	answerAll(t, func(*http.Request) (int, string) { return 403, "Forbidden" })
	if got := aiReview(t.Context(), hit("gated")); got != triage.AIReviewValid || len(*asked) != 1 {
		t.Errorf("with a login: %s, asked %d times", got, len(*asked))
	} else if !strings.Contains((*asked)[0], "# The control request") || !strings.Contains((*asked)[0], "GET /protected/admin HTTP/1.1") || !strings.Contains((*asked)[0], "Forbidden") {
		t.Errorf("the AI did not get the control:\n%s", (*asked)[0])
	}
	// What the address answers when it is overloaded says nothing.
	answerAll(t, func(*http.Request) (int, string) { return 503, "busy" })
	if got := aiReview(t.Context(), hit("busy")); got != triage.AIReviewValid || !strings.Contains((*asked)[1], "None could be sent") {
		t.Errorf("busy: %s", got)
	}
}

// What a person decided goes before the AI, which is not asked again.
func TestAIReviewOfAPersonsVerdict(t *testing.T) {
	huntTestDB(t)
	asked := hitAI(t, func(string) string { return hitWritten })
	for key, c := range map[string][2]string{"yes": {"confirmed", triage.AIReviewValid}, "no": {"false_positive", triage.AIReviewDP}} {
		f := hitFinding(t, key, "low", "nuclei", "https://mail.acme.example/"+key, nil)
		if err := db.UpdateFindingFields(f.ID, db.FindingEdit{BugStatus: &c[0]}); err != nil {
			t.Fatal(err)
		}
		if got := aiReview(t.Context(), reportOf(t, f.ID)); got != c[1] || len(*asked) != 0 {
			t.Errorf("%s: %s, asked %d times", c[0], got, len(*asked))
		}
	}
}

func liveHit(at string) *output.ResultEvent {
	ev := &output.ResultEvent{MatcherStatus: true, TemplateID: "acme-users", Type: "http", Host: "mail.acme.example", Matched: at, URL: at,
		Request: "GET /users HTTP/1.1\r\nHost: mail.acme.example\r\n\r\n", Response: "HTTP/1.1 200 OK\r\n\r\n[{\"username\":\"user01\"}]"}
	ev.Info.Name = "Acme user list"
	ev.Info.SeverityHolder.Severity = severity.High
	return ev
}

func reviewOfCard(c utils.DiscordCard) string {
	for _, f := range c.Fields {
		if f.Name == triage.AIReviewField {
			return f.Value
		}
	}
	return ""
}

// The message about a hit goes out after the AI looked at it, and the hit is in Findings then.
func TestALiveHitIsReviewedBeforeItIsSent(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	hitAnswers(t)
	sent := make(chan utils.DiscordCard, 1)
	began, release := make(chan struct{}), make(chan struct{})
	old := writeupBrain
	t.Cleanup(func() { writeupBrain = old })
	writeupBrain = func(context.Context, string, string) (string, error) {
		close(began)
		<-release
		return hitWritten, nil
	}
	event := liveHit("https://mail.acme.example/users")
	tellHit("scan-live", event, " **Global Nuclei Hit!**\n**Severity:** `high`", func(c utils.DiscordCard) { sent <- c })
	<-began
	if len(sent) != 0 {
		t.Fatal("it was sent before the AI answered")
	}
	close(release)
	if c := <-sent; reviewOfCard(c) != triage.AIReviewValid || c.Title != "Global Nuclei Hit!" {
		t.Errorf("card = %+v", c)
	}
	// The import of the scan finds the same hit there.
	line := `{"template-id":"acme-users","info":{"name":"Acme user list","severity":"high"},"type":"http","host":"mail.acme.example","matched-at":"https://mail.acme.example/users"}`
	hit, _ := triage.ParseNucleiLine([]byte(line), "scan-live")
	if rec, isNew, err := recordScanHit("scan-live", hit); err != nil || isNew || reportOf(t, rec.ID).AILook != db.LookConfirmed {
		t.Errorf("new %v, %v", isNew, err)
	}
	// A hit that is seen again keeps its review without another question.
	tellHit("scan-live-2", event, "**Hit**", func(c utils.DiscordCard) { sent <- c })
	if c := <-sent; reviewOfCard(c) != triage.AIReviewValid {
		t.Errorf("again: %+v", c)
	}
}

// A node has no Findings: the hit comes along with its message and is taken out of it.
func TestANodesHitComesWithItsMessage(t *testing.T) {
	workingForNode.Store(&nodeWorker{})
	t.Cleanup(func() { workingForNode.Store(nil) })
	var card utils.DiscordCard
	event := liveHit("https://mail.acme.example/users")
	event.Response += strings.Repeat("x", 2*nodeHitBytes)
	tellHit("scan-node", event, "**Root Pipeline Hit!**\n**Severity:** `high`", func(c utils.DiscordCard) { card = c })
	n := len(card.Fields)
	hit, ok := nodeHit("scan-main", &card)
	if !ok || hit.TemplateID != "acme-users" || hit.Severity != "high" || hit.ScanID != "scan-main" || len(hit.Response) != nodeHitBytes || len(card.Fields) != n-1 {
		t.Errorf("%v %+v, fields %+v", ok, hit.TemplateID, card.Fields)
	}
	if _, ok := nodeHit("scan-main", &card); ok {
		t.Error("the hit is still in the message")
	}
}
