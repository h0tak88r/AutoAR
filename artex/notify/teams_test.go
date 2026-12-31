package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// teamsTestQuery is the query of every test webhook URL. "XXXX" stands for the
// sig secret: tests check that no error ever echoes it.
const teamsTestQuery = "?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=XXXX"

// teamsTestURL registers a fake receiver as an allowed Teams webhook host for
// the duration of the test and returns a Workflows-shaped URL pointing at it.
// Plain httptest servers speak http on a random port, so the host is also
// allowed without TLS and on any port; the package TestMain already enables
// loopback delivery.
func teamsTestURL(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	host := u.Hostname()
	teamsExtraHosts[host] = true
	teamsInsecureHosts[host] = true
	t.Cleanup(func() {
		delete(teamsExtraHosts, host)
		delete(teamsInsecureHosts, host)
	})
	return srv.URL + "/powerautomate/automations/direct/workflows/abc123/triggers/manual/paths/invoke" + teamsTestQuery
}

const teamsGoodHost = "https://default0123abcd.d1.environment.api.powerplatform.com"
const teamsGoodPath = "/powerautomate/automations/direct/workflows/0123abcd/triggers/manual/paths/invoke"

func TestTeamsValidate(t *testing.T) {
	t.Parallel()
	ok := []string{
		teamsGoodHost + ":443" + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + ":443/powerautomate/automations/direct/cu/08/workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		"https://DEFAULT0123ABCD.D1.ENVIRONMENT.API.POWERPLATFORM.COM" + teamsGoodPath + teamsTestQuery, // host compared lowercase
		"  " + teamsGoodHost + teamsGoodPath + teamsTestQuery + "  ",                                    // cfgString trims whitespace
		teamsGoodHost + teamsGoodPath + "?sig=XXXX&sv=1.0&sp=%2Ftriggers%2Fmanual%2Frun&api-version=1",  // any query order
	}
	for _, u := range ok {
		if err := (teamsChannel{}).Validate(map[string]any{"webhook": u}); err != nil {
			t.Errorf("%q should be accepted, got %v", u, err)
		}
	}
	bad := []string{
		"",
		"http://default0123abcd.d1.environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,
		"https://evil.com" + teamsGoodPath + teamsTestQuery,
		"https://x.environment.api.powerplatform.com.evil.com" + teamsGoodPath + teamsTestQuery,
		"https://environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,      // no environment label
		"https://..environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,    // empty leading label
		"https://a..environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,   // empty trailing label
		"https://a..b.environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery, // empty middle label
		"https://user@default0123abcd.d1.environment.api.powerplatform.com" + teamsGoodPath + teamsTestQuery,
		teamsGoodHost + "/powerautomate/automations/direct/work flows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		"not a url XXXX",
	}
	for _, u := range bad {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": u})
		if err == nil {
			t.Errorf("%q should be rejected", u)
			continue
		}
		if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsValidateRequiresTheWebhookShape(t *testing.T) {
	t.Parallel()
	bad := []string{
		teamsGoodHost + ":8443" + teamsGoodPath + teamsTestQuery,      // port other than 443
		teamsGoodHost + teamsGoodPath + "?api-version=1&sv=1.0&sp=x",  // no sig
		teamsGoodHost + teamsGoodPath + "?api-version=1&sig=&sv=XXXX", // empty sig
		teamsGoodHost + teamsGoodPath + teamsTestQuery + "&x=1",       // unknown key
		teamsGoodHost + teamsGoodPath + teamsTestQuery + "#frag",      // fragment
		teamsGoodHost + teamsGoodPath + "/extra" + teamsTestQuery,     // trailing segment
		teamsGoodHost + "/powerautomate/automations/direct/../workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery,
		teamsGoodHost + "/workflows/0123abcd/triggers/manual/paths/invoke" + teamsTestQuery, // old path shape
		teamsGoodHost + "/powerautomate/automations/direct/workflows/0123abcd/triggers/other/paths/invoke" + teamsTestQuery,
	}
	for _, u := range bad {
		if err := (teamsChannel{}).Validate(map[string]any{"webhook": u}); err == nil {
			t.Errorf("%q should be rejected", u)
		} else if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsValidateRejectsLegacyURLs(t *testing.T) {
	t.Parallel()
	legacy := []string{
		"https://prod-01.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=XXXX",
		"https://contoso.webhook.office.com/webhookb2/a@b/IncomingWebhook/c/XXXX",
	}
	for _, u := range legacy {
		err := (teamsChannel{}).Validate(map[string]any{"webhook": u})
		if err == nil {
			t.Errorf("%q should be rejected", u)
			continue
		}
		if !strings.Contains(err.Error(), "Workflows") {
			t.Errorf("error for an old-style URL should point at Workflows, got %v", err)
		}
		if strings.Contains(err.Error(), "XXXX") {
			t.Errorf("error for %q leaks the secret part of the URL: %v", u, err)
		}
	}
}

func TestTeamsDeclaresWebhookAsSecretAndDestination(t *testing.T) {
	t.Parallel()
	c := teamsChannel{}
	if got := c.SecretKeys(); len(got) != 1 || got[0] != "webhook" {
		t.Fatalf("SecretKeys = %v, want [webhook]", got)
	}
	if got := c.DestinationKeys(); len(got) != 1 || got[0] != "webhook" {
		t.Fatalf("DestinationKeys = %v, want [webhook]", got)
	}
	if c.DefaultRatePerMin() != 60 {
		t.Fatalf("DefaultRatePerMin = %d, want 60", c.DefaultRatePerMin())
	}
}

// teamsCapture starts a receiver that answers 202 Accepted with an empty body,
// as a Workflows trigger does, and stores the decoded request.
func teamsCapture(t *testing.T, got *map[string]any, r **http.Request) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		raw, _ := io.ReadAll(req.Body)
		if err := json.Unmarshal(raw, got); err != nil {
			t.Errorf("request body is not valid JSON: %v", err)
		}
		if r != nil {
			*r = req
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// teamsCardOf pulls the Adaptive Card out of a decoded request body.
func teamsCardOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	atts, _ := body["attachments"].([]any)
	if len(atts) != 1 {
		t.Fatalf("want exactly one attachment, got %v", body["attachments"])
	}
	att, _ := atts[0].(map[string]any)
	card, _ := att["content"].(map[string]any)
	if card == nil {
		t.Fatalf("attachment has no card content: %v", att)
	}
	return card
}

// teamsWalk visits every JSON object in v, with the "type" of the object that
// holds it.
func teamsWalk(v any, visit func(obj map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		visit(x)
		for _, c := range x {
			teamsWalk(c, visit)
		}
	case []any:
		for _, c := range x {
			teamsWalk(c, visit)
		}
	}
}

// teamsTextRuns returns the text of every TextRun in the card.
func teamsTextRuns(card map[string]any) []string {
	var out []string
	teamsWalk(card, func(o map[string]any) {
		if o["type"] == "TextRun" {
			s, _ := o["text"].(string)
			out = append(out, s)
		}
	})
	return out
}

func teamsActions(card map[string]any) []map[string]any {
	raw, _ := card["actions"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, a := range raw {
		m, _ := a.(map[string]any)
		out = append(out, m)
	}
	return out
}

// teamsRoundTrip renders m and decodes it the way the receiver would.
func teamsRoundTrip(t *testing.T, m Message) (map[string]any, int, int) {
	t.Helper()
	card, kept := teamsCard(m)
	raw, err := json.Marshal(teamsPayload(card))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return teamsCardOf(t, back), kept, len(raw)
}

func TestTeamsSendsCardPayload(t *testing.T) {
	var body map[string]any
	var req *http.Request
	srv := teamsCapture(t, &body, &req)
	kept, err := (teamsChannel{}).Send(context.Background(), map[string]any{"webhook": teamsTestURL(t, srv)}, singleMsg())
	if err != nil || kept != 1 {
		t.Fatalf("Send = %d, %v; want 1, nil", kept, err)
	}
	if req.Method != http.MethodPost || !strings.HasPrefix(req.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("want a JSON POST, got %s %q", req.Method, req.Header.Get("Content-Type"))
	}
	if body["type"] != "message" {
		t.Fatalf("envelope type = %v, want message", body["type"])
	}
	att := body["attachments"].([]any)[0].(map[string]any)
	if att["contentType"] != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("contentType = %v", att["contentType"])
	}
	card := teamsCardOf(t, body)
	if card["type"] != "AdaptiveCard" || card["version"] != "1.4" {
		t.Fatalf("want an AdaptiveCard 1.4, got %v %v", card["type"], card["version"])
	}
	acts := teamsActions(card)
	if len(acts) != 1 || acts[0]["type"] != "Action.OpenUrl" || acts[0]["title"] != "View details" ||
		acts[0]["url"] != singleMsg().Items[0].DetailURL {
		t.Fatalf("want one View details button to the detail URL, got %v", acts)
	}
	runs := strings.Join(teamsTextRuns(card), "|")
	if !strings.Contains(runs, "["+SeverityLabel("high")+"]") || !strings.Contains(runs, "SQL injection") {
		t.Fatalf("title or fields missing from the card text: %q", runs)
	}
}

func TestTeamsKeepsUntrustedTextPlain(t *testing.T) {
	t.Parallel()
	name := "[click](https://evil.example) **bold** <at>Admin</at>"
	summary := "_x_ [y](https://evil.example/z)"
	m := Message{Items: []Item{{Severity: "high", Name: name, Summary: summary,
		DetailURL: "https://artex.local/function/findings/detail?id=1"}}}
	card, _, _ := teamsRoundTrip(t, m)
	teamsWalk(card, func(o map[string]any) {
		switch o["type"] {
		case "TextBlock", "FactSet", "Fact":
			t.Fatalf("card uses %v, which Teams parses as Markdown: %v", o["type"], o)
		}
		if s, ok := o["text"].(string); ok && strings.Contains(s, "evil.example") && o["type"] != "TextRun" {
			t.Fatalf("untrusted text outside a TextRun: %v", o)
		}
		if s, ok := o["url"].(string); ok && strings.Contains(s, "evil.example") {
			t.Fatalf("untrusted URL became a button: %v", o)
		}
	})
	if _, ok := card["msteams"].(map[string]any)["entities"]; ok {
		t.Fatal("card must not carry mention entities")
	}
	runs := teamsTextRuns(card)
	var sawName, sawSummary bool
	for _, r := range runs {
		sawName = sawName || strings.Contains(r, name)
		sawSummary = sawSummary || r == summary
	}
	if !sawName || !sawSummary {
		t.Fatalf("untrusted text should reach Teams verbatim, runs: %q", runs)
	}
}

func TestTeamsKeepsUntrustedFieldsOnOneLine(t *testing.T) {
	t.Parallel()
	single := Message{Items: []Item{{Severity: "high", Name: "t\nitle", VulnClass: "c\nType: x", Assets: []string{"h\nq"}}}}
	digest := batchMsg(1)
	digest.Items[0].Name = "a\n2. Critical · fake"
	for _, m := range []Message{single, digest} {
		card, _, _ := teamsRoundTrip(t, m)
		for _, r := range teamsTextRuns(card) {
			if strings.Contains(r, "\n") {
				t.Fatalf("untrusted newline reached a text run: %q", r)
			}
		}
	}
}

func TestTeamsDigestPacksWithinLimit(t *testing.T) {
	t.Parallel()
	m := batchMsg(300)
	for i := range m.Items {
		m.Items[i].Name = "vuln🙂\"\\" + itoa(i)
		m.Items[i].Summary = strings.Repeat("漏洞", 50)
		m.Items[i].Assets = []string{strings.Repeat("<&>", 20) + ".example.com"}
	}
	card, kept, size := teamsRoundTrip(t, m)
	if kept <= 0 || kept >= 300 {
		t.Fatalf("kept = %d, want a partial digest", kept)
	}
	if size > 28*1024 {
		t.Fatalf("payload is %d bytes, Teams allows about 28 KB", size)
	}
	runs := teamsTextRuns(card)
	for _, r := range runs {
		if !utf8.ValidString(r) {
			t.Fatalf("text run is not valid UTF-8: %q", r)
		}
	}
	if !strings.Contains(runs[0], "300 total") {
		t.Fatalf("digest title should state the batch total, got %q", runs[0])
	}
	if len(runs) != kept+1 {
		t.Fatalf("card shows %d entries, kept says %d", len(runs)-1, kept)
	}
	acts := teamsActions(card)
	if len(acts) != 1 || acts[0]["title"] != "View all on the platform" || acts[0]["url"] != "https://artex.local/function/findings" {
		t.Fatalf("digest footer button missing, got %v", acts)
	}
	if _, kept, _ := teamsRoundTrip(t, batchMsg(3)); kept != 3 {
		t.Fatalf("a small digest should keep every item, kept %d", kept)
	}
}

func TestTeamsOmitsButtonWithoutURL(t *testing.T) {
	t.Parallel()
	single := singleMsg()
	single.Items[0].DetailURL = ""
	digest := batchMsg(2)
	digest.HomeURL = ""
	for _, m := range []Message{single, digest} {
		card, _, _ := teamsRoundTrip(t, m)
		if acts := teamsActions(card); len(acts) != 0 {
			t.Fatalf("no link-back URL should mean no button, got %v", acts)
		}
	}
}

func TestTeamsErrorClassification(t *testing.T) {
	cases := []struct {
		code      int
		permanent bool
	}{
		{http.StatusTooManyRequests, false},
		{http.StatusBadRequest, true},
		{http.StatusNotFound, true},
		{http.StatusInternalServerError, false},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.code)
			_, _ = io.WriteString(w, `{"error":{"code":"x"}}`)
		}))
		t.Cleanup(srv.Close)
		_, err := (teamsChannel{}).Send(context.Background(), map[string]any{"webhook": teamsTestURL(t, srv)}, singleMsg())
		if err == nil || IsPermanent(err) != c.permanent {
			t.Errorf("HTTP %d: err = %v, permanent = %v; want permanent = %v", c.code, err, IsPermanent(err), c.permanent)
		}
		if err != nil && strings.Contains(err.Error(), "XXXX") {
			t.Errorf("HTTP %d: error leaks the webhook secret: %v", c.code, err)
		}
	}
}

func TestTeamsSingleMessageStaysWithinLimit(t *testing.T) {
	t.Parallel()
	// Limits of 0 mean "no limit", so the size guard is the only cap. Every
	// character below grows to six bytes in JSON (\u003c), the worst case.
	m := singleMsg()
	m.Limits = &Limits{SummaryRunes: 0, AssetsShown: 0}
	m.Items[0].Summary = strings.Repeat("<", 20000)
	for i := range 500 {
		m.Items[0].Assets = append(m.Items[0].Assets, "host"+itoa(i)+".example.com")
	}
	card, kept, size := teamsRoundTrip(t, m)
	if kept != 1 || size > 28*1024 {
		t.Fatalf("kept = %d, payload = %d bytes; want 1 and at most 28 KB", kept, size)
	}
	if acts := teamsActions(card); len(acts) != 1 || acts[0]["title"] != "View details" {
		t.Fatalf("the detail button should survive the cut, got %v", acts)
	}
}

func TestTeamsSingleMessageCutsALongTitle(t *testing.T) {
	t.Parallel()
	// Finding names come from targets and model output; a pathological one
	// must be cut like any other field, not push the card past 28 KB.
	m := singleMsg()
	m.Items[0].Name = strings.Repeat("<", 30000)
	card, kept, size := teamsRoundTrip(t, m)
	if kept != 1 || size > 28*1024 {
		t.Fatalf("kept = %d, payload = %d bytes; want 1 and at most 28 KB", kept, size)
	}
	if acts := teamsActions(card); len(acts) != 1 {
		t.Fatalf("the detail button should survive the cut, got %v", acts)
	}
}

func TestTeamsDigestCutsOversizedFirstItem(t *testing.T) {
	t.Parallel()
	// Even when the very first digest entry exceeds the 24 KB budget on its
	// own, the digest keeps that entry (kept == 1) and teamsShrink trims it
	// under Teams' 28 KB limit while keeping valid UTF-8 and the footer button.
	m := batchMsg(3)
	m.Items[0].Name = strings.Repeat("<", 30000)
	card, kept, size := teamsRoundTrip(t, m)
	if kept != 1 || size > 28*1024 {
		t.Fatalf("kept = %d, payload = %d bytes; want 1 and at most 28 KB", kept, size)
	}
	for _, r := range teamsTextRuns(card) {
		if !utf8.ValidString(r) {
			t.Fatalf("text run is not valid UTF-8: %q", r)
		}
	}
	if acts := teamsActions(card); len(acts) != 1 || acts[0]["title"] != "View all on the platform" {
		t.Fatalf("digest footer button should survive the cut, got %v", acts)
	}
}

func TestTeamsTransportErrorRedactsSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	hook := teamsTestURL(t, srv)
	srv.Close()
	_, err := (teamsChannel{}).Send(context.Background(), map[string]any{"webhook": hook}, singleMsg())
	if err == nil || IsPermanent(err) {
		t.Fatalf("closed server: err = %v, permanent = %v; want retryable error", err, IsPermanent(err))
	}
	if strings.Contains(err.Error(), "XXXX") {
		t.Fatalf("transport error leaks the webhook secret: %v", err)
	}
}

func TestTeamsOmitsWhitespaceOnlyVulnClass(t *testing.T) {
	t.Parallel()
	m := singleMsg()
	m.Items[0].VulnClass = "  \n\t  "
	card, _, _ := teamsRoundTrip(t, m)
	for _, r := range teamsTextRuns(card) {
		if r == "Type: " {
			t.Fatalf("whitespace-only VulnClass should not emit an empty Type field: %q", teamsTextRuns(card))
		}
	}
}
