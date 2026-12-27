package gmail_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
)

const back = "https://autoar.example.com/settings"

// connected is the token of a consent that went well.
func connected(t *testing.T, g *fakegoogle.Google) gmail.Token {
	t.Helper()
	verifier := gmail.Verifier()
	to := g.Consent(g.App.AuthURL(back, "state-0123456789abcdef", verifier))
	if q := to.Query(); q.Get("state") != "state-0123456789abcdef" || strings.TrimSuffix(to.String(), "?"+to.RawQuery) != back {
		t.Fatalf("Google sends the browser to %s", to)
	}
	tok, err := g.App.Exchange(context.Background(), back, to.Query().Get("code"), verifier)
	if err != nil || tok.Refresh == "" || tok.Access == "" || time.Until(tok.Until) < 50*time.Minute {
		t.Fatalf("Exchange = %+v, %v", tok, err)
	}
	return tok
}

func TestSignInAtGoogle(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	if !tok.Ends.IsZero() {
		t.Errorf("Google named no end, got %v", tok.Ends)
	}
	if address, err := gmail.Address(ctx, tok.Access); err != nil || address != g.Address {
		t.Errorf("Address = %q, %v", address, err)
	}
	if again, err := g.App.Renew(ctx, tok.Refresh); err != nil || again.Access == tok.Access || again.Access == "" {
		t.Errorf("Renew = %+v, %v", again, err)
	}
	if err := gmail.Revoke(ctx, tok.Refresh); err != nil || g.Live() != 0 {
		t.Errorf("Revoke: %v, %d tokens still work", err, g.Live())
	}
	if err := gmail.Revoke(ctx, tok.Refresh); err != nil {
		t.Errorf("a token that is gone already: %v", err)
	}
	if _, err := g.App.Renew(ctx, tok.Refresh); !gmail.Is(err, "invalid_grant") {
		t.Errorf("a revoked permission: %v", err)
	}

	// The code alone is worth nothing: without the verifier AutoAR kept, or a second time.
	verifier := gmail.Verifier()
	code := g.Consent(g.App.AuthURL(back, "state-0123456789abcdef", verifier)).Query().Get("code")
	if _, err := g.App.Exchange(ctx, back, code, gmail.Verifier()); !gmail.Is(err, "invalid_grant") {
		t.Errorf("another verifier: %v", err)
	}
	if _, err := g.App.Exchange(ctx, back, code, verifier); !gmail.Is(err, "invalid_grant") {
		t.Errorf("the code a second time: %v", err)
	}

	g.EndsIn = 7 * 24 * 3600
	if tok := connected(t, g); time.Until(tok.Ends) < 6*24*time.Hour {
		t.Errorf("the end Google names is lost: %v", tok.Ends)
	}
	g.Scope = "openid"
	verifier = gmail.Verifier()
	code = g.Consent(g.App.AuthURL(back, "state-0123456789abcdef", verifier)).Query().Get("code")
	if _, err := g.App.Exchange(ctx, back, code, verifier); !errors.Is(err, gmail.ErrScope) {
		t.Errorf("without the permission to read: %v", err)
	}
}

// The text of an error ends in logs and on pages.
func TestErrorsHoldNoSecret(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	alias := gmail.NewAlias(g.Address)
	var all []error
	try := func() {
		_, err := g.App.Renew(ctx, tok.Refresh)
		_, err2 := gmail.Mails(ctx, tok.Access, g.Address, alias, time.Now())
		_, err3 := gmail.Address(ctx, tok.Access)
		all = append(all, err, err2, err3, gmail.Revoke(ctx, tok.Refresh+"x"))
	}
	g.Down = true
	try()
	g.Down = false
	g.NoAPI = true
	if _, err := gmail.Address(ctx, tok.Access); !gmail.Is(err, "accessNotConfigured") {
		t.Errorf("the Gmail API is off: %v", err)
	}
	g.End()
	try()
	gmail.At.Token, gmail.At.API = "http://127.0.0.1:1/token", "http://127.0.0.1:1/me"
	try()
	for _, err := range all {
		if err == nil {
			continue
		}
		for _, secret := range []string{tok.Refresh, tok.Access, g.App.Secret, alias} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%q holds %q", err, secret)
			}
		}
	}
	if len(slices.DeleteFunc(all, func(err error) bool { return err == nil })) < 9 {
		t.Errorf("not every call failed: %v", all)
	}
	for _, asked := range g.Asked {
		if strings.Contains(asked, tok.Refresh) || strings.Contains(asked, tok.Access) || strings.Contains(asked, g.App.Secret) {
			t.Errorf("a secret in an address: %s", asked)
		}
	}
}

func TestAlias(t *testing.T) {
	a, b := gmail.NewAlias("tester@example.com"), gmail.NewAlias("tester@example.com")
	if a == b || !strings.HasPrefix(a, "tester+") || !strings.HasSuffix(a, "@example.com") || len(a) != len("tester+@example.com")+10 {
		t.Fatalf("aliases %q and %q", a, b)
	}
	for alias, want := range map[string]bool{a: true, "tester@example.com": false, "tester+@example.com": false, "tester+a b@example.com": false,
		"tester+a}@example.com": false, "other+abc@example.com": false, "tester+abc@example.org": false, "tester+ABC@example.com": false} {
		if gmail.IsAlias(alias, "tester@example.com") != want {
			t.Errorf("IsAlias(%q) = %v", alias, !want)
		}
	}
	g := fakegoogle.New(t)
	g.Address = "a}b OR c@example.com"
	if _, err := gmail.Address(context.Background(), connected(t, g).Access); !errors.Is(err, gmail.ErrAddress) {
		t.Errorf("a mailbox that changes the search is taken: %v", err)
	}
}

// The pretend Google answers a search with the whole mailbox. Only mails to the very
// address, and only new ones, may come out.
func TestMailsOfOneAddressOnly(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	alias, other := gmail.NewAlias(g.Address), gmail.NewAlias(g.Address)
	since := time.Now().Truncate(time.Second)
	later := since.Add(time.Minute)
	g.Mails = []fakegoogle.Mail{
		{To: alias, Subject: "one", At: later},
		{To: g.Address, Subject: "private", Text: alias, At: later},
		{To: other, Subject: "private", At: later},
		{To: `"` + alias + `" <` + g.Address + `>`, Subject: "private", At: later},
		{To: alias + ".example.org", Subject: "private", At: later},
		{To: "x" + alias, Subject: "private", At: later},
		{To: g.Address + ` (` + alias + `)`, Subject: "private", At: later},
		{To: "not an address " + alias, Subject: "private", At: later},
		{To: alias + " <" + g.Address + ">", Subject: "private", At: later},
		{To: "Acme, Inc. <x" + alias + ">", Subject: "private", At: later},
		{To: "", Subject: "private to " + alias, At: later},
		{To: alias, Subject: "older than the address", At: since.Add(-time.Second)},
		{To: `Somebody <b@example.org>, "New user" <` + strings.ToUpper(alias) + `>`, Subject: "two", At: later},
		{To: alias + " <" + alias + ">", Subject: "three", At: later},
		{To: "Acme, Inc. <" + strings.ToUpper(alias) + ">", Subject: "four", At: later},
	}
	mails, err := gmail.Mails(ctx, tok.Access, g.Address, alias, since)
	if err != nil || len(mails) != 4 || mails[0].Subject != "one" || mails[1].Subject != "two" || mails[2].Subject != "three" || mails[3].Subject != "four" {
		t.Fatalf("Mails = %+v, %v", mails, err)
	}
	var search string
	for _, asked := range g.Reads() {
		if u, _ := url.Parse(strings.TrimPrefix(asked, "GET ")); strings.HasSuffix(u.Path, "/messages") {
			search = u.Query().Get("q")
		}
	}
	if !strings.HasPrefix(search, "{to:"+alias+" deliveredto:"+alias+"} after:") {
		t.Errorf("Google is asked for more than the address: %q", search)
	}

	n := len(g.Reads())
	for _, bad := range []string{g.Address, "", "tester+a@example.com OR in:anywhere", "someone@example.org"} {
		if mails, err := gmail.Mails(ctx, tok.Access, g.Address, bad, since); err == nil || mails != nil {
			t.Errorf("mails to %q were read", bad)
		}
	}
	if len(g.Reads()) != n {
		t.Error("a refused address reached Google")
	}

	g.Mails = slices.Repeat([]fakegoogle.Mail{{To: alias, Subject: "again", At: later}}, 30)
	if mails, err := gmail.Mails(ctx, tok.Access, g.Address, alias, since); err != nil || len(mails) != 5 {
		t.Errorf("%d mails, %v, want the newest 5", len(mails), err)
	}
}

// Intigriti's relay writes the researcher's address into the subject and nowhere else. Only
// its own mails are read that way.
func TestMailsThroughARelay(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	const base, bot = "hunter-7@intigriti.me", "intigriti relay <forward-bot@intigriti.me>"
	alias, since := gmail.NewAlias(base), time.Now().Truncate(time.Second)
	later := since.Add(time.Minute)
	head := func(to string) string {
		return "[Forwarded on behalf of <no-reply@app.example.com> to <" + g.Address + "> (" + to + ")] "
	}
	g.Mails = []fakegoogle.Mail{
		{From: bot, To: g.Address, Subject: head(alias) + "Confirm [your] (account)", Text: "code 111111", At: later},
		{From: bot, To: g.Address, Subject: head(gmail.NewAlias(base)) + "private", At: later},
		{From: bot, To: g.Address, Subject: head(base) + "private", At: later},
		{From: bot, To: g.Address, Subject: head(base) + head(alias) + "private", At: later},
		{From: bot, To: g.Address, Subject: "Re: " + head(alias) + "private", At: later},
		{From: "forward-bot@intigriti.me <evil@example.org>", To: g.Address, Subject: head(alias) + "private", At: later},
		{From: "=?utf-8?q?x_=3Cforward-bot=40intigriti=2Eme=3E?= <evil@example.org>", To: g.Address, Subject: head(alias) + "private", At: later},
		{From: "forward-bot@intigriti.me.example.org", To: g.Address, Subject: head(alias) + "private", At: later},
		{From: bot, To: g.Address, Subject: head(alias) + "older", At: since.Add(-time.Second)},
	}
	mails, err := gmail.Mails(ctx, tok.Access, base, alias, since)
	if err != nil || len(mails) != 1 || mails[0].Subject != "Confirm [your] (account)" || mails[0].From != "no-reply@app.example.com" || mails[0].Text != "code 111111" {
		t.Fatalf("Mails = %+v, %v", mails, err)
	}
	search := func() string {
		reads := g.Reads()
		for _, asked := range slices.Backward(reads) {
			if u, _ := url.Parse(strings.TrimPrefix(asked, "GET ")); strings.HasSuffix(u.Path, "/messages") {
				return u.Query().Get("q")
			}
		}
		return ""
	}
	if q := search(); !strings.HasPrefix(q, "{to:"+alias+" deliveredto:"+alias+" from:forward-bot@intigriti.me} after:") {
		t.Errorf("Google is asked for %q", q)
	}
	// Who wrote it can have a name.
	g.Mails = []fakegoogle.Mail{{From: bot, To: g.Address, Subject: "[Forwarded on behalf of Acme Support <no-reply@app.example.com> to <" + g.Address + "> (" + alias + ")] Confirm", At: later}}
	if mails, err := gmail.Mails(ctx, tok.Access, base, alias, since); err != nil || len(mails) != 1 || mails[0].Subject != "Confirm" || mails[0].From != "Acme Support <no-reply@app.example.com>" {
		t.Errorf("Mails = %+v, %v", mails, err)
	}
	other := gmail.NewAlias("hunter-7@wearehackerone.com")
	g.Mails = []fakegoogle.Mail{{From: "mail-forwarder@wearehackerone.com", To: other, Subject: "one", At: later}, {From: bot, To: g.Address, Subject: head(other) + "two", At: later}}
	if mails, err := gmail.Mails(ctx, tok.Access, "hunter-7@wearehackerone.com", other, since); err != nil || len(mails) == 0 || mails[0].Subject != "one" || strings.Contains(search(), "from:") {
		t.Errorf("Mails = %+v, %v, asked %q", mails, err, search())
	}
}

func TestMailIsShortPlainText(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	alias, at := gmail.NewAlias(g.Address), time.Now().Add(time.Second)
	read := func(m fakegoogle.Mail) gmail.Mail {
		t.Helper()
		m.To, m.At = alias, at
		g.Mails = []fakegoogle.Mail{m}
		mails, err := gmail.Mails(ctx, tok.Access, g.Address, alias, at.Add(-time.Second))
		if err != nil || len(mails) != 1 {
			t.Fatalf("Mails = %+v, %v", mails, err)
		}
		return mails[0]
	}

	m := read(fakegoogle.Mail{From: "=?UTF-8?q?Acm=C3=A9?= <no-reply@example.com>", Subject: "Confirm\r\nBcc: x",
		Text: "Open the HTML version.",
		HTML: `<html><head><title>no</title><style>p{color:red}</style><script>alert("no")</script></head><body>
<p>Hello&nbsp;there,</p><p>your code is <b>123 456</b></p><table><tr><td>a</td><td>b</td></tr></table>
<a href="https://click.example.com/ls?u=1&amp;t=abc"><span>Confirm</span> <img src="x" alt="your e-mail"></a>
<a href="javascript:alert(1)">bad</a> <a href="mailto:x@example.com">mail</a> <a href="/relative">rel</a>
<a href="https://click.example.com/ls?u=1&amp;t=abc">again</a> or https://example.com/verify?token=xyz.</body></html>`})
	want := gmail.Mail{From: "Acmé <no-reply@example.com>", Subject: "Confirm Bcc: x", Time: at.UTC().Format(time.RFC3339),
		Text:  "Hello there,\n\nyour code is 123 456\n\na b\n\nConfirm your e-mail bad mail rel again or https://example.com/verify?token=xyz.",
		Links: []gmail.Link{{Text: "Confirm your e-mail", URL: "https://click.example.com/ls?u=1&t=abc"}, {URL: "https://example.com/verify?token=xyz"}}}
	if got, _ := json.Marshal(m); string(got) != string(must(json.Marshal(want))) {
		t.Errorf("got  %s\nwant %s", got, must(json.Marshal(want)))
	}

	m = read(fakegoogle.Mail{Text: "Your link:\r\n\r\n\r\n(https://example.com/v/1)\x00\x1b[2J \u200b\u202eend"})
	if m.Text != "Your link:\n\n(https://example.com/v/1)[2J end" || len(m.Links) != 1 || m.Links[0].URL != "https://example.com/v/1" {
		t.Errorf("plain text: %+v", m)
	}

	m = read(fakegoogle.Mail{Subject: strings.Repeat("s", 9000), Text: strings.Repeat("é ", 9000) + strings.Repeat("https://example.com/"+strings.Repeat("a", 5000)+" ", 3)})
	if len([]rune(m.Text)) != 4001 || len(m.Subject) > 310 || len(m.Links) != 0 {
		t.Errorf("a long mail gives %d characters, a subject of %d, %d links", len([]rune(m.Text)), len(m.Subject), len(m.Links))
	}
	var many strings.Builder
	for i := range 100 {
		many.WriteString("https://example.com/" + strings.Repeat("x", i+1) + "\n")
	}
	if m = read(fakegoogle.Mail{Text: many.String()}); len(m.Links) != 20 {
		t.Errorf("%d links", len(m.Links))
	}
	many.Reset()
	for i := range 20 {
		many.WriteString("https://example.com/" + strings.Repeat("x", 3000+i) + "\n")
	}
	many.WriteString("https://example.com/confirm\n")
	if m = read(fakegoogle.Mail{Text: many.String()}); len(m.Links) != 3 || m.Links[2].URL != "https://example.com/confirm" {
		t.Errorf("%d links, want 2 long ones and the short one behind them", len(m.Links))
	}

	// No attachment, however it is packed, and no mail within the mail.
	file := func(change func(p map[string]any)) map[string]any {
		p := fakegoogle.Part("text/plain", "attached")
		change(p)
		return p
	}
	m = read(fakegoogle.Mail{Payload: map[string]any{"mimeType": "multipart/mixed", "parts": []any{
		fakegoogle.Part("text/plain", "the mail"),
		file(func(p map[string]any) { p["filename"] = "a.txt" }),
		file(func(p map[string]any) { p["body"].(map[string]any)["attachmentId"] = "1" }),
		file(func(p map[string]any) {
			p["headers"] = []map[string]string{{"name": "Content-Disposition", "value": " Attachment"}}
		}),
		map[string]any{"mimeType": "message/rfc822", "parts": []any{fakegoogle.Part("text/plain", "attached")}},
		fakegoogle.Part("application/json", "attached"),
	}}})
	if m.Text != "the mail" {
		t.Errorf("with attachments: %q", m.Text)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
