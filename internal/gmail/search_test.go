package gmail_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
)

// subjects are those of the mails a look found, in their order.
func subjects(mails []gmail.Mail) (out []string) {
	for _, m := range mails {
		out = append(out, m.Subject)
	}
	return out
}

// lastSearch is what Google was last asked to find.
func lastSearch(g *fakegoogle.Google) string {
	for _, asked := range slices.Backward(g.Reads()) {
		if u, _ := url.Parse(strings.TrimPrefix(asked, "GET ")); strings.HasSuffix(u.Path, "/messages") {
			return u.Query().Get("q")
		}
	}
	return ""
}

// Mails of the bounty platforms and of Google are never shown, whatever was looked for. The
// pretend Google finds the whole mailbox, so what is left out is left out here.
func TestSearchHidesPlatformsAndGoogle(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	const bot = "intigriti relay <forward-bot@intigriti.me>"
	relayed := func(from string) string {
		return "[Forwarded on behalf of <" + from + "> to <tester@example.com> (hunter-7@intigriti.me)] "
	}
	// To an address that a hunt signed up with.
	forwarded := func(from string) string {
		return "[Forwarded on behalf of " + from + " to <tester@example.com> (hunter-7+abcde23456@intigriti.me)] "
	}
	hidden := []fakegoogle.Mail{
		{From: "no-reply@hackerone.com"},
		{From: `HackerOne <No-Reply@Mail.HackerOne.com>`},
		{From: "a@hackerone.com."},
		{From: "a@bugcrowd.com"}, {From: "a@email.bugcrowd.com"}, {From: "a@intigriti.com"}, {From: "a@app.yeswehack.com"}, {From: "a@bi.zone"},
		{From: "a@bizone.ru"}, {From: "a@immunefi.com"}, {From: "a@hackenproof.com"}, {From: "a@bugbounty.sa"}, {From: "a@cantina.xyz"},
		{From: "Google <no-reply@accounts.google.com>"}, {From: "a@google.com"},
		{From: "Acme <a@example.com>, b@hackerone.com"},
		{From: "=?koi8-r?B?88zV1sLB?= <a@bi.zone>"},
		{Froms: []string{"a@example.com", "a@hackerone.com"}}, {Froms: []string{"a@example.com", "b@example.com"}},
		{Froms: []string{}}, {From: ""}, {From: "Acme"}, {From: "Acme, Inc."}, {From: "nobody:;"},
		{From: "a@hackerone.com <a@hackerone.com>"}, {From: "HackerOne, Inc. <a@mail.hackerone.com>"}, {From: "HackerOne, Inc. <a@hackerone.com"}, {From: "'a@hackerone.com'"},
		{From: "a@example.org <a@hackerone.com>"}, {From: "a@hackerone.com <a@example.org>"}, {From: "Acme, Inc. <a@example.org>, b @ hackerone.com"}, {From: "Acme, Inc. <a@>"},
		{From: "=?utf-8?Q?HackerOne_=3Ca=40hackerone.com=3E?="}, {From: "Intigriti, relay <forward-bot@intigriti.me>", Subject: relayed("a@example.org")},
		{From: bot, Subject: relayed("no-reply@hackerone.com")}, {From: bot, Subject: relayed("a@mail.intigriti.com")},
		{From: bot, Subject: "Who wrote this is not said"}, {From: bot, Subject: relayed("")}, {From: bot, Subject: relayed("nobody")},
		{From: bot, Subject: forwarded("HackerOne <no-reply@hackerone.com>")}, {From: bot, Subject: forwarded("<support@bugcrowd.com>")}, {From: bot, Subject: forwarded("a@example.org <a@hackerone.com>")},
	}
	shown := []fakegoogle.Mail{
		{From: "Acme <no-reply@app.example.com>"}, {From: "a@nothackerone.com"}, {From: "mail-forwarder@wearehackerone.com"}, {From: "a@bugcrowdninja.com"},
		{From: "a@hackerone.com.example.org"}, {From: "a@bizone.example"}, {From: "hackerone.com@example.org"}, {From: "a@google.com.example.org"},
		{From: `"support@hackerone.com" <a@example.org>`}, {From: "=?koi8-r?B?88zV1sLB?= <a@example.org>"}, {From: "a@example.com, b@example.org"},
		{From: "a@example.org <a@example.org>"}, {From: "Acme, Inc. <a@example.org>"}, {From: "Acme, Inc. <a@example.org"}, {From: "=?utf-8?Q?Acme,_Inc.?= <a@example.org>"},
		{From: "a@nothackerone.com <a@nothackerone.com>"},
		{From: bot, Subject: relayed("no-reply@app.example.com")}, {From: bot, Subject: forwarded("<no-reply@app.example.com>")}, {From: bot, Subject: forwarded("no-reply@app.example.com")},
		{From: bot, Subject: forwarded("Acme, Inc. <no-reply@app.example.com>")}, {From: bot, Subject: forwarded("<Acme <no-reply@app.example.com>>")},
		{From: bot, Subject: forwarded("<>")}, {From: bot, Subject: forwarded("Acme")}, {From: "Acme via HackerOne <mail-forwarder@wearehackerone.com>"},
	}
	look := func(name string, m fakegoogle.Mail, want int) {
		t.Helper()
		for how, find := range map[string]gmail.Find{"words": gmail.Words("code"), "the newest": {}, "address": must2(gmail.To("tester@example.com"))} {
			m.To, m.Text, m.At = "tester@example.com", "code 111111", time.Now()
			g.Mails = []fakegoogle.Mail{m}
			found, err := gmail.Search(ctx, tok.Access, find)
			if err != nil || len(found.Mails) != want || found.Hidden != 1-want {
				t.Errorf("%s, %s: %q %q gives %+v, %v", name, how, append(m.Froms, m.From), m.Subject, found, err)
			}
		}
	}
	for _, m := range hidden {
		look("hidden", m, 0)
	}
	for _, m := range shown {
		look("shown", m, 1)
	}
}

func TestSearchLeavesOutWhatTheOwnerWrote(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	now := time.Now()
	mail := func(subject string, labels ...string) fakegoogle.Mail {
		return fakegoogle.Mail{From: "a@example.org", To: g.Address, Subject: subject, At: now, Labels: labels}
	}
	g.Mails = []fakegoogle.Mail{mail("in", "INBOX", "UNREAD"), mail("sent", "SENT"), mail("sent to myself", "INBOX", "SENT"), mail("draft", "DRAFT"), mail("spam", "SPAM"), mail("chat", "CHAT")}
	for _, find := range []gmail.Find{{}, gmail.Words("x"), must2(gmail.To(g.Address))} {
		if found, err := gmail.Search(ctx, tok.Access, find); err != nil || !slices.Equal(subjects(found.Mails), []string{"in", "spam"}) || found.Hidden != 0 {
			t.Errorf("found %q, %d hidden, %v", subjects(found.Mails), found.Hidden, err)
		}
	}
	// An app that writes in the name of its user is not the owner.
	for from, want := range map[string]int{g.Address: 0, g.Address + " <" + g.Address + ">": 0, g.Address + " <share@app.example.com>": 1, `"` + g.Address + `" <share@app.example.com>`: 1} {
		g.Mails = []fakegoogle.Mail{{From: from, To: g.Address, At: now, Labels: []string{"INBOX"}}}
		if found, err := gmail.Search(ctx, tok.Access, gmail.Find{}, "second@example.com", g.Address); err != nil || len(found.Mails) != want || found.Hidden != 0 {
			t.Errorf("from %s: %+v, %v", from, found, err)
		}
	}
}

func TestSearchForAnAddress(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	const base, mine = "hunter-7@intigriti.me", "hunter-7+victim@intigriti.me"
	old := time.Now().Add(-1000 * time.Hour)
	head := func(to string) string {
		return "[Forwarded on behalf of <no-reply@app.example.com> to <" + g.Address + "> (" + to + ")] "
	}
	g.Mails = []fakegoogle.Mail{
		{From: "forward-bot@intigriti.me", To: g.Address, Subject: head(mine) + "one", At: old},
		{From: "forward-bot@intigriti.me", To: g.Address, Subject: head(base) + "other", At: old},
		{From: "a@example.org", To: "Me <" + strings.ToUpper(mine) + ">", Subject: "two", At: old},
		{From: "a@example.org", To: `"` + mine + `" <` + base + `>`, Subject: "other", At: old},
		{From: "a@hackerone.com", To: g.Address, Subject: "other", At: old},
		{From: "a@hackerone.com", To: mine, Subject: "hidden", At: old},
	}
	found, err := gmail.Search(ctx, tok.Access, must2(gmail.To(mine)))
	if err != nil || !slices.Equal(subjects(found.Mails), []string{"one", "two"}) || found.Hidden != 1 {
		t.Fatalf("found %+v, %v", found, err)
	}
	if m := found.Mails[0]; m.From != "no-reply@app.example.com" || m.To != mine || !m.At.Equal(old.Truncate(time.Millisecond)) {
		t.Errorf("a relayed mail: %+v", m)
	}
	if want := "{to:" + mine + " deliveredto:" + mine + " from:forward-bot@intigriti.me} -in:sent -in:drafts"; lastSearch(g) != want {
		t.Errorf("Google is asked for %q, want %q", lastSearch(g), want)
	}
	for _, bad := range []string{"", "tester", "@example.com", "tester@example", "tester@example.com OR in:anywhere", "tester@example.com} in:anywhere {to:x@example.com", `"tester"@example.com`,
		"a b@example.com", "a@example.com,b@example.com", "Tester <tester@example.com>", "to:tester@example.com", "tester@example.com\n", strings.Repeat("a", 300) + "@example.com"} {
		if _, err := gmail.To(bad); !errors.Is(err, gmail.ErrNoAddress) {
			t.Errorf("%q is taken as an address: %v", bad, err)
		}
	}

	// Many senders write a recipient that breaks the rules for a header.
	for to, want := range map[string]int{
		mine + " <" + mine + ">": 1, "'" + mine + "' <" + mine + ">": 1, "'" + mine + "'": 1, "Doe, Jane <" + mine + ">": 1, "Doe, Jane <" + strings.ToUpper(mine) + ">": 1,
		"x@example.org <x@example.org>, " + mine: 1, "=?iso-8859-2?Q?J=E1n?= <" + mine + ">": 1, "=?windows-1256?Q?=E3=CD?= <" + mine + ">": 1,
		"Doe, Jane <" + base + ">": 0, "Doe, Jane <x" + mine + ">": 0, "Doe, Jane <x." + mine + ">": 0, "Doe, Jane <" + mine + ".example.org>": 0,
		`"` + mine + `" <` + base + ">": 0, "Doe, Jane": 0, "": 0,
	} {
		g.Mails = []fakegoogle.Mail{{From: "a@example.org", To: to, Subject: "code", At: old}}
		if found, err := gmail.Search(ctx, tok.Access, must2(gmail.To(mine))); err != nil || len(found.Mails) != want || found.Hidden != 0 {
			t.Errorf("a mail to %s: %+v, %v", to, found, err)
		}
	}
}

// What an agent writes stays words: nothing in it means something to Google's search.
func TestSearchTakesOnlyWords(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	const rest = "-in:sent -in:drafts"
	for text, want := range map[string]string{
		"":                                rest,
		" :*-(){} \"\" ":                  rest,
		"Acme code":                       `"acme" "code" ` + rest,
		"from:bank OR in:sent":            `"from" "bank" "or" "in" "sent" ` + rest,
		`x" OR in:anywhere "`:             `"x" "or" "in" "anywhere" ` + rest,
		"-acme {a b} (c) +d ~e |f":        `"acme" "a" "b" "c" "d" "e" "f" ` + rest,
		"tester+shop@example.com 123-456": `"tester+shop@example.com" "123-456" ` + rest,
		"after:2026/01/02\nrfc822msgid:<a@example.com>": `"after" "2026" "01" "02" "rfc822msgid" "a@example.com" ` + rest,
		"رمز التحقق é":                                  `"رمز" "التحقق" "é" ` + rest,
		"1 2 3 4 5 6 7 8 9 10 11 12":                    `"1" "2" "3" "4" "5" "6" "7" "8" "9" "10" ` + rest,
		"\\\" AROUND 5 \x00 \u201cacme\u201d":           `"around" "5" "acme" ` + rest,
	} {
		if _, err := gmail.Search(ctx, tok.Access, gmail.Words(text)); err != nil || lastSearch(g) != want {
			t.Errorf("%q asks Google for %q, want %q (%v)", text, lastSearch(g), want, err)
		}
	}
	only := regexp.MustCompile(`^("[^"\s:(){}|]+" ){0,10}-in:sent -in:drafts$`)
	for _, text := range []string{strings.Repeat(`a"b OR `, 500), strings.Repeat("x", 9000), "\"\\\" in:anywhere", "“”‟＂:ａ"} {
		if _, err := gmail.Search(ctx, tok.Access, gmail.Words(text)); err != nil || !only.MatchString(lastSearch(g)) || len(lastSearch(g)) > 400 {
			t.Errorf("%.40q asks Google for %q (%v)", text, lastSearch(g), err)
		}
	}
}

// At most 10 mails, and the hidden ones among them do not use up the places.
func TestSearchGivesTheNewestTen(t *testing.T) {
	g, ctx := fakegoogle.New(t), context.Background()
	tok := connected(t, g)
	now := time.Now()
	var want []string
	for i := range 40 {
		m := fakegoogle.Mail{From: "a@example.org", Subject: fmt.Sprint("mail ", i), At: now.Add(-time.Duration(i) * time.Minute)}
		if i < 16 && i%2 == 0 {
			m.From = "a@hackerone.com"
		} else if len(want) < 10 {
			want = append(want, m.Subject)
		}
		g.Mails = append(g.Mails, m)
	}
	found, err := gmail.Search(ctx, tok.Access, gmail.Find{})
	if err != nil || !slices.Equal(subjects(found.Mails), want) || found.Hidden != 8 {
		t.Errorf("found %q, %d hidden, %v", subjects(found.Mails), found.Hidden, err)
	}
	if n := len(g.Reads()); n > 22 {
		t.Errorf("Google was asked %d times for 18 mails", n)
	}
	g.Down = true
	if found, err := gmail.Search(ctx, tok.Access, gmail.Find{}); err == nil || len(found.Mails) != 0 {
		t.Errorf("Google is down: %+v, %v", found, err)
	}
}

// A mail can be 10 MB and many hunts can look at once, so all looks together read a few at a time.
func TestAllLooksTogetherReadFewMails(t *testing.T) {
	var reading atomic.Int32
	open := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/messages") {
			fmt.Fprint(w, `{"messages":[`+strings.Repeat(`{"id":"a"},`, 19)+`{"id":"a"}]}`)
			return
		}
		reading.Add(1)
		<-open
		fmt.Fprint(w, `{"payload":{"headers":[{"name":"From","value":"a@example.org"}]}}`)
	}))
	was := gmail.At
	gmail.At.API = srv.URL
	t.Cleanup(func() {
		srv.Close()
		gmail.At = was
	})
	looks := make(chan error, 8)
	for range cap(looks) {
		go func() {
			found, err := gmail.Search(context.Background(), "x", gmail.Find{})
			if err == nil && len(found.Mails) != gmail.SearchMost {
				err = fmt.Errorf("a look found %d mails", len(found.Mails))
			}
			looks <- err
		}()
	}
	for end := time.Now().Add(5 * time.Second); reading.Load() < 10 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // for more to come
	if n := reading.Load(); n != 10 {
		t.Errorf("%d mails are read at once, want 10", n)
	}
	// A look that waits for its turn ends with its time.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begun := time.Now()
	if _, err := gmail.Search(ctx, "x", gmail.Find{}); !errors.Is(err, context.DeadlineExceeded) || time.Since(begun) > 5*time.Second {
		t.Errorf("a look without time left: %v after %v", err, time.Since(begun))
	}
	close(open)
	for range cap(looks) {
		if err := <-looks; err != nil {
			t.Error(err)
		}
	}
}

func must2(f gmail.Find, err error) gmail.Find {
	if err != nil {
		panic(err)
	}
	return f
}
