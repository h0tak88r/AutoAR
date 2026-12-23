package gmail_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
)

func box(g *fakegoogle.IMAP) gmail.Box { return gmail.Box{Address: g.Address, Password: g.Password} }

func TestLoginOverIMAP(t *testing.T) {
	g, ctx := fakegoogle.NewIMAP(t), context.Background()
	if err := box(g).Check(ctx); err != nil || g.Logins != 1 {
		t.Fatalf("Check: %v, %d logins", err, g.Logins)
	}
	for refuse, want := range map[string]error{
		"": gmail.ErrPassword,
		"[ALERT] Application-specific password required: https://support.google.com/accounts/answer/185833 (Failure)": gmail.ErrAppPassword,
		"[ALERT] Your account is not enabled for IMAP use. Please visit your Gmail settings page (Failure)":           gmail.ErrIMAP,
		"[ALERT] IMAP access is disabled for your domain. Please contact your domain administrator (Failure)":         gmail.ErrIMAP,
		"[WEBALERT https://accounts.google.com/x] Web login required.":                                                gmail.ErrBrowser,
		"[ALERT] Too many simultaneous connections. (Failure)":                                                        gmail.ErrBusy,
		"no idea what " + g.Password + " is":                                                                          gmail.ErrBusy,
	} {
		g.Change(func() { g.Refuse = refuse })
		b := box(g)
		if refuse == "" {
			b.Password = strings.Repeat("x", 16)
		}
		if err := b.Check(ctx); !errors.Is(err, want) || strings.Contains(err.Error(), b.Password) {
			t.Errorf("%q: %v, want %v", refuse, err, want)
		}
	}
	g.Change(func() { g.Refuse = "" })

	// Neither another password nor an address with other characters leaves AutoAR.
	n := len(g.Commands())
	for _, b := range []gmail.Box{{g.Address, "my own password"}, {g.Address, ""}, {g.Address, g.Password + "\r\na DELETE"}, {"a\"b@example.com", g.Password},
		{"a+b@example.com", g.Password}, {"", g.Password}, {"a@example.com\r\n", g.Password}} {
		if err := b.Check(ctx); !errors.Is(err, gmail.ErrAppPassword) && !errors.Is(err, gmail.ErrAddress) {
			t.Errorf("%+v: %v", b, err)
		}
	}
	if len(g.Commands()) != n {
		t.Errorf("sent: %q", g.Commands()[n:])
	}

	// Only to the server whose certificate is Gmail's.
	gmail.IMAP.Roots = nil
	if err := box(g).Check(ctx); err == nil || !strings.Contains(err.Error(), "certificate") || len(g.Commands()) != n {
		t.Errorf("a certificate nobody knows: %v", err)
	}
}

// The pretend Gmail answers a search with the whole folder. Only mails to the very address,
// and only new ones, may come out, also from Spam.
func TestMailsOverIMAP(t *testing.T) {
	g, ctx := fakegoogle.NewIMAP(t), context.Background()
	g.Folders[0].Name, g.Folders[2].Name, g.Folders[3].Name = "INBOX", "[Gmail]/&BBIEQQRP- &BD8EPgRHBEIEMA-", `[Gmail]/"Correo" \ no deseado`
	alias, other := gmail.NewAlias(g.Address), gmail.NewAlias(g.Address)
	since := time.Now().Truncate(time.Second)
	at := func(s int) time.Time { return since.Add(time.Duration(s) * time.Second) }
	raw := fakegoogle.Raw
	g.Add(`\All`,
		fakegoogle.RawMail{Raw: raw(alias, "older than the address", "x"), At: at(-1)},
		fakegoogle.RawMail{Raw: raw(alias, "one", "code 111111 https://app.acme.example/c?t=1"), At: at(0)},
		fakegoogle.RawMail{Raw: raw(g.Address, "private", alias), At: at(9)},
		fakegoogle.RawMail{Raw: raw(other, "private", "x"), At: at(9)},
		fakegoogle.RawMail{Raw: raw(`"`+alias+`" <`+g.Address+`>`, "private", "x"), At: at(9)},
		fakegoogle.RawMail{Raw: raw(alias+".example.org", "private", "x"), At: at(9)},
		fakegoogle.RawMail{Raw: raw("x"+alias, "private", "x"), At: at(9)},
		fakegoogle.RawMail{Raw: raw(g.Address+"\r\nX-To: "+alias, "private", "x"), At: at(9)},
		fakegoogle.RawMail{Raw: raw(g.Address, "private", "\r\nTo: "+alias+"\r\n\r\nx"), At: at(9)},
		fakegoogle.RawMail{Raw: "To: " + alias, At: at(9)}, // cut within the header
		fakegoogle.RawMail{Raw: raw("Somebody <b@example.org>,\r\n\t\"New user\" <"+strings.ToUpper(alias)+">", "three", "x"), At: at(3)},
	)
	g.Add(`\Junk`, fakegoogle.RawMail{Raw: raw(alias, "two", "in Spam"), At: at(2)}, fakegoogle.RawMail{Raw: raw(other, "private", "x"), At: at(9)})
	mails, err := box(g).Mails(ctx, alias, since)
	var subjects []string
	for _, m := range mails {
		subjects = append(subjects, m.Subject)
	}
	if err != nil || !slices.Equal(subjects, []string{"three", "two", "one"}) {
		t.Fatalf("Mails = %q, %v", subjects, err)
	}
	if m := mails[2]; m.From != "Acme <no-reply@app.acme.example>" || m.Text != "code 111111 https://app.acme.example/c?t=1" || m.Time != since.UTC().Format(time.RFC3339) ||
		len(m.Links) != 1 || m.Links[0].URL != "https://app.acme.example/c?t=1" {
		t.Errorf("mail: %+v", m)
	}
	if asked := strings.Join(g.Commands(), "\n"); !strings.Contains(asked, "{to:"+alias+" deliveredto:"+alias+"} after:") {
		t.Errorf("Gmail is asked for more than the address: %s", asked)
	}

	n := len(g.Commands())
	for _, bad := range []string{g.Address, "", "tester+a@example.com\" ALL", "someone@example.org"} {
		if mails, err := box(g).Mails(ctx, bad, since); !errors.Is(err, gmail.ErrAddress) || mails != nil {
			t.Errorf("mails to %q were read", bad)
		}
	}
	if len(g.Commands()) != n {
		t.Error("a refused address reached Gmail")
	}

	// The newest five, of a folder with more mails than are looked at. Without "All Mail" it is INBOX.
	g.Folders = g.Folders[:1]
	for i := range 30 {
		g.Folders[0].Mails = append(g.Folders[0].Mails, fakegoogle.RawMail{Raw: raw(alias, fmt.Sprint(i), "x"), At: at(i)})
	}
	if mails, err := box(g).Mails(ctx, alias, since); err != nil || len(mails) != 5 || mails[0].Subject != "29" || mails[4].Subject != "25" {
		t.Errorf("%+v, %v, want the newest 5", mails, err)
	}
}

func TestRawMail(t *testing.T) {
	g, ctx := fakegoogle.NewIMAP(t), context.Background()
	alias, at := gmail.NewAlias(g.Address), time.Now().Truncate(time.Second)
	read := func(raw string) gmail.Mail {
		t.Helper()
		one := []fakegoogle.RawMail{{Raw: "To: " + alias + "\r\n" + strings.ReplaceAll(raw, "\n", "\r\n"), At: at}}
		g.Change(func() { g.Folders[2].Mails = one })
		mails, err := box(g).Mails(ctx, alias, at)
		if err != nil || len(mails) != 1 {
			t.Fatalf("Mails = %+v, %v", mails, err)
		}
		return mails[0]
	}

	m := read(`From: =?windows-1251?B?z/Do4uXy?= <no-reply@example.com>
Subject: =?UTF-8?Q?Best=C3=A4tigen?=
 =?UTF-8?Q?_Sie?=
a line that is no header
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="out er"

preamble
--out er
Content-Type: multipart/alternative; boundary=in

--in
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

` + base64.StdEncoding.EncodeToString([]byte("see the HTML https://example.com/plain")) + `
--in
Content-Type: text/html; charset="iso-8859-1"
Content-Transfer-Encoding: quoted-printable

<p>Ihr Code f=FCr caf=E9: 123 456</p><a href=3D"https://example.com/v?a=3D1&amp;b=
=3D2">Best=E4tigen</a>
--in--
--out er
Content-Type: text/plain; name="a.txt"

attached
--out er
Content-Type: text/plain
Content-Disposition: attachment; filename=no quotes.txt

attached
--out er
Content-Type: text/plain
Content-Disposition: inline; filename=no quotes.txt

attached
--out er
Content-Type: message/rfc822

Subject: within

attached
--out er--
`)
	want := gmail.Mail{From: "Привет <no-reply@example.com>", Subject: "Bestätigen Sie", Time: at.UTC().Format(time.RFC3339), Text: "Ihr Code für café: 123 456\nBestätigen",
		Links: []gmail.Link{{Text: "Bestätigen", URL: "https://example.com/v?a=1&b=2"}, {URL: "https://example.com/plain"}}}
	if got := string(must(json.Marshal(m))); got != string(must(json.Marshal(want))) {
		t.Errorf("got  %s\nwant %s", got, must(json.Marshal(want)))
	}

	for raw, text := range map[string]string{
		"\nno type: é": "no type: é",
		"Content-Type: text/plain; charset=us-ascii\n\nCode é":                                                       "Code é",
		"Content-Type: text/plain; charset=nobody-knows\n\nCode \xe9":                                                "Code é",
		"Content-Type: text/plain; charset=iso-2022-jp\n\n\x1b$B%3!<%I\x1b(B 42":                                     "コード 42",
		"Content-Type: text/plain; charset=utf-8; charset=utf-8\n\nCode 42":                                          "Code 42",
		"Content-Type: text/plain\nContent-Transfer-Encoding: BASE64\n\nQ29k ZSA0\n Mg=!=\n":                         "Code 42",
		"Content-Type: multipart/mixed\n\nno boundary":                                                               "",
		"Content-Type: application/pdf\n\nx":                                                                         "",
		"Content-Type: multipart/mixed; boundary=b\n\n--b\n\nCode 42\n--b\nContent-Type: image/png\n\ncut in the mi": "Code 42",
	} {
		if m := read(raw); m.Text != text {
			t.Errorf("%q gives %q, want %q", raw, m.Text, text)
		}
	}

	// Of a mail that is too large the beginning is read, and never more of it.
	m = read("Subject: large\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nCode 42\n--b\nContent-Type: application/zip\nContent-Transfer-Encoding: base64\n\n" +
		strings.Repeat("QUFB", 1<<20) + "\n--b\n\nbehind it\n--b--\n")
	if m.Subject != "large" || m.Text != "Code 42" {
		t.Errorf("a large mail: %+v", m)
	}
}

// Whatever the server does, the answer is an error, soon, and without a secret.
func TestIMAPServerMisbehaves(t *testing.T) {
	g := fakegoogle.NewIMAP(t)
	alias, at := gmail.NewAlias(g.Address), time.Now().Truncate(time.Second)
	g.Add(`\All`, fakegoogle.RawMail{Raw: fakegoogle.Raw(alias, "one", "x"), At: at})
	date := at.Format(`"_2-Jan-2006 15:04:05 -0700"`)
	mail := func(rest string) string { return "* 1 FETCH (UID 1 INTERNALDATE " + date + " BODY[]<0> " + rest }
	for what, c := range map[string]struct{ at, says string }{
		"no greeting":                {"greeting", fakegoogle.Cut},
		"another greeting":           {"greeting", "HTTP/1.1 400 Bad Request\r\n"},
		"a greeting that is a no":    {"greeting", "* BYE Temporary System Error\r\n"},
		"a login answer in halves":   {"LOGIN", "* CAPABILITY IMAP4rev1\r\n" + fakegoogle.Cut},
		"the password in an answer":  {"LOGIN", "TAG NO " + g.Password + " " + alias + "\r\n"},
		"silence":                    {"LOGIN", "* OK wait\r\n"},
		"another tag":                {"LOGIN", "zz OK\r\n"},
		"a question":                 {"LOGIN", "+ go on\r\n"},
		"a folder that is a command": {"LIST", "* LIST (\\All) \"/\" {15}\r\nx\"\r\na DELETE \"y\r\nTAG OK\r\n"},
		"a quote with no end":        {"LIST", "* LIST (\\All) \"/\" \"x\r\nTAG OK\r\n"},
		"lists without end":          {"LIST", "* LIST " + strings.Repeat("(", 1<<20) + "\r\n"},
		"a line without end":         {"LIST", "* " + strings.Repeat("x", 1<<20)},
		"a folder that is gone":      {"EXAMINE", "TAG NO [NONEXISTENT] Unknown Mailbox\r\n"},
		"answers without end":        {"UID SEARCH", strings.Repeat("* SEARCH 1 2 3\r\n", 1<<18)},
		"numbers without end":        {"UID SEARCH", "* SEARCH" + strings.Repeat(" 1", 1<<19) + "\r\nTAG OK\r\n"},
		"a mail cut off":             {"UID FETCH 1 (UID INTERNALDATE BODY", mail("{1000}\r\nTo: ") + fakegoogle.Cut},
		"a mail larger than asked":   {"UID FETCH 1 (UID INTERNALDATE BODY", mail("{1048577}\r\n") + strings.Repeat("x", 1<<20+1) + ")\r\nTAG OK\r\n"},
		"a mail of 4 GB":             {"UID FETCH 1 (UID INTERNALDATE BODY", mail("{4294967295}\r\nx")},
		"a size below zero":          {"UID FETCH 1 (UID INTERNALDATE BODY", mail("{-1}\r\n)\r\nTAG OK\r\n")},
		"a good-bye":                 {"UID FETCH 1 (UID INTERNALDATE BODY", "* BYE Session expired\r\n"},
	} {
		g.Change(func() {
			g.Say = func(tag, command string) (string, bool) {
				return strings.ReplaceAll(c.says, "TAG", tag), strings.HasPrefix(command, c.at)
			}
		})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		begun := time.Now()
		mails, err := box(g).Mails(ctx, alias, at)
		cancel()
		if err == nil || mails != nil || time.Since(begun) > 5*time.Second {
			t.Errorf("%s: %+v, %v after %s", what, mails, err, time.Since(begun))
			continue
		}
		for _, hidden := range []string{g.Password, alias, "Temporary", "Unknown"} {
			if strings.Contains(err.Error(), hidden) {
				t.Errorf("%s: %q holds %q", what, err, hidden)
			}
		}
	}

	// What nobody asked for is passed over.
	for what, c := range map[string]struct{ at, says string }{
		"a mail that is gone":    {"UID FETCH 1 (UID INTERNALDATE BODY", "TAG OK\r\n"},
		"another mail":           {"UID FETCH 1 (UID INTERNALDATE BODY", strings.Replace(mail("{4}\r\nTo: )\r\nTAG OK\r\n"), "UID 1", "UID 2", 1)},
		"a mail that is nothing": {"UID FETCH 1 (UID INTERNALDATE BODY", mail("NIL)\r\nTAG OK\r\n")},
		"no date":                {"UID FETCH 1 (UID INTERNALDATE)", "* 1 FETCH (UID 1 INTERNALDATE \"now\")\r\n* 1 FETCH (UID)\r\n* 1 FETCH x\r\n* FETCH\r\nTAG OK\r\n"},
		"numbers that are none":  {"UID SEARCH", "* SEARCH 0 -1 x (1) 4294967296\r\nTAG OK\r\n"},
	} {
		g.Change(func() {
			g.Say = func(tag, command string) (string, bool) {
				return strings.ReplaceAll(c.says, "TAG", tag), strings.HasPrefix(command, c.at)
			}
		})
		if mails, err := box(g).Mails(context.Background(), alias, at); err != nil || len(mails) != 0 {
			t.Errorf("%s: %+v, %v", what, mails, err)
		}
	}
}
