package fakegoogle

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/gmail"
)

// RawMail is a mail as IMAP gives it.
type RawMail struct {
	Raw string
	At  time.Time
}

// Raw is a short plain mail.
func Raw(to, subject, text string) string {
	return "Delivered-To: elsewhere@example.com\r\nFrom: Acme <no-reply@app.acme.example>\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + text
}

// Folder is one of the pretend mailbox. The number of a mail is its place, from 1.
type Folder struct {
	Flags, Name string
	Mails       []RawMail
}

// IMAP is a pretend imap.gmail.com with a certificate of its own. It answers a search with
// every mail of the folder, and fails the test at a command that could change a mailbox.
type IMAP struct {
	sync.Mutex
	Address, Password string
	Folders           []Folder
	Refuse            string                                   // the text of its NO to a login
	Say               func(tag, command string) (string, bool) // answers in place of the server, also the command "greeting"
	Asked             []string                                 // the commands but LOGOUT, without the login's password
	Logins            int                                      // that went well

	t testing.TB
}

// Cut at the end of what Say answers ends the connection there.
const Cut = "\x00"

// NewIMAP starts a pretend Gmail and points package gmail at it until the test ends.
func NewIMAP(t testing.TB) *IMAP {
	g := &IMAP{Address: "tester@example.com", Password: strings.Repeat("fake", 4), t: t, Folders: []Folder{
		{Flags: `\HasNoChildren`, Name: "INBOX"}, {Flags: `\HasChildren \Noselect`, Name: "[Gmail]"},
		{Flags: `\All \HasNoChildren`, Name: "[Gmail]/All Mail"}, {Flags: `\HasNoChildren \Junk`, Name: "[Gmail]/Spam"}}}
	cert, roots := certificate(t, "imap.gmail.com")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	was := gmail.IMAP
	gmail.IMAP.Roots = roots
	gmail.IMAP.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "imap.gmail.com:993" {
			t.Errorf("a connection to %s", addr)
		}
		return new(net.Dialer).DialContext(ctx, network, l.Addr().String())
	}
	var open sync.WaitGroup
	open.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			open.Go(func() { g.serve(c) })
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		open.Wait()
		gmail.IMAP = was
	})
	return g
}

func certificate(t testing.TB, host string) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(made)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

// Add puts mails in the folder with that flag.
func (g *IMAP) Add(flag string, mails ...RawMail) {
	g.Lock()
	defer g.Unlock()
	for i := range g.Folders {
		if strings.Contains(g.Folders[i].Flags, flag) {
			g.Folders[i].Mails = append(g.Folders[i].Mails, mails...)
		}
	}
}

// Change is for the fields while the server runs.
func (g *IMAP) Change(change func()) {
	g.Lock()
	defer g.Unlock()
	change()
}

// Commands are the commands so far.
func (g *IMAP) Commands() []string {
	g.Lock()
	defer g.Unlock()
	return slices.Clone(g.Asked)
}

var (
	loginLine  = regexp.MustCompile(`^LOGIN "([^"\\]*)" "([^"\\]*)"$`)
	examine    = regexp.MustCompile(`^EXAMINE "((?:[^"\\]|\\.)*)"$`)
	searchLine = regexp.MustCompile(`^UID SEARCH X-GM-RAW "in:anywhere \{to:(\S+) deliveredto:(\S+)\} after:\d+"$`)
	dates      = regexp.MustCompile(`^UID FETCH ([\d,]+) \(UID INTERNALDATE\)$`)
	whole      = regexp.MustCompile(`^UID FETCH (\d+) \(UID INTERNALDATE BODY\.PEEK\[\]<0\.(\d+)>\)$`)
)

func (g *IMAP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	g.say(c, "*", "greeting")
	in, folder := bufio.NewScanner(c), -1
	for in.Scan() {
		tag, command, _ := strings.Cut(in.Text(), " ")
		if command == "LOGOUT" { // nobody waits for the answer
			return
		}
		if g.say(c, tag, command) {
			continue
		}
		g.Lock()
		out, next := g.run(tag, command, folder)
		g.Unlock()
		if _, err := c.Write([]byte(out)); err != nil {
			return
		}
		folder = next
	}
}

// say writes what the test wants said, or the greeting. It reports whether that was all.
func (g *IMAP) say(c net.Conn, tag, command string) bool {
	g.Lock()
	say := g.Say
	g.Unlock()
	if say != nil {
		if out, ok := say(tag, command); ok {
			out, cut := strings.CutSuffix(out, Cut)
			_, _ = c.Write([]byte(out))
			if cut {
				_ = c.Close()
			}
			return command != "greeting"
		}
	}
	if command == "greeting" {
		_, _ = c.Write([]byte("* OK Gimap ready for requests from 192.0.2.1 {5}\r\n"))
	}
	return false
}

// run answers a command. folder is the open one, or -1.
func (g *IMAP) run(tag, command string, folder int) (string, int) {
	ok, no := tag+" OK Success\r\n", tag+" NO [CANNOT] Failure\r\n"
	if m := loginLine.FindStringSubmatch(command); m != nil {
		g.Asked = append(g.Asked, "LOGIN "+m[1])
		switch {
		case g.Refuse != "":
			return tag + " NO " + g.Refuse + "\r\n", folder
		case m[1] != g.Address || m[2] != g.Password:
			return tag + " NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)\r\n", folder
		}
		g.Logins++
		return "* CAPABILITY IMAP4rev1 UNSELECT IDLE X-GM-EXT-1 SPECIAL-USE APPENDLIMIT=35651584\r\n" + ok, folder
	}
	g.Asked = append(g.Asked, command)
	if command == `LIST "" "*"` {
		var b strings.Builder
		for _, f := range g.Folders {
			fmt.Fprintf(&b, "* LIST (%s) \"/\" %q\r\n", f.Flags, f.Name)
		}
		return b.String() + ok, folder
	}
	if m := examine.FindStringSubmatch(command); m != nil {
		name := strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(m[1])
		i := slices.IndexFunc(g.Folders, func(f Folder) bool { return f.Name == name })
		if i < 0 {
			return no, -1
		}
		return fmt.Sprintf("* FLAGS (\\Answered \\Seen)\r\n* OK [PERMANENTFLAGS ()] Flags permitted.\r\n* %d EXISTS\r\n", len(g.Folders[i].Mails)) + ok, i
	}
	if folder >= 0 {
		mails := g.Folders[folder].Mails
		date := func(uid int) string { return mails[uid-1].At.Format(`"_2-Jan-2006 15:04:05 -0700"`) }
		if m := searchLine.FindStringSubmatch(command); m != nil && m[1] == m[2] {
			out := "* SEARCH"
			for i := range mails {
				out += " " + strconv.Itoa(i+1)
			}
			return out + "\r\n" + ok, folder
		}
		if m := dates.FindStringSubmatch(command); m != nil {
			out := ""
			for _, n := range strings.Split(m[1], ",") {
				if uid, _ := strconv.Atoi(n); uid >= 1 && uid <= len(mails) {
					out += fmt.Sprintf("* %d FETCH (UID %d INTERNALDATE %s)\r\n", uid, uid, date(uid))
				}
			}
			return out + ok, folder
		}
		if m := whole.FindStringSubmatch(command); m != nil {
			uid, _ := strconv.Atoi(m[1])
			most, _ := strconv.Atoi(m[2])
			if uid < 1 || uid > len(mails) {
				return ok, folder
			}
			raw := mails[uid-1].Raw
			raw = raw[:min(len(raw), most)]
			return fmt.Sprintf("* 7 EXISTS\r\n* %d FETCH (UID %d INTERNALDATE %s BODY[]<0> {%d}\r\n%s)\r\n", uid, uid, date(uid), len(raw), raw) + ok, folder
		}
	}
	g.t.Errorf("Gmail is sent %q", command)
	return tag + " BAD Unknown command\r\n", folder
}
