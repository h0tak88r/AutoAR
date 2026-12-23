package gmail

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The other way to the mails: the address of the Gmail and an app password, over IMAP. An
// app password opens the whole mailbox for writing too, so what is sent is only what stands
// here: LOGIN, LIST, EXAMINE (a folder opened for reading), UID SEARCH, UID FETCH with
// BODY.PEEK (a mail stays unread) and LOGOUT.

// IMAP is where Gmail's IMAP server is, and how to get there. Tests put a server of their
// own here.
var IMAP = struct {
	Addr  string
	Dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	Roots *x509.CertPool // nil = the system's
}{Addr: "imap.gmail.com:993", Dial: (&net.Dialer{}).DialContext}

const (
	imapWait   = 40 * time.Second // from the connection to the last mail
	answersMax = 2 << 20          // bytes of the answers to a command: the longest is a list of 10000 labels
	mailMax    = 1 << 20          // bytes read of a mail: its texts come before its attachments
	wordMax    = 64 << 10         // bytes of an atom, a quoted string or a line
	valuesMax  = 1 << 16          // in one answer
	listsMax   = 10               // levels of lists within lists
)

var (
	// ErrPassword means Google does not take the address with this app password.
	ErrPassword = errors.New("Google refused the address or the app password")
	// ErrAppPassword means the password is not an app password.
	ErrAppPassword = errors.New("Google wants an app password")
	// ErrBrowser means Google wants the owner to sign in with a browser first.
	ErrBrowser = errors.New("Google wants a sign-in with a browser first")
	// ErrIMAP means the mailbox cannot be read over IMAP.
	ErrIMAP = errors.New("IMAP is turned off for the mailbox")
	// ErrBusy means Google refused for now, or did not say why.
	ErrBusy = errors.New("Gmail refuses the connection over IMAP")
)

// Box is a mailbox and the app password that opens it.
type Box struct{ Address, Password string }

var appPassword = regexp.MustCompile(`^[A-Za-z]{16}$`)

// Check reports whether Google takes the address and the app password.
func (b Box) Check(ctx context.Context) error {
	s, err := b.open(ctx)
	if err == nil {
		s.close()
	}
	return err
}

// Mails is what the function Mails is for the other way.
func (b Box) Mails(ctx context.Context, alias string, since time.Time) ([]Mail, error) {
	return newest(alias, b.Address, since, func(yield func(message, error) bool) {
		s, err := b.open(ctx)
		if err != nil {
			yield(message{}, err)
			return
		}
		defer s.close()
		found, err := s.find(alias, since)
		if err != nil {
			yield(message{}, err)
			return
		}
		for _, f := range found {
			m, ok, err := s.fetch(f)
			if err == nil && !ok {
				continue
			}
			if !yield(m, err) {
				return
			}
		}
	})
}

// session is a connection that is logged in.
type session struct {
	conn   net.Conn
	r      *bufio.Reader
	room   io.LimitedReader // what the server may still send for this command
	tag    int
	folder string // the one that is open
	stop   func()
}

func (b Box) open(ctx context.Context) (*session, error) {
	if !mailbox.MatchString(b.Address) {
		return nil, ErrAddress
	}
	if !appPassword.MatchString(b.Password) {
		return nil, ErrAppPassword // the password of the account does not leave this place
	}
	ctx, cancel := context.WithTimeout(ctx, imapWait)
	raw, err := IMAP.Dial(ctx, "tcp", IMAP.Addr)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("Gmail does not answer: %w", err)
	}
	// One end for everything, however slowly the server sends.
	end, _ := ctx.Deadline()
	_ = raw.SetDeadline(end)
	unhook := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	host, _, _ := net.SplitHostPort(IMAP.Addr)
	conn := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: IMAP.Roots, MinVersion: tls.VersionTLS12})
	s := &session{conn: conn, room: io.LimitedReader{R: conn}, stop: func() {
		unhook()
		cancel()
		_ = raw.Close()
	}}
	s.r = bufio.NewReader(&s.room)
	if err = conn.HandshakeContext(ctx); err != nil {
		err = fmt.Errorf("Gmail does not answer: %w", err)
	} else {
		err = s.login(b)
	}
	if err != nil {
		s.stop()
		return nil, err
	}
	return s, nil
}

func (s *session) login(b Box) error {
	s.room.N = answersMax
	switch hello, err := s.answer(); {
	case err != nil:
		return s.broken(err)
	case hello.tag != "*" || hello.kind != "OK":
		return ErrBusy
	}
	address, _ := quoted(b.Address)
	password, _ := quoted(b.Password)
	return s.do("LOGIN "+address+" "+password, answersMax, nil)
}

// close says good-bye and does not wait for the answer.
func (s *session) close() {
	_, _ = io.WriteString(s.conn, "z LOGOUT\r\n")
	s.stop()
}

// found is a mail the search found.
type found struct {
	folder string
	uid    uint32
	at     time.Time
}

// find looks for the mails to alias in the whole mailbox and in Spam, the newest first.
func (s *session) find(alias string, since time.Time) ([]found, error) {
	// The names of the folders are in the language of the account, their flags are not.
	all, junk := "", ""
	err := s.do(`LIST "" "*"`, answersMax, func(a answer) {
		if a.kind != "LIST" || len(a.values) != 3 {
			return
		}
		flags, _ := a.values[0].([]any)
		name := word(a.values[2])
		for _, f := range flags {
			switch strings.ToLower(word(f)) {
			case `\all`:
				all = name
			case `\junk`:
				junk = name
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if all == "" { // the owner can hide "All Mail" from IMAP; INBOX is always there
		all = "INBOX"
	}
	query, err := quoted("in:anywhere " + search(alias, since))
	if err != nil {
		return nil, err
	}
	var out []found
	for _, folder := range []string{all, junk} {
		if folder == "" {
			continue
		}
		if err := s.examine(folder); err != nil {
			return nil, err
		}
		var uids []uint32
		err := s.do("UID SEARCH X-GM-RAW "+query, answersMax, func(a answer) {
			if a.kind != "SEARCH" {
				return
			}
			for _, v := range a.values {
				if uid := number(v); uid > 0 {
					uids = append(uids, uid)
				}
			}
		})
		if err != nil {
			return nil, err
		}
		slices.Sort(uids) // a later mail has a higher number
		uids = slices.Compact(uids)
		uids = uids[max(0, len(uids)-mailsSeen):]
		if len(uids) == 0 {
			continue
		}
		var set []string
		for _, uid := range uids {
			set = append(set, strconv.FormatUint(uint64(uid), 10))
		}
		err = s.do("UID FETCH "+strings.Join(set, ",")+" (UID INTERNALDATE)", answersMax, func(a answer) {
			if uid, at, _ := a.mail(); slices.Contains(uids, uid) && !at.IsZero() {
				out = append(out, found{folder, uid, at})
			}
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(out, func(a, b found) int {
		return cmp.Or(b.at.Compare(a.at), cmp.Compare(b.uid, a.uid))
	})
	return out[:min(len(out), mailsSeen)], nil
}

func (s *session) examine(folder string) error {
	if s.folder == folder {
		return nil
	}
	name, err := quoted(folder)
	if err != nil {
		return err
	}
	if err := s.do("EXAMINE "+name, answersMax, nil); err != nil {
		return err
	}
	s.folder = folder
	return nil
}

// fetch reads a mail, or the beginning of a long one. ok is false for one that is gone or
// has no header that can be read.
func (s *session) fetch(f found) (m message, ok bool, err error) {
	if err := s.examine(f.folder); err != nil {
		return m, false, err
	}
	err = s.do(fmt.Sprintf("UID FETCH %d (UID INTERNALDATE BODY.PEEK[]<0.%d>)", f.uid, mailMax), mailMax+wordMax, func(a answer) {
		if uid, at, raw := a.mail(); uid == f.uid && !at.IsZero() && raw != "" && !ok {
			m, ok = fromRaw(raw, at)
		}
	})
	return m, ok, err
}

// answer is one answer of the server: a tag or "*", a kind, and a text or values. A value is
// an atom, a string or a []any of them.
type answer struct {
	tag, kind, text string
	values          []any
}

type atom string

// word is the text of an atom or a string, "" for a list.
func word(v any) string {
	switch v := v.(type) {
	case atom:
		return string(v)
	case string:
		return v
	}
	return ""
}

func number(v any) uint32 {
	n, _ := strconv.ParseUint(word(v), 10, 32)
	return uint32(n)
}

// mail is what a FETCH answers of one mail.
func (a answer) mail() (uid uint32, at time.Time, raw string) {
	if a.kind != "FETCH" || len(a.values) != 1 {
		return
	}
	pairs, _ := a.values[0].([]any)
	for ; len(pairs) >= 2; pairs = pairs[2:] {
		name, _ := pairs[0].(atom)
		switch strings.ToUpper(string(name)) {
		case "UID":
			uid = number(pairs[1])
		case "INTERNALDATE":
			at, _ = time.Parse("_2-Jan-2006 15:04:05 -0700", word(pairs[1]))
		case "BODY[]", "BODY[]<0>":
			raw, _ = pairs[1].(string)
		}
	}
	return
}

// do sends a command and shows see every answer to it until the server says how it went. The
// server may send room bytes for it.
func (s *session) do(command string, room int64, see func(answer)) error {
	s.tag++
	tag := "a" + strconv.Itoa(s.tag)
	if _, err := io.WriteString(s.conn, tag+" "+command+"\r\n"); err != nil {
		return s.broken(err)
	}
	for s.room.N = room; ; {
		a, err := s.answer()
		switch {
		case err != nil:
			return s.broken(err)
		case a.kind == "BYE" && a.tag == "*":
			return ErrBusy
		case a.tag == tag && a.kind == "OK":
			return nil
		case a.tag == tag && (a.kind == "NO" || a.kind == "BAD"):
			return refusal(a.text)
		case a.tag != "*":
			return errAnswer
		case see != nil:
			see(a)
		}
	}
}

// broken is what became of the connection. No error holds what was sent or answered.
func (s *session) broken(err error) error {
	if errors.Is(err, errAnswer) || s.room.N <= 0 {
		return errAnswer
	}
	return fmt.Errorf("Gmail does not answer: %w", err)
}

// refusal reads why Gmail said no. The server's own words stay here.
func refusal(text string) error {
	has := func(words string) bool { return strings.Contains(strings.ToLower(text), words) }
	switch {
	case has("application-specific password"):
		return ErrAppPassword
	case has("webalert"), has("web browser"), has("web login"):
		return ErrBrowser
	case has("imap") && (has("not enabled") || has("disabled")):
		return ErrIMAP
	case has("authenticationfailed"), has("invalid credentials"):
		return ErrPassword
	}
	return ErrBusy
}

// quoted is s as a quoted string. What could end a command early is refused: the name of a
// folder is the server's.
func quoted(s string) (string, error) {
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return "", errAnswer
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

// answer reads the next answer.
func (s *session) answer() (a answer, err error) {
	if a.tag, err = s.head(); err != nil {
		return a, err
	}
	if a.kind, err = s.head(); err != nil {
		return a, err
	}
	if a.kind != "" && strings.Trim(a.kind, "0123456789") == "" { // "* 12 FETCH": which mail in the folder
		if a.kind, err = s.head(); err != nil {
			return a, err
		}
	}
	a.kind = strings.ToUpper(a.kind)
	switch a.kind {
	case "OK", "NO", "BAD", "BYE":
		a.text, err = s.until("\n")
		if err == nil {
			_, err = s.r.ReadByte()
		}
		return a, err
	}
	left := valuesMax
	a.values, err = s.values('\r', 0, &left)
	if err == nil {
		err = s.expect('\n')
	}
	return a, err
}

// head is a word at the beginning of an answer, with the space behind it.
func (s *session) head() (string, error) {
	w, err := s.until(" \r\n")
	if err != nil {
		return "", err
	}
	if b, err := s.r.Peek(1); err != nil || b[0] != ' ' {
		return w, err
	}
	_, err = s.r.ReadByte()
	return w, err
}

// until reads up to one of the bytes in ends, which stays.
func (s *session) until(ends string) (string, error) {
	var out []byte
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			return "", err
		}
		if strings.IndexByte(ends, b) >= 0 {
			return string(out), s.r.UnreadByte()
		}
		if out = append(out, b); len(out) > wordMax {
			return "", errAnswer
		}
	}
}

func (s *session) expect(want byte) error {
	b, err := s.r.ReadByte()
	if err == nil && b != want {
		err = errAnswer
	}
	return err
}

// values reads values with spaces between them, up to and with the byte end.
func (s *session) values(end byte, level int, left *int) (out []any, err error) {
	if level > listsMax {
		return nil, errAnswer
	}
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			return nil, err
		}
		if *left--; *left < 0 {
			return nil, errAnswer
		}
		var v any
		switch b {
		case end:
			return out, nil
		case ' ':
			continue
		case '(':
			v, err = s.values(')', level+1, left)
		case '"':
			v, err = s.quote()
		case '{':
			v, err = s.literal()
		case ')', '\r', '\n':
			err = errAnswer
		default:
			_ = s.r.UnreadByte()
			var w string
			w, err = s.until(" ()\"{\r\n")
			v = atom(w)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
}

// quote reads a quoted string behind its first quote.
func (s *session) quote() (string, error) {
	var out []byte
	for {
		b, err := s.r.ReadByte()
		if err != nil {
			return "", err
		}
		switch b {
		case '"':
			return string(out), nil
		case '\\':
			if b, err = s.r.ReadByte(); err != nil {
				return "", err
			}
		}
		if b == '\r' || b == '\n' || len(out) >= wordMax {
			return "", errAnswer
		}
		out = append(out, b)
	}
}

// literal reads {5}, a new line and five bytes, behind the brace.
func (s *session) literal() (string, error) {
	size, err := s.until("}\r\n")
	if err != nil {
		return "", err
	}
	for _, b := range []byte("}\r\n") {
		if err := s.expect(b); err != nil {
			return "", err
		}
	}
	n, err := strconv.ParseUint(size, 10, 32)
	if err != nil || n > mailMax {
		return "", errAnswer
	}
	out := make([]byte, n)
	_, err = io.ReadFull(s.r, out)
	return string(out), err
}
