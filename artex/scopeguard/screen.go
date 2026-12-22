package scopeguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// screen reads what a client sends over a connection that the recording proxy
// does not take apart: SSH and mail, but also HTTP that no parser accepts. Such
// bytes go to an allowed address, and one address often serves many hosts. So a
// line or a TLS handshake that names another host than an allowed one ends the
// connection before it is complete, wherever in the stream it stands. So does the
// first line of a request that deletes or names an excluded address; what the
// headers and the body say about that is not read.
type screen struct {
	s     *slot
	t     target
	http  bool   // answer a refusal in HTTP
	last  []byte // the end of what was sent on
	line  []byte // the line so far, cut at maxLine
	lines int
	asked int  // HTTP requests so far
	fold  bool // a Host header without a value: the next line may continue it
	stomp bool // a queue protocol whose "host" is no name of a server
}

// maxLine is more than a web server reads of one line: some take a megabyte of headers.
const maxLine = 2 << 20

// copy sends on what the client sends until one side ends or it is refused.
func (sc *screen) copy(up net.Conn, c *peeked) (n int64, err error) {
	for {
		if _, err := c.r.Peek(1); err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return n, err
		}
		b, _ := c.r.Peek(c.r.Buffered())
		if i := findHello(sc.last, b); i > 0 {
			b = b[:i] // up to the handshake; the next round reads it
		} else if i == 0 {
			h := sniffTLS(c)
			why := error(nil)
			if h.unclear != "" {
				why = errors.New(h.unclear)
			} else if h.name != "" {
				why = sc.s.check(h.name, sc.t.port)
			}
			if why != nil {
				return n, sc.end(up, c, first(h.name, sc.t.host), why)
			}
			b, _ = c.r.Peek(c.r.Buffered())
			if i := findHello(nil, b[1:]); i >= 0 {
				b = b[:i+1]
			}
		} else if i < 0 && i != noHello {
			return n, sc.end(up, c, sc.t.host, errors.New("it starts a TLS handshake in pieces, so nobody can tell which host it names"))
		}
		if host, err := sc.read(b); err != nil {
			return n, sc.end(up, c, first(host, sc.t.host), err)
		}
		m, err := up.Write(b)
		n += int64(m)
		if err != nil {
			return n, err
		}
		sc.last = append(sc.last, b[max(0, len(b)-helloLen):]...)
		sc.last = sc.last[max(0, len(sc.last)-helloLen+1):]
		_, _ = c.r.Discard(len(b))
	}
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// end refuses the connection. Nothing of the offending part was sent.
func (sc *screen) end(up net.Conn, c *peeked, host string, why error) error {
	status, msg, isHTTP := http.StatusForbidden, why.Error(), sc.http
	switch {
	case errors.Is(why, errPace):
		status = http.StatusTooManyRequests
	case errors.As(why, new(worded)):
		isHTTP = true
	default:
		msg = sc.s.refuse(host, sc.t.port, "raw", why)
	}
	if isHTTP {
		httpRefusal(c, status, msg) // before up ends, which closes c
	} else {
		abort(c)
	}
	abort(up)
	return why
}

var errPace = errors.New("rate limit")

// worded is a refusal in the words for the client; what had to be noted is noted.
type worded string

func (w worded) Error() string { return string(w) }

// read checks the lines in b and returns the host that is refused.
func (sc *screen) read(b []byte) (string, error) {
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		part := b
		if i >= 0 {
			part = b[:i]
		}
		if room := maxLine - len(sc.line); room > 0 {
			sc.line = append(sc.line, part[:min(room, len(part))]...)
		}
		if i < 0 {
			return "", nil
		}
		b = b[i+1:]
		if len(sc.line) > 0 {
			host, err := sc.check(sc.line)
			sc.line = sc.line[:0]
			sc.lines++
			if err != nil {
				return host, err
			}
		}
	}
	return "", nil
}

// check looks for the places in which an HTTP request names a host: the Host
// header, a full address in the request line, and CONNECT.
func (sc *screen) check(line []byte) (string, error) {
	l := bytes.TrimLeft(line, " \t\v\f")
	if sc.fold {
		sc.fold = false
		if len(l) < len(line) {
			return sc.host(string(l))
		}
	}
	if sc.lines == 0 && (string(line) == "CONNECT" || string(line) == "STOMP") {
		sc.stomp = true
	}
	if !sc.stomp && len(l) > 4 && bytes.EqualFold(l[:4], []byte("host")) {
		if v, ok := bytes.CutPrefix(bytes.TrimLeft(l[4:], " \t"), []byte(":")); ok {
			if v = bytes.TrimSpace(v); len(v) == 0 {
				sc.fold = true
				return "", nil
			}
			return sc.host(string(v))
		}
	}
	f := bytes.Fields(l)
	request := len(f) > 2 && bytes.HasPrefix(bytes.ToUpper(f[len(f)-1]), []byte("HTTP/"))
	if len(f) < 2 || !request && sc.lines > 0 {
		return "", nil
	}
	if request {
		sc.stomp = false
		if string(f[0]) == "PRI" {
			return "", errors.New("HTTP/2 without TLS cannot be checked; use HTTP/1.1")
		}
		if sc.asked++; sc.asked > 1 { // the connection itself took the first turn
			if err := sc.s.pace(context.Background(), sc.t.host); err != nil {
				return "", fmt.Errorf("%w: %v", errPace, err)
			}
		}
	}
	to, connect := string(f[1]), strings.EqualFold(string(f[0]), http.MethodConnect)
	if !connect && (request || to[0] == '/') { // HTTP/0.9 names no version
		if err := sc.address(string(f[0]), to); err != nil {
			return "", err
		}
	}
	if connect && (request || to[0] != '{') { // NATS sends JSON
		return sc.host(to)
	}
	if _, rest, ok := strings.Cut(to, "://"); ok && !strings.ContainsAny(to[:len(to)-len(rest)-3], "/?#") {
		if i := strings.IndexAny(rest, `/\?#`); i >= 0 {
			rest = rest[:i]
		}
		return sc.host(rest[strings.LastIndex(rest, "@")+1:])
	}
	return "", nil
}

// address holds the first line of a request to the addresses the program excludes and
// to the delete rule.
func (sc *screen) address(method, to string) error {
	u, err := url.Parse(to)
	if err != nil {
		path, query, _ := strings.Cut(to, "?")
		u = &url.URL{Path: path, RawQuery: query}
	}
	if u.Host == "" {
		u.Scheme, u.Host = "http", sc.t.String()
	}
	if err := sc.s.checkRequest(u); err != nil {
		return worded(err.Error())
	}
	if why := sc.s.deletes(method, u, nil); why != "" {
		return worded(why)
	}
	return nil
}

func (sc *screen) host(v string) (string, error) {
	host, port := v, sc.t.port
	if h, p, err := net.SplitHostPort(v); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	host = strings.Trim(host, "[]")
	return host, sc.s.check(host, port)
}

// helloLen is how much of a TLS ClientHello tells it from other data.
const helloLen = 11

const noHello = -1 << 20

// findHello is where in b a ClientHello starts, noHello for nowhere. A negative
// value is one that began in last, which was sent on already.
func findHello(last, b []byte) int {
	all := append(last[:len(last):len(last)], b...)
	for i := 0; i < len(all); i++ {
		j := bytes.IndexByte(all[i:], 0x16)
		if j < 0 {
			break
		}
		if i += j; isHello(all[i:]) {
			return i - len(last)
		}
	}
	return noHello
}

func isHello(b []byte) bool {
	if len(b) < 6 || b[0] != 0x16 || b[1] != 3 || b[2] > 4 || b[5] != 1 {
		return false
	}
	if b[3] == 0 && b[4] < 6 {
		return true // cut into tiny records
	}
	return len(b) >= helloLen && b[6] <= 1 && b[9] == 3 && b[10] <= 4
}

// clientFirst waits for the first byte of either side and reports whether it was
// the client's. In SSH and mail the server speaks first, in HTTP and TLS never.
func clientFirst(c, up *peeked) bool {
	spoke := make(chan bool, 2)
	go func() { _, _ = c.r.Peek(1); spoke <- true }()
	go func() { _, _ = up.r.Peek(1); spoke <- false }()
	client := <-spoke
	other := up
	if !client {
		other = c
	}
	_ = other.SetReadDeadline(time.Unix(1, 0))
	<-spoke
	_ = other.SetReadDeadline(time.Time{})
	return client
}
