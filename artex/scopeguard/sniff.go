package scopeguard

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"
)

// hello is what the first bytes of a connection say.
type hello struct {
	tls, http bool
	valid     bool   // the HTTP request can be read
	unclear   string // TLS that hides which host it is for: the reason to refuse it
	closed    bool   // the client left without sending anything
	web       bool   // the TLS handshake offers HTTP
	name      string // the host in the TLS handshake or the Host header
}

// tlsOnly are the ports of mail, directory, chat and queue servers that speak TLS
// from the first byte. The recording proxy waits for an HTTP request there, which
// never comes, so a client that does not offer HTTP is connected directly.
var tlsOnly = map[int]bool{465: true, 563: true, 636: true, 853: true, 989: true, 990: true, 992: true, 993: true, 995: true,
	3269: true, 5061: true, 5223: true, 5671: true, 6697: true, 8883: true}

// sniff looks at the first bytes of c without taking them. A client that stays
// silent for wait expects the server to speak first.
func sniff(c *peeked, wait time.Duration) hello {
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	_ = c.SetReadDeadline(time.Now().Add(wait))
	first, err := c.r.Peek(1)
	if err != nil {
		return hello{closed: !errors.Is(err, os.ErrDeadlineExceeded)}
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	switch {
	case first[0] >= 0x14 && first[0] <= 0x18, first[0] >= 0x80:
		head, _ := c.r.Peek(4)
		if len(head) < 4 {
			return hello{}
		}
		if head[0] == 0x16 && head[1] == 3 && head[2] <= 3 {
			return sniffTLS(c)
		}
		if head[0] < 0x80 && head[1] == 3 || head[0] >= 0x80 && head[2] == 1 && head[3] <= 3 {
			// Servers take it for the start of TLS, the recording proxy does not.
			return hello{tls: true, unclear: "it starts TLS in a way that cannot be checked"}
		}
	case first[0] >= 'A' && first[0] <= 'Z' || first[0] >= 'a' && first[0] <= 'z':
		return sniffHTTP(c.r)
	}
	return hello{}
}

// sniffTLS reads the handshake a client begins.
func sniffTLS(c *peeked) hello {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	h := hello{tls: true, unclear: "its TLS handshake cannot be read"}
	// The recording proxy reads the handshake with the same parser.
	_ = tls.Server(&peekConn{Conn: c.Conn, r: c.r}, &tls.Config{
		GetConfigForClient: func(i *tls.ClientHelloInfo) (*tls.Config, error) {
			h = hello{tls: true, name: i.ServerName, web: slices.ContainsFunc(i.SupportedProtos, func(p string) bool {
				return p == "h2" || strings.HasPrefix(p, "http/")
			})}
			return nil, errors.New("only looking")
		},
	}).Handshake()
	if h.unclear != "" {
		if _, err := c.r.Peek(c.r.Buffered() + 1); errors.Is(err, io.EOF) {
			return hello{closed: true}
		}
	}
	return h
}

func sniffHTTP(r *bufio.Reader) hello {
	for {
		b, _ := r.Peek(r.Buffered())
		if line, _, ok := bytes.Cut(b, []byte("\n")); ok {
			if !bytes.Contains(line, []byte(" HTTP/")) {
				return hello{}
			}
			if req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b))); err == nil {
				h := hello{http: true, valid: servable(req), name: strings.Trim(req.Host, "[]")}
				if host, _, err := net.SplitHostPort(req.Host); err == nil {
					h.name = host
				}
				return h
			}
			if bytes.Contains(b, []byte("\n\r\n")) || bytes.Contains(b, []byte("\n\n")) {
				return hello{http: true} // malformed on purpose, as some tests are
			}
		} else if len(b) > 8<<10 || bytes.ContainsFunc(b, func(r rune) bool { return r < ' ' && r != '\t' && r != '\r' }) {
			return hello{} // AMQP, Java RMI and others begin with letters too
		}
		if _, err := r.Peek(len(b) + 1); err != nil {
			return hello{http: bytes.Contains(b, []byte(" HTTP/"))}
		}
	}
}

// servable reports whether net/http passes r on to servePlain. It answers other
// requests by itself, and an agent would take that for the target's answer.
func servable(r *http.Request) bool {
	if r.ProtoMajor != 1 || r.Host == "" && r.ProtoMinor > 0 {
		return false
	}
	if e := r.Header.Get("Expect"); e != "" && !strings.EqualFold(e, "100-continue") {
		return false
	}
	for k, vs := range r.Header {
		if !httpguts.ValidHeaderFieldName(k) || slices.ContainsFunc(vs, func(v string) bool { return !httpguts.ValidHeaderFieldValue(v) }) {
			return false
		}
	}
	return httpguts.ValidHostHeader(r.Host)
}

// peekConn reads the buffered bytes of r without taking them and writes nowhere.
type peekConn struct {
	net.Conn
	r   *bufio.Reader
	off int
}

func (p *peekConn) Read(b []byte) (int, error) {
	if _, err := p.r.Peek(p.off + 1); err != nil {
		return 0, err
	}
	all, _ := p.r.Peek(p.r.Buffered())
	n := copy(b, all[p.off:])
	p.off += n
	return n, nil
}
func (p *peekConn) Write(b []byte) (int, error) { return 0, io.ErrClosedPipe }
func (p *peekConn) Close() error                { return nil }
