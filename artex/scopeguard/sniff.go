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
	"strings"
	"time"
)

// hello is what the first bytes of a connection say.
type hello struct {
	tls, http bool
	closed    bool   // the client left without sending anything
	name      string // the host in the TLS handshake or the Host header
}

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
	case first[0] == 0x16:
		var h hello
		// The recording proxy reads the handshake with the same parser.
		_ = tls.Server(&peekConn{Conn: c.Conn, r: c.r}, &tls.Config{
			GetConfigForClient: func(i *tls.ClientHelloInfo) (*tls.Config, error) {
				h = hello{tls: true, name: i.ServerName}
				return nil, errors.New("only looking")
			},
		}).Handshake()
		return h
	case first[0] >= 'A' && first[0] <= 'Z' || first[0] >= 'a' && first[0] <= 'z':
		return sniffHTTP(c.r)
	}
	return hello{}
}

func sniffHTTP(r *bufio.Reader) hello {
	for {
		b, _ := r.Peek(r.Buffered())
		if line, _, ok := bytes.Cut(b, []byte("\n")); ok {
			if !bytes.Contains(line, []byte(" HTTP/")) {
				return hello{}
			}
			if req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b))); err == nil {
				h := hello{http: true, name: strings.Trim(req.Host, "[]")}
				if host, _, err := net.SplitHostPort(req.Host); err == nil {
					h.name = host
				}
				return h
			}
			if bytes.Contains(b, []byte("\n\r\n")) || bytes.Contains(b, []byte("\n\n")) {
				return hello{http: true} // malformed on purpose, as some tests are
			}
		} else if len(b) > 8<<10 {
			return hello{}
		}
		if _, err := r.Peek(len(b) + 1); err != nil {
			return hello{http: bytes.Contains(b, []byte(" HTTP/"))}
		}
	}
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
