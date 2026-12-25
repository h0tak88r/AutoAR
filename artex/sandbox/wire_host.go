package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"sync"
)

// net/http replaces the Host of a request for an absolute URL by the host of
// that URL and drops the header before a handler runs, so
// `curl -H "Host: app.example" http://203.0.113.10/` reached the target as a
// request for 203.0.113.10. The HTTP proxy therefore keeps the bytes net/http
// reads from a client connection, and reads the Host the client sent from them.

// wireListener hands out connections that keep the head of each request.
type wireListener struct{ net.Listener }

func (l wireListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &wireConn{Conn: c}, nil
}

type wireConnKey struct{}

// withWireConn is the ConnContext of the HTTP proxy.
func withWireConn(ctx context.Context, c net.Conn) context.Context {
	if wc, ok := c.(*wireConn); ok {
		return context.WithValue(ctx, wireConnKey{}, wc)
	}
	return ctx
}

// wireConn copies what net/http reads. It hands every byte on as it arrives and
// never waits for the end of a head, so the deadlines of the server hold as they
// do without it. The copy stays bounded: net/http limits a head, and the handler
// drops the head and the body that follows it before it reads that body.
type wireConn struct {
	net.Conn
	mu   sync.Mutex // the server reads in the background while a handler runs
	head []byte     // read since the end of the last request
	skip int64      // bytes of the current body still to come
	off  bool
}

func (c *wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > 0 && !c.off {
		body := min(c.skip, int64(n))
		c.skip -= body
		c.head = append(c.head, p[body:n]...)
	}
	return n, err
}

// stop ends the copy: the connection carries a tunnel now, or closes.
func (c *wireConn) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.off, c.head = true, nil
}

// next returns the Host lines of r, the request net/http has just parsed, and
// moves on to the one after it. The head is parsed as net/http parsed it, and the
// length of the body is the one net/http found. last is set when that length is
// unknown (a chunked body): the connection must close after the answer.
func (c *wireConn) next(r *http.Request) (host []string, last bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// net/http skips a line end that an old client sends after a POST body.
	head := bytes.TrimLeft(c.head, "\r\n")
	src := bytes.NewReader(head)
	br := bufio.NewReader(src)
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err == nil && line != r.Method+" "+r.RequestURI+" "+r.Proto {
		err = errors.New("another request line")
	}
	var header textproto.MIMEHeader
	if err == nil {
		header, err = tp.ReadMIMEHeader()
	}
	if err != nil || r.ContentLength < 0 {
		c.off, c.head = true, nil
		return header["Host"], true, err
	}
	rest := head[len(head)-src.Len()-br.Buffered():]
	body := min(r.ContentLength, int64(len(rest)))
	c.skip = r.ContentLength - body
	c.head = slices.Clone(rest[body:])
	return header["Host"], false, nil
}

// hostOverride returns the Host that r carried on the wire when it is not the
// host of its URL, and "" otherwise. When it returns an error the request must be
// refused: sending it with another Host than the client's would answer for the
// wrong virtual host.
func hostOverride(w http.ResponseWriter, r *http.Request) (string, error) {
	c, ok := r.Context().Value(wireConnKey{}).(*wireConn)
	if !ok {
		return "", nil
	}
	host, last, err := c.next(r)
	if last {
		w.Header().Set("Connection", "close")
	}
	switch {
	case err != nil:
		return "", errors.New("the Host header of the request could not be read")
	case r.Method == http.MethodConnect || len(host) == 0 || host[0] == r.URL.Host:
		return "", nil
	case host[0] == "":
		return "", errors.New("a request with an empty Host header cannot be sent through this proxy")
	}
	return host[0], nil
}

// recorderHost returns the Host that the recording proxy puts in the credentials
// of a request it sends back through the direct leg.
func recorderHost(proxyAuthorization string) string {
	scheme, enc, ok := strings.Cut(proxyAuthorization, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	dec, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	user, host, _ := strings.Cut(string(dec), ":")
	if user != HostOverrideUser {
		return ""
	}
	return host
}
