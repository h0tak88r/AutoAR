package scopeguard

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
)

// plainConn is a connection on which a program speaks plain HTTP to t. Its
// requests are read one by one and each is sent on as if it had come through the
// proxy, so none passes unread: the recording proxy hands over a connection as it
// is when it cannot make out the first request.
type plainConn struct {
	*peeked
	t target

	mu    sync.Mutex
	ready net.Conn // open and with a turn taken; for the first request
}

type plainKey struct{}

func (c *plainConn) take() net.Conn {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.ready
	c.ready = nil
	return r
}

func (c *plainConn) Close() error {
	if r := c.take(); r != nil {
		_ = r.Close()
	}
	return c.peeked.Close()
}

func (s *slot) plainServer() *http.Server {
	return &http.Server{Handler: http.HandlerFunc(s.servePlain), ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, plainKey{}, c) }}
}

func (s *slot) servePlain(w http.ResponseWriter, r *http.Request) {
	c := r.Context().Value(plainKey{}).(*plainConn)
	if r.Method == http.MethodConnect {
		http.Error(w, "the scope guard passes no CONNECT on to a host", http.StatusNotImplemented)
		return
	}
	u := *r.URL
	if u.Scheme = "http"; u.Host == "" {
		u.Host = r.Host
	}
	if u.Host == "" {
		u.Host = strings.TrimSuffix(c.t.String(), ":80")
	}
	r.URL = &u
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.webSocket(w, r, c)
		return
	}
	s.forward(w, r, c.t, c)
}

// webSocket opens a WebSocket over plain HTTP. The recording proxy asks its gate
// about no such handshake and sends one of its own in its place, so the rules are
// asked here and the client's header lines are put back (handshake).
func (s *slot) webSocket(w http.ResponseWriter, r *http.Request, c *plainConn) {
	if err := s.checkRequest(r.URL); err != nil {
		proxyRefusal(w, err.Error())
		return
	}
	if why := s.deletes(r.Method, r.URL, r.Header); why != "" {
		proxyRefusal(w, why)
		return
	}
	if err := intercept.Identify(r.Context(), s.taskID(), s.owner.ConversationID, r.Header); err != nil {
		paceRefusal(w, err)
		return
	}
	if _, ok := r.Header["User-Agent"]; !ok {
		r.Header.Set("User-Agent", "") // or Write adds its own
	}
	var head bytes.Buffer
	if err := r.Write(&head); err != nil || head.Len() > 4000 {
		// The recording proxy looks at the first 4096 bytes only.
		http.Error(w, "the headers are too large for a WebSocket", http.StatusRequestHeaderFieldsTooLarge)
		return
	}
	up := c.take()
	if up == nil {
		var err error
		if err = s.pace(r.Context(), c.t.host); err != nil {
			paceRefusal(w, err)
			return
		}
		if up, err = s.dial(r.Context(), c.t); err != nil {
			s.dialFailed(w, c.t, err)
			return
		}
	}
	if s.recorder() != nil {
		rc, err := s.recordTunnel(c.t, &handshake{Conn: up, r: r.Clone(r.Context())})
		if err != nil {
			up.Close()
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		up = rc
	}
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		up.Close()
		return
	}
	if _, err := up.Write(head.Bytes()); err != nil {
		up.Close()
		conn.Close()
		return
	}
	n := s.relayRaw(&peeked{conn, buf.Reader}, up, c.t, false)
	s.log(c.t.host, c.t.port, c.t.addrString(), "websocket", "allow", n)
}

// handshake is a connection to a host whose first request, the handshake of the
// recording proxy, goes out as the client's r.
type handshake struct {
	net.Conn
	r *http.Request
}

func (c *handshake) CloseWrite() error { return closeWrite(c.Conn) }

func (c *handshake) Write(b []byte) (int, error) {
	r := c.r
	if r == nil {
		return c.Conn.Write(b)
	}
	c.r = nil
	own, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return 0, err
	}
	for k := range r.Header {
		if strings.HasPrefix(k, "Sec-Websocket-") {
			r.Header.Del(k) // what the proxy does not know it cannot take part in
		}
	}
	r.Header.Set("Sec-Websocket-Key", own.Header.Get("Sec-Websocket-Key"))
	r.Header.Set("Sec-Websocket-Version", own.Header.Get("Sec-Websocket-Version"))
	var head bytes.Buffer
	if err := r.Write(&head); err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(head.Bytes()); err != nil {
		return 0, err
	}
	return len(b), nil
}

// relayRaw is relay for a connection only the screen reads.
func (s *slot) relayRaw(c *peeked, up net.Conn, t target, isHTTP bool) int64 {
	sc := &screen{s: s, t: t, http: isHTTP}
	return relayWith(c, up, func() (int64, error) { return sc.copy(up, c) })
}
