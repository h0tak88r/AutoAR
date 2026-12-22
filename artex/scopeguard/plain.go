package scopeguard

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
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

// webSocket opens a WebSocket over plain HTTP.
func (s *slot) webSocket(w http.ResponseWriter, r *http.Request, c *plainConn) {
	if err := s.checkRequest(r.URL); err != nil {
		proxyRefusal(w, err.Error())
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
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		if up, err = s.dial(r.Context(), c.t); err != nil {
			s.dialFailed(w, c.t, err)
			return
		}
	}
	if s.recorder() != nil {
		rc, err := s.connectRecorder(c.t, up)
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

// relayRaw is relay for a connection only the screen reads.
func (s *slot) relayRaw(c *peeked, up net.Conn, t target, isHTTP bool) int64 {
	sc := &screen{s: s, t: t, http: isHTTP}
	return relayWith(c, up, func() (int64, error) { return sc.copy(up, c) })
}
