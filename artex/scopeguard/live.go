package scopeguard

import (
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// silentAfter is how long a host may leave a request without a single byte before it is
// named as silent.
var silentAfter = 3 * time.Second

// liveConn is an open connection to a host. It ends when the host is no longer
// allowed: when the hunt is paused or over, or its scope has changed.
type liveConn struct {
	net.Conn
	s    *slot
	t    target
	sent atomic.Int64 // when the first byte went to the host, in Unix nanoseconds
	got  atomic.Bool  // a byte came back
}

func (c *liveConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.got.Store(true)
	}
	return n, err
}

func (c *liveConn) Write(b []byte) (int, error) {
	c.sent.CompareAndSwap(0, time.Now().UnixNano())
	return c.Conn.Write(b)
}

// noteSilent keeps for the note below a command that c's host took a request and sent
// nothing back: to the program that is a tunnel that opened and a timeout, which look
// like a fault of the proxy. s.mu is held.
func (s *slot) noteSilent(c *liveConn) {
	sent := c.sent.Load()
	if d := time.Since(time.Unix(0, sent)); sent != 0 && !c.got.Load() && d >= silentAfter {
		s.unreached(c.t, fmt.Sprintf("it took the connection and sent nothing back in %d s", int(d.Seconds())))
	}
}

func (c *liveConn) CloseWrite() error { return closeWrite(c.Conn) }

func (c *liveConn) Close() error {
	c.s.mu.Lock()
	if _, open := c.s.live[c]; open {
		c.s.noteSilent(c)
		delete(c.s.live, c)
	}
	c.s.mu.Unlock()
	return c.Conn.Close()
}

// watch keeps an eye on c, a connection to t.
func (s *slot) watch(c net.Conn, t target) net.Conn {
	l := &liveConn{Conn: c, s: s, t: t}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		s.live = map[*liveConn]struct{}{}
		go s.sweep()
	}
	s.live[l] = struct{}{}
	return l
}

// sweep closes connections that are no longer allowed. It ends with the last one.
func (s *slot) sweep() {
	for {
		time.Sleep(time.Second)
		open := map[string][]*liveConn{}
		s.mu.Lock()
		if len(s.live) == 0 {
			s.live = nil
			s.mu.Unlock()
			return
		}
		for c := range s.live {
			open[c.t.String()] = append(open[c.t.String()], c)
		}
		s.mu.Unlock()
		for _, cs := range open {
			t := cs[0].t
			err := s.check(t.host, t.port)
			if err == nil {
				continue
			}
			s.refuse(t.host, t.port, "open-connection", err)
			for _, c := range cs {
				_ = c.Close()
			}
		}
	}
}
