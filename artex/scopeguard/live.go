package scopeguard

import (
	"net"
	"time"
)

// liveConn is an open connection to a host. It ends when the host is no longer
// allowed: when the hunt is paused or over, or its scope has changed.
type liveConn struct {
	net.Conn
	s *slot
	t target
}

func (c *liveConn) CloseWrite() error { return closeWrite(c.Conn) }

func (c *liveConn) Close() error {
	c.s.mu.Lock()
	delete(c.s.live, c)
	c.s.mu.Unlock()
	return c.Conn.Close()
}

// watch keeps an eye on c, a connection to t.
func (s *slot) watch(c net.Conn, t target) net.Conn {
	l := &liveConn{c, s, t}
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
