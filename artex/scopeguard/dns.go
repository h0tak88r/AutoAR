package scopeguard

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Autumn-27/artex/sandbox"
)

// systemResolver is the first name server of the container.
func systemResolver() string {
	b, _ := os.ReadFile("/etc/resolv.conf")
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && f[0] == "nameserver" {
			return net.JoinHostPort(f[1], "53")
		}
	}
	return "127.0.0.11:53"
}

func (s *slot) serveDNS(pc net.PacketConn) {
	b := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		q := append([]byte(nil), b[:n]...)
		go func() {
			if a := s.answer(q, "udp"); a != nil {
				_, _ = pc.WriteTo(a, from)
			}
		}()
	}
}

// serveDNSStream is DNS over TCP: messages with their length in front.
func (s *slot) serveDNSStream(c net.Conn) {
	defer c.Close()
	for {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		q, err := readDNS(c)
		if err != nil {
			return
		}
		a := s.answer(q, "tcp")
		if a == nil {
			return
		}
		if _, err := c.Write(frameDNS(a)); err != nil {
			return
		}
	}
}

func readDNS(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func frameDNS(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
}

// answer asks the container's name server about names in scope and refuses all
// others: a lookup reaches the name servers of the domain it asks about. It
// returns nil for a message that is no query.
func (s *slot) answer(q []byte, network string) []byte {
	var p dnsmessage.Parser
	head, err := p.Start(q)
	if err != nil || head.Response {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	reply := func(code dnsmessage.RCode) []byte {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: head.ID, Response: true, OpCode: head.OpCode,
			RecursionDesired: head.RecursionDesired, RecursionAvailable: true, RCode: code},
			Questions: []dnsmessage.Question{question}}
		b, _ := m.Pack()
		return b
	}
	// One question only: a second one would be passed on unread.
	if _, err := p.Question(); !errors.Is(err, dnsmessage.ErrSectionDone) || head.OpCode != 0 {
		return reply(dnsmessage.RCodeFormatError)
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	if question.Type == dnsmessage.TypePTR || strings.HasSuffix(name, ".arpa") {
		return reply(dnsmessage.RCodeRefused) // scanners ask these by themselves
	}
	if err := s.check(name, sandbox.AnyPort); err != nil {
		s.refuse(name, 53, "dns", err)
		return reply(dnsmessage.RCodeRefused)
	}
	a, err := s.ask(q, network)
	if err != nil {
		return reply(dnsmessage.RCodeServerFailure)
	}
	s.remember(name, s.reachable(a))
	return a
}

// ask passes a query on as it is.
func (s *slot) ask(q []byte, network string) ([]byte, error) {
	c, err := net.DialTimeout(network, s.g.cfg.Resolver, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if network == "tcp" {
		if _, err := c.Write(frameDNS(q)); err != nil {
			return nil, err
		}
		return readDNS(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	return b[:n], err
}

// reachable are the addresses in an answer that a name in scope may lead to.
func (s *slot) reachable(answer []byte) []netip.Addr {
	policy, err := s.scope()
	if err != nil {
		return nil
	}
	var m dnsmessage.Message
	if m.Unpack(answer) != nil {
		return nil
	}
	var out []netip.Addr
	for _, r := range m.Answers {
		var a netip.Addr
		switch b := r.Body.(type) {
		case *dnsmessage.AResource:
			a = netip.AddrFrom4(b.A)
		case *dnsmessage.AAAAResource:
			a = netip.AddrFrom16(b.AAAA).Unmap()
		default:
			continue
		}
		if policy.AddrAllowed(a, sandbox.AnyPort) {
			out = append(out, a)
		}
	}
	return out
}
