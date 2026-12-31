package oob

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxDNSUDPPacketBytes  = 4096
	maxDNSUDPReplyBytes   = 512
	maxDNSTCPMessageBytes = 4096
	maxDNSNameWireBytes   = 255
	maxDNSLabelBytes      = 63
	maxDNSPointerJumps    = 16
	maxDNSTCPConcurrent   = 64
	maxDNSTCPQueriesConn  = 8
	dnsIODeadline         = 5 * time.Second
	dnsAnswerTTL          = 60
	dnsEphemeralBindTries = 5

	dnsHeaderLen = 12

	dnsClassIN uint16 = 1

	dnsTypeA     uint16 = 1
	dnsTypeNS    uint16 = 2
	dnsTypeCNAME uint16 = 5
	dnsTypeSOA   uint16 = 6
	dnsTypeMX    uint16 = 15
	dnsTypeTXT   uint16 = 16
	dnsTypeAAAA  uint16 = 28
	dnsTypeSRV   uint16 = 33
	dnsTypeANY   uint16 = 255

	dnsFlagQR uint16 = 0x8000
	dnsFlagAA uint16 = 0x0400
	dnsFlagTC uint16 = 0x0200
	dnsFlagRD uint16 = 0x0100

	dnsRcodeNoError  uint16 = 0
	dnsRcodeFormErr  uint16 = 1
	dnsRcodeNXDomain uint16 = 3
)

var errDNSFormErr = errors.New("malformed DNS message")

// DNSListener is a pure-Go, opt-in RFC 1035 UDP+TCP authoritative callback
// listener backed by an OOB Store.
type DNSListener struct {
	store        *Store
	domain       string
	domainLabels []string
	answerIPv4   netip.Addr
	answerIPv6   netip.Addr

	udp net.PacketConn
	tcp net.Listener

	tcpSem      chan struct{}
	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
	isClosed    bool

	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

// StartDNS binds both UDP and TCP on cfg.DNSAddr and serves authoritative OOB
// callbacks under cfg.DNSDomain until Close.
func StartDNS(store *Store, cfg Config) (*DNSListener, error) {
	if store == nil {
		return nil, errors.New("oob dns listener requires a store")
	}
	addr := strings.TrimSpace(cfg.DNSAddr)
	if addr == "" {
		return nil, errors.New("oob dns listener address is required")
	}
	domain, err := normalizeDNSDomain(cfg.DNSDomain)
	if err != nil {
		return nil, err
	}
	v4 := cfg.DNSAnswerIPv4
	v6 := cfg.DNSAnswerIPv6
	if !v4.IsValid() && !v6.IsValid() {
		v4 = defaultDNSAnswerIPv4
		v6 = defaultDNSAnswerIPv6
	}
	if v4.IsValid() && (!v4.Is4() || v4.Zone() != "") {
		return nil, fmt.Errorf("invalid IPv4 DNS answer address %q", v4.String())
	}
	if v6.IsValid() && (!v6.Is6() || v6.Is4In6() || v6.Zone() != "") {
		return nil, fmt.Errorf("invalid IPv6 DNS answer address %q", v6.String())
	}

	udpConn, tcpLn, err := bindDNSUDPAndTCP(addr)
	if err != nil {
		return nil, err
	}

	l := &DNSListener{
		store:        store,
		domain:       domain,
		domainLabels: strings.Split(domain, "."),
		answerIPv4:   v4,
		answerIPv6:   v6,
		udp:          udpConn,
		tcp:          tcpLn,
		tcpSem:       make(chan struct{}, maxDNSTCPConcurrent),
		activeConns:  map[net.Conn]struct{}{},
		closed:       make(chan struct{}),
	}

	l.wg.Add(2)
	go l.serveUDP()
	go l.serveTCP()
	return l, nil
}

// StartDNSFromEnv starts the DNS listener only when ConfigFromEnv reports an
// enabled DNS configuration. Disabled or absent configuration returns
// (nil, cfg, false, nil) and opens no port.
func StartDNSFromEnv(store *Store) (*DNSListener, Config, bool, error) {
	cfg, enabled, err := ConfigFromEnv()
	if err != nil || !enabled || !cfg.DNSEnabled() {
		return nil, cfg, false, err
	}
	l, err := StartDNS(store, cfg)
	if err != nil {
		return nil, cfg, false, err
	}
	return l, cfg, true, nil
}

func bindDNSUDPAndTCP(addr string) (net.PacketConn, net.Listener, error) {
	_, port, splitErr := net.SplitHostPort(addr)
	attempts := 1
	if splitErr == nil && port == "0" {
		attempts = dnsEphemeralBindTries
	}
	var lastErr error
	for range attempts {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		target := addr
		if splitErr == nil && port == "0" {
			target = pc.LocalAddr().String()
		}
		ln, err := net.Listen("tcp", target)
		if err != nil {
			_ = pc.Close()
			lastErr = err
			continue
		}
		return pc, ln, nil
	}
	return nil, nil, lastErr
}

// Addr returns the bound UDP listener address (which matches TCPAddr).
func (l *DNSListener) Addr() string {
	if l == nil || l.udp == nil {
		return ""
	}
	return l.udp.LocalAddr().String()
}

// TCPAddr returns the bound TCP listener address.
func (l *DNSListener) TCPAddr() string {
	if l == nil || l.tcp == nil {
		return ""
	}
	return l.tcp.Addr().String()
}

// Domain returns the normalized authoritative DNS zone served by this listener.
func (l *DNSListener) Domain() string {
	if l == nil {
		return ""
	}
	return l.domain
}

// Close shuts down both UDP and TCP listeners, closes active TCP connections,
// and waits for all background goroutines to exit.
func (l *DNSListener) Close() error {
	if l == nil {
		return nil
	}
	var firstErr error
	l.closeOnce.Do(func() {
		l.connsMu.Lock()
		l.isClosed = true
		close(l.closed)
		for conn := range l.activeConns {
			_ = conn.Close()
		}
		l.connsMu.Unlock()

		if l.udp != nil {
			if err := l.udp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				firstErr = err
			}
		}
		if l.tcp != nil {
			if err := l.tcp.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
				firstErr = err
			}
		}
	})
	l.wg.Wait()
	return firstErr
}

func (l *DNSListener) serveUDP() {
	defer l.wg.Done()
	buf := make([]byte, maxDNSUDPPacketBytes)
	for {
		n, addr, err := l.udp.ReadFrom(buf)
		if err != nil {
			select {
			case <-l.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 || addr == nil {
			continue
		}
		resp, ok := l.handlePacket(buf[:n], addr.String(), false)
		if !ok || len(resp) == 0 {
			continue
		}
		_ = l.udp.SetWriteDeadline(time.Now().Add(dnsIODeadline))
		_, _ = l.udp.WriteTo(resp, addr)
	}
}

func (l *DNSListener) serveTCP() {
	defer l.wg.Done()
	for {
		conn, err := l.tcp.Accept()
		if err != nil {
			select {
			case <-l.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case l.tcpSem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		l.connsMu.Lock()
		if l.isClosed {
			l.connsMu.Unlock()
			_ = conn.Close()
			<-l.tcpSem
			return
		}
		l.activeConns[conn] = struct{}{}
		l.wg.Add(1)
		l.connsMu.Unlock()

		go l.handleTCPConn(conn)
	}
}

func (l *DNSListener) handleTCPConn(conn net.Conn) {
	defer func() {
		l.connsMu.Lock()
		delete(l.activeConns, conn)
		l.connsMu.Unlock()
		_ = conn.Close()
		<-l.tcpSem
		l.wg.Done()
	}()

	var lenBuf [2]byte
	for range maxDNSTCPQueriesConn {
		_ = conn.SetDeadline(time.Now().Add(dnsIODeadline))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > maxDNSTCPMessageBytes {
			return
		}
		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		resp, ok := l.handlePacket(payload, conn.RemoteAddr().String(), true)
		if !ok || len(resp) == 0 || len(resp) > maxDNSTCPMessageBytes {
			return
		}
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

type dnsQuestion struct {
	id     uint16
	flags  uint16
	labels []string
	qtype  uint16
	qclass uint16
}

func (l *DNSListener) handlePacket(pkt []byte, remoteAddr string, isTCP bool) ([]byte, bool) {
	if len(pkt) < dnsHeaderLen {
		return nil, false
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	// Ignore response packets (QR=1) to prevent DNS amplification/reflection loops.
	if flags&dnsFlagQR != 0 {
		return nil, false
	}
	q, err := parseDNSQuery(pkt)
	if err != nil {
		return buildDNSErrorResponse(id, flags, dnsRcodeFormErr), true
	}

	token, inZone := l.extractTokenFromLabels(q.labels)
	if !inZone || token == "" || !l.store.ValidToken(token) {
		return buildDNSResponse(q, dnsRcodeNXDomain, netip.Addr{}, netip.Addr{}, isTCP), true
	}

	qname := strings.Join(q.labels, ".")
	l.store.RecordDNSCallback(token, dnsTypeName(q.qtype), qname, remoteAddr)
	return buildDNSResponse(q, dnsRcodeNoError, l.answerIPv4, l.answerIPv6, isTCP), true
}

func (l *DNSListener) extractTokenFromLabels(labels []string) (string, bool) {
	if len(labels) <= len(l.domainLabels) {
		return "", false
	}
	zoneStart := len(labels) - len(l.domainLabels)
	for i := range l.domainLabels {
		if !strings.EqualFold(labels[zoneStart+i], l.domainLabels[i]) {
			return "", false
		}
	}
	for i := zoneStart - 1; i >= 0; i-- {
		if canon, ok := CanonicalToken(labels[i]); ok {
			return canon, true
		}
	}
	return "", true
}

func parseDNSQuery(pkt []byte) (dnsQuestion, error) {
	if len(pkt) < dnsHeaderLen || len(pkt) > maxDNSUDPPacketBytes {
		return dnsQuestion{}, errDNSFormErr
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	flags := binary.BigEndian.Uint16(pkt[2:4])
	opcode := (flags >> 11) & 0x0F
	qdcount := binary.BigEndian.Uint16(pkt[4:6])
	ancount := binary.BigEndian.Uint16(pkt[6:8])
	nscount := binary.BigEndian.Uint16(pkt[8:10])
	arcount := binary.BigEndian.Uint16(pkt[10:12])
	if opcode != 0 || qdcount != 1 {
		return dnsQuestion{}, errDNSFormErr
	}
	labels, nextOffset, err := parseDNSName(pkt, dnsHeaderLen)
	if err != nil {
		return dnsQuestion{}, err
	}
	if nextOffset+4 > len(pkt) {
		return dnsQuestion{}, errDNSFormErr
	}
	qtype := binary.BigEndian.Uint16(pkt[nextOffset : nextOffset+2])
	qclass := binary.BigEndian.Uint16(pkt[nextOffset+2 : nextOffset+4])

	// Validate all declared resource records (including EDNS0 OPT in ARCOUNT)
	// before accepting the query so truncated or malformed packets return FORMERR
	// without recording an interaction.
	pos := nextOffset + 4
	totalRRs := int(ancount) + int(nscount) + int(arcount)
	if totalRRs > maxDNSUDPPacketBytes/11 {
		return dnsQuestion{}, errDNSFormErr
	}
	for range totalRRs {
		_, afterName, err := parseDNSName(pkt, pos)
		if err != nil {
			return dnsQuestion{}, errDNSFormErr
		}
		if afterName+10 > len(pkt) {
			return dnsQuestion{}, errDNSFormErr
		}
		rdlen := int(binary.BigEndian.Uint16(pkt[afterName+8 : afterName+10]))
		pos = afterName + 10 + rdlen
		if pos > len(pkt) {
			return dnsQuestion{}, errDNSFormErr
		}
	}
	return dnsQuestion{
		id:     id,
		flags:  flags,
		labels: labels,
		qtype:  qtype,
		qclass: qclass,
	}, nil
}

func parseDNSName(pkt []byte, offset int) ([]string, int, error) {
	pos := offset
	nextOffset := -1
	jumps := 0
	totalWire := 0
	var visited [maxDNSUDPPacketBytes]bool
	var labels []string

	for {
		if pos < 0 || pos >= len(pkt) || pos >= len(visited) {
			return nil, 0, errDNSFormErr
		}
		if visited[pos] {
			return nil, 0, errDNSFormErr
		}
		visited[pos] = true

		length := int(pkt[pos])
		if length == 0 {
			totalWire++
			if totalWire > maxDNSNameWireBytes {
				return nil, 0, errDNSFormErr
			}
			if nextOffset < 0 {
				nextOffset = pos + 1
			}
			return labels, nextOffset, nil
		}
		if length&0xC0 == 0xC0 {
			if pos+1 >= len(pkt) {
				return nil, 0, errDNSFormErr
			}
			ptr := int(binary.BigEndian.Uint16(pkt[pos:pos+2]) & 0x3FFF)
			// RFC 1035 §4.1.4 pointers must point to a prior occurrence after the header.
			if ptr < dnsHeaderLen || ptr >= len(pkt) || ptr >= pos || visited[ptr] {
				return nil, 0, errDNSFormErr
			}
			if nextOffset < 0 {
				nextOffset = pos + 2
			}
			jumps++
			if jumps > maxDNSPointerJumps {
				return nil, 0, errDNSFormErr
			}
			pos = ptr
			continue
		}
		if length&0xC0 != 0 || length > maxDNSLabelBytes {
			return nil, 0, errDNSFormErr
		}
		if pos+1+length > len(pkt) {
			return nil, 0, errDNSFormErr
		}
		totalWire += 1 + length
		if totalWire > maxDNSNameWireBytes {
			return nil, 0, errDNSFormErr
		}
		labels = append(labels, string(pkt[pos+1:pos+1+length]))
		pos += 1 + length
	}
}

func buildDNSErrorResponse(id, reqFlags, rcode uint16) []byte {
	out := make([]byte, dnsHeaderLen)
	respFlags := dnsFlagQR | dnsFlagAA | (reqFlags & dnsFlagRD) | (rcode & 0x000F)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	return out
}

func buildDNSResponse(q dnsQuestion, rcode uint16, v4, v6 netip.Addr, isTCP bool) []byte {
	out := make([]byte, dnsHeaderLen, 128)
	respFlags := dnsFlagQR | dnsFlagAA | (q.flags & dnsFlagRD) | (rcode & 0x000F)
	binary.BigEndian.PutUint16(out[0:2], q.id)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1

	// Question section (uncompressed, clean QNAME).
	for _, label := range q.labels {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	out = binary.BigEndian.AppendUint16(out, q.qtype)
	out = binary.BigEndian.AppendUint16(out, q.qclass)

	var ancount uint16
	if rcode == dnsRcodeNoError && q.qclass == dnsClassIN {
		switch q.qtype {
		case dnsTypeA:
			if v4.IsValid() && v4.Is4() {
				ip4 := v4.As4()
				out = appendDNSAnswerRR(out, dnsTypeA, dnsClassIN, dnsAnswerTTL, ip4[:])
				ancount = 1
			}
		case dnsTypeAAAA:
			if v6.IsValid() && v6.Is6() {
				ip6 := v6.As16()
				out = appendDNSAnswerRR(out, dnsTypeAAAA, dnsClassIN, dnsAnswerTTL, ip6[:])
				ancount = 1
			}
		case dnsTypeTXT:
			rdata := []byte{2, 'o', 'k'}
			out = appendDNSAnswerRR(out, dnsTypeTXT, dnsClassIN, dnsAnswerTTL, rdata)
			ancount = 1
		}
	}
	binary.BigEndian.PutUint16(out[6:8], ancount)

	if !isTCP && len(out) > maxDNSUDPReplyBytes {
		out = out[:maxDNSUDPReplyBytes]
		binary.BigEndian.PutUint16(out[2:4], respFlags|dnsFlagTC)
		binary.BigEndian.PutUint16(out[6:8], 0)
	}
	return out
}

func appendDNSAnswerRR(dst []byte, rtype, rclass uint16, ttl uint32, rdata []byte) []byte {
	// Compression pointer to QNAME at offset 12 (0xC00C).
	dst = append(dst, 0xC0, 0x0C)
	dst = binary.BigEndian.AppendUint16(dst, rtype)
	dst = binary.BigEndian.AppendUint16(dst, rclass)
	dst = binary.BigEndian.AppendUint32(dst, ttl)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(rdata)))
	dst = append(dst, rdata...)
	return dst
}

func dnsTypeName(qtype uint16) string {
	switch qtype {
	case dnsTypeA:
		return "A"
	case dnsTypeNS:
		return "NS"
	case dnsTypeCNAME:
		return "CNAME"
	case dnsTypeSOA:
		return "SOA"
	case dnsTypeMX:
		return "MX"
	case dnsTypeTXT:
		return "TXT"
	case dnsTypeAAAA:
		return "AAAA"
	case dnsTypeSRV:
		return "SRV"
	case dnsTypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}
