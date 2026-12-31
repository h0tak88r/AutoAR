package oob

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildTestDNSQuery(id uint16, qname string, qtype, qclass uint16) []byte {
	pkt := make([]byte, dnsHeaderLen, 128)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], dnsFlagRD) // standard query, RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)         // QDCOUNT=1
	trimmed := strings.Trim(qname, ".")
	if trimmed != "" {
		for _, label := range strings.Split(trimmed, ".") {
			pkt = append(pkt, byte(len(label)))
			pkt = append(pkt, label...)
		}
	}
	pkt = append(pkt, 0)
	pkt = binary.BigEndian.AppendUint16(pkt, qtype)
	pkt = binary.BigEndian.AppendUint16(pkt, qclass)
	return pkt
}

func sendUDPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	buf := make([]byte, maxDNSUDPPacketBytes)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	return buf[:n]
}

func sendTCPQuery(t *testing.T, addr string, pkt []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatalf("write tcp len: %v", err)
	}
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write tcp body: %v", err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("read tcp len: %v", err)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read tcp body: %v", err)
	}
	return resp
}

type parsedDNSReply struct {
	id      uint16
	flags   uint16
	rcode   uint16
	qdcount uint16
	ancount uint16
	rtype   uint16
	rclass  uint16
	ttl     uint32
	rdata   []byte
}

func parseTestDNSReply(t *testing.T, resp []byte) parsedDNSReply {
	t.Helper()
	if len(resp) < dnsHeaderLen {
		t.Fatalf("short dns reply: %d bytes", len(resp))
	}
	r := parsedDNSReply{
		id:      binary.BigEndian.Uint16(resp[0:2]),
		flags:   binary.BigEndian.Uint16(resp[2:4]),
		rcode:   binary.BigEndian.Uint16(resp[2:4]) & 0x000F,
		qdcount: binary.BigEndian.Uint16(resp[4:6]),
		ancount: binary.BigEndian.Uint16(resp[6:8]),
	}
	pos := dnsHeaderLen
	for range r.qdcount {
		_, next, err := parseDNSName(resp, pos)
		if err != nil {
			t.Fatalf("reply question parse failed: %v", err)
		}
		if next+4 > len(resp) {
			t.Fatalf("truncated reply question")
		}
		pos = next + 4
	}
	if r.ancount > 0 {
		// Skip answer NAME (pointer or labels).
		if pos+2 > len(resp) {
			t.Fatalf("truncated answer name")
		}
		if resp[pos]&0xC0 == 0xC0 {
			pos += 2
		} else {
			_, next, err := parseDNSName(resp, pos)
			if err != nil {
				t.Fatalf("reply answer name parse failed: %v", err)
			}
			pos = next
		}
		if pos+10 > len(resp) {
			t.Fatalf("truncated answer header")
		}
		r.rtype = binary.BigEndian.Uint16(resp[pos : pos+2])
		r.rclass = binary.BigEndian.Uint16(resp[pos+2 : pos+4])
		r.ttl = binary.BigEndian.Uint32(resp[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(resp) {
			t.Fatalf("truncated answer rdata")
		}
		r.rdata = append([]byte(nil), resp[pos:pos+rdlen]...)
	}
	return r
}

func TestDNSListenerUDPAndTCPValidQueriesRedactionAndCorrelation(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{
		PublicBaseURL: "https://cb.example.test",
		DNSDomain:     "oob.example.test",
		Secret:        []byte("dns-test-secret"),
	})
	if err != nil {
		t.Fatal(err)
	}
	dl, err := StartDNS(st, Config{
		DNSAddr:   "127.0.0.1:0",
		DNSDomain: "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()

	if dl.Addr() == "" || dl.Addr() != dl.TCPAddr() {
		t.Fatalf("expected matching UDP and TCP addresses, got udp=%q tcp=%q", dl.Addr(), dl.TCPAddr())
	}

	probe, err := st.Allocate("101", 9, "blind-xxe")
	if err != nil {
		t.Fatal(err)
	}
	dnsTok := DNSToken(probe.Token)
	if probe.CallbackDomain != dnsTok+".oob.example.test" {
		t.Fatalf("callback domain = %q, want %q", probe.CallbackDomain, dnsTok+".oob.example.test")
	}

	// Outgoing request carries uppercase DNS-safe token form (OOB-<HEX>).
	if !st.IndexOutgoing("101", "ex-dns-1", "POST", "https://app.example.test/xml", "app.example.test:443", "/xml",
		http.Header{"X-Test": []string{"http://" + strings.ToUpper(probe.CallbackDomain)}}, nil) {
		t.Fatal("IndexOutgoing failed to correlate uppercase DNS token")
	}

	// 1. UDP A query for direct <dns_token>.<domain> (mixed case).
	respA := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), buildTestDNSQuery(0x1111, strings.ToUpper(probe.CallbackDomain), dnsTypeA, dnsClassIN)))
	if respA.id != 0x1111 || respA.rcode != dnsRcodeNoError || respA.ancount != 1 || respA.rtype != dnsTypeA || respA.ttl != dnsAnswerTTL {
		t.Fatalf("unexpected A reply: %+v", respA)
	}
	if respA.flags&dnsFlagQR == 0 || respA.flags&dnsFlagAA == 0 || respA.flags&0x0080 != 0 || respA.flags&dnsFlagRD == 0 {
		t.Fatalf("unexpected DNS flags: 0x%04x", respA.flags)
	}
	if gotIP := net.IP(respA.rdata).String(); gotIP != "127.0.0.1" {
		t.Fatalf("A answer IP = %q, want 127.0.0.1", gotIP)
	}

	// 2. TCP AAAA query with nested exfiltrated secret sublabels.
	secretQname := "exfil.supersecret-api-key.prompt-ignore." + dnsTok + ".oob.example.test"
	respAAAA := parseTestDNSReply(t, sendTCPQuery(t, dl.TCPAddr(), buildTestDNSQuery(0x2222, secretQname, dnsTypeAAAA, dnsClassIN)))
	if respAAAA.id != 0x2222 || respAAAA.rcode != dnsRcodeNoError || respAAAA.ancount != 1 || respAAAA.rtype != dnsTypeAAAA {
		t.Fatalf("unexpected AAAA reply: %+v", respAAAA)
	}
	if gotIP := net.IP(respAAAA.rdata).String(); gotIP != "::1" {
		t.Fatalf("AAAA answer IP = %q, want ::1", gotIP)
	}

	// 3. UDP TXT query returns "ok".
	respTXT := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), buildTestDNSQuery(0x3333, "sub."+probe.CallbackDomain, dnsTypeTXT, dnsClassIN)))
	if respTXT.rcode != dnsRcodeNoError || respTXT.ancount != 1 || respTXT.rtype != dnsTypeTXT || string(respTXT.rdata) != "\x02ok" {
		t.Fatalf("unexpected TXT reply: %+v", respTXT)
	}

	// 4. TCP CNAME query returns NOERROR NODATA (0 answers) and still records interaction.
	respCNAME := parseTestDNSReply(t, sendTCPQuery(t, dl.TCPAddr(), buildTestDNSQuery(0x4444, probe.CallbackDomain, dnsTypeCNAME, dnsClassIN)))
	if respCNAME.rcode != dnsRcodeNoError || respCNAME.ancount != 0 {
		t.Fatalf("unexpected CNAME reply: %+v", respCNAME)
	}

	// 5. Also record an HTTP callback on the same probe to verify multi-protocol ConfirmedOrigins.
	if _, ok := st.RecordCallback(dnsTok, "GET", "/oob/"+dnsTok+"/ping", "198.51.100.7:4444"); !ok {
		t.Fatal("HTTP callback using DNS token form was rejected")
	}

	evs := st.InteractionsForToken("101", dnsTok)
	if len(evs) != 5 {
		t.Fatalf("expected 5 interactions (4 DNS + 1 HTTP), got %d: %+v", len(evs), evs)
	}
	for _, ev := range evs {
		if ev.OriginExchangeID != "ex-dns-1" {
			t.Fatalf("interaction missing origin correlation: %+v", ev)
		}
		for _, leaked := range []string{probe.Token, dnsTok, "exfil", "supersecret", "api-key", "prompt-ignore", "127.0.0.1", "198.51.100.7"} {
			if strings.Contains(strings.ToLower(ev.CallbackPath+ev.RemoteIP), strings.ToLower(leaked)) {
				t.Fatalf("interaction leaked %q: %+v", leaked, ev)
			}
		}
	}
	if evs[0].Protocol != "dns" || evs[0].QueryType != "A" || evs[0].CallbackMethod != "DNS:A" || evs[0].CallbackPath != "[token].oob.example.test" {
		t.Fatalf("event 0 = %+v", evs[0])
	}
	if evs[1].Protocol != "dns" || evs[1].QueryType != "AAAA" || evs[1].CallbackMethod != "DNS:AAAA" || evs[1].CallbackPath != "[sub:3].[token].oob.example.test" {
		t.Fatalf("event 1 = %+v", evs[1])
	}
	if evs[2].Protocol != "dns" || evs[2].QueryType != "TXT" || evs[2].CallbackPath != "[sub].[token].oob.example.test" {
		t.Fatalf("event 2 = %+v", evs[2])
	}
	if evs[3].Protocol != "dns" || evs[3].QueryType != "CNAME" || evs[3].CallbackMethod != "DNS:CNAME" {
		t.Fatalf("event 3 = %+v", evs[3])
	}
	if evs[4].Protocol != "http" || evs[4].QueryType != "" || evs[4].CallbackPath != "/oob/[token]/ping" {
		t.Fatalf("event 4 = %+v", evs[4])
	}

	origins := st.ConfirmedOrigins("101")
	if len(origins) != 1 {
		t.Fatalf("confirmed origins = %+v", origins)
	}
	if origins[0].OriginExchangeID != "ex-dns-1" || origins[0].Count != 5 || strings.Join(origins[0].Protocols, ",") != "dns,http" {
		t.Fatalf("unexpected confirmed origin: %+v", origins[0])
	}
}

func TestDNSListenerCustomAnswerIPs(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	// IPv4-only custom answer IP: A returns custom IPv4, AAAA returns NOERROR NODATA.
	dl, err := StartDNS(st, Config{
		DNSAddr:       "127.0.0.1:0",
		DNSDomain:     "oob.example.test",
		DNSAnswerIPv4: netip.MustParseAddr("203.0.113.42"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()

	p, err := st.Allocate("55", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	respA := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), buildTestDNSQuery(0x5501, p.CallbackDomain, dnsTypeA, dnsClassIN)))
	if respA.rcode != dnsRcodeNoError || respA.ancount != 1 || net.IP(respA.rdata).String() != "203.0.113.42" {
		t.Fatalf("custom IPv4 A reply = %+v", respA)
	}
	respAAAA := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), buildTestDNSQuery(0x5502, p.CallbackDomain, dnsTypeAAAA, dnsClassIN)))
	if respAAAA.rcode != dnsRcodeNoError || respAAAA.ancount != 0 {
		t.Fatalf("expected NODATA for AAAA when only IPv4 configured, got %+v", respAAAA)
	}

	// IPv6-only custom answer IP: AAAA returns custom IPv6, A returns NOERROR NODATA.
	dl6, err := StartDNS(st, Config{
		DNSAddr:       "127.0.0.1:0",
		DNSDomain:     "oob.example.test",
		DNSAnswerIPv6: netip.MustParseAddr("2001:db8::42"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl6.Close()

	respA6 := parseTestDNSReply(t, sendUDPQuery(t, dl6.Addr(), buildTestDNSQuery(0x5503, p.CallbackDomain, dnsTypeA, dnsClassIN)))
	if respA6.rcode != dnsRcodeNoError || respA6.ancount != 0 {
		t.Fatalf("expected NODATA for A when only IPv6 configured, got %+v", respA6)
	}
	respAAAA6 := parseTestDNSReply(t, sendUDPQuery(t, dl6.Addr(), buildTestDNSQuery(0x5504, p.CallbackDomain, dnsTypeAAAA, dnsClassIN)))
	if respAAAA6.rcode != dnsRcodeNoError || respAAAA6.ancount != 1 || net.IP(respAAAA6.rdata).String() != "2001:db8::42" {
		t.Fatalf("custom IPv6 AAAA reply = %+v", respAAAA6)
	}
}

func TestDNSListenerRejectsUnknownAndOutOfZoneWithoutMutatingStore(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	dl, err := StartDNS(st, Config{
		DNSAddr:   "127.0.0.1:0",
		DNSDomain: "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()

	p, err := st.Allocate("77", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	genBefore := st.Generation()

	queries := []string{
		"oob-00000000000000000000000000000000.oob.example.test", // unknown token in zone
		"notatoken.oob.example.test",                            // non-token label in zone
		"oob.example.test",                                      // bare zone apex
		DNSToken(p.Token) + ".other.example.test",               // valid token but wrong zone
		"example.com", // unrelated domain
	}
	for i, qname := range queries {
		replyUDP := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), buildTestDNSQuery(uint16(0x6000+i), qname, dnsTypeA, dnsClassIN)))
		if replyUDP.rcode != dnsRcodeNXDomain || replyUDP.ancount != 0 || replyUDP.flags&dnsFlagAA == 0 || replyUDP.flags&0x0080 != 0 {
			t.Fatalf("UDP query %q reply = %+v, want NXDOMAIN", qname, replyUDP)
		}
		replyTCP := parseTestDNSReply(t, sendTCPQuery(t, dl.TCPAddr(), buildTestDNSQuery(uint16(0x6100+i), qname, dnsTypeA, dnsClassIN)))
		if replyTCP.rcode != dnsRcodeNXDomain || replyTCP.ancount != 0 {
			t.Fatalf("TCP query %q reply = %+v, want NXDOMAIN", qname, replyTCP)
		}
	}
	if st.Generation() != genBefore || len(st.Interactions("77")) != 0 {
		t.Fatalf("unknown/out-of-zone queries mutated store: gen %d->%d interactions=%d", genBefore, st.Generation(), len(st.Interactions("77")))
	}
}

func TestDNSListenerHandlesMalformedPacketsPointerLoopsQR1AndOversizedTCP(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	dl, err := StartDNS(st, Config{
		DNSAddr:   "127.0.0.1:0",
		DNSDomain: "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()

	// 1. Direct handlePacket unit checks for malformed/adversarial inputs.
	// Short packet (<12 bytes) dropped.
	if resp, ok := dl.handlePacket([]byte{1, 2, 3}, "127.0.0.1:1234", false); ok || resp != nil {
		t.Fatalf("short packet must be dropped, got ok=%v resp=%x", ok, resp)
	}
	// QR=1 response packet dropped (anti-amplification).
	qr1 := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(qr1[0:2], 0x1234)
	binary.BigEndian.PutUint16(qr1[2:4], dnsFlagQR)
	binary.BigEndian.PutUint16(qr1[4:6], 1)
	if resp, ok := dl.handlePacket(qr1, "127.0.0.1:1234", false); ok || resp != nil {
		t.Fatalf("QR=1 packet must be dropped, got ok=%v resp=%x", ok, resp)
	}

	malformed := map[string][]byte{
		"qdcount_zero": {
			0x01, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		},
		"nonzero_opcode": {
			0x01, 0x03, 0x20, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x01, 0x00, 0x01,
		},
		"truncated_qname": {
			0x01, 0x04, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x05, 'a', 'b',
		},
		"pointer_self_loop": {
			0x01, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
		},
		"pointer_into_header": {
			0x01, 0x06, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0xC0, 0x00, 0x00, 0x01, 0x00, 0x01,
		},
		"pointer_mutual_cycle": {
			0x01, 0x07, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 'a', 0xC0, 0x10, 0x01, 'b', 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
		},
		"reserved_label_bits": {
			0x01, 0x08, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x41, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
		},
	}
	for name, pkt := range malformed {
		resp, ok := dl.handlePacket(pkt, "127.0.0.1:1234", false)
		if !ok || len(resp) < dnsHeaderLen {
			t.Fatalf("%s: expected FORMERR reply, got ok=%v len=%d", name, ok, len(resp))
		}
		if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x000F; rcode != dnsRcodeFormErr {
			t.Fatalf("%s: rcode = %d, want FORMERR (%d)", name, rcode, dnsRcodeFormErr)
		}
	}

	// 2. Oversized TCP frame (>4096) and zero-length TCP frame close cleanly without hang.
	for _, frameLen := range []uint16{0, maxDNSTCPMessageBytes + 1} {
		conn, err := net.DialTimeout("tcp", dl.TCPAddr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], frameLen)
		_, _ = conn.Write(hdr[:])
		var tmp [1]byte
		_, err = conn.Read(tmp[:])
		conn.Close()
		if err == nil {
			t.Fatalf("frameLen=%d expected connection close, got data", frameLen)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatalf("frameLen=%d timed out instead of server closing connection: %v", frameLen, err)
		}
	}

	// 3. Listener stays healthy and responsive after adversarial traffic + concurrent queries.
	p, err := st.Allocate("88", 2, "race-check")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			q := buildTestDNSQuery(uint16(0x7000+n), p.CallbackDomain, dnsTypeA, dnsClassIN)
			var raw []byte
			if n%2 == 0 {
				raw = sendUDPQuery(t, dl.Addr(), q)
			} else {
				raw = sendTCPQuery(t, dl.TCPAddr(), q)
			}
			rep := parseTestDNSReply(t, raw)
			if rep.rcode != dnsRcodeNoError || rep.ancount != 1 {
				t.Errorf("concurrent query %d failed: %+v", n, rep)
			}
		}(i)
	}
	wg.Wait()
	if got := len(st.Interactions("88")); got != 16 {
		t.Fatalf("expected 16 concurrent DNS interactions, got %d", got)
	}
}

func TestDNSListenerCloseInterruptsIdleTCPConnections(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	dl, err := StartDNS(st, Config{
		DNSAddr:   "127.0.0.1:0",
		DNSDomain: "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Hold an idle TCP connection open while calling Close().
	conn, err := net.DialTimeout("tcp", dl.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() { done <- dl.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung on idle TCP connection")
	}
}

func TestDNSListenerValidatesSectionsAndSupportsEDNS0(t *testing.T) {
	st, err := NewStoreWithOptions(StoreOptions{DNSDomain: "oob.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	dl, err := StartDNS(st, Config{
		DNSAddr:   "127.0.0.1:0",
		DNSDomain: "oob.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Close()

	p, err := st.Allocate("99", 1, "edns-check")
	if err != nil {
		t.Fatal(err)
	}

	// 1. QDCOUNT=2 with truncated second question must return FORMERR without recording.
	qd2Trunc := buildTestDNSQuery(0x9101, p.CallbackDomain, dnsTypeA, dnsClassIN)
	binary.BigEndian.PutUint16(qd2Trunc[4:6], 2)
	rep := parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), qd2Trunc))
	if rep.rcode != dnsRcodeFormErr {
		t.Fatalf("QDCOUNT=2 truncated rcode = %d, want FORMERR (%d)", rep.rcode, dnsRcodeFormErr)
	}

	// 2. ARCOUNT=1 with truncated additional RR must return FORMERR without recording.
	ar1Trunc := buildTestDNSQuery(0x9102, p.CallbackDomain, dnsTypeA, dnsClassIN)
	binary.BigEndian.PutUint16(ar1Trunc[10:12], 1)
	ar1Trunc = append(ar1Trunc, 0x00, 0x00, 0x29, 0x10, 0x00) // incomplete 10-byte RR header
	rep = parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), ar1Trunc))
	if rep.rcode != dnsRcodeFormErr {
		t.Fatalf("ARCOUNT=1 truncated header rcode = %d, want FORMERR (%d)", rep.rcode, dnsRcodeFormErr)
	}

	// 3. ARCOUNT=1 with RDLENGTH exceeding packet bounds must return FORMERR without recording.
	ar1BadRDLen := buildTestDNSQuery(0x9103, p.CallbackDomain, dnsTypeA, dnsClassIN)
	binary.BigEndian.PutUint16(ar1BadRDLen[10:12], 1)
	// Root name (0x00), TYPE=OPT(41), CLASS=4096, TTL=0, RDLENGTH=10, only 2 bytes present.
	ar1BadRDLen = append(ar1BadRDLen, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, 0xAA, 0xBB)
	rep = parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), ar1BadRDLen))
	if rep.rcode != dnsRcodeFormErr {
		t.Fatalf("ARCOUNT=1 truncated RDATA rcode = %d, want FORMERR (%d)", rep.rcode, dnsRcodeFormErr)
	}

	if got := len(st.Interactions("99")); got != 0 {
		t.Fatalf("malformed multi-section queries recorded %d interactions, want 0", got)
	}

	// 4. Valid query carrying an EDNS0 OPT record (with option payload) must succeed with NOERROR and record.
	ednsQuery := buildTestDNSQuery(0x9104, p.CallbackDomain, dnsTypeA, dnsClassIN)
	binary.BigEndian.PutUint16(ednsQuery[10:12], 1) // ARCOUNT=1
	// OPT RR: root(0x00), TYPE=41, UDP size=4096, extRCODE/flags=0, RDLENGTH=4, 4-byte option payload.
	ednsQuery = append(ednsQuery, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0A, 0x00, 0x00)
	rep = parseTestDNSReply(t, sendUDPQuery(t, dl.Addr(), ednsQuery))
	if rep.rcode != dnsRcodeNoError || rep.ancount != 1 || rep.rtype != dnsTypeA {
		t.Fatalf("valid EDNS0 query reply = %+v, want NOERROR with 1 A record", rep)
	}
	if got := len(st.Interactions("99")); got != 1 {
		t.Fatalf("valid EDNS0 query interactions = %d, want 1", got)
	}
}
