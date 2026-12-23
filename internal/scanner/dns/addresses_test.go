package dns

import (
	"net"
	"slices"
	"sync/atomic"
	"testing"

	miekgdns "github.com/miekg/dns"
)

func TestAddresses(t *testing.T) {
	var asked atomic.Int32
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &miekgdns.Server{PacketConn: conn, Handler: miekgdns.HandlerFunc(func(w miekgdns.ResponseWriter, q *miekgdns.Msg) {
		asked.Add(1)
		m := new(miekgdns.Msg)
		m.SetReply(q)
		add := func(record string) {
			rr, err := miekgdns.NewRR(record)
			if err != nil {
				t.Error(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		switch name, kind := q.Question[0].Name, q.Question[0].Qtype; {
		case name == "www.example.com." && kind == miekgdns.TypeA:
			add("www.example.com. 60 IN CNAME edge.example.net.")
			add("edge.example.net. 60 IN A 192.0.2.7")
			add("Edge.example.net. 60 IN A 10.0.0.8")
			add("bank.example.net. 60 IN A 192.0.2.99")
		case name == "six.example.com." && kind == miekgdns.TypeAAAA:
			add("six.example.com. 60 IN AAAA 2001:db8::1")
		case name == "gone.example.com.":
			m.Rcode = miekgdns.RcodeNameError
		case name == "broken.example.com.":
			m.Rcode = miekgdns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	defer server.Shutdown()
	old := takeoverResolvers
	takeoverResolvers = []string{conn.LocalAddr().String()}
	defer func() { takeoverResolvers = old }()

	for name, want := range map[string]struct {
		ips   []string
		asked int32
	}{
		"www.example.com":    {[]string{"192.0.2.7", "10.0.0.8"}, 1},
		"six.example.com":    {[]string{"2001:db8::1"}, 2},
		"gone.example.com":   {nil, 1},
		"none.example.com":   {nil, 2},
		"broken.example.com": {nil, 4},
	} {
		asked.Store(0)
		ips, err := Addresses(name, 3)
		if err != nil || !slices.Equal(ips, want.ips) || asked.Load() != want.asked {
			t.Errorf("%s: %v, %v after %d questions; want %v after %d", name, ips, err, asked.Load(), want.ips, want.asked)
		}
	}
}

func TestAddressesNobodyAnswers(t *testing.T) {
	old := dnsExchange
	dnsExchange = func(*miekgdns.Msg, string) (*miekgdns.Msg, error) { return nil, net.ErrClosed }
	defer func() { dnsExchange = old }()
	if ips, err := Addresses("www.example.com", 0); err == nil {
		t.Errorf("%v without an answer", ips)
	}
}
