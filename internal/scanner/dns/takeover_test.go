package dns

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	miekgdns "github.com/miekg/dns"
)

func providerByName(t *testing.T, list []dnsProvider, name string) dnsProvider {
	t.Helper()
	for _, p := range list {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("provider %q not in list", name)
	return dnsProvider{}
}

func serviceByName(t *testing.T, list []cnameService, name string) cnameService {
	t.Helper()
	for _, s := range list {
		if s.Service == name {
			return s
		}
	}
	t.Fatalf("service %q not in list", name)
	return cnameService{}
}

func TestParseDNSProviders(t *testing.T) {
	list := parseDNSProviders(builtinDNSList)
	if len(list) < 30 {
		t.Fatalf("built-in can-i-take-over-dns copy gave %d providers, want 30+", len(list))
	}
	cases := []struct {
		name, verdict string
		ns            []string
	}{
		{"Linode", verdictVulnerable, []string{"ns1.linode.com", "NS2.LINODE.COM."}},
		{"Hurricane Electric", verdictVulnerable, []string{"ns5.he.net"}},
		{"Name.com", verdictVulnerable, []string{"ns1qsy.name.com"}},
		{"Azure (Microsoft)", verdictEdge, []string{"ns1-05.azure-dns.com"}},
		{"AWS Route 53", verdictNone, []string{"ns-1234.awsdns-56.org", "ns-12.awsdns-01.co.uk"}},
		{"ClouDNS", verdictNone, []string{"pns41.cloudns.net"}},
	}
	for _, c := range cases {
		p := providerByName(t, list, c.name)
		if got := p.verdict(); got != c.verdict {
			t.Errorf("%s: verdict %q (status %q), want %q", c.name, got, p.Status, c.verdict)
		}
		for _, ns := range c.ns {
			if !p.matches(ns) {
				t.Errorf("%s: does not match its nameserver %q (patterns %v)", c.name, ns, p.Patterns)
			}
		}
	}
	for _, p := range list {
		if p.matches("ns1.example.com") {
			t.Errorf("%s matches an unrelated nameserver", p.Name)
		}
	}
	if p := providerByName(t, list, "Linode"); p.matches("ns1.linode.com.evil.example") {
		t.Error("patterns must be anchored at the end")
	}
}

func TestParseCNAMEServices(t *testing.T) {
	list, err := parseCNAMEServices(builtinCNAMEList)
	if err != nil || len(list) < 70 {
		t.Fatalf("built-in can-i-take-over-xyz copy: %d services, err %v", len(list), err)
	}
	s3 := serviceByName(t, list, "AWS/S3")
	if s3.verdict() != verdictVulnerable || !s3.matchesCNAME("files.s3.amazonaws.com.") || s3.matchesCNAME("s3.amazonaws.com.example.net") {
		t.Errorf("AWS/S3 parsed wrong: %+v", s3)
	}
	if !s3.bodyRes[0].MatchString("<Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message>") {
		t.Error("AWS/S3 fingerprint does not match its page")
	}
	gh := serviceByName(t, list, "Github")
	if gh.verdict() != verdictEdge || !gh.matchesCNAME("victim.github.io") {
		t.Errorf("Github should be an edge case matched through the github.io hint: %+v", gh)
	}
	ghost := serviceByName(t, list, "Ghost")
	if len(ghost.bodyRes) != 1 || !ghost.bodyRes[0].MatchString("Failed to resolve DNS path for this host") {
		t.Errorf("Ghost regex alternative not parsed: %v", ghost.bodyRes)
	}
	canny := serviceByName(t, list, "Canny")
	if len(canny.bodyRes) != 2 {
		t.Errorf("Canny has two alternatives, got %d", len(canny.bodyRes))
	}
	helprace := serviceByName(t, list, "Helprace")
	if len(helprace.bodyRes) != 0 || helprace.HTTPStatus == nil || *helprace.HTTPStatus != 301 {
		t.Errorf("Helprace is a status-only fingerprint: %+v", helprace)
	}
	for _, s := range list {
		for _, suf := range s.suffixes {
			if strings.Contains(suf, "/") || strings.Trim(suf, "0123456789.") == "" {
				t.Errorf("%s: kept a non-host CNAME %q", s.Service, suf)
			}
		}
	}
}

func resetTakeoverLists(t *testing.T, fetch func(string) ([]byte, error)) {
	t.Helper()
	old := takeoverListFetch
	takeoverListFetch = fetch
	takeoverLists = takeoverListCache{}
	t.Cleanup(func() {
		takeoverListFetch = old
		takeoverLists = takeoverListCache{}
	})
}

func TestTakeoverListsRefresh(t *testing.T) {
	calls := 0
	resetTakeoverLists(t, func(url string) ([]byte, error) {
		calls++
		return nil, errors.New("offline")
	})
	if list, src := dnsProviders(); src != "built-in copy" || len(list) < 30 {
		t.Fatalf("offline: %d providers from %q", len(list), src)
	}
	if list, src := cnameServices(); src != "built-in copy" || len(list) < 70 {
		t.Fatalf("offline: %d services from %q", len(list), src)
	}
	dnsProviders()
	if calls != 2 {
		t.Errorf("a failed fetch is retried after an hour, not on every scan: %d fetches", calls)
	}

	resetTakeoverLists(t, func(url string) ([]byte, error) {
		if url == takeoverDNSListURL {
			return builtinDNSList, nil
		}
		return builtinCNAMEList, nil
	})
	if _, src := dnsProviders(); !strings.HasPrefix(src, "GitHub") {
		t.Errorf("dns list source %q, want GitHub", src)
	}
	if _, src := cnameServices(); !strings.HasPrefix(src, "GitHub") {
		t.Errorf("cname list source %q, want GitHub", src)
	}

	// A broken download must not replace a good list.
	resetTakeoverLists(t, func(string) ([]byte, error) { return []byte("<html>rate limited</html>"), nil })
	if list, src := dnsProviders(); src != "built-in copy" || len(list) < 30 {
		t.Errorf("broken download: %d providers from %q", len(list), src)
	}
	if list, src := cnameServices(); src != "built-in copy" || len(list) < 70 {
		t.Errorf("broken download: %d services from %q", len(list), src)
	}
}

// fakeDNS answers DNS queries from a table. Keys are "R name TYPE" for
// questions to the public resolvers and "addr name TYPE" for questions sent
// straight to a nameserver. Anything else times out.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string]*miekgdns.Msg
}

func reply(rcode int, aa bool, answer, authority []string) *miekgdns.Msg {
	m := &miekgdns.Msg{}
	m.Rcode = rcode
	m.Authoritative = aa
	for _, s := range answer {
		m.Answer = append(m.Answer, mustRR(s))
	}
	for _, s := range authority {
		m.Ns = append(m.Ns, mustRR(s))
	}
	return m
}

func mustRR(s string) miekgdns.RR {
	rr, err := miekgdns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

func withFakeDNS(t *testing.T, answers map[string]*miekgdns.Msg) {
	t.Helper()
	f := &fakeDNS{answers: answers}
	resolvers := map[string]bool{}
	for _, r := range takeoverResolvers {
		resolvers[r] = true
	}
	old := dnsExchange
	dnsExchange = func(m *miekgdns.Msg, server string) (*miekgdns.Msg, error) {
		q := m.Question[0]
		where := server
		if resolvers[server] {
			if !m.RecursionDesired {
				t.Errorf("non-recursive question %s sent to a public resolver", q.Name)
			}
			where = "R"
		} else if m.RecursionDesired {
			t.Errorf("recursive question %s sent to nameserver %s", q.Name, server)
		}
		key := fmt.Sprintf("%s %s %s", where, dnsName(q.Name), miekgdns.TypeToString[q.Qtype])
		f.mu.Lock()
		r, ok := f.answers[key]
		f.mu.Unlock()
		if !ok {
			if where == "R" {
				// The resolvers know every other name: it exists, with no such record.
				return reply(miekgdns.RcodeSuccess, false, nil, nil), nil
			}
			return nil, errors.New("timeout")
		}
		return r.Copy(), nil
	}
	t.Cleanup(func() { dnsExchange = old })
}

const (
	servfail = miekgdns.RcodeServerFailure
	refused  = miekgdns.RcodeRefused
	noerror  = miekgdns.RcodeSuccess
	nxdomain = miekgdns.RcodeNameError
)

// parentZone is example.com, served by ns1.parent.example.net at 192.0.2.1.
func parentZone() map[string]*miekgdns.Msg {
	return map[string]*miekgdns.Msg{
		"R example.com NS":            reply(noerror, false, []string{"example.com. 300 IN NS ns1.parent.example.net."}, nil),
		"R ns1.parent.example.net A":  reply(noerror, false, []string{"ns1.parent.example.net. 300 IN A 192.0.2.1"}, nil),
		"R ns1.linode.com A":          reply(noerror, false, []string{"ns1.linode.com. 300 IN A 192.0.2.10"}, nil),
		"R ns2.linode.com A":          reply(noerror, false, []string{"ns2.linode.com. 300 IN A 192.0.2.11"}, nil),
		"R ns-12.awsdns-01.org A":     reply(noerror, false, []string{"ns-12.awsdns-01.org. 300 IN A 192.0.2.20"}, nil),
		"R ns1.unknown-dns.example A": reply(noerror, false, []string{"ns1.unknown-dns.example. 300 IN A 192.0.2.30"}, nil),
	}
}

// deadZone delegates zone to nameservers that refuse it, as a provider does
// once the zone is deleted there.
func deadZone(answers map[string]*miekgdns.Msg, host, zone string, ns map[string]string) {
	answers["R "+host+" A"] = reply(servfail, false, nil, nil)
	answers["R "+zone+" NS"] = reply(servfail, false, nil, nil)
	var referral []string
	for name, addr := range ns {
		referral = append(referral, fmt.Sprintf("%s. 300 IN NS %s.", zone, name))
		answers[addr+" "+zone+" SOA"] = reply(refused, false, nil, nil)
	}
	answers["192.0.2.1:53 "+host+" NS"] = reply(noerror, false, nil, referral)
}

func TestProbeNSTakeover(t *testing.T) {
	providers := parseDNSProviders(builtinDNSList)
	answers := parentZone()
	deadZone(answers, "www.dead.example.com", "dead.example.com", map[string]string{"ns1.linode.com": "192.0.2.10:53", "ns2.linode.com": "192.0.2.11:53"})
	deadZone(answers, "r53.example.com", "r53.example.com", map[string]string{"ns-12.awsdns-01.org": "192.0.2.20:53"})
	deadZone(answers, "odd.example.com", "odd.example.com", map[string]string{"ns1.unknown-dns.example": "192.0.2.30:53"})
	// Delegated and working: the old check reported these as vulnerable.
	answers["R live.example.com A"] = reply(noerror, false, []string{"live.example.com. 300 IN A 192.0.2.50"}, nil)
	answers["R live.example.com NS"] = reply(noerror, false, []string{"live.example.com. 300 IN NS ns1.linode.com."}, nil)
	// Failing at the resolvers, but the delegated server still serves the zone.
	deadZone(answers, "flaky.example.com", "flaky.example.com", map[string]string{"ns2.linode.com": "192.0.2.11:53"})
	answers["192.0.2.11:53 flaky.example.com SOA"] = reply(noerror, true, []string{"flaky.example.com. 300 IN SOA ns2.linode.com. admin.example.com. 1 7200 900 1209600 300"}, nil)
	withFakeDNS(t, answers)

	addrs := newNSAddrCache()

	res, failed := probeNSTakeover("www.dead.example.com", providers, addrs, 0)
	if !failed || res == nil || res.Zone != "dead.example.com" || res.Provider == nil || res.Provider.Name != "Linode" {
		t.Fatalf("dead Linode zone: failed=%v res=%+v", failed, res)
	}
	if !reportNSResult(res) {
		t.Error("a Linode zone is reported")
	}
	want := "[VULNERABLE] [SUBDOMAIN:dead.example.com] [NS:ns1.linode.com, ns2.linode.com] [PROVIDER:Linode] [STATUS:Vulnerable]"
	if got := res.line(); got != want {
		t.Errorf("line:\n got %s\nwant %s", got, want)
	}

	res, failed = probeNSTakeover("r53.example.com", providers, addrs, 0)
	if !failed || res == nil || res.Provider == nil || res.Provider.Name != "AWS Route 53" {
		t.Fatalf("dead Route 53 zone: failed=%v res=%+v", failed, res)
	}
	if reportNSResult(res) {
		t.Error("the list marks Route 53 not vulnerable: leave it out")
	}

	res, _ = probeNSTakeover("odd.example.com", providers, addrs, 0)
	if res == nil || res.Provider != nil || !reportNSResult(res) || !strings.HasPrefix(res.line(), "[CANDIDATE]") || !strings.Contains(res.line(), "[PROVIDER:unlisted]") {
		t.Errorf("unlisted provider should be a candidate: %+v", res)
	}

	if res, failed = probeNSTakeover("live.example.com", providers, addrs, 0); res != nil || failed {
		t.Errorf("a working delegation is not a finding: failed=%v res=%+v", failed, res)
	}
	if res, failed = probeNSTakeover("flaky.example.com", providers, addrs, 0); res != nil || !failed {
		t.Errorf("a zone its nameserver still serves is not a finding: failed=%v res=%+v", failed, res)
	}
}

func TestProbeCNAMETakeover(t *testing.T) {
	services, err := parseCNAMEServices(builtinCNAMEList)
	if err != nil {
		t.Fatal(err)
	}
	withFakeDNS(t, map[string]*miekgdns.Msg{
		"R blog.example.com A":   reply(noerror, false, []string{"blog.example.com. 300 IN CNAME victim.github.io.", "victim.github.io. 300 IN A 192.0.2.60"}, nil),
		"R files.example.com A":  reply(noerror, false, []string{"files.example.com. 300 IN CNAME gone.s3.amazonaws.com.", "gone.s3.amazonaws.com. 300 IN A 192.0.2.61"}, nil),
		"R forum.example.com A":  reply(nxdomain, false, []string{"forum.example.com. 300 IN CNAME gone.trydiscourse.com."}, nil),
		"R app.example.com A":    reply(nxdomain, false, []string{"app.example.com. 300 IN CNAME gone.elasticbeanstalk.com."}, nil),
		"R live.example.com A":   reply(noerror, false, []string{"live.example.com. 300 IN CNAME live.s3.amazonaws.com.", "live.s3.amazonaws.com. 300 IN A 192.0.2.62"}, nil),
		"R plain.example.com A":  reply(noerror, false, []string{"plain.example.com. 300 IN A 192.0.2.63"}, nil),
		"R status.example.com A": reply(noerror, false, []string{"status.example.com. 300 IN CNAME x.helprace.com.", "x.helprace.com. 300 IN A 192.0.2.64"}, nil),
	})
	pages := map[string]struct {
		status int
		body   string
	}{
		"https://blog.example.com/":   {404, "<h1>404</h1><p><strong>There isn't a GitHub Pages site here.</strong></p>"},
		"https://files.example.com/":  {404, "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"},
		"https://live.example.com/":   {200, "<html>welcome</html>"},
		"http://live.example.com/":    {200, "<html>welcome</html>"},
		"https://status.example.com/": {301, ""},
	}
	oldFetch := cnameTakeoverFetch
	cnameTakeoverFetch = func(url string) (int, string, error) {
		if p, ok := pages[url]; ok {
			return p.status, p.body, nil
		}
		return 0, "", errors.New("connection refused")
	}
	t.Cleanup(func() { cnameTakeoverFetch = oldFetch })

	cases := []struct{ host, want string }{
		{"blog.example.com", "[CANDIDATE] [SUBDOMAIN:blog.example.com] [CNAME:victim.github.io] [SERVICE:Github] [STATUS:page fingerprint, https 404] [LIST:Edge case]"},
		{"files.example.com", "[VULNERABLE] [SUBDOMAIN:files.example.com] [CNAME:gone.s3.amazonaws.com] [SERVICE:AWS/S3] [STATUS:page fingerprint, https 404] [LIST:Vulnerable]"},
		{"forum.example.com", "[VULNERABLE] [SUBDOMAIN:forum.example.com] [CNAME:gone.trydiscourse.com] [SERVICE:Discourse] [STATUS:NXDOMAIN] [LIST:Vulnerable]"},
		{"status.example.com", "[CANDIDATE] [SUBDOMAIN:status.example.com] [CNAME:x.helprace.com] [SERVICE:Helprace] [STATUS:https 301 (the list's only sign)] [LIST:Vulnerable]"},
		{"app.example.com", ""},   // the Azure/AWS check reports it
		{"live.example.com", ""},  // the bucket exists
		{"plain.example.com", ""}, // no CNAME
	}
	for _, c := range cases {
		got := ""
		if res := probeCNAMETakeover(c.host, services, 0); res != nil {
			got = res.line()
		}
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.host, got, c.want)
		}
	}
}
