package dns

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
	miekgdns "github.com/miekg/dns"
)

// takeoverResolvers are the public resolvers the takeover checks ask.
var takeoverResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53", "1.0.0.1:53", "8.8.4.4:53", "149.112.112.112:53"}

// dnsExchange sends one DNS message to server ("ip:port"). A variable so tests
// can answer from a table instead of the network.
var dnsExchange = func(m *miekgdns.Msg, server string) (*miekgdns.Msg, error) {
	c := &miekgdns.Client{Timeout: 4 * time.Second}
	r, _, err := c.Exchange(m, server)
	if err == nil && r != nil && r.Truncated {
		tc := &miekgdns.Client{Net: "tcp", Timeout: 6 * time.Second}
		r, _, err = tc.Exchange(m, server)
	}
	return r, err
}

func dnsName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// resolveVia asks the public resolvers, starting at resolver index start and
// moving to the next one when a resolver does not answer.
func resolveVia(name string, qtype uint16, start int) (*miekgdns.Msg, error) {
	m := new(miekgdns.Msg)
	m.SetQuestion(miekgdns.Fqdn(name), qtype)
	m.RecursionDesired = true
	var lastErr error
	for i := 0; i < 3; i++ {
		r, err := dnsExchange(m, takeoverResolvers[(start+i)%len(takeoverResolvers)])
		if err == nil && r != nil {
			return r, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no answer for %s", name)
	}
	return nil, lastErr
}

func failedRcode(rcode int) bool {
	return rcode == miekgdns.RcodeServerFailure || rcode == miekgdns.RcodeRefused
}

// nsAddrCache resolves nameserver host names once per scan.
type nsAddrCache struct {
	mu   sync.Mutex
	addr map[string]string
}

func newNSAddrCache() *nsAddrCache { return &nsAddrCache{addr: map[string]string{}} }

// get returns "ip:53" for nameserver host ns, or "" when it does not resolve.
func (c *nsAddrCache) get(ns string, seed int) string {
	ns = dnsName(ns)
	c.mu.Lock()
	a, ok := c.addr[ns]
	c.mu.Unlock()
	if ok {
		return a
	}
	if r, err := resolveVia(ns, miekgdns.TypeA, seed); err == nil {
		for _, rr := range r.Answer {
			if rec, isA := rr.(*miekgdns.A); isA {
				a = net.JoinHostPort(rec.A.String(), "53")
				break
			}
		}
	}
	c.mu.Lock()
	c.addr[ns] = a
	c.mu.Unlock()
	return a
}

// delegationOf finds the zone cut at or above host and the nameservers its
// parent delegates it to. It asks the closest working ancestor zone's own
// servers, without recursion, so a referral comes back even when the delegated
// servers no longer answer (a resolver only says SERVFAIL then).
func delegationOf(host string, addrs *nsAddrCache, seed int) (zone string, ns []string) {
	host = dnsName(host)
	labels := strings.Split(host, ".")
	parent := ""
	var parentNS []string
	for i := 1; i < len(labels); i++ {
		cand := strings.Join(labels[i:], ".")
		r, err := resolveVia(cand, miekgdns.TypeNS, seed)
		if err != nil || r.Rcode != miekgdns.RcodeSuccess {
			continue
		}
		for _, rr := range r.Answer {
			if rec, ok := rr.(*miekgdns.NS); ok && dnsName(rec.Hdr.Name) == cand {
				parentNS = append(parentNS, dnsName(rec.Ns))
			}
		}
		if len(parentNS) > 0 {
			parent = cand
			break
		}
	}
	if parent == "" {
		return "", nil
	}
	m := new(miekgdns.Msg)
	m.SetQuestion(miekgdns.Fqdn(host), miekgdns.TypeNS)
	m.RecursionDesired = false
	tried := 0
	for _, pns := range parentNS {
		if tried == 3 {
			break
		}
		addr := addrs.get(pns, seed)
		if addr == "" {
			continue
		}
		tried++
		r, err := dnsExchange(m, addr)
		if err != nil || r == nil {
			continue
		}
		seen := map[string]bool{}
		for _, rr := range r.Ns {
			rec, ok := rr.(*miekgdns.NS)
			if !ok {
				continue
			}
			owner := dnsName(rec.Hdr.Name)
			if owner == parent || (owner != host && !strings.HasSuffix(host, "."+owner)) {
				continue
			}
			zone = owner
			if n := dnsName(rec.Ns); !seen[n] {
				seen[n] = true
				ns = append(ns, n)
			}
		}
		// The parent answered: either it referred us, or nothing below it is delegated.
		sort.Strings(ns)
		return zone, ns
	}
	return "", nil
}

// lameNameservers asks each delegated nameserver for the zone's SOA without
// recursion. A server that refuses, fails, or answers without authority does
// not host the zone. ok is false when the zone is served, or when no server
// could be asked at all.
func lameNameservers(zone string, ns []string, addrs *nsAddrCache, seed int) (lame []string, ok bool) {
	m := new(miekgdns.Msg)
	m.SetQuestion(miekgdns.Fqdn(zone), miekgdns.TypeSOA)
	m.RecursionDesired = false
	asked := 0
	for i, n := range ns {
		if i == 4 {
			break
		}
		addr := addrs.get(n, seed)
		if addr == "" {
			// The nameserver host itself does not resolve.
			lame = append(lame, n+" (does not resolve)")
			asked++
			continue
		}
		r, err := dnsExchange(m, addr)
		if err != nil || r == nil {
			continue
		}
		asked++
		if r.Rcode == miekgdns.RcodeSuccess && r.Authoritative {
			return nil, false
		}
		lame = append(lame, n)
	}
	return lame, asked > 0 && len(lame) > 0
}

// nsTakeoverResult is one delegated zone its nameservers no longer host.
type nsTakeoverResult struct {
	Zone     string
	NS       []string
	Lame     []string
	Provider *dnsProvider // nil when no listed provider runs these nameservers
}

func (r nsTakeoverResult) line() string {
	provider, status, tag := "unlisted", "lame delegation", "CANDIDATE"
	if r.Provider != nil {
		provider, status = r.Provider.Name, r.Provider.Status
		if r.Provider.verdict() == verdictVulnerable {
			tag = "VULNERABLE"
		}
	}
	return fmt.Sprintf("[%s] [SUBDOMAIN:%s] [NS:%s] [PROVIDER:%s] [STATUS:%s]",
		tag, r.Zone, strings.Join(r.NS, ", "), provider, status)
}

// probeNSTakeover checks one host. failed reports whether the resolvers
// failed the host (SERVFAIL/REFUSED), the first sign of a dead delegation.
func probeNSTakeover(host string, providers []dnsProvider, addrs *nsAddrCache, seed int) (res *nsTakeoverResult, failed bool) {
	r, err := resolveVia(host, miekgdns.TypeA, seed)
	if err != nil || !failedRcode(r.Rcode) {
		return nil, false
	}
	// One resolver's SERVFAIL can be its own fault (DNSSEC, timeouts): ask another.
	if r2, err := resolveVia(host, miekgdns.TypeA, seed+1); err == nil && !failedRcode(r2.Rcode) {
		return nil, false
	}
	zone, ns := delegationOf(host, addrs, seed)
	if zone == "" || len(ns) == 0 {
		return nil, true
	}
	lame, ok := lameNameservers(zone, ns, addrs, seed)
	if !ok {
		return nil, true
	}
	res = &nsTakeoverResult{Zone: zone, NS: ns, Lame: lame}
	for i := range providers {
		for _, n := range ns {
			if providers[i].matches(n) {
				res.Provider = &providers[i]
				return res, true
			}
		}
	}
	return res, true
}

// reportNSResult says whether a dead delegation belongs in the findings: the
// list marks its provider vulnerable or an edge case, or the list does not
// know the provider. Providers the list marks not vulnerable are left out.
func reportNSResult(r *nsTakeoverResult) bool {
	return r != nil && (r.Provider == nil || r.Provider.verdict() != verdictNone)
}

// runNSTakeover finds subdomains delegated to nameservers that no longer host
// them, and matches those nameservers against can-i-take-over-dns.
func runNSTakeover(domainDir, findingsDir, subsFile string) error {
	targets, err := readNonEmptyLines(subsFile)
	if err != nil {
		return fmt.Errorf("failed to read subdomains file: %w", err)
	}
	if len(targets) == 0 {
		logger.GetLogger().Infof("[WARN] No subdomains found, skipping NS takeover")
		if scanID := utils.GetCurrentScanID(); scanID != "" {
			_ = utils.WriteNoFindingsJSON(scanID, filepath.Base(domainDir), "dns-takeover", "dns-takeover-vulnerabilities.json")
		}
		return nil
	}

	providers, source := dnsProviders()
	logger.GetLogger().Infof("[INFO] NS takeover: %d hosts, %d can-i-take-over-dns providers (%s)", len(targets), len(providers), source)

	addrs := newNSAddrCache()
	var (
		mu       sync.Mutex
		failed   []string
		results  = map[string]*nsTakeoverResult{}
		wg       sync.WaitGroup
		jobs     = make(chan int)
		workers  = 50
		seenHost = map[string]bool{}
	)
	if workers > len(targets) {
		workers = len(targets)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				host := dnsName(targets[i])
				res, servfail := probeNSTakeover(host, providers, addrs, i)
				if !servfail {
					continue
				}
				mu.Lock()
				failed = append(failed, host)
				if res != nil {
					if _, dup := results[res.Zone]; !dup {
						results[res.Zone] = res
					}
				}
				mu.Unlock()
			}
		}()
	}
	for i, t := range targets {
		h := dnsName(t)
		if h == "" || seenHost[h] {
			continue
		}
		seenHost[h] = true
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	sort.Strings(failed)
	var delegations, lameServers, findings []string
	zones := make([]string, 0, len(results))
	for z := range results {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	for _, z := range zones {
		r := results[z]
		for _, n := range r.NS {
			delegations = append(delegations, z+" "+n)
		}
		for _, n := range r.Lame {
			lameServers = append(lameServers, z+" "+n)
		}
		if reportNSResult(r) {
			findings = append(findings, r.line())
			logger.GetLogger().Infof("[VULN] NS takeover: %s", r.line())
		}
	}

	nsRaw := filepath.Join(findingsDir, "ns-takeover-raw.txt")
	nsServers := filepath.Join(findingsDir, "ns-servers.txt")
	nsVulnServers := filepath.Join(findingsDir, "ns-servers-vuln.txt")
	nsFiltered := filepath.Join(findingsDir, "ns-takeover-vuln.txt")
	for path, lines := range map[string][]string{nsRaw: failed, nsServers: delegations, nsVulnServers: lameServers, nsFiltered: findings} {
		if err := writeLinesToFile(path, lines); err != nil {
			logger.GetLogger().Infof("[WARN] Failed to write %s: %v", filepath.Base(path), err)
		}
	}
	logger.GetLogger().Infof("[INFO] NS takeover: %d hosts failing to resolve, %d dead delegations, %d reported", len(failed), len(results), len(findings))

	if os.Getenv("DISCORD_WEBHOOK") != "" && len(findings) > 0 {
		domain := filepath.Base(domainDir)
		utils.SendWebhookFileAsync(nsFiltered, fmt.Sprintf("DNS Finding: NS takeover for %s (%d found)", domain, len(findings)))
		utils.SendWebhookLogAsync(fmt.Sprintf("NS takeover check: %d hosts failing, %d dead delegations, %d reported for %s", len(failed), len(results), len(findings), domain))
	}
	return nil
}
