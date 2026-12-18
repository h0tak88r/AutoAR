package dns

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
)

// The takeover checks follow the two community lists hunters use:
//
//   - can-i-take-over-dns (indianajson): which DNS providers let anyone claim a
//     zone that a domain still delegates to them. Feeds the NS takeover check.
//   - can-i-take-over-xyz (EdOverflow): which services let anyone claim a name
//     that a CNAME still points at, and the page each one shows. Feeds the
//     CNAME takeover check.
//
// Both are fetched from GitHub at most once a day. When GitHub cannot be
// reached the last good copy is kept, and before the first fetch the copy
// built into the binary (takeoverdata/) is used.
const (
	takeoverDNSListURL   = "https://raw.githubusercontent.com/indianajson/can-i-take-over-dns/main/README.md"
	takeoverCNAMEListURL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
	takeoverListTTL      = 24 * time.Hour
	takeoverListRetry    = time.Hour
	// A fetched list smaller than this is treated as a broken download.
	minDNSProviders   = 10
	minCNAMEServices  = 20
	takeoverListLimit = 4 << 20
)

//go:embed takeoverdata/can-i-take-over-dns.md
var builtinDNSList []byte

//go:embed takeoverdata/can-i-take-over-xyz.json
var builtinCNAMEList []byte

// takeoverListFetch downloads one list. A variable so tests never touch the network.
var takeoverListFetch = func(url string) ([]byte, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, takeoverListLimit))
}

// Verdicts a list row can give.
const (
	verdictVulnerable = "vulnerable"
	verdictEdge       = "edge"
	verdictNone       = ""
)

// listVerdict maps an upstream status ("Vulnerable (w/ purchase)", "Edge case",
// "Not Vulnerable", "Registration Closed ...") to a verdict.
func listVerdict(status string) string {
	s := strings.ToLower(strings.TrimSpace(status))
	switch {
	case strings.HasPrefix(s, "vulnerable"):
		return verdictVulnerable
	case strings.HasPrefix(s, "edge"):
		return verdictEdge
	}
	return verdictNone
}

// dnsProvider is one row of can-i-take-over-dns.
type dnsProvider struct {
	Name     string
	Status   string   // as published, markup removed
	Patterns []string // nameserver patterns as published, '*' is a wildcard
	res      []*regexp.Regexp
}

func (p dnsProvider) verdict() string { return listVerdict(p.Status) }

// matches reports whether nameserver host ns is one of the provider's.
func (p dnsProvider) matches(ns string) bool {
	ns = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ns), "."))
	for _, re := range p.res {
		if re.MatchString(ns) {
			return true
		}
	}
	return false
}

var (
	mdLinkRe  = regexp.MustCompile(`^\[([^\]]+)\]\([^)]*\)`)
	htmlTagRe = regexp.MustCompile(`<[^>]+>`)
	nsHostRe  = regexp.MustCompile(`^[a-z0-9*][a-z0-9*.-]*\.[a-z]{2,}$`)
	starRunRe = regexp.MustCompile(`\*+`)
)

// nameserverPattern compiles a published nameserver pattern such as
// "ns-****.awsdns-**.org" or "*.cloudns.net".
func nameserverPattern(p string) (*regexp.Regexp, bool) {
	p = strings.ToLower(strings.TrimSpace(strings.ReplaceAll(p, `\*`, "*")))
	p = strings.TrimSuffix(p, ".")
	if !nsHostRe.MatchString(p) {
		return nil, false
	}
	// A run of '*' stands for any run of name characters.
	parts := strings.Split(starRunRe.ReplaceAllString(p, "*"), "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	re, err := regexp.Compile("^" + strings.Join(parts, `[a-z0-9.-]*`) + "$")
	return re, err == nil
}

// parseDNSProviders reads the provider tables of the can-i-take-over-dns README:
//
//	[Linode](https://linode.com/) | **Vulnerable** | ns1.linode.com<br>ns2.linode.com | [Issue #26](...)
func parseDNSProviders(md []byte) []dnsProvider {
	var out []dnsProvider
	seen := map[string]bool{}
	for _, line := range strings.Split(string(md), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			continue
		}
		name := strings.TrimSpace(cells[0])
		if m := mdLinkRe.FindStringSubmatch(name); m != nil {
			name = m[1]
		}
		name = strings.TrimSpace(strings.ReplaceAll(name, "**", ""))
		if name == "" || strings.EqualFold(name, "provider") || strings.HasPrefix(name, ":") || strings.HasPrefix(name, "-") {
			continue
		}
		status := strings.ReplaceAll(cells[1], "**", "")
		status = htmlTagRe.ReplaceAllString(strings.ReplaceAll(status, "<br>", " "), " ")
		status = strings.Join(strings.Fields(html.UnescapeString(status)), " ")
		if status == "" {
			continue
		}
		p := dnsProvider{Name: name, Status: status}
		for _, raw := range strings.Split(cells[2], "<br>") {
			raw = strings.TrimSpace(htmlTagRe.ReplaceAllString(raw, ""))
			if re, ok := nameserverPattern(raw); ok {
				p.Patterns = append(p.Patterns, strings.ToLower(strings.ReplaceAll(raw, `\*`, "*")))
				p.res = append(p.res, re)
			}
		}
		if len(p.res) == 0 || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		out = append(out, p)
	}
	return out
}

// cnameService is one entry of can-i-take-over-xyz's fingerprints.json.
type cnameService struct {
	Service     string   `json:"service"`
	Status      string   `json:"status"`
	CNAME       []string `json:"cname"`
	Fingerprint string   `json:"fingerprint"`
	NXDomain    bool     `json:"nxdomain"`
	HTTPStatus  *int     `json:"http_status"`
	Discussion  string   `json:"discussion"`

	suffixes []string         // CNAME targets as host suffixes
	bodyRes  []*regexp.Regexp // fingerprint alternatives, matched against the page
}

func (s cnameService) verdict() string { return listVerdict(s.Status) }

// cnameHints adds the CNAME target of services the list names without one, so
// their page fingerprint can still be tried. A wrong hint only means no match:
// a finding still needs the service's own page fingerprint.
var cnameHints = map[string][]string{
	"github":           {"github.io"},
	"heroku":           {"herokuapp.com", "herokudns.com", "herokussl.com"},
	"shopify":          {"myshopify.com"},
	"netlify":          {"netlify.app", "netlify.com"},
	"pantheon":         {"pantheonsite.io"},
	"readthedocs":      {"readthedocs.io"},
	"tumblr":           {"domains.tumblr.com"},
	"webflow":          {"proxy.webflow.com", "proxy-ssl.webflow.com"},
	"wix":              {"wixdns.net"},
	"tilda":            {"tilda.ws"},
	"intercom":         {"custom.intercom.help"},
	"cargo collective": {"cargocollective.com"},
	"campaign monitor": {"createsend.com"},
	"pingdom":          {"stats.pingdom.com"},
	"canny":            {"canny.io"},
	"frontify":         {"frontify.com"},
	"smugsmug":         {"domains.smugmug.com"},
	"vercel":           {"vercel-dns.com", "vercel.app"},
	"mashery":          {"mashery.com"},
}

// fingerprintRes splits a published fingerprint into page matchers. Entries
// separate alternatives with "` `", some are regexes (".*", "\.", "&#124;").
func fingerprintRes(fp string) []*regexp.Regexp {
	fp = strings.TrimSpace(fp)
	if fp == "" || fp == "NXDOMAIN" || strings.HasPrefix(fp, "HTTP_STATUS=") {
		return nil
	}
	var out []*regexp.Regexp
	for _, alt := range strings.Split(fp, "` `") {
		alt = strings.Trim(strings.TrimSpace(alt), "`")
		if alt == "" {
			continue
		}
		var re *regexp.Regexp
		if strings.Contains(alt, ".*") || strings.Contains(alt, `\`) || strings.Contains(alt, "&#124;") {
			re, _ = regexp.Compile(strings.ReplaceAll(alt, "&#124;", "|"))
		}
		if re == nil {
			re = regexp.MustCompile(regexp.QuoteMeta(alt))
		}
		out = append(out, re)
		// Pages may carry the text with or without HTML entities.
		if un := html.UnescapeString(alt); un != alt && !strings.Contains(alt, "&#124;") {
			out = append(out, regexp.MustCompile(regexp.QuoteMeta(un)))
		}
	}
	return out
}

func parseCNAMEServices(body []byte) ([]cnameService, error) {
	var list []cnameService
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	out := list[:0]
	for _, s := range list {
		if strings.TrimSpace(s.Service) == "" {
			continue
		}
		targets := append([]string{}, s.CNAME...)
		if len(targets) == 0 {
			targets = cnameHints[strings.ToLower(strings.TrimSpace(s.Service))]
		}
		seen := map[string]bool{}
		for _, c := range targets {
			c = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c), "."))
			// Skip IPs and URLs: only host names can be matched against a CNAME.
			if c == "" || net.ParseIP(c) != nil || strings.Contains(c, "/") || seen[c] {
				continue
			}
			seen[c] = true
			s.suffixes = append(s.suffixes, c)
		}
		s.bodyRes = fingerprintRes(s.Fingerprint)
		out = append(out, s)
	}
	return out, nil
}

// matchesCNAME reports whether CNAME target host points at the service.
func (s cnameService) matchesCNAME(target string) bool {
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	for _, suf := range s.suffixes {
		if target == suf || strings.HasSuffix(target, "."+suf) {
			return true
		}
	}
	return false
}

// takeoverListCache holds the current copy of both lists.
type takeoverListCache struct {
	mu          sync.Mutex
	dns         []dnsProvider
	dnsSource   string
	dnsNext     time.Time
	cname       []cnameService
	cnameSource string
	cnameNext   time.Time
}

var takeoverLists takeoverListCache

func listSourceNow() string {
	return "GitHub, fetched " + time.Now().UTC().Format("2006-01-02 15:04 UTC")
}

// dnsProviders returns the can-i-take-over-dns providers and where they came from.
func dnsProviders() ([]dnsProvider, string) {
	c := &takeoverLists
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dns != nil && time.Now().Before(c.dnsNext) {
		return c.dns, c.dnsSource
	}
	body, err := takeoverListFetch(takeoverDNSListURL)
	if err == nil {
		if list := parseDNSProviders(body); len(list) >= minDNSProviders {
			c.dns, c.dnsSource, c.dnsNext = list, listSourceNow(), time.Now().Add(takeoverListTTL)
			return c.dns, c.dnsSource
		}
		err = fmt.Errorf("parsed fewer than %d providers", minDNSProviders)
	}
	logger.GetLogger().Infof("[WARN] can-i-take-over-dns refresh failed: %v", err)
	if c.dns == nil {
		c.dns, c.dnsSource = parseDNSProviders(builtinDNSList), "built-in copy"
	}
	c.dnsNext = time.Now().Add(takeoverListRetry)
	return c.dns, c.dnsSource
}

// cnameServices returns the can-i-take-over-xyz services and where they came from.
func cnameServices() ([]cnameService, string) {
	c := &takeoverLists
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cname != nil && time.Now().Before(c.cnameNext) {
		return c.cname, c.cnameSource
	}
	body, err := takeoverListFetch(takeoverCNAMEListURL)
	if err == nil {
		var list []cnameService
		if list, err = parseCNAMEServices(body); err == nil {
			if len(list) >= minCNAMEServices {
				c.cname, c.cnameSource, c.cnameNext = list, listSourceNow(), time.Now().Add(takeoverListTTL)
				return c.cname, c.cnameSource
			}
			err = fmt.Errorf("parsed fewer than %d services", minCNAMEServices)
		}
	}
	logger.GetLogger().Infof("[WARN] can-i-take-over-xyz refresh failed: %v", err)
	if c.cname == nil {
		list, perr := parseCNAMEServices(builtinCNAMEList)
		if perr != nil {
			logger.GetLogger().Infof("[WARN] built-in can-i-take-over-xyz copy does not parse: %v", perr)
		}
		c.cname, c.cnameSource = list, "built-in copy"
	}
	c.cnameNext = time.Now().Add(takeoverListRetry)
	return c.cname, c.cnameSource
}
