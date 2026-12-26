package subdomains

import (
	"encoding/json"
	"fmt"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/projectdiscovery/subfinder/v2/pkg/runner"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"gopkg.in/yaml.v3"
)

// EnumerateSubdomains enumerates subdomains for a given domain using subfinder and API sources
// First checks the database for existing subdomains before enumerating
func EnumerateSubdomains(domain string, threads int) ([]string, error) {
	return enumerateSubdomains(domain, threads, true, subfinderSearch)
}

// EnumerateSubdomainsRefresh always enumerates from the sources, then saves the
// result like EnumerateSubdomains. The subdomain scan, discovery and the domain
// workflow use it: with the DB cache they never looked again once a root had
// rows, so new subdomains were never found and the scan wrote no results.
func EnumerateSubdomainsRefresh(domain string, threads int) ([]string, error) {
	return enumerateSubdomains(domain, threads, false, subfinderSearch)
}

// EnumerateSubdomainsPassive is EnumerateSubdomainsRefresh that sends nothing to the domain:
// Subfinder resolves each name, which asks the domain's own name servers. So names that no
// longer exist are among the results.
func EnumerateSubdomainsPassive(domain string) ([]string, error) {
	return enumerateSubdomains(domain, 0, false, passiveSearch)
}

func enumerateSubdomains(domain string, threads int, useCache bool, search func(domain string, threads int) ([]string, error)) ([]string, error) {
	if threads <= 0 {
		threads = 50
	}
	// Step 1: Check database first
	var fromHunts []string
	if useCache && (os.Getenv("DB_HOST") != "" || os.Getenv("SAVE_TO_DB") == "true") {
		if err := db.Init(); err == nil {
			_ = db.EnsureSchema()
			subs, err := db.SearchedSubdomains(domain)
			if err == nil && len(subs) > 0 {
				logger.GetLogger().Infof("[OK] Using %d subdomains from database for %s", len(subs), domain)
				return subs, nil
			}
			// Nobody searched yet: what is there comes from hunts and is part of the result.
			fromHunts, _ = db.ListSubdomains(domain)
		}
	}

	var results []string
	var mu sync.Mutex
	unique := make(map[string]bool)

	// Helper to add unique subdomain
	addSubdomain := func(subdomain string) {
		subdomain = strings.TrimSpace(subdomain)
		if subdomain != "" && !strings.Contains(subdomain, "*") {
			mu.Lock()
			if !unique[subdomain] {
				unique[subdomain] = true
				results = append(results, subdomain)
			}
			mu.Unlock()
		}
	}

	for _, subdomain := range fromHunts {
		addSubdomain(subdomain)
	}

	// 2. Get subdomains from API sources (lightweight, fast)
	logger.GetLogger().Infof("[INFO] Collecting subdomains from API sources for %s", domain)
	apiResults := getSubdomainsFromAPIs(domain)
	for _, subdomain := range apiResults {
		addSubdomain(subdomain)
	}
	logger.GetLogger().Infof("[INFO] Found %d subdomains from API sources", len(apiResults))

	// 3. Get subdomains from subfinder library
	logger.GetLogger().Infof("[INFO] Collecting subdomains using subfinder library for %s", domain)
	subfinderResults, err := search(domain, threads)
	if err != nil {
		utils.RecordScanWarning(utils.GetCurrentScanID(), "subfinder enumeration failed for %s: %v (passive API results kept)", domain, err)
	} else {
		for _, subdomain := range subfinderResults {
			addSubdomain(subdomain)
		}
		logger.GetLogger().Infof("[INFO] Found %d additional subdomains from subfinder", len(subfinderResults))
	}

	logger.GetLogger().Infof("[OK] Found %d unique subdomains for %s", len(results), domain)

	// Write JSON results to scan directory (local-first)
	if scanID := utils.GetCurrentScanID(); scanID != "" {
		if len(results) > 0 {
			type subdomainFinding struct {
				Subdomain string `json:"subdomain"`
				Domain    string `json:"domain"`
				Status    string `json:"status"`
				Severity  string `json:"severity"`
				Module    string `json:"module"`
				Finding   string `json:"finding"`
			}
			findings := make([]subdomainFinding, 0, len(results))
			for _, s := range results {
				findings = append(findings, subdomainFinding{
					Subdomain: s,
					Domain:    domain,
					Status:    "discovered",
					Severity:  "info",
					Module:    "subdomain-enum",
					Finding:   "Subdomain discovered",
				})
			}
			if err := utils.WriteJSONToScanDir(scanID, "subdomains.json", findings); err != nil {
				logger.GetLogger().Infof("[WARN] Failed to write subdomain JSON: %v", err)
			}
		} else {
			_ = utils.WriteNoFindingsJSON(scanID, domain, "subdomains", "subdomains.json")
		}
	}

	// Save to database if a DB is clearly available
	if os.Getenv("DB_HOST") != "" || os.Getenv("DATABASE_URL") != "" || os.Getenv("SAVE_TO_DB") == "true" {
		if err := db.Init(); err == nil {
			_ = db.EnsureSchema()
			// Ensure the domain row exists first — BatchInsertSubdomains requires it.
			if _, domainErr := db.InsertOrGetDomain(domain); domainErr != nil {
				logger.GetLogger().Infof("[WARN] Failed to upsert domain %s before saving subdomains: %v", domain, domainErr)
			}
			if err := db.BatchInsertSubdomains(domain, results, false); err != nil {
				logger.GetLogger().Infof("[WARN] Failed to save subdomains to database: %v", err)
			} else {
				logger.GetLogger().Infof("[OK] Saved %d subdomains to database for %s", len(results), domain)
			}
		}
	}

	return results, nil
}

// EnumerateFresh enumerates subdomains from passive API/CT sources + subfinder WITHOUT
// consulting or writing the database, and without emitting scan-dir JSON. It is intended
// for recurring monitoring, where the caller diffs the returned set against the DB itself
// to detect brand-new hostnames. The result is the unique set of discovered subdomains.
func EnumerateFresh(domain string, threads int) ([]string, error) {
	if strings.TrimSpace(domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}

	var results []string
	unique := make(map[string]bool)
	add := func(subdomain string) {
		subdomain = strings.ToLower(strings.TrimSpace(subdomain))
		if subdomain == "" || strings.Contains(subdomain, "*") {
			return
		}
		if !unique[subdomain] {
			unique[subdomain] = true
			results = append(results, subdomain)
		}
	}

	for _, s := range getSubdomainsFromAPIs(domain) {
		add(s)
	}
	if subfinderResults, err := Subfinder(domain, threads); err != nil {
		logger.GetLogger().Infof("[WARN] EnumerateFresh: subfinder failed for %s: %v", domain, err)
	} else {
		for _, s := range subfinderResults {
			add(s)
		}
	}

	return results, nil
}

// passiveSourceClient bounds every passive-source HTTP call with a timeout.
// Without one, a stalled TCP read (crt.sh is prone to this under load) makes
// getSubdomainsFromAPIs' wg.Wait() block forever — wedging a pipeline enumeration
// worker slot and leaking the socket/goroutine, since Go cannot interrupt an
// in-flight blocking read.
var passiveSourceClient = &http.Client{Timeout: 30 * time.Second}

// maxPassiveSourceBytes caps each passive-source response body: a hostile or
// broken source (or a huge crt.sh dump) must not be read unbounded into memory.
const maxPassiveSourceBytes = 32 << 20

// subdomainMatcher matches hostnames under domain, case-insensitively, and only
// when the name ends there: "x.example.com" in "x.example.community" or
// "x.example.com.evil.net" is not a subdomain of example.com. Group 1 is the
// name.
func subdomainMatcher(domain string) *regexp.Regexp {
	return regexp.MustCompile(fmt.Sprintf(`(?i)([a-z0-9_-][a-z0-9._-]*\.%s)\.?(?:[^a-z0-9.-]|$)`, regexp.QuoteMeta(strings.ToLower(domain))))
}

// findSubdomains returns the lower-cased subdomains re finds in text.
func findSubdomains(re *regexp.Regexp, text string, _ int) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			out = append(out, strings.ToLower(strings.TrimLeft(m[1], ".-_")))
		}
	}
	return out
}

// getSubdomainsFromAPIs collects subdomains from multiple passive DNS and CT sources in parallel
func getSubdomainsFromAPIs(domain string) []string {
	var results []string
	var wg sync.WaitGroup
	var mu sync.Mutex

	subdomainRe := subdomainMatcher(domain)

	addMatches := func(matches []string) {
		mu.Lock()
		results = append(results, matches...)
		mu.Unlock()
	}

	// 1. HackerTarget — plain-text CSV, no auth required
	// https://api.hackertarget.com/hostsearch/?q={domain}
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := passiveSourceClient.Get(fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain))
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		addMatches(findSubdomains(subdomainRe, string(body), -1))
	}()

	// 2. crt.sh — Certificate Transparency logs, JSON
	// https://crt.sh/?q=%.{domain}&output=json
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := passiveSourceClient.Get(fmt.Sprintf("https://crt.sh/?q=%%.%s&output=json", domain))
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		var crtData []map[string]interface{}
		if json.Unmarshal(body, &crtData) == nil {
			for _, entry := range crtData {
				if nameValue, ok := entry["name_value"].(string); ok {
					addMatches(findSubdomains(subdomainRe, nameValue, -1))
				}
			}
		} else {
			// Fallback regex if JSON is malformed
			addMatches(findSubdomains(subdomainRe, string(body), -1))
		}
	}()

	// 3. URLScan.io — optional API key via URLSCAN_API_KEY env var
	// https://urlscan.io/api/v1/search/?q=domain:{domain}
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest("GET",
			fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain:%s&size=200", domain), nil)
		if err != nil {
			return
		}
		if apiKey := apikeys.Get("URLSCAN_API_KEY"); apiKey != "" {
			req.Header.Set("API-Key", apiKey)
		}
		resp, err := passiveSourceClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		var data map[string]interface{}
		if json.Unmarshal(body, &data) != nil {
			return
		}
		results_, _ := data["results"].([]interface{})
		for _, r := range results_ {
			entry, ok := r.(map[string]interface{})
			if !ok {
				continue
			}
			// Parse page.domain field
			if page, ok := entry["page"].(map[string]interface{}); ok {
				if d, ok := page["domain"].(string); ok {
					addMatches(findSubdomains(subdomainRe, d, -1))
				}
			}
			// Also parse task.url which contains the full URL
			if task, ok := entry["task"].(map[string]interface{}); ok {
				if u, ok := task["url"].(string); ok {
					addMatches(findSubdomains(subdomainRe, u, -1))
				}
			}
		}
	}()

	// 4. CertSpotter — Certificate Transparency logs, optional API key via CERTSPOTTER_API_KEY
	// https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest("GET",
			fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain), nil)
		if err != nil {
			return
		}
		if apiKey := apikeys.Get("CERTSPOTTER_API_KEY"); apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
		resp, err := passiveSourceClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		var entries []map[string]interface{}
		if json.Unmarshal(body, &entries) != nil {
			return
		}
		for _, entry := range entries {
			dnsNames, _ := entry["dns_names"].([]interface{})
			for _, name := range dnsNames {
				if s, ok := name.(string); ok {
					addMatches(findSubdomains(subdomainRe, s, -1))
				}
			}
		}
	}()

	// 5. AlienVault OTX — passive DNS, optional API key via OTX_API_KEY
	// https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest("GET",
			fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", domain), nil)
		if err != nil {
			return
		}
		if apiKey := os.Getenv("OTX_API_KEY"); apiKey != "" {
			req.Header.Set("X-OTX-API-KEY", apiKey)
		}
		resp, err := passiveSourceClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		var data map[string]interface{}
		if json.Unmarshal(body, &data) != nil {
			return
		}
		passiveDNS, _ := data["passive_dns"].([]interface{})
		for _, record := range passiveDNS {
			entry, ok := record.(map[string]interface{})
			if !ok {
				continue
			}
			if hostname, ok := entry["hostname"].(string); ok {
				addMatches(findSubdomains(subdomainRe, hostname, -1))
			}
		}
	}()

	// 6. RapidDNS — HTML scrape (no formal free JSON API)
	// https://rapiddns.io/subdomain/{domain}?full=1
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest("GET",
			fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", domain), nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AutoAR/1.0)")
		resp, err := passiveSourceClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		addMatches(findSubdomains(subdomainRe, string(body), -1))
	}()

	// 7. DNSRepo — HTML scrape, best-effort
	// https://dnsrepo.com/subdomains/{domain}
	wg.Add(1)
	go func() {
		defer wg.Done()
		req, err := http.NewRequest("GET",
			fmt.Sprintf("https://dnsrepo.com/subdomains/%s", domain), nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AutoAR/1.0)")
		resp, err := passiveSourceClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxPassiveSourceBytes))
		addMatches(findSubdomains(subdomainRe, string(body), -1))
	}()

	wg.Wait()
	return results
}

// Tests swap them.
var (
	subfinderSearch = Subfinder
	passiveSearch   = subfinderNames
)

// scanSources are the sources a scan asks: subfinder's default ones, and every other one
// with a key. subfinder leaves GitHub, ThreatBook and ZoomEye out by itself, key or not.
func scanSources(keys map[string][]string) []string {
	var out []string
	for _, src := range passive.AllSources {
		if src.IsDefault() || len(keys[strings.ToLower(src.Name())]) > 0 {
			out = append(out, src.Name())
		}
	}
	return out
}

// scanKeys are the keys a scan hands subfinder, by source: those of Settings, and for a
// source without one there those of the operator's own subfinder file.
func scanKeys() map[string][]string {
	keys, err := ConfiguredSourceKeys()
	if err != nil {
		logger.GetLogger().Infof("[WARN] subfinder keys: %v", err)
		keys = map[string][]string{}
	}
	home, _ := os.UserHomeDir()
	for _, path := range []string{os.Getenv("SUBFINDER_CONFIG"), filepath.Join(home, ".config", "subfinder", "config.yaml")} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		own := map[string][]string{}
		if err := yaml.Unmarshal(raw, &own); err != nil {
			logger.GetLogger().Infof("[WARN] subfinder keys in %s: %v", path, err)
		}
		for source, list := range own {
			if source = strings.ToLower(source); len(keys[source]) == 0 {
				keys[source] = list
			}
		}
		break
	}
	return keys
}

// newSubfinder returns subfinder's sources for one scan. Its runner is not used: that one
// takes the raw text of <SOURCE>_API_KEY from the environment instead of the keys it is
// given, so several keys arrive as one, and ZoomEye's and IntelX's without their host.
func newSubfinder() *passive.Agent {
	keys := scanKeys()
	return passive.NewWithProviderConfig(scanSources(keys), nil, false, false, keys)
}

var hostCleaner = strings.NewReplacer("http://", "", "https://", "", "*.", "", "•.", "", "•", "", "/", "")

// Subfinder asks subfinder's sources for the subdomains of domain and returns those that
// resolve to something else than the domain's wildcard.
func Subfinder(domain string, threads int) ([]string, error) {
	dns, err := dnsx.New(dnsx.Options{BaseResolvers: resolve.DefaultResolvers, MaxRetries: 5})
	if err != nil {
		return nil, fmt.Errorf("failed to create the resolver: %v", err)
	}
	(&runner.Options{Silent: true, NoColor: true}).ConfigureOutput()
	resolver := resolve.New()
	resolver.DNSClient = dns
	pool := resolver.NewResolutionPool(max(1, threads), true)
	_ = pool.InitWildcards(domain) // an error says that there is no wildcard

	agent := newSubfinder()
	go func() {
		defer close(pool.Tasks)
		sourceNames(agent, domain, func(host, source string) {
			pool.Tasks <- resolve.HostEntry{Domain: domain, Host: host, Source: source}
		})
	}()
	var results []string
	for r := range pool.Results {
		if r.Type == resolve.Subdomain && !strings.Contains(r.Host, "*") {
			results = append(results, r.Host)
		}
	}
	recordSourceStats(domain, agent.GetStatistics())
	return results, nil
}

// sourceNames asks the sources and gives found each name below domain once.
func sourceNames(agent *passive.Agent, domain string, found func(host, source string)) {
	seen := map[string]bool{}
	for r := range agent.EnumerateSubdomains(domain, "", 0, 30, 10*time.Minute) {
		host := hostCleaner.Replace(strings.TrimSuffix(strings.ToLower(r.Value), "."))
		if r.Type != subscraping.Subdomain || seen[host] || !strings.HasSuffix(host, "."+domain) {
			continue
		}
		seen[host] = true
		found(host, r.Source)
	}
}

// subfinderNames is Subfinder without looking a name up.
func subfinderNames(domain string, _ int) (results []string, err error) {
	(&runner.Options{Silent: true, NoColor: true}).ConfigureOutput()
	agent := newSubfinder()
	sourceNames(agent, domain, func(host, _ string) {
		if !strings.Contains(host, "*") {
			results = append(results, host)
		}
	})
	recordSourceStats(domain, agent.GetStatistics())
	return results, nil
}

// defaultIntelXHost is the IntelX API instance used when INTELX_HOST is unset.
// Accounts created through the free signup on intelx.io are served here; paid
// accounts are assigned a different instance (2.intelx.io) and must set
// INTELX_HOST, because a key is only valid on its own instance.
const defaultIntelXHost = "free.intelx.io"

// defaultZoomEyeHost is the site of a ZoomEye key saved without one.
const defaultZoomEyeHost = "zoomeye.ai"

// writeSubfinderPair emits one of subfinder's two-part provider credentials and
// reports whether it wrote anything.
//
// The shape is load-bearing and not obvious. Subfinder hands every ELEMENT of
// the YAML list to subscraping.CreateApiKeys, whose createMultiPartKey splits
// that single element on ":" and keeps it only when the split yields exactly two
// parts. So the two halves must arrive joined inside ONE string:
//
//	censys: ["id:secret"]     -> 1 usable credential
//	censys: ["id", "secret"]  -> 0 usable credentials, silently
//
// The two-element form this used to write parsed to nothing, with no error
// returned and nothing logged, which is how censys, fofa and passivetotal came
// to be configured on a live deployment yet never actually queried.
func writeSubfinderPair(builder *strings.Builder, provider, first, second string) bool {
	if first == "" || second == "" {
		return false
	}
	// A colon inside either half re-splits into three parts and would be dropped
	// just as silently. Subfinder offers no escaping for this, so warn loudly
	// instead of writing a credential that cannot work.
	if strings.Contains(first, ":") || strings.Contains(second, ":") {
		logger.GetLogger().Infof("[WARN] subfinder %s credential contains a ':' and cannot be encoded; skipping this provider", provider)
		return false
	}
	// %q on the joined string keeps quotes and backslashes in either half escaped.
	builder.WriteString(fmt.Sprintf("%s: [%q]\n", provider, first+":"+second))
	return true
}

// ProviderMap maps an AutoAR environment-variable name to the subfinder source
// it configures. It is exported because the settings API reports provider health
// against it: a second copy of this mapping would drift from this one, and a
// provider silently naming a source that does not exist is precisely the failure
// this codebase keeps hitting. TestGenerateSubfinderConfig_ProvidersExistInSubfinder
// checks every name here against subfinder's own registry.
//
// Providers whose credential is a pair (fofa, intelx) appear here for the health
// report; buildSubfinderConfig writes them through writeSubfinderPair
// and skips them in its generic loop.
func ProviderMap() map[string]string {
	return map[string]string{
		"GITHUB_TOKEN":           "github",
		"SECURITYTRAILS_API_KEY": "securitytrails",
		"VIRUSTOTAL_API_KEY":     "virustotal",
		"BEVIGIL_API_KEY":        "bevigil",
		"URLSCAN_API_KEY":        "urlscan",
		"CERTSPOTTER_API_KEY":    "certspotter",
		"CHAOS_API_KEY":          "chaos",
		"FOFA_EMAIL":             "fofa",
		"FOFA_KEY":               "fofa",
		"FULLHUNT_API_KEY":       "fullhunt",
		"INTELX_API_KEY":         "intelx",
		"QUAKE_API_KEY":          "quake",
		"THREATBOOK_API_KEY":     "threatbook",
		"WHOISXMLAPI_API_KEY":    "whoisxmlapi",
		"ZOOMEYEAPI_API_KEY":     "zoomeyeapi",
	}
}

// buildSubfinderConfig renders the keys of Settings as subfinder's provider config, the
// one source of the credential strings for scans and for the key check.
func buildSubfinderConfig() string {
	providerMap := ProviderMap()

	var builder strings.Builder
	builder.WriteString("# Subfinder Configuration\n")
	builder.WriteString("# Generated automatically from environment variables\n\n")

	// Track which providers we've written
	writtenProviders := make(map[string]bool)

	// Handle special cases first (two-part credentials)
	if writeSubfinderPair(&builder, "fofa", apikeys.Get("FOFA_EMAIL"), apikeys.Get("FOFA_KEY")) {
		writtenProviders["fofa"] = true
	}

	// IntelX is a two-part credential whose FIRST half is the API host, not a
	// second secret: free accounts are served by free.intelx.io and paid ones by
	// 2.intelx.io. A bare key carries no colon and would be discarded, so the
	// host is supplied here. A value already in "host:key" form is passed
	// through untouched, and INTELX_HOST overrides the default.
	if intelxKey := apikeys.Get("INTELX_API_KEY"); intelxKey != "" {
		if strings.Contains(intelxKey, ":") {
			builder.WriteString(fmt.Sprintf("intelx: [%q]\n", intelxKey))
			writtenProviders["intelx"] = true
		} else {
			host := apikeys.Get("INTELX_HOST")
			if host == "" {
				host = defaultIntelXHost
			}
			if writeSubfinderPair(&builder, "intelx", host, intelxKey) {
				writtenProviders["intelx"] = true
			}
		}
	}

	// ZoomEye's key needs its host in front too, and subfinder skips one without. The .org
	// site answers only in its own region.
	if keys := apikeys.All("ZOOMEYEAPI_API_KEY"); len(keys) > 0 {
		quoted := make([]string, len(keys))
		for i, k := range keys {
			if !strings.Contains(k, ":") {
				k = defaultZoomEyeHost + ":" + k
			}
			quoted[i] = fmt.Sprintf("%q", k)
		}
		builder.WriteString(fmt.Sprintf("zoomeyeapi: [%s]\n", strings.Join(quoted, ", ")))
		writtenProviders["zoomeyeapi"] = true
	}

	// Shodan accepts multiple API keys — SHODAN_API_KEYS (comma/newline-separated
	// list, settable from the dashboard) plus the legacy single SHODAN_API_KEY.
	shodanKeys := apikeys.All("SHODAN_API_KEYS")
	if legacy := apikeys.Get("SHODAN_API_KEY"); legacy != "" {
		// Merge the legacy single key in front, then re-parse to dedup.
		shodanKeys = utils.ParseKeyList(strings.Join(append([]string{legacy}, shodanKeys...), ","))
	}
	if len(shodanKeys) > 0 {
		quoted := make([]string, len(shodanKeys))
		for i, k := range shodanKeys {
			quoted[i] = fmt.Sprintf("%q", k)
		}
		builder.WriteString(fmt.Sprintf("shodan: [%s]\n", strings.Join(quoted, ", ")))
		writtenProviders["shodan"] = true
	}

	// Handle single-value providers
	for envVar, providerName := range providerMap {
		// Skip if already written (multi-value providers)
		if writtenProviders[providerName] {
			continue
		}

		// Skip the providers the blocks above already wrote.
		if providerName == "fofa" || providerName == "intelx" || providerName == "shodan" {
			continue
		}

		// apikeys.All is DB-first (Settings) with env fallback and returns every
		// key configured for this provider — subfinder accepts a list, so all of
		// them are used, not just the first.
		keys := apikeys.All(envVar)
		if providerName == "chaos" {
			keys = apikeys.ProjectDiscovery() // CHAOS_API_KEY + PDCP_API_KEY: one key list
		}
		if len(keys) > 0 && !writtenProviders[providerName] {
			quoted := make([]string, len(keys))
			for i, k := range keys {
				quoted[i] = fmt.Sprintf("%q", k)
			}
			builder.WriteString(fmt.Sprintf("%s: [%s]\n", providerName, strings.Join(quoted, ", ")))
			writtenProviders[providerName] = true
		}
	}

	return builder.String()
}
