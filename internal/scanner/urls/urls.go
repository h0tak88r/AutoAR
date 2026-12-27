package urls

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/scanner/livehosts"
	jsfindertool "github.com/h0tak88r/AutoAR/internal/tools/jsfinder"
	urlfindertool "github.com/h0tak88r/AutoAR/internal/tools/urlfinder"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/projectdiscovery/katana/pkg/engine/standard"
	katanaoutput "github.com/projectdiscovery/katana/pkg/output"
	katanatypes "github.com/projectdiscovery/katana/pkg/types"
)

// Result summarizes URL collection for a domain.
type Result struct {
	Domain          string
	Threads         int
	TotalURLs       int
	JSURLs          int
	AllFile         string
	JSFile          string
	InterestingFile string
}

// RunKatanaPhase runs Katana crawling as a standalone pipeline phase for a domain.
// Called explicitly by the subdomain workflow after URL collection completes.
// Results are written to katana-urls.txt in the domain urls/ directory and
// persisted as katana-urls.json in the scan results directory.
func RunKatanaPhase(domain string) error {
	resultsDir := utils.GetResultsDir()
	dirDomain := domain
	domainDir := filepath.Join(resultsDir, utils.SanitizeTargetSegment(dirDomain))
	liveFile := filepath.Join(domainDir, "subs", "live-subs.txt")
	kataFile := filepath.Join(domainDir, "urls", "katana-urls.txt")

	fi, err := os.Stat(liveFile)
	if err != nil || fi.Size() == 0 {
		return fmt.Errorf("no live hosts file found for %s", domain)
	}

	kataURLs := runKatana(liveFile, domain)
	if len(kataURLs) == 0 {
		logger.GetLogger().Infof("[INFO] Katana: no URLs found for %s", domain)
		// Write no-findings sentinel so the dashboard shows the module as completed
		if scanID := utils.GetCurrentScanID(); scanID != "" {
			_ = utils.WriteNoFindingsJSON(scanID, dirDomain, "katana-crawler", "katana-no-findings.json")
		}
		return nil
	}
	logger.GetLogger().Infof("[OK] Katana: Found %d URLs for %s", len(kataURLs), domain)

	// Save katana URLs to their own file (not mixed into all-urls.txt)
	_ = os.MkdirAll(filepath.Dir(kataFile), 0755)
	_ = utils.WriteLines(kataFile, kataURLs)

	if scanID := utils.GetCurrentScanID(); scanID != "" {
		_ = utils.WriteLinesAsJSON(scanID, dirDomain, "katana-crawler", "katana-urls.json", kataURLs)
	}
	return nil
}

// CollectURLs ensures live hosts exist for a domain and then collects URLs and JS URLs
// using external tools (urlfinder and jsfinder), mirroring modules/urls.sh behaviour.
// If skipSubdomainEnum is true, it treats the input as a single subdomain and skips
// subdomain enumeration (no livehosts filtering, no wildcard API queries).
func CollectURLs(domain string, threads int, skipSubdomainEnum bool) (*Result, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if threads <= 0 {
		threads = 100
	}

	// Determine which domain to use for directory structure
	// In subdomain mode, use the actual subdomain; otherwise use root domain
	var dirDomain string
	if skipSubdomainEnum {
		// Use the subdomain itself for directory structure
		dirDomain = domain
	} else {
		// Extract root domain for directory structure
		dirDomain = extractRootDomain(domain)
	}

	// Initialize directory structure
	domainDir, err := utils.DomainDirInit(dirDomain)
	if err != nil {
		return nil, fmt.Errorf("failed to init domain dir: %v", err)
	}

	subsDir := filepath.Join(domainDir, "subs")
	urlsDir := filepath.Join(domainDir, "urls")
	if err := utils.EnsureDir(urlsDir); err != nil {
		return nil, fmt.Errorf("failed to ensure urls dir: %v", err)
	}

	var liveFile string
	if skipSubdomainEnum {
		// For subdomain mode, use the existing live-subs.txt file if it exists
		// Otherwise create it with the subdomain
		liveFile = filepath.Join(subsDir, "live-subs.txt")
		if _, err := os.Stat(liveFile); os.IsNotExist(err) {
			// If file doesn't exist, create it with the subdomain
			// Ensure it has protocol for consistency
			subdomainURL := domain
			if !strings.HasPrefix(subdomainURL, "http://") && !strings.HasPrefix(subdomainURL, "https://") {
				subdomainURL = "https://" + subdomainURL
			}
			_ = utils.WriteLines(liveFile, []string{subdomainURL})
		}
		logger.GetLogger().Infof("[INFO] Subdomain mode: scanning %s directly (no subdomain enumeration)", domain)
	} else {
		// Get live hosts file (checks file first, then database)
		liveFile, err = livehosts.GetLiveHostsFile(domain)
		if err != nil {
			logger.GetLogger().Infof("[WARN] Failed to get live hosts file for %s: %v, attempting to create it", domain, err)
			// Fallback: try to create it by running livehosts
			liveRes, err2 := livehosts.FilterLiveHosts(domain, threads, true)
			if err2 != nil {
				logger.GetLogger().Infof("[WARN] livehosts filtering failed for %s: %v", domain, err2)
			} else if liveRes != nil && liveRes.LiveSubsFile != "" {
				liveFile = liveRes.LiveSubsFile
			}
		}
	}

	// Prepare output files
	allFile := filepath.Join(urlsDir, "all-urls.txt")
	jsFile := filepath.Join(urlsDir, "js-urls.txt")

	// Reuse a recent collection by this collector version (see URLsCacheFresh);
	// older or stamp-less ones are redone.
	if info, err := os.Stat(allFile); err == nil && info.Size() > 0 && URLsCacheFresh(urlsDir) {
		if jsInfo, err := os.Stat(jsFile); err == nil && jsInfo.Size() >= 0 {
			// URLs already collected, read and return them
			allURLs, _ := readLines(allFile)
			jsURLs, _ := readLines(jsFile)
			logger.GetLogger().Infof("[INFO] Using existing URLs for %s (%d total URLs, %d JS URLs)", dirDomain, len(allURLs), len(jsURLs))
			// The scan's own results are the JSON files a fresh run writes; a
			// reuse wrote none, so the scan showed no URLs.
			writeURLsJSON(dirDomain, allURLs, jsURLs, FilterInterestingURLs(allURLs))
			return &Result{
				Domain:    dirDomain,
				Threads:   threads,
				TotalURLs: len(allURLs),
				JSURLs:    len(jsURLs),
				AllFile:   allFile,
				JSFile:    jsFile,
			}, nil
		}
	}

	_ = utils.WriteLines(allFile, nil)
	_ = utils.WriteLines(jsFile, nil)

	// 1) Collect URLs with embedded urlfinder library
	logger.GetLogger().Infof("[INFO] Collecting URLs with embedded urlfinder for %s", domain)
	if _, err := urlfindertool.FindURLsToFile(domain, allFile, urlfindertool.Options{
		AllSources:        true,
		SkipSubdomainEnum: skipSubdomainEnum,
	}); err != nil {
		logger.GetLogger().Infof("[WARN] urlfinder library failed for %s: %v", domain, err)
	}

	// 2) Collect URLs from external APIs (VirusTotal, Wayback, URLScan, OTX, Common Crawl)
	logger.GetLogger().Infof("[INFO] Collecting URLs from external APIs for %s", domain)
	externalURLs := collectExternalURLs(domain, skipSubdomainEnum)
	if len(externalURLs) > 0 {
		logger.GetLogger().Infof("[OK] Found %d URLs from external APIs", len(externalURLs))
		// Merge external URLs with existing URLs
		existingURLs, _ := readLines(allFile)
		allURLs := utils.UniqueStrings(append(existingURLs, externalURLs...))
		_ = utils.WriteLines(allFile, allURLs)
	}

	// 3) Collect JS URLs with embedded jsfinder over live hosts
	if fi, err := os.Stat(liveFile); err == nil && fi.Size() > 0 {
		logger.GetLogger().Infof("[INFO] Running embedded jsfinder on live hosts for %s", domain)
		liveURLs, err := readLines(liveFile)
		if err != nil {
			logger.GetLogger().Infof("[WARN] Failed to read live hosts file for jsfinder: %v", err)
		} else {
			jsMatches, err := jsfindertool.Extract(liveURLs, jsfindertool.ExtractOptions{
				Concurrency: threads,
				Silent:      true,
			})
			if err != nil {
				logger.GetLogger().Infof("[WARN] jsfinder library failed for %s: %v", domain, err)
			} else if len(jsMatches) > 0 {
				if err := utils.WriteLines(jsFile, jsMatches); err != nil {
					logger.GetLogger().Infof("[WARN] Failed to write jsfinder results: %v", err)
				}
			}
		}
	}

	// 4) Merge JS URLs from all-urls.txt into js-urls.txt and deduplicate
	allURLs, _ := readLines(allFile)
	jsURLs, _ := readLines(jsFile)
	for _, u := range allURLs {
		if IsJSURL(u) {
			jsURLs = append(jsURLs, u)
		}
	}

	jsURLs = utils.UniqueStrings(jsURLs)
	_ = utils.WriteLines(jsFile, jsURLs)

	// 5) Merge js-urls.txt back into all-urls.txt and deduplicate
	allURLs = utils.UniqueStrings(append(allURLs, jsURLs...))
	_ = utils.WriteLines(allFile, allURLs)

	total := len(allURLs)
	jsCount := len(jsURLs)
	logger.GetLogger().Infof("[OK] Found %d total URLs; %d JavaScript URLs for %s", total, jsCount, domain)
	writeURLsStamp(urlsDir)

	interestingFile := filepath.Join(urlsDir, "interesting-urls.txt")
	interesting := FilterInterestingURLs(allURLs)
	_ = utils.WriteLines(interestingFile, interesting)
	logger.GetLogger().Infof("[OK] Interesting URLs: %d written to %s", len(interesting), interestingFile)

	writeURLsJSON(dirDomain, allURLs, jsURLs, interesting)

	return &Result{
		Domain:          dirDomain,
		Threads:         threads,
		TotalURLs:       total,
		JSURLs:          jsCount,
		AllFile:         allFile,
		JSFile:          jsFile,
		InterestingFile: interestingFile,
	}, nil
}

// CollectArchivedURLs collects what the archives know of a domain and the names below it, or
// with hostOnly of that one host, and sends nothing to it. The files of a full collection stay
// as they are, so that the next scan does not take this one for it.
func CollectArchivedURLs(domain string, hostOnly bool) (*Result, error) {
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	all := collectExternalURLs(domain, hostOnly)
	if hostOnly { // URLScan and VirusTotal also know the names below it
		all = slices.DeleteFunc(all, func(raw string) bool {
			u, err := url.Parse(raw)
			return err != nil || !strings.EqualFold(u.Hostname(), domain)
		})
	}
	var js []string
	for _, u := range all {
		if IsJSURL(u) {
			js = append(js, u)
		}
	}
	logger.GetLogger().Infof("[OK] The archives have %d URLs of %s; %d JavaScript URLs", len(all), domain, len(js))
	writeURLsJSON(domain, all, js, FilterInterestingURLs(all))
	return &Result{Domain: domain, TotalURLs: len(all), JSURLs: len(js)}, nil
}

// extractRootDomain extracts the root domain from a subdomain
// e.g., "www.example.com" -> "example.com", "sub.sub.example.com" -> "example.com"
func extractRootDomain(host string) string {
	return utils.RootDomain(host)
}

// FilterInterestingURLs returns the subset of URLs that are likely high-value
// for manual testing, grouped into 7 categories.
func FilterInterestingURLs(urls []string) []string {
	var out []string
	seen := make(map[string]bool)

	add := func(u string) {
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}

	for _, u := range urls {
		lower := strings.ToLower(u)

		// 1) Legacy tech file extensions
		if containsAny(lower, ".php", ".asp", ".aspx", ".cfm", ".cgi", ".pl", ".jsp") {
			add(u)
			continue
		}
		// 2) Auth / token parameters
		if containsAny(lower,
			"?token=", "&token=", "?access_token=", "&access_token=",
			"?api_key=", "&api_key=", "?key=", "&key=",
			"?secret=", "&secret=", "?password=", "&password=",
			"?passwd=", "&passwd=", "?auth=", "&auth=") {
			add(u)
			continue
		}
		// 3) Admin / dashboard panels
		if containsAny(lower,
			"/admin", "/administrator", "/wp-admin", "/wp-login",
			"/manager", "/dashboard", "/console", "/panel", "/cpanel",
			"/phpmyadmin", "/adminer") {
			add(u)
			continue
		}
		// 4) API endpoints
		if containsAny(lower, "/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/rpc/") {
			add(u)
			continue
		}
		// 5) Sensitive file exposures
		if containsAny(lower,
			".env", ".git", ".bak", ".backup", ".sql", ".db", ".log",
			".config", ".conf", ".key", ".pem", ".p12", ".pfx",
			"config.json", "config.yml", "config.yaml", "settings.py",
			"credentials", "secrets") {
			add(u)
			continue
		}
		// 6) Open redirect parameters
		if containsAny(lower,
			"?redirect=", "&redirect=", "?next=", "&next=",
			"?url=", "&url=", "?return=", "&return=",
			"?redir=", "&redir=", "?forward=", "&forward=",
			"?goto=", "&goto=", "?continue=", "&continue=") {
			add(u)
			continue
		}
		// 7) Debug / test / staging paths
		if containsAny(lower, "/debug", "/test", "/dev", "/staging", "/beta", "/internal", "/health", "/metrics", "/actuator") {
			add(u)
			continue
		}
	}

	return out
}

// containsAny reports whether s contains any of the given substrings.
func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// helpers

// readLines reads non-empty lines from a file.
func readLines(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	var lines []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}

// writeLines writes lines to a file (one per line). If lines is nil, creates/empties the file.

// uniqueStrings returns a deduplicated slice preserving order.

// collectExternalURLs collects URLs from external APIs (VirusTotal, Wayback, URLScan, OTX, Common Crawl).
// If skipSubdomainEnum is true, queries are made for the specific subdomain instead of *.domain patterns.
// All are asked at once: one that is down or slow neither stops nor delays the others.
func collectExternalURLs(domain string, skipSubdomainEnum bool) []string {
	client := archiveClient(60 * time.Second)
	found := make([][]string, 5)
	var wg sync.WaitGroup
	scanID := utils.GetCurrentScanID()
	for i, collect := range []func(){
		func() { found[0] = collectVirusTotalURLs(client, domain, skipSubdomainEnum) },
		// A root-domain CDX listing can take minutes.
		func() { found[1] = collectWaybackURLs(archiveClient(waybackWait), domain, skipSubdomainEnum) },
		func() { found[2] = collectURLScanURLs(client, domain, skipSubdomainEnum) },
		func() { found[3] = collectOTXURLs(client, domain, skipSubdomainEnum) },
		func() { found[4] = collectCommonCrawlURLs(client, domain, skipSubdomainEnum) },
	} {
		wg.Go(func() {
			if scanID != "" { // its log is found by the goroutine
				utils.SetGoroutineScanID(scanID)
				defer utils.ClearGoroutineScanID()
			}
			defer func() {
				if r := recover(); r != nil {
					logger.GetLogger().Infof("[WARN] archive source %d: %v", i, r)
				}
			}()
			collect()
		})
	}
	wg.Wait()
	return utils.UniqueStrings(slices.Concat(found...))
}

// collectVirusTotalURLs fetches URLs from VirusTotal API
func collectVirusTotalURLs(client *http.Client, domain string, skipSubdomainEnum bool) []string {
	apiKey := apikeys.Get("VIRUSTOTAL_API_KEY")
	if apiKey == "" {
		logger.GetLogger().Infof("[INFO] VIRUSTOTAL_API_KEY not set, skipping VirusTotal")
		return nil
	}

	url := fmt.Sprintf("https://www.virustotal.com/vtapi/v2/domain/report?apikey=%s&domain=%s", apiKey, domain)
	logger.GetLogger().Infof("[INFO] Fetching URLs from VirusTotal for %s", domain)

	resp, err := client.Get(url)
	if err != nil {
		logger.GetLogger().Infof("[WARN] VirusTotal API request failed: %v", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.GetLogger().Infof("[WARN] VirusTotal API returned status %d", resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Failed to read VirusTotal response: %v", err)
		return nil
	}

	var result struct {
		DetectedURLs   [][]interface{} `json:"detected_urls"`
		UndetectedURLs [][]interface{} `json:"undetected_urls"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		logger.GetLogger().Infof("[WARN] Failed to parse VirusTotal JSON: %v", err)
		return nil
	}

	var urls []string
	// detected_urls format: [url, scan_id, scan_date, positives, total, permalink]
	for _, entry := range result.DetectedURLs {
		if len(entry) > 0 {
			if urlStr, ok := entry[0].(string); ok {
				urls = append(urls, urlStr)
			}
		}
	}
	// undetected_urls format: [url, scan_id, scan_date, positives, total, permalink]
	for _, entry := range result.UndetectedURLs {
		if len(entry) > 0 {
			if urlStr, ok := entry[0].(string); ok {
				urls = append(urls, urlStr)
			}
		}
	}

	logger.GetLogger().Infof("[OK] VirusTotal: Found %d URLs", len(urls))
	return urls
}

// collectWaybackURLs fetches URLs from Wayback Machine CDX API
func collectWaybackURLs(client *http.Client, domain string, skipSubdomainEnum bool) []string {
	var url string
	if skipSubdomainEnum {
		// For subdomain mode, query the specific subdomain directly
		url = fmt.Sprintf("%s/cdx/search/cdx?url=%s/*&output=text&fl=original&collapse=urlkey", waybackBase, domain)
	} else {
		// For domain mode, use wildcard pattern
		url = fmt.Sprintf("%s/cdx/search/cdx?url=*.%s/*&output=text&fl=original&collapse=urlkey", waybackBase, domain)
	}
	logger.GetLogger().Infof("[INFO] Fetching URLs from Wayback Machine for %s", domain)

	resp, err := archiveGet(client, url, "Wayback Machine")
	if err != nil {
		logger.GetLogger().Infof("[WARN] Wayback Machine API request failed: %v", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.GetLogger().Infof("[WARN] Wayback Machine API returned status %d", resp.StatusCode)
		return nil
	}

	urls, err := readLinesPartial(resp.Body)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Wayback Machine listing cut off (%v) — keeping the %d URLs read", err, len(urls))
	}
	logger.GetLogger().Infof("[OK] Wayback Machine: Found %d URLs", len(urls))
	return urls
}

// collectURLScanURLs fetches URLs from URLScan.io API
func collectURLScanURLs(client *http.Client, domain string, skipSubdomainEnum bool) []string {
	apiKey := apikeys.Get("URLSCAN_API_KEY")
	var url string
	if skipSubdomainEnum {
		// For subdomain mode, query the specific subdomain
		url = fmt.Sprintf("%s/api/v1/search/?q=domain:%s&size=10000", urlscanBase, domain)
	} else {
		// For domain mode, use domain pattern
		url = fmt.Sprintf("%s/api/v1/search/?q=domain:%s&size=10000", urlscanBase, domain)
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Failed to create URLScan request: %v", err)
		return nil
	}

	if apiKey != "" {
		req.Header.Set("API-Key", apiKey)
	}

	logger.GetLogger().Infof("[INFO] Fetching URLs from URLScan.io for %s", domain)

	resp, err := archiveDo(client, req, "URLScan.io")
	if err != nil {
		logger.GetLogger().Infof("[WARN] URLScan.io API request failed: %v", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.GetLogger().Infof("[WARN] URLScan.io API returned status %d", resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Failed to read URLScan.io response: %v", err)
		return nil
	}

	var result struct {
		Results []struct {
			Page struct {
				URL string `json:"url"`
			} `json:"page"`
		} `json:"results"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		logger.GetLogger().Infof("[WARN] Failed to parse URLScan.io JSON: %v", err)
		return nil
	}

	var urls []string
	for _, item := range result.Results {
		if item.Page.URL != "" {
			urls = append(urls, item.Page.URL)
		}
	}

	logger.GetLogger().Infof("[OK] URLScan.io: Found %d URLs", len(urls))
	return urls
}

// collectOTXURLs fetches URLs from AlienVault OTX API
func collectOTXURLs(client *http.Client, domain string, skipSubdomainEnum bool) []string {
	// A host's URLs live under the hostname indicator; the domain indicator
	// covers a registrable domain and its subdomains.
	kind := "domain"
	if skipSubdomainEnum {
		kind = "hostname"
	}
	url := fmt.Sprintf("%s/api/v1/indicators/%s/%s/url_list?limit=500", otxBase, kind, domain)
	logger.GetLogger().Infof("[INFO] Fetching URLs from AlienVault OTX for %s", domain)

	resp, err := archiveGet(client, url, "AlienVault OTX")
	if err != nil {
		logger.GetLogger().Infof("[WARN] OTX API request failed: %v", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.GetLogger().Infof("[WARN] OTX API returned status %d", resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Failed to read OTX response: %v", err)
		return nil
	}

	var result struct {
		URLList []struct {
			URL string `json:"url"`
		} `json:"url_list"`
	}

	if err := json.Unmarshal(body, &result); err != nil {
		logger.GetLogger().Infof("[WARN] Failed to parse OTX JSON: %v", err)
		return nil
	}

	var urls []string
	for _, item := range result.URLList {
		if item.URL != "" {
			urls = append(urls, item.URL)
		}
	}

	logger.GetLogger().Infof("[OK] OTX: Found %d URLs", len(urls))
	return urls
}

// collectCommonCrawlURLs fetches URLs from Common Crawl API
func collectCommonCrawlURLs(client *http.Client, domain string, skipSubdomainEnum bool) []string {
	if commonCrawlDown() {
		logger.GetLogger().Infof("[INFO] Common Crawl skipped (failing recently)")
		return nil
	}
	index := latestCommonCrawlIndex(client)
	var url string
	if skipSubdomainEnum {
		// For subdomain mode, query the specific subdomain directly
		url = fmt.Sprintf("%s/%s-index?url=%s/*&output=json&fl=timestamp,url,mime,status,digest", commonCrawlBase, index, domain)
	} else {
		// For domain mode, use wildcard pattern
		url = fmt.Sprintf("%s/%s-index?url=*.%s/*&output=json&fl=timestamp,url,mime,status,digest", commonCrawlBase, index, domain)
	}
	logger.GetLogger().Infof("[INFO] Fetching URLs from Common Crawl (%s) for %s", index, domain)

	resp, err := archiveGet(client, url, "Common Crawl")
	if err != nil {
		logger.GetLogger().Infof("[WARN] Common Crawl API request failed: %v", err)
		markCommonCrawlDown()
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.GetLogger().Infof("[WARN] Common Crawl API returned status %d", resp.StatusCode)
		if resp.StatusCode >= 500 {
			markCommonCrawlDown()
		}
		return nil
	}

	lines, err := readLinesPartial(resp.Body)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Common Crawl listing cut off (%v) — keeping the %d lines read", err, len(lines))
	}
	var urls []string
	for _, line := range lines {

		var entry struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			if entry.URL != "" {
				urls = append(urls, entry.URL)
			}
		}
	}

	logger.GetLogger().Infof("[OK] Common Crawl: Found %d URLs", len(urls))
	return urls
}

// runKatana uses the katana Go package (standard crawler) to crawl all live hosts
// from liveFile and return unique discovered URLs.
// It is time-boxed to 4 minutes to avoid blocking the pipeline.
func runKatana(liveFile, domain string) []string {
	hosts, err := readLines(liveFile)
	if err != nil || len(hosts) == 0 {
		return nil
	}

	logger.GetLogger().Infof("[INFO] Katana (pkg): crawling %d hosts for %s", len(hosts), domain)

	var mu sync.Mutex
	var crawledURLs []string

	// Limit to 30 hosts to keep memory/time under control
	if len(hosts) > 30 {
		hosts = hosts[:30]
	}

	opts := &katanatypes.Options{
		URLs:               hosts,
		MaxDepth:           3,
		Concurrency:        10,
		Parallelism:        5,
		Timeout:            5,
		ScrapeJSResponses:  true,
		KnownFiles:         "all",
		Silent:             true,
		NoColors:           true,
		DisableUpdateCheck: true,
		OnResult: func(result katanaoutput.Result) {
			if result.Request != nil && result.Request.URL != "" {
				mu.Lock()
				crawledURLs = append(crawledURLs, result.Request.URL)
				mu.Unlock()
			}
		},
	}

	// NewCrawlerOptions builds the internal CrawlerOptions from user Options.
	crawlerOpts, err := katanatypes.NewCrawlerOptions(opts)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Katana: failed to build crawler options for %s: %v", domain, err)
		return nil
	}
	defer crawlerOpts.Close()

	crawler, err := standard.New(crawlerOpts)
	if err != nil {
		logger.GetLogger().Infof("[WARN] Katana: failed to create crawler for %s: %v", domain, err)
		return nil
	}
	defer crawler.Close()

	// Time-box to 4 minutes
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				logger.GetLogger().Infof("[WARN] Katana crawl panic recovered for %s: %v", domain, r)
			}
		}()
		for _, u := range hosts {
			crawler.Crawl(u) //nolint:errcheck
		}
	}()

	select {
	case <-done:
	case <-time.After(4 * time.Minute):
		logger.GetLogger().Infof("[WARN] Katana timed out after 4m for %s", domain)
	}

	results := utils.UniqueStrings(crawledURLs)
	logger.GetLogger().Infof("[OK] Katana: found %d URLs for %s", len(results), domain)
	return results
}

// writeURLsJSON writes the scan's URL results (local-first JSON in the
// current scan's folder).
func writeURLsJSON(dirDomain string, allURLs, jsURLs, interesting []string) {
	scanID := utils.GetCurrentScanID()
	if scanID == "" {
		return
	}
	if len(allURLs) == 0 {
		_ = utils.WriteNoFindingsJSON(scanID, dirDomain, "urls", "urls.json")
		return
	}
	if err := utils.WriteLinesAsJSON(scanID, dirDomain, "urls", "urls.json", allURLs); err != nil {
		logger.GetLogger().Infof("[WARN] Failed to write URLs JSON: %v", err)
	}
	if len(jsURLs) > 0 {
		if err := utils.WriteLinesAsJSON(scanID, dirDomain, "js-urls", "js-urls.json", jsURLs); err != nil {
			logger.GetLogger().Infof("[WARN] Failed to write JS URLs JSON: %v", err)
		}
	}
	if len(interesting) > 0 {
		if err := utils.WriteLinesAsJSON(scanID, dirDomain, "interesting-urls", "interesting-urls.json", interesting); err != nil {
			logger.GetLogger().Infof("[WARN] Failed to write interesting URLs JSON: %v", err)
		}
	}
}
