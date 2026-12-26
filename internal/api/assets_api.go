package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

// The Assets page: eight lists over everything AutoAR knows (see db.AssetTabs). Members see
// what admins see, without the endpoints and scripts that only private scans found.

// foundAssets is one page of a list.
type foundAssets struct {
	Tab     string   `json:"tab"`
	Total   int      `json:"total"`
	Page    int      `json:"page"`
	Size    int      `json:"size"`
	Items   []any    `json:"items"`
	Ignored []string `json:"ignored,omitempty"` // fields of the search that the list does not have
}

func findAssets(tab, q string, live, admin bool, offset, size int) (foundAssets, error) {
	out := foundAssets{Tab: tab, Size: size, Items: []any{}}
	search, err := db.NewAssetSearch(tab, q, live, admin)
	if err != nil {
		return out, err
	}
	out.Ignored = search.Ignored
	if out.Total, err = countAssets(search); err != nil || offset >= out.Total {
		return out, err
	}
	items, err := search.Rows(out.Total, size, offset)
	out.Items = append(out.Items, items...)
	return out, err
}

type assetTotal struct {
	at    time.Time
	count func() (int, error)
}

var (
	assetTotalsMu sync.Mutex
	assetTotals   = map[string]assetTotal{}
)

// countAssets keeps the exact number of a search for a minute. Who asks for a number that is
// being counted waits for it instead of starting the same count again.
func countAssets(search *db.AssetSearch) (int, error) {
	key := search.Key()
	assetTotalsMu.Lock()
	total, ok := assetTotals[key]
	if !ok || time.Since(total.at) > time.Minute {
		if len(assetTotals) >= 1000 {
			clear(assetTotals)
		}
		total = assetTotal{time.Now(), sync.OnceValues(search.Count)}
		assetTotals[key] = total
	}
	assetTotalsMu.Unlock()
	n, err := total.count()
	if err != nil { // the next one tries again
		assetTotalsMu.Lock()
		delete(assetTotals, key)
		assetTotalsMu.Unlock()
	}
	return n, err
}

func failAssets(c *gin.Context, err error) {
	var unreadable *db.AssetSearchError
	switch {
	case errors.As(err, &unreadable):
		c.JSON(http.StatusBadRequest, gin.H{"error": unreadable.Message, "at": unreadable.At})
	case errors.Is(err, db.ErrAssetsSlow):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	default:
		logger.GetLogger().Warnf("[ASSETS] %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The assets could not be read"})
	}
}

// apiAssets — GET /api/assets?tab=&q=&live=1&page=1&size=50
func apiAssets(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	page, _ := strconv.Atoi(c.Query("page"))
	size, _ := strconv.Atoi(c.Query("size"))
	if !slices.Contains([]int{25, 50, 100, 200}, size) {
		size = 50
	}
	page = max(page, 1)
	offset := math.MaxInt
	if page <= offset/size {
		offset = (page - 1) * size
	}
	found, err := findAssets(c.Query("tab"), c.Query("q"), c.Query("live") == "1", requestIsAdmin(c), offset, size)
	found.Page = page
	if err != nil {
		failAssets(c, err)
		return
	}
	c.JSON(http.StatusOK, found)
}

// apiAssetCounts — GET /api/assets/counts
func apiAssetCounts(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	counts, total := gin.H{}, 0
	for _, tab := range db.AssetTabs {
		search, err := db.NewAssetSearch(tab, "", false, requestIsAdmin(c))
		n := 0
		if err == nil {
			n, err = countAssets(search)
		}
		if err != nil {
			failAssets(c, err)
			return
		}
		counts[tab] = n
		total += n
	}
	counts["total"] = total
	c.JSON(http.StatusOK, counts)
}

// mcpSearchAssets is the search of the MCP tool corpus.
func mcpSearchAssets(role, tab, q string, offset, limit int) map[string]any {
	_ = db.EnsureSchema()
	offset = max(offset, 0)
	found, err := findAssets(tab, q, false, role == mcpRoleAdmin, offset, min(max(limit, 1), 200))
	if unreadable := (*db.AssetSearchError)(nil); errors.As(err, &unreadable) {
		err = fmt.Errorf("%s (at character %d)", unreadable.Message, unreadable.At)
	}
	if err != nil {
		return mcpErr(err)
	}
	out := map[string]any{"tab": found.Tab, "total": found.Total, "size": found.Size, "items": found.Items}
	if len(found.Ignored) > 0 {
		out["ignored"] = found.Ignored
	}
	return mcpRows(out, found.Total, offset, len(found.Items))
}

// assetExportMu lets one export read at a time: it goes through a whole list.
var assetExportMu sync.Mutex

// apiAssetExport — GET /api/assets/export?tab=&q=&live=1
// One name per line, everything that matches. The names go into a file first: so the
// database is not kept busy by a slow download, and a list is whole or not there at all.
func apiAssetExport(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	search, err := db.NewAssetSearch(c.Query("tab"), c.Query("q"), c.Query("live") == "1", requestIsAdmin(c))
	if err != nil {
		failAssets(c, err)
		return
	}
	file, err := os.CreateTemp("", "autoar-assets-*")
	if err != nil {
		failAssets(c, err)
		return
	}
	defer file.Close()
	_ = os.Remove(file.Name()) // open until the end of this download, and gone after it
	size, err := writeAssetNames(file, search)
	if err != nil {
		failAssets(c, err)
		return
	}
	// Who stops reading must not keep the file for good.
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	c.DataFromReader(http.StatusOK, size, "text/plain; charset=utf-8", file,
		map[string]string{"Content-Disposition": `attachment; filename="` + c.Query("tab") + `.txt"`})
}

// writeAssetNames fills file and leaves it at its start.
func writeAssetNames(file *os.File, search *db.AssetSearch) (size int64, err error) {
	assetExportMu.Lock()
	defer assetExportMu.Unlock()
	w := bufio.NewWriter(file)
	if err = search.Names(func(name string) error {
		_, err := w.WriteString(name + "\n")
		return err
	}); err != nil {
		return 0, err
	}
	if err = w.Flush(); err != nil {
		return 0, err
	}
	if size, err = file.Seek(0, io.SeekCurrent); err != nil {
		return 0, err
	}
	_, err = file.Seek(0, io.SeekStart)
	return size, err
}

// AssetEntry is one discovered host with enriched recon data.
type AssetEntry struct {
	Host         string   `json:"host"`
	IsLive       bool     `json:"is_live"`
	StatusCode   int      `json:"status_code,omitempty"`
	Title        string   `json:"title,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	CNAMEs       []string `json:"cnames,omitempty"`
	IPs          []string `json:"ips,omitempty"`
	URL          string   `json:"url,omitempty"`
}

func apiScanAssets(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	if _, err := db.GetScan(scanID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "100"))
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 100
	}
	if perPage > 1000 {
		perPage = 1000
	}

	assets := buildAssets(scanID)
	total := len(assets)

	// Slice for pagination
	start := (page - 1) * perPage
	if start < 0 {
		start = 0
	}
	end := start + perPage

	if start >= total {
		start = 0
		if total > 0 {
			end = total
		} else {
			end = 0
		}
		pagedAssets := []AssetEntry{}
		if total > 0 && start < total { // should not happen with start=0
			// ...
		}
		c.JSON(http.StatusOK, gin.H{
			"scan_id":  scanID,
			"total":    total,
			"page":     page,
			"per_page": perPage,
			"assets":   pagedAssets,
		})
		return
	}

	if end > total {
		end = total
	}
	pagedAssets := assets[start:end]

	c.JSON(http.StatusOK, gin.H{
		"scan_id":  scanID,
		"total":    total,
		"page":     page,
		"per_page": perPage,
		"assets":   pagedAssets,
	})
}

// buildAssets reads several result files and merges them by hostname.
func buildAssets(scanID string) []AssetEntry {
	byHost := map[string]*AssetEntry{}

	// Load the scan record once so we can scope DB results to the right domain.
	var scanTarget string
	var scanType string
	if scan, err := db.GetScan(scanID); err == nil && scan != nil {
		scanTarget = normalizeHost(scan.Target)
		scanType = scan.ScanType
	}

	// domainSuffix returns true if host belongs to the scanned domain.
	// Empty scanTarget means we can't filter — accept everything.
	belongsToScan := func(host string) bool {
		if scanTarget == "" {
			return true
		}
		host = strings.ToLower(strings.TrimSpace(host))
		return host == scanTarget ||
			strings.HasSuffix(host, "."+scanTarget)
	}

	getOrCreate := func(host string) *AssetEntry {
		host = normalizeHost(host)
		if host == "" {
			return nil
		}
		if !belongsToScan(host) {
			return nil // reject subdomains from unrelated domains
		}
		if e, ok := byHost[host]; ok {
			return e
		}
		e := &AssetEntry{Host: host}
		byHost[host] = e
		return e
	}

	appendUniq := func(sl []string, v string) []string {
		v = strings.TrimSpace(v)
		if v == "" {
			return sl
		}
		for _, x := range sl {
			if x == v {
				return sl
			}
		}
		return append(sl, v)
	}

	// ── 1. Database-first discovery (Most complete source) ──────────────────
	// For enumeration-style scans, pull the full record from the subdomains table.
	subdomainScanTypes := map[string]bool{
		"domain_run": true, "subdomain_run": true, "recon": true,
		"subdomains": true, "livehosts": true,
	}
	if scanTarget != "" && subdomainScanTypes[scanType] {
		// The DB stores subdomains under the ROOT domain key, not a subdomain target.
		candidates := domainCandidates(scanTarget)
		for _, candidate := range candidates {
			dbEntries, err := db.ListSubdomainsWithStatus(candidate)
			if err != nil || len(dbEntries) == 0 {
				continue
			}
			for _, s := range dbEntries {
				e := getOrCreate(s.Subdomain) // belongsToScan guard already in getOrCreate
				if e == nil {
					continue
				}
				e.IsLive = s.IsLive
				if s.HTTPSURL != "" {
					e.URL = s.HTTPSURL
				} else if s.HTTPURL != "" {
					e.URL = s.HTTPURL
				}
				if s.HTTPSStatus > 0 {
					e.StatusCode = s.HTTPSStatus
				} else if s.HTTPStatus > 0 {
					e.StatusCode = s.HTTPStatus
				}
				if s.Techs != "" {
					for _, t := range strings.Split(s.Techs, ",") {
						e.Technologies = appendUniq(e.Technologies, t)
					}
				}
				if s.CNAMEs != "" {
					for _, c := range strings.Split(s.CNAMEs, ",") {
						e.CNAMEs = appendUniq(e.CNAMEs, c)
					}
				}
			}
			break // Found a match — stop trying candidates
		}
	}

	// ── 2. Files enrichment ──────────────────────────────────────────────────
	for _, name := range []string{
		"live-subs.txt", "live-hosts.txt", "httpx.txt",
	} {
		walkLines(scanID, name, func(line string) {
			// Could be a URL (https://sub.example.com) or bare host
			host := normalizeHost(line)
			if e := getOrCreate(host); e != nil {
				e.IsLive = true
				if strings.HasPrefix(strings.ToLower(line), "http") && e.URL == "" {
					e.URL = strings.TrimSpace(line)
				}
			}
		})
	}
	// Also read livehosts.json — {"results": [{"URL":"https://...", "StatusCode":200, ...}]}
	if raw, _, err := loadFileContent(scanID, "livehosts.json"); err == nil && len(raw) > 0 {
		var wrapper map[string]interface{}
		if json.Unmarshal(raw, &wrapper) == nil {
			if results, ok := wrapper["results"].([]interface{}); ok {
				for _, r := range results {
					obj, ok := r.(map[string]interface{})
					if !ok {
						continue
					}
					rawURL := strPick(obj, "URL", "url", "Host", "host")
					host := normalizeHost(rawURL)
					if e := getOrCreate(host); e != nil {
						e.IsLive = true
						if strings.HasPrefix(strings.ToLower(rawURL), "http") && e.URL == "" {
							e.URL = rawURL
						}
						if sc := intPick(obj, "StatusCode", "status_code", "statusCode"); sc > 0 && e.StatusCode == 0 {
							e.StatusCode = sc
						}
					}
				}
			}
		}
	}

	// Also read cf1016-vulnerabilities.json — findings are implicitly live
	if raw, _, err := loadFileContent(scanID, "cf1016-vulnerabilities.json"); err == nil && len(raw) > 0 {
		var arr []map[string]interface{}
		if json.Unmarshal(raw, &arr) == nil {
			for _, obj := range arr {
				subdomain := strPick(obj, "subdomain", "target")
				host := normalizeHost(subdomain)
				if e := getOrCreate(host); e != nil {
					e.IsLive = true
					if e.StatusCode == 0 {
						e.StatusCode = intPick(obj, "http_status", "status_code")
					}
					if e.URL == "" {
						e.URL = "https://" + host
					}
				}
			}
		}
	}
	// (Database-first discovery above already handled ListLiveSubdomains info)

	// ── 3. Tech-detect — status code, title, tech ────────────────────────────
	// First try the new structured JSON array format (written by tech.go WriteJSONToScanDir):
	// [{"matched-at":"https://host", "status_code":200, "title":"...", "technologies":[...]}]
	for _, name := range []string{"tech-detect.json"} {
		raw, _, err := loadFileContent(scanID, name)
		if err != nil || len(raw) == 0 {
			continue
		}
		// Try JSON array first (new format)
		var arr []map[string]interface{}
		if json.Unmarshal(raw, &arr) == nil && len(arr) > 0 {
			for _, obj := range arr {
				rawURL := strPick(obj, "matched-at", "url", "input", "host")
				host := normalizeHost(rawURL)
				if host == "" {
					continue
				}
				e := getOrCreate(host)
				if e == nil {
					continue
				}
				if strings.HasPrefix(strings.ToLower(rawURL), "http") {
					e.IsLive = true
					if e.URL == "" {
						e.URL = rawURL
					}
				}
				if sc := intPick(obj, "status_code", "status-code", "statusCode"); sc > 0 && e.StatusCode == 0 {
					e.StatusCode = sc
					if sc < 400 {
						e.IsLive = true
					}
				}
				if t := strPick(obj, "title"); t != "" && e.Title == "" {
					e.Title = t
				}
				if techs, ok := obj["technologies"].([]interface{}); ok {
					for _, t := range techs {
						e.Technologies = appendUniq(e.Technologies, strings.TrimSpace(fmt.Sprint(t)))
					}
				}
			}
			continue // Array parsed — skip JSONL attempt
		}
		// Fallback: try JSONL format (legacy httpx -json output — one object per line)
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var obj map[string]interface{}
			if json.Unmarshal([]byte(line), &obj) != nil {
				continue
			}
			rawURL := strPick(obj, "url", "input", "host")
			host := normalizeHost(rawURL)
			if host == "" {
				continue
			}
			e := getOrCreate(host)
			if e == nil {
				continue
			}
			if strings.HasPrefix(strings.ToLower(rawURL), "http") {
				e.IsLive = true
				if e.URL == "" {
					e.URL = rawURL
				}
			}
			if sc := intPick(obj, "status-code", "status_code", "statusCode"); sc > 0 {
				e.StatusCode = sc
				if sc < 400 {
					e.IsLive = true
				}
			}
			if t := strPick(obj, "title"); t != "" && e.Title == "" {
				e.Title = t
			}
			if techs, ok := obj["tech"].([]interface{}); ok {
				for _, t := range techs {
					e.Technologies = appendUniq(e.Technologies, strings.TrimSpace(fmt.Sprint(t)))
				}
			}
			if techs, ok := obj["technologies"].([]interface{}); ok {
				for _, t := range techs {
					e.Technologies = appendUniq(e.Technologies, strings.TrimSpace(fmt.Sprint(t)))
				}
			}
		}
	}

	// Fallback: parse tech-detect.txt plain text format written by the tech module:
	// "https://host.example.com [200] [Page Title] [nginx] [WordPress,PHP]"
	for _, name := range []string{"tech-detect.txt"} {
		raw, _, err := loadFileContent(scanID, name)
		if err != nil || len(raw) == 0 {
			continue
		}
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// First token is the URL
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			rawURL := fields[0]
			host := normalizeHost(rawURL)
			if host == "" {
				continue
			}
			e := getOrCreate(host)
			if e == nil {
				continue
			}
			if strings.HasPrefix(strings.ToLower(rawURL), "http") {
				e.IsLive = true
				if e.URL == "" {
					e.URL = rawURL
				}
			}
			// Extract bracketed fields: [statusCode] [title] [server] [techs]
			// Format: url [200] [Title text] [nginx/1.x] [WordPress,PHP]
			rest := strings.TrimSpace(strings.TrimPrefix(line, rawURL))
			var brackets []string
			for {
				start := strings.Index(rest, "[")
				if start < 0 {
					break
				}
				end := strings.Index(rest[start:], "]")
				if end < 0 {
					break
				}
				val := rest[start+1 : start+end]
				brackets = append(brackets, strings.TrimSpace(val))
				rest = rest[start+end+1:]
			}
			if len(brackets) >= 1 && e.StatusCode == 0 {
				var code int
				if _, err := fmt.Sscanf(brackets[0], "%d", &code); err == nil && code > 0 {
					e.StatusCode = code
					if code < 400 {
						e.IsLive = true
					}
				}
			}
			if len(brackets) >= 2 && e.Title == "" && brackets[1] != "" {
				e.Title = brackets[1]
			}
			// brackets[2] = server header (skip)
			// brackets[3] = comma-separated technologies
			if len(brackets) >= 4 && brackets[3] != "" {
				for _, t := range strings.Split(brackets[3], ",") {
					s := strings.TrimSpace(t)
					if s != "" {
						e.Technologies = appendUniq(e.Technologies, s)
					}
				}
			}
		}
	}

	// ── 4. CNAMEs — plain text + structured JSON ─────────────────────────────
	for _, name := range []string{"cnames.txt", "cname.txt", "cname-results.txt", "cname-records.txt"} {
		walkLines(scanID, name, func(line string) {
			// dnsx format: "sub.domain.com CNAME target.domain.com" OR
			// "sub.domain.com --> target.domain.com"
			parts := strings.Fields(strings.ReplaceAll(strings.ReplaceAll(line, "-->", " "), "->", " "))
			if len(parts) < 2 {
				return
			}
			host := normalizeHost(parts[0])
			// Last token is the CNAME target
			cname := strings.TrimSuffix(strings.TrimSpace(parts[len(parts)-1]), ".")
			if e := getOrCreate(host); e != nil && cname != "" && cname != host {
				e.CNAMEs = appendUniqStr(e.CNAMEs, cname)
			}
		})
	}
	// Also parse cname-records.json (structured file written by the cnames module)
	// Format: {"records": [{"subdomain": "sub.example.com", "cname": "target.example.com", "type": "CNAME"}]}
	if raw, _, err := loadFileContent(scanID, "cname-records.json"); err == nil && len(raw) > 0 {
		var wrapper map[string]interface{}
		if json.Unmarshal(raw, &wrapper) == nil {
			if records, ok := wrapper["records"].([]interface{}); ok {
				for _, r := range records {
					obj, ok := r.(map[string]interface{})
					if !ok {
						continue
					}
					subdomain := strings.TrimSpace(fmt.Sprint(obj["subdomain"]))
					cnameVal := strings.TrimSuffix(strings.TrimSpace(fmt.Sprint(obj["cname"])), ".")
					if subdomain == "" || cnameVal == "" || cnameVal == "<nil>" {
						continue
					}
					host := normalizeHost(subdomain)
					if e := getOrCreate(host); e != nil && cnameVal != host {
						e.CNAMEs = appendUniqStr(e.CNAMEs, cnameVal)
					}
				}
			}
		}
	}

	// ── 5. Build sorted slice ────────────────────────────────────────────────
	result := make([]AssetEntry, 0, len(byHost))
	for _, e := range byHost {
		result = append(result, *e)
	}
	sort.Slice(result, func(i, j int) bool {
		// Live before dead, then alphabetical
		if result[i].IsLive != result[j].IsLive {
			return result[i].IsLive
		}
		return result[i].Host < result[j].Host
	})
	return result
}

// ── helpers ──────────────────────────────────────────────────────────────────

// walkLines reads a file line-by-line and calls fn for each non-empty, non-comment line.
func walkLines(scanID, fileName string, fn func(string)) {
	raw, _, err := loadFileContent(scanID, fileName)
	if err != nil || len(raw) == 0 {
		return
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fn(line)
	}
}

// normalizeHost extracts the bare hostname from a URL or bare host string.
func normalizeHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "http") {
		u, err := url.Parse(s)
		if err == nil {
			s = u.Hostname()
		}
	}
	// Strip trailing dot (DNSex)
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(strings.TrimSpace(s))
	return s
}

// domainCandidates returns the input plus progressively shorter parent domains.
// e.g. "www.fasttest.com" → ["www.fasttest.com", "fasttest.com"]
// This lets buildAssets find subdomains stored under a root domain key even when
// the scan target is a subdomain (e.g. subdomain_run against www.fasttest.com).
func domainCandidates(target string) []string {
	h := normalizeHost(target)
	if h == "" {
		return nil
	}
	var out []string
	for {
		out = append(out, h)
		dot := strings.Index(h, ".")
		if dot < 0 {
			break
		}
		parent := h[dot+1:]
		if !strings.Contains(parent, ".") {
			// Stop before we hit a bare TLD (e.g. "com")
			break
		}
		h = parent
	}
	return out
}

// strPick returns the first non-empty string value from keys in obj.
func strPick(obj map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

// intPick returns the first non-zero int value from keys in obj.
func intPick(obj map[string]interface{}, keys ...string) int {
	for _, k := range keys {
		if v, ok := obj[k]; ok && v != nil {
			switch t := v.(type) {
			case float64:
				if t > 0 {
					return int(t)
				}
			case int:
				if t > 0 {
					return t
				}
			}
		}
	}
	return 0
}

// appendUniqStr is a package-level variant of appendUniq for string slices.
func appendUniqStr(sl []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return sl
	}
	for _, x := range sl {
		if x == v {
			return sl
		}
	}
	return append(sl, v)
}
