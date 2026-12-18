package api

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
)

const scanResultMaxBody = 12 * 1024 * 1024

// GET /api/scans/:id — single scan record
func apiGetScan(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	rec, err := db.GetScan(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if rec != nil {
		rec.Private = db.IsScanPrivate(rec.ScanID)
	}
	c.JSON(http.StatusOK, gin.H{"scan": rec})
}

// GET /api/scans/:id/manifest — module execution manifest for a scan.
func apiGetScanManifest(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	rec, err := db.GetScan(scanID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	manifestPath := filepath.Join(utils.GetScanResultsDir(scanID), "scan-manifest.json")
	raw, readErr := os.ReadFile(manifestPath)
	if readErr == nil && len(raw) > 0 {
		var m scanExecutionManifest
		if err := json.Unmarshal(raw, &m); err == nil {
			if modules := workflowPhaseManifestModules(rec); len(modules) > 0 {
				m.Modules = modules
			}
			// Keep manifest fresh for running scans by updating status from DB.
			if len(m.Modules) > 0 && strings.TrimSpace(rec.Status) != "" {
				if len(m.Modules) == 1 {
					m.Modules[0].Status = rec.Status
					if strings.EqualFold(rec.Status, "running") {
						m.Modules[0].CompletedAt = time.Time{}
						m.Modules[0].DurationMS = time.Since(rec.StartedAt).Milliseconds()
					}
				}
			}
			results, steps := manifestLiveFields(scanID, m.Modules)
			c.JSON(http.StatusOK, gin.H{"scan_id": scanID, "manifest": m, "results": results, "steps": steps})
			return
		}
	}

	// Fallback for older scans without manifest file.
	now := time.Now()
	modules := workflowPhaseManifestModules(rec)
	if len(modules) == 0 {
		module := moduleExecutionEntry{
			Module:         strings.TrimSpace(rec.ScanType),
			Status:         strings.TrimSpace(rec.Status),
			StartedAt:      rec.StartedAt,
			ScannerVersion: version.Version,
			Command:        strings.TrimSpace(rec.Command),
			OutputFiles:    collectScanOutputFiles(scanID),
		}
		if rec.CompletedAt != nil {
			module.CompletedAt = *rec.CompletedAt
			module.DurationMS = rec.CompletedAt.Sub(rec.StartedAt).Milliseconds()
		} else {
			module.DurationMS = now.Sub(rec.StartedAt).Milliseconds()
		}
		modules = []moduleExecutionEntry{module}
	}
	manifest := scanExecutionManifest{
		ScanID:    scanID,
		ScanType:  strings.TrimSpace(rec.ScanType),
		Target:    strings.TrimSpace(rec.Target),
		StartedAt: rec.StartedAt,
		Modules:   modules,
	}
	if rec.CompletedAt != nil {
		manifest.CompletedAt = *rec.CompletedAt
	}
	results, steps := manifestLiveFields(scanID, manifest.Modules)
	c.JSON(http.StatusOK, gin.H{"scan_id": scanID, "manifest": manifest, "generated": true, "results": results, "steps": steps})
}

// GET /api/scans/:id/logs?module= — per-module phase logs for a scan.
func apiGetScanPhaseLogs(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	module := strings.TrimSpace(c.Query("module"))
	if module == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "module query param required"})
		return
	}

	// The saved lines first, then what the live buffer holds since its last
	// save: a phase's log is flushed when the phase ends, and a line logged after
	// that (or a still-running scan's) is only in memory.
	entries, err := utils.ReadPhaseLogFile(scanID, module)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	entries = append(entries, utils.ReadPhaseLogBuffer(scanID, module)...)

	// Convert to simple lines for the frontend.
	lines := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		lines = append(lines, map[string]interface{}{
			"timestamp": e.Timestamp,
			"level":     e.Level,
			"message":   e.Message,
			"fields":    e.Fields,
		})
	}
	c.JSON(http.StatusOK, gin.H{"scan_id": scanID, "module": module, "lines": lines, "count": len(lines)})
}

type fileEntry struct {
	FileName  string `json:"file_name"`
	LocalPath string `json:"local_path"`
	SizeBytes int64  `json:"size_bytes"`
	IsJSON    bool   `json:"is_json"`
	LineCount int    `json:"line_count,omitempty"`
	Module    string `json:"module,omitempty"`
	Category  string `json:"category,omitempty"`
	Source    string `json:"source,omitempty"` // "local", "db", "r2"
	PublicURL string `json:"public_url,omitempty"`
}

type workflowPhaseSpec struct {
	Module      string
	Description string
	PhaseKey    string // matches the key passed to RunWorkflowPhase / used for log files
}

var subdomainWorkflowPhaseSpecs = []workflowPhaseSpec{
	{Module: "httpx", Description: "Live host check", PhaseKey: "livehosts"},
	{Module: "dns-takeover", Description: "[Stage 2] CNAME collection", PhaseKey: "cnames"},
	{Module: "tech-detect", Description: "[Stage 2] Technology detection", PhaseKey: "tech"},
	{Module: "port-scan", Description: "[Stage 2] Port scan", PhaseKey: "ports"},
	{Module: "url-collection", Description: "[Stage 2] URL collection", PhaseKey: "urls"},
	{Module: "js-analysis", Description: "[Stage 2] JS secrets scan", PhaseKey: "js-analysis"},
	{Module: "aem", Description: "[Stage 2] AEM scan", PhaseKey: "aem"},
	{Module: "dns-takeover", Description: "[Stage 2] DNS scan", PhaseKey: "dns"},
	{Module: "s3-scan", Description: "[Stage 2] S3 bucket enumeration and scanning", PhaseKey: "s3"},
	{Module: "backup-detection", Description: "[Stage 2] Backup scan", PhaseKey: "backup"},
	{Module: "zerodays", Description: "[Stage 2] Zerodays scan", PhaseKey: "zerodays"},
	{Module: "mcp-discovery", Description: "[Stage 2] MCP server discovery", PhaseKey: "mcp-discovery"},
	{Module: "wordpress-confusion", Description: "[Stage 2] WordPress confusion", PhaseKey: "wp_confusion"},
	{Module: "dependency-confusion", Description: "[Stage 2] Dependency confusion", PhaseKey: "depconfusion"},
	{Module: "misconfig", Description: "[Stage 2] Misconfig scan", PhaseKey: "misconfig"},
	{Module: "katana", Description: "[Stage 2.5] Katana crawler", PhaseKey: "katana"},
	{Module: "gf-patterns", Description: "[Stage 3] GF scan", PhaseKey: "gf"},
	{Module: "js-endpoints", Description: "[Stage 3] JS endpoint extraction", PhaseKey: "js-endpoints"},
	{Module: "reflection", Description: "[Stage 3] Reflection scan", PhaseKey: "reflection"},
	{Module: "ffuf-fuzzing", Description: "[Stage 3] FFuf fuzzing", PhaseKey: "ffuf"},
	{Module: "nuclei", Description: "[Stage 3] Nuclei scan (final)", PhaseKey: "nuclei"},
	{Module: "xss-detection", Description: "[Stage 4] Dalfox XSS confirmation", PhaseKey: "xss-detection"},
}

var domainWorkflowPhaseSpecs = []workflowPhaseSpec{
	{Module: "subdomain-enum", Description: "Subdomain enumeration", PhaseKey: "subdomains"},
	{Module: "dns-takeover", Description: "CNAME collection", PhaseKey: "cnames"},
	{Module: "httpx", Description: "Live host filtering", PhaseKey: "livehosts"},
	{Module: "tech-detect", Description: "Technology detection", PhaseKey: "tech"},
	{Module: "port-scan", Description: "Port scanning", PhaseKey: "ports"},
	{Module: "url-collection", Description: "URL collection", PhaseKey: "urls"},
	{Module: "js-analysis", Description: "Client-side scan (JS secrets + sinks)", PhaseKey: "jsscan"},
	{Module: "dns-takeover", Description: "DNS takeover scan", PhaseKey: "dns"},
	{Module: "mcp-discovery", Description: "MCP server discovery", PhaseKey: "mcp-discovery"},
	{Module: "aem", Description: "AEM webapp discovery and scan", PhaseKey: "aem"},
	{Module: "wordpress-confusion", Description: "WordPress confusion scan", PhaseKey: "wp_confusion"},
	{Module: "dependency-confusion", Description: "Dependency confusion scan", PhaseKey: "depconfusion"},
	{Module: "s3-scan", Description: "S3 bucket enumeration and scanning", PhaseKey: "s3"},
	{Module: "backup-detection", Description: "Backup file discovery", PhaseKey: "backup"},
	{Module: "misconfig", Description: "Cloud misconfiguration scan", PhaseKey: "misconfig"},
	{Module: "reflection", Description: "Reflection scan", PhaseKey: "reflection"},
	{Module: "gf-patterns", Description: "GF pattern matching", PhaseKey: "gf"},
	{Module: "nuclei", Description: "Nuclei scan", PhaseKey: "nuclei"},
	{Module: "ffuf-fuzzing", Description: "FFuf fuzzing", PhaseKey: "ffuf"},
}

func workflowPhaseManifestModules(rec *db.ScanRecord) []moduleExecutionEntry {
	if rec == nil {
		return nil
	}
	scanType := strings.ToLower(strings.TrimSpace(rec.ScanType))
	if scanType != "subdomain_run" && scanType != "domain_run" {
		return nil
	}

	completed := stringSet(rec.CompletedPhases)
	failed := stringSet(rec.FailedPhases)
	outputsByModule := collectScanOutputFilesByModule(rec.ScanID)

	// Select the correct phase spec based on scan type.
	specs := subdomainWorkflowPhaseSpecs
	if scanType == "domain_run" {
		specs = domainWorkflowPhaseSpecs
	}
	modules := make([]moduleExecutionEntry, 0, len(specs))
	now := time.Now()

	// Determine overall scan state for smart inference.
	scanCompleted := strings.EqualFold(strings.TrimSpace(rec.Status), "completed") ||
		strings.EqualFold(strings.TrimSpace(rec.Status), "done") ||
		strings.EqualFold(strings.TrimSpace(rec.Status), "success")
	scanFailed := strings.EqualFold(strings.TrimSpace(rec.Status), "failed") ||
		strings.EqualFold(strings.TrimSpace(rec.Status), "error") ||
		// A timed-out scan is terminal, not mid-flight — without this its untracked
		// phases infer as "pending" and the results view shows it still running.
		strings.EqualFold(strings.TrimSpace(rec.Status), "timed_out")

	for _, spec := range specs {
		status := "pending"
		completedAt := time.Time{}
		durationMS := int64(0)

		phaseFiles := outputsByModule[spec.PhaseKey]
		if len(phaseFiles) == 0 {
			phaseFiles = outputsByModule[spec.Module]
		}
		hasArtifacts := len(phaseFiles) > 0

		if _, ok := completed[spec.Description]; ok {
			status = "completed"
			if rec.CompletedAt != nil {
				completedAt = *rec.CompletedAt
				durationMS = completedAt.Sub(rec.StartedAt).Milliseconds()
			}
		} else if _, ok := failed[spec.Description]; ok {
			status = "failed"
			if rec.CompletedAt != nil {
				completedAt = *rec.CompletedAt
				durationMS = completedAt.Sub(rec.StartedAt).Milliseconds()
			}
		} else if strings.EqualFold(strings.TrimSpace(rec.PhaseName), spec.Description) &&
			strings.EqualFold(strings.TrimSpace(rec.Status), "running") {
			status = "running"
			durationMS = now.Sub(rec.StartedAt).Milliseconds()

			// ── Smart inference for any phase not explicitly tracked ──────────
		} else {
			if hasArtifacts {
				// Phase produced files -> definitely ran.
				status = "completed"
				if rec.CompletedAt != nil {
					completedAt = *rec.CompletedAt
					durationMS = completedAt.Sub(rec.StartedAt).Milliseconds()
				}
			} else if scanCompleted {
				// Scan finished, no files found for this module.
				status = "skipped"
			} else if scanFailed {
				// Overall scan failed, this phase likely never reached.
				status = "failed"
			}
			// else: remains "pending" (scan still running and hasn't reached this phase yet)
		}

		modules = append(modules, moduleExecutionEntry{
			Module:         spec.Module,
			PhaseKey:       spec.PhaseKey,
			Status:         status,
			StartedAt:      rec.StartedAt,
			CompletedAt:    completedAt,
			DurationMS:     durationMS,
			OutputFiles:    phaseFiles,
			ScannerVersion: version.Version,
			Command:        spec.Description,
		})
	}

	return modules
}

func stringSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			out[value] = struct{}{}
		}
	}
	return out
}

func collectScanOutputFilesByModule(scanID string) map[string][]string {
	out := make(map[string][]string)
	arts, err := db.ListScanArtifacts(scanID)
	if err != nil {
		return out
	}
	seen := make(map[string]map[string]struct{})
	for _, a := range arts {
		if a == nil {
			continue
		}
		name := strings.TrimSpace(a.FileName)
		if name == "" {
			continue
		}
		module := strings.TrimSpace(a.Module)
		if module == "" {
			module = inferModuleFromFileName(filepath.Base(name))
		}
		if seen[module] == nil {
			seen[module] = make(map[string]struct{})
		}
		if _, ok := seen[module][name]; ok {
			continue
		}
		seen[module][name] = struct{}{}
		out[module] = append(out[module], name)
	}
	return out
}

// maxResultsPage bounds ?page= so (page-1)*perPage can never overflow.
const maxResultsPage = 1_000_000

func parseScanResultsPagination(c *gin.Context) (page, perPage int) {
	page, _ = strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ = strconv.Atoi(c.DefaultQuery("per_page", "20"))
	if page < 1 {
		page = 1
	}
	if page > maxResultsPage {
		page = maxResultsPage
	}
	if perPage < 1 {
		perPage = 20
	}
	if perPage > 100 {
		perPage = 100
	}
	return page, perPage
}

// pageBounds returns the [start, end) slice bounds of a 1-based page over total
// items, clamped to [0, total] without overflowing: a huge ?page= used to make
// (page-1)*perPage wrap negative and panic the slice expression (HTTP 500).
func pageBounds(page, perPage, total int) (start, end int) {
	if total <= 0 {
		return 0, 0
	}
	if page < 1 {
		page = 1
	}
	if perPage < 1 {
		perPage = 1
	}
	pages := total / perPage
	if total%perPage != 0 {
		pages++
	}
	if page-1 >= pages {
		return total, total
	}
	start = (page - 1) * perPage
	end = total
	if perPage < total-start {
		end = start + perPage
	}
	return start, end
}

func paginateFileEntries(entries []fileEntry, page, perPage int) (pageItems []fileEntry, total int) {
	total = len(entries)
	start, end := pageBounds(page, perPage, total)
	return entries[start:end], total
}

func inferModuleFromFileName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(filepath.Base(n), "csp-gadget"):
		return "csp-gadget"
	case strings.HasPrefix(filepath.Base(n), "docker-"):
		return "docker-exposure"
	case strings.Contains(n, "cf1016") || strings.Contains(n, "cf-1016") || strings.Contains(n, "cloudflare-1016"):
		return "cf1016"
	case strings.Contains(n, "nuclei"):
		return "nuclei"
	case strings.Contains(n, "sub") && strings.Contains(n, "domain"):
		return "subdomain-enum"
	case strings.Contains(n, "live-subs"), strings.Contains(n, "httpx"), strings.Contains(n, "live-host"):
		return "httpx"
	// js-urls files are URL corpus lists (pipeline input), not JS analysis findings
	case strings.Contains(n, "js-url") || strings.Contains(n, "jsurl") || strings.Contains(n, "js-enum"):
		return "url-collection"
	// katana crawler results — separate from general URL collection
	case strings.Contains(n, "katana"):
		return "katana"
		// MCP discovery
	case strings.Contains(n, "mcp-server") || strings.Contains(n, "mcp_discovery"):
		return "mcp-discovery"
	// js-endpoints: API path extraction results from JS files
	case strings.Contains(n, "js-endpoint"):
		return "js-endpoints"
	// js-secrets / js-exposure: actual secret/vuln findings from JS analysis
	case strings.Contains(n, "js-secret") || strings.Contains(n, "js-exposure") || strings.Contains(n, "js-clientside"):
		return "js-analysis"
	case strings.Contains(n, "github-secret") || strings.Contains(n, "github-secrets") || (strings.Contains(n, "github") && strings.Contains(n, "secret")):
		return "github-scan"
	case strings.Contains(n, "js-secret") || strings.Contains(n, "js-exposure") || strings.Contains(n, "secret"):
		return "js-analysis"
	case strings.HasPrefix(n, "gf-") || strings.Contains(n, "gf-"):
		return "gf-patterns"
	case strings.Contains(n, "misconfig"):
		return "misconfig"
	case strings.Contains(n, "zeroday") || strings.Contains(n, "cve"):
		return "zerodays"
	case strings.Contains(n, "ffuf") || strings.Contains(n, "fuzz"):
		return "ffuf-fuzzing"
	case strings.Contains(n, "bucket") || strings.Contains(n, "s3-"):
		return "s3-scan"
	case strings.Contains(n, "aws-") || strings.Contains(n, "azure-") || strings.Contains(n, "gcp-") ||
		strings.Contains(n, "dns") || strings.Contains(n, "takeover") || strings.Contains(n, "dnsreap") ||
		strings.Contains(n, "cloudflare") || strings.Contains(n, "dangling"):
		return "dns-takeover"
	case strings.Contains(n, "tech"):
		return "tech-detect"
	case strings.Contains(n, "port-scan") || strings.Contains(n, "ports") || strings.Contains(n, "nmap") || strings.Contains(n, "masscan"):
		return "port-scan"
	case strings.Contains(n, "aem"):
		return "aem"
	case strings.Contains(n, "github") || strings.Contains(n, "github-scan") || strings.Contains(n, "gh-") || strings.Contains(n, "github-secrets") || strings.Contains(n, "secrets_table") || (strings.Contains(n, "secrets") && strings.HasSuffix(n, ".json")):
		return "github-scan"
	case strings.Contains(n, "backup") || strings.Contains(n, "fuzzuli"):
		return "backup-detection"
	case strings.Contains(n, "dalfox"):
		return "xss-detection"
	case strings.Contains(n, "reflection") || strings.Contains(n, "kxss") || strings.Contains(n, "xss"):
		return "reflection"
	case strings.Contains(n, "wp-confusion") || strings.Contains(n, "wp_confusion"):
		return "wordpress-confusion"
	case strings.Contains(n, "confusion") || strings.Contains(n, "depconf"):
		return "dependency-confusion"
	case strings.HasSuffix(n, "urls.txt") || strings.Contains(n, "all-urls.txt") || strings.Contains(n, "wayback"):
		return "url-collection"
	case strings.Contains(n, "js-url") || strings.Contains(n, "js_url") || strings.Contains(n, "js-enum"):
		return "url-collection"
	case strings.HasSuffix(n, "urls.json") || strings.HasSuffix(n, "urls.txt") || strings.Contains(n, "all-urls.txt") || strings.Contains(n, "wayback"):
		return "url-collection"
	default:
		return "autoar"
	}
}

func inferCategoryFromFileName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	// Vulnerability outputs
	if strings.Contains(n, "nuclei") || strings.HasPrefix(n, "gf-") || strings.Contains(n, "gf-") ||
		strings.Contains(n, "cf1016") || strings.Contains(n, "cf-1016") ||
		strings.Contains(n, "misconfig") || strings.Contains(n, "zeroday") ||
		strings.Contains(n, "dalfox") || strings.Contains(n, "sqlmap") || strings.Contains(n, "vuln") ||
		strings.Contains(n, "xss") || strings.Contains(n, "kxss") || strings.Contains(n, "reflection") ||
		strings.Contains(n, "secret") || strings.Contains(n, "exposure") || strings.Contains(n, "js-secret") ||
		strings.Contains(n, "aws-") || strings.Contains(n, "azure-") || strings.Contains(n, "gcp-") ||
		strings.Contains(n, "takeover") || strings.Contains(n, "dangling") || strings.Contains(n, "dnsreap") ||
		strings.Contains(n, "confusion") || strings.Contains(n, "depconf") || strings.Contains(n, "backup") ||
		strings.Contains(n, "aem") ||
		strings.Contains(n, "mcp-server") || strings.Contains(n, "mcp_discovery") {
		return "vulnerability"
	}
	// Recon outputs
	if strings.Contains(n, "subs") || strings.Contains(n, "url") || strings.Contains(n, "tech") ||
		strings.Contains(n, "port") || strings.Contains(n, "bucket") || strings.Contains(n, "cname") ||
		strings.Contains(n, "live") || strings.Contains(n, "nmap") || strings.Contains(n, "masscan") ||
		strings.Contains(n, "wayback") {
		return "recon"
	}
	if strings.HasSuffix(n, ".log") {
		return "log"
	}
	return "output"
}

// getScanResultsDir returns the local directory for a scan's results
func getScanResultsDir(scanID string) string {
	return filepath.Join(utils.GetResultsDir(), scanID)
}

// listLocalFiles returns all files in a scan's local directory, falling back
// to DB-indexed artifacts when the local directory is empty (e.g. after cleanup).
func listLocalFiles(scanID string) ([]fileEntry, error) {
	scanDir := getScanResultsDir(scanID)
	localEntries := []fileEntry{}

	if _, err := os.Stat(scanDir); err == nil {
		// Walk local directory
		filepath.Walk(scanDir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			name := info.Name()
			if shouldSkipArtifact(name) {
				return nil
			}

			// Unified result deduplication (Prefer JSON over TXT)
			if strings.HasSuffix(name, ".txt") {
				base := strings.TrimSuffix(name, ".txt")
				jsonAlternatives := []string{
					base + ".json",
					strings.ReplaceAll(base, "subs", "subdomains") + ".json",
					strings.ReplaceAll(base, "live-", "live") + ".json",
					"livehosts.json",
					"subdomains.json",
					"urls.json",
					"js-urls.json",
					"tech-detect.json",
					"cname-records.json",
				}
				for _, alt := range jsonAlternatives {
					if _, err := os.Stat(filepath.Join(scanDir, alt)); err == nil {
						return nil
					}
				}
			}

			isJSON := strings.HasSuffix(strings.ToLower(name), ".json")
			lineCount := 0
			if !isJSON {
				lineCount = cachedLineCount(path, info)
			}
			relName := info.Name()
			if rel, rErr := filepath.Rel(scanDir, path); rErr == nil && rel != "" {
				relName = rel
			}
			localEntries = append(localEntries, fileEntry{
				FileName:  info.Name(),
				LocalPath: path,
				SizeBytes: info.Size(),
				IsJSON:    isJSON,
				LineCount: lineCount,
				Module:    inferModuleFromFileName(relName),
				Category:  inferCategoryFromFileName(relName),
				Source:    "local",
			})
			return nil
		})
	}

	// Always merge with DB-indexed artifacts to get R2 URLs
	artifacts, _ := db.ListScanArtifacts(scanID)
	if len(artifacts) == 0 {
		return localEntries, nil
	}

	// Merge logic: prefer DB entry if available because it has the R2 PublicURL
	merged := []fileEntry{}
	seenLocal := make(map[string]int)
	for i, entry := range localEntries {
		seenLocal[entry.FileName] = i
	}

	for _, a := range artifacts {
		if a == nil {
			continue
		}
		base := filepath.Base(a.FileName)

		entry := fileEntry{
			FileName:  base,
			LocalPath: a.LocalPath,
			SizeBytes: a.SizeBytes,
			LineCount: a.LineCount,
			PublicURL: a.PublicURL,
			Source:    "db",
		}
		if a.PublicURL != "" {
			entry.Source = "r2"
		}
		entry.IsJSON = strings.HasSuffix(strings.ToLower(base), ".json")
		entry.Module = inferModuleFromFileName(base)
		entry.Category = inferCategoryFromFileName(base)

		if idx, found := seenLocal[base]; found {
			// Update local entry with R2 info
			localEntries[idx].PublicURL = a.PublicURL
			if a.PublicURL != "" {
				localEntries[idx].Source = "r2"
			}
		} else {
			// Add DB-only entry (e.g. if file was deleted locally after upload)
			merged = append(merged, entry)
		}
	}

	// Combine local entries (updated) and DB-only entries
	finalResults := append(localEntries, merged...)
	return finalResults, nil
}

// resultFileTooLargeError reports a result file over the read cap. It carries
// the size and, when the file is on local disk, its path, so callers can say so
// or stream it (parseOversizedJSONLFile) instead of reading it whole.
type resultFileTooLargeError struct {
	Size      int64
	LocalPath string
}

func (e *resultFileTooLargeError) Error() string {
	if e.Size > 0 {
		return fmt.Sprintf("file too large to load inline (%d bytes)", e.Size)
	}
	return "file too large to load inline"
}

// localScanResultFile returns the on-disk path and info of a scan's result file
// (regular files only) or ok=false when it isn't stored locally.
func localScanResultFile(scanID, fileName string) (path string, info os.FileInfo, ok bool) {
	// #5: Prevent path traversal by ensuring the filename is just a base name.
	path = filepath.Join(getScanResultsDir(scanID), filepath.Base(fileName))
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, false
	}
	return path, info, true
}

// loadFileContent loads content from local file first, then R2, refusing files
// over scanResultMaxBody (see loadFileContentMax).
func loadFileContent(scanID, fileName string) ([]byte, string, error) {
	return loadFileContentMax(scanID, fileName, scanResultMaxBody)
}

// loadFileContentMax loads content from local file first, then R2. Files larger
// than maxBytes are NOT read: the size is checked first (os.Stat / the indexed
// artifact size / a bounded R2 read) and a *resultFileTooLargeError returned.
// Reading whole files before the cap let a viewer looping GET /results/parsed
// on a multi-hundred-MB JSONL buffer it on every request and OOM the box.
func loadFileContentMax(scanID, fileName string, maxBytes int64) ([]byte, string, error) {
	fileName = filepath.Base(fileName)

	// Try local file first — return even if empty (0 bytes = no results found)
	if filePath, info, ok := localScanResultFile(scanID, fileName); ok {
		if info.Size() > maxBytes {
			return nil, "local", &resultFileTooLargeError{Size: info.Size(), LocalPath: filePath}
		}
		if data, err := os.ReadFile(filePath); err == nil {
			return data, "local", nil
		}
	}

	// Not available locally. Try R2 using the indexed artifact R2 key.
	if !r2storage.IsEnabled() {
		return nil, "", fmt.Errorf("file not found: %s", fileName)
	}

	// Look up the correct R2 key from the scan_artifacts table (most reliable).
	r2Key := ""
	var indexedSize int64
	if artifacts, err := db.ListScanArtifacts(scanID); err == nil {
		base := filepath.Base(fileName)
		for _, a := range artifacts {
			if a == nil {
				continue
			}
			if filepath.Base(a.FileName) == base || a.FileName == fileName {
				if a.R2Key != "" {
					r2Key, indexedSize = a.R2Key, a.SizeBytes
					break
				}
				// Derive key from public URL if R2Key wasn't stored
				if a.PublicURL != "" {
					if k := r2storage.ExtractObjectKeyFromPublicURL(a.PublicURL); k != "" {
						r2Key, indexedSize = k, a.SizeBytes
						break
					}
				}
			}
		}
	}

	// Fall back to bare filename if no artifact record found.
	// IMPORTANT: Only use a bare key if we have a scan-scoped prefix to avoid
	// returning files from other scans/domains (e.g. "all-subs.txt" globally).
	if r2Key == "" {
		// No indexed artifact — do NOT fall back to bare filename; that would
		// return the last file uploaded globally under that name, which can
		// cross-contaminate scans from different domains.
		return nil, "", fmt.Errorf("file not found in scan artifacts: %s", fileName)
	}

	if indexedSize > maxBytes {
		return nil, "r2", &resultFileTooLargeError{Size: indexedSize}
	}
	data, err := r2storage.GetObjectBytesMax(r2Key, maxBytes)
	if errors.Is(err, r2storage.ErrObjectTooLarge) {
		return nil, "r2", &resultFileTooLargeError{Size: indexedSize}
	}
	if err != nil {
		// Also try bare filename as final fallback if a structured key was tried
		if r2Key != fileName {
			if data2, err2 := r2storage.GetObjectBytesMax(fileName, maxBytes); err2 == nil {
				return data2, "r2", nil
			}
		}
		return nil, "", fmt.Errorf("file not found: %s (tried local and R2)", fileName)
	}

	return data, "r2", nil
}

// Line counts for listLocalFiles, memoized by path + size + mtime: every
// summary / files / parsed / report call lists the scan's files, and reading
// each non-JSON file in full on every call (to count newlines) let a viewer
// loop pin memory and disk on multi-hundred-MB outputs.
type lineCountEntry struct {
	size  int64
	mod   time.Time
	lines int
}

var (
	lineCountMu    sync.Mutex
	lineCountCache = map[string]lineCountEntry{}
)

const (
	lineCountCacheMax = 4096
	// Files above this are not counted at all (LineCount 0).
	lineCountMaxBytes = 1 << 30
)

// cachedLineCount returns the newline count of path, streaming the file at
// most once per (size, mtime).
func cachedLineCount(path string, info os.FileInfo) int {
	if info == nil || info.Size() == 0 || info.Size() > lineCountMaxBytes {
		return 0
	}
	lineCountMu.Lock()
	e, ok := lineCountCache[path]
	lineCountMu.Unlock()
	if ok && e.size == info.Size() && e.mod.Equal(info.ModTime()) {
		return e.lines
	}
	n, err := countLinesStreaming(path, info.Size())
	if err != nil {
		return 0
	}
	lineCountMu.Lock()
	if len(lineCountCache) >= lineCountCacheMax {
		lineCountCache = map[string]lineCountEntry{}
	}
	lineCountCache[path] = lineCountEntry{size: info.Size(), mod: info.ModTime(), lines: n}
	lineCountMu.Unlock()
	return n
}

// countLinesStreaming counts '\n' in the first maxBytes of path with a fixed
// 64 KiB buffer.
func countLinesStreaming(path string, maxBytes int64) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, 64*1024)
	r := io.LimitReader(f, maxBytes)
	n := 0
	for {
		k, rerr := r.Read(buf)
		n += bytes.Count(buf[:k], []byte{'\n'})
		if errors.Is(rerr, io.EOF) {
			return n, nil
		}
		if rerr != nil {
			return n, rerr
		}
	}
}

// GET /api/scans/:id/results/summary — scan metadata + local file list
func apiScanResultsSummary(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	page, perPage := parseScanResultsPagination(c)

	rec, err := db.GetScan(scanID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	if rec != nil && requestIsAdmin(c) {
		rec.Private = db.IsScanPrivate(rec.ScanID)
	}

	entries, err := listLocalFiles(scanID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to list files: %v", err)})
		return
	}

	// Sort: JSON files first, then alphabetically
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsJSON != entries[j].IsJSON {
			return entries[i].IsJSON
		}
		return strings.Compare(entries[i].FileName, entries[j].FileName) < 0
	})

	pageItems, total := paginateFileEntries(entries, page, perPage)

	st := strings.ToLower(strings.TrimSpace(rec.Status))
	switch st {
	case "completed", "done", "failed", "cancelled", "timed_out", "error":
		c.Header("Cache-Control", "private, max-age=60")
	}

	c.JSON(http.StatusOK, gin.H{
		"scan":       rec,
		"scan_id":    scanID,
		"page":       page,
		"per_page":   perPage,
		"total":      total,
		"files":      pageItems,
		"json_first": true,
	})
}

// GET /api/scans/:id/results/files — paginated local file list only
func apiScanResultFiles(c *gin.Context) {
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
	page, perPage := parseScanResultsPagination(c)

	entries, err := listLocalFiles(scanID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to list files: %v", err)})
		return
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsJSON != entries[j].IsJSON {
			return entries[i].IsJSON
		}
		return strings.Compare(entries[i].FileName, entries[j].FileName) < 0
	})

	pageItems, total := paginateFileEntries(entries, page, perPage)

	c.JSON(http.StatusOK, gin.H{
		"scan_id":    scanID,
		"page":       page,
		"per_page":   perPage,
		"total":      total,
		"files":      pageItems,
		"json_first": true,
	})
}

// GET /api/scans/:id/results/file — load from local file or R2
func apiScanResultFileContent(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	fileName := strings.TrimSpace(c.Query("file_name"))
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "100"))

	if scanID == "" || fileName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id and file_name are required"})
		return
	}
	if page < 1 {
		page = 1
	}
	if page > maxResultsPage {
		page = maxResultsPage
	}
	if perPage < 1 {
		perPage = 100
	}
	if perPage > 500 {
		perPage = 500
	}

	// Verify scan exists
	if _, err := db.GetScan(scanID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	raw, source, err := loadFileContent(scanID, fileName)
	var tooLarge *resultFileTooLargeError
	if errors.As(err, &tooLarge) {
		c.JSON(http.StatusOK, gin.H{
			"format":      "too_large",
			"error":       "file too large for inline preview",
			"max_bytes":   scanResultMaxBody,
			"size_bytes":  tooLarge.Size,
			"source_used": source,
		})
		return
	}
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	// Empty file — return a clean empty response rather than trying to parse nothing
	if len(raw) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"format":      "empty",
			"file_name":   fileName,
			"size_bytes":  0,
			"source_used": source,
			"lines":       []string{},
			"total":       0,
		})
		return
	}
	if len(raw) > scanResultMaxBody {

		c.JSON(http.StatusOK, gin.H{
			"format":     "too_large",
			"error":      "file too large for inline preview",
			"max_bytes":  scanResultMaxBody,
			"size_bytes": len(raw),
		})
		return
	}

	isJSONExt := strings.HasSuffix(strings.ToLower(fileName), ".json")
	if !isJSONExt && len(raw) > 0 && json.Valid(raw) && (raw[0] == '{' || raw[0] == '[') {
		isJSONExt = true
	}

	if isJSONExt {
		resp := buildJSONPreview(raw, page, perPage)
		resp["file_name"] = fileName
		resp["size_bytes"] = len(raw)
		resp["source_used"] = source
		c.JSON(http.StatusOK, resp)
		return
	}

	// Text / line pagination
	lines := strings.Split(string(raw), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	total := len(lines)
	start, end := pageBounds(page, perPage, total)
	slice := lines[start:end]
	if !utf8.ValidString(string(raw)) {
		c.JSON(http.StatusOK, gin.H{
			"format":      "binary",
			"error":       "not valid utf-8 text; use download URL",
			"size_bytes":  len(raw),
			"source_used": source,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"format":      "text",
		"file_name":   fileName,
		"size_bytes":  len(raw),
		"source_used": source,
		"page":        page,
		"per_page":    perPage,
		"total_lines": total,
		"lines":       slice,
	})
}

// scanArtifactR2Key returns the R2 key of a scan's indexed file, or "".
func scanArtifactR2Key(scanID, fileName string) string {
	if !r2storage.IsEnabled() {
		return ""
	}
	artifacts, _ := db.ListScanArtifacts(scanID)
	for _, a := range artifacts {
		if a == nil || filepath.Base(a.FileName) != filepath.Base(fileName) {
			continue
		}
		if a.R2Key != "" {
			return a.R2Key
		}
		if k := r2storage.ExtractObjectKeyFromPublicURL(a.PublicURL); k != "" {
			return k
		}
	}
	return ""
}

// GET /api/scans/:id/results/download — raw binary download
func apiScanResultFileDownload(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	// Accept both ?file= and ?file_name= for compatibility
	fileName := strings.TrimSpace(c.Query("file"))
	if fileName == "" {
		fileName = strings.TrimSpace(c.Query("file_name"))
	}

	if scanID == "" || fileName == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id and file (or file_name) are required"})
		return
	}

	// Verify scan exists
	if _, err := db.GetScan(scanID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	// Local disk first, streamed (never buffered whole).
	if path, _, ok := localScanResultFile(scanID, fileName); ok {
		// Pre-set the type so ServeFile doesn't sniff (e.g. text/html).
		c.Header("Content-Type", "application/octet-stream")
		c.FileAttachment(path, filepath.Base(fileName))
		return
	}

	// Then R2, streamed through this authenticated handler. It used to
	// redirect to the object's public bucket URL, which only works while the
	// bucket is public to everyone.
	if key := scanArtifactR2Key(scanID, fileName); key != "" {
		if body, size, err := r2storage.OpenObject(key); err == nil {
			defer body.Close()
			c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(fileName)))
			c.DataFromReader(http.StatusOK, size, "application/octet-stream", body, nil)
			return
		}
	}
	// R2 object without a public URL: bounded read.
	raw, _, err := loadFileContentMax(scanID, fileName, r2storage.MaxGetObjectBytes)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": fmt.Sprintf("file not found: %v", err)})
		return
	}

	c.Header("Content-Description", "File Transfer")
	c.Header("Content-Transfer-Encoding", "binary")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", filepath.Base(fileName)))
	c.Header("Content-Type", "application/octet-stream")
	c.Data(http.StatusOK, "application/octet-stream", raw)
}

func buildJSONPreview(raw []byte, page, perPage int) gin.H {
	var top interface{}
	if err := json.Unmarshal(raw, &top); err != nil {
		return gin.H{
			"format": "json",
			"error":  "invalid JSON: " + err.Error(),
		}
	}

	switch v := top.(type) {
	case []interface{}:
		total := len(v)
		start, end := pageBounds(page, perPage, total)
		return gin.H{
			"format":      "json-array",
			"page":        page,
			"per_page":    perPage,
			"total_items": total,
			"items":       v[start:end],
			"prefer_json": true,
		}
	case map[string]interface{}:
		// Prefer a nested array field (common in tool outputs).
		for _, key := range []string{"results", "findings", "matches", "issues", "vulnerabilities", "data", "items"} {
			if arr, ok := v[key].([]interface{}); ok && len(arr) > 0 {
				total := len(arr)
				start, end := pageBounds(page, perPage, total)
				return gin.H{
					"format":         "json-array",
					"array_field":    key,
					"page":           page,
					"per_page":       perPage,
					"total_items":    total,
					"items":          arr[start:end],
					"object_preview": trimObjectForPreview(v, key),
					"prefer_json":    true,
				}
			}
		}
		return gin.H{
			"format":      "json-object",
			"page":        1,
			"per_page":    1,
			"data":        v,
			"prefer_json": true,
		}
	default:
		return gin.H{
			"format":      "json",
			"page":        page,
			"raw_preview": truncateStr(string(raw), 8000),
			"prefer_json": true,
		}
	}
}

func trimObjectForPreview(m map[string]interface{}, omitKey string) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		if k == omitKey {
			if arr, ok := v.([]interface{}); ok {
				out[k] = fmt.Sprintf("[%d items — use pagination]", len(arr))
				continue
			}
		}
		out[k] = v
	}
	return out
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

type parsedFinding struct {
	File     string `json:"file"`
	Module   string `json:"module"`
	Category string `json:"category"`
	Source   string `json:"source"`
	Kind     string `json:"kind,omitempty"` // recon dataset: subdomains, urls, js_urls, tech, ffuf, buckets, other
	Severity string `json:"severity"`
	Target   string `json:"target"`
	Finding  string `json:"finding"`
	// Structured fields for richer UI rendering (especially APK findings).
	Path           string `json:"path,omitempty"`
	CategoryName   string `json:"category_name,omitempty"`
	MatcherValue   string `json:"matcher_value,omitempty"`
	Context        string `json:"context,omitempty"`
	Value          string `json:"value,omitempty"`
	ScannerVersion string `json:"scanner_version,omitempty"`
	// Raw carries the original JSON object for modules that emit structured output
	// (nuclei JSONL, ffuf JSON, etc.). The frontend uses this to render dynamic
	// columns without the backend needing to enumerate every field.
	Raw map[string]interface{} `json:"raw,omitempty"`
}

func normalizeUnifiedContractRow(r parsedFinding) parsedFinding {
	if strings.TrimSpace(r.Category) == "" {
		r.Category = firstNonEmpty(r.CategoryName, "vulnerability")
	}
	if strings.TrimSpace(r.Path) == "" {
		r.Path = strings.TrimSpace(r.Target)
	}
	if strings.TrimSpace(r.Value) == "" {
		r.Value = firstNonEmpty(r.MatcherValue, r.Finding)
	}
	if strings.TrimSpace(r.Severity) == "" {
		r.Severity = "info"
	}
	if strings.TrimSpace(r.Context) == "" {
		r.Context = firstNonEmpty(r.Source, r.File)
	}
	if strings.TrimSpace(r.ScannerVersion) == "" {
		r.ScannerVersion = version.Version
	}
	return r
}

// inferReconKind maps artifact filenames to a stable dataset key for unified recon tables.
func inferReconKind(fileName string) string {
	full := strings.ToLower(strings.TrimSpace(fileName))
	b := strings.ToLower(filepath.Base(full))
	if b == "" {
		return "other"
	}
	switch {
	// CSP gadget-chain candidates: their own view, ranked hosts.
	case strings.HasPrefix(b, "csp-gadget"):
		return "csp-gadget"
	// Docker exposure: layer secrets are TruffleHog rows (secrets table); the
	// build-history and infrastructure files are findings; the inventory is not.
	case strings.HasPrefix(b, "docker-layer-secrets"):
		return "github-scan"
	case strings.HasPrefix(b, "docker-inventory"):
		return "other"
	case strings.HasPrefix(b, "docker-"):
		return "vuln"
	// GitHub secret findings (dashboard tabs + filters)
	case strings.Contains(b, "github-secret") || strings.Contains(b, "github-secrets"):
		return "github"
	// Log files
	case strings.HasSuffix(b, ".log"):
		return "logs"
	// GitHub / TruffleHog (must run before generic "secret" + ".json" heuristics)
	case strings.Contains(full, "github/repos/") || strings.Contains(full, `github\repos\`) ||
		strings.Contains(full, "github/orgs/") || strings.Contains(full, `github\orgs\`) ||
		strings.Contains(b, "github-secret") || strings.Contains(b, "trufflehog") ||
		strings.Contains(b, "secrets_table") ||
		(strings.HasSuffix(b, "secrets.json") && strings.Contains(full, "github/")):
		return "github-scan"
	// JS URLs
	case strings.Contains(b, "js-url") || strings.Contains(b, "jsurl") || strings.Contains(b, "js-enum"):
		return "js_urls"
	// JS client-side bug candidates — their own dataset kind so the dashboard
	// can show them in a dedicated view (not mixed into secrets).
	case strings.Contains(b, "js-clientside"):
		return "js-clientside"
	// JS secrets / exposures -> js-analysis (do not use strings.Contains(b,"js") — it matches ".json")
	case strings.Contains(b, "js-secret") || strings.Contains(b, "js-exposure") ||
		(strings.Contains(b, "javascript") && (strings.Contains(b, "secret") || strings.Contains(b, "exposure"))):
		return "js-analysis"
	// Subdomains
	case strings.Contains(b, "all-subs") || strings.Contains(b, "live-subs") || strings.HasSuffix(b, "subs.txt") ||
		strings.Contains(b, "subdomain") || strings.Contains(b, "httpx") || strings.Contains(b, "live-host"):
		return "subdomains"
	case strings.Contains(b, "all-url") || strings.Contains(b, "interesting-url") || strings.Contains(b, "cname") ||
		strings.Contains(b, "urls.json") || strings.Contains(b, "url-enum") || strings.Contains(b, "url-collection") ||
		(strings.HasSuffix(b, "urls.txt") && !strings.Contains(b, "js")):
		return "urls"
	case strings.Contains(b, "js-url") || strings.Contains(b, "jsurl") || strings.Contains(b, "js-enum") || strings.Contains(b, "js_url"):
		return "js_urls"
	// Tech detection
	case strings.Contains(b, "tech-detect") || strings.Contains(b, "technologies") || strings.Contains(b, "wappalyzer"):
		return "tech"
	// FFUF
	case strings.Contains(b, "ffuf") || strings.Contains(b, "fuzz"):
		return "ffuf"
	// Buckets / S3
	case strings.Contains(b, "bucket") || strings.Contains(b, "s3-"):
		return "buckets"
	// Nuclei / Vulnerabilities
	case strings.Contains(b, "nuclei") || strings.HasPrefix(b, "gf-") || strings.Contains(b, "gf-") ||
		strings.Contains(b, "misconfig") || strings.Contains(b, "zeroday") ||
		strings.Contains(b, "dalfox") || strings.Contains(b, "kxss") || strings.Contains(b, "xss") ||
		strings.Contains(b, "reflection") || strings.Contains(b, "confusion") || strings.Contains(b, "depconf") ||
		strings.Contains(b, "aem"):
		return "vuln"
	// CF1016 dangling — must be checked before generic cloudflare/dangling catch below
	case strings.Contains(b, "cf1016") || strings.Contains(b, "cf-1016"):
		return "dns"
	// DNS / cloud takeover
	case strings.Contains(b, "dns") || strings.Contains(b, "takeover") || strings.Contains(b, "dnsreap") ||
		strings.Contains(b, "aws-") || strings.Contains(b, "azure-") || strings.Contains(b, "gcp-") ||
		strings.Contains(b, "cloudflare") || strings.Contains(b, "dangling"):
		return "dns"
	// Backup
	case strings.Contains(b, "backup") || strings.Contains(b, "fuzzuli"):
		return "backup"
	// Ports
	case strings.Contains(b, "port-scan") || strings.Contains(b, "ports") || strings.Contains(b, "nmap") || strings.Contains(b, "masscan"):
		return "ports"
	default:
		return "other"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v != "" && v != "<nil>" && v != "\u003cnil\u003e" {
			return v
		}
	}
	return ""
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// thJSONStr converts JSON-decoded values to clean display strings (never "<nil>").
func thJSONStr(v interface{}) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" || s == "<nil>" {
			return ""
		}
		return s
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return strings.TrimSpace(fmt.Sprint(t))
	case json.Number:
		s := strings.TrimSpace(t.String())
		if s == "<nil>" {
			return ""
		}
		return s
	case bool:
		if t {
			return "true"
		}
		return "false"
	case map[string]interface{}, []interface{}:
		return ""
	default:
		s := strings.TrimSpace(fmt.Sprint(t))
		if s == "" || s == "<nil>" {
			return ""
		}
		return s
	}
}

func thGetMap(m map[string]interface{}, keys ...string) map[string]interface{} {
	if m == nil {
		return nil
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if child, ok := v.(map[string]interface{}); ok {
				return child
			}
		}
	}
	lower := map[string]interface{}{}
	for k, v := range m {
		lower[strings.ToLower(k)] = v
	}
	for _, k := range keys {
		if v, ok := lower[strings.ToLower(k)]; ok {
			if child, ok := v.(map[string]interface{}); ok {
				return child
			}
		}
	}
	return nil
}

// trufflehogSourceParts reads Link/File/Line from TruffleHog SourceMetadata.Data,
// including Git and Filesystem nested shapes.
func trufflehogSourceParts(v map[string]interface{}) (link, file, line string) {
	meta := thGetMap(v, "SourceMetadata", "source_metadata")
	if meta == nil {
		return "", "", ""
	}
	data := thGetMap(meta, "Data", "data")
	if data == nil {
		return "", "", ""
	}
	link = firstNonEmpty(thJSONStr(data["Link"]), thJSONStr(data["link"]))
	file = firstNonEmpty(thJSONStr(data["File"]), thJSONStr(data["file"]))
	line = firstNonEmpty(thJSONStr(data["Line"]), thJSONStr(data["line"]))
	if git := thGetMap(data, "Git", "git"); git != nil {
		link = firstNonEmpty(link, thJSONStr(git["link"]), thJSONStr(git["Link"]))
		file = firstNonEmpty(file, thJSONStr(git["file"]), thJSONStr(git["File"]), thJSONStr(git["path"]), thJSONStr(git["Path"]))
		line = firstNonEmpty(line, thJSONStr(git["line"]), thJSONStr(git["Line"]))
	}
	if d := thGetMap(data, "Docker", "docker"); d != nil {
		// Image layer: "ns/repo:tag  /path/in/layer  (layer sha256:…)".
		img := firstNonEmpty(thJSONStr(d["image"]), thJSONStr(d["Image"]))
		if tag := firstNonEmpty(thJSONStr(d["tag"]), thJSONStr(d["Tag"])); tag != "" && img != "" && !strings.Contains(img, ":") {
			img += ":" + tag
		}
		path := firstNonEmpty(thJSONStr(d["file"]), thJSONStr(d["File"]))
		layer := firstNonEmpty(thJSONStr(d["layer"]), thJSONStr(d["Layer"]))
		file = firstNonEmpty(file, strings.TrimSpace(img+" "+path))
		if layer != "" {
			line = firstNonEmpty(line, "layer "+layer)
		}
		if img != "" {
			// Docker Hub tag page, GitHub package page or Quay tag list.
			link = firstNonEmpty(link, dockerhunt.ImageURL(img))
		}
	}
	if fs := thGetMap(data, "Filesystem", "filesystem"); fs != nil {
		file = firstNonEmpty(file, thJSONStr(fs["file"]), thJSONStr(fs["File"]), thJSONStr(fs["path"]), thJSONStr(fs["Path"]))
		line = firstNonEmpty(line, thJSONStr(fs["line"]), thJSONStr(fs["Line"]))
	}
	return link, file, line
}

func parseFindingFromObject(v map[string]interface{}, fallback string) parsedFinding {
	// TruffleHog scanner-native finding object (GitHub secrets).
	// Keep raw fields intact for dynamic frontend rendering while extracting
	// stable summary columns.
	if v["DetectorName"] != nil || v["detector_name"] != nil || v["SourceMetadata"] != nil || v["source_metadata"] != nil {
		getAny := func(m map[string]interface{}, keys ...string) interface{} {
			for _, k := range keys {
				if val, ok := m[k]; ok {
					return val
				}
			}
			lower := map[string]interface{}{}
			for k, val := range m {
				lower[strings.ToLower(k)] = val
			}
			for _, k := range keys {
				if val, ok := lower[strings.ToLower(k)]; ok {
					return val
				}
			}
			return nil
		}
		detector := firstNonEmpty(
			thJSONStr(getAny(v, "DetectorName", "detector_name", "detector")),
			thJSONStr(getAny(v, "templateId", "template_id")),
			"GitHub Secret",
		)
		verifiedRaw := getAny(v, "Verified", "verified")
		verified := strings.EqualFold(strings.TrimSpace(thJSONStr(verifiedRaw)), "true")
		sev := firstNonEmpty(
			thJSONStr(getAny(v, "severity", "Severity")),
			func() string {
				if verified {
					return "high"
				}
				return "medium"
			}(),
		)
		link, file, line := trufflehogSourceParts(v)
		target := firstNonEmpty(link, file, fallback, "—")
		locParts := []string{}
		for _, p := range []string{link, file, line} {
			p = strings.TrimSpace(p)
			if p != "" {
				locParts = append(locParts, p)
			}
		}
		location := strings.TrimSpace(strings.Join(locParts, " · "))
		findingText := detector
		if location != "" {
			findingText = detector + " — " + location
		}
		normRaw := make(map[string]interface{}, len(v)+8)
		for k, val := range v {
			normRaw[k] = val
			normRaw[strings.ReplaceAll(k, "-", "_")] = val
			normRaw[strings.ToLower(strings.ReplaceAll(k, "-", "_"))] = val
		}
		return parsedFinding{
			Severity: sev,
			Target:   target,
			Finding:  findingText,
			Raw:      normRaw,
		}
	}

	// CSP gadget-chain candidate (internal/scanner/cspgadget): a ranked host
	// with its evidence; the dashboard's csp-gadget view reads Raw.
	if mod, _ := v["module"].(string); mod == "csp-gadget" && v["host"] != nil {
		normRaw := make(map[string]interface{}, len(v))
		for k, val := range v {
			normRaw[strings.ReplaceAll(k, "-", "_")] = val
		}
		tier := strings.TrimSpace(fmt.Sprint(v["tier"]))
		label := "CSP gadget chain candidate (" + tier + ")"
		if sigs, ok := v["signals"].([]interface{}); ok && len(sigs) > 0 {
			parts := make([]string, 0, len(sigs))
			for _, s := range sigs {
				parts = append(parts, fmt.Sprint(s))
			}
			label += ": " + strings.Join(parts, ", ")
		}
		return parsedFinding{
			Severity: "info",
			Target:   firstNonEmpty(fmt.Sprint(v["matched-at"]), fmt.Sprint(v["host"])),
			Finding:  label,
			Module:   "csp-gadget",
			Kind:     "csp-gadget",
			Raw:      normRaw,
		}
	}

	// CF1016 structured finding: {target, subdomain, cloudflare_ips, http_status, type, severity, description}
	if cfType, ok := v["cloudflare_ips"]; ok && cfType != nil {
		subdomain := strings.TrimSpace(fmt.Sprint(v["target"]))
		if subdomain == "" {
			subdomain = strings.TrimSpace(fmt.Sprint(v["subdomain"]))
		}
		ipsRaw, _ := v["cloudflare_ips"].([]interface{})
		ipStrs := make([]string, 0, len(ipsRaw))
		for _, ip := range ipsRaw {
			if s := strings.TrimSpace(fmt.Sprint(ip)); s != "" {
				ipStrs = append(ipStrs, s)
			}
		}
		status := fmt.Sprint(v["http_status"])
		findingLabel := "Dangling Record (CF-1016)"
		if len(ipStrs) > 0 {
			findingLabel += " — IPs: " + strings.Join(ipStrs, ", ")
		}
		if status != "" && status != "<nil>" && status != "0" {
			findingLabel += " [HTTP " + status + "]"
		}
		sev := strings.TrimSpace(fmt.Sprint(v["severity"]))
		if sev == "" || sev == "<nil>" {
			sev = "high"
		}
		return parsedFinding{
			Severity: sev,
			Target:   subdomain,
			Finding:  findingLabel,
		}
	}

	// ── FFUF fuzzing native JSON ─────────────────────────────────────────────
	// Written by writeFfufJSON in the ffuf scanner. Fields: url, status_code,
	// word, path, content_length, content_lines, content_words, module.
	if modStr := strings.ToLower(strings.TrimSpace(fmt.Sprint(v["module"]))); modStr == "ffuf-fuzzing" {
		url := firstNonEmpty(fmt.Sprint(v["url"]), fmt.Sprint(v["matched-at"]), fmt.Sprint(v["matched_at"]))
		word := firstNonEmpty(fmt.Sprint(v["word"]), fmt.Sprint(v["path"]), "—")
		contentLen := firstNonEmpty(fmt.Sprint(v["content_length"]), "")
		// Build a compact finding label: word [size]
		findingLabel := word
		if contentLen != "" && contentLen != "0" && contentLen != "<nil>" {
			findingLabel = fmt.Sprintf("%s [%s bytes]", word, contentLen)
		}
		// Populate Raw with all ffuf-native fields for the frontend registry
		normRaw := make(map[string]interface{}, len(v))
		for k, val := range v {
			normRaw[strings.ReplaceAll(k, "-", "_")] = val
		}
		// Ensure the frontend extractor can find the canonical keys
		normRaw["url"] = url
		normRaw["matched_at"] = url
		normRaw["status_code"] = v["status_code"]
		normRaw["word"] = word
		normRaw["content_length"] = v["content_length"]
		normRaw["content_lines"] = v["content_lines"]
		normRaw["content_words"] = v["content_words"]
		return parsedFinding{
			Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "info"),
			Target:   url,
			Finding:  findingLabel,
			Module:   "ffuf-fuzzing",
			Kind:     "ffuf",
			Raw:      normRaw,
		}
	}

	// DNS takeover structured finding: {target, type, status, details, subdomains}
	// Written by utils.WriteDNSTakeoverJSON
	if dnsType, ok := v["type"].(string); ok && v["target"] != nil {
		target := strings.TrimSpace(fmt.Sprint(v["target"]))
		status := strings.TrimSpace(fmt.Sprint(v["status"]))
		details := strings.TrimSpace(fmt.Sprint(v["details"]))
		if target != "" && target != "<nil>" {
			// Map type to a user-friendly finding label
			typeLabel := map[string]string{
				"dangling-ip":       "Dangling IP",
				"azure-takeover":    "Azure Takeover",
				"aws-takeover":      "AWS Takeover",
				"ns-takeover":       "NS Takeover",
				"cloudflare-tunnel": "Cloudflare Tunnel Error",
				"dns-takeover":      "DNS Takeover",
				"dns-candidate":     "DNS Candidate",
			}[strings.ToLower(dnsType)]
			if typeLabel == "" {
				typeLabel = dnsType
			}
			if status != "" && status != "<nil>" {
				typeLabel += " [" + status + "]"
			}
			sev := "—"
			if strings.Contains(strings.ToLower(dnsType), "vulnerable") || strings.Contains(strings.ToLower(dnsType), "takeover") {
				sev = "medium"
			}
			_ = details
			return parsedFinding{
				Severity: sev,
				Target:   target,
				Finding:  typeLabel,
			}
		}
	}

	// JS Secrets
	if secType, ok := v["type"].(string); ok && v["secret"] != nil && v["file"] != nil {
		return parsedFinding{
			Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "high"),
			Target:   firstNonEmpty(fmt.Sprint(v["file"])),
			Finding:  fmt.Sprintf("[%s]: %s", secType, v["secret"]),
		}
	}

	// jsscan structured findings (emitSecretFindings / emitClientSideFindings):
	// {template-id, matched-at, severity, finding, module, secret_type, secret}
	// or {…, pattern_type, match}. Give them an explicit Kind so the dashboard
	// can route secrets and client-side candidates to their own views instead
	// of re-guessing from the raw finding string.
	if jsMod, _ := v["module"].(string); (v["matched-at"] != nil && (v["secret_type"] != nil || v["pattern_type"] != nil)) || jsMod == "js-secrets" || jsMod == "js-clientside" {
		kind := "js-secret"
		if jsMod == "js-clientside" || v["pattern_type"] != nil {
			kind = "js-clientside"
		}
		normRawJS := make(map[string]interface{}, len(v)+4)
		for k, val := range v {
			normRawJS[strings.ReplaceAll(k, "-", "_")] = val
		}
		return parsedFinding{
			Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "info"),
			Target:   firstNonEmpty(fmt.Sprint(v["matched-at"])),
			Finding:  firstNonEmpty(fmt.Sprint(v["template-id"]), fmt.Sprint(v["finding"])),
			Kind:     kind,
			Raw:      normRawJS,
		}
	}

	// Structured subdomain enumeration result.
	if v["subdomain"] != nil {
		sub := strings.TrimSpace(fmt.Sprint(v["subdomain"]))
		if sub != "" && sub != "<nil>" {
			return parsedFinding{
				Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "info"),
				Target:   sub,
				Finding:  firstNonEmpty(fmt.Sprint(v["finding"]), "Subdomain discovered"),
			}
		}
	}

	// S3 Buckets
	if bucketStatus, ok := v["status"].(string); ok && (v["bucket"] != nil || v["target"] != nil) && v["type"] == nil {
		targetField := firstNonEmpty(fmt.Sprint(v["target"]), fmt.Sprint(v["bucket"]))
		isVuln, _ := v["vulnerable"].(bool)
		findType := "s3-enum"
		if isVuln {
			findType = "s3-scan-" + strings.ToLower(bucketStatus)
		}
		return parsedFinding{
			Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "info"),
			Target:   targetField,
			Finding:  findType,
		}
	}

	// For GF-pattern findings: use template-id (e.g. "gf-ssrf") as the label,
	// not the generic "Pattern-matched URL candidate" string stored in "finding".
	findingVal := strings.TrimSpace(fmt.Sprint(v["finding"]))
	templateIDVal := firstNonEmpty(fmt.Sprint(v["template-id"]), fmt.Sprint(v["template_id"]))
	patternVal := strings.TrimSpace(fmt.Sprint(v["pattern"]))
	isGFPattern := strings.EqualFold(strings.TrimSpace(fmt.Sprint(v["module"])), "gf-patterns")
	var template string
	if isGFPattern {
		// Prefer explicit pattern name → template-id → fallback to finding
		template = firstNonEmpty(templateIDVal, patternVal, findingVal)
	} else {
		template = firstNonEmpty(
			findingVal,
			templateIDVal,
			fmt.Sprint(v["template"]),
			fmt.Sprint(v["id"]),
			fmt.Sprint(v["name"]),
			fmt.Sprint(v["title"]),
			fmt.Sprint(v["issue"]),
		)
	}
	target := firstNonEmpty(
		fmt.Sprint(v["matched-at"]),
		fmt.Sprint(v["matched_at"]),
		fmt.Sprint(v["url"]),
		fmt.Sprint(v["host"]),
		fmt.Sprint(v["subdomain"]),
		fmt.Sprint(v["domain"]),
		fmt.Sprint(v["target"]),
	)
	sev := firstNonEmpty(
		fmt.Sprint(v["severity"]),
		fmt.Sprint(v["level"]),
	)
	if info, ok := v["info"].(map[string]interface{}); ok {
		if s := firstNonEmpty(fmt.Sprint(info["severity"])); s != "" {
			sev = s
		}
		if template == "" {
			template = firstNonEmpty(fmt.Sprint(info["name"]), fmt.Sprint(info["description"]))
		}
	}
	// Port Scanner (Lower priority than specific templates/findings)
	if template == "" || template == "—" {
		if port, ok := v["port"]; ok && v["host"] != nil {
			svc := firstNonEmpty(fmt.Sprint(v["service"]))
			return parsedFinding{
				Severity: firstNonEmpty(fmt.Sprint(v["severity"]), "info"),
				Target:   firstNonEmpty(fmt.Sprint(v["host"])),
				Finding:  fmt.Sprintf("Open Port %v (%s)", port, svc),
			}
		}
	}

	if template == "" {
		template = fallback
	}
	if target == "" {
		target = "—"
	}
	if sev == "" {
		sev = "—"
	}
	if template == "" {
		template = "—"
	}
	// Normalise nuclei hyphenated keys to underscored equivalents so the
	// frontend can access them consistently (e.g. template-id → template_id).
	normRaw := make(map[string]interface{}, len(v)+4)
	for k, val := range v {
		normRaw[strings.ReplaceAll(k, "-", "_")] = val
	}
	// For GF findings: ensure pattern and template_id are always reachable
	// by the frontend registry (some older scan JSON may only have template-id).
	if isGFPattern {
		if patternVal != "" {
			normRaw["pattern"] = patternVal
		}
		if templateIDVal != "" {
			normRaw["template_id"] = templateIDVal
		}
	}
	return parsedFinding{
		Severity: sev,
		Target:   target,
		Finding:  template,
		Raw:      normRaw,
	}
}

// isNoiseFinding returns true for rows that are debug/summary text and should
// not appear in the dashboard findings table.
func isNoiseFinding(finding, target string) bool {
	f := strings.TrimSpace(finding)
	t := strings.TrimSpace(target)
	if f == "" && t == "" {
		return true
	}
	if f == "<nil>" || f == "nil" || f == "—" {
		return true
	}
	// Nuclei summary file lines
	noisePrefixes := []string{
		"Nuclei Scan Summary",
		"Target:",
		"Mode:",
		"Found ",
		"- nuclei-",
		"Tools Used:",
		"Scan Date:",
		"=== ",
		"Skipping unreachable target",
	}
	for _, p := range noisePrefixes {
		if strings.HasPrefix(f, p) {
			return true
		}
	}
	// Bare ISO timestamp (e.g. "2026-04-15 03:20:01")
	if len(f) >= 19 && f[4] == '-' && f[7] == '-' && f[10] == ' ' && f[13] == ':' {
		return true
	}
	return false
}

// parseOversizedJSONLFile streams a JSONL results file larger than
// scanResultMaxBody (watch-scan output embeds the encoded template in every
// row, so a few thousand hits easily exceed the inline-load cap). Lines are
// fed to parseArtifactFindings in bounded batches — memory stays flat and
// parsing stops as soon as maxRows findings are collected.
func parseOversizedJSONLFile(path, module, category string, maxRows int) []parsedFinding {
	if maxRows < 1 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	out := make([]parsedFinding, 0, minInt(maxRows, 256))
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1024*1024), 1024*1024) // single JSONL lines can reach ~1 MB with encoded templates
	var batch strings.Builder
	batchLines := 0
	flush := func() {
		if batchLines == 0 || len(out) >= maxRows {
			batch.Reset()
			batchLines = 0
			return
		}
		for _, r := range parseArtifactFindings([]byte(batch.String()), module, category, maxRows-len(out)) {
			if len(out) >= maxRows {
				break
			}
			out = append(out, r)
		}
		batch.Reset()
		batchLines = 0
	}
	for sc.Scan() && len(out) < maxRows {
		batch.Write(sc.Bytes())
		batch.WriteByte('\n')
		batchLines++
		if batchLines >= 2000 { // ~2000 × ~5 KB rows ≈ 10 MB worst case, under the inline cap
			flush()
		}
	}
	flush()
	return out
}

// finishParsedRow drops noise rows and fills a row's empty columns.
func finishParsedRow(r parsedFinding) (parsedFinding, bool) {
	if isNoiseFinding(r.Finding, r.Target) {
		return r, false
	}
	if strings.TrimSpace(r.Target) == "" {
		r.Target = "—"
	}
	if strings.TrimSpace(r.Severity) == "" {
		r.Severity = "—"
	}
	if strings.TrimSpace(r.Finding) == "" {
		r.Finding = "—"
	}
	return r, true
}

// parseJSONLLine parses one line of a JSONL result file exactly as
// parseArtifactFindings parses it inside the whole file, so a line stored
// while the tool ran and the same line read from the finished file are the
// same row.
func parseJSONLLine(line []byte, module string) (parsedFinding, bool) {
	trimmed := strings.TrimSpace(string(line))
	if !strings.HasPrefix(trimmed, "{") {
		return parsedFinding{}, false
	}
	var obj map[string]interface{}
	if json.Unmarshal([]byte(trimmed), &obj) != nil {
		return parsedFinding{}, false
	}
	return finishParsedRow(parseFindingFromObject(obj, module))
}

func parseArtifactFindings(raw []byte, module, category string, maxRows int) []parsedFinding {
	if maxRows < 1 {
		maxRows = 1
	}
	out := make([]parsedFinding, 0, minInt(maxRows, 64))
	appendRow := func(r parsedFinding) {
		if len(out) >= maxRows {
			return
		}
		if r, ok := finishParsedRow(r); ok {
			out = append(out, r)
		}
	}

	// Try JSON first.
	var top interface{}
	if json.Unmarshal(raw, &top) == nil {
		var walk func(interface{})
		walk = func(x interface{}) {
			if len(out) >= maxRows {
				return
			}
			switch t := x.(type) {
			case map[string]interface{}:
				// ZeroDays summary-only guard: TotalVulnerable==0 with no findings -> skip.
				if tv, hasTV := t["TotalVulnerable"]; hasTV {
					if n, ok := tv.(float64); ok && n == 0 {
						return
					}
				}
				// Prefer known array fields for result objects.
				// React2ShellVulns / MongoDBVulns are the ZeroDays module array keys.
				for _, key := range []string{"findings", "React2ShellVulns", "MongoDBVulns", "results", "matches", "issues", "vulnerabilities", "data", "items"} {
					if arr, ok := t[key].([]interface{}); ok && len(arr) > 0 {
						for _, it := range arr {
							walk(it)
							if len(out) >= maxRows {
								return
							}
						}
						return
					}
				}
				appendRow(parseFindingFromObject(t, module))
			case []interface{}:
				for _, it := range t {
					walk(it)
					if len(out) >= maxRows {
						return
					}
				}
			case string:
				fT := "Recon"
				if module == "url-collection" {
					fT = "URL-Collection"
				} else {
					fT = module
				}
				appendRow(parsedFinding{
					Target:   t,
					Finding:  fT,
					Severity: "info",
				})
			default:
			}
		}
		walk(top)
		if len(out) > 0 {
			return out
		}
	} else {
		// Try JSONL if single-object JSON Unmarshal failed (common for Nuclei -json output)
		lines := strings.Split(string(raw), "\n")
		parsedJSONL := false
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var obj map[string]interface{}
			if json.Unmarshal([]byte(line), &obj) == nil {
				parsedJSONL = true
				appendRow(parseFindingFromObject(obj, module))
			}
			if len(out) >= maxRows {
				break
			}
		}
		if parsedJSONL {
			return out
		}

		// Fallback line-by-line parser for text files (e.g., js-urls.txt, urls.txt)
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fT := "Recon"
			if module == "url-collection" {
				fT = "URL-Collection"
			} else {
				fT = module
			}
			appendRow(parsedFinding{
				Target:   line,
				Finding:  fT,
				Severity: "info",
			})
		}
	}

	return out
}

func dedupeParsedRows(rows []parsedFinding) []parsedFinding {
	if len(rows) < 2 {
		return rows
	}
	out := make([]parsedFinding, 0, len(rows))
	seen := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		module := strings.ToLower(strings.TrimSpace(r.Module))
		kind := strings.ToLower(strings.TrimSpace(r.Kind))
		target := strings.ToLower(strings.TrimSpace(r.Target))
		finding := strings.ToLower(strings.TrimSpace(r.Finding))
		sev := strings.ToLower(strings.TrimSpace(r.Severity))

		// Collapse repeated whitespace so "= " and " =" etc. dedupe together.
		target = strings.Join(strings.Fields(target), " ")
		finding = strings.Join(strings.Fields(finding), " ")

		// FFUF and port scans are particularly noisy; dedupe by stable finding identity.
		switch {
		case module == "ffuf-fuzzing" || kind == "ffuf":
			status := ""
			length := ""
			word := ""
			if r.Raw != nil {
				status = strings.TrimSpace(fmt.Sprint(firstNonEmpty(fmt.Sprint(r.Raw["status_code"]), fmt.Sprint(r.Raw["status"]))))
				length = strings.TrimSpace(fmt.Sprint(firstNonEmpty(fmt.Sprint(r.Raw["content_length"]), fmt.Sprint(r.Raw["length"]))))
				word = strings.TrimSpace(fmt.Sprint(firstNonEmpty(fmt.Sprint(r.Raw["word"]), fmt.Sprint(r.Raw["path"]), fmt.Sprint(r.Raw["template_id"]))))
			}
			key := strings.Join([]string{"ffuf", target, strings.ToLower(word), status, length}, "|")
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		case module == "port-scan" || kind == "ports":
			key := strings.Join([]string{"ports", target, finding}, "|")
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		default:
			key := strings.Join([]string{module, kind, target, finding, sev}, "|")
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		}
		out = append(out, r)
	}
	return out
}

// GET /api/scans/:id/results/parsed — flattened parsed findings for dashboard tables.
func apiScanParsedResults(c *gin.Context) {
	_ = db.Init()
	_ = db.EnsureSchema()
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	_, err := db.GetScan(scanID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	section := strings.ToLower(strings.TrimSpace(c.DefaultQuery("section", "all")))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "1200"))
	if limit < 1 {
		limit = 1200
	}
	if limit > 5000 {
		limit = 5000
	}

	rows, err := collectParsedRows(scanID, section, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to list files: %v", err)})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"scan_id": scanID,
		"section": section,
		"total":   len(rows),
		"rows":    rows,
		"limit":   limit,
	})
}

// parsedRawSuperseded maps raw result files to the structured JSON that
// replaces them; "__pipeline_input__" marks tool inputs that are never findings.
var parsedRawSuperseded = map[string]string{
	"misconfig-scan-results.txt": "misconfig-vulnerabilities.json",
	"ffuf-results.txt":           "ffuf-results.json",
	"ffuf-webhook-messages.txt":  "ffuf-results.json",
	"kxss-results.txt":           "xss-reflection-vulnerabilities.json",
	"exposure-findings.txt":      "exposure-vulnerabilities.json",
	// js-secrets.txt is superseded by js-secrets-vulnerabilities.json
	"js-secrets.txt": "js-secrets-vulnerabilities.json",
	// js-clientside.txt is superseded by js-clientside-vulnerabilities.json
	"js-clientside.txt":        "js-clientside-vulnerabilities.json",
	"wp-confusion-results.txt": "wp-confusion-vulnerabilities.json",
	// URL corpus files — never findings; these are pipeline inputs (lists of URLs/JS files to feed into later scanners)
	"js-urls.json": "__pipeline_input__",
	"js-urls.txt":  "__pipeline_input__",
	// Subdomain / port list envelopes — raw line lists, not structured findings
	// "subdomains.json":                "__pipeline_input__",
	// "ports.json":                     "__pipeline_input__",
	// Live hosts — served by /assets, never by /parsed findings
	"livehosts.json": "__pipeline_input__",
	// CNAME recon — served by DNS section, not findings
	"cname-records.json": "__pipeline_input__",
	// Pipeline input files — never findings, always skip
	// "all-subs.txt":                  "__pipeline_input__",
	// "live-subs.txt":                 "__pipeline_input__",
	"live-hosts.txt": "__pipeline_input__",
	// "all-urls.txt":                  "__pipeline_input__",
	// "subdomains.txt":                "__pipeline_input__",
	// "enumerated-subs.txt":           "__pipeline_input__",
	"nuclei-summary.txt": "__pipeline_input__",
	// DNS raw intermediate files
	"dangling-ip.txt":               "dns-takeover-vulnerabilities.json",
	"ns-takeover-raw.txt":           "dns-takeover-vulnerabilities.json",
	"ns-servers-vuln.txt":           "dns-takeover-vulnerabilities.json",
	"azure-takeover.txt":            "dns-takeover-vulnerabilities.json",
	"aws-takeover.txt":              "dns-takeover-vulnerabilities.json",
	"gcp-takeover.txt":              "dns-takeover-vulnerabilities.json",
	"cloudflare-tunnel-errors.txt":  "dns-takeover-vulnerabilities.json",
	"cname-takeover-raw.txt":        "dns-takeover-vulnerabilities.json",
	"cname-takeover-vulnerable.txt": "dns-takeover-vulnerabilities.json",
	"cname-takeover.txt":            "dns-takeover-vulnerabilities.json",
	// CF1016 text report is for human reading only — skip line-by-line finding parsing
	"cf1016-dangling.txt": "__pipeline_input__",
}

// collectParsedRows returns a scan's unified rows — the same rows the scan
// page shows. section: all | vulnerability | recon. Rows come from the
// scan's stored results (live rows included), after storing any result file
// that changed; without the store it parses the files as before.
func collectParsedRows(scanID, section string, limit int) ([]parsedFinding, error) {
	if err := syncScanResults(scanID); err == nil {
		if rows, err := storedParsedRows(scanID, section, limit); err == nil {
			return dedupeParsedRows(rows), nil
		}
	}
	return collectParsedRowsFromFiles(scanID, section, limit)
}

// collectParsedRowsFromFiles parses a scan's local result files into unified
// rows on every call.
func collectParsedRowsFromFiles(scanID, section string, limit int) ([]parsedFinding, error) {
	// Use local files instead of artifact DB
	entries, err := listLocalFiles(scanID)
	if err != nil {
		return nil, err
	}

	rows := make([]parsedFinding, 0, minInt(limit, 256))
	appendRows := func(ps []parsedFinding, e fileEntry) {
		kind := inferReconKind(e.FileName) // always attach kind for unified table tabs
		module := e.Module
		category := e.Category
		for _, r := range ps {
			if len(rows) >= limit {
				return
			}
			r.File = e.FileName
			r.Module = module
			r.Category = category
			r.Kind = kind
			r = normalizeUnifiedContractRow(r)
			rows = append(rows, r)
		}
	}

	// Build set of all indexed file basenames so we can detect when both a raw .txt
	// and its structured JSON replacement are present (old scans indexed both).
	// In that case, skip the raw file to avoid duplicate / un-parsed rows.
	presentFiles := map[string]bool{}
	for _, e := range entries {
		presentFiles[strings.ToLower(e.FileName)] = true
	}
	// rawToJSON maps a raw shadowed filename to the JSON that supersedes it.
	// Also maps pipeline input files (subdomains/URLs) to a sentinel "" to mark
	// them as "always skip" — the sentinel is never present so they are dropped.

	for _, e := range entries {

		if len(rows) >= limit {
			break
		}
		if section == "vulnerability" && e.Category != "vulnerability" {
			continue
		}
		if section == "recon" && e.Category != "recon" {
			continue
		}
		// Skip raw files that are superseded by their structured JSON equivalent
		// (handles existing scans indexed before the shouldSkipArtifact fix).
		// Files mapped to "__pipeline_input__" are always skipped (they are tool
		// inputs like all-subs.txt, never dashboard findings).
		if jsonReplacement, isRaw := parsedRawSuperseded[strings.ToLower(e.FileName)]; isRaw {
			if jsonReplacement == "__pipeline_input__" {
				continue
			}
			if presentFiles[strings.ToLower(jsonReplacement)] {
				continue
			}
		}
		// Read from local file (size-checked before reading)
		raw, _, loadErr := loadFileContent(scanID, e.FileName)
		var tooLarge *resultFileTooLargeError
		if errors.As(loadErr, &tooLarge) {
			// Oversized result file (e.g. watch-scan JSONL where every row
			// embeds the encoded template): the 12 MB load cap exists to
			// protect memory, not to hide findings — stream-parse JSONL from
			// disk in bounded batches instead of silently dropping the file.
			path := tooLarge.LocalPath
			if path == "" {
				path = e.LocalPath
			}
			if e.IsJSON && path != "" {
				ps := parseOversizedJSONLFile(path, e.Module, e.Category, limit-len(rows))
				appendRows(ps, e)
			}
			continue
		}
		if loadErr != nil || len(raw) == 0 {
			continue
		}
		ps := parseArtifactFindings(raw, e.Module, e.Category, 250)
		appendRows(ps, e)
	}
	rows = dedupeParsedRows(rows)
	return rows, nil
}

// GET /api/scans/:id/logs/stream — SSE live log stream for a scan.
//
// For in-process scans (runScanInProcess) the log bus is the primary source:
//  1. All stored history lines are replayed immediately.
//  2. New lines are pushed as they arrive until the scan finishes or the
//     client disconnects.
//
// For subprocess scans (executeScan) the log file on disk is tailed as
// a fallback (existing behaviour).
func apiStreamScanLogs(c *gin.Context) {
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}
	// The fallback path tails <resultsDir>/<scanID>/module.log — reject anything
	// that could traverse out of the results root (":id" is one path segment, so
	// a literal ".." would read one level up).
	if strings.Contains(scanID, "..") || strings.ContainsAny(scanID, `/\`) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid scan id"})
		return
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no") // disable nginx buffering

	ctx := c.Request.Context()

	// ── In-process log bus path ──────────────────────────────────────────────
	history, busCh := globalLogBus.Subscribe(scanID)
	defer globalLogBus.Unsubscribe(scanID, busCh)

	// Replay stored history first so a late-joining browser catches up.
	for _, line := range history {
		c.SSEvent("log", line)
	}
	c.Writer.Flush()

	// If the bus has subscribers (scan is still in-process or recently finished),
	// stream from it until client disconnects or channel closes.
	if len(history) > 0 || func() bool {
		// Check if scan is currently active in-process.
		ScansMutex.RLock()
		_, active := ActiveScans[scanID]
		ScansMutex.RUnlock()
		return active
	}() {
		for {
			select {
			case <-ctx.Done():
				return
			case line, ok := <-busCh:
				if !ok {
					// Bus closed — scan finished.
					c.SSEvent("done", "scan finished")
					c.Writer.Flush()
					return
				}
				c.SSEvent("log", line)
				c.Writer.Flush()
			}
		}
	}

	// ── Log-file fallback for subprocess scans ───────────────────────────────
	logFile := filepath.Join(getScanResultsDir(scanID), "module.log")
	if _, err := os.Stat(logFile); os.IsNotExist(err) {
		logFile = filepath.Join(getScanResultsDir(scanID), "autoar.log")
	}

	file, err := os.Open(logFile)
	if err != nil {
		c.SSEvent("message", "Log file not yet available")
		return
	}
	defer file.Close()

	// Start from end of existing content; only tail new output.
	file.Seek(0, 2)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			buf := make([]byte, 8192)
			n, readErr := file.Read(buf)
			if n > 0 {
				c.SSEvent("log", string(buf[:n]))
				c.Writer.Flush()
			}
			if readErr != nil && readErr != io.EOF {
				return
			}
		}
	}
}

// GET /api/nuclei/templates
func apiListNucleiTemplates(c *gin.Context) {
	root := utils.GetRootDir()
	nucleiDir := filepath.Join(root, "nuclei-templates")

	var templates []string
	filepath.Walk(nucleiDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".yaml") {
			rel, _ := filepath.Rel(nucleiDir, path)
			templates = append(templates, rel)
		}
		return nil
	})

	c.JSON(http.StatusOK, templates)
}

// GET /api/scans/:id/report?template=<name>&format=markdown|json
//
// Renders a report template with scan-specific variables substituted.
// Variables recognised in template Markdown:
//
//	{{domain}}   — scan target
//	{{scan_id}}  — scan ID
//	{{date}}     — ISO-8601 date of scan completion / now
//	{{status}}   — completed | failed | running
//	{{scan_type}} — nuclei-full, lite, subdomains, …
//	{{findings}} — a Markdown table of top findings (from parsed results)
func apiGetScanReport(c *gin.Context) {
	scanID := strings.TrimSpace(c.Param("id"))
	if scanID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "scan id required"})
		return
	}

	templateName := strings.TrimSpace(c.DefaultQuery("template", "default"))
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "markdown")))

	scanRec, err := db.GetScan(scanID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	target := scanRec.Target
	scanType := scanRec.ScanType
	status := scanRec.Status
	dateStr := time.Now().UTC().Format("2006-01-02")
	if scanRec.CompletedAt != nil && !scanRec.CompletedAt.IsZero() {
		dateStr = scanRec.CompletedAt.UTC().Format("2006-01-02")
	}

	// Build a simple Markdown findings table from parsed results (top 50 rows).
	var findingsMD strings.Builder
	findingsMD.WriteString("| Severity | Target | Finding |\n")
	findingsMD.WriteString("|---|---|---|\n")
	parsed, _ := listLocalFiles(scanID)
	rowCount := 0
	for _, e := range parsed {
		if rowCount >= 50 {
			break
		}
		raw, _, loadErr := loadFileContent(scanID, e.FileName)
		if loadErr != nil || len(raw) == 0 {
			continue
		}
		rows := parseArtifactFindings(raw, e.Module, e.Category, 10)
		for _, r := range rows {
			if rowCount >= 50 {
				break
			}
			findingsMD.WriteString(fmt.Sprintf("| %s | %s | %s |\n", r.Severity, r.Target, r.Finding))
			rowCount++
		}
	}
	if rowCount == 0 {
		findingsMD.WriteString("| — | — | No findings indexed yet |\n")
	}

	// Fetch and render the template.
	tmpl, err := db.GetReportTemplate(templateName)
	if err != nil {
		// Fallback: generate minimal Markdown without a template.
		tmpl = &db.ReportTemplate{
			Name:    templateName,
			Content: "# Report: {{domain}}\n\n**Date:** {{date}}  \n**Status:** {{status}}  \n**Scan type:** {{scan_type}}\n\n## Findings\n\n{{findings}}\n",
		}
	}

	replacer := strings.NewReplacer(
		"{{domain}}", target,
		"{{scan_id}}", scanID,
		"{{date}}", dateStr,
		"{{status}}", status,
		"{{scan_type}}", scanType,
		"{{findings}}", findingsMD.String(),
	)
	rendered := replacer.Replace(tmpl.Content)

	if format == "json" {
		c.JSON(http.StatusOK, gin.H{
			"scan_id":      scanID,
			"template":     templateName,
			"rendered":     rendered,
			"target":       target,
			"status":       status,
			"generated_at": time.Now().UTC(),
		})
		return
	}

	// Default: return plain Markdown with a download header.
	fileName := fmt.Sprintf("report-%s-%s.md", sanitizeName(target), dateStr)
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	c.Data(http.StatusOK, "text/markdown; charset=utf-8", []byte(rendered))
}

// sanitizeName makes a string safe for use in a filename.
func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}
