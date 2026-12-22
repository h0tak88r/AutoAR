package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
)

const (
	// defaultMaxScanResults caps in-memory result entries.
	defaultMaxScanResults = 1000
	// defaultMaxScanResultsBytes caps aggregate cached output bytes across scanResults.
	defaultMaxScanResultsBytes int64 = 128 * 1024 * 1024
	// defaultMaxConcurrentScans is how many scans run at once until Settings ▸
	// Timeouts ▸ Parallel scans (AUTOAR_MAX_CONCURRENT_SCANS) says otherwise.
	defaultMaxConcurrentScans = 8
	// defaultScanOutputCaptureBytes limits per-scan in-memory log capture.
	defaultScanOutputCaptureBytes = 2 * 1024 * 1024
)

var (
	maxScanResults               = defaultMaxScanResults
	maxScanResultsBytes    int64 = defaultMaxScanResultsBytes
	maxConcurrentScans           = defaultMaxConcurrentScans
	scanOutputCaptureBytes       = defaultScanOutputCaptureBytes
	minRuntimeFreeMemBytes int64 = 0

	scanResults           = make(map[string]*ScanResult)
	scanResultsTotalBytes int64
	apiScansMutex         sync.RWMutex

	// scanSlots limits how many scans run at once (scan_slots.go); its size
	// follows the Parallel scans setting without a restart.
	scanSlots          = newScanSlotPool(maxConcurrentScans)
	resourceLimitsOnce sync.Once
)

// safeEnvPrefixes lists environment variable prefixes that are safe to
// pass through to child processes. Everything else is stripped to
// prevent leaking secrets (API keys, tokens, passwords) via the
// environment.
var safeEnvPrefixes = []string{
	"HOME=", "USER=", "LOGNAME=", "PATH=", "PWD=", "SHELL=", "TERM=", "LANG=", "LC_", "TZ=",
	"GOPATH=", "GOROOT=", "GOPROXY=", "GOMODCACHE=", "GOFLAGS=",
	"AUTOAR_", "DOCKER_", "KUBERNETES_",
	"SSL_CERT_FILE=", "SSL_CERT_DIR=",
	"HTTP_PROXY=", "HTTPS_PROXY=", "NO_PROXY=", "http_proxy=", "https_proxy=", "no_proxy=",
}

// sanitizeEnv filters os.Environ() to only keep safe variables and appends
// the given key=value pair(s). This prevents secrets from leaking into child
// processes.
func sanitizeEnv(parentEnv []string, extra ...string) []string {
	out := make([]string, 0, len(safeEnvPrefixes)+len(extra))
	for _, ev := range parentEnv {
		for _, prefix := range safeEnvPrefixes {
			if len(ev) >= len(prefix) && ev[:len(prefix)] == prefix {
				out = append(out, ev)
				break
			}
		}
	}
	for _, e := range extra {
		out = append(out, e)
	}
	return out
}

func scanResultSizeBytes(r *ScanResult) int64 {
	if r == nil {
		return 0
	}
	return int64(len(r.Output) + len(r.Error) + len(r.ScanID) + len(r.ScanType) + len(r.Status))
}

func storeScanResultLocked(scanID string, result *ScanResult) {
	if old, ok := scanResults[scanID]; ok {
		scanResultsTotalBytes -= scanResultSizeBytes(old)
	}
	scanResults[scanID] = result
	scanResultsTotalBytes += scanResultSizeBytes(result)
	for len(scanResults) > maxScanResults || scanResultsTotalBytes > maxScanResultsBytes {
		var oldest string
		var oldestTime time.Time
		for id, r := range scanResults {
			if oldest == "" || r.StartedAt.Before(oldestTime) {
				oldest = id
				oldestTime = r.StartedAt
			}
		}
		if oldest == "" {
			break
		}
		scanResultsTotalBytes -= scanResultSizeBytes(scanResults[oldest])
		delete(scanResults, oldest)
	}
}

func envIntWithBounds(name string, fallback, minV, maxV int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func envInt64WithBounds(name string, fallback, minV, maxV int64) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fallback
	}
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

func isTruthyEnv(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func initRuntimeResourceLimits() {
	resourceLimitsOnce.Do(func() {
		// Small VPS profile: conservative defaults, still overridable by env vars below.
		// The parallel-scan limit is not part of it: that is the Parallel
		// scans setting (default 8), and the memory preflight still refuses a
		// scan when the machine runs low.
		if isTruthyEnv("AUTOAR_SMALL_VPS") {
			maxScanResults = 250
			maxScanResultsBytes = 32 * 1024 * 1024
			scanOutputCaptureBytes = 512 * 1024
			minRuntimeFreeMemBytes = 256 * 1024 * 1024
		}

		maxConcurrentScans = envIntWithBounds(maxConcurrentScansEnv, maxConcurrentScans, minScanSlots, maxScanSlots)
		maxScanResults = envIntWithBounds("AUTOAR_MAX_SCAN_RESULTS", maxScanResults, 50, 5000)
		maxScanResultsBytes = envInt64WithBounds("AUTOAR_MAX_SCAN_RESULTS_BYTES", maxScanResultsBytes, 8*1024*1024, 512*1024*1024)
		scanOutputCaptureBytes = envIntWithBounds("AUTOAR_SCAN_OUTPUT_CAPTURE_BYTES", scanOutputCaptureBytes, 128*1024, 8*1024*1024)
		minRuntimeFreeMemBytes = envInt64WithBounds("AUTOAR_MIN_FREE_MEM_BYTES", minRuntimeFreeMemBytes, 0, 8*1024*1024*1024)

		// Size the slot pool to the configured limit (scans already holding a
		// slot keep it).
		setScanParallelism(maxConcurrentScans)
		utils.GetLogger().Infof("[resource-limits] concurrent=%d, max_results=%d, cache_bytes=%d, output_capture_bytes=%d, min_free_mem_bytes=%d",
			maxConcurrentScans, maxScanResults, maxScanResultsBytes, scanOutputCaptureBytes, minRuntimeFreeMemBytes)
	})
}

func runtimeMemoryPreflightCheck() (bool, string) {
	if minRuntimeFreeMemBytes <= 0 {
		return true, ""
	}
	avail := availableMemoryBytes()
	if avail <= 0 {
		return true, ""
	}
	if avail < minRuntimeFreeMemBytes {
		return false, fmt.Sprintf("insufficient free memory to start scan: available=%dMB required>=%dMB", avail/(1024*1024), minRuntimeFreeMemBytes/(1024*1024))
	}
	return true, ""
}

// ScanInfo is defined in commands.go

type ScanResult struct {
	ScanID      string     `json:"scan_id"`
	Status      string     `json:"status"`
	ScanType    string     `json:"scan_type"`
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Output      string     `json:"output,omitempty"`
	Error       string     `json:"error,omitempty"`
}

type scanOutputCapture struct {
	mu        sync.Mutex
	maxBytes  int
	buf       bytes.Buffer
	lineBuf   string
	resultURL string
	truncated bool
}

func newScanOutputCapture(maxBytes int) *scanOutputCapture {
	if maxBytes < 1 {
		maxBytes = 256 * 1024
	}
	return &scanOutputCapture{maxBytes: maxBytes}
}

func (s *scanOutputCapture) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Capture only up to maxBytes to avoid unbounded memory growth.
	if s.buf.Len() < s.maxBytes {
		remain := s.maxBytes - s.buf.Len()
		if len(p) <= remain {
			_, _ = s.buf.Write(p)
		} else {
			_, _ = s.buf.Write(p[:remain])
			s.truncated = true
		}
	} else {
		s.truncated = true
	}

	// Parse line-by-line for R2 URLs without storing full output.
	s.lineBuf += string(p)
	for {
		idx := strings.IndexByte(s.lineBuf, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimSpace(s.lineBuf[:idx])
		s.lineBuf = s.lineBuf[idx+1:]
		if s.resultURL == "" && (strings.Contains(line, "Results zip uploaded:") || strings.Contains(line, "Zip file uploaded:")) {
			if u := utils.ExtractFirstHTTPURL(line); u != "" {
				s.resultURL = u
			}
		}
	}
	return len(p), nil
}

func (s *scanOutputCapture) OutputString() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.buf.String()
	if s.truncated {
		out += "\n[output truncated for memory safety]\n"
	}
	return out
}

func (s *scanOutputCapture) ResultURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resultURL != "" {
		return s.resultURL
	}
	// Best-effort: inspect trailing buffered partial line.
	if s.lineBuf != "" {
		line := strings.TrimSpace(s.lineBuf)
		if strings.Contains(line, "Results zip uploaded:") || strings.Contains(line, "Zip file uploaded:") {
			if u := utils.ExtractFirstHTTPURL(line); u != "" {
				s.resultURL = u
			}
		}
	}
	return s.resultURL
}

type moduleExecutionEntry struct {
	Module         string    `json:"module"`
	PhaseKey       string    `json:"phase_key,omitempty"` // matches the phaseKey in RunWorkflowPhase (used for log lookup)
	Status         string    `json:"status"`              // started|completed|failed|cancelled
	StartedAt      time.Time `json:"started_at"`
	CompletedAt    time.Time `json:"completed_at,omitempty"`
	DurationMS     int64     `json:"duration_ms,omitempty"`
	OutputFiles    []string  `json:"output_files,omitempty"`
	ScannerVersion string    `json:"scanner_version,omitempty"`
	Command        string    `json:"command,omitempty"`
}

type scanExecutionManifest struct {
	ScanID      string                 `json:"scan_id"`
	ScanType    string                 `json:"scan_type"`
	Target      string                 `json:"target"`
	StartedAt   time.Time              `json:"started_at"`
	CompletedAt time.Time              `json:"completed_at,omitempty"`
	Modules     []moduleExecutionEntry `json:"modules"`
}

func writeScanManifest(scanID, scanType, target string, startedAt, completedAt time.Time, module moduleExecutionEntry) {
	if strings.TrimSpace(scanID) == "" {
		return
	}
	outDir := utils.GetScanResultsDir(scanID)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		utils.GetLogger().Infof("[manifest] mkdir failed for %s: %v", scanID, err)
		return
	}
	manifest := scanExecutionManifest{
		ScanID:      scanID,
		ScanType:    scanType,
		Target:      target,
		StartedAt:   startedAt,
		CompletedAt: completedAt,
		Modules:     []moduleExecutionEntry{module},
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		utils.GetLogger().Infof("[manifest] marshal failed for %s: %v", scanID, err)
		return
	}
	path := filepath.Join(outDir, "scan-manifest.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		utils.GetLogger().Infof("[manifest] write failed for %s: %v", scanID, err)
	}
}

func collectScanOutputFiles(scanID string) []string {
	arts, err := db.ListScanArtifacts(scanID)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(arts))
	seen := make(map[string]struct{}, len(arts))
	for _, a := range arts {
		name := strings.TrimSpace(a.FileName)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

type ScanRequest struct {
	Domain            *string `json:"domain"`
	Subdomain         *string `json:"subdomain"`
	URL               *string `json:"url"`
	Bucket            *string `json:"bucket"`
	Region            *string `json:"region"`
	Repo              *string `json:"repo"`
	Namespaces        *string `json:"namespaces"` // docker: comma-separated Docker Hub namespaces
	NoVerify          *bool   `json:"no_verify"`  // docker: never test found keys against their provider
	Strategy          *string `json:"strategy"`
	Pattern           *string `json:"pattern"`
	Interval          *int    `json:"interval"`
	All               *bool   `json:"all"`
	Daemon            *bool   `json:"daemon"`
	Mode              *string `json:"mode"`
	SkipJS            *bool   `json:"skip_js"`
	SkipFFuf          *bool   `json:"skip_ffuf"`
	PhaseTimeout      *int    `json:"phase_timeout"`
	TimeoutLivehosts  *int    `json:"timeout_livehosts"`
	TimeoutReflection *int    `json:"timeout_reflection"`
	TimeoutJS         *int    `json:"timeout_js"`
	TimeoutNuclei     *int    `json:"timeout_nuclei"`
	Query             *string `json:"query"`
	Provider          *string `json:"provider"`
	APIKey            *string `json:"api_key"`
	Resolvers         *string `json:"resolvers"`
	Aggressive        *bool   `json:"aggressive"` // firebase: enable write tests (opt-in)
	// FFuf options
	Target         *string            `json:"target"`          // FFuf target URL
	Wordlist       *string            `json:"wordlist"`        // FFuf wordlist path
	Threads        *int               `json:"threads"`         // FFuf threads
	Recursion      *bool              `json:"recursion"`       // FFuf recursion
	RecursionDepth *int               `json:"recursion_depth"` // FFuf recursion depth
	Bypass403      *bool              `json:"bypass_403"`      // FFuf 403 bypass
	Extensions     *[]string          `json:"extensions"`      // FFuf extensions
	CustomHeaders  *map[string]string `json:"custom_headers"`  // FFuf custom headers
	// Zerodays options
	DomainsFile          *string   `json:"domains_file"`           // Zerodays domains file
	DOSTest              *bool     `json:"dos_test"`               // Zerodays DoS test
	EnableSourceExposure *bool     `json:"enable_source_exposure"` // Zerodays source exposure
	Silent               *bool     `json:"silent"`                 // Zerodays silent mode
	CVEs                 *[]string `json:"cves"`                   // CVEs to check (CVE-2025-55182, CVE-2025-14847, CVE-2026-63030)
	MongoDBHost          *string   `json:"mongodb_host"`           // MongoDB host for CVE-2025-14847
	MongoDBPort          *int      `json:"mongodb_port"`           // MongoDB port for CVE-2025-14847
	WP2ShellConfirmSQLi  *bool     `json:"wp2shell_confirm_sqli"`  // wp2shell: also run the time-based SQLi confirmation
	// Misconfig options
	ServiceID    *string `json:"service_id"`   // Misconfig service ID
	Delay        *int    `json:"delay"`        // Misconfig delay (ms)
	Permutations *bool   `json:"permutations"` // Enable permutations (slower but more thorough)
	// DNS options
	DNSType *string `json:"dns_type"` // DNS scan type: takeover, dangling-ip
	// URLs options
	SkipSubdomainEnum *bool `json:"skip_subdomain_enum"` // URLs: skip subdomain enumeration (treat as single subdomain)
}

type ScanResponse struct {
	ScanID  string `json:"scan_id"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Command string `json:"command,omitempty"`
}

type ScanStatusResponse struct {
	ScanID      string     `json:"scan_id"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Output      *string    `json:"output,omitempty"`
	Error       *string    `json:"error,omitempty"`
}

// reconcileStaleScansOnStartup marks DB scans that were still "running" as failed. In-memory
// workers are gone after restart; leaving them active confuses the dashboard.
func reconcileStaleScansOnStartup() {
	if err := db.Init(); err != nil {
		return
	}
	if err := db.EnsureSchema(); err != nil {
		utils.GetLogger().Infof("[WARN] EnsureSchema during stale scan reconcile: %v", err)
	}
	n, err := db.FailStaleActiveScans()
	if err != nil {
		utils.GetLogger().Infof("[WARN] Stale scan reconcile: %v", err)
		return
	}
	if n > 0 {
		utils.GetLogger().Infof("[INFO] Marked %d interrupted scan(s) as failed (API restart — no running worker).", n)
	}
}

// Setup API routes
func SetupAPI() *gin.Engine {
	initRuntimeResourceLimits()

	// Initialize DB once at startup — all scan goroutines share this connection.
	// db.Init and db.EnsureSchema are idempotent (they work once).
	if err := db.Init(); err != nil {
		utils.GetLogger().Infof("[WARN] DB init at startup: %v", err)
	} else if err := db.EnsureSchema(); err != nil {
		utils.GetLogger().Infof("[WARN] DB schema at startup: %v", err)
	} else if n, err := db.BackfillProgramScopeAssets(); err != nil {
		utils.GetLogger().Infof("[WARN] Program asset inventory backfill: %v", err)
	} else if n > 0 {
		utils.GetLogger().Infof("[INFO] Program asset inventory backfill merged %d source asset(s)", n)
	}

	// Store scan results as rows the moment they are found.
	startLiveResults()

	gin.SetMode(gin.ReleaseMode)
	gin.DefaultWriter = utils.GetLogger().Out
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(serveHuntCallback) // before the access log
	// Access log with the ?token= query value redacted so session JWTs passed via
	// query string (EventSource/downloads) don't land in logs.
	r.Use(gin.LoggerWithFormatter(func(p gin.LogFormatterParams) string {
		return fmt.Sprintf("[GIN] %v | %3d | %13v | %15s | %-7s %s\n",
			p.TimeStamp.Format("2006/01/02 - 15:04:05"), p.StatusCode, p.Latency,
			p.ClientIP, p.Method, redactTokenInPath(p.Path))
	}))
	// Do not trust X-Forwarded-* by default — otherwise a client could spoof its
	// IP (e.g. X-Forwarded-For: 127.0.0.1) to bypass the rate-limiter's localhost
	// skip. Set AUTOAR_TRUSTED_PROXIES (comma-separated CIDRs/IPs) when behind a
	// real reverse proxy.
	if tp := strings.TrimSpace(os.Getenv("AUTOAR_TRUSTED_PROXIES")); tp != "" {
		parts := strings.Split(tp, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		_ = r.SetTrustedProxies(parts)
	} else {
		_ = r.SetTrustedProxies(nil)
	}

	reconcileStaleScansOnStartup()
	reloadProxyPool()
	startProxyHealthChecker()

	// Backfill findings counts for old completed scans that predate the automatic counter.
	// Runs in the background so it does not block server startup.
	go utils.BackfillFindingsCounts()

	// CORS middleware
	r.Use(corsMiddleware())

	auth := supabaseJWTAuth()

	// Root: serve dashboard UI by default.
	// MCP server endpoint (Streamable HTTP subset): its own bearer token,
	// validated in mcpHandle — deliberately not under dashboard auth.
	r.POST("/mcp", mcpHandle)

	// Blind XSS: public callback + payload serving (victim browsers call these).
	r.POST("/bxss/c", blindXSSCallback)
	r.GET("/bxss/p/:id", blindXSSServePayload)

	r.GET("/", serveDashboardUI)
	// API landing endpoint (non-auth) for health/info checks.
	r.GET("/api", rootHandler)
	r.GET("/api/", rootHandler)
	r.GET("/health", healthHandler)

	registerHuntEngineRoutes(r, auth)

	// Rate limiter for /api/* routes (skips localhost).
	r.Use(RateLimitMiddleware())

	r.GET("/metrics", auth, metricsHandler)
	r.GET("/docs", swaggerDocsHandler)
	r.GET("/api/openapi.json", openapiSpecHandler)

	// ── Dashboard UI (embedded SPA) ──────────────────────────────────────────
	// Both /ui and /ui/* use the same handler — no redirect loops.
	r.GET("/ui", serveDashboardUI)
	r.GET("/ui/*filepath", serveDashboardUI)
	// Deep link: /scans/:scanId (same SPA; client router reads pathname)
	r.GET("/scans", serveDashboardUI)
	r.GET("/scans/*filepath", serveDashboardUI)
	// Per-view deep-link URLs: serve the SPA for each top-level view path so every
	// section is bookmarkable/shareable with working back/forward (the client
	// router selects the view from the pathname). Overview stays at /ui; scans is
	// handled above. Kept in sync with VIEW_PATHS in ui/pages/router-core.js.
	for _, v := range []string{"monitor", "domains", "subdomains", "targets", "programs", "program-lookup", "keyhacks", "r2", "settings", "report-templates", "triage", "cve-radar", "findings", "ai-agent", "ports", "credentials", "money", "tasks", "coverage", "blind-xss", "announcements", "leaked-keys", "hunts"} {
		r.GET("/"+v, serveDashboardUI)
	}
	// The hunt engine's pages inside the dashboard: /hunts + the engine's path.
	r.GET("/hunts/*path", serveDashboardUI)
	// One finding, opened: /findings/<id>.
	r.GET("/findings/:id", serveDashboardUI)

	// Static data files (JSON reference tables)
	r.GET("/static/data/*filepath", serveStaticData)

	// Public: SPA reads these before login (no JWT). While auth is enforced,
	// /api/config returns only version + auth flags without a valid token.
	r.GET("/api/config", apiConfigHandler)
	r.POST("/api/settings", auth, requireAdmin(), apiUpdateSettingsHandler)
	// Read-only health view for Settings ▸ Subfinder API keys. Admin-gated like
	// the save endpoint: it reports which providers are configured, which is a
	// hint about the deployment even though it returns no key material.
	r.GET("/api/settings/provider-health", auth, requireAdmin(), apiProviderHealth)
	r.POST("/api/settings/pd-keys/test", auth, requireAdmin(), apiTestPDKeys)
	r.POST("/api/settings/subfinder-keys/check", auth, requireAdmin(), apiCheckSubfinderKeys)
	r.POST("/api/auth/login", apiLocalAuthLogin)
	r.POST("/api/auth/logout", auth, apiLocalAuthLogout)
	// Self-service (any authenticated user, viewers included).
	r.GET("/api/auth/me", auth, apiAuthMe)
	r.POST("/api/auth/change-password", auth, apiAuthChangePassword)

	// ── Dashboard data API (protected when DASHBOARD_USER/PASSWORD is set) ───
	apiGroup := r.Group("/api")
	apiGroup.Use(auth)
	{
		// User management (Settings ▸ Users, admin only): the auth middleware
		// refuses /api/users for members and requireAdmin is the second lock.
		users := apiGroup.Group("/users")
		users.Use(requireAdmin())
		{
			users.GET("", apiListUsers)
			users.POST("", apiCreateUser)
			users.PUT("/:id", apiUpdateUser)
			users.DELETE("/:id", apiDeleteUser)
		}

		// Admin activity log (who did what).
		apiGroup.GET("/audit", requireAdmin(), apiListAudit)

		// Database backups to a private R2 bucket + optional restore (admin only).
		apiGroup.GET("/backup/status", requireAdmin(), apiBackupStatus)
		apiGroup.GET("/backup/list", requireAdmin(), apiBackupList)
		apiGroup.POST("/backup/run", requireAdmin(), apiBackupRun)
		apiGroup.POST("/backup/restore", requireAdmin(), apiBackupRestore)
		apiGroup.POST("/backup/dismiss", requireAdmin(), apiBackupDismiss)
		apiGroup.POST("/backup/config", requireAdmin(), apiBackupConfig)

		apiGroup.GET("/dashboard/stats", apiDashboardStats)
		apiGroup.GET("/search", apiGlobalSearch)
		apiGroup.GET("/domains", apiListDomains)
		apiGroup.POST("/domains", apiAddDomain)           // single add
		apiGroup.POST("/domains/bulk", apiAddDomainsBulk) // batch add
		apiGroup.DELETE("/domains/:domain", apiDeleteDomain)
		apiGroup.GET("/domains/:domain/subdomains", apiListSubdomains)
		apiGroup.GET("/subdomains", apiAllSubdomainsPaginated)
		apiGroup.POST("/subdomains/cnames/retry", apiRetryCnames)
		apiGroup.GET("/subdomains/cnames/progress", apiRetryCnamesProgress)
		apiGroup.POST("/subdomains/nuclei/run", apiRunGlobalNuclei)
		apiGroup.POST("/subdomains/discover", apiRunAssetDiscovery)
		apiGroup.GET("/subdomains/discovered", apiDiscoveredAssets)
		apiGroup.GET("/findings", apiListFindings)
		apiGroup.GET("/findings/collabs", apiListCollabFindings)
		apiGroup.POST("/findings", apiCreateFinding)
		apiGroup.PATCH("/findings/:id", apiUpdateFinding)
		apiGroup.PATCH("/findings/:id/field", apiFindingSetField)
		apiGroup.POST("/findings/:id/report", apiGenerateFindingReport)
		apiGroup.PATCH("/findings/:id/report", apiSaveFindingReport)
		apiGroup.GET("/findings/:id", apiGetFinding)
		apiGroup.POST("/findings/:id/ai-review", apiFindingAIReview)
		apiGroup.POST("/findings/:id/verdict", apiFindingVerdict)
		apiGroup.POST("/findings/:id/notify", apiFindingNotify)
		apiGroup.GET("/findings/:id/submit", apiFindingSubmitPreview)
		apiGroup.POST("/findings/:id/submit", apiFindingSubmit)
		// One-click API submission to YWH / Bugcrowd / Intigriti. Open to members
		// like its HackerOne sibling above (dashboard users file their own
		// reports); the hard gate is confirm=true — it never auto-submits. The
		// MCP surface of this (submit_finding) is admin-only so member agent
		// tokens can't file on the operator's behalf.
		apiGroup.POST("/findings/:id/submit-api", apiFindingSubmitAPI)
		apiGroup.POST("/findings/:id/remind", apiFindingRemind)
		apiGroup.POST("/findings/:id/stage", apiFindingSetStage)
		apiGroup.POST("/findings/:id/collab", apiSetFindingCollab)
		apiGroup.POST("/findings/sync-reports", apiSyncPlatformReports)
		// Platform submissions (H1 / Bugcrowd / YWH): members see them too,
		// without bounty amounts.
		apiGroup.GET("/submissions", apiListSubmissions)
		apiGroup.POST("/submissions/sync", apiSyncSubmissions)
		apiGroup.GET("/findings/:id/comments", apiListFindingComments)
		apiGroup.POST("/findings/:id/comments", apiAddFindingComment)
		apiGroup.DELETE("/findings/:id/comments/:cid", apiDeleteFindingComment)
		apiGroup.GET("/notifications", apiListNotifications)
		apiGroup.POST("/notifications/read", apiReadNotifications)
		apiGroup.POST("/notifications/test", requireAdmin(), apiNotificationsTest)
		// Credentials manager — admin-only (test-credential secrets). All-static
		// segments (id travels in body/query) so there's no httprouter wildcard
		// conflict with /credentials/scan and /credentials/watch.
		apiGroup.GET("/credentials", requireAdmin(), apiListCredentials)
		apiGroup.POST("/credentials/scan", requireAdmin(), apiCredentialsScan)
		apiGroup.POST("/credentials/watch", requireAdmin(), apiSetCredentialWatch)
		apiGroup.POST("/credentials/claim", requireAdmin(), apiClaimCredentialNow)
		apiGroup.GET("/credentials/reveal", requireAdmin(), apiRevealCredential)
		apiGroup.POST("/credentials/delete", requireAdmin(), apiDeleteCredential)
		// Hand-entered credentials, for platforms with no claim API
		// (bugbounty.sa) and programs that grant them out of band.
		apiGroup.POST("/credentials/manual", requireAdmin(), apiUpsertManualCredential)
		// Test accounts the hunter (or an agent over MCP test_accounts) holds on a
		// host — separate from the platform-issued credentials above.
		apiGroup.GET("/test-accounts", requireAdmin(), apiListHuntAccounts)
		apiGroup.POST("/test-accounts", requireAdmin(), apiSaveHuntAccount)
		apiGroup.GET("/test-accounts/:id/reveal", requireAdmin(), apiRevealHuntAccount)
		apiGroup.DELETE("/test-accounts/:id", requireAdmin(), apiDeleteHuntAccount)
		// Leaked keys: what hunts and MCP clients put into Found Secrets.
		apiGroup.GET("/found-secrets", requireAdmin(), apiListFoundSecrets)
		apiGroup.GET("/found-secrets/:id/reveal", requireAdmin(), apiRevealFoundSecret)
		apiGroup.PATCH("/found-secrets/:id", requireAdmin(), apiUpdateFoundSecret)
		apiGroup.DELETE("/found-secrets/:id", requireAdmin(), apiDeleteFoundSecret)

		// ── Autonomous Hunt Runs ────────────────────────────────────────────
		// A feature, so members get it like any other (the member-access rule):
		// launching/controlling runs and editing onboarding inputs are open to
		// any authenticated user. What stays admin-only is Settings/Money/secrets
		// — so the connectors that touch money or need secret keys (temp-number
		// purchase, the Gmail/account credentials) are gated OFF by default and
		// their secrets are configured under Settings, not here.
		registerAnnouncementRoutes(apiGroup)

		hunts := apiGroup.Group("/hunt")
		{
			hunts.GET("/capabilities", apiHuntCapabilities)
			hunts.GET("/runs", apiHuntListRuns)
			hunts.GET("/runs/:id", apiHuntGetRun)
			hunts.GET("/runs/:id/graph", apiHuntRunGraph)
			hunts.GET("/runs/:id/findings", apiHuntRunFindings)
			hunts.GET("/runs/:id/coverage", apiHuntRunCoverage)
			hunts.POST("/runs", apiHuntCreateRun)
			hunts.POST("/runs/:id/start", apiHuntStartRun)
			hunts.POST("/runs/:id/stop", apiHuntStopRun)
			hunts.POST("/runs/:id/resume", apiHuntResumeRun)
			hunts.POST("/runs/:id/inputs", apiHuntAddInput)
			hunts.PATCH("/runs/:id/inputs/:iid", apiHuntSetInput)
			hunts.DELETE("/runs/:id/inputs/:iid", apiHuntDeleteInput)
		}
		apiGroup.GET("/hunt/connectors", auth, apiHuntListConnectors)
		apiGroup.POST("/hunt/connectors", auth, requireAdmin(), apiHuntSaveConnector)
		apiGroup.POST("/hunt/connectors/test", auth, requireAdmin(), apiHuntTestConnector)
		apiGroup.DELETE("/hunt/connectors/:id", auth, requireAdmin(), apiHuntDeleteConnector)
		// Asset graph (dual-graph layer 1): what exists on the target.
		assets := apiGroup.Group("/assets/graph")
		{
			assets.GET("/nodes", apiAssetGraphNodes)
			assets.GET("/full", apiAssetGraphFull)
			assets.GET("/nodes/:id/neighbors", apiAssetGraphNeighbors)
			assets.GET("/stats", apiAssetGraphStats)
			assets.POST("/nodes", apiAssetGraphUpsertNode)
			assets.POST("/edges", apiAssetGraphUpsertEdge)
			assets.DELETE("/nodes/:id", apiAssetGraphDeleteNode)
		}
		// External MCP servers the agent may use (admin-only management; the
		// agent passthrough is gated by each server's enabled flag).
		mcps := apiGroup.Group("/mcp")
		mcps.Use(requireAdmin())
		{
			mcps.GET("/servers", apiMCPListServers)
			mcps.POST("/servers", apiMCPUpsertServer)
			mcps.POST("/servers/import", apiMCPImportServers)
			mcps.PATCH("/servers/:id/enabled", apiMCPSetServerEnabled)
			mcps.POST("/servers/:id/test", apiMCPTestServer)
			mcps.DELETE("/servers/:id", apiMCPDeleteServer)
		}
		// HackerOne per-account web sessions (needed for H1 GraphQL claiming).
		apiGroup.GET("/credentials/h1-sessions", requireAdmin(), apiListH1Sessions)
		apiGroup.POST("/credentials/h1-session", requireAdmin(), apiSetH1Session)
		apiGroup.POST("/credentials/h1-session/delete", requireAdmin(), apiDeleteH1Session)
		apiGroup.POST("/findings/import-scan", apiFindingsImportScan)
		apiGroup.POST("/findings/agent-validate", apiFindingsAgentValidate)
		apiGroup.POST("/findings/bulk-delete", apiFindingsBulkDelete)
		apiGroup.POST("/findings/bulk-add", apiFindingsBulkAdd)
		// ── Money Management ──────────────────────────────────────────
		apiGroup.GET("/money", requireAdmin(), apiMoneyGet)
		apiGroup.POST("/money/sync-binance", requireAdmin(), apiMoneySyncBinance)
		apiGroup.POST("/money/sync-bybit", requireAdmin(), apiMoneySyncBybit)
		apiGroup.POST("/money/sync-ywh", requireAdmin(), apiMoneySyncYWH)
		apiGroup.POST("/money/sync-thndr", requireAdmin(), apiMoneySyncThndr)
		apiGroup.POST("/money/sync-egx", requireAdmin(), apiMoneySyncEGX)
		apiGroup.POST("/money/sync-h1", requireAdmin(), apiMoneySyncH1)
		apiGroup.POST("/money/transaction", requireAdmin(), apiMoneyAddTransaction)
		apiGroup.POST("/money/import-statement", requireAdmin(), apiMoneyImportStatement)
		apiGroup.POST("/money/import-qnb", requireAdmin(), apiMoneyImportQNB)
		// Tasks board (hunting engagements): shared team work, members included.
		apiGroup.GET("/tasks", apiListTasks)
		apiGroup.POST("/tasks", apiCreateTask)
		apiGroup.GET("/tasks/programs", apiTaskProgramSuggest)
		apiGroup.POST("/tasks/:id", apiUpdateTask)
		apiGroup.POST("/tasks/:id/delete", apiDeleteTask)
		apiGroup.POST("/tasks/:id/notes", apiAddTaskNote)
		apiGroup.POST("/tasks/:id/notes/:entry/delete", apiDeleteTaskNote)

		// Coverage map (coverage_map_api.go): what the agents tested, missed and
		// were blocked on. Shared team work: members read it and record tests.
		apiGroup.GET("/coverage/map", apiCoverageMap)
		apiGroup.GET("/coverage/programs", apiCoveragePrograms)
		apiGroup.POST("/coverage/cells", apiCoverageRecord)
		apiGroup.POST("/coverage/cells/:id/resolve", apiCoverageResolve)
		apiGroup.POST("/coverage/cells/:id/skip", apiCoverageSkip)
		apiGroup.POST("/coverage/todo", apiCoverageTodo)
		apiGroup.GET("/engagements", apiListEngagements)
		apiGroup.GET("/engagements/card", apiGetEngagementCard)
		apiGroup.POST("/engagements/card", apiEnsureEngagementCard)
		apiGroup.POST("/engagements/step", apiAddEngagementStep)
		apiGroup.POST("/engagements/step/check", apiCheckEngagementStep)
		apiGroup.POST("/engagements/step/delete", apiDeleteEngagementStep)
		apiGroup.POST("/engagements/step/update", apiUpdateEngagementStep)
		apiGroup.POST("/engagements/step/move", apiMoveEngagementStep)
		apiGroup.POST("/engagements/remove", apiRemoveEngagement)
		apiGroup.POST("/money/import-csv", requireAdmin(), apiMoneyImportCSV)
		apiGroup.POST("/money/recategorize", requireAdmin(), apiMoneyRecategorize)
		apiGroup.POST("/money/account", requireAdmin(), apiMoneyUpsertAccount)
		apiGroup.POST("/money/holding", requireAdmin(), apiMoneyUpsertHolding)
		apiGroup.POST("/money/snapshot", requireAdmin(), apiMoneyAddSnapshot)
		apiGroup.POST("/money/seed", requireAdmin(), apiMoneySeed)
		apiGroup.GET("/money/export", requireAdmin(), apiMoneyExport)
		apiGroup.POST("/money/recurring", requireAdmin(), apiMoneyUpsertRecurring)
		apiGroup.DELETE("/money/recurring", requireAdmin(), apiMoneyDeleteRecurring)
		apiGroup.POST("/money/budget", requireAdmin(), apiMoneySetBudget)
		apiGroup.POST("/money/fx-refresh", requireAdmin(), apiMoneyRefreshFX)
		// Self health snapshot for Settings ▸ System (DB, disk, memory, uptime).
		apiGroup.GET("/health/detailed", requireAdmin(), apiHealthDetailed)

		apiGroup.GET("/digest/preview", apiDigestPreview)
		apiGroup.POST("/digest/send", apiDigestSend)
		apiGroup.POST("/ports/run", apiRunPortSurface)
		apiGroup.GET("/ports", apiListHostPorts)
		apiGroup.POST("/mcp/rotate-token", requireAdmin(), apiMCPRotateToken)
		apiGroup.GET("/mcp/status", requireAdmin(), apiMCPStatus)
		apiGroup.GET("/mcp/member-tokens", requireAdmin(), apiMCPMemberTokenList)
		apiGroup.POST("/mcp/member-tokens", requireAdmin(), apiMCPMemberTokenCreate)
		apiGroup.DELETE("/mcp/member-tokens/:id", requireAdmin(), apiMCPMemberTokenRevoke)
		apiGroup.POST("/subdomains/import", apiImportSubdomains)
		apiGroup.POST("/pipeline/root-scan", apiRunRootPipeline)
		apiGroup.POST("/ai/agent/chat", apiAgentChat)
		apiGroup.GET("/ai/agent/sessions", apiAgentSessions)
		apiGroup.DELETE("/ai/agent/sessions", apiAgentResetAll)
		apiGroup.GET("/ai/agent/session/:id", apiAgentSessionHistory)
		apiGroup.GET("/ai/agent/session/:id/export", apiAgentSessionExport)
		apiGroup.DELETE("/ai/agent/session/:id", apiAgentReset)
		apiGroup.GET("/ai/agent/skills", apiAgentSkills)
		apiGroup.GET("/cves", apiListCVEs)
		apiGroup.GET("/cves/:id", apiGetCVE)
		apiGroup.PATCH("/cves/:id/label", apiSetCVELabel)
		apiGroup.PATCH("/cves/:id/run", apiSetCVERunMark)
		apiGroup.POST("/cve-radar/rereview", apiCVERereviewStart)
		apiGroup.GET("/cve-radar/blocklist", apiPoCBlocklistList)
		apiGroup.POST("/cve-radar/blocklist", apiPoCBlocklistAdd)
		apiGroup.DELETE("/cve-radar/blocklist", apiPoCBlocklistRemove)
		apiGroup.GET("/cve-radar/rereview", apiCVERereviewStatus)
		// PoC-day pipeline (radar PoC → template → targeted pass)
		apiGroup.GET("/pocday", apiPocdayStatus)
		apiGroup.GET("/pocday/:cve", apiPocdayRun)
		apiGroup.POST("/pocday/:cve/run", apiPocdayRunNow)
		apiGroup.POST("/pocday/:cve/approve", apiPocdayApprove)
		apiGroup.POST("/pocday/:cve/reject", apiPocdayReject)
		apiGroup.PUT("/pocday/settings", apiPocdaySettings)
		// Approve all waiting CVE scans; flag a CVE as a false positive / not valid.
		apiGroup.POST("/pocday/approve-all", apiPocdayApproveAll)
		apiGroup.POST("/cves/:id/flag", apiFlagCVE)
		apiGroup.DELETE("/cves/:id/flag", apiUnflagCVE)
		apiGroup.GET("/scans", apiListScans)
		apiGroup.GET("/scans/:id/results/summary", scanGate(apiScanResultsSummary))
		apiGroup.GET("/scans/:id/results/files", scanGate(apiScanResultFiles))
		apiGroup.GET("/scans/:id/results/file", scanGate(apiScanResultFileContent))
		apiGroup.GET("/scans/:id/results/download", scanGate(apiScanResultFileDownload))
		apiGroup.GET("/scans/:id/results/parsed", scanGate(apiScanParsedResults))
		apiGroup.GET("/scans/:id/results/assets", scanGate(apiScanAssets))
		apiGroup.GET("/scans/:id/results/urls", scanGate(apiScanURLs))
		apiGroup.GET("/scans/:id/artifacts", scanGate(apiListScanArtifacts))
		apiGroup.GET("/scans/:id/manifest", scanGate(apiGetScanManifest))
		apiGroup.GET("/scans/:id/logs", scanGate(apiGetScanPhaseLogs))
		apiGroup.GET("/scans/:id", scanGate(apiGetScan))
		apiGroup.GET("/scans/:id/template", scanGate(apiScanTemplate))
		apiGroup.GET("/scans/:id/report", scanGate(apiGetScanReport))
		apiGroup.GET("/scans/:id/logs/stream", scanGate(apiStreamScanLogs))
		apiGroup.POST("/scans/bulk-delete", apiBulkDeleteScans)
		apiGroup.POST("/scans/clear-all", apiClearAllScans)
		apiGroup.GET("/scans/delete-job", apiScanDeleteJob)
		// Single-scan control: anyone, on any scan they can see (scanGate: a
		// private scan is the admin's). A member's bulk delete and clear-all
		// skip private scans.
		apiGroup.DELETE("/scans/:id", scanGate(apiDeleteScan))
		apiGroup.PATCH("/scans/:id", scanGate(apiUpdateScanMeta))
		apiGroup.POST("/scans/:id/cancel", scanGate(apiCancelScan))
		apiGroup.POST("/scans/:id/pause", scanGate(apiPauseScan))
		apiGroup.POST("/scans/:id/resume", scanGate(apiResumeScan))                   // SIGCONT a paused live process
		apiGroup.POST("/scans/:id/resume-run", scanGate(apiResumeScanFromCheckpoint)) // resume a failed/timed-out workflow from its last completed phase
		apiGroup.POST("/scans/:id/rescan", scanGate(apiRescan))
		apiGroup.POST("/scans/recount-findings", func(c *gin.Context) {
			go utils.BackfillFindingsCounts()
			c.JSON(http.StatusOK, gin.H{"status": "backfill started"})
		})
		// Monitor: members read and change the monitors like the admin.
		apiGroup.GET("/monitor/targets", apiMonitorTargets)
		apiGroup.GET("/monitor/subdomain-targets", apiSubdomainMonitorTargets)
		apiGroup.GET("/monitor/changes", apiMonitorChanges)
		apiGroup.DELETE("/monitor/changes", apiClearMonitorChanges)
		apiGroup.POST("/jsmonitor/targets", apiPostJSMonitorTarget)
		apiGroup.GET("/jsmonitor/targets", apiGetJSMonitorTargets)
		apiGroup.DELETE("/jsmonitor/targets/:id", apiDeleteJSMonitorTarget)
		apiGroup.POST("/jsmonitor/targets/:id/run", apiRunJSMonitorTarget)
		apiGroup.GET("/jsmonitor/targets/:id/files", apiGetJSMonitorFiles)
		apiGroup.POST("/monitor/url-targets", apiPostMonitorURLTarget)
		apiGroup.POST("/monitor/suggest-from-domain", apiPostMonitorSuggestFromDomain)
		apiGroup.DELETE("/monitor/url-targets/:id", apiDeleteMonitorURLTarget)
		apiGroup.POST("/monitor/url-targets/:id/pause", apiPauseMonitorURLTarget)
		apiGroup.POST("/monitor/url-targets/:id/resume", apiResumeMonitorURLTarget)
		apiGroup.POST("/monitor/subdomain-targets", apiPostMonitorSubdomainTarget)
		apiGroup.DELETE("/monitor/subdomain-targets/:id", apiDeleteMonitorSubdomainTarget)
		apiGroup.POST("/monitor/subdomain-targets/:id/pause", apiPauseMonitorSubdomainTarget)
		apiGroup.POST("/monitor/subdomain-targets/:id/resume", apiResumeMonitorSubdomainTarget)
		apiGroup.GET("/monitor/hunter-targets", apiHunterMonitorTargets)
		apiGroup.POST("/monitor/hunter-targets", apiPostHunterMonitorTarget)
		apiGroup.DELETE("/monitor/hunter-targets/:id", apiDeleteHunterMonitorTarget)
		apiGroup.POST("/monitor/hunter-targets/:id/pause", apiPauseHunterMonitorTarget)
		apiGroup.POST("/monitor/hunter-targets/:id/resume", apiResumeHunterMonitorTarget)
		// Port monitor (members too): /monitor/port-targets, see portmonitor_api.go.
		registerPortMonitorRoutes(apiGroup)
		// R2 browsing: members list the artifact bucket minus private scans'
		// objects and anything that looks like a database backup (r2_member.go);
		// deleting stays the admin's.
		apiGroup.GET("/r2/files", apiR2Files)
		apiGroup.GET("/r2/link", apiR2Link)
		apiGroup.POST("/r2/delete", apiR2Delete)
		// Bug bounty scope / target fetch endpoints
		apiGroup.POST("/scope/fetch", apiFetchScope)
		apiGroup.POST("/chaos/subdomains", apiChaosSubdomains) // Chaos dataset subdomain lookup
		apiGroup.GET("/scope/platforms", apiScopePlatforms)
		// Multi-account management (multiple accounts per platform)
		// Account inventory + credential reveals are admin-only: viewers must not
		// read platform tokens/keys (the read-only middleware only blocks mutations).
		apiGroup.GET("/accounts", requireAdmin(), apiListBBPAccounts)
		apiGroup.POST("/accounts", requireAdmin(), apiUpsertBBPAccount)
		apiGroup.POST("/accounts/:id/toggle", requireAdmin(), apiToggleBBPAccount)
		apiGroup.POST("/accounts/:id/money-share", requireAdmin(), apiSetBBPAccountMoneyShare)
		apiGroup.GET("/accounts/:id/check", requireAdmin(), apiCheckBBPAccount)
		apiGroup.GET("/accounts/:id/reveal", requireAdmin(), apiRevealBBPAccount)
		apiGroup.GET("/accounts/:id/totp", requireAdmin(), apiAccountTOTP)
		apiGroup.GET("/config/reveal", requireAdmin(), apiRevealEnvSecret)
		apiGroup.DELETE("/accounts/:id", requireAdmin(), apiDeleteBBPAccount)
		// Program Lookup (keyword/domain → bug-bounty program) catalog
		apiGroup.GET("/assets/program-lookup", apiProgramLookup)
		apiGroup.POST("/assets/program-sync", apiProgramSync)
		apiGroup.GET("/assets/catalog-status", apiCatalogStatus)
		apiGroup.GET("/scope/programs", apiListPrograms)
		// Normalized raw asset inventory (Programs ▸ Assets), shared with members.
		apiGroup.GET("/programs/assets", apiListProgramAssets)
		// bugbounty.sa — no platform API, so its programs are (re-)imported
		// from the operator's Notion database on demand.
		apiGroup.GET("/programs/sa", apiListBBSAPrograms)
		apiGroup.POST("/programs/sa/refresh", apiRefreshBBSAPrograms)
		apiGroup.GET("/programs/decisions", apiListProgramDecisions)
		apiGroup.POST("/programs/decisions", apiCreateProgramDecision)
		apiGroup.GET("/programs/decisions/export", apiExportProgramDecisions)
		apiGroup.GET("/programs/intel", apiListProgramIntel)
		apiGroup.POST("/programs/intel", apiSaveProgramIntel)
		// Who can submit here — the accounts card on a finding. Admin-only: it names
		// the operator's own accounts (and their emails), which the masked
		// /accounts list is already gated on.
		apiGroup.GET("/programs/accounts", apiProgramAccounts)
		apiGroup.POST("/programs/accounts/check", apiProgramAccountsCheck)
		apiGroup.POST("/scope/program-summaries", apiProgramScopeSummaries)
		apiGroup.GET("/scope/watch-status", apiProgramWatchStatus)
		apiGroup.GET("/scope/program-detail", apiProgramDetail)
		apiGroup.GET("/scope/program-policy", apiProgramPolicy)
		apiGroup.GET("/scope/program-policy-search", apiProgramPolicySearch)
		apiGroup.GET("/scope-autopilot", apiScopeAutopilotStatus)
		apiGroup.POST("/scope-autopilot/config", apiScopeAutopilotConfig)
		apiGroup.POST("/scope-autopilot/plan", apiScopeAutopilotPlan)
		// Continuous re-scan + periodic digest (Monitor extension) — a feature,
		// not Settings/Money/secrets, so members configure it too (like the
		// scope-autopilot config route above).
		apiGroup.GET("/rescan-digest", apiRescanDigestStatus)
		apiGroup.POST("/rescan-digest/config", apiRescanDigestConfig)
		apiGroup.POST("/scope/watch-test", apiProgramWatchTest)
		apiGroup.GET("/scope/debug", apiProgramScopeDebug)
		// AI finding validation & reporting
		// AI triage of scan findings + Discord reporting (internal/triage).
		registerTriageRoutes(apiGroup)

		// AI provider management (Settings ▸ AI Providers) — admin only.
		apiGroup.GET("/ai/providers", requireAdmin(), apiAIProviders)
		apiGroup.GET("/ai/models", requireAdmin(), apiAIModels)
		apiGroup.POST("/ai/test", requireAdmin(), apiAITest)
		apiGroup.GET("/ai/usage", requireAdmin(), apiAIUsage)

		apiGroup.POST("/findings/validate", apiValidateFinding)
		apiGroup.POST("/findings/report", apiReportFinding)
		apiGroup.POST("/findings/report-batch", apiReportFindingsBatch)
		// KeyHack templates
		apiGroup.GET("/keyhacks", apiListKeyhacks)
		apiGroup.GET("/keyhacks/search", apiSearchKeyhacks)
		// System & Templates
		apiGroup.GET("/system/metrics", apiGetSystemMetrics)
		apiGroup.GET("/system/limits", requireAdmin(), apiGetRuntimeLimits)
		apiGroup.GET("/nuclei/templates", apiListNucleiTemplates)
		// Security Lab — JWT HMAC secret brute-force (client-side analyzer calls this)
		apiGroup.POST("/jwt/brute", apiJWTBrute)
		// Report Templates: members read and export them; writes stay the admin's.
		apiGroup.GET("/report-templates", apiListReportTemplates)
		apiGroup.GET("/report-templates/export", apiExportReportTemplates)
		apiGroup.POST("/report-templates/import", apiImportReportTemplates)
		apiGroup.GET("/report-templates/:name", apiGetReportTemplate)
		apiGroup.POST("/report-templates", apiSaveReportTemplate)
		apiGroup.DELETE("/report-templates/:name", apiDeleteReportTemplate)

		// Blind XSS: members read payloads and reports (captured cookies and
		// storage masked for them, as for member MCP tokens); payload and
		// report changes stay the admin's.
		apiGroup.GET("/bxss/payloads", apiListBlindXSSPayloads)
		apiGroup.POST("/bxss/payloads", apiCreateBlindXSSPayload)
		apiGroup.PATCH("/bxss/payloads/:id", apiUpdateBlindXSSPayload)
		apiGroup.DELETE("/bxss/payloads/:id", apiDeleteBlindXSSPayload)
		apiGroup.POST("/bxss/payloads/:id/toggle", apiToggleBlindXSSPayload)
		apiGroup.GET("/bxss/callbacks", apiListHuntCallbacks)
		apiGroup.GET("/bxss/reports", apiListBlindXSSReports)
		apiGroup.GET("/bxss/reports/:id", apiGetBlindXSSReport)
		apiGroup.DELETE("/bxss/reports/:id", apiDeleteBlindXSSReport)

		apiGroup.GET("/proxies", requireAdmin(), listProxies)
		apiGroup.POST("/proxies", requireAdmin(), createProxy)
		apiGroup.PATCH("/proxies/:id", requireAdmin(), updateProxy)
		apiGroup.DELETE("/proxies/:id", requireAdmin(), deleteProxy)
		apiGroup.POST("/proxies/:id/test", requireAdmin(), testProxy)
	}

	// Scan endpoints
	api := r.Group("/scan")
	api.Use(auth, captureScanLaunch)
	{
		// Launch routes come from scanRouteHandlers (scan_replay.go), which also
		// starts their scans again after a restart.
		for _, name := range scanRouteNames() {
			api.POST("/"+name, scanRouteHandlers[name])
		}
		api.GET("/:scan_id/status", scanGate(getScanStatus))
		api.GET("/:scan_id/results", scanGate(getScanResults))
		api.GET("/:scan_id/download", scanGate(downloadScanResults))
	}

	// KeyHack endpoints
	keyhack := r.Group("/keyhack")
	keyhack.Use(auth)
	{
		keyhack.POST("/search", keyhackSearch)
		keyhack.POST("/validate", keyhackValidate)
	}

	// Utility endpoints
	r.POST("/cleanup", auth, cleanupHandler)

	return r
}

func readInt64FromFile(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b))
	if s == "" || s == "max" {
		return math.MaxInt64, nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, err
	}
	return v, nil
}

func availableMemoryBytes() int64 {
	// cgroup v2
	if lim, err := readInt64FromFile("/sys/fs/cgroup/memory.max"); err == nil {
		if cur, err2 := readInt64FromFile("/sys/fs/cgroup/memory.current"); err2 == nil {
			if lim != math.MaxInt64 && lim > cur {
				return lim - cur
			}
		}
	}
	// cgroup v1
	if lim, err := readInt64FromFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		if cur, err2 := readInt64FromFile("/sys/fs/cgroup/memory/memory.usage_in_bytes"); err2 == nil {
			if lim > 0 && lim < (1<<62) && lim > cur {
				return lim - cur
			}
		}
	}
	// Host fallback (/proc/meminfo)
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "MemAvailable:") {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) < 2 {
				continue
			}
			if kb, err := strconv.ParseInt(parts[1], 10, 64); err == nil && kb > 0 {
				return kb * 1024
			}
		}
	}
	return -1
}

func corsMiddleware() gin.HandlerFunc {
	allowedOrigins := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGINS"))
	devMode := strings.EqualFold(strings.TrimSpace(os.Getenv("AUTOAR_ENV")), "development")

	if allowedOrigins == "" && !devMode {
		utils.GetLogger().Infof("[CORS] CORS_ALLOWED_ORIGINS is not set and AUTOAR_ENV != development — cross-origin requests are denied. Set CORS_ALLOWED_ORIGINS or AUTOAR_ENV=development to enable.")
	} else if allowedOrigins == "" && devMode {
		utils.GetLogger().Infof("[CORS] Development mode — API accepts cross-origin requests from ANY origin. Do not use AUTOAR_ENV=development in production.")
	}

	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		if allowedOrigins != "" {
			// Explicit allow-list: only echo the origin back if it matches.
			for _, o := range strings.Split(allowedOrigins, ",") {
				if strings.TrimSpace(o) == origin && origin != "" {
					c.Writer.Header().Set("Access-Control-Allow-Origin", origin)
					c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
					break
				}
			}
		} else if devMode {
			// Development only: allow all origins.
			c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		}
		// Production default: no Access-Control-Allow-Origin header → same-origin only.

		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, accept, origin, Cache-Control, X-Requested-With")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS, GET, PUT, DELETE")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}

		c.Next()
	}
}

func rootHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"message": "AutoAR API Server",
		"version": version.Version,
		"docs":    "/docs",
		"status":  "operational",
	})
}

// apiProcessStart is when this process came up; it backs the "uptime" field of
// /health and /metrics, which previously reported null because the snapshot
// never carried the key the handler read.
var apiProcessStart = time.Now()

// getMetricsSnapshot returns basic metrics for the API.
//
// active_scans counts the scans this API process is tracking. The
// scanner-side counters (utils.Metrics) are folded in alongside it: they were
// being incremented by the domain and subdomain scanners and never read by
// anything, so a CLI run's work was invisible here.
func getMetricsSnapshot() map[string]interface{} {
	ScansMutex.RLock()
	activeCount := len(ActiveScans)
	ScansMutex.RUnlock()

	snap := utils.GetMetrics().GetSnapshot()
	out := map[string]interface{}{
		"active_scans":    activeCount,
		"uptime":          int64(time.Since(apiProcessStart).Seconds()),
		"version":         version.Version,
		"message":         "API running smoothly",
		"scans_started":   snap.TotalScans,
		"scans_completed": snap.CompletedScans,
		"scans_running":   snap.ActiveScans,
	}
	if !snap.LastScanTime.IsZero() {
		out["last_scan_at"] = snap.LastScanTime.UTC().Format(time.RFC3339)
	}
	return out
}

func healthHandler(c *gin.Context) {
	snapshot := getMetricsSnapshot()

	c.JSON(http.StatusOK, gin.H{
		"status":       "healthy",
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
		"uptime":       snapshot["uptime"],
		"active_scans": snapshot["active_scans"],
	})
}

func metricsHandler(c *gin.Context) {
	snapshot := getMetricsSnapshot()
	c.JSON(http.StatusOK, snapshot)
}

func cleanupHandler(c *gin.Context) {
	// Execute cleanup via CLI command to avoid import cycle
	scanID := generateScanID(c)
	command := []string{
		utils.GetAutoarScriptPath(),
		"cleanup",
	}

	go executeScan(scanID, command, "cleanup")

	c.JSON(http.StatusOK, gin.H{
		"scan_id": scanID,
		"status":  "started",
		"message": "Cleanup started",
		"command": strings.Join(command, " "),
	})
}

func getScanStatus(c *gin.Context) {
	scanID := c.Param("scan_id")

	// Check active in-memory scans first (fastest path). Copy the fields while
	// holding the lock — the runner rewrites Status under ScansMutex, so reading
	// the *ScanInfo after RUnlock was a data race.
	var active ScanStatusResponse
	ScansMutex.RLock()
	activeScan, inActive := ActiveScans[scanID]
	if inActive && activeScan != nil {
		active = ScanStatusResponse{
			ScanID:      scanID,
			Status:      activeScan.Status,
			StartedAt:   activeScan.StartedAt,
			CompletedAt: activeScan.CompletedAt,
		}
	}
	ScansMutex.RUnlock()

	if inActive && activeScan != nil {
		c.JSON(http.StatusOK, active)
		return
	}

	// Check in-memory completed results cache.
	apiScansMutex.RLock()
	scan, inResults := scanResults[scanID]
	apiScansMutex.RUnlock()

	if inResults {
		var output *string
		var scanErr *string
		if scan.Output != "" {
			output = &scan.Output
		}
		if scan.Error != "" {
			scanErr = &scan.Error
		}
		c.JSON(http.StatusOK, ScanStatusResponse{
			ScanID:      scanID,
			Status:      scan.Status,
			StartedAt:   scan.StartedAt,
			CompletedAt: scan.CompletedAt,
			Output:      output,
			Error:       scanErr,
		})
		return
	}

	// #6: Fall through to DB — covers scans that survived a server restart.
	if dbScan, err := db.GetScan(scanID); err == nil && dbScan != nil {
		c.JSON(http.StatusOK, ScanStatusResponse{
			ScanID:      scanID,
			Status:      dbScan.Status,
			StartedAt:   dbScan.StartedAt,
			CompletedAt: dbScan.CompletedAt,
			Output:      nil,
			Error:       nil,
		})
		return
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "Scan not found"})
}

func getScanResults(c *gin.Context) {
	scanID := c.Param("scan_id")

	apiScansMutex.RLock()
	defer apiScansMutex.RUnlock()

	if scan, ok := scanResults[scanID]; ok {
		c.JSON(http.StatusOK, scan)
		return
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "Scan results not found"})
}

func downloadScanResults(c *gin.Context) {
	scanID := c.Param("scan_id")

	apiScansMutex.RLock()
	scan, ok := scanResults[scanID]
	apiScansMutex.RUnlock()

	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "Scan results not found"})
		return
	}

	// Create temporary file
	tmpFile, err := os.CreateTemp("", fmt.Sprintf("scan-%s-*.txt", scanID))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create temp file"})
		return
	}
	defer os.Remove(tmpFile.Name())

	// Write results to file
	fmt.Fprintf(tmpFile, "Scan ID: %s\n", scanID)
	fmt.Fprintf(tmpFile, "Scan Type: %s\n", scan.ScanType)
	fmt.Fprintf(tmpFile, "Status: %s\n", scan.Status)
	fmt.Fprintf(tmpFile, "Started: %s\n", scan.StartedAt.Format(time.RFC3339))
	if scan.CompletedAt != nil {
		fmt.Fprintf(tmpFile, "Completed: %s\n", scan.CompletedAt.Format(time.RFC3339))
	}
	fmt.Fprintf(tmpFile, "\n%s\n", strings.Repeat("=", 80))
	fmt.Fprintf(tmpFile, "OUTPUT:\n")
	fmt.Fprintf(tmpFile, "%s\n\n", strings.Repeat("=", 80))
	fmt.Fprintf(tmpFile, "%s\n", scan.Output)

	if scan.Error != "" {
		fmt.Fprintf(tmpFile, "\n\n%s\n", strings.Repeat("=", 80))
		fmt.Fprintf(tmpFile, "ERRORS:\n")
		fmt.Fprintf(tmpFile, "%s\n\n", strings.Repeat("=", 80))
		fmt.Fprintf(tmpFile, "%s\n", scan.Error)
	}

	tmpFile.Close()

	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=scan-%s-results.txt", scanID))
	c.File(tmpFile.Name())
}

// Helper functions

// generateScanID returns a cryptographically random UUID v4 (#1).
// Using time.Now().UnixNano() was collision-prone under concurrent load and guessable.
// generateScanID mints a scan id and records the initiating dashboard user (from
// the request context) so the runner can stamp ScanRecord.CreatedBy. Pass nil for
// non-user/system contexts. Recording happens synchronously here, before the scan
// goroutine starts, so there is no race with CreateScan.
func generateScanID(c *gin.Context) string {
	id := replayScanID(c) // a restart starts the scan again under its own id
	if id == "" {
		id = uuid.New().String()
	}
	recordScanInitiator(id, currentUsername(c))
	noteScanLaunch(c, id)
	return id
}

// storedCommand renders a scan's command line for persistence/display. Secrets
// passed as argv are redacted so they can't be read back via /api/scans/:id.
//
// The one case this guarded — keyhack_validate, which took the provider's API
// key as its last argument — no longer creates a scan at all: validation
// renders a stored template in-process and never shells out. The redaction
// stays because it is the safety net for any future scan type that takes a
// secret in argv; scanType is kept for that reason.
func storedCommand(scanType string, command []string) string {
	redacted := append([]string(nil), command...)
	if scanType == "keyhack_validate" && len(redacted) > 1 {
		redacted[len(redacted)-1] = "***"
	}
	return strings.Join(redacted, " ")
}

// extractScanTargetFromCommand infers the human-readable target from command arguments (#11).
func extractScanTargetFromCommand(command []string, scanType string) string {
	if len(command) == 0 {
		return ""
	}
	st := strings.ToLower(scanType)
	for i := 0; i < len(command)-1; i++ {
		arg := command[i]
		next := command[i+1]
		if next == "" {
			continue
		}
		switch arg {
		case "-d", "--domain", "-s", "--subdomain":
			return next
		}
	}
	for i := 0; i < len(command)-1; i++ {
		arg := command[i]
		next := command[i+1]
		if next == "" {
			continue
		}
		switch {
		case arg == "-u" || arg == "--url":
			return next
		case (st == "s3") && (arg == "-b" || arg == "--bucket"):
			return next
		case (st == "github" || st == "github_scan") && arg == "-r":
			return next
		case st == "github_org" && arg == "-o":
			return next
		case st == "zerodays" && arg == "-f":
			return "file:" + filepath.Base(next)
		}
	}
	return ""
}

func executeScan(scanID string, command []string, scanType string) {
	initRuntimeResourceLimits()
	startedAt := time.Now()

	target := extractScanTargetFromCommand(command, scanType)
	if target == "" {
		// #11: Use a descriptive label, never just the raw scanType as if it were a domain.
		target = "[" + scanType + "]"
	}

	if ok, msg := runtimeMemoryPreflightCheck(); !ok {
		utils.GetLogger().Infof("[executeScan] refusing to start scan %s (%s): %s", scanID, scanType, msg)
		completedAt := time.Now()
		_ = db.Init()
		_ = db.EnsureSchema()
		_ = db.CreateScan(&db.ScanRecord{
			ScanID:     scanID,
			ScanType:   scanType,
			Target:     target,
			Status:     "failed",
			StartedAt:  startedAt,
			LastUpdate: completedAt,
			Command:    storedCommand(scanType, command),
		})
		_ = db.UpdateScanResult(scanID, "failed", "")
		writeScanManifest(scanID, scanType, target, startedAt, completedAt, moduleExecutionEntry{
			Module:         scanType,
			Status:         "failed",
			StartedAt:      startedAt,
			CompletedAt:    completedAt,
			DurationMS:     completedAt.Sub(startedAt).Milliseconds(),
			ScannerVersion: version.Version,
			Command:        storedCommand(scanType, command),
		})
		apiScansMutex.Lock()
		result := &ScanResult{
			ScanID:      scanID,
			Status:      "failed",
			ScanType:    scanType,
			StartedAt:   startedAt,
			CompletedAt: &completedAt,
			Error:       msg,
		}
		storeScanResultLocked(scanID, result)
		apiScansMutex.Unlock()
		return
	}

	// #2: Acquire semaphore slot — blocks if maxConcurrentScans are already running.
	scanSlots.Acquire(context.Background())
	defer scanSlots.Release()

	ScansMutex.Lock()
	ActiveScans[scanID] = &ScanInfo{
		ScanID:    scanID,
		Status:    "running",
		ScanType:  scanType,
		Target:    target,
		StartedAt: startedAt,
		Command:   storedCommand(scanType, command),
	}
	ScansMutex.Unlock()

	// Set initial total phases based on scan type.
	// Workflow scans (domain_run / subdomain_run) track ~18 sub-phases via the
	// subprocess; atomic one-shot scans (cf1016, misconfig, s3, …) are a single
	// indivisible step and should show 0 phases so the UI never shows phantom
	// "skipped" stages.
	initialTotalPhases := 0 // default: no sub-phase tracking
	switch scanType {
	case "domain_run", "subdomain_run":
		initialTotalPhases = 18
	}
	dbRecord := &db.ScanRecord{
		ScanID:      scanID,
		ScanType:    scanType,
		Target:      target,
		Status:      "running",
		TotalPhases: initialTotalPhases,
		StartedAt:   startedAt,
		LastUpdate:  startedAt,
		Command:     storedCommand(scanType, command),
	}
	if err := db.CreateScan(dbRecord); err != nil {
		utils.GetLogger().Infof("[executeScan] Failed to create DB scan record for %s: %v", scanID, err)
	}
	writeScanManifest(scanID, scanType, target, startedAt, time.Time{}, moduleExecutionEntry{
		Module:         scanType,
		Status:         "started",
		StartedAt:      startedAt,
		ScannerVersion: version.Version,
		Command:        storedCommand(scanType, command),
	})

	// Notify scan start via webhook
	utils.SendScanNotification("start", scanID, target, scanType, "running", 0)

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Env = sanitizeEnv(os.Environ(), "AUTOAR_CURRENT_SCAN_ID", scanID)
	// Put the child in its own process group so that SIGTERM/SIGKILL can be
	// sent to the whole tree (not just the direct child) on cancel.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	capture := newScanOutputCapture(scanOutputCaptureBytes)
	// Stream output to console while capturing a bounded window.
	multi := io.MultiWriter(os.Stdout, capture)
	cmd.Stdout = multi
	cmd.Stderr = multi

	if err := cmd.Start(); err != nil {
		utils.GetLogger().Infof("[executeScan] Failed to start scan %s: %v", scanID, err)
		completedAt := time.Now()
		_ = db.UpdateScanResult(scanID, "failed", "")
		ScansMutex.Lock()
		delete(ActiveScans, scanID)
		ScansMutex.Unlock()
		apiScansMutex.Lock()
		newResult := &ScanResult{
			ScanID: scanID, Status: "failed", ScanType: scanType,
			StartedAt: startedAt, CompletedAt: &completedAt, Error: err.Error(),
		}
		storeScanResultLocked(scanID, newResult)
		apiScansMutex.Unlock()
		return
	}

	ScansMutex.Lock()
	if s, ok := ActiveScans[scanID]; ok {
		s.ExecCmd = cmd
	}
	ScansMutex.Unlock()

	err := cmd.Wait()
	output := []byte(capture.OutputString())
	completedAt := time.Now()

	ScansMutex.Lock()
	si, stillThere := ActiveScans[scanID]
	cancelled := stillThere && si != nil && si.CancelRequested
	ScansMutex.Unlock()

	// Determine final status
	finalStatus := "completed"
	if cancelled {
		finalStatus = "cancelled"
	} else if err != nil {
		finalStatus = "failed"
		utils.GetLogger().Infof("[executeScan] Scan %s (%s) failed: %v", scanID, scanType, err)
	}

	// Extract R2 result URL from output if any
	resultURL := capture.ResultURL()
	if resultURL == "" {
		resultURL = utils.ExtractR2ZipURLFromOutput(string(output))
	}
	if resultURL != "" {
		utils.GetLogger().Infof("[executeScan] Extracted result URL for scan %s: %s", scanID, resultURL)
	}

	// Update DB status and result URL
	if dbErr := db.UpdateScanResult(scanID, finalStatus, resultURL); dbErr != nil {
		utils.GetLogger().Infof("[executeScan] Failed to update DB status for %s: %v", scanID, dbErr)
	}

	// Count findings for final notification
	findingsCount := 0
	if artifacts, err := db.ListScanArtifacts(scanID); err == nil {
		for _, a := range artifacts {
			if a.Category == "vulnerability" {
				findingsCount += a.LineCount
			}
		}
	}
	utils.SendScanNotification("finish", scanID, target, scanType, finalStatus, findingsCount)

	// For atomic one-shot scans: mark the scan's single task as completed/failed
	// so the dashboard shows a clean result instead of "0 done · N skipped".
	if initialTotalPhases == 0 {
		scanLabel := map[string]string{
			"dns_cf1016": "CF1016 Dangling DNS", "dns-cf1016": "CF1016 Dangling DNS",
			"firebase":        "Firebase Exposure",
			"mcp-discovery":   "MCP Discovery",
			"docker-exposure": "Docker Exposure",
			"misconfig":       "Misconfiguration", "s3": "S3 Bucket",
			"github": "GitHub Recon", "github_org": "GitHub Org Recon",
			"dns-takeover": "DNS Takeover", "dns-dangling-ip": "Dangling IP",
			"nuclei": "Nuclei Scan", "tech": "Tech Detection",
			"ports": "Port Scan", "gf": "GF Patterns",
		}[scanType]
		if scanLabel == "" {
			scanLabel = scanType
		}
		phaseEntry := scanLabel + " scan"
		phaseFailed := finalStatus == "failed"
		_ = db.AppendScanPhase(scanID, phaseEntry, phaseFailed)
		// Also update total_phases to 1 so the UI can compute 100%.
		progress := &db.ScanProgress{
			CurrentPhase:    1,
			TotalPhases:     1,
			PhaseName:       phaseEntry,
			CompletedPhases: []string{phaseEntry},
		}
		if phaseFailed {
			progress.CompletedPhases = nil
		}
		_ = db.UpdateScanProgress(scanID, progress)
	}

	// For subdomain_run: index the scanned subdomain into the domain DB so it
	// appears in the Subdomains tab under the correct root domain.
	if scanType == "subdomain_run" && finalStatus == "completed" && target != "" {
		go func(sub string) {
			rootDomain := extractRootDomain(sub)
			if rootDomain == "" {
				rootDomain = sub
			}
			if _, err := db.InsertOrGetDomain(rootDomain); err != nil {
				utils.GetLogger().Infof("[executeScan] failed to upsert domain %s for subdomain_run: %v", rootDomain, err)
				return
			}
			if err := db.InsertSubdomain(rootDomain, sub, true, "https://"+sub, "", 200, 0); err != nil {
				utils.GetLogger().Infof("[executeScan] failed to insert subdomain %s under %s: %v", sub, rootDomain, err)
			} else {
				utils.GetLogger().Infof("[executeScan] indexed subdomain %s under root domain %s", sub, rootDomain)
			}
		}(target)
	}
	// Always save full console log for the dashboard
	logPath := filepath.Join(utils.GetScanResultsDir(scanID), "scan.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	_ = os.WriteFile(logPath, output, 0644)
	if _, statErr := os.Stat(logPath); statErr == nil {
		if _, err := utils.IndexExistingResultFile(scanID, logPath); err != nil {
			utils.GetLogger().Infof("[executeScan] Failed to index scan.log: %v", err)
		}
	} else if !os.IsNotExist(statErr) {
		utils.GetLogger().Infof("[executeScan] scan.log stat failed: %v", statErr)
	}

	// Index any final tool-generated artifacts (nuclei/ffuf/gf/tech/etc) that bypass wrappers.
	indexScanArtifacts(scanID, scanType, target, startedAt)
	// domain_run / subdomain_run delete local results after upload — backfill from R2 for the UI table.
	IndexWorkflowArtifactsFromR2(scanID, scanType, target)
	outputFiles := collectScanOutputFiles(scanID)
	durationMS := completedAt.Sub(startedAt).Milliseconds()
	writeScanManifest(scanID, scanType, target, startedAt, completedAt, moduleExecutionEntry{
		Module:         scanType,
		Status:         finalStatus,
		StartedAt:      startedAt,
		CompletedAt:    completedAt,
		DurationMS:     durationMS,
		OutputFiles:    outputFiles,
		ScannerVersion: version.Version,
		Command:        storedCommand(scanType, command),
	})

	ScansMutex.Lock()
	delete(ActiveScans, scanID)
	ScansMutex.Unlock()

	apiScansMutex.Lock()
	defer apiScansMutex.Unlock()

	// Add to in-memory results cache
	result := &ScanResult{
		ScanID:      scanID,
		Status:      finalStatus,
		ScanType:    scanType,
		StartedAt:   startedAt,
		CompletedAt: &completedAt,
		Output:      string(output),
	}

	if err != nil && finalStatus != "cancelled" {
		result.Error = err.Error()
	}
	if finalStatus == "cancelled" {
		result.Error = "cancelled by user"
	}

	storeScanResultLocked(scanID, result)
}

// indexScanArtifacts copies into the scan's folder, and indexes, the files its
// module wrote under the shared per-target trees. Only files written since the
// scan started count: the trees hold every earlier scan's output, which used
// to be copied into each new scan (a URLs scan listed ASR and ffuf files).
func indexScanArtifacts(scanID, scanType, target string, since time.Time) {
	resultsDir := utils.GetResultsDir()
	if scanID == "" || resultsDir == "" {
		return
	}
	roots := artifactIndexRoots(resultsDir, scanType, target)

	// Ensure scan results directory exists for local-first file storage
	scanResultsDir := utils.GetScanResultsDir(scanID)
	_ = os.MkdirAll(scanResultsDir, 0755)

	seen := map[string]struct{}{}
	for _, root := range roots {
		if root == "" {
			continue
		}
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			// Regular files only: a symlink planted in a results tree must not
			// get its target (anything on the box) copied into a scan dir.
			if err != nil || info == nil || !info.Mode().IsRegular() {
				return nil
			}
			if shouldSkipArtifact(path) {
				return nil
			}
			if !since.IsZero() && info.ModTime().Before(since.Add(-2*time.Second)) {
				return nil
			}
			// Raw nuclei templates persisted for rescan
			// (new-results/<target>/templates/) are inputs, not findings — never
			// index or copy them into scan result dirs.
			if strings.Contains(filepath.ToSlash(path), "/templates/") && strings.HasSuffix(strings.ToLower(path), ".yaml") {
				return nil
			}
			if _, ok := seen[path]; ok {
				return nil
			}
			seen[path] = struct{}{}

			// Copy file to scan results directory for local-first access
			fileName := filepath.Base(path)
			destPath := filepath.Join(scanResultsDir, fileName)
			if _, statErr := os.Stat(destPath); statErr != nil {
				if copyErr := copyFileStreaming(path, destPath); copyErr != nil {
					utils.GetLogger().Infof("[executeScan] failed to copy %s to scan dir: %v", fileName, copyErr)
				}
			}

			// Legacy: still index for backward compat
			if _, idxErr := utils.IndexExistingResultFile(scanID, path); idxErr != nil {
				utils.GetLogger().Infof("[executeScan] index artifact failed (%s): %v", path, idxErr)
			}
			return nil
		})
	}
}

// artifactIndexRoots returns the result directories indexScanArtifacts walks for
// a scan. Targets go through utils.SanitizeTargetSegment exactly like the
// scanners that write these trees: joining the raw target let a crafted one
// ({"domain":"../../../../app"}) walk — and copy into the viewer-readable,
// R2-uploaded scan dir — anything on the box, and missed real output whenever
// sanitizing changes the name (scheme, port, owner/repo).
func artifactIndexRoots(resultsDir, scanType, target string) []string {
	if strings.TrimSpace(target) == "" {
		return nil
	}
	seg := utils.SanitizeTargetSegment(target)
	roots := make([]string, 0, 4)

	// Scan types that write to new-results/<target>/ (the full domain dir).
	// These are workflow scans that own the entire target directory.
	// "nuclei" is deliberately NOT a domain-root type: every nuclei runner
	// (wrapper + runGlobalNucleiScan) already copies and indexes its OWN output
	// into its scan dir. Walking the shared target tree here copied every OTHER
	// nuclei scan's output (nuclei-<other-scan>.json) into this scan's dir,
	// attributing foreign findings — and staged template YAMLs — to it. The
	// root pipeline is excluded for the same reason: its label tree
	// (root-pipeline/vulnerabilities/nuclei-<scanID>.json) holds every earlier
	// run's output, and the runner already indexes its own file.
	domainRootTypes := map[string]bool{
		"domain_run": true, "subdomain_run": true,
		"subdomains": true, "livehosts": true, "cnames": true,
		"urls": true, "js": true, "jsscan": true, "reflection": true,
		"tech": true, "ports": true, "gf": true,
		"backup": true, "aem": true, "depconfusion": true, "wp_confusion": true,
		"zerodays": true,
	}
	if domainRootTypes[scanType] {
		roots = append(roots, filepath.Join(resultsDir, seg))
		// A few scanners (tech, reflection) still join the raw target; keep
		// indexing their tree too, but only for a validated target whose path
		// stays inside resultsDir.
		if raw := strings.TrimSpace(target); raw != seg && validateScanTarget(raw) == nil {
			if p := filepath.Join(resultsDir, raw); pathWithin(resultsDir, p) {
				roots = append(roots, p)
			}
		}
	}

	switch scanType {
	case "misconfig":
		roots = append(roots, filepath.Join(resultsDir, "misconfig", seg))
		roots = append(roots, filepath.Join(resultsDir, seg, "misconfig"))
	case "s3":
		roots = append(roots, filepath.Join(resultsDir, "s3", seg))
	case "github":
		roots = append(roots, filepath.Join(resultsDir, "github", "repos", seg))
	case "github_org":
		roots = append(roots, filepath.Join(resultsDir, "github", "orgs", seg))
	// DNS-specific scans: only index from their specific output dir, never the whole domain root.
	case "dns-takeover", "dns-dangling-ip":
		roots = append(roots, filepath.Join(resultsDir, seg, "vulnerabilities", "dns-takeover"))
	case "dns_cf1016", "dns-cf1016":
		roots = append(roots, filepath.Join(resultsDir, seg, "vulnerabilities", "cf1016"))
		// Also pick up enumerated subdomains file (all-subs.txt / live-subs.txt written by the enumeration step)
		roots = append(roots, filepath.Join(resultsDir, seg, "subs"))
	case "dns-takeover-legacy", "dns_takeover_legacy":
		roots = append(roots, filepath.Join(resultsDir, seg, "vulnerabilities", "dns-takeover"))
	}
	return roots
}

// pathWithin reports whether p is base itself or lies below it.
func pathWithin(base, p string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(p))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// targetHostForR2Prefixes mirrors the UI r2PrefixesForScan hostname normalization (app.js).
func targetHostForR2Prefixes(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "http://"), "https://")
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	t = strings.TrimPrefix(strings.ToLower(t), "www.")
	return t
}

// scanOwnsTargetR2Tree reports whether a scan type owns the per-host R2 tree
// (new-results/<host>/ …) so deleting its last scan may purge that tree.
func scanOwnsTargetR2Tree(scanType string) bool {
	switch strings.ToLower(strings.TrimSpace(scanType)) {
	case "domain_run", "subdomain_run":
		return true
	}
	return false
}

// sharedR2Trees are result trees written by many scans at once (global nuclei,
// watcher, race passes, root pipeline …) or by per-module layouts. A scan
// delete must never purge them wholesale — only that scan's indexed keys.
var sharedR2Trees = map[string]bool{
	"global-subdomains": true, "nuclei-templates-watch": true, "race-pass": true,
	"root-pipeline": true, "root-collect": true, "misconfig": true, "s3": true,
	"github": true, "templates": true, "results": true, "new-results": true,
}

// isPurgeableTargetHost reports whether host (already normalized by
// targetHostForR2Prefixes) names a single target's own tree: a dotted
// hostname that isn't one of the shared trees.
func isPurgeableTargetHost(host string) bool {
	if host == "" || sharedR2Trees[host] || !strings.Contains(host, ".") {
		return false
	}
	return validateScanTarget(host) == nil
}

// countOtherScansForHost counts scans other than scanID whose target
// normalizes (targetHostForR2Prefixes) to host — i.e. that share its R2 tree.
func countOtherScansForHost(scanID, host string) (int, error) {
	targets, err := db.ListScanTargetsContaining(scanID, host)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, t := range targets {
		if targetHostForR2Prefixes(t) == host {
			n++
		}
	}
	return n, nil
}

// workflowScanR2Prefixes returns R2 key prefixes used for domain_run / subdomain_run (matches app.js default branch).
func workflowScanR2Prefixes(target string) []string {
	h := targetHostForR2Prefixes(target)
	if h == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	add("new-results/" + h + "/")
	add("results/" + h + "/")
	add("new-results/misconfig/" + h + "/")
	add("misconfig/" + h + "/")
	return out
}

// isR2KeyIndexableArtifact matches shouldSkipArtifact extension rules for workflow backfill.
func isR2KeyIndexableArtifact(key string) bool {
	name := strings.ToLower(filepath.Base(key))
	if name == "scan-manifest.json" || name == "cache_info.json" || name == "report-table.json" {
		return false
	}
	if strings.HasPrefix(name, ".lite-uploads-") {
		return false
	}
	if strings.HasPrefix(name, "temp-") || strings.Contains(name, "dangling-ip-temp") {
		return false
	}
	if strings.EqualFold(name, "temp-url.txt") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".txt", ".json", ".log", ".csv", ".html", ".md", ".bin", ".xml":
		return true
	default:
		return false
	}
}

// indexWorkflowArtifactsFromR2 populates scan_artifacts from R2 listings for domain_run / subdomain_run.
// These scan types delete local result dirs on completion, so post-scan
// filesystem indexing finds nothing; uploads still land in R2. Backfilling here makes the scan modal
// use the same indexed-artifact table as other scans instead of the raw R2 fallback.
func IndexWorkflowArtifactsFromR2(scanID, scanType, target string) {
	st := strings.ToLower(strings.TrimSpace(scanType))

	var r2Prefixes []string
	switch st {
	case "domain_run", "subdomain_run":
		r2Prefixes = workflowScanR2Prefixes(target)
	case "github", "github_org":
		slug := target
		if strings.Contains(target, "/") {
			parts := strings.Split(target, "/")
			slug = parts[len(parts)-1]
		}
		r2Prefixes = []string{
			"new-results/" + scanID + "/",
			"new-results/" + scanID + "/github-secrets.json",
			"new-results/github/repos/" + slug + "/",
			"new-results/github/repos/" + target + "/",
			"new-results/github/orgs/" + target + "/",
		}
		utils.GetLogger().Infof("[indexWorkflowArtifactsFromR2] github scan: scanID=%s target=%s slug=%s", scanID, target, slug)
	}

	if len(r2Prefixes) == 0 || strings.TrimSpace(scanID) == "" || !r2storage.IsEnabled() {
		return
	}
	seenKey := map[string]struct{}{}
	for _, prefix := range r2Prefixes {
		objs, err := r2storage.ListObjectsRecursive(prefix)
		if err != nil {
			utils.GetLogger().Infof("[indexWorkflowArtifactsFromR2] list prefix %q: %v", prefix, err)
			continue
		}
		for _, o := range objs {
			if o.Size == 0 {
				continue
			}
			if !isR2KeyIndexableArtifact(o.Key) {
				continue
			}
			if _, dup := seenKey[o.Key]; dup {
				continue
			}
			seenKey[o.Key] = struct{}{}
			pub := r2storage.PublicURLForKey(o.Key)
			if pub == "" {
				continue
			}
			art := &db.ScanArtifact{
				ScanID:    scanID,
				FileName:  filepath.Base(o.Key),
				R2Key:     o.Key,
				PublicURL: pub,
				SizeBytes: o.Size,
				CreatedAt: o.LastModified,
			}
			if err := db.AppendScanArtifact(art); err != nil {
				utils.GetLogger().Infof("[indexWorkflowArtifactsFromR2] append %s: %v", o.Key, err)
			}
		}
	}
}

func shouldSkipArtifact(path string) bool {
	name := strings.ToLower(filepath.Ext(path))
	if name == ".log" || name == ".txt" || name == ".json" || name == ".csv" || name == ".html" || name == ".md" {
		// keep these
	} else {
		// skip others by default
		// return true
	}

	base := strings.ToLower(filepath.Base(path))
	if base == "scan-manifest.json" || base == "cache_info.json" || base == "report-table.json" {
		return true
	}
	// Dotfiles are scanner state (the URL collector's .collected stamp), not
	// results: copied into a scan dir they showed up as an "Other" row.
	if strings.HasPrefix(base, ".") {
		return true
	}

	// Nuclei template YAMLs (persisted for rescan under <target>/templates/ or
	// staged by the watcher) are scanner INPUTS — never findings. Parsing them
	// line-by-line produced garbage rows ("id:", "author:", "severity:") tagged
	// as unrelated modules (filenames containing "cve" became "zerodays").
	ext := strings.ToLower(filepath.Ext(base))
	if ext == ".yaml" || ext == ".yml" {
		return true
	}

	skipByName := []string{
		"misconfig-scan-results.txt",
		"ffuf-results.txt",
		"ffuf-webhook-messages.txt",
		"kxss-results.txt",
		"exposure-findings.txt",
		"wp-confusion-results.txt",
		"js-secrets.txt",
		"js-clientside.txt",
		"nuclei-summary.txt",
		"all-subs.txt",
		"live-subs.txt",
		"live-hosts.txt",
		"all-urls.txt",
		"subdomains.txt",
		"enumerated-subs.txt",
		"urls.json",
		"js-urls.json",
		"subdomains.json",
		"ports.json",
		"livehosts.json",
		"cname-records.json",
	}
	for _, skip := range skipByName {
		if strings.EqualFold(base, skip) {
			return true
		}
	}

	return false
}
