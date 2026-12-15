package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// dashboardAPIAuthEnforced returns true when authentication is in effect: either
// DB users exist, the legacy DASHBOARD_USER/DASHBOARD_PASSWORD pair is set, or the
// users table can't be read (fail closed). Set AUTOAR_API_AUTH_DISABLED=true to
// bypass auth entirely for development.
func dashboardAPIAuthEnforced() bool {
	if v := strings.TrimSpace(utils.GetEnv("AUTOAR_API_AUTH_DISABLED", "")); v != "" {
		if strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes") {
			return false
		}
	}
	return authConfigured()
}

// queryTokenPaths are the only routes that accept the session token as a
// ?token= query parameter (EventSource and plain download links can't set an
// Authorization header), and only for GET. Everywhere else a token in the URL
// is ignored, so it can't leak via links, Referer or proxy logs.
var queryTokenPaths = map[string]bool{
	"/api/scans/:id/logs/stream":      true,
	"/api/scans/:id/results/download": true,
	"/scan/:scan_id/download":         true,
}

func queryTokenAllowed(c *gin.Context) bool {
	return c.Request.Method == http.MethodGet && queryTokenPaths[c.FullPath()]
}

// supabaseJWTAuth is the auth middleware (name kept for api.go wiring). It now
// validates local HS256 tokens, resolves the user's role, and enforces the
// read-only contract for every non-admin role across the whole authenticated
// surface. The enforced/disabled decision is made per-request so seeding the
// first user (or setting the env pair) activates auth without a restart.
func supabaseJWTAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !dashboardAPIAuthEnforced() {
			// No auth configured (or explicitly disabled): open access, treated as
			// admin so role gates and the read-only check are no-ops.
			c.Set("auth_role", roleAdmin)
			c.Next()
			return
		}

		auth := strings.TrimSpace(c.GetHeader("Authorization"))
		var raw string
		if auth != "" {
			const p = "Bearer "
			if !strings.HasPrefix(auth, p) {
				c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Authorization must be Bearer <token>"})
				return
			}
			raw = strings.TrimSpace(auth[len(p):])
		} else if queryTokenAllowed(c) {
			raw = strings.TrimSpace(c.Query("token"))
		}

		if raw == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing token"})
			return
		}

		sub, role, err := verifyLocalJWTClaims(raw)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired token"})
			return
		}
		c.Set("auth_sub", sub)
		c.Set("auth_role", role)
		if role == roleAdmin {
			// AI calls made while serving this request may use the admin's own
			// Claude Code plan (brain.WithAdmin). Open no-auth mode never does.
			c.Request = c.Request.WithContext(brain.WithAdmin(c.Request.Context()))
		}

		// Allowlist: only the exact "admin" role may mutate. Every other role
		// Members (the renamed viewer role) are read-only, except for the
		// handful of self-service endpoints (logout, change own password).
		if role != roleAdmin && role != roleMember {
			role = roleMember // unknown/mis-cased legacy values degrade to member
		}
		if role != roleAdmin && isMutatingMethod(c.Request.Method) && !viewerSelfServicePath(c.FullPath()) && !memberScanAllowed(c.FullPath()) && !memberProgramsSummaryAllowed(c.FullPath()) && !memberFindingWriteAllowed(c.FullPath()) && !memberAgentAllowed(c.FullPath()) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "read-only: the member role cannot modify data"})
			return
		}
		// Members never see the Bug Bounty surface (programs, scope, CVEs,
		// findings, port surface) — the tabs are hidden in the UI and the
		// APIs refuse regardless of method, so deep links and direct calls
		// cannot leak it.
		if role != roleAdmin && memberBlockedPath(c.FullPath()) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "not available to the member role"})
			return
		}
		// An admin's private scan, and every finding from it, does not exist
		// for a member: 404, the same as a missing one.
		if role != roleAdmin && memberPrivateTarget(c) {
			c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}

		c.Next()
	}
}

// isMutatingMethod reports whether an HTTP method changes state.
func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

// memberBlockedPath reports whether an authenticated route belongs to the
// Bug Bounty surface that members cannot access at all.
func memberBlockedPath(fullPath string) bool {
	if fullPath == "" {
		return false
	}
	// Scan launching/control members are allowed to do is never blocked, even
	// when it lives under an otherwise bug-bounty prefix (e.g. /api/ports/run).
	if memberScanAllowed(fullPath) {
		return false
	}
	// The Programs tab (program catalog, scope-update watch status, product-
	// validation decision log) is readable by members — carve it out of the
	// otherwise-blocked /api/scope and /api/programs prefixes below.
	if memberProgramsReadPath(fullPath) {
		return false
	}
	switch {
	case strings.HasPrefix(fullPath, "/api/scope"),
		strings.HasPrefix(fullPath, "/api/programs"),
		strings.HasPrefix(fullPath, "/api/credentials"),
		strings.HasPrefix(fullPath, "/api/cves"),
		strings.HasPrefix(fullPath, "/api/ports"),
		strings.HasPrefix(fullPath, "/api/chaos"),
		strings.HasPrefix(fullPath, "/api/digest"),
		strings.HasPrefix(fullPath, "/api/subdomains/discovered"),
		strings.HasPrefix(fullPath, "/api/triage"):
		return true
	}
	return false
}

// viewerSelfServicePath lists the few mutating endpoints a read-only viewer may
// still call to manage their own session/account.
func viewerSelfServicePath(fullPath string) bool {
	switch fullPath {
	case "/api/auth/logout", "/api/auth/change-password":
		return true
	}
	return false
}

// memberScanAllowed lists the scan launch/control endpoints the member role may
// POST — members run scans and manage their own, but still can't see the
// bug-bounty surface (findings/programs/scope) or delete scans in bulk. The
// `/scan/*` group is the core per-target scans; the rest are the corpus-wide
// launchers and single-scan control.
func memberScanAllowed(fullPath string) bool {
	if strings.HasPrefix(fullPath, "/scan/") {
		return true
	}
	switch fullPath {
	case "/api/subdomains/nuclei/run",
		"/api/subdomains/discover",
		"/api/ports/run",
		"/api/pipeline/root-scan",
		"/api/scans/:id/cancel",
		"/api/scans/:id/pause",
		"/api/scans/:id/resume",
		"/api/scans/:id/resume-run",
		"/api/scans/:id/rescan":
		return true
	}
	return false
}

// memberProgramsReadPath lists the Programs-tab endpoints a member may reach:
// the program catalog, a single program's detail drawer, the scope-update watch
// status, the Hall-of-Fame intel, and the product-validation decision log (list
// + export). These let a member read program updates without gaining the rest of
// the bug-bounty surface (findings, scope editing, CVEs, ports). Writes under
// /api/programs and /api/scope (recording a decision, saving intel, the watch
// test) are not method-exempted, so the read-only mutation check still refuses
// them; program-detail itself admin-gates the credential block in its handler.
func memberProgramsReadPath(fullPath string) bool {
	switch fullPath {
	case "/api/scope/programs",
		"/api/scope/program-detail",
		"/api/scope/program-policy",
		"/api/scope/program-policy-search",
		"/api/scope/watch-status",
		"/api/scope/program-summaries",
		"/api/programs/decisions",
		"/api/programs/decisions/export",
		"/api/programs/intel":
		return true
	}
	return false
}

// memberFindingWriteAllowed lists the Findings work a member may do: the tab
// is shared, so members add, edit, label, comment on, report and AI-review
// findings like the admin. Admin-only stays: submitting to a platform (the
// admin's accounts), syncing platform reports, bulk delete, deleting comments,
// and agent validation (that agent has a shell, and a finding's text reaches
// its prompt).
func memberFindingWriteAllowed(fullPath string) bool {
	switch fullPath {
	case "/api/findings",
		"/api/findings/:id",
		"/api/findings/:id/report",
		"/api/findings/:id/ai-review",
		"/api/findings/:id/verdict",
		"/api/findings/:id/notify",
		"/api/findings/:id/remind",
		"/api/findings/:id/stage",
		"/api/findings/:id/comments",
		"/api/findings/import-scan",
		"/api/findings/bulk-add",
		"/api/findings/validate",
		"/api/findings/report",
		"/api/findings/report-batch":
		return true
	}
	return false
}

// memberAgentAllowed: a member chats with the AI agent and deletes their own
// chats. Each chat belongs to the user who started it (ai_agent_api.go), and a
// member's agent has the member tool set and no shell.
func memberAgentAllowed(fullPath string) bool {
	switch fullPath {
	case "/api/ai/agent/chat", "/api/ai/agent/sessions", "/api/ai/agent/session/:id":
		return true
	}
	return false
}

// memberPrivateTarget reports whether a request names a private scan or a
// finding from one, by path.
func memberPrivateTarget(c *gin.Context) bool {
	p := c.FullPath()
	switch {
	case strings.HasPrefix(p, "/api/findings/:id"):
		id, err := strconv.ParseInt(c.Param("id"), 10, 64)
		return err == nil && id > 0 && db.FindingIsPrivate(id)
	case strings.HasPrefix(p, "/api/scans/:id"):
		return db.IsScanPrivate(c.Param("id"))
	case strings.Contains(p, ":scan_id"):
		return db.IsScanPrivate(c.Param("scan_id"))
	}
	return false
}

// memberProgramsSummaryAllowed is the one Programs-tab POST a read-only member
// may send: /api/scope/program-summaries fetches and caches upstream program
// scope to render the page (with the owner's private stats redacted in the
// handler) and changes no stored user data.
func memberProgramsSummaryAllowed(fullPath string) bool {
	return fullPath == "/api/scope/program-summaries"
}

// requireAdmin gates a route to admin users: only the exact "admin" role passes
// (allowlist — an empty or unknown role is refused). When auth is not enforced
// supabaseJWTAuth sets the role to "admin", so dev/no-auth mode is unaffected.
func requireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetString("auth_role") != roleAdmin {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "admin role required"})
			return
		}
		c.Next()
	}
}
