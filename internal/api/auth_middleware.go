package api

import (
	"net/http"
	"slices"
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
		// What a person makes for another program only reads: an AI agent that holds it
		// starts no hunt and changes nothing.
		if m := c.Request.Method; madeForProgram(raw) && m != http.MethodGet && m != http.MethodHead {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "this token only reads; sign in to the dashboard to change something or to start an AutoAi run"})
			return
		}
		if role == roleAdmin {
			// AI calls made while serving this request may use the admin's own
			// Claude Code plan (brain.WithAdmin). Open no-auth mode never does.
			c.Request = c.Request.WithContext(brain.WithAdmin(c.Request.Context()))
		}

		if role != roleAdmin && role != roleMember {
			role = roleMember // unknown/mis-cased legacy values degrade to member
		}
		// Members use all of AutoAR like the admin, except four pages
		// (memberClosedPath). Each of those routes is also requireAdmin; this
		// is the second lock.
		if role != roleAdmin && memberClosedPath(c.FullPath()) {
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

// memberClosedPaths are the routes of the four pages that members do not have: Users, MCP
// Servers, Keys and Money Management. A backup and the memory of the process hold what is on
// all four, so they are closed too. Everything else is open to members.
var memberClosedPaths = []string{
	"/api/users",
	"/api/audit",
	"/api/mcp/",
	"/api/settings/provider-health",
	"/api/settings/pd-keys/",
	"/api/settings/subfinder-keys/",
	"/api/money",
	"/api/accounts/:id/money-share",
	"/api/backup/",
	"/api/system/heap",
}

// memberClosedPath reports whether a member is refused this route.
func memberClosedPath(fullPath string) bool {
	return slices.ContainsFunc(memberClosedPaths, func(p string) bool { return strings.HasPrefix(fullPath, p) })
}

// memberClosedSettings are the settings of those pages, and of where the backups go.
var memberClosedSettings = []string{
	"CHAOS_API_KEY", "PDCP_API_KEY", "SHODAN_API_KEY", "SHODAN_API_KEYS", "HACKADVISOR_TOKEN", "HACKADVISOR_INCLUDE_NATIVE",
	"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN", "CAPTCHA_SOLVER_BACKEND", "CAPTCHA_SOLVER_API_KEY",
	"USE_R2_STORAGE", "AUTOAR_AUTO_RESTORE",
}

// memberClosedSetting reports whether a member neither reads nor changes the setting.
func memberClosedSetting(name string) bool {
	return subfinderProviderKeySet[name] || slices.Contains(memberClosedSettings, name) ||
		slices.ContainsFunc([]string{"BINANCE_", "BYBIT_", "R2_", "AUTOAR_BACKUP_"}, func(p string) bool { return strings.HasPrefix(name, p) })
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
