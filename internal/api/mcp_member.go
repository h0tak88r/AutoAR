package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// ─────────────────────────────────────────────────────────────────────────────
// Member MCP tokens
//
// The admin MCP token (settings: mcp_token) reaches every tool. Member tokens
// are for agents or teammates that should hunt with AutoAR without ever seeing
// the operator's secrets, settings or money:
//
//   - ALLOWLIST, not denylist: a member token may call only the tools named in
//     mcpMemberTools. A tool added later is admin-only until someone decides
//     otherwise (TestMCPEveryToolClassified forces that decision).
//   - The check runs on the exact tool name the client sent, before dispatch,
//     so the internal action names (reveal_setting, money_overview, ...) that
//     mcpCallTool also accepts are refused too.
//   - Tokens are stored only as SHA-256 hashes and shown once at creation.
//     Each one has its own id/label, can be revoked alone, and is audited.
// ─────────────────────────────────────────────────────────────────────────────

const (
	mcpMemberTokensKey   = "mcp_member_tokens"
	mcpMemberTokenPrefix = "mcpm_"
	mcpMemberTokenMax    = 20
	mcpMemberLabelMax    = 64

	mcpRoleAdmin  = "admin"
	mcpRoleMember = "member"
	// mcpRoleHunt is the embedded hunt engine, signed in with its own token.
	mcpRoleHunt = "hunt"
)

// mcpHuntTools: the only tools, and per tool the only actions, the hunt
// engine's agents can use (nil = the tool has no actions, or all are allowed).
// Their input includes text from targets, so they get what a hunt reads (scope,
// recon, reference) and the coverage record, and nothing that changes, reveals or
// sends anything else. Findings reach AutoAR through the sync, not from here.
var mcpHuntTools = map[string][]string{
	"scope_check":        nil,
	"programs":           {"info", "decisions", "intel"},
	"corpus":             {"assets", "ports", "filter", "domains", "subdomains"},
	"graph":              {"list_assets", "asset_graph", "neighbors", "stats"},
	"list_scans":         nil,
	"scan_detail":        nil,
	"scan_results":       nil,
	"clientside_results": nil,
	"coverage":           {"record", "list", "summary", "gaps", "todo", "map"},
	"cves":               {"lookup", "list", "actionable"},
	"security_lab":       nil,
	"knowledge_pack":     nil,
}

// mcpHuntRefused documents the deliberate exclusions; the test requires every
// tool a member has to be in exactly one of the two. Admin-only tools are never
// available to the engine.
var mcpHuntRefused = map[string]string{
	"list_findings":           "findings hold evidence from other programs; the sync links duplicates itself",
	"get_finding":             "see list_findings",
	"create_finding":          "findings reach AutoAR through the sync; a second way in would add them twice",
	"bulk_add_findings":       "see create_finding",
	"import_scan_findings":    "see create_finding",
	"update_finding":          "changes the team's findings",
	"delete_findings":         "deletes",
	"set_finding_label":       "changes the team's findings",
	"set_finding_reminder":    "changes the team's findings",
	"review_findings":         "changes the team's findings and syncs platform reports",
	"retest_finding":          "sends traffic outside the engine's own scope check",
	"write_finding_report":    "reports are written by the team",
	"send_finding_to_discord": "sends messages",
	"notifications":           "creates notifications",
	"tasks":                   "the team's own task board",
	"run_scan":                "scan control",
	"bulk_scan":               "scan control",
	"scan_control":            "scan control",
	"pocday_run":              "scan control",
	"pocday_status":           "state of AutoAR's own pipelines",
	"scope_autopilot_status":  "state of AutoAR's own pipelines",
	"rescan_digest_status":    "state of AutoAR's own pipelines",
	"monitor_targets":         "changes what AutoAR monitors",
	"identity_diff":           "takes sessions of test accounts",
	"apk_recon":               "starts work on AutoAR's own server",
	"binary_recon":            "reads files on AutoAR's own server",
	"captured_traffic":        "holds other hunts' traffic and can replay it",
	"hunt_runs":               "a hunt must not start or stop hunts",
	"raw_http":                "sends traffic from AutoAR, past the engine's own scope check and capture",
	"race_http":               "see raw_http",
	"waf_bypass":              "see raw_http",
	"captcha_bypass_test":     "see raw_http",
	"stealth_profile":         "changes how AutoAR's own requests look",
	"blind_xss":               "holds callbacks of every program",
	"poc_blocklist":           "changes AutoAR's own pipelines",
	"program_import":          "changes the program list the scope check reads",
}

// mcpMemberTools: the only tools a member token can list or call. Hunting work
// (findings, scans, programs, recon corpus, CVEs, coverage, reference
// libraries) — nothing that holds or reveals secrets, settings or money.
var mcpMemberTools = map[string]bool{
	// findings (a member's deletes skip private scans' findings)
	"delete_findings": true,
	"list_findings":   true, "get_finding": true, "create_finding": true, "update_finding": true,
	"bulk_add_findings": true, "set_finding_label": true, "set_finding_reminder": true,
	"import_scan_findings": true, "send_finding_to_discord": true, "write_finding_report": true,
	"review_findings": true, "retest_finding": true,
	// scans
	"list_scans": true, "scan_detail": true, "scan_results": true, "clientside_results": true,
	"run_scan": true, "bulk_scan": true, "scan_control": true, "scope_check": true,
	// identity-diff for IDOR/BOLA/BFLA — leaks no token or value, only
	// names/paths/counts/booleans/fingerprints, so it is member-safe.
	"identity_diff": true,
	// recon tooling
	"apk_recon": true,
	// pipelines and intel
	"pocday_status": true, "pocday_run": true, "scope_autopilot_status": true, "rescan_digest_status": true,
	"programs": true, "cves": true, "corpus": true, "coverage": true,
	"monitor_targets": true, "notifications": true, "security_lab": true, "tasks": true,
	"knowledge_pack": true,
	// static binary recon: reads an operator-supplied path, no secrets/money/settings
	"binary_recon": true,
	// autonomous Hunt Runs (a feature; dashboard hunt routes are member-open).
	// Includes the operator take-over resume — a human solves the bot-challenge,
	// the agent never does.
	"hunt_runs": true,
	// dual-graph: asset map + exploration history (read/write both layers)
	"graph": true,
}

// mcpAdminOnlyTools documents the deliberate exclusions (the test requires every
// advertised tool to be in exactly one of the two sets).
var mcpAdminOnlyTools = map[string]string{
	"settings":           "dashboard settings and stored API keys",
	"accounts":           "bug-bounty platform logins (reveal returns passwords/TOTP)",
	"credentials":        "program test credentials (reveal returns secrets)",
	"found_secrets":      "keys and tokens leaked by targets (reveal returns the value)",
	"test_accounts":      "test logins held on targets (reveal returns passwords)",
	"provision_accounts": "LIVE test-account provisioning on a target (creates identities; gated + capped at 5/run)",
	"money":              "money management: balances, accounts, transactions",
	"admin":              "platform admin: database backups, bounty digest, AI providers, runtime metrics, MCP tokens",
	"report_templates":   "report template edits (admin-only per the dashboard policy)",
	"fix_pr":             "remediation fix-PR drafter (attaches a draft; opening a gated draft PR pushes to a configured source repo)",
	"submit_finding":     "files a report to YWH/BC/Intigriti on the operator's behalf using the Settings submission token (gated, confirm-required)",
	"captcha_solve":      "auto-solve CAPTCHAs via third-party service (uses solver API key from settings)",
}

type mcpMemberToken struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Hash      string `json:"hash"` // sha256 hex of the full token
	Created   int64  `json:"created"`
	CreatedBy string `json:"created_by,omitempty"`
	LastUsed  int64  `json:"last_used,omitempty"`
}

var (
	mcpMemberMu       sync.Mutex
	mcpMemberLastSeen sync.Map // token id -> unix seconds of the last persisted last_used
)

func mcpHashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func loadMCPMemberTokens() []mcpMemberToken {
	raw, _ := db.GetSetting(mcpMemberTokensKey)
	var out []mcpMemberToken
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func saveMCPMemberTokens(list []mcpMemberToken) error {
	if list == nil {
		list = []mcpMemberToken{}
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return db.SetSetting(mcpMemberTokensKey, string(b))
}

// mcpAuthenticate maps a bearer token to a role. The admin token is compared in
// constant time; member tokens are compared by hash, also in constant time, and
// every stored hash is checked so timing does not reveal which one matched.
func mcpAuthenticate(tok string) (role, memberID string, ok bool) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", "", false
	}
	if huntengine.IsEngineToken(tok) {
		return mcpRoleHunt, "", true
	}
	if want, _ := db.GetSetting(mcpTokenKey); want != "" &&
		subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1 {
		return mcpRoleAdmin, "", true
	}
	if !strings.HasPrefix(tok, mcpMemberTokenPrefix) {
		return "", "", false
	}
	h := []byte(mcpHashToken(tok))
	for _, m := range loadMCPMemberTokens() {
		if len(m.Hash) == len(h) && subtle.ConstantTimeCompare(h, []byte(m.Hash)) == 1 && memberID == "" {
			memberID = m.ID
		}
	}
	if memberID == "" {
		return "", "", false
	}
	return mcpRoleMember, memberID, true
}

// mcpToolAllowed reports whether role may call the tool name exactly as sent.
func mcpToolAllowed(role, name string) bool {
	switch role {
	case mcpRoleAdmin:
		return true
	case mcpRoleMember:
		return mcpMemberTools[name]
	case mcpRoleHunt:
		_, ok := mcpHuntTools[name]
		return ok
	}
	return false
}

// mcpHuntActionRefusal checks the action of a tool the hunt engine may call; nil
// means it may go ahead.
func mcpHuntActionRefusal(name string, args map[string]any) error {
	allowed := mcpHuntTools[name]
	if allowed == nil {
		return nil
	}
	act, _ := args["action"].(string)
	act = strings.ToLower(strings.TrimSpace(act))
	for _, a := range allowed {
		if a == act {
			return nil
		}
	}
	return fmt.Errorf("%s: a hunt can only use action %s", name, strings.Join(allowed, " | "))
}

// mcpToolsFor is the tools/list a role sees.
func mcpToolsFor(role string) []mcpTool {
	if role == mcpRoleAdmin {
		return mcpTools
	}
	out := make([]mcpTool, 0, len(mcpMemberTools))
	for _, t := range mcpTools {
		if !mcpToolAllowed(role, t.Name) {
			continue
		}
		if acts := mcpHuntTools[t.Name]; role == mcpRoleHunt && acts != nil {
			t.Description = "Available in a hunt: action=" + strings.Join(acts, " | ") + " only. " + t.Description
		}
		out = append(out, t)
	}
	return out
}

// touchMCPMember records last use, at most once a minute per token.
func touchMCPMember(id string) {
	now := time.Now().UTC().Unix()
	if v, ok := mcpMemberLastSeen.Load(id); ok && now-v.(int64) < 60 {
		return
	}
	mcpMemberLastSeen.Store(id, now)
	mcpMemberMu.Lock()
	defer mcpMemberMu.Unlock()
	list := loadMCPMemberTokens()
	for i := range list {
		if list[i].ID == id {
			list[i].LastUsed = now
			_ = saveMCPMemberTokens(list)
			return
		}
	}
}

func mcpMemberLabel(id string) string {
	for _, m := range loadMCPMemberTokens() {
		if m.ID == id {
			return m.Label
		}
	}
	return id
}

// ── Admin API ────────────────────────────────────────────────────────────────

// GET /api/mcp/member-tokens — id, label, created, last used. Never the hash.
func apiMCPMemberTokenList(c *gin.Context) {
	list := loadMCPMemberTokens()
	out := make([]gin.H, 0, len(list))
	for _, m := range list {
		out = append(out, gin.H{"id": m.ID, "label": m.Label, "created": m.Created,
			"created_by": m.CreatedBy, "last_used": m.LastUsed})
	}
	tools := make([]string, 0, len(mcpMemberTools))
	for _, t := range mcpToolsFor(mcpRoleMember) {
		tools = append(tools, t.Name)
	}
	c.JSON(http.StatusOK, gin.H{"tokens": out, "member_tools": tools})
}

// POST /api/mcp/member-tokens {label} — issues a member token, shown once.
func apiMCPMemberTokenCreate(c *gin.Context) {
	var body struct {
		Label string `json:"label"`
	}
	_ = c.ShouldBindJSON(&body)
	label := strings.Join(strings.Fields(body.Label), " ")
	if label == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label is required (who or what uses this token)"})
		return
	}
	if r := []rune(label); len(r) > mcpMemberLabelMax {
		label = string(r[:mcpMemberLabelMax])
	}
	raw := make([]byte, 24)
	idRaw := make([]byte, 6)
	if _, err := rand.Read(raw); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if _, err := rand.Read(idRaw); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	tok := mcpMemberTokenPrefix + hex.EncodeToString(raw)
	rec := mcpMemberToken{ID: hex.EncodeToString(idRaw), Label: label, Hash: mcpHashToken(tok),
		Created: time.Now().UTC().Unix(), CreatedBy: currentUsername(c)}

	mcpMemberMu.Lock()
	list := loadMCPMemberTokens()
	if len(list) >= mcpMemberTokenMax {
		mcpMemberMu.Unlock()
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("at most %d member tokens; revoke one first", mcpMemberTokenMax)})
		return
	}
	list = append(list, rec)
	err := saveMCPMemberTokens(list)
	mcpMemberMu.Unlock()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	auditActor(currentUsername(c), "mcp.member_token.create", rec.ID, label)
	c.JSON(http.StatusOK, gin.H{"id": rec.ID, "label": label, "token": tok,
		"note": "store it now — it is shown only once. Use as 'Authorization: Bearer <token>' on POST /mcp; member tokens cannot reach settings, secrets, credentials, accounts or money."})
}

// DELETE /api/mcp/member-tokens/:id — revokes one member token immediately.
func apiMCPMemberTokenRevoke(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	mcpMemberMu.Lock()
	list := loadMCPMemberTokens()
	kept := list[:0]
	var removed *mcpMemberToken
	for i := range list {
		if list[i].ID == id && removed == nil {
			r := list[i]
			removed = &r
			continue
		}
		kept = append(kept, list[i])
	}
	var err error
	if removed != nil {
		err = saveMCPMemberTokens(kept)
	}
	mcpMemberMu.Unlock()
	if removed == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such member token"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	mcpMemberLastSeen.Delete(id)
	auditActor(currentUsername(c), "mcp.member_token.revoke", id, removed.Label)
	c.JSON(http.StatusOK, gin.H{"revoked": id})
}
