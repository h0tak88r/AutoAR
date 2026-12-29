package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// ─────────────────────────────────────────────────────────────────────────────
// Member MCP tokens
//
// The admin MCP token (settings: mcp_token) reaches every tool. Member tokens
// are for agents or teammates: they have all but the pages that members do not
// have (Users, MCP Servers, Keys and Money Management):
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
)

// mcpMemberTools: the only tools a member token can list or call: all but those of the
// pages that members do not have (memberClosedPaths). mcpMemberClosed keeps the actions of
// these pages from the tools that have others too.
var mcpMemberTools = map[string]bool{
	// findings (a member's deletes skip private scans' findings)
	"delete_findings": true,
	"list_findings":   true, "get_finding": true, "create_finding": true, "update_finding": true,
	"bulk_add_findings": true, "set_finding_label": true, "set_finding_reminder": true,
	"import_scan_findings": true, "send_finding_to_discord": true, "write_finding_report": true,
	"submissions": true, "retest_finding": true,
	// scans
	"list_scans": true, "scan_detail": true, "scan_results": true, "clientside_results": true,
	"run_scan": true, "bulk_scan": true, "scan_control": true, "schedules": true, "scope_check": true,
	// identity-diff for IDOR/BOLA/BFLA — leaks no token or value, only
	// names/paths/counts/booleans/fingerprints, so it is member-safe.
	"identity_diff": true,
	// recon tooling
	"apk_recon": true,
	// pipelines and intel
	"pocday_status": true, "pocday_run": true, "scope_autopilot_status": true, "rescan_digest_status": true,
	"programs": true, "cves": true, "corpus": true, "engagements": true, "coverage": true,
	"monitor_targets": true, "notifications": true, "security_lab": true, "tasks": true,
	"knowledge_pack": true,
	// static binary recon: reads the result files of scans (mcpMemberFile)
	"binary_recon": true,
	// hunts, open to members as the Hunt pages are: the engine asks who calls (mcp_hunt_actions.go)
	"hunt_runs": true, "hunt_approvals": true, "hunt_traffic": true, "hunt_setup": true,
	// asset map
	"graph": true,
	// everybody edits them on their page
	"report_templates": true,
	// Settings, without Users, MCP Servers and Keys
	"settings": true, "accounts": true, "claude_plans": true, "anthropic_keys": true, "scan_nodes": true, "admin": true,
	// logins and leaked keys
	"credentials": true, "test_accounts": true, "found_secrets": true,
	"fix_pr": true,
}

// mcpAdminOnlyTools documents the deliberate exclusions (the test requires every
// advertised tool to be in exactly one of the two sets).
var mcpAdminOnlyTools = map[string]string{
	"money":         "money management: balances, accounts, transactions",
	"captcha_solve": "auto-solve CAPTCHAs via third-party service (uses solver API key from settings)",
}

// mcpMemberClosed reports whether an action of a tool that members have is one of the pages
// that they do not have.
func mcpMemberClosed(tool, action string) bool {
	switch tool {
	case "accounts":
		return action == "share" // of the Money page
	case "admin":
		return action == "activity_log" || slices.ContainsFunc([]string{"backup_", "tokens_", "keys_", "pd_keys_"},
			func(p string) bool { return strings.HasPrefix(action, p) })
	}
	return false
}

// mcpMemberNoted are the tools whose own entries in the activity log do not say which token
// called them, though they show or change logins and settings.
var mcpMemberNoted = map[string]bool{"settings": true, "accounts": true, "credentials": true, "test_accounts": true, "found_secrets": true, "admin": true, "fix_pr": true}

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
	}
	return false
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
		"note": "store it now — it is shown only once. Use as 'Authorization: Bearer <token>' on POST /mcp; member tokens reach everything but users, MCP tokens, keys, backups and money."})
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
	pauseSchedulesOf("mcp-member:" + removed.Label) // the hunts it has scheduled
	auditActor(currentUsername(c), "mcp.member_token.revoke", id, removed.Label)
	c.JSON(http.StatusOK, gin.H{"revoked": id})
}
