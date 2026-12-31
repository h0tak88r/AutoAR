package api

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// mcpDoesRoutes says which MCP call does the work of which route of the pages. The routes
// of the Hunt pages have their own table (mcp_hunt_tables.go), and POST /scan/<name> is
// run_scan with that name as its type.
var mcpDoesRoutes = map[string][]string{
	// Overview and Assets
	"corpus action=overview":     {"GET /api/dashboard/stats", "GET /api/assets/counts", "GET /api/system/metrics"},
	"corpus action=find":         {"GET /api/search"},
	"corpus action=search":       {"GET /api/assets"},
	"corpus action=assets":       {"GET /api/subdomains/discovered"},
	"corpus action=add_domains":  {"POST /api/domains", "POST /api/domains/bulk"},
	"corpus action=import":       {"POST /api/subdomains/import"},
	"corpus action=retry_cnames": {"POST /api/subdomains/cnames/retry"}, "corpus action=cnames_status": {"GET /api/subdomains/cnames/progress"},
	"corpus action=fetch_scope": {"POST /api/scope/fetch"}, "corpus action=platforms": {"GET /api/scope/platforms"},
	"corpus action=chaos": {"POST /api/chaos/subdomains"},

	// Findings
	"list_findings": {"GET /api/findings"}, "list_findings view=groups": {"GET /api/findings/groups"}, "list_findings view=shared": {"GET /api/findings/collabs"},
	"get_finding":                 {"GET /api/findings/:id", "GET /api/findings/:id/comments"},
	"create_finding":              {"POST /api/findings"},
	"update_finding":              {"PATCH /api/findings/:id", "POST /api/findings/:id/collab", "POST /api/findings/:id/comments", "DELETE /api/findings/:id/comments/:cid"},
	"set_finding_label":           {"POST /api/findings/:id/stage"},
	"set_finding_reminder":        {"POST /api/findings/:id/remind"},
	"send_finding_to_discord":     {"POST /api/findings/:id/notify"},
	"write_finding_report":        {"POST /api/findings/:id/report", "POST /api/findings/report-batch"},
	"import_scan_findings":        {"POST /api/findings/import-scan"},
	"bulk_add_findings":           {"POST /api/findings/bulk-add"},
	"delete_findings":             {"POST /api/findings/bulk-delete"},
	"finding_files action=list":   {"GET /api/findings/:id/files"},
	"finding_files action=get":    {"GET /api/findings/:id/files/:fid"},
	"finding_files action=add":    {"POST /api/findings/:id/files", "POST /api/finding-upload/:ticket"},
	"finding_files action=delete": {"DELETE /api/findings/:id/files/:fid"},
	"submissions action=list":     {"GET /api/submissions"},
	"submissions action=sync":     {"POST /api/submissions/sync"},
	"notifications action=list":   {"GET /api/notifications"},
	"notifications action=read":   {"POST /api/notifications/read"},
	"report_templates action=get": {"GET /api/report-templates/:name"}, "report_templates action=list": {"GET /api/report-templates"},
	"report_templates action=save": {"POST /api/report-templates"}, "report_templates action=delete": {"DELETE /api/report-templates/:name"},

	// Claude Plans
	"claude_plans action=list": {"GET /api/claude-plans"}, "claude_plans action=add": {"POST /api/claude-plans"},
	"claude_plans action=enable": {"POST /api/claude-plans/:id/toggle"}, "claude_plans action=disable": {"POST /api/claude-plans/:id/toggle"},
	"claude_plans action=remove": {"DELETE /api/claude-plans/:id"},
	"anthropic_keys action=list": {"GET /api/anthropic-keys"}, "anthropic_keys action=add": {"POST /api/anthropic-keys"},
	"anthropic_keys action=enable": {"POST /api/anthropic-keys/:id/toggle"}, "anthropic_keys action=disable": {"POST /api/anthropic-keys/:id/toggle"},
	"anthropic_keys action=remove": {"DELETE /api/anthropic-keys/:id"},
	"scan_nodes action=list":       {"GET /api/scan-nodes"}, "scan_nodes action=add": {"POST /api/scan-nodes"},
	"scan_nodes action=enable": {"POST /api/scan-nodes/:id/toggle"}, "scan_nodes action=disable": {"POST /api/scan-nodes/:id/toggle"},
	"scan_nodes action=full_scans": {"POST /api/scan-nodes/:id/full-scans"}, "scan_nodes action=check": {"POST /api/scan-nodes/:id/check"}, "scan_nodes action=remove": {"DELETE /api/scan-nodes/:id"},

	// Tasks
	"tasks action=list": {"GET /api/tasks", "GET /api/engagements"}, "tasks action=get": {"GET /api/engagements/card"},
	"tasks action=add": {"POST /api/tasks", "POST /api/engagements/card"}, "tasks action=update": {"POST /api/tasks/:id"},
	"tasks action=delete": {"POST /api/tasks/:id/delete", "POST /api/engagements/remove"},
	"tasks action=note":   {"POST /api/tasks/:id/notes"}, "tasks action=delete_note": {"POST /api/tasks/:id/notes/:entry/delete"},
	"tasks action=add_step": {"POST /api/engagements/step"}, "tasks action=check": {"POST /api/engagements/step/check"},
	"tasks action=edit_step": {"POST /api/engagements/step/update", "POST /api/engagements/step/move"}, "tasks action=delete_step": {"POST /api/engagements/step/delete"},
	"tasks action=facts": {"GET /api/engagements/facts"}, "tasks action=fact": {"POST /api/engagements/fact"},
	"tasks action=correct": {"POST /api/engagements/fact/update"}, "tasks action=delete_fact": {"POST /api/engagements/fact/delete"},
	"tasks action=map": {"GET /api/coverage/map"}, "tasks action=record": {"POST /api/coverage/cells"}, "tasks action=todo": {"POST /api/coverage/todo"},
	"tasks action=resolve": {"POST /api/coverage/cells/:id/resolve"}, "tasks action=skip": {"POST /api/coverage/cells/:id/skip"},

	// Scans and Monitor
	"run_scan type=nuclei": {"POST /api/subdomains/nuclei/run"}, "run_scan type=discover": {"POST /api/subdomains/discover"},
	"run_scan type=ports": {"POST /api/ports/run"}, "run_scan type=pipeline": {"POST /api/pipeline/root-scan"},
	"run_scan type=dns_dangling_ip": {"POST /scan/dns"},
	"list_scans":                    {"GET /api/scans"},
	"scan_detail":                   {"GET /api/scans/:id", "GET /api/scans/:id/template"},
	"scan_results what=rows":        {"GET /api/scans/:id/results/parsed", "GET /api/scans/:id/results/summary"},
	"scan_results what=files":       {"GET /api/scans/:id/results/files", "GET /api/scans/:id/artifacts"},
	"scan_results what=file":        {"GET /api/scans/:id/results/file"},
	"scan_results what=assets":      {"GET /api/scans/:id/results/assets"},
	"scan_results what=urls":        {"GET /api/scans/:id/results/urls"},
	"scan_results what=manifest":    {"GET /api/scans/:id/manifest"},
	"scan_results what=logs":        {"GET /api/scans/:id/logs"},
	"scan_control action=cancel":    {"POST /api/scans/:id/cancel"}, "scan_control action=pause": {"POST /api/scans/:id/pause"},
	"scan_control action=run_first": {"POST /api/scans/:id/run-first"},
	"scan_control action=resume":    {"POST /api/scans/:id/resume"}, "scan_control action=resume_run": {"POST /api/scans/:id/resume-run"},
	"scan_control action=rescan": {"POST /api/scans/:id/rescan"}, "scan_control action=edit": {"PATCH /api/scans/:id"},
	"scan_control action=delete": {"DELETE /api/scans/:id"},
	"schedules action=list":      {"GET /api/scan-schedules"}, "schedules action=add": {"POST /api/scan-schedules"},
	"schedules action=update": {"PATCH /api/scan-schedules/:id"}, "schedules action=run": {"POST /api/scan-schedules/:id/run"},
	"schedules action=delete":     {"DELETE /api/scan-schedules/:id"},
	"monitor_targets action=list": {"GET /api/monitor/targets", "GET /api/monitor/subdomain-targets", "GET /api/monitor/hunter-targets", "GET /api/monitor/port-targets", "GET /api/jsmonitor/targets"},
	"monitor_targets action=add": {"POST /api/monitor/url-targets", "POST /api/monitor/subdomain-targets", "POST /api/monitor/hunter-targets", "POST /api/monitor/port-targets",
		"POST /api/jsmonitor/targets"},
	"monitor_targets action=remove": {"DELETE /api/monitor/url-targets/:id", "DELETE /api/monitor/subdomain-targets/:id", "DELETE /api/monitor/hunter-targets/:id",
		"DELETE /api/monitor/port-targets/:id", "DELETE /api/jsmonitor/targets/:id"},
	"monitor_targets action=pause": {"POST /api/monitor/url-targets/:id/pause", "POST /api/monitor/subdomain-targets/:id/pause", "POST /api/monitor/hunter-targets/:id/pause",
		"POST /api/monitor/port-targets/:id/pause"},
	"monitor_targets action=resume": {"POST /api/monitor/url-targets/:id/resume", "POST /api/monitor/subdomain-targets/:id/resume", "POST /api/monitor/hunter-targets/:id/resume",
		"POST /api/monitor/port-targets/:id/resume"},
	"monitor_targets action=run":   {"POST /api/monitor/port-targets/:id/scan", "POST /api/jsmonitor/targets/:id/run"},
	"monitor_targets action=files": {"GET /api/jsmonitor/targets/:id/files"}, "monitor_targets action=ports": {"GET /api/monitor/port-targets/:id/ports"},
	"monitor_targets action=changes": {"GET /api/monitor/changes"}, "monitor_targets action=clear_changes": {"DELETE /api/monitor/changes"},
	"monitor_targets action=suggest": {"POST /api/monitor/suggest-from-domain"},

	// Programs
	"programs action=list": {"GET /api/scope/programs"}, "programs action=assets": {"GET /api/programs/assets"},
	"programs action=info":   {"GET /api/scope/program-detail", "POST /api/scope/program-summaries", "GET /api/programs/own/:handle"},
	"programs action=policy": {"GET /api/scope/program-policy"}, "programs action=search_policies": {"GET /api/scope/program-policy-search"},
	"programs action=lookup": {"GET /api/assets/program-lookup", "GET /api/tasks/programs"},
	"programs action=sync":   {"POST /api/assets/program-sync"}, "programs action=sync_status": {"GET /api/assets/catalog-status"},
	"programs action=watch_status": {"GET /api/scope/watch-status"}, "programs action=watch_test": {"POST /api/scope/watch-test"},
	"programs action=disclosures": {"GET /api/scope/disclosures"},
	"programs action=decisions":   {"GET /api/programs/decisions"}, "programs action=add_decision": {"POST /api/programs/decisions"},
	"programs action=intel": {"GET /api/programs/intel"}, "programs action=set_intel": {"POST /api/programs/intel"},
	"programs action=test_accounts": {"GET /api/test-accounts"},
	"programs action=refresh_sa":    {"POST /api/programs/sa/refresh"},
	"program_import action=import":  {"POST /api/programs/own", "PUT /api/programs/own/:handle"},
	"program_import action=delete":  {"DELETE /api/programs/own/:handle"},
	"scope_autopilot_status":        {"GET /api/scope-autopilot", "POST /api/scope-autopilot/config"},
	"rescan_digest_status":          {"GET /api/rescan-digest"},
	"announcements action=list":     {"GET /api/announcements"}, "announcements action=read": {"POST /api/announcements/read"},
	"announcements action=sync": {"POST /api/announcements/sync"}, "announcements action=status": {"GET /api/announcements/status"},

	// CVE Radar, blind XSS and the Security Lab
	"cves action=list": {"GET /api/cves"}, "cves action=lookup": {"GET /api/cves/:id"}, "cves action=mark": {"PATCH /api/cves/:id/run"},
	"cves action=verdict": {"PATCH /api/cves/:id/verdict"}, "cves action=set_template": {"PUT /api/cves/:id/template"},
	"cves action=remove": {"POST /api/cves/remove"}, "cves action=restore": {"POST /api/cves/restore"},
	"cves action=rereview": {"POST /api/cve-radar/rereview"}, "cves action=rereview_status": {"GET /api/cve-radar/rereview"},
	"poc_blocklist action=list": {"GET /api/cve-radar/blocklist"}, "poc_blocklist action=add": {"POST /api/cve-radar/blocklist"},
	"poc_blocklist action=remove": {"DELETE /api/cve-radar/blocklist"},
	"pocday_status":               {"GET /api/pocday"}, "pocday_run": {"POST /api/pocday/:cve/run"},
	"blind_xss action=list_payloads": {"GET /api/bxss/payloads"}, "blind_xss action=create_payload": {"POST /api/bxss/payloads"},
	"blind_xss action=edit_payload": {"PATCH /api/bxss/payloads/:id"}, "blind_xss action=toggle_payload": {"POST /api/bxss/payloads/:id/toggle"},
	"blind_xss action=delete_payload": {"DELETE /api/bxss/payloads/:id"}, "blind_xss action=list_callbacks": {"GET /api/bxss/callbacks"},
	"blind_xss action=list_reports": {"GET /api/bxss/reports"}, "blind_xss action=get_report": {"GET /api/bxss/reports/:id"},
	"blind_xss action=delete_report": {"DELETE /api/bxss/reports/:id"},
	"security_lab action=keyhack":    {"GET /api/keyhacks", "GET /api/keyhacks/search", "POST /keyhack/search"},
	"security_lab action=jwt":        {"POST /api/jwt/brute"},

	// Settings, the stored secrets and Money: the admin's
	"settings action=list": {"GET /api/settings/values"}, "settings action=reveal": {"GET /api/config/reveal"},
	"settings action=set":     {"POST /api/settings", "POST /api/rescan-digest/config", "POST /api/backup/config"},
	"settings action=discord": {"GET /api/settings/discord"}, "settings action=set_discord": {"POST /api/settings/discord"},
	"settings action=channels": {"GET /api/settings/discord/channels"}, "settings action=test_discord": {"POST /api/settings/discord/test"},
	"accounts action=list": {"GET /api/accounts"}, "accounts action=reveal": {"GET /api/accounts/:id/reveal"}, "accounts action=check": {"GET /api/accounts/:id/check"},
	"accounts action=disable": {"POST /api/accounts/:id/toggle"}, "accounts action=share": {"POST /api/accounts/:id/money-share"},
	"credentials action=list": {"GET /api/credentials"}, "credentials action=set": {"POST /api/credentials/manual"}, "credentials action=reveal": {"GET /api/credentials/reveal"},
	"credentials action=scan": {"POST /api/credentials/scan"}, "credentials action=claim": {"POST /api/credentials/claim"}, "credentials action=watch": {"POST /api/credentials/watch"},
	"test_accounts action=add": {"POST /api/test-accounts"}, "test_accounts action=import": {"POST /api/test-accounts/import"}, "test_accounts action=reveal": {"GET /api/test-accounts/:id/reveal"},
	"test_accounts action=delete": {"DELETE /api/test-accounts/:id"}, "test_accounts action=forget_sign_in": {"DELETE /api/test-accounts/:id/sign-ins/:site"},
	"admin action=activity_log": {"GET /api/audit"}, "admin action=health": {"GET /api/health/detailed"},
	"admin action=backup_status": {"GET /api/backup/status"}, "admin action=backup_list": {"GET /api/backup/list"},
	"admin action=backup_run": {"POST /api/backup/run"}, "admin action=backup_restore": {"POST /api/backup/restore"},
	"admin action=keys_status": {"GET /api/settings/provider-health"}, "admin action=keys_check": {"POST /api/settings/subfinder-keys/check"},
	"admin action=pd_keys_check": {"POST /api/settings/pd-keys/test"},
	"admin action=ai_providers":  {"GET /api/ai/providers"}, "admin action=ai_models": {"GET /api/ai/models"}, "admin action=ai_test": {"POST /api/ai/test"},
	"admin action=ai_usage": {"GET /api/ai/usage"}, "admin action=ai_quota": {"GET /api/ai/quota"}, "admin action=ai_free": {"GET /api/ai/free"},
	"admin action=proxy_list": {"GET /api/proxies"}, "admin action=proxy_add": {"POST /api/proxies"}, "admin action=proxy_edit": {"PATCH /api/proxies/:id"},
	"admin action=proxy_delete": {"DELETE /api/proxies/:id"}, "admin action=proxy_test": {"POST /api/proxies/:id/test"},
	"admin action=tokens_status": {"GET /api/mcp/status"}, "admin action=tokens_rotate": {"POST /api/mcp/rotate-token"},
	"admin action=tokens_list": {"GET /api/mcp/member-tokens"}, "admin action=tokens_create": {"POST /api/mcp/member-tokens"},
	"admin action=tokens_revoke": {"DELETE /api/mcp/member-tokens/:id"},
	"money action=overview":      {"GET /api/money"},
	"money action=sync":          {"POST /api/money/sync-binance", "POST /api/money/sync-bybit", "POST /api/money/sync-h1", "POST /api/money/sync-ywh", "POST /api/money/sync-egx"},
	"money action=thndr":         {"POST /api/money/sync-thndr"}, "money action=add_transaction": {"POST /api/money/transaction"}, "money action=add_account": {"POST /api/money/account"},
	"money action=import_qnb_statement": {"POST /api/money/import-qnb"}, "money action=recategorize": {"POST /api/money/recategorize"},
	"money action=add_recurring": {"POST /api/money/recurring"}, "money action=delete_recurring": {"DELETE /api/money/recurring"},
	"money action=budget": {"POST /api/money/budget"},
}

// routesNotOverMCP are the routes that no MCP call does the work of, and why.
var routesNotOverMCP = func() map[string]string {
	out := map[string]string{}
	add := func(why string, routes ...string) {
		for _, r := range routes {
			out[r] = why
		}
	}
	// Decided so
	add("only a person approves or refuses a CVE scan, or changes whether that is asked",
		"POST /api/pocday/:cve/approve", "POST /api/pocday/:cve/reject", "POST /api/pocday/approve-all", "PUT /api/pocday/settings")
	add("a person signs in and manages users and their passwords on the page",
		"POST /api/auth/login", "POST /api/auth/logout", "GET /api/auth/me", "POST /api/auth/token", "POST /api/auth/change-password",
		"GET /api/users", "POST /api/users", "PUT /api/users/:id", "DELETE /api/users/:id")
	add("a login, key, cookie or code of an account on a platform: a person adds, removes or reads it on the page (accounts action=disable stops the use of one)",
		"POST /api/accounts", "DELETE /api/accounts/:id", "GET /api/accounts/:id/totp", "POST /api/ai/keys",
		"GET /api/credentials/h1-sessions", "POST /api/credentials/h1-session", "POST /api/credentials/h1-session/delete")
	add("it clears all scans at once, which only a person does; scan_control action=delete takes one", "POST /api/scans/clear-all")
	add("deleting a domain takes everything known about it along, which only a person does", "DELETE /api/domains/:domain")

	// It would add nothing
	add("the picture in the corner of the menu", "GET /api/menu-picture")
	add("a file from or for a person's computer; other actions give the same content",
		"GET /api/assets/export", "GET /api/scans/:id/results/download", "GET /api/scans/:id/report", "GET /scan/:scan_id/download", "GET /api/programs/decisions/export",
		"GET /api/report-templates/export", "POST /api/report-templates/import", "GET /api/money/export", "POST /api/money/import-statement", "POST /api/money/import-csv")
	add("the page's button for several scans at once; scan_control action=delete does it for one", "POST /api/scans/bulk-delete", "GET /api/scans/delete-job")
	add("a live stream for the page; scan_results what=logs gives the same at once", "GET /api/scans/:id/logs/stream")
	add("the chat with AutoAR's own agent: who uses MCP is an agent already",
		"POST /api/ai/agent/chat", "GET /api/ai/agent/sessions", "DELETE /api/ai/agent/sessions", "GET /api/ai/agent/session/:id", "GET /api/ai/agent/session/:id/export",
		"DELETE /api/ai/agent/session/:id", "GET /api/ai/agent/skills")
	add("what the pages need to draw themselves", "GET /api/config", "GET /static/data/*filepath")
	add("it only hides a notice on the page", "POST /api/backup/dismiss")

	// No page either
	add("MCP itself", "POST /mcp")
	add("the browser of whoever opens a planted payload calls it", "POST /bxss/c", "GET /bxss/p/:id")
	add("for whoever runs the server: is it up, its numbers and the description of its API",
		"GET /api", "GET /api/", "GET /health", "GET /metrics", "GET /docs", "GET /api/openapi.json", "GET /api/system/limits", "GET /api/system/heap", "GET /api/scope/debug")
	add("the former way to read a scan, for old scripts; scan_detail and scan_results do it", "GET /scan/:scan_id/status", "GET /scan/:scan_id/results")
	add("no page uses it any more",
		"GET /api/coverage/programs", "GET /api/programs/sa", "PATCH /api/cves/:id/label", "POST /api/scans/recount-findings", "POST /api/scope-autopilot/plan",
		"GET /api/nuclei/templates", "POST /api/credentials/delete", "GET /api/digest/preview", "POST /api/digest/send", "POST /keyhack/validate",
		"POST /api/money/holding", "POST /api/money/snapshot", "POST /api/money/seed", "POST /api/money/fx-refresh")
	return out
}()

// A page that comes later must not forget MCP: each route is done by a call, or a reason
// says why there is none. And who may use the page may use the call, nobody else.
func TestEveryPageRouteIsReachableOverMCP(t *testing.T) {
	mcpTestSetup(t)
	engine := gin.New()
	registerHuntEngineRoutes(engine, func(*gin.Context) {})
	hunts := map[string]bool{} // TestEveryHuntRouteIsReachableOverMCP is for these
	for _, h := range engine.Routes() {
		hunts[h.Method+" "+h.Path] = true
	}

	does := map[string][]string{} // route → its calls
	for call, routes := range mcpDoesRoutes {
		if err := mcpCallExists(call); err != nil {
			t.Error(err)
		}
		for _, route := range routes {
			does[route] = append(does[route], call)
		}
	}
	there := map[string]bool{}
	for _, route := range SetupAPI().Routes() {
		name := route.Method + " " + route.Path
		if hunts[name] || strings.HasSuffix(route.Handler, ".serveDashboardUI") { // the pages themselves
			continue
		}
		there[name] = true
		if scan, ok := strings.CutPrefix(name, "POST /scan/"); ok && does[name] == nil {
			does[name] = []string{"run_scan type=" + normalizeMCPScanType(scan)}
			if err := mcpCallExists(does[name][0]); err != nil {
				t.Error(err)
			}
		}
		if (does[name] == nil) == (routesNotOverMCP[name] == "") {
			t.Errorf("%s: name the MCP call that does it in mcpDoesRoutes or a reason in routesNotOverMCP, one of both (calls %q, reason %q)", name, does[name], routesNotOverMCP[name])
		}
		admins := memberClosedPath(route.Path)
		for _, call := range does[name] {
			if call == "settings action=set" {
				continue // it goes by the setting: TestMemberSettingsWithoutTheClosedPages
			}
			tool, _, _ := strings.Cut(call, " ")
			_, action, _ := strings.Cut(call, " action=")
			if open := mcpToolAllowed(mcpRoleMember, tool) && !mcpMemberClosed(tool, action); open == admins {
				t.Errorf("%s: the page is the admin's alone: %v, and %s is open to members: %v", name, admins, call, open)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(does)) {
		if !there[name] {
			t.Errorf("%s does %s, which does not exist", does[name], name)
		}
	}
	for name := range routesNotOverMCP {
		if !there[name] {
			t.Errorf("routesNotOverMCP names %s, which does not exist", name)
		}
	}
}

// mcpCallExists checks a call as mcpDoesRoutes writes it, "tool" or "tool argument=value",
// against the tool's schema.
func mcpCallExists(call string) error {
	name, arg, has := strings.Cut(call, " ")
	i := slices.IndexFunc(mcpTools, func(t mcpTool) bool { return t.Name == name })
	if i < 0 {
		return fmt.Errorf("%s: no such tool", call)
	}
	if !has {
		return nil
	}
	key, value, _ := strings.Cut(arg, "=")
	props, _ := mcpTools[i].InputSchema["properties"].(map[string]any)
	prop, _ := props[key].(map[string]any)
	if !regexp.MustCompile(`\b` + regexp.QuoteMeta(value) + `\b`).MatchString(fmt.Sprint(prop["description"], prop["enum"])) {
		return fmt.Errorf("%s: the schema of %s does not name it", call, name)
	}
	return nil
}
