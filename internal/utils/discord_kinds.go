package utils

import "strings"

// discordKinds are the kinds of news of each category, in the order Settings shows them
// below it. Whoever sends names the kind, and one that has no channel, webhook or switch
// of its own does what its category does. Their settings have the name of their id, such
// as DISCORD_CHANNEL_SCOPE_NEW.
var discordKinds = map[string][]DiscordCategory{
	"findings": {
		{ID: "findings_new", Name: "New findings", About: "What a finished scan was the first to find, from medium up."},
		{ID: "findings_reminders", Name: "Reminders", About: "Findings you wanted to be reminded of."},
		{ID: "findings_sent", Name: "Findings you send", About: "Findings that you or an agent send by hand."},
	},
	"scans": {
		{ID: "scan_runs", Name: "Start and end of scans", About: "Scans that start or end, steps that fail, templates muted for too many hits."},
		{ID: "scan_hits_high", Name: "Critical and high hits", About: "Hits of nuclei and wp2shell, sent while the scan runs."},
		{ID: "scan_hits", Name: "Other hits", About: "Medium and low hits of nuclei, and CNAME records you searched for."},
		{ID: "blind_xss", Name: "Blind XSS", About: "Payloads that fired."},
		{ID: "takeovers", Name: "Takeover candidates", About: "How many subdomains of a target look open to a takeover."},
		{ID: "api_audits", Name: "API audits and exposures", About: "Endpoints that are open without a login, and exposed Firebase projects."},
	},
	"cves": {
		{ID: "cves_poc", Name: "CVEs with a PoC", About: "New CVEs with a public PoC, and problems with the search for them."},
		{ID: "cves_templates", Name: "New nuclei templates", About: "Templates that were published, and a long time without any."},
		{ID: "cves_approval", Name: "Waits for approval", About: "Templates that run only after your approval."},
		{ID: "cves_runs", Name: "CVE runs", About: "Runs that start, end or still lack a template, and templates that are left out."},
	},
	"monitoring": {
		{ID: "monitor_subdomains", Name: "Subdomains", About: "New subdomains, and those that went up, went down or changed their status."},
		{ID: "monitor_js", Name: "JavaScript", About: "New and changed files, with the endpoints and secrets in them."},
		{ID: "monitor_urls", Name: "URLs and pages", About: "Pages whose content or matched text changed."},
		{ID: "monitor_ports", Name: "Ports", About: "Ports that opened or closed."},
		{ID: "monitor_hunters", Name: "Watched hunters", About: "Reports and reputation of the HackerOne hunters you watch."},
	},
	"new_scopes": {
		{ID: "programs_new", Name: "New programs", About: "Programs that you did not see before."},
		{ID: "scope_new", Name: "New in scope", About: "Assets that a program added to its scope."},
		{ID: "scope_updated", Name: "Updated scope", About: "Changes to assets that were in scope already."},
		{ID: "programs_state", Name: "Paused and returned programs", About: "Programs that pause, close, take reports again or are gone."},
		{ID: "announcements", Name: "Announcements", About: "What your Bugcrowd programs announce."},
		{ID: "disclosures", Name: "Disclosed reports", About: "Reports that your HackerOne programs made public or showed to their hunters."},
		{ID: "scope_scans", Name: "Scans of new scope", About: "What Scope autopilot scans in new scope, and what came out."},
	},
	"reports": {
		{ID: "reports_news", Name: "News from the platforms", About: "A new state, severity, bounty or comment on one of your reports."},
		{ID: "reports_digests", Name: "Digests", About: "The weekly digest, and the one of the re-scans."},
	},
	"hunts": {
		{ID: "hunts_runs", Name: "Started, ended or paused", About: "AutoAi runs that start, end or pause themselves, and models that do not answer."},
		{ID: "hunts_waiting", Name: "Waits for you", About: "Approvals, questions and blockers."},
		{ID: "hunts_findings", Name: "Findings of AutoAi runs", About: "Findings that an AutoAi run confirmed or took back."},
		{ID: "hunts_secrets", Name: "Leaked secrets", About: "What kind of secret an AutoAi run found and where, never its value."},
		{ID: "hunts_callbacks", Name: "Callbacks that were hit", About: "Callback addresses of an AutoAi run that a target called."},
		{ID: "hunts_agent", Name: "Posts of the AutoAR Agent", About: "What the AutoAR Agent writes to Discord."},
	},
	"credentials": {
		{ID: "credentials_claims", Name: "Claimed or revoked", About: "Program credentials that one of your accounts got or lost."},
		{ID: "credentials_sessions", Name: "Sessions that ended", About: "HackerOne sessions that you have to paste again."},
	},
	"money": {
		{ID: "money_budget", Name: "Budget", About: "A month that went over its budget."},
		{ID: "money_statements", Name: "Statements due", About: "A bank statement that you have to import."},
		{ID: "money_sync", Name: "Syncing problems", About: "Accounts that stopped syncing, and when they work again."},
	},
	"system": {
		{ID: "system_health", Name: "Health of the server", About: "Trouble with the database, the disk or the memory."},
		{ID: "system_proxies", Name: "Proxies", About: "When all proxies are dead."},
		{ID: "system_restarts", Name: "Scans after a restart", About: "Scans that went on, started again or stayed paused."},
	},
}

// withKinds puts the kinds of each category behind it. Their cards look like its own.
func withKinds(rows []DiscordCategory) []DiscordCategory {
	var all []DiscordCategory
	for _, row := range rows {
		all = append(all, row)
		for _, k := range discordKinds[row.ID] {
			k.Parent, k.Sub, k.env = row.ID, true, strings.ToUpper(k.ID)
			k.area, k.color, k.page = row.Name, row.color, row.page
			all = append(all, k)
		}
	}
	return all
}

// DiscordHitKind is the kind of a hit of a scan with this severity.
func DiscordHitKind(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "scan_hits_high"
	}
	return "scan_hits"
}
