package api

import (
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The one list of settings. What is kept over a restart (settings_persist.go), the
// Settings page and the settings tool of the MCP server all go by it. A name that is not
// here is no setting: the tool refuses it, and it is lost with the container.

type settingKind int

const (
	// settingSaved is copied from the server's file (.env) once. From then on the saved
	// value counts, an empty one too.
	settingSaved settingKind = iota
	// settingOver is the server's until a value is saved over it, and the server's again
	// when that is cleared. It is never copied.
	settingOver
	// settingServer is read when AutoAR or its containers start: only the server's file
	// changes it.
	settingServer
	// settingTable is read from the table of settings each time, not from the environment.
	settingTable
)

type setting struct {
	name  string
	kind  settingKind
	env   string // for a settingTable: the variable that counts while nothing is saved
	def   string // what holds when neither says anything
	check settingCheck
	fetch func(value string) error // gets what a value names, before it is saved
	noMCP string                   // why the MCP server only reads it
}

// forAPerson is why the MCP server does not touch the switches for a person's approval.
const forAPerson = "it keeps a person's approval, and only a person switches that off"

var knownSettings = slices.Concat([]setting{
	{name: "OPENROUTER_API_KEY", check: aiKeyList}, {name: "OPENCODE_API_KEY", check: aiKeyList}, {name: "GEMINI_API_KEY", check: aiKeyList},
	{name: "OPENROUTER_MODEL", check: aiModel}, {name: "OPENCODE_MODEL", check: aiModel},
	// AI provider selection + the official DeepSeek default (Settings ▸ AI
	// Providers). ZHIPU_API_KEY powers the Z.ai option.
	{name: brain.ProviderEnv, check: aiProvider}, {name: "DEEPSEEK_API_KEY", check: aiKeyList}, {name: "DEEPSEEK_MODEL", check: aiModel},
	{name: "ZHIPU_API_KEY", check: aiKeyList}, {name: "ZAI_MODEL", check: aiModel}, {name: "GEMINI_MODEL", check: aiModel},
	{name: "ANTHROPIC_MODEL", check: aiModel}, // its keys are a list of their own (anthropic_keys_api.go)
	// OpenCode Go and Command Code (free models), and the opt-in fallback
	// order tried when the active provider fails.
	{name: "OPENCODE_GO_API_KEY", check: aiKeyList}, {name: "OPENCODE_GO_MODEL", check: aiModel},
	{name: "COMMANDCODE_API_KEY", check: aiKeyList}, {name: "COMMANDCODE_MODEL", check: aiModel}, {name: brain.MOATEnv, check: onOff("on", "")},
	{name: "OPENSCALE_API_KEY", check: aiKeyList}, {name: "OPENSCALE_MODEL", check: aiModel},
	{name: "AI_GATEWAY_API_KEY", check: aiKeyList}, {name: "VERCEL_MODEL", check: aiModel}, // Vercel's own name for its key
	{name: "MILLIONSEEK_API_KEY", check: aiKeyList}, {name: "MILLIONSEEK_MODEL", check: aiModel},
	{name: brain.FallbackEnv, check: brain.NormalizeFallback},
	{name: brain.OnlyActiveEnv, check: onOff("on", "")},
	{name: brain.FreeTrainingEnv, check: onOff("1", "")},
	// Claude Code on the admin's own plan (token from `claude setup-token`):
	// serves only AI calls an admin starts — see brain.WithAdmin.
	{name: brain.ClaudeCodeTokenEnv, check: oneToken}, {name: brain.ClaudeCodeModelEnv, check: aiModel},
	// Models the hunt engine's agents run on (internal/huntllm).
	{name: huntllm.PlannerModelEnv, def: huntllm.DefaultPlannerModel, check: huntModel},
	{name: huntllm.BrainstormModelEnv, def: huntllm.DefaultBrainstormModel, check: huntModel},
	{name: huntllm.WorkerModelEnv, def: huntllm.DefaultWorkerModel, check: huntModel},
	{name: huntllm.PlanMaxCallsEnv, def: strconv.Itoa(huntllm.DefaultPlanMaxCalls), check: planMaxCalls},
	{name: huntllm.OpenCodeGoEnv, check: onOff("on", "")}, {name: huntllm.CommandCodeEnv, check: onOff("on", "")},
	{name: huntllm.VercelEnv, check: onOff("on", "")}, {name: huntllm.MillionSeekEnv, check: onOff("on", "")},
	{name: huntllm.AgentModelsEnv, check: huntAgentPicks, noMCP: "hunt_setup action=agent_model_set changes it, one agent at a time"},
	// Whether hunts read all mail of the connected mailboxes (hunt_signups.go).
	{name: huntMailAllEnv, check: onOff("on", ""), noMCP: "only a person changes it, in Settings, Integrations"},
	{name: "BB_HUNTER_ID"},
	{name: "H1_USERNAME"}, {name: "H1_TOKEN", check: oneToken},
	{name: "BUGCROWD_TOKEN", check: oneToken}, {name: "INTIGRITI_TOKEN", check: oneToken}, {name: "YWH_TOKEN", check: oneToken},
	{name: "HACKADVISOR_TOKEN", check: oneToken}, {name: "HACKADVISOR_INCLUDE_NATIVE", def: "false", check: onOff("true", "false")},
	// bugbounty.sa. The platform publishes no
	// API, so its programs are read from the operator's Notion database:
	// NOTION_TOKEN is the integration token, BBSA_NOTION_DATABASE_ID the
	// database holding the programs.
	{name: "NOTION_TOKEN", check: oneToken}, {name: "BBSA_NOTION_DATABASE_ID"},
	// Binance read-only API keys (Settings ▸ Keys). Used by the /api/money/sync-binance endpoint to pull
	// wallet balances.
	{name: "BINANCE_API_KEY", check: oneToken}, {name: "BINANCE_API_SECRET", check: oneToken}, {name: "BINANCE_API_BASE", check: publicURL},
	{name: "BYBIT_API_KEY", check: oneToken}, {name: "BYBIT_API_SECRET", check: oneToken},
	{name: "CHAOS_API_KEY", check: keyList},
	{name: "SHODAN_API_KEY", check: keyList}, {name: "SHODAN_API_KEYS", check: keyList},
	// Docker Hub account for the docker exposure scan (Settings ▸
	// Keys). A read-only personal access token raises the registry pull limit
	// from the anonymous per-IP one to the account's.
	{name: "DOCKERHUB_USERNAME"}, {name: "DOCKERHUB_TOKEN", check: oneToken},
	// ProjectDiscovery Cloud key — powers the nuclei template watch (falls back
	// to CHAOS_API_KEY when unset).
	{name: "PDCP_API_KEY", check: oneToken},
	// Nuclei template blocklist (comma-separated IDs) for templates with
	// known-broken matchers — see nucleiTemplateBlocked.
	{name: "NUCLEI_TEMPLATE_IGNORE", check: templateIDs},
	// Cloudflare R2, for the database backups. R2_BUCKET_NAME is the bucket that
	// held the result files up to 7.3: they are read from it once
	// (scan_files_store.go), and no backup may go there.
	{name: "USE_R2_STORAGE", def: "false", check: onOff("true", "false")}, {name: "R2_ACCOUNT_ID"},
	{name: "R2_ACCESS_KEY_ID", check: oneToken}, {name: "R2_SECRET_KEY", check: oneToken},
	{name: "R2_BUCKET_NAME"},
	// Database backups (internal/dbbackup). R2_BACKUP_BUCKET_NAME must be a
	// PRIVATE bucket distinct from R2_BUCKET_NAME — backups hold every secret.
	{name: "R2_BACKUP_BUCKET_NAME", check: backupBucket}, {name: "AUTOAR_BACKUP_ENABLED", def: "true", check: onOff("true", "false")},
	{name: "AUTOAR_BACKUP_INTERVAL_HOURS", def: "24", check: whole(1, 24*30)},
	{name: "AUTOAR_BACKUP_KEEP", def: "14", check: whole(1, 365)}, {name: "AUTOAR_AUTO_RESTORE", def: "false", check: onOff("true", "false")},
	// Global wall-clock scan ceilings (Go duration strings, e.g. "72h").
	// Managed from Settings ▸ Timeouts; 0 in the UI resets to the 24h default.
	{name: "AUTOAR_SCAN_TIMEOUT", def: "24h", check: scanCeiling}, {name: "AUTOAR_PIPELINE_TIMEOUT", def: "24h", check: scanCeiling},
	// How many scans run at once — Settings ▸ Timeouts ▸ Parallel scans. A save
	// resizes the running slot pool at once (applyScanSlotSetting).
	{name: maxConcurrentScansEnv, def: strconv.Itoa(defaultMaxConcurrentScans), check: whole(minScanSlots, maxScanSlots)},

	// CVE runs (Settings ▸ Scans & timeouts). Each is read when it is used.
	{name: "CVE_RADAR", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "CVE_RADAR_INTERVAL_MINUTES", kind: settingOver, def: "5", check: whole(5, 7*24*60)},
	{name: "CVE_RADAR_EXTRA_KEYWORDS", kind: settingOver, check: radarWords},
	{name: "CVE_RADAR_CRITICAL_MIN", kind: settingOver, def: "9", check: cvssScore},
	{name: "CVE_RADAR_HIGH_MIN", kind: settingOver, def: "7", check: cvssScore},
	{name: "CVE_RADAR_AI_REVIEW", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "RACE_PASS", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "POCDAY", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "POCDAY_HOST_CAP", kind: settingOver, def: strconv.Itoa(pocdayDefaultHostCap), check: whole(1, 20000)},
	{name: "POCDAY_FETCH_HOSTS", kind: settingOver, check: hostList},
	{name: "NUCLEI_TEMPLATE_AUTORUN", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "NUCLEI_TEMPLATE_AUTORUN_MIN_SEVERITY", kind: settingOver, def: "medium", check: nucleiSeverity},
	{name: "NUCLEI_TEMPLATE_AUTORUN_DRAFTS", kind: settingOver, def: "off", check: onOff("on", "off")},
	{name: "POC_SCAN_BRIDGE", kind: settingOver, def: "on", check: onOff("on", "off")},
	// What a person has to approve. The switch for CVE scans is on the CVE Radar page.
	{name: cveScanApprovalKey, kind: settingOver, def: "on", check: onOff("on", "off"), noMCP: forAPerson},
	{name: "REVIEW_QUEUE", kind: settingOver, def: "on", check: onOff("on", "off"), noMCP: forAPerson},

	// The other watchers. The first ones are read at every round, the rest when AutoAR starts.
	{name: "PROGRAM_MONITOR", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "PROGRAM_MONITOR_PLATFORMS", kind: settingOver, check: watchPlatforms},
	{name: "PROGRAM_WATCH_INTERVAL", kind: settingOver, def: "5m", check: watchInterval},
	{name: "DISCLOSURE_WATCH", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "DISCLOSURE_WATCH_PROGRAMS", kind: settingOver, def: "private", check: oneOf("private", "reported", "all")},
	{name: "DISCLOSURE_WATCH_INTERVAL", kind: settingOver, def: "1h", check: watchInterval},
	{name: programTasksKey, kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "FINGERPRINT_BACKFILL", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "FINGERPRINT_THREADS", kind: settingOver, def: "50", check: whole(1, 200)},
	{name: "FINGERPRINT_RATE", kind: settingOver, def: "150", check: whole(1, 1000)},
	{name: "ASSET_ADDRESSES", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "API_DOCS_AUTOTEST", kind: settingOver, def: "on", check: onOff("on", "off")},
	{name: "H1_SCOPE_WATCH", kind: settingServer, def: "on", check: onOff("on", "off")},
	{name: "NUCLEI_TEMPLATE_WATCH", kind: settingServer, def: "on", check: onOff("on", "off")},
	{name: "NUCLEI_TEMPLATE_WATCH_INTERVAL_MINUTES", kind: settingServer, def: "30", check: whole(5, 7*24*60)},
	// These two hold their features off, whatever is saved for them below.
	{name: "SCOPE_AUTOPILOT", kind: settingServer, def: "on", check: onOff("on", "off")},
	{name: "RESCAN_DIGEST", kind: settingServer, def: "on", check: onOff("on", "off")},

	// Hunts (Settings ▸ AutoAi). The hosts and limits go to the hunt engine (hunt_engine_limits.go).
	{name: huntAllowHostsEnv, kind: settingOver, check: hostList, noMCP: "every AutoAi run can reach these hosts, so only a person changes them, in Settings, AutoAi"},
	{name: publicURLEnv, kind: settingOver, check: webOrigin, noMCP: "only a person changes it, in Settings, AutoAi"},
	{name: "ARTEX_TASK_BUDGET_TOKENS", kind: settingOver, def: "0", check: whole(0, 1e12)},
	{name: "ARTEX_TASK_BUDGET_TURNS", kind: settingOver, def: "0", check: whole(0, 1e9)},
	{name: "ARTEX_TASK_BUDGET_COST", kind: settingOver, def: "0", check: euros},
	{name: "ARTEX_INTENT_BUDGET_TOKENS", kind: settingOver, def: "0", check: whole(0, 1e12)},
	{name: "ARTEX_INTENT_BUDGET_TURNS", kind: settingOver, def: "0", check: whole(0, 1e9)},
	{name: "ARTEX_INTENT_BUDGET_COST", kind: settingOver, def: "0", check: euros},
	{name: "AUTOAR_HUNT_MAX_BROWSERS", kind: settingServer, def: "6"},
	{name: "AUTOAR_HUNT_MEMORY", kind: settingServer, def: "6g"},
	{name: huntAliasesKey, kind: settingTable, check: huntAliasList},

	// The menu (menu_picture.go).
	{name: menuPictureEnv, kind: settingOver, check: pictureLink, fetch: keepMenuPicture},

	// Kept under a lower-case name, unlike the others.
	{name: "timeout_zerodays", kind: settingTable, env: "AUTOAR_TIMEOUT_ZERODAYS", def: "600", check: whole(0, 1<<30)},
	{name: "timeout_nuclei", kind: settingTable, env: "AUTOAR_TIMEOUT_NUCLEI", def: "1200", check: whole(0, 1<<30)},
	{name: "timeout_backup", kind: settingTable, env: "AUTOAR_TIMEOUT_BACKUP", def: "600", check: whole(0, 1<<30)},
	{name: "timeout_misconfig", kind: settingTable, env: "AUTOAR_TIMEOUT_MISCONFIG", def: "1800", check: whole(0, 1<<30)},
	{name: "timeout_katana", kind: settingTable, env: "AUTOAR_TIMEOUT_KATANA", def: "600", check: whole(0, 1<<30)},
	{name: "timeout_xss", kind: settingTable, env: "AUTOAR_TIMEOUT_XSS", def: "1200", check: whole(0, 1<<30)},
	{name: "threads_nuclei", kind: settingTable, env: "AUTOAR_THREADS_NUCLEI", def: "150", check: whole(10, 250)},
	// Several fields as JSON; a change names only those that change.
	{name: rescanDigestConfigKey, kind: settingTable, def: configText(defaultRescanDigestConfig()), check: rescanDigestChange},
	{name: autopilotConfigKey, kind: settingTable, def: configText(defaultAutopilotConfig()), check: autopilotChange},

	{name: "sweep_incremental_import", kind: settingTable, def: "1", check: whole(0, 1)},
	{name: "API_DOCS_TRIGGER_REGEX", kind: settingTable, check: goRegex},
	{name: "API_DOCS_MAX_ENDPOINTS", kind: settingTable, def: "300", check: whole(1, 100000)},
	{name: "API_DOCS_BENIGN_HOSTS", kind: settingTable},
	{name: "H1_CRED_RATE_MAX", kind: settingTable, def: "10", check: whole(0, 1000)},
	{name: "H1_CRED_RATE_WINDOW_MIN", kind: settingTable, def: "30", check: whole(1, 24*60)},
	{name: suspectFPIDsKey, kind: settingTable, check: templateIDs},
	{name: suspectFPThresholdKey, kind: settingTable, def: strconv.Itoa(suspectFPDefault), check: whole(1, 1e9)},
	{name: suspectFPPctKey, kind: settingTable, def: "0", check: percent},
	{name: "CAPTCHA_SOLVER_BACKEND", kind: settingTable, check: oneOf("2captcha", "anticaptcha", "capsolver")},
	{name: "CAPTCHA_SOLVER_API_KEY", kind: settingTable, check: oneToken},
}, discordSettings(), subfinderSettings())

// discordSettings are those of Settings ▸ Notifications.
func discordSettings() []setting {
	out := []setting{
		{name: utils.DiscordBotEnv, check: discordBotToken, noMCP: "the bot is connected in Settings, Notifications, where Discord checks its token"},
		{name: utils.DiscordDefaultChannelEnv, check: discordChannel}, {name: utils.DiscordDefaultWebhookEnv, check: discordWebhook},
		{name: utils.DiscordMuteAllEnv, check: onOff("1", "0")},
	}
	for _, c := range utils.DiscordCategories {
		out = append(out, setting{name: c.ChannelEnv(), check: discordChannel},
			setting{name: c.WebhookEnv(), check: discordWebhook}, setting{name: c.MuteEnv(), check: onOff("1", "0")})
	}
	return out
}

func subfinderSettings() []setting {
	var out []setting
	for _, name := range subfinderProviderKeys {
		out = append(out, setting{name: name, check: keyList})
	}
	return out
}

var settingsByName = func() map[string]setting {
	m := make(map[string]setting, len(knownSettings))
	for _, s := range knownSettings {
		m[strings.ToLower(s.name)] = s
	}
	return m
}()

// secret reports whether the value never goes to an agent as it is. The names of the limits
// of a hunt only look like one.
func (s setting) secret() bool {
	return s.kind != settingOver && s.kind != settingServer && mcpSecretKeyShape(s.name)
}

// settingNamed finds a setting, written in any case.
func settingNamed(name string) (setting, bool) {
	s, ok := settingsByName[strings.ToLower(strings.TrimSpace(name))]
	return s, ok
}

// Where the value of a setting comes from.
const (
	fromSaved   = "saved"
	fromServer  = "server" // its environment, that is the file .env
	fromDefault = "default"
)

// inForce is the value AutoAR goes by now, and where it comes from. What nobody could have
// saved, such as a typing error in the server's file, does not count.
func (s setting) inForce() (value, from string) {
	usable := func(v string) (string, bool) {
		v = strings.TrimSpace(v)
		if v == "" || s.kind != settingOver && s.kind != settingServer {
			return v, v != ""
		}
		v, err := s.clean(v)
		return v, err == nil && v != ""
	}
	if s.kind != settingServer {
		saved, _ := db.GetSetting(s.name)
		if v, ok := usable(saved); ok {
			return v, fromSaved
		}
	}
	name := s.name
	if s.kind == settingTable {
		name = s.env
	}
	env := envTrim(name)
	if v, ok := usable(env); ok {
		return v, fromServer
	}
	if s.name == huntAllowHostsEnv && env != "" {
		return env, fromServer // the hunt engine takes the server's own list as it is
	}
	return s.def, fromDefault
}

// settingValue is the value in force of a setting of the list above.
func settingValue(name string) string {
	s, _ := settingNamed(name)
	v, _ := s.inForce()
	return v
}

// settingOn is settingValue for a switch.
func settingOn(name string) bool { return settingValue(name) == "on" }

func settingInt(name string) int {
	n, _ := strconv.Atoi(settingValue(name))
	return n
}

func settingFloat(name string) float64 {
	f, _ := strconv.ParseFloat(settingValue(name), 64)
	return f
}
