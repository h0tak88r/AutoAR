package api

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/envloader"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// persistedEnvKeys are the env-backed settings that must outlive a container
// restart. Dokploy (and Docker generally) recreates the container filesystem on
// every redeploy, so anything written only to .env / os.Setenv is lost. These
// keys are mirrored into the settings DB table on save and re-hydrated into the
// process env on boot (see HydrateEnvFromDB), which is why UI-entered API keys
// now survive redeployments the same way the scan-phase timeouts already do.
//
// Scan-phase timeouts are intentionally NOT here: they use "timeout_*" DB keys
// and are resolved directly from the DB via utils.GetTimeout.
var persistedEnvKeys = []string{
	"MONITOR_WEBHOOK_URL",
	"OPENROUTER_API_KEY", "OPENCODE_API_KEY", "GEMINI_API_KEY",
	"OPENROUTER_MODEL", "OPENCODE_MODEL",
	// AI provider selection + the official DeepSeek default (Settings ▸ AI
	// Providers). ZHIPU_API_KEY powers the Z.ai option.
	"AI_PROVIDER", "DEEPSEEK_API_KEY", "DEEPSEEK_MODEL",
	"ZHIPU_API_KEY", "ZAI_MODEL", "GEMINI_MODEL",
	// OpenCode Go and Command Code (free models), and the opt-in fallback
	// order tried when the active provider fails.
	"OPENCODE_GO_API_KEY", "OPENCODE_GO_MODEL", "COMMANDCODE_API_KEY", "COMMANDCODE_MODEL",
	"AI_FALLBACK",
	// Claude Code on the admin's own plan (token from `claude setup-token`):
	// serves only AI calls an admin starts — see brain.WithAdmin.
	"CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_MODEL",
	// Anthropic API on the admin's own Console key: serves only AI calls an
	// admin sends from the dashboard — see brain.WithAdminRequest.
	"ANTHROPIC_API_KEY", "ANTHROPIC_MODEL",
	// Models the hunt engine's agents run on (internal/huntllm).
	huntllm.PlannerModelEnv, huntllm.BrainstormModelEnv, huntllm.WorkerModelEnv, huntllm.PlanMaxCallsEnv,
	"BB_HUNTER_ID",
	"H1_USERNAME", "H1_TOKEN",
	"BUGCROWD_TOKEN", "INTIGRITI_TOKEN", "YWH_TOKEN",
	"HACKADVISOR_TOKEN", "HACKADVISOR_INCLUDE_NATIVE",
	// bugbounty.sa (Settings ▸ Platforms & Keys). The platform publishes no
	// API, so its programs are read from the operator's Notion database:
	// NOTION_TOKEN is the integration token, BBSA_NOTION_DATABASE_ID the
	// database holding the programs.
	"NOTION_TOKEN", "BBSA_NOTION_DATABASE_ID",
	// Binance read-only API keys — Settings ▸ Platforms & Keys → Money
	// Management. Used by the /api/money/sync-binance endpoint to pull
	// wallet balances.
	"BINANCE_API_KEY", "BINANCE_API_SECRET", "BINANCE_API_BASE",
	"BYBIT_API_KEY", "BYBIT_API_SECRET",
	"CHAOS_API_KEY",
	"SHODAN_API_KEY", "SHODAN_API_KEYS",
	// Docker Hub account for the docker exposure scan (Settings ▸ Platforms &
	// Keys). A read-only personal access token raises the registry pull limit
	// from the anonymous per-IP one to the account's.
	"DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN",
	// ProjectDiscovery Cloud key — powers the nuclei template watch (falls back
	// to CHAOS_API_KEY when unset).
	"PDCP_API_KEY",
	// Nuclei template blocklist (comma-separated IDs) for templates with
	// known-broken matchers — see nucleiTemplateBlocked.
	"NUCLEI_TEMPLATE_IGNORE",
	// Cloudflare R2 storage — managed from Settings ▸ System ▸ Cloudflare R2.
	"USE_R2_STORAGE", "R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_KEY",
	"R2_BUCKET_NAME", "R2_PUBLIC_URL",
	// Database backups (internal/dbbackup). R2_BACKUP_BUCKET_NAME must be a
	// PRIVATE bucket distinct from R2_BUCKET_NAME — backups hold every secret.
	"R2_BACKUP_BUCKET_NAME", "AUTOAR_BACKUP_ENABLED", "AUTOAR_BACKUP_INTERVAL_HOURS",
	"AUTOAR_BACKUP_KEEP", "AUTOAR_AUTO_RESTORE",
	// Global wall-clock scan ceilings (Go duration strings, e.g. "72h").
	// Managed from Settings ▸ Timeouts; 0 in the UI resets to the 24h default.
	"AUTOAR_SCAN_TIMEOUT", "AUTOAR_PIPELINE_TIMEOUT",
	// How many scans run at once — Settings ▸ Timeouts ▸ Parallel scans. A save
	// resizes the running slot pool at once (applyScanSlotSetting).
	"AUTOAR_MAX_CONCURRENT_SCANS",
	// Purpose-routed Discord webhooks — Settings ▸ Notifications. Each falls
	// back to MONITOR_WEBHOOK_URL when unset.
	"WEBHOOK_SCANS", "WEBHOOK_NEW_SCOPES", "WEBHOOK_MONITORING", "WEBHOOK_FINDINGS", "WEBHOOK_CREDENTIALS",
	// Per-channel mute flags — Settings ▸ Notifications. "1" silences that
	// purpose entirely (no send, and no fallback to MONITOR_WEBHOOK_URL).
	"WEBHOOK_SCANS_MUTED", "WEBHOOK_NEW_SCOPES_MUTED", "WEBHOOK_MONITORING_MUTED", "WEBHOOK_FINDINGS_MUTED", "WEBHOOK_CREDENTIALS_MUTED",
	// Global mute-all — "1" silences every purpose at once (per-channel mutes
	// are kept and resume when this is off).
	"WEBHOOK_MUTE_ALL",
}

// subfinderProviderKeys are the subfinder passive-source API keys manageable from
// Settings. They are appended to persistedEnvKeys so a UI-entered value is saved
// to the DB and re-hydrated into the process env on boot (DB wins over container
// env — see HydrateEnvFromDB). The subfinder config generator already reads these
// via os.Getenv, so "subfinder reads the DB value, falling back to the container
// env when absent" holds without touching the subfinder package. Names must match
// the providerMap in internal/scanner/subdomains (the subfinder env contract).
var subfinderProviderKeys = []string{
	"GITHUB_TOKEN",
	"SECURITYTRAILS_API_KEY",
	"VIRUSTOTAL_API_KEY",
	"BEVIGIL_API_KEY",
	"URLSCAN_API_KEY",
	"CERTSPOTTER_API_KEY",
	"FOFA_EMAIL", "FOFA_KEY",
	"FULLHUNT_API_KEY",
	"INTELX_API_KEY", "INTELX_HOST",
	"QUAKE_API_KEY",
	"THREATBOOK_API_KEY",
	"WHOISXMLAPI_API_KEY",
	"ZOOMEYEAPI_API_KEY",
}

// Dropped deliberately, not forgotten:
//
//   - QUAKE_USERNAME/QUAKE_PASSWORD — the pinned subfinder's quake source
//     authenticates with a single X-QuakeToken, so a username/password pair could
//     never work. Use QUAKE_API_KEY.
//   - ZOOMEYE_USERNAME/ZOOMEYE_PASSWORD and WORDPRESS_API_KEY — no "zoomeye" or
//     "wordpress" source exists in subfinder v2.6.7 at all. zoomeyeapi is the
//     live ZoomEye source and is still here.
//   - PASSIVETOTAL_USERNAME/PASSIVETOTAL_API_KEY — RiskIQ PassiveTotal is retired.
//     Its Community tier was folded into Microsoft Defender Threat Intelligence,
//     which no longer issues the credentials this source needs, and newer
//     subfinder has removed the source outright.
//   - BINARYEDGE_API_KEY — subfinder dropped the binaryedge source; v2.17.0 has
//     no such provider, so the key named a config section nothing reads.
//   - CENSYS_API_ID/CENSYS_API_SECRET — Censys issues only Personal Access Tokens
//     now, so the ID/secret pair the pinned source signs with (HTTP Basic against
//     the legacy search.censys.io) can no longer be created. A PAT cannot be
//     substituted: wrong scheme, wrong host. Bumping subfinder would bring back a
//     censys source that takes a PAT, and that is when to re-add a Censys field.
//
// Rows left in the settings table under any of these names are inert.

// subfinderProviderKeySet gates which keys the settings save endpoint accepts, so
// an arbitrary key from a request body can never be written to the env/DB.
var subfinderProviderKeySet = func() map[string]bool {
	m := make(map[string]bool, len(subfinderProviderKeys))
	for _, k := range subfinderProviderKeys {
		m[k] = true
	}
	return m
}()

func init() {
	// Fold the subfinder keys into the persisted allowlist so saveEnvSetting mirrors
	// them to the DB and HydrateEnvFromDB restores them after a redeploy.
	persistedEnvKeys = append(persistedEnvKeys, subfinderProviderKeys...)
	for _, k := range subfinderProviderKeys {
		persistedEnvSet[k] = true
	}
}

var persistedEnvSet = func() map[string]bool {
	m := make(map[string]bool, len(persistedEnvKeys))
	for _, k := range persistedEnvKeys {
		m[k] = true
	}
	return m
}()

// saveEnvSetting persists an env-backed setting to BOTH the live process
// (.env file + os.Setenv, via envloader) for immediate effect AND the settings
// DB table for durability across redeployments. Use this in place of a bare
// envloader.UpdateEnv for any value that must survive a container restart.
func saveEnvSetting(key, value string) {
	// Values are written to .env as KEY="value" lines; a CR/LF/NUL would let a
	// settings field smuggle extra lines (e.g. AUTOAR_API_AUTH_DISABLED=true)
	// into .env that take effect on the next restart. No setting is multi-line.
	if strings.ContainsAny(value, "\r\n\x00") {
		log.Printf("[settings] rejected %s: value contains a line break or NUL", key)
		return
	}
	_ = envloader.UpdateEnv(key, value) // immediate: .env + os.Setenv
	if key == maxConcurrentScansEnv {
		applyScanSlotSetting(value) // takes effect without a restart
	}
	if persistedEnvSet[key] {
		if err := db.SetSetting(key, value); err != nil {
			log.Printf("[settings] failed to persist %s to DB: %v", key, err)
		}
	}
}

// SeedDBFromEnv makes the container env vars optional. For each persisted setting
// that is present in the container env but has NEVER been written to the DB, it
// copies the env value into the DB once. After this runs, the DB is the durable
// source of truth (HydrateEnvFromDB then loads it back), so the value can be
// removed from the deployment's env (e.g. Dokploy) without losing it on the next
// redeploy — the same "env is only a seed" model the accounts manager already
// uses. This is what lets MONITOR_WEBHOOK_URL and the provider keys move out of
// the required-env set.
//
// Idempotent and non-destructive: a key already in the DB — INCLUDING one
// deliberately cleared to empty in the UI — is never overwritten from the env, so
// re-seeding can't resurrect a value the user removed. Call it at boot BEFORE
// HydrateEnvFromDB.
func SeedDBFromEnv() {
	all, err := db.GetAllSettings()
	if err != nil {
		log.Printf("[settings] seed DB from env failed: %v", err)
		return
	}
	n := 0
	for _, k := range persistedEnvKeys {
		if _, ok := all[k]; ok {
			continue // DB is already authoritative for this key (empty counts)
		}
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if err := db.SetSetting(k, v); err != nil {
				log.Printf("[settings] seed %s from env failed: %v", k, err)
				continue
			}
			n++
		}
	}
	if n > 0 {
		log.Printf("[settings] seeded %d setting(s) from env into DB — those env vars are now optional", n)
	}
}

// HydrateEnvFromDB copies persisted settings from the DB into the process env at
// boot so UI-saved API keys / webhooks survive a redeploy. A key present in the
// DB (even with an empty value, e.g. a cleared model override) wins over the
// container env; keys absent from the DB keep whatever the container env set.
func HydrateEnvFromDB() {
	all, err := db.GetAllSettings()
	if err != nil {
		log.Printf("[settings] hydrate from DB failed: %v", err)
		return
	}
	n := 0
	var overridden []string
	for _, k := range persistedEnvKeys {
		if v, ok := all[k]; ok {
			// A different, non-empty container value is silently shadowed by
			// the DB — warn by KEY name only (never values).
			if ev := strings.TrimSpace(os.Getenv(k)); ev != "" && ev != strings.TrimSpace(v) {
				overridden = append(overridden, k)
			}
			_ = os.Setenv(k, v)
			n++
		}
	}
	if n > 0 {
		log.Printf("[settings] hydrated %d persisted setting(s) from DB", n)
	}
	if len(overridden) > 0 {
		sort.Strings(overridden)
		log.Printf("[settings] WARNING: container env differs from the value saved in Settings for %s — the saved (DB) value wins; "+
			"change it in Settings or remove the env var to silence this", strings.Join(overridden, ", "))
	}
}

// credentialTokenPrefixes are the distinctive leading markers of token formats
// the settings page accepts. One credential field must hold at most ONE token:
// the UI pre-fills the current value, so pasting a new token at the end of the
// field glues old+new into a single string that no separator can split — it
// then 401s forever while looking configured (seen live with GITHUB_TOKEN).
var credentialTokenPrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", // GitHub
	"sk-", // OpenAI-style / OpenRouter / DeepSeek
}

// countTokenPrefixes reports how many token-start markers appear in a value.
// >1 in one field is always a paste accident, never a valid credential.
func countTokenPrefixes(v string) int {
	n := 0
	for _, p := range credentialTokenPrefixes {
		n += strings.Count(v, p)
	}
	return n
}

// validateWebhookURL accepts only a public https URL for a notification
// webhook. The server POSTs to it, so an http:// or internal/loopback/metadata
// target would let a settings write probe the deployment's private network.
func validateWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("webhook URL must use https")
	}
	if err := utils.ValidatePublicHTTPURL(raw); err != nil {
		return fmt.Errorf("webhook URL must point to a public host: %v", err)
	}
	return nil
}
