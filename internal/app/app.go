package app

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/api"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/envloader"
	"github.com/h0tak88r/AutoAR/internal/scanner/huntermonitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/jsmonitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/monitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomainmonitor"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// StartAPI starts the REST API server
func StartAPI() error {
	fmt.Println("Starting AutoAR API Server...")

	// Before .env is loaded: Go reads GOMEMLIMIT only from the real environment.
	api.LimitMemory()

	// Load .env file if it exists
	if err := envloader.LoadEnv(); err != nil {
		log.Printf("[WARN] Failed to load .env file: %v", err)
	} else {
		fmt.Println("[ + ]Loaded environment variables from .env file")
	}

	// Re-read API host and port after loading .env
	apiHostEnv := utils.GetEnv("API_HOST", "0.0.0.0")
	apiPortEnv := utils.GetEnv("API_PORT", "8000")

	// Initialize Logger
	logConfig := utils.LogConfigFromEnv("api.log")
	if os.Getenv("LOG_JSON") == "" {
		logConfig.JSONFormat = true
	}
	if err := utils.InitLogger(logConfig); err != nil {
		log.Printf("[WARN] Failed to initialize API logger: %v", err)
	} else {
		log.Printf("[INFO] API Logger initialized")
	}

	if err := db.CheckType(); err != nil { // .env can have set it
		return err
	}

	// Initialize database if configured. DATABASE_URL is an accepted alias for
	// DB_HOST (see postgres.go), so it must enable the same boot steps.
	dbConfigured := os.Getenv("DB_HOST") != "" || os.Getenv("DATABASE_URL") != ""
	if dbConfigured {
		// Settings, users and interrupted scans are read once, right below.
		if err := db.Wait(90 * time.Second); err != nil {
			log.Printf("[WARN] Failed to initialize database: %v", err)
		} else {
			if err := db.EnsureSchema(); err != nil {
				log.Printf("[WARN] Failed to initialize database schema: %v", err)
			}
		}
	}
	// Wire DB-backed timeout resolution so scan phase timeouts configured in the
	// dashboard Settings page persist across redeployments.
	utils.InitTimeoutDB(db.GetSetting)

	// Hydrate UI-saved API keys / webhooks from the DB into the process env so they
	// survive Dokploy redeployments (which reset the container .env). DB values win
	// over the container env for these keys; keys never saved via the UI are left
	// as the container env provides them.
	if dbConfigured {
		// Copy any persisted setting (webhook, provider keys, ...) that lives only in
		// the container env into the DB once, so it survives a redeploy and the env
		// var can be dropped from the deployment. Runs BEFORE HydrateEnvFromDB so the
		// just-seeded values are loaded back into the process env in the same boot.
		api.SeedDBFromEnv()
		api.HydrateEnvFromDB()
		// Import the legacy single-account env credentials into the DB accounts
		// table (one-shot) so the Settings accounts manager is the single source of
		// truth. Runs after HydrateEnvFromDB so UI-saved values are picked up too.
		accounts.MigrateEnvAccounts()
	}

	// Seed the initial admin from DASHBOARD_USER/DASHBOARD_PASSWORD when the users
	// table is empty, so existing single-login deployments migrate to multi-user
	// auth with the same credentials (now as an admin) and enforcement stays on.
	// Runs on EVERY boot, whichever env configured the DB: it also latches "users
	// exist" for the hot auth path, and if the users table can't be read auth
	// fails CLOSED (re-checked lazily) instead of silently turning off.
	if err := db.EnsureSchema(); err != nil {
		log.Printf("[WARN] Database schema before user seed: %v", err)
	}
	// Opt-in disaster recovery: on a FRESH instance (no scans, no findings) with
	// AUTOAR_AUTO_RESTORE=true and a private backup bucket configured, restore the
	// newest backup before anything seeds or serves. After a restore the process
	// exits so the supervisor restarts it on the restored database. Without the
	// opt-in nothing happens here; the dashboard offers the restore instead.
	if dbConfigured {
		api.AutoRestoreOnBoot()
	}
	api.SeedInitialAdmin()

	// Load the bundled keyhack validation catalog. Upserted on keyname every
	// boot, so a release ships catalog edits while operator-added templates
	// under other names are untouched.
	api.SeedKeyhackTemplates()

	// Fail closed: refuse to expose an unauthenticated dashboard on a public
	// (non-loopback) interface. Checked only now, after the DB was read, so users
	// created in Settings count even once the env pair has been removed.
	if err := api.CheckAuthBindSafety(apiHostEnv); err != nil {
		fmt.Printf("\n[FATAL] %v\n\n", err)
		return err
	}

	// The other servers that run scans, before the interrupted scans go on there.
	if dbConfigured {
		api.StartScanNodes()
	}

	// Ensure scans don't remain "running" across restarts (single-instance mode),
	// then continue the ones that can pick up where they stopped (phase- and
	// batch-checkpointed scans; see api.ResumeInterruptedScans).
	api.ResumeInterruptedScans(reconcileStaleScansOnStartup())

	// Startup reconcile only catches rows orphaned by a restart. This closes rows
	// that lose their worker while the process keeps running — otherwise they stay
	// "running" until the next restart, inflating the active count and making
	// "wait until all scans finish" never return.
	api.StartOrphanedScanReaper()

	// Monitor daemons are in-memory goroutines that don't survive a process restart,
	// but the DB keeps is_running=true — so the dashboard would show monitors "running"
	// while nothing actually polls. Resume the daemons for any still-running targets so
	// the persisted state is truthful and monitoring continues after a Docker restart.
	resumeMonitorsOnStartup()

	// Port monitor scheduler: scans due port-monitor targets one at a time
	// (targets and schedule live in the DB).
	api.StartPortMonitor()

	// Keys that older versions stored whole.
	api.MaskStoredKeysOnce()

	// Finished scans go into Findings.
	api.StartFindingsImport()

	// One-shot total reset of the program-scope monitor state. A prior build mis-parsed
	// Intigriti program handles as the literal "/detail" segment, collapsing every IT
	// program into a single bucket and flooding Discord with false "new asset" alerts.
	// This wipes all baselines AND the historical false alerts from monitor_changes.
	// Gated by a settings marker so it runs exactly once across deployments.
	resetProgramMonitorOnce()

	// Bug-bounty scope-change watch: passive — piggybacks on the programs warmer's
	// existing latest_target_updated_at field instead of polling each program's scope.
	// Alerts are posted from refreshProgramsCache directly. No goroutine to start here;
	// see internal/api/program_watch.go.

	// Pre-warm and keep the Programs catalogue cache fresh in the background so the
	// Programs page loads instantly instead of fetching ~1000 upstream calls per visit.
	// Embedded hunt engine: keeps its models and tools configured and copies its
	// findings into AutoAR. Does nothing while no engine is configured.
	if dbConfigured {
		api.StartHuntEngineBridge()
		api.StartQuickHunts() // hunts on addresses that are new

		// The Assets page: routes and scripts from what the scans, the hunts and
		// the proxy found, and the programs of the root domains.
		api.StartAssetFill()
		api.StartStoringScanFiles()

		// The addresses of the live hosts, from DNS (disable: ASSET_ADDRESSES=off).
		api.StartAssetAddresses()

		api.StartFindingWriteups() // the reports of findings
	}
	if os.Getenv("DB_HOST") != "" {
		// Scheduled database backups to the private R2 bucket (no-op until
		// R2_BACKUP_BUCKET_NAME is set; see internal/dbbackup).
		api.StartBackupScheduler()

		// Daily money sync: refreshes the Binance / HackerOne / Bybit balances on
		// the Money page once they are more than 24h stale. Sources without
		// credentials are skipped; needs the settings DB for the stored accounts.
		api.StartMoneySyncScheduler()

		// Platform submissions: the operator's own HackerOne, Bugcrowd and
		// YesWeHack reports, refreshed every 15 minutes for the Findings tab.
		api.StartSubmissionsSync()

		// Program announcements from the bug bounty platforms.
		api.StartAnnouncementsSync()

		// Reports that the operator's HackerOne programs disclosed (disable:
		// DISCLOSURE_WATCH=off).
		api.StartDisclosureWatch()

		// Self health monitor: DB reachability, disk and memory, alerting
		// Discord at most once an hour when a threshold is crossed.
		api.StartHealthMonitor()

		api.StartProgramsWarmer()

		// Payout / response-time / volume metrics for HackerOne programs
		// (public GraphQL, paced; PROGRAM_METRICS=off disables).
		api.StartProgramMetricsCollector()

		// Periodic catalog sync: every program's scope, read source by source.
		// Each runs as a DISPOSABLE CHILD PROCESS with a time limit of its own
		// (bbcatalog.RunSyncChild, one at a time with the on-demand SyncAsync):
		// one that hangs, dies or is killed costs neither the server nor the
		// other sources anything, and its log lines are in the server's log.
		// HackerOne is the scope sweep's below, unless that is off.
		go func() {
			defer utils.RecoverPanic("catalog-sync:loop")
			time.Sleep(5 * time.Minute) // let boot settle
			utils.GuardedRun("catalog-sync:tick", func() { bbcatalog.RunSyncChild() })
			ticker := time.NewTicker(2 * time.Hour)
			defer ticker.Stop()
			for range ticker.C {
				utils.GuardedRun("catalog-sync:tick", func() { bbcatalog.RunSyncChild() })
			}
		}()

		// Fast program-watch loop: cheap list fetch every PROGRAM_WATCH_INTERVAL
		// (default 5m) so scope-update alerts land minutes after a platform change
		// instead of waiting for the ~20-minute full cache refresh (2h cycle).
		api.StartProgramWatchFastLoop()

		// H1 scope sweep: reads and stores every H1 program's scope continuously
		// at the structured_scopes rate limit (H1_SCOPE_RPM, default 40/min of
		// H1's 50), so scope updates alert within one ~25-minute sweep, not
		// after the 2h warm (disable: H1_SCOPE_WATCH=off).
		api.StartH1ScopeSweep()

		// Nuclei-templates watch: polls projectdiscovery/nuclei-templates for newly
		// added templates, announces them on Discord, and
		// auto-runs them against all live hosts (disable: NUCLEI_TEMPLATE_WATCH=off).
		// Needs the DB for its commit-SHA watermark.
		api.StartNucleiTemplateWatch()

		// CVE radar: polls NVD + GitHub advisories for freshly PUBLISHED CVEs
		// (PoC or not) and alerts on Discord for manual
		// applicability checks — CVSS >= 9.0 any product, >= 7.0 on watched
		// products (disable: CVE_RADAR=off).
		api.StartBountyDigest()

		api.CVERadarBackfill() // fills an empty cves table; keeps deleted CVEs out
		api.StartCVERadar()
		api.StartPoCCheck()

		// PoC→Scan bridge: radar PoC-confirmed CVEs automatically drive a
		// corpus sweep once a nuclei template exists on PDCP — including
		// unmerged-PR templates the watcher would never auto-run, since the
		// radar confirmation independently corroborates the bug (disable:
		// POC_SCAN_BRIDGE=off).
		api.StartPocScanBridge()

		// Fingerprint backfill: one probe per live host (tech, title, server)
		// so a targeted nuclei run can pick the hosts of one product
		// (disable: FINGERPRINT_BACKFILL=off).
		api.StartFingerprintBackfill()

		// Findings without a program get one from the catalog (host, then
		// its root domain), after boot and daily.
		api.StartFindingProgramBackfill()

		// Daily sweep that (re)claims test credentials for opted-in programs,
		// per account. No-ops cheaply until a program is opted in.
		api.StartCredentialDaemon()

		// Keeps pasted HackerOne web sessions warm (sliding expiry) and raises a
		// notification the moment one actually dies. H1 sessions can't be minted
		// from stored credentials — hackerone.com's login is behind a Cloudflare
		// challenge — so the next best thing is making the pasted one last.
		api.StartH1SessionKeepalive()

		// Bugcrowd accounts with email + password + 2FA secret sign in again
		// when their session expires (after boot, then every 6h).
		api.StartBugcrowdSessionKeeper()

		// "Remind me later" on findings: post due reminders to Discord daily.
		api.StartFindingReminders()

		// Scope autopilot: new in-scope assets (H1/BC/YWH) get AI-planned
		// scans and an AI review of their results on Discord.
		api.StartScopeAutopilot()

		// Recording proxy: when AUTOAR_RECORDING_PROXY_ADDR is set, route the
		// operator's own in-scope testing traffic through it and record each
		// exchange to the captured_traffic store. Off by default.
		api.StartRecordingProxy()

		// Continuous re-scan + periodic digest (Monitor extension): re-run a
		// subdomain monitor target's scan on an interval and/or when a new asset
		// is detected, and post a periodic change digest to Discord. Both OFF by
		// default (Settings / RESCAN_DIGEST=off kill switch).
		api.StartRescanDigest()

		// Scans that people and agents scheduled on the Scans page.
		api.StartScanSchedules()
	}

	// Ensure database is closed on exit
	defer func() {
		if os.Getenv("DB_HOST") != "" {
			db.Close()
		}
	}()

	router := api.SetupAPI()
	addr := fmt.Sprintf("%s:%s", apiHostEnv, apiPortEnv)
	fmt.Printf("AutoAR API Server starting on %s\n", addr)

	sc := make(chan os.Signal, 1)
	signal.Notify(sc, syscall.SIGINT, syscall.SIGTERM, os.Interrupt)
	errCh := make(chan error, 1)

	go func() {
		if err := http.ListenAndServe(addr, router); err != nil {
			errCh <- fmt.Errorf("api server failed: %w", err)
		}
	}()

	select {
	case sig := <-sc:
		fmt.Printf("\nShutting down API server after signal: %s...\n", sig)
		api.ForgiveSweepTries()
		return nil
	case err := <-errCh:
		return err
	}
}

// reconcileStaleScansOnStartup marks DB scans that were still "running" as failed. In-memory
// workers are gone after restart; leaving them active confuses the dashboard. It returns
// those rows (with the status they had) so the resumable ones can be continued.
func reconcileStaleScansOnStartup() []*db.ScanRecord {
	if err := db.Init(); err != nil {
		return nil
	}
	if err := db.EnsureSchema(); err != nil {
		log.Printf("[WARN] EnsureSchema during stale scan reconcile: %v", err)
	}
	interrupted, _ := db.ListActiveScans()
	n, err := db.FailStaleActiveScans()
	if err != nil {
		log.Printf("[WARN] Stale scan reconcile: %v", err)
		return nil
	}
	if n > 0 {
		log.Printf("[INFO] Marked %d interrupted scan(s) as failed (API restart — no running worker).", n)
	}
	return interrupted
}

// resetProgramMonitorOnce performs a one-time total reset of the program-scope
// monitor: wipes every program_assets baseline AND every historical "new_program_asset"
// row from monitor_changes (the false Discord-flood records). A settings marker
// prevents it from re-running on subsequent boots — otherwise every container restart
// would re-wipe the baseline and the monitor could never establish stable state.
// Bump the marker key (programMonitorResetKey) to trigger a fresh reset in the future.
func resetProgramMonitorOnce() {
	const programMonitorResetKey = "program_monitor_reset_v2"
	if err := db.Init(); err != nil {
		return
	}
	if v, _ := db.GetSetting(programMonitorResetKey); v == "done" {
		return // already reset on a previous boot
	}
	assetsCleared, err := db.TruncateProgramScopeAssets()
	if err != nil {
		log.Printf("[WARN] Program monitor reset: failed to truncate program_assets: %v", err)
		return
	}
	alertsCleared, err := db.DeleteMonitorChangesByType("new_program_asset")
	if err != nil {
		log.Printf("[WARN] Program monitor reset: failed to clear new_program_asset history: %v", err)
		// Continue: even if alert wipe failed, the baseline wipe matters more.
	}
	if err := db.SetSetting(programMonitorResetKey, "done"); err != nil {
		log.Printf("[WARN] Program monitor reset: failed to record marker (will retry next boot): %v", err)
	}
	log.Printf("[INFO] Program monitor reset: wiped %d baseline asset row(s) and %d false alert(s). Next sweep baselines silently.",
		assetsCleared, alertsCleared)
}

// resumeMonitorsOnStartup restarts the monitor daemon goroutines (which don't survive
// a process restart) when the DB still has monitor targets marked is_running, so polling
// actually resumes instead of the dashboard merely showing a stale "running" flag.
func resumeMonitorsOnStartup() {
	if err := db.Init(); err != nil {
		return
	}
	_ = db.EnsureSchema()

	// Subdomain monitors.
	if targets, err := db.ListSubdomainMonitorTargets(); err == nil {
		running := 0
		for _, t := range targets {
			if t.IsRunning {
				running++
			}
		}
		if running > 0 {
			if err := subdomainmonitor.StartDaemon(); err != nil {
				log.Printf("[WARN] Could not resume subdomain monitor daemon: %v", err)
			} else {
				log.Printf("[INFO] Resumed subdomain monitor daemon for %d running target(s) after restart.", running)
			}
		}
	}

	// URL monitors.
	if targets, err := db.ListMonitorTargets(); err == nil {
		running := 0
		for _, t := range targets {
			if t.IsRunning {
				running++
			}
		}
		if running > 0 {
			monitor.StartURLMonitorDaemon()
			log.Printf("[INFO] Resumed URL monitor daemon for %d running target(s) after restart.", running)
		}
	}

	// JS file monitors.
	if targets, err := db.ListJSMonitorTargets(); err == nil {
		running := 0
		for _, t := range targets {
			if t.IsRunning {
				running++
			}
		}
		if running > 0 {
			jsmonitor.StartDaemon()
			log.Printf("[INFO] Resumed JS monitor daemon for %d running target(s) after restart.", running)
		}
	}

	// Hunter monitors.
	if targets, err := db.ListHunterMonitorTargets(); err == nil {
		running := 0
		for _, t := range targets {
			if t.IsRunning {
				running++
			}
		}
		if running > 0 {
			if err := huntermonitor.StartDaemon(); err != nil {
				log.Printf("[WARN] Could not resume hunter monitor daemon: %v", err)
			} else {
				log.Printf("[INFO] Resumed hunter monitor daemon for %d running target(s) after restart.", running)
			}
		}
	}
}
