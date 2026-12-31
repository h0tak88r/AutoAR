package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/archivestore"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/cvss"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/server/typedkey"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"golang.org/x/net/publicsuffix"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	autoar *autoarMode   // nil unless AutoAR runs this server (autoar_identity.go)
	linked linkedSignIns // what linked browsers gave to agents (autoar_linked.go)
	costs  huntCosts     // of the model calls (autoar_cost.go)
	// toldAnswers has the answers of the operator that each work was reminded of (autoar_reopen.go).
	toldAnswers sync.Map

	dreamer       *dreamerService
	dnslogService dnslogService
	dnslogWG      sync.WaitGroup
	dnslogCfgFn   func() (dnslogConfigValue, error) // optional test seam; nil reads DB setting
	m             *Manager
	engine        *Engine
	ctx           context.Context

	identities requestIdentities // what the requests of each hunt carry (request_identity.go)

	pendingResume sync.Map       // ids of tasks waiting for their start after a restart (autoar_resume.go)
	resumeWG      sync.WaitGroup // the goroutine that starts them
	reportsMu     sync.Mutex     // one search for findings without a report (autoar_reports.go)
	decoys        sync.Map       // *decoyWatch of each task (autoar_decoys.go)

	proxyChecks sync.Map // ids of the proxy pool entries being checked

	skillDir string // root directory for skill subdirectories
	jwtKey   []byte // HS256 signing key loaded from / generated into keyDir/jwt.key

	shippedSkills string   // the skills in the image, skillDir has a copy
	typed         struct { // the keys admins typed into tools, skills and prompts (autoar_typed_keys.go)
		sync.Mutex
		known   bool // no text changed since mask was made
		mask    *keyMask
		own     typedkey.Own
		texts   map[[sha256.Size]byte][]typedkey.Key // what each text has, so that only a new one is looked through
		storing atomic.Int32                         // texts that are being stored now
	}

	scrubSecrets bool // drop ARTEX_PG_DSN and the API keys from the environment once read (binary only)

	neverOnce sync.Once
	never     []netip.Prefix // see neverAddrs

	scopeGuard        *scopeguard.Guard // keeps agent processes in scope; nil when it is off or not up
	scopeGuardProblem string            // why no hunt may start: the guard is on and not up
	execPriv          ExecPrivilege     // identity agent processes run under; zero keeps the server's own
	isolation         IsolationStatus
	sandboxMode       string
	sandboxClient     SandboxClient // result of the startup isolation self-test (isolation.go); zero when not run

	chatBridges *chatBridgeRunner // inbound chat bridges (issue #5); nil without PostgreSQL

	// browser is the shared Chromium the operator can watch and take over
	// (sharedbrowser.go); nil when turned off (-shared-browser=false).
	browser                  *sharedBrowser
	sharedBrowserOn          bool
	sharedBrowserHeaded      bool
	sharedBrowserLockTimeout time.Duration

	setupMu    sync.Mutex
	setupToken string // one-time token POST /api/auth/init requires; empty when none is active
	// pwdVersion is auth.password_version, a counter. Zero means no password
	// change is stored yet, and any valid token is accepted. pwdState is
	// pwdUnreadable when that counter could not be read; every session is
	// rejected until login reads it again.
	pwdVersion atomic.Int64
	pwdState   atomic.Int32
	// authHashKey and authVersionKey override the settings keys. Empty uses
	// the production keys. Tests set unique keys so a shared database is left alone.
	authHashKey    string
	authVersionKey string
	// sessions backs session tokens; nil uses m.pg (sessionStore). sessCache
	// limits session row reads and last_seen_at writes.
	sessions  sessionStore
	sessCache sessionCache

	// Test-only seams for the model URL guard (pgListModels, testLLM). All remain zero/nil in
	// production (strict public-only default; only exact host:port entries in
	// ARTEX_LLM_PRIVATE_ENDPOINTS may resolve to private addresses).
	allowLoopbackModels bool
	modelLookupIP       func(ctx context.Context, host string) ([]netip.Addr, error)
	modelDialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	modelRootCAs        *x509.CertPool

	// targetHealthProbe is the active TCP/HEAD liveness probe run before an
	// unreachable escalation pauses a task; nil uses the task egress dialer.
	targetHealthProbe func(context.Context, string, string, string) bool
	// targetBanCheck sends the request that ends or renews a ban; nil uses the
	// same dialer.
	targetBanCheck func(context.Context, traffic.TargetHealthEvent) traffic.BanCheck

	loginLimit     *loginLimiter  // per-IP attempt limit on POST /api/auth/login
	pwdLimit       *loginLimiter  // attempt limit on POST /api/auth/change-password (IP + session token)
	trustedProxies []netip.Prefix // ARTEX_TRUSTED_PROXIES; see clientIP
	frameAncestors string         // ARTEX_FRAME_ANCESTORS; empty keeps 'self' / SAMEORIGIN

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu            sync.Mutex
	restoringTasks    atomic.Bool // prevent startup ticks from passing unconfirmed stops
	sandboxStopCursor int         // under concMu, rotate retries past an unavailable worker
	// mirroredStopCleanupWaitCheckpoint is a test checkpoint (nil in
	// production) fired just before cleanupMirroredStop waits on concMu,
	// so the lock-wait cancellation test can cancel at the exact point
	// instead of sleeping.
	mirroredStopCleanupWaitCheckpoint func()
	// occupiesSlotCheckpoint is a test checkpoint (nil in production)
	// fired inside occupiesConcurrencySlot after the lifecycle, barrier
	// and readiness inputs are snapshot and before the final
	// pending-cleanup marker load, so the reader-versus-mirror
	// interleaving test can publish a mirrored stop at that exact point.
	occupiesSlotCheckpoint func(t *Task)

	uploadMgrOnce     sync.Once
	uploadMgrInst     *chunkUploadManager
	uploadMgrOverride *chunkUploadManager

	readyPG readyCache

	llmReloadMu sync.Mutex // serializes configuration reads through global publication

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	// llmHealthProfileID is the llm_profiles row llmProv was built from, or 0
	// when it came from environment settings. Task selections use it to key
	// breaker health for the global fallback path.
	llmHealthProfileID int64
	llmOn              bool
	llmProf            string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc
	// chatTurn identifies the registered turn per task (monotonic ids from
	// chatTurnSeq, under chatMu). A mirrored persisted pause captures the
	// turn it covers at mirror time and its delayed cleanup cancels only
	// that turn, never one accepted after a Resume.
	chatTurn    map[string]uint64
	chatTurnSeq uint64
	// Includes retest sandbox cleanup before shutdown.
	conversationWG sync.WaitGroup
	// pausedSandboxSeen records when the sandbox reaper first observed a paused
	// task's sandbox as idle (taskID -> sandboxIdleWindow), so it can be released after a
	// grace period while keeping recently paused tasks warm.
	pausedSandboxSeen   sync.Map
	startupSandboxSweep sync.Once
	pendingReaps        sync.Map // task ID -> cleanup token in scheduler_state
	reapRestoreMu       sync.Mutex
	reapsRestored       atomic.Bool
	// startupWG tracks the bounded background retry of a startup activity replay
	// that timed out, so shutdown waits for it.
	startupWG sync.WaitGroup

	// reportStats are the report's reads outside the exploration graph; nil uses
	// the manager's asset store. Tests swap it to fail one read.
	reportStats reportStats

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's policy: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read policy so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// Both caches share provCacheMu and provCacheGen so a profile edit
	// invalidates the provider and its chat instance together.
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Reload publishes this cache together with the active pool.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64
	llmLimits     llmpool.ProfileLimits // shared by old and new clients across profile reloads

	// promptBudget is the warn-once record for llmrec prompt-budget warnings.
	// It lives on the Server, outside the provider caches, so rebuilding a
	// provider after a profile edit does not make a session warn again.
	promptBudgetMu sync.Mutex
	promptBudget   *llmrec.PromptBudgetDedup

	// llmHealth is the process-wide circuit-breaker state for LLM failover (failover pool).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	// llmHealthSync flushes that state when ctx is cancelled, before the database closes.
	llmHealth     *llmpool.Registry
	llmHealthSync *healthSync

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake      chan struct{}
	archiveWG        sync.WaitGroup
	archiveStore     *archivestore.Store
	archiveStoreErr  error
	archiveMutations archiveMutations // nil uses the manager DB
	side             *sideQuestionState
	sideRetentionWG  sync.WaitGroup
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	name       string
	prov       llm.Provider
	cfg        agent.Config
	checkedGen uint64 // last provCacheGen validated against the database, under provCacheMu
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger phrase + tool/args/results etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same across one task); rendered once when merged
	taskGoal  string // task goal (task-level, same across one task); rendered once when merged
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	// sourceTaskIDs are every task that fired this run (one per item, deduped when
	// merged). The chat turn carries them as a server-owned ctx value so finding
	// tools can scope writes to the originating task(s); empty for interval fires.
	sourceTaskIDs []int64
	// targetGate: the source task had the target gate on when the event fired; a
	// merged run is gated if any of its fires is. Never carries pins.
	targetGate bool
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string, opts ...Option) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, shippedSkills: filepath.Join(config.BaseDir(), "skills"), jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, chatTurn: map[string]uint64{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		taskAgents:     map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
		loginLimit: newLoginLimiter(time.Now), pwdLimit: newLoginLimiter(time.Now)}
	if m != nil && m.pg != nil && m.traffic != nil {
		m.pg.SetDecoyTrafficChecker(m.traffic.SuspectedDecoys)
	}
	if m != nil && m.pg != nil {
		m.pg.SetPuctSignals(s.engine.taskPuctSignals)
	}
	s.engine.SetActivityHook(func(taskID string) { s.clearPausedSandboxSeen(taskID) })
	s.engine.SetMirroredStopHook(s.cleanupMirroredStop, s.currentChatTurn)
	if m != nil && m.stagnation != nil {
		m.stagnation.setUnreachableHandler(func(ev traffic.TargetHealthEvent) {
			s.pauseTaskForTargetHealth(ev)
		})
	}
	s.llmHealth, s.llmHealthSync = newLLMHealthRegistry(ctx, m.pg)
	rawMaxInFlight := os.Getenv("ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE")
	maxInFlight, ok := parseProfileMaxInFlight(rawMaxInFlight)
	if !ok {
		log.Printf("[llm] ignoring invalid ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE=%q (expected 0/off or 1-%d); defaulting to unlimited",
			strings.TrimSpace(rawMaxInFlight), llmpool.MaxProfileInFlight)
	}
	s.llmLimits = llmpool.NewProfileLimits(maxInFlight)
	for _, o := range opts {
		o(s)
	}
	if s.sharedBrowserOn && s.sharedBrowserHeaded && strings.TrimSpace(os.Getenv("DISPLAY")) == "" {
		log.Fatalf("[browser] %v", errSharedBrowserHeadedNoDisplay)
	}
	s.engine.SetKillSwitchConfig(dataDir, s.execPriv)
	agent.SetPyExecCommand(s.pyExecCommand)
	s.engine.SetSandbox(s.sandboxClient, s.sandboxMode, dataDir)
	s.startScopeGuard()
	if s.sandboxMode != "" {
		agent.SetSandboxExecutor(&agent.SandboxExecutor{
			Mode:          s.sandboxMode,
			Runner:        s.sandboxClient,
			OnUnavailable: s.pauseTaskForSandboxFailure,
			CaptureCACert: m.ProxyCACert,
			CaptureToken:  m.ProxyCaptureToken,
		})
	}
	s.autoar.start(s)
	if s.autoar == nil {
		s.initSetupToken()
	}
	s.loadPasswordVersion()
	s.initSideQuestions()
	s.startChunkUploadReaper()
	// Circuit-breaker thresholds/cooldowns are hot parameters on the failure path; push the global retry policy to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	s.engine.SetFrontierGateResetter(s.resetTaskFrontierGate)
	s.engine.stallEscalation = s.withStallEscalation
	s.engine.plannerEscalation = s.withPlannerEscalation
	s.engine.scoutProfile = s.withScoutProfile
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// Wire DB-stored prompt templates into the agents (new design plan §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		})
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.SetWrapupOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		})
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.SetWrapupMaxTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		})
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.SetWrapupTaskTimeoutOverride(func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		})
		agent.SetWrapupTaskTimeoutTurnsOverride(func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		})
		if s.sharedBrowserOn && !agent.NetworkGuarded() { // it has no scope; behind the guard each run has its own
			s.browser = newSharedBrowser(ctx, sharedBrowserConfig{
				ProfileDir:          filepath.Join(m.dir, sharedBrowserProfileDir),
				Priv:                s.execPriv,
				Headed:              s.sharedBrowserHeaded,
				OperatorLockTimeout: s.sharedBrowserLockTimeout,
				TaskProxy:           s.browserProxyForTask,
				Harvest:             s.cdpHarvestHooks(),
			})
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools, s.execPriv, s.browser, s.browserProxyForTask) // wire visible skills/MCP + traffic/orchestration host tools into the agent toolset
		domainReg := s.buildDomainReg()
		wireTools(m.pg, domainReg, m.TrafficEnabled) // built-in tools table: filter per agent + override description/schema + inject defaults
		s.answersFirst()                             // AutoAR: what a person answered already is not asked again
		s.lentBrowserFirst()                         // AutoAR: a bot challenge is tried in the lent browser before a check counts as blocked
		seedPrompts(m.pg)                            // seed built-in agent default prompt bodies into agent_prompts (only when empty)
		warnBrokenSkills(s.skillDir)                 // surface skills whose frontmatter silently failed to parse
		if err := s.seedDNSLog(); err != nil {
			log.Printf("[tools] seed DNSLog failed: %v", err)
		}
		if m.oob != nil && m.oob.store != nil {
			if err := s.seedOOBTools(); err != nil {
				log.Printf("[tools] seed oob tools failed: %v", err)
			}
		}
		s.seedOrchestrationTools() // seed P2 cross-task orchestration tools into the tools table (bindable per agent)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		if s.autoar != nil {
			prompts := agent.BuiltinPromptSeeds()
			prompts["reporter"], prompts[db.FindingRetestAgentKey] = agent.ReporterDefaultPrompt, agent.RetesterDefaultPrompt
			if err := m.pg.SetUpAutoAR(prompts); err != nil {
				log.Printf("[autoar] set up the agents: %v", err)
			}
			s.engine.unattended = true
			agent.SetOwnPlanning(true)
			go s.noteTypedKeys()
		}
		go s.evidenceStore().RunGC(s.ctx)
		go s.runTrafficRetention(s.ctx)
		s.startSideQuestionRetention()
		s.seedPythonInterpreter()     // custom script tool: detect the python interpreter at boot and store it (only when empty)
		go newScheduler(s).Run(s.ctx) // P3 trigger scheduling (scheduled/finding/goal events), custom agents only
		// Vulnerability IM push delivery engine. Sits beside the Scheduler but independent: push latency demands (3s)
		// differ from the triggers' business cadence, and neither's failures drag the other down — a stuck push must not affect agent triggers.
		go newNotifier(s).Run(s.ctx)
		// Inbound chat bridges: an operator drives ARTEX from a chat app. Off until a bridge is enabled,
		// and only allowlisted chats are served; long polling only, so no inbound port is opened.
		s.chatBridges = newChatBridgeRunner(m.pg)
		s.chatBridges.handlers = s.chatBridgeHandlers
		go s.chatBridges.Run(s.ctx)
		if m.interceptor != nil {
			go s.runChatBridgeApprovals(s.ctx) // approval requests pushed with Allow/Block buttons
		}
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.initTaskArchiveStore()
	// Startup env readers have now run (NewManager for the DSN, the LLM provider
	// and archive store for their credentials). Drop the secrets before anything
	// below can spawn a child process:
	// restoring runtimes resumes workers that run shells, and MCP discovery starts
	// stdio servers.
	if s.scrubSecrets {
		ScrubSecretEnv()
	}
	// Fill the tool cache for any enabled MCP that has none yet (notably the
	// seeded browser MCP on first run). Async so it never blocks startup.
	go s.discoverEmptyMCPsOnStartup()
	m.SetTerminalHook(s.huntEnded)
	s.restoreTaskRuntimes()
	s.lastDecoyLooks()
	s.startStaleSandboxReap()
	if ctx.Err() == nil {
		go s.reconcileConcurrency()
	}
	s.startTaskArchiveWorker()
	s.startDreamer()
	s.startDNSLogWatcher()
	s.wireTargetDecisions()
	s.wireInterceptReviewer() // LLM fallback approval: commands that hit no interception rule go to the model for judgment
	return s
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
// Bounds for the background retry of a startup activity replay that timed out.
// A contended row is expected to clear in seconds; anything longer is left for
// the next start rather than retried forever.
const (
	activityReplayRetryAttempts = 5
	activityReplayRetryDelay    = 3 * time.Second
	activityReplayRetryTimeout  = 10 * time.Second
)

// scheduleActivityReplayRetry retries the outbox replay of the tasks whose
// startup replay failed. It is bounded three ways: a fixed number of attempts, a
// fixed delay between them, and a timeout per attempt; it also stops as soon as
// the server context is cancelled. A task that still cannot replay is logged
// once and left queued for the next start.
func (s *Server) scheduleActivityReplayRetry(tasks []*Task) {
	s.scheduleActivityReplayRetryWith(tasks, activityReplayRetryAttempts, activityReplayRetryDelay, activityReplayRetryTimeout)
}

func (s *Server) scheduleActivityReplayRetryWith(tasks []*Task, attempts int, delay, timeout time.Duration) {
	if len(tasks) == 0 || attempts <= 0 {
		return
	}
	s.startupWG.Add(1)
	go func() {
		defer s.startupWG.Done()
		pending := append([]*Task(nil), tasks...)
		for attempt := 1; attempt <= attempts && len(pending) > 0; attempt++ {
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(delay):
			}
			var failed []*Task
			for _, t := range pending {
				ctx, cancel := context.WithTimeout(s.ctx, timeout)
				n, err := t.Store.FlushActivityOutboxContext(ctx)
				cancel()
				if err != nil {
					failed = append(failed, t)
					continue
				}
				if n > 0 {
					log.Printf("[activity] task %s stored %d activities recovered from the outbox (background retry %d)", t.ID, n, attempt)
				}
			}
			pending = failed
		}
		if len(pending) > 0 {
			log.Printf("[activity] %d task outboxes still queued after %d background retries; they replay on the next start", len(pending), attempts)
		}
	}()
}

func (s *Server) restoreTaskRuntimes() {
	s.restoringTasks.Store(true)
	defer s.restoringTasks.Store(false)
	m := s.m
	var replayRetry, terminalHeavy []*Task
	heavyLimit := m.HeavyConcurrencyLimit()
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		if s.removeHalfMade(t) {
			continue
		}
		if m.stagnation != nil {
			m.stagnation.markStartupTask(t.ID)
		}
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, err := t.Store.ResetRunningIntents(); err != nil {
			log.Printf("[engine] task %s reset leftover running intents: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
		}
		s.engine.closeEndedRequests(t) // AutoAR
		// A slow or contended replay must not block startup indefinitely. A task
		// whose replay timed out is retried in the background below, bounded, so a
		// contended row does not stay queued until the next restart.
		replayCtx, cancelReplay := context.WithTimeout(s.ctx, 5*time.Second)
		n, err := t.Store.FlushActivityOutboxContext(replayCtx)
		cancelReplay()
		if err != nil {
			log.Printf("[activity] task %s outbox: %v", t.ID, err)
			replayRetry = append(replayRetry, t)
		} else if n > 0 {
			log.Printf("[activity] task %s stored %d activities recovered from the outbox", t.ID, n)
		}
		if lifecycle.Paused || lifecycle.Status == "paused" {
			s.concMu.Lock()
			if state := t.lifecycleSnapshot(); state.Paused || state.Status == "paused" {
				if err := s.engine.pause(t.ID, agent.AbortPausedOnReload); err != nil {
					t.localPauseIncomplete = true
				}
			}
			s.concMu.Unlock()
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task with a timeout, independent of the planner/worker
		// loop — inactive tasks also get wrapped up on time after a restart (an already-passed deadline runs the wrap-up sequence immediately).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		} else if heavyLimit > 0 && s.engine.sandboxMode == sandbox.ModeRequired && t.isHeavy() {
			terminalHeavy = append(terminalHeavy, t)
		}
	}
	s.scheduleActivityReplayRetry(replayRetry)
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	toRestore := slices.DeleteFunc(m.List(), func(t *Task) bool { return t.lifecycleSnapshot().stopped() })
	sort.SliceStable(toRestore, func(i, j int) bool {
		a, b := toRestore[i], toRestore[j]
		if a.CreatedAt != b.CreatedAt {
			return a.CreatedAt < b.CreatedAt
		}
		return taskIDLess(a.ID, b.ID)
	})
	if len(toRestore) == 0 && len(terminalHeavy) == 0 {
		if s.autoar != nil {
			s.resumeTasksLater(nil)
		}
		return
	}
	readiness := s.engine.sandboxReadiness(s.ctx)
	// A chat or explicit admission can win while startup probes the runner.
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Stop workers that must wait before restarting any planners. A panel
	// restart alone leaves the runner and its background processes alive.
	// Share one cleanup deadline across the restore pass under concMu.
	// The scheduler retries unfinished stops, one per tick.
	stopCtx, cancelStops := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelStops()
	var ready, heavyReady, later []*Task
	park := func(t *Task, mode string) bool {
		if s.engine.sandboxMode == sandbox.ModeRequired {
			if err := s.parkSandboxTask(stopCtx, t, mode, agent.AbortPausedOnReload); err != nil {
				log.Printf("[concurrency] task %s restore pending stop: %v", t.ID, err)
				return false
			}
			return true
		}
		state := t.lifecycleSnapshot()
		s.engine.holdExecution(t.ID, agent.AbortPausedOnReload)
		s.queueHeldTask(t, state.Status, mode)
		return true
	}
	// A panel restart loses the in-flight count, but a command can outlive
	// terminal publication. Confirm its stop before restoring or dequeuing
	// successors. A complete inventory avoids probing every historical task.
	complete := completeSandboxInventory(readiness.health)
	for _, t := range terminalHeavy {
		if !isTerminalStatus(t.lifecycleSnapshot().Status) || s.heavyChatActive(t) || t.localPauseIncomplete ||
			s.engine.Started(t.ID) || s.engine.IsDeleting(t.ID) || t.mirroredStopCleanupOwed() {
			continue
		}
		if !complete || slices.Contains(readiness.health.TaskIDs, t.ID) {
			park(t, "resume")
		}
	}
	for _, t := range toRestore {
		lifecycle := t.lifecycleSnapshot()
		if lifecycle.stopped() || s.engine.Started(t.ID) || s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID) ||
			t.localPauseIncomplete || s.heavyChatActive(t) || t.mirroredStopCleanupOwed() {
			continue
		}
		if s.autoar != nil {
			later = append(later, t)
			continue
		}
		// Keep the existing local runtime path. Only sandboxed tasks
		// can lose a queued bootstrap while waiting for a runner.
		mode := "resume"
		if s.engine.sandboxMode == sandbox.ModeRequired || t.isHeavy() {
			mode = s.resumeAdmissionMode(t)
		}
		switch {
		case mode == "bootstrap" || readiness.check(t.WorkerMemoryProfile) != nil:
			park(t, mode)
		case t.isHeavy() && heavyLimit > 0:
			heavyReady = append(heavyReady, t)
		default:
			ready = append(ready, t)
		}
	}
	// Count after classifying candidates. A deadline can finish a task
	// during the probe, before its engine starts on this panel. Its old
	// worker still occupies a slot until cleanup is confirmed.
	heavyOccupied := 0
	for _, t := range m.List() {
		if !t.isHeavy() {
			continue
		}
		live := s.engine.Started(t.ID) || t.terminalStopPending.Load()
		if s.isTaskChatBusy(t.ID) || t.localPauseIncomplete || (live && s.occupiesConcurrencySlot(t)) || t.mirroredStopCleanupOwed() {
			heavyOccupied++
		}
	}
	// A failed stop still occupies a slot and can displace another candidate.
	// Finish every displaced stop before starting even the oldest candidate.
	for len(heavyReady) > 0 && heavyOccupied+len(heavyReady) > heavyLimit {
		keep := max(0, heavyLimit-heavyOccupied)
		for _, t := range heavyReady[keep:] {
			if !park(t, "resume") {
				heavyOccupied++
			}
		}
		heavyReady = heavyReady[:keep]
	}
	for _, t := range append(ready, heavyReady...) {
		state := t.lifecycleSnapshot()
		if state.stopped() || s.engine.IsPaused(t.ID) || t.mirroredStopCleanupOwed() {
			continue
		}
		if !s.engine.runAdmitted(s.ctx, t) && !s.engine.IsDeleting(t.ID) {
			park(t, "resume")
		}
	}
	if s.autoar != nil {
		s.resumeTasksLater(later)
	}
}

// Wait blocks until task and conversation runs (including sandbox cleanup),
// and the archive and side-question retention workers, have finished, or until ctx ends.
func (s *Server) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	resumed := make(chan struct{})
	go func() {
		s.resumeWG.Wait() // first: it can still start a task
		close(resumed)
	}()
	select {
	case <-resumed:
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.engine != nil {
		if err := s.engine.Wait(ctx); err != nil {
			return err
		}
	}
	done := make(chan struct{})
	go func() {
		s.conversationWG.Wait()
		s.archiveWG.Wait()
		s.sideRetentionWG.Wait()
		if s.dreamer != nil {
			s.dreamer.wg.Wait()
		}
		s.dnslogWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		// Producers may have published after the side-question ticker stopped.
		return s.flushSideSnapshotsAt(ctx, time.Time{}, 0)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	return s.profileConfig(p)
}

func (s *Server) profileConfig(p *db.LLMProfile) (agent.Config, bool) {
	cfg, ok := configFromProfile(p)
	s.applyProfileRetry(&cfg, p)
	return cfg, ok
}

// A connection test with no override uses the saved timeout when available.
func profileTimeoutSeconds(value *int, stored *db.LLMProfile) int {
	if value != nil {
		return db.ClampRequestTimeoutSeconds(*value)
	}
	if stored != nil {
		return stored.RequestTimeoutSeconds
	}
	return 0
}

func configFromProfile(p *db.LLMProfile) (agent.Config, bool) {
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.RequestTimeout = time.Duration(db.ClampRequestTimeoutSeconds(p.RequestTimeoutSeconds)) * time.Second
	cfg.ExtraBody = p.ExtraBody
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.CustomHeaders = p.CustomHeaders
	cfg.Options = p.Options
	agent.ApplyOpenAIDefaults(&cfg)
	// Ollama profiles run keyless (local server); the other formats need a key.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		return cfg, false
	}
	return cfg, true
}

// prepareLegacyLLMProfile preserves settings the legacy form cannot express.
// Leave omitted secrets blank so SaveProfile keeps only the current row's
// credentials, even when another save has rotated them during validation.
func prepareLegacyLLMProfile(cfg agent.Config, stored *db.LLMProfile, sameRoute bool) *db.LLMProfile {
	p := &db.LLMProfile{
		Name: "default", Format: cfg.Provider(), Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Streaming: true, KeepRequestTimeout: true, RequireKeyOnRouteChange: true, MaxTokensField: cfg.MaxTokensField,
		CustomHeaders: cfg.CustomHeaders, ClearCustomHeaders: cfg.Format != agent.FormatBedrockGateway || !sameRoute,
	}
	if stored != nil {
		p.ID, p.Priority, p.PoolExclude, p.Streaming = stored.ID, stored.Priority, stored.PoolExclude, stored.Streaming
		p.MaxTokens = stored.MaxTokens
		if p.MaxTokensField == "" {
			p.MaxTokensField = stored.MaxTokensField
		}
		p.SessionHeaderKey, p.UserAgent, p.Options, p.Retry = stored.SessionHeaderKey, stored.UserAgent, stored.Options, stored.Retry
		if sameRoute {
			// SQL compares the stored URL exactly. Preserve its spelling when
			// ConfigFrom normalizes equivalent endpoints (e.g. Ollama's /v1).
			p.BaseURL, p.ExtraBody = stored.BaseURL, stored.ExtraBody
		}
	}
	return p
}

func (s *Server) currentLLMConfig() (agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.llmCfg, s.llmOn
}

func (s *Server) reloadLLM(load func() (agent.Config, bool)) (agent.Config, bool, error) {
	// Take the snapshot inside the lock. An earlier save can resume after a
	// later one has committed, so locking only the final assignment is too late.
	s.llmReloadMu.Lock()
	defer s.llmReloadMu.Unlock()
	cfg, ok := load()
	if !ok {
		return cfg, false, nil
	}
	return cfg, true, s.applyLLM(cfg)
}

// Report the reload separately from the committed edit. A deployment with no
// active DB profile can keep using its environment configuration.
func (s *Server) reapplyActiveProfile() string {
	status := "failed"
	cfg, ok, err := s.reloadLLM(func() (agent.Config, bool) {
		p, err := s.m.pg.ActiveProfile()
		if err != nil {
			log.Printf("[engine] read active profile failed: %v", err)
			return agent.Config{}, false
		}
		if p == nil {
			// Explicit bindings still need revalidation and their shared limiters.
			s.resetProfileAgents(false)
			status = "inactive"
			return agent.Config{}, false
		}
		return s.profileConfig(p)
	})
	if !ok {
		return status
	}
	if err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return "failed"
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
	return "applied"
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// sharedPromptBudgetDedup returns the Server's warn-once record for
// prompt-budget warnings, creating it on first use.
func (s *Server) sharedPromptBudgetDedup() *llmrec.PromptBudgetDedup {
	s.promptBudgetMu.Lock()
	defer s.promptBudgetMu.Unlock()
	if s.promptBudget == nil {
		s.promptBudget = llmrec.NewPromptBudgetDedup()
	}
	return s.promptBudget
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	// A configuration write may commit during a reload. Never publish a
	// provider under a different profile's name or health ID.
	s.provCacheMu.Lock()
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	active, err := s.m.pg.ActiveProfile()
	if err != nil {
		return err
	}
	var prov, direct llm.Provider
	var next map[int64]*provEntry
	var healthID int64
	var profName string
	if active != nil {
		if current, ok := s.profileConfig(active); ok {
			if current != cfg {
				return errors.New("active profile changed during reload")
			}
			profs, err := s.activePoolProfiles(active)
			if err != nil {
				return err
			}
			entry := s.prepareProfileProvider(active, cfg)
			if entry == nil {
				return errors.New("could not build the active provider")
			}
			healthID, profName, direct = active.ID, active.Name, entry.prov
			next = map[int64]*provEntry{active.ID: entry}
			prov = s.poolForActive(active, direct, cfg, profs, next)
		}
	}
	if direct == nil {
		// Losing the active row mid-reload must not silently turn the last
		// database profile into an unpooled environment configuration.
		s.cfgMu.Lock()
		hadProfile := s.llmHealthProfileID != 0
		s.cfgMu.Unlock()
		if hadProfile {
			return errors.New("active profile unavailable during reload")
		}
		// Environment settings do not have a profile cache key.
		prov, err = s.guardModelConfig(cfg).NewProvider()
		if err != nil {
			return err
		}
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).WithFormat(cfg.Format).WithContextWindowK(cfg.ContextWindowK).WithPromptBudgetDedup(s.sharedPromptBudgetDedup())
		prov = bindSideProvider(prov, cfg, 0, profName)
		// Wait outside both recorders so a cancelled waiter never starts a call.
		prov = s.llmLimits.Wrap(0, prov)
		direct = prov
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. Conversations always use the active profile.
	chat := agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win)
	chat.SetProxy(s.m.PanelProxyAddr(), s.m.ProxyCACert())
	chat.SetWebSearch(s.m.WebSearchOpts())
	chat.SetGuard(s.chatGuard())
	chat.SetNonStreaming(nonStreamingResolver(cfg))
	chat.SetMaxTokens(maxTokensResolver(cfg))
	chat.SetNoaEnabled(s.m.NoaCompactionEnabled)

	// Publish the validated pool and cache together. A concurrent invalidation
	// (e.g. deleting a profile) supersedes this snapshot.
	s.cfgMu.Lock()
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		s.cfgMu.Unlock()
		return errors.New("profile cache invalidated during reload")
	}
	if next != nil {
		s.provCacheGen++
		if !maps.Equal(next, s.provByProfile) || !samePoolOrder(s.llmProv, prov) {
			clear(s.profChatAgents)
		}
		// Bound profiles outside the pool keep their limiter. Their old
		// generation forces a fresh profile read before the next use.
		for id, entry := range next {
			entry.checkedGen = s.provCacheGen
			s.provByProfile[id] = entry
		}
	}
	s.chatAgent = chat
	s.llmDirect = direct
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmProf = profName
	s.llmHealthProfileID = healthID
	s.llmOn = true
	s.provCacheMu.Unlock()
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// A bound chat also captures the fallback order, even when all its providers
// can be reused.
func samePoolOrder(a, b llm.Provider) bool {
	old, _ := a.(*llmpool.Pool)
	next, _ := b.(*llmpool.Pool)
	if old == nil || next == nil {
		return old == next
	}
	return slices.EqualFunc(old.Members(), next.Members(), func(x, y *llmpool.Member) bool {
		return x.ID == y.ID && x.Rank == y.Rank
	})
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or unusable (no api key for the key-requiring
// formats).
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	return s.profileConfig(p)
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM not configured" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	if s.guardProblem() != "" {
		return nil // its commands would run unguarded
	}
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

type globalEngineLLM struct {
	Configured bool   `json:"configured"`
	Format     string `json:"format"`
	Model      string `json:"model"`
}

// globalEngineLLM reports only the non-secret parts of the global default LLM.
// Task/agent profile pins and the failover pool may select a different model.
func (s *Server) globalEngineLLM() globalEngineLLM {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn {
		return globalEngineLLM{}
	}
	return globalEngineLLM{
		Configured: true,
		Format:     s.llmCfg.Provider(),
		Model:      s.llmCfg.Model,
	}
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if problem := s.guardProblem(); problem != "" {
		return "cannot start chat: " + problem
	}
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "No LLM configured yet: go to System → LLM Profiles to add one"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "No active LLM profile: activate one under System → LLM Profiles, or pick one for this conversation"
		}
	}
	return "LLM not ready for chat: check that System → LLM Profiles has a usable, activated profile"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	entry, generation := s.provByProfile[id], s.provCacheGen
	if entry != nil && entry.checkedGen == generation {
		s.provCacheMu.Unlock()
		return entry.prov, entry.cfg, true
	}
	s.provCacheMu.Unlock()
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return nil, agent.Config{}, false
	}
	cfg, ok := s.profileConfig(p)
	if !ok {
		return nil, agent.Config{}, false
	}
	entry = s.prepareProfileProvider(p, cfg)
	if entry == nil {
		return nil, agent.Config{}, false
	}
	s.provCacheMu.Lock()
	if current := s.provByProfile[id]; current != nil && current.checkedGen == s.provCacheGen {
		entry = current
	} else if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	} else {
		entry.checkedGen = generation
		s.provByProfile[id] = entry
	}
	s.provCacheMu.Unlock()
	return entry.prov, entry.cfg, true
}

// Reuse the limiter for an unchanged profile. Building a replacement must
// not publish it while the rest of the pool is still being assembled.
func (s *Server) prepareProfileProvider(p *db.LLMProfile, cfg agent.Config) *provEntry {
	s.provCacheMu.Lock()
	previous := s.provByProfile[p.ID]
	s.provCacheMu.Unlock()
	if previous != nil && previous.name == p.Name && previous.cfg == cfg {
		return previous
	}
	// Only the client is built from the guarded copy: the cached cfg stays equal
	// to loadProfileConfig's, which applyLLM compares with the active profile.
	prov, err := s.guardModelConfig(cfg).NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", p.ID, err)
		return nil
	}
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled).WithFormat(cfg.Format).WithContextWindowK(cfg.ContextWindowK).WithPromptBudgetDedup(s.sharedPromptBudgetDedup())
	prov = bindSideProvider(prov, cfg, p.ID, p.Name)
	// Wait outside both recorders so a cancelled waiter never starts a call.
	prov = s.llmLimits.Wrap(p.ID, prov)
	return &provEntry{name: p.Name, prov: prov, cfg: cfg}
}

// parseProfileMaxInFlight parses ARTEX_LLM_MAX_IN_FLIGHT_PER_PROFILE.
// Empty, "0", "off", "false", "none", or "unlimited" disables the cap (0, true).
// Integers 1..MaxProfileInFlight enable a per-process ceiling. Anything else
// returns (0, false) so startup logs one warning and falls back to unlimited.
func parseProfileMaxInFlight(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "", "0", "off", "false", "none", "unlimited":
		return 0, true
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 1 || n > llmpool.MaxProfileInFlight {
		return 0, false
	}
	return n, true
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.provCacheMu.Lock()
	cached := s.profChatAgents[id]
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetProxy(s.m.PanelProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // experimental: noa context compaction (read per run)
	return s.publishProfileChat(id, generation, ca)
}

func (s *Server) publishProfileChat(id int64, generation uint64, ca *agent.ChatAgent) *agent.ChatAgent {
	s.provCacheMu.Lock()
	defer s.provCacheMu.Unlock()
	if current := s.profChatAgents[id]; current != nil {
		return current
	}
	// An in-flight turn may finish with its original profile, but later turns
	// must resolve the updated configuration.
	if generation == s.provCacheGen {
		s.profChatAgents[id] = ca
	}
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.resetProfileAgents(true)
}

func (s *Server) resetProfileAgents(dropProviders bool) {
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	if dropProviders {
		s.provByProfile = map[int64]*provEntry{}
	}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
	if s.engine != nil {
		s.engine.invalidateProfilePricing()
	}
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

// apiRoutes builds the /api/ mux with every API route and its permission.
func (s *Server) apiRoutes() *apiMux {
	mux := newAPIMux()
	s.registerSideRoutes(mux)
	s.registerSharedBrowserRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth)
	s.handle(mux, "GET /api/auth/status", perm.Public, s.authStatus)
	s.handle(mux, "POST /api/auth/init", perm.Public, s.passwordAuth(s.authInit))
	s.handle(mux, "POST /api/auth/login", perm.Public, s.passwordAuth(s.authLogin))
	s.handle(mux, "POST /api/auth/change-password", perm.Public, s.passwordAuth(s.authChangePassword))
	s.handle(mux, "POST /api/auth/logout", perm.Public, s.passwordAuth(s.authLogout))
	s.handle(mux, "GET /api/me", perm.Authenticated, s.me)

	s.handle(mux, "GET /api/health", perm.Public, s.health)
	s.handle(mux, "GET /api/ready", perm.Public, s.ready)
	s.handle(mux, "GET /api/stats", perm.Authenticated, s.stats)
	s.handle(mux, "GET /api/logs", perm.Admin, s.getLogs)
	s.handle(mux, "GET /api/logs/history", perm.Admin, s.getLogsHistory)
	s.handle(mux, "GET /api/logs/stream", perm.Admin, s.streamLogs)

	s.handle(mux, "GET /api/tasks", perm.Authenticated, s.masked(s.listTasks))
	s.handle(mux, "GET /api/tasks/search", perm.Authenticated, s.searchTaskGoals)
	s.handle(mux, "POST /api/tasks", perm.Authenticated, s.createTask)
	if s.autoar == nil { // AutoAR has no sandbox, and starts hunts at one address
		// Older panels ignore unknown JSON fields. A distinct route makes a
		// heavy create fail closed during a mixed-version rollout.
		s.handle(mux, "POST /api/tasks-heavy", perm.Authenticated, s.createTask)
		s.handle(mux, "GET /api/sandbox/worker-memory-profiles", perm.Authenticated, s.getWorkerMemoryProfiles)
	}
	s.handle(mux, "GET /api/skill-gaps", perm.Authenticated, s.skillGaps)
	s.handle(mux, "GET /api/task-categories", perm.Authenticated, s.pgListTaskCategories)
	s.handle(mux, "POST /api/task-categories", perm.Authenticated, s.pgCreateTaskCategory)
	s.handle(mux, "PATCH /api/task-categories/{id}", perm.Authenticated, s.pgRenameTaskCategory)
	s.handle(mux, "DELETE /api/task-categories/{id}", perm.Authenticated, s.pgDeleteTaskCategory)
	s.handle(mux, "POST /api/tasks/category/batch", perm.Authenticated, s.updateTasksCategoryBatch)
	s.handle(mux, "GET /api/task-templates", perm.Authenticated, s.pgListTaskTemplates)
	s.handle(mux, "POST /api/task-templates", perm.Authenticated, s.pgCreateTaskTemplate)
	s.handle(mux, "PATCH /api/task-templates/{id}", perm.Authenticated, s.unmasked(s.pgUpdateTaskTemplate))
	s.handle(mux, "DELETE /api/task-templates/{id}", perm.Authenticated, s.pgDeleteTaskTemplate)
	s.handle(mux, "GET /api/tasks/{id}", perm.Authenticated, s.masked(s.getTask))
	s.handle(mux, "GET /api/tasks/{id}/outcome", perm.Authenticated, s.masked(s.taskOutcome))
	s.handle(mux, "GET /api/tasks/{id}/egress", perm.Authenticated, s.taskEgress)
	s.handle(mux, "GET /api/tasks/{id}/jepa", perm.Authenticated, s.masked(s.taskJepa))
	s.handle(mux, "GET /api/jepa/status", perm.Authenticated, s.jepaStatus)
	s.handle(mux, "GET /api/tasks/{id}/lessons", perm.Authenticated, s.masked(s.taskLessons))
	s.handle(mux, "GET /api/tasks/{id}/dreamer/candidates", perm.Authenticated, s.masked(s.taskDreamerCandidates))
	s.handle(mux, "GET /api/tasks/{id}/dreamer/settings", perm.Authenticated, s.taskDreamerSettings)
	s.handle(mux, "PUT /api/tasks/{id}/dreamer/settings", perm.Authenticated, s.taskDreamerSettings)
	s.handle(mux, "POST /api/tasks/{id}/lessons/extract", perm.Authenticated, s.extractTaskLessons)
	s.handle(mux, "PATCH /api/tasks/{id}", perm.Authenticated, s.unmasked(s.updateTaskMetadata))
	s.handle(mux, "PATCH /api/tasks/{id}/category", perm.Authenticated, s.updateTaskCategory)
	// task-level asset interception/allow rules
	s.handle(mux, "GET /api/tasks/{id}/intercept-rules", perm.Authenticated, s.taskInterceptListRules)
	s.handle(mux, "POST /api/tasks/{id}/intercept-rules", perm.Authenticated, s.taskInterceptCreateRule)
	s.handle(mux, "PUT /api/tasks/{id}/intercept-rules/{rid}", perm.Authenticated, s.unmasked(s.taskInterceptUpdateRule))
	s.handle(mux, "DELETE /api/tasks/{id}/intercept-rules/{rid}", perm.Authenticated, s.taskInterceptDeleteRule)
	s.handle(mux, "POST /api/tasks/{id}/intercept-rules/{rid}/toggle", perm.Authenticated, s.taskInterceptToggleRule)
	s.handle(mux, "GET /api/tasks/{id}/target-pins", perm.Authenticated, s.taskListTargetPins)
	s.handle(mux, "POST /api/tasks/{id}/target-pins/{pid}/revoke", perm.Authenticated, s.taskRevokeTargetPin)
	s.handle(mux, "POST /api/tasks/control/batch", perm.Authenticated, s.controlTasksBatch)
	s.handle(mux, "GET /api/task-archives", perm.Authenticated, s.listTaskArchives)
	s.handle(mux, "GET /api/task-archives/{id}", perm.Authenticated, s.getTaskArchive)
	s.handle(mux, "GET /api/tasks/{id}/credentials", perm.Authenticated, s.listTaskCredentials)
	s.handle(mux, "POST /api/tasks/{id}/credentials", perm.Authenticated, s.addTaskCredential)
	s.handle(mux, "DELETE /api/tasks/{id}/credentials/{cid}", perm.Authenticated, s.deleteTaskCredential)
	s.handle(mux, "POST /api/tasks/{id}/archive", perm.Authenticated, s.queueTaskArchive)
	s.handle(mux, "POST /api/tasks/archive/batch", perm.Authenticated, s.queueTaskArchivesBatch)
	s.handle(mux, "POST /api/task-archives/{id}/restore", perm.Authenticated, s.queueTaskArchiveRestore)
	s.handle(mux, "POST /api/task-archives/restore/batch", perm.Authenticated, s.restoreTaskArchivesBatch)
	s.handle(mux, "DELETE /api/task-archives/{id}", perm.Authenticated, s.queueTaskArchiveDelete)
	s.handle(mux, "POST /api/task-archives/delete/batch", perm.Authenticated, s.deleteTaskArchivesBatch)
	s.handle(mux, "GET /api/tasks/{id}/coverage", perm.Authenticated, s.taskCoverage)
	s.handle(mux, "GET /api/tasks/{id}/coverage/frontier", perm.Authenticated, s.taskCoverageFrontier)
	s.handle(mux, "POST /api/tasks/{id}/coverage/waive", perm.Authenticated, s.waiveTaskCoverageFrontier)
	s.handle(mux, "GET /api/tasks/{id}/coverage-graph", perm.Authenticated, s.taskCoverageGraph)
	s.handle(mux, "GET /api/tasks/{id}/asset-refs", perm.Authenticated, s.masked(s.taskAssetRefs))
	s.handle(mux, "POST /api/tasks/{id}/assets", perm.Authenticated, s.attachTaskAssets)
	s.handle(mux, "DELETE /api/tasks/{id}/assets/{assetID}", perm.Authenticated, s.detachTaskAsset)
	s.handle(mux, "GET /api/tasks/{id}/intent-assets", perm.Authenticated, s.taskIntentAssets)

	// workspace file manager (over workDir)
	s.handle(mux, "GET /api/workspace/list", perm.Authenticated, s.wsList)
	s.handle(mux, "GET /api/workspace/read", perm.Authenticated, s.masked(s.wsRead))
	s.handle(mux, "POST /api/workspace/write", perm.Authenticated, s.unmasked(s.wsWrite))
	s.handle(mux, "POST /api/workspace/mkdir", perm.Authenticated, s.wsMkdir)
	s.handle(mux, "DELETE /api/workspace/delete", perm.Authenticated, s.wsDelete)
	s.handle(mux, "GET /api/workspace/download", perm.Authenticated, s.masked(s.wsDownload))
	s.handle(mux, "POST /api/workspace/upload", perm.Authenticated, s.wsUpload)
	s.handle(mux, "GET /api/tasks/{id}/scope", perm.Authenticated, s.taskScopeList)
	s.handle(mux, "POST /api/tasks/{id}/scope", perm.Authenticated, s.taskScopeAdd)
	s.handle(mux, "GET /api/tasks/{id}/path-scope", perm.Authenticated, s.taskPathScopeList)
	s.handle(mux, "POST /api/tasks/{id}/path-scope", perm.Authenticated, s.taskPathScopeAdd)
	s.handle(mux, "DELETE /api/tasks/{id}/path-scope/{row}", perm.Authenticated, s.taskPathScopeDelete)
	s.handle(mux, "DELETE /api/tasks/{id}/scope/{sid}", perm.Authenticated, s.taskScopeDelete)
	s.handle(mux, "GET /api/tasks/{id}/goals", perm.Authenticated, s.masked(s.listGoals))                      // goal management: list all goals of this task
	s.handle(mux, "POST /api/tasks/{id}/goals", perm.Authenticated, s.addGoal)                                 // goal management: human-added goal (revives the task)
	s.handle(mux, "PATCH /api/tasks/{id}/goals/{gid}", perm.Authenticated, s.unmasked(s.editGoal))             // goal management: edit a goal (revives the task)
	s.handle(mux, "DELETE /api/tasks/{id}/goals/{gid}", perm.Authenticated, s.deleteGoal)                      // goal management: hard-delete a goal (no revival)
	s.handle(mux, "GET /api/tasks/{id}/constraints", perm.Authenticated, s.masked(s.listConstraints))          // constraint management: list this task's operation constraints
	s.handle(mux, "POST /api/tasks/{id}/constraints", perm.Authenticated, s.addConstraint)                     // constraint management: add a constraint (planner not notified)
	s.handle(mux, "PATCH /api/tasks/{id}/constraints/{cid}", perm.Authenticated, s.unmasked(s.editConstraint)) // constraint management: edit a constraint
	s.handle(mux, "DELETE /api/tasks/{id}/constraints/{cid}", perm.Authenticated, s.deleteConstraint)          // constraint management: delete a constraint
	s.handle(mux, "POST /api/tasks/{id}/control", perm.Authenticated, s.control)
	s.handle(mux, "POST /api/tasks/{id}/retarget", perm.Authenticated, s.retargetTaskHandler)
	s.handle(mux, "POST /api/tasks/{id}/extend", perm.Authenticated, s.extendTaskHandler)
	s.handle(mux, "DELETE /api/tasks/{id}/timeout", perm.Authenticated, s.clearTaskTimeoutHandler)
	s.handle(mux, "PUT /api/tasks/{id}/llm", perm.Admin, s.updateTaskLLMProfiles)
	s.handle(mux, "GET /api/tasks/{id}/llm/resolution", perm.Authenticated, s.taskLLMResolutionHandler)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/control", perm.Authenticated, s.controlIntent)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/messages", perm.Authenticated, s.sendWorkerMessage)
	s.handle(mux, "POST /api/tasks/{id}/intents/{iid}/rerun", perm.Authenticated, s.rerunIntent)    // rerun one blocked/exhausted/stopped intent
	s.handle(mux, "POST /api/tasks/{id}/intents/rerun-blocked", perm.Authenticated, s.rerunBlocked) // batch-rerun all blocked intents of this task
	s.handle(mux, "GET /api/tasks/{id}/blockers", perm.Authenticated, s.masked(s.taskBlockers))
	s.handle(mux, "POST /api/tasks/{id}/blockers/{node}", perm.Authenticated, s.answerBlocker)
	s.handle(mux, "POST /api/active", perm.Authenticated, s.setActive)

	s.handle(mux, "GET /api/llm", perm.Admin, s.getLLM)
	s.handle(mux, "POST /api/llm", perm.Admin, s.setLLM)
	s.handle(mux, "POST /api/llm/test", perm.Admin, s.testLLM)
	s.handle(mux, "POST /api/llm/policy", perm.Admin, s.previewLLMPolicy)

	// asset system
	s.handle(mux, "GET /api/assets", perm.Authenticated, s.listAssets)
	s.handle(mux, "GET /api/assets/counts", perm.Authenticated, s.assetCounts)
	s.handle(mux, "POST /api/assets", perm.Authenticated, s.insertAssets)
	s.handle(mux, "DELETE /api/assets", perm.Authenticated, s.deleteAssets)

	// company system
	s.handle(mux, "GET /api/companies", perm.Authenticated, s.listCompanies)
	s.handle(mux, "POST /api/companies", perm.Authenticated, s.createCompany)
	s.handle(mux, "GET /api/companies/{id}", perm.Authenticated, s.getCompany)
	s.handle(mux, "DELETE /api/companies/{id}", perm.Authenticated, s.deleteCompany)
	s.handle(mux, "POST /api/companies/{id}/scope", perm.Authenticated, s.addCompanyScope)
	s.handle(mux, "POST /api/companies/reattribute", perm.Authenticated, s.reattribute)

	s.handle(mux, "GET /api/exploration/frontier", perm.Authenticated, s.masked(s.frontier))
	s.handle(mux, "GET /api/exploration/findings", perm.Authenticated, s.masked(s.findings))
	s.handle(mux, "GET /api/exploration/findings/groups", perm.Authenticated, s.masked(s.findingGroups))
	s.handle(mux, "GET /api/exploration/findings/asset-tree", perm.Authenticated, s.masked(s.findingAssetTree))
	s.handle(mux, "GET /api/exploration/findings/stats", perm.Authenticated, s.masked(s.findingStats))
	s.handle(mux, "GET /api/exploration/findings/export", perm.Authenticated, s.masked(s.findingsExport))
	s.registerFindingTraffic(mux)
	s.handle(mux, "GET /api/exploration/findings/{id}", perm.Authenticated, s.masked(s.getFinding))
	s.handle(mux, "GET /api/exploration/findings/{id}/lineage", perm.Authenticated, s.masked(s.findingLineage))
	s.handle(mux, "POST /api/exploration/findings/{id}/deepen", perm.Authenticated, s.deepenFinding)
	s.handle(mux, "GET /api/exploration/findings/{id}/retests", perm.Authenticated, s.masked(s.listFindingRetests))
	s.handle(mux, "GET /api/exploration/findings/retests/active", perm.Authenticated, s.listActiveFindingRetests)
	s.handle(mux, "POST /api/exploration/findings/{id}/retests", perm.Authenticated, s.startFindingRetest)
	s.handle(mux, "GET /api/exploration/findings/{id}/poc-bundle", perm.Authenticated, s.masked(s.getFindingPoCBundle))
	s.handle(mux, "POST /api/exploration/findings/{id}/verify-replay", perm.Authenticated, s.masked(s.verifyFindingReplay))
	s.handle(mux, "PATCH /api/exploration/findings/{id}", perm.Authenticated, s.unmasked(s.patchFinding))
	s.handle(mux, "POST /api/exploration/findings/bulk-status", perm.Authenticated, s.bulkPatchFindingStatus)
	s.handle(mux, "POST /api/exploration/findings/bulk-report-state", perm.Authenticated, s.bulkPatchFindingReportState)
	s.handle(mux, "DELETE /api/exploration/findings/{id}", perm.Authenticated, s.deleteFinding)
	s.handle(mux, "GET /api/exploration/intents", perm.Authenticated, s.masked(s.intents))
	s.handle(mux, "GET /api/exploration/graph", perm.Authenticated, s.masked(s.explorationGraph))
	s.handle(mux, "GET /api/exploration/nodes", perm.Authenticated, s.masked(s.explorationNodes))
	s.handle(mux, "GET /api/exploration/activity", perm.Authenticated, s.activity)
	s.handle(mux, "GET /api/exploration/activity/history", perm.Authenticated, s.activityHistory)
	s.handle(mux, "GET /api/exploration/main-sessions", perm.Authenticated, s.mainSessions)
	s.handle(mux, "POST /api/exploration/main-session/new", perm.Authenticated, s.newMainSession)
	s.handle(mux, "GET /api/exploration/activity/stream", perm.Authenticated, s.streamActivity)
	s.handle(mux, "GET /api/exploration/activity/{seq}", perm.Authenticated, s.activityDetail)
	s.handle(mux, "GET /api/exploration/tokens", perm.Authenticated, s.tokenStats)
	s.handle(mux, "GET /api/exploration/agents", perm.Authenticated, s.workingAgents)
	s.handle(mux, "GET /api/llm/answered", perm.Authenticated, s.answeredModel)
	s.handle(mux, "GET /api/autoar/updates", perm.Admin, s.autoarUpdates)
	s.handle(mux, "GET /api/autoar/assets", perm.Admin, s.autoarAssets)
	s.handle(mux, "POST /api/autoar/assets", perm.Admin, s.autoarAddAssets)
	s.handle(mux, "POST /api/autoar/models-back", perm.Admin, s.autoarModelsBack)
	s.handle(mux, "PUT /api/autoar/limits", perm.Admin, s.autoarLimits)
	s.handle(mux, "POST /api/autoar/browser-scope", perm.Admin, s.autoarBrowserScope)
	s.handle(mux, "POST /api/autoar/browser-hint", perm.Admin, s.autoarBrowserHint)
	s.handle(mux, "POST /api/autoar/finding-question", perm.Admin, s.autoarFindingQuestion)
	s.handle(mux, "GET /api/tokens/daily", perm.Authenticated, s.tokenDailyStats)
	s.handle(mux, "GET /api/tokens/conversations", perm.Authenticated, s.conversationTokens)
	s.handle(mux, "GET /api/tokens/usage", perm.Authenticated, s.pgUsageStats) // global llm_usage aggregation (new dashboard view)

	s.handle(mux, "GET /api/audit", perm.Authenticated, s.getAudit)
	s.handle(mux, "POST /api/gc", perm.Admin, s.gc)
	s.handle(mux, "GET /api/traffic", perm.Authenticated, s.getTraffic)
	s.handle(mux, "GET /api/traffic/hosts", perm.Authenticated, s.getTrafficHosts)
	s.handle(mux, "DELETE /api/traffic", perm.Authenticated, s.deleteTraffic)
	s.handle(mux, "DELETE /api/traffic/hosts", perm.Authenticated, s.deleteTrafficHosts)
	s.handle(mux, "DELETE /api/traffic/all", perm.Admin, s.deleteAllTraffic)
	s.handle(mux, "POST /api/traffic/retention/run", perm.Admin, s.pruneTrafficRetention)
	s.handle(mux, "GET /api/traffic/exchange", perm.Authenticated, s.getTrafficExchange)
	s.handle(mux, "GET /api/traffic/stream", perm.Authenticated, s.getTrafficStream)
	s.handle(mux, "GET /api/traffic/blob", perm.Authenticated, s.getTrafficBlob)
	s.handle(mux, "POST /api/traffic/ingest", perm.Authenticated, s.ingestTraffic)
	if s.autoar == nil { // one store for all tasks; AutoAR links a browser to one hunt (autoar_session.go)
		s.handle(mux, "GET /api/traffic/sessions", perm.Authenticated, s.listTrafficSessions)
		s.handle(mux, "POST /api/traffic/sessions", perm.Authenticated, s.upsertTrafficSession)
		s.handle(mux, "DELETE /api/traffic/sessions/{label}", perm.Authenticated, s.deleteTrafficSession)
		s.handle(mux, "DELETE /api/traffic/sessions", perm.Authenticated, s.clearTrafficSessions)
	}
	s.handle(mux, "POST /api/traffic/replay", perm.Authenticated, s.replayTraffic)
	s.handle(mux, "POST /api/traffic/import/har", perm.Authenticated, s.importTrafficHAR)
	s.handle(mux, "GET /api/traffic/export/har", perm.Authenticated, s.exportTrafficHAR)
	s.handle(mux, "GET /api/commands", perm.Authenticated, s.pgListCommands)
	s.handle(mux, "GET /api/commands/stats", perm.Authenticated, s.pgToolStats) // aggregate call counts per tool
	s.handle(mux, "GET /api/llm/telemetry", perm.Authenticated, s.llmTelemetry)
	s.handle(mux, "GET /api/llm/records", perm.Authenticated, s.pgListLLMRecords)
	s.handle(mux, "GET /api/llm/context/summary", perm.Authenticated, s.pgLLMContextSummary)
	s.handle(mux, "DELETE /api/llm/records", perm.Admin, s.pgDeleteLLMRecords)
	s.handle(mux, "GET /api/llm/records/tasks", perm.Authenticated, s.pgLLMTasks)
	s.handle(mux, "GET /api/llm/records/by-model", perm.Authenticated, s.pgTokenByModel) // aggregate this task's token usage by model
	s.handle(mux, "GET /api/llm/records/{id}", perm.Authenticated, s.pgGetLLMRecord)
	s.handle(mux, "GET /api/settings/dnslog", perm.Admin, s.getDNSLog)
	s.handle(mux, "PUT /api/settings/dnslog", perm.Admin, s.putDNSLog)
	s.handle(mux, "POST /api/settings/dnslog/test", perm.Admin, s.testDNSLog)
	s.handle(mux, "GET /api/settings/ssrf-verification", perm.Admin, s.getSSRFVerification)
	s.handle(mux, "PUT /api/settings/ssrf-verification", perm.Admin, s.putSSRFVerification)
	s.handle(mux, "GET /api/settings", perm.Admin, s.getSettings)
	s.handle(mux, "PUT /api/settings", perm.Admin, s.putSettings)
	s.handle(mux, "GET /api/settings/noise", perm.Admin, s.noiseStatus) // current noise profile + per-host counters (no reset)
	// Vulnerability IM push. Channels are "multi-instance + per-instance filter rules" resources, so they get their own group of
	// REST endpoints instead of being stuffed into the flat /api/settings key-value store.
	s.handle(mux, "GET /api/notify/meta", perm.Admin, s.notifyMeta)
	s.handle(mux, "GET /api/notify/channels", perm.Admin, s.notifyListChannels)
	s.handle(mux, "POST /api/notify/channels", perm.Admin, s.notifyCreateChannel)
	s.handle(mux, "PATCH /api/notify/channels/{id}", perm.Admin, s.notifyUpdateChannel)
	s.handle(mux, "DELETE /api/notify/channels/{id}", perm.Admin, s.notifyDeleteChannel)
	s.handle(mux, "POST /api/notify/channels/{id}/test", perm.Admin, s.notifyTestChannel)
	s.handle(mux, "GET /api/notify/deliveries", perm.Admin, s.notifyListDeliveries)
	s.handle(mux, "POST /api/notify/deliveries/{id}/retry", perm.Admin, s.notifyRetryDelivery)
	// Inbound chat bridges, one per transport kind (telegram).
	s.handle(mux, "GET /api/chat-bridges", perm.Admin, s.chatBridgeList)
	s.handle(mux, "PUT /api/chat-bridges/{kind}", perm.Admin, s.chatBridgeSave)
	s.handle(mux, "POST /api/chat-bridges/{kind}/test", perm.Admin, s.chatBridgeTest)
	s.handle(mux, "POST /api/settings/web-search/test", perm.Admin, s.testWebSearch)
	s.handle(mux, "POST /api/settings/global-proxy/test", perm.Admin, s.testGlobalProxy)
	s.handle(mux, "GET /api/report", perm.Authenticated, s.masked(s.getReport))
	s.handle(mux, "GET /api/chat/mentions", perm.Authenticated, s.masked(s.searchChatMentions))
	s.handle(mux, "POST /api/chat", perm.Authenticated, s.chat)
	s.handle(mux, "POST /api/chat/upload", perm.Authenticated, s.chatUpload) // upload method 1: files land in uploads/ under the conversation/task work dir
	s.handle(mux, "POST /api/uploads/init", perm.Authenticated, s.chunkUploadInit)
	s.handle(mux, "GET /api/uploads/{id}", perm.Authenticated, s.chunkUploadStatus)
	s.handle(mux, "PUT /api/uploads/{id}/chunks/{index}", perm.Authenticated, s.chunkUploadPut)
	s.handle(mux, "POST /api/uploads/{id}/chunks/{index}", perm.Authenticated, s.chunkUploadPut)
	s.handle(mux, "POST /api/uploads/{id}/complete", perm.Authenticated, s.chunkUploadComplete)
	s.handle(mux, "DELETE /api/uploads/{id}", perm.Authenticated, s.chunkUploadCancel)
	s.handle(mux, "GET /api/tasks/{id}/chat/status", perm.Authenticated, s.taskChatStatus)
	s.handle(mux, "POST /api/tasks/{id}/chat/stop", perm.Authenticated, s.stopChat)

	// --- Admin API (PostgreSQL data source; new database & admin console plan) ---
	s.handle(mux, "DELETE /api/tasks/{id}", perm.Authenticated, s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	s.handle(mux, "GET /api/conversations", perm.Authenticated, s.masked(s.pgListConversations))
	s.handle(mux, "POST /api/conversations", perm.Authenticated, s.pgCreateConversation)
	s.handle(mux, "POST /api/conversations/delete/batch", perm.Authenticated, s.pgDeleteConversationsBatch)
	s.handle(mux, "PATCH /api/conversations/{id}", perm.Authenticated, s.unmasked(s.pgRenameConversation))
	s.handle(mux, "PATCH /api/conversations/{id}/profile", perm.Admin, s.pgUpdateConversation)
	s.handle(mux, "DELETE /api/conversations/{id}", perm.Authenticated, s.pgDeleteConversation)
	s.handle(mux, "GET /api/conversations/{id}/messages", perm.Authenticated, s.pgConversationMessages)
	s.handle(mux, "POST /api/conversations/{id}/messages", perm.Authenticated, s.pgSendConversationMessage)
	s.handle(mux, "POST /api/conversations/{id}/stop", perm.Authenticated, s.pgStopConversation)
	s.handle(mux, "GET /api/conversations/{id}/messages/{seq}", perm.Authenticated, s.pgConversationMsgDetail)
	s.handle(mux, "GET /api/conversations/{id}/target-pins", perm.Authenticated, s.convListTargetPins)
	s.handle(mux, "POST /api/conversations/{id}/target-pins/{pid}/revoke", perm.Authenticated, s.convRevokeTargetPin)

	s.handle(mux, "GET /api/agents", perm.Authenticated, s.pgListAgents)
	s.handle(mux, "POST /api/agents", perm.Admin, s.pgCreateAgent)
	s.handle(mux, "GET /api/agents/{key}", perm.Authenticated, s.pgGetAgent)
	s.handle(mux, "PATCH /api/agents/{key}", perm.Admin, s.pgUpdateAgent)
	s.handle(mux, "DELETE /api/agents/{key}", perm.Admin, s.pgDeleteAgent)
	s.handle(mux, "PUT /api/agents/{key}/config", perm.Admin, s.pgSaveAgentConfig)
	s.handle(mux, "PUT /api/agents/{key}/prompt", perm.Admin, s.pgSavePrompt)
	s.handle(mux, "POST /api/agents/{key}/prompt/reset", perm.Admin, s.pgResetPrompt)
	s.handle(mux, "PUT /api/agents/{key}/wrapup", perm.Admin, s.pgSaveWrapup)
	s.handle(mux, "POST /api/agents/{key}/wrapup/reset", perm.Admin, s.pgResetWrapup)
	s.handle(mux, "PUT /api/agents/{key}/wrapup/task-timeout", perm.Admin, s.pgSaveTaskTimeoutWrapup)
	s.handle(mux, "POST /api/agents/{key}/wrapup/task-timeout/reset", perm.Admin, s.pgResetTaskTimeoutWrapup)
	s.handle(mux, "GET /api/agents/{key}/triggers", perm.Authenticated, s.pgListTriggers)
	s.handle(mux, "POST /api/agents/{key}/triggers", perm.Admin, s.pgCreateTrigger)
	s.handle(mux, "PATCH /api/triggers/{id}", perm.Admin, s.pgUpdateTrigger)
	s.handle(mux, "DELETE /api/triggers/{id}", perm.Admin, s.pgDeleteTrigger)
	s.handle(mux, "GET /api/agents/{key}/prompts", perm.Authenticated, s.pgListPromptVersions)
	s.handle(mux, "GET /api/agents/{key}/variables", perm.Authenticated, s.pgPromptVars)
	s.handle(mux, "POST /api/agents/{key}/prompt/preview", perm.Admin, s.pgPreviewPrompt)
	s.handle(mux, "GET /api/agents/{key}/visibility", perm.Authenticated, s.pgGetAgentVisibility)
	s.handle(mux, "PUT /api/agents/{key}/visibility", perm.Admin, s.pgSetAgentVisibility)
	// built-in tool catalog (description/param defaults editable, bound per agent; key and handler live in code)
	s.handle(mux, "GET /api/tools", perm.Authenticated, s.pgListTools)
	s.handle(mux, "PUT /api/tools/{key}", perm.Admin, s.pgUpdateTool)
	s.handle(mux, "POST /api/tools/custom", perm.Admin, s.pgCreateCustomTool)
	s.handle(mux, "POST /api/tools/custom/test", perm.Admin, s.pgTestCustomTool)
	s.handle(mux, "PUT /api/tools/custom/{key}", perm.Admin, s.pgUpdateCustomTool)
	s.handle(mux, "DELETE /api/tools/custom/{key}", perm.Admin, s.pgDeleteCustomTool)
	s.handle(mux, "POST /api/settings/python/detect", perm.Admin, s.pgDetectPython)
	s.handle(mux, "POST /api/tools/{key}/reset", perm.Admin, s.pgResetTool)
	// MCP CRUD
	s.handle(mux, "GET /api/mcp", perm.Admin, s.pgListMCP)
	s.handle(mux, "POST /api/mcp", perm.Admin, s.pgSaveMCP)
	s.handle(mux, "DELETE /api/mcp/{id}", perm.Admin, s.pgDeleteMCP)
	s.handle(mux, "GET /api/mcp/{id}/tools", perm.Admin, s.pgMCPTools)
	s.handle(mux, "POST /api/mcp/{id}/refresh", perm.Admin, s.pgRefreshMCP)
	// asset sync — ScopeSentry data source
	s.handle(mux, "GET /api/sync/scopesentry/status", perm.Authenticated, s.syncSSStatus)
	s.handle(mux, "POST /api/sync/scopesentry/datasource", perm.Admin, s.syncSSDatasource)
	s.handle(mux, "GET /api/sync/scopesentry/projects", perm.Authenticated, s.syncSSProjects)
	s.handle(mux, "GET /api/sync/scopesentry/tasks", perm.Authenticated, s.syncSSTasks)
	s.handle(mux, "POST /api/sync/scopesentry/sync", perm.Authenticated, s.syncSSRun)
	// Skill CRUD (filesystem)
	s.handle(mux, "GET /api/skills", perm.Authenticated, s.fsListSkills)
	s.handle(mux, "POST /api/skills", perm.Admin, s.fsCreateSkill)
	s.handle(mux, "POST /api/skills/upload", perm.Admin, s.fsUploadSkill)
	s.handle(mux, "DELETE /api/skills/{name}", perm.Admin, s.fsDeleteSkill)
	s.handle(mux, "GET /api/skills/missing", perm.Authenticated, s.fsMissingSkills)   // names of skills that were invoked but do not exist
	s.handle(mux, "GET /api/skills/{name}/usage", perm.Authenticated, s.fsSkillUsage) // recent invocations of one skill
	s.handle(mux, "PUT /api/skills/{name}/meta", perm.Admin, s.fsUpdateSkillMeta)
	s.handle(mux, "POST /api/skills/{name}/dirs", perm.Admin, s.fsCreateDir)
	s.handle(mux, "GET /api/skills/{name}/files", perm.Authenticated, s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	s.handle(mux, "GET /api/skills/{name}/files/{file...}", perm.Authenticated, s.fsReadFile)
	s.handle(mux, "PUT /api/skills/{name}/files/{file...}", perm.Admin, s.fsWriteFile)
	s.handle(mux, "DELETE /api/skills/{name}/files/{file...}", perm.Admin, s.fsDeletePath)
	// MCP resource-side visibility (more specific skill routes match first)
	s.handle(mux, "GET /api/visibility/{kind}/{id}", perm.Authenticated, s.pgResourceVisibility)
	s.handle(mux, "POST /api/visibility/toggle", perm.Admin, s.pgToggleVisibility)
	// Skill visibility (by name, more specific, takes priority over the wildcard routes above)
	s.handle(mux, "GET /api/visibility/skill/{name}", perm.Authenticated, s.pgSkillVisibility)
	s.handle(mux, "POST /api/visibility/skill/toggle", perm.Admin, s.pgToggleSkillVisibility)
	// LLM multi-profile
	s.handle(mux, "GET /api/llm/profiles", perm.Admin, s.pgListProfiles)
	s.handle(mux, "POST /api/llm/profiles", perm.Admin, s.pgSaveProfile)
	s.handle(mux, "DELETE /api/llm/profiles/{id}", perm.Admin, s.pgDeleteProfile)
	s.handle(mux, "POST /api/llm/profiles/active", perm.Admin, s.pgActivateProfile)
	s.handle(mux, "POST /api/llm/profiles/reload", perm.Admin, s.pgReloadActiveProfile)
	s.handle(mux, "GET /api/llm/retry-policy", perm.Admin, s.pgGetLLMRetryPolicy)
	s.handle(mux, "POST /api/llm/retry-policy", perm.Admin, s.pgSaveLLMRetryPolicy)
	s.handle(mux, "GET /api/llm/pool", perm.Admin, s.pgLLMPoolStatus)
	s.handle(mux, "POST /api/llm/pool/reset", perm.Admin, s.pgLLMPoolReset)
	s.handle(mux, "POST /api/llm/models", perm.Admin, s.pgListModels)

	// interception rule management
	s.handle(mux, "GET /api/intercept/rules", perm.Authenticated, s.interceptListRules)
	s.handle(mux, "POST /api/intercept/rules", perm.Admin, s.interceptCreateRule)
	s.handle(mux, "PUT /api/intercept/rules/{id}", perm.Admin, s.interceptUpdateRule)
	s.handle(mux, "DELETE /api/intercept/rules/{id}", perm.Admin, s.interceptDeleteRule)
	s.handle(mux, "POST /api/intercept/rules/{id}/toggle", perm.Admin, s.interceptToggleRule)

	// capture-proxy rewrite rule management (stored and compiled; not applied by the proxy yet)
	s.handle(mux, "GET /api/traffic/rewrite-rules", perm.Authenticated, s.rewriteListRules)
	s.handle(mux, "POST /api/traffic/rewrite-rules", perm.Admin, s.rewriteCreateRule)
	s.handle(mux, "PUT /api/traffic/rewrite-rules/{id}", perm.Admin, s.rewriteUpdateRule)
	s.handle(mux, "DELETE /api/traffic/rewrite-rules/{id}", perm.Admin, s.rewriteDeleteRule)
	s.handle(mux, "POST /api/traffic/rewrite-rules/{id}/toggle", perm.Admin, s.rewriteToggleRule)
	// Proxy pool (#545): stored candidates for the global proxy; activating one
	// sets it, checking one probes it (stored entries only).
	s.handle(mux, "GET /api/proxy-pool", perm.Admin, s.proxyPoolList)
	s.handle(mux, "POST /api/proxy-pool", perm.Admin, s.proxyPoolCreate)
	s.handle(mux, "PATCH /api/proxy-pool/{id}", perm.Admin, s.proxyPoolUpdate)
	s.handle(mux, "DELETE /api/proxy-pool/{id}", perm.Admin, s.proxyPoolDelete)
	s.handle(mux, "POST /api/proxy-pool/{id}/activate", perm.Admin, s.proxyPoolActivate)
	s.handle(mux, "POST /api/proxy-pool/{id}/check", perm.Admin, s.proxyPoolCheck)

	// capture-proxy constrained Go tampering hooks (P4.2, operator-only, opt-in via ARTEX_TAMPER_HOOKS_ENABLED)
	s.handle(mux, "GET /api/traffic/hooks", perm.Authenticated, s.tamperListHooks)
	s.handle(mux, "POST /api/traffic/hooks", perm.Admin, s.tamperCreateHook)
	s.handle(mux, "PUT /api/traffic/hooks/{id}", perm.Admin, s.tamperUpdateHook)
	s.handle(mux, "DELETE /api/traffic/hooks/{id}", perm.Admin, s.tamperDeleteHook)
	s.handle(mux, "POST /api/traffic/hooks/{id}/toggle", perm.Admin, s.tamperToggleHook)
	s.handle(mux, "GET /api/traffic/hooks/{id}/versions", perm.Authenticated, s.tamperListHookVersions)
	s.handle(mux, "POST /api/traffic/hooks/{id}/rollback", perm.Admin, s.tamperRollbackHook)
	s.handle(mux, "POST /api/traffic/hooks/dry-run", perm.Admin, s.tamperDryRunHook)

	// asset interception rule management (global blocklist: domains/IPs/URLs/CIDRs)
	s.handle(mux, "GET /api/asset-intercept/rules", perm.Authenticated, s.assetInterceptListRules)
	s.handle(mux, "POST /api/asset-intercept/rules", perm.Admin, s.assetInterceptCreateRule)
	s.handle(mux, "PUT /api/asset-intercept/rules/{id}", perm.Admin, s.assetInterceptUpdateRule)
	s.handle(mux, "DELETE /api/asset-intercept/rules/{id}", perm.Admin, s.assetInterceptDeleteRule)
	s.handle(mux, "POST /api/asset-intercept/rules/{id}/toggle", perm.Admin, s.assetInterceptToggleRule)

	s.handle(mux, "GET /api/intercept/pending", perm.Authenticated, s.interceptListPending)
	s.handle(mux, "GET /api/intercept/pending/count", perm.Authenticated, s.interceptPendingCount)
	s.handle(mux, "GET /api/intercept/pending/{id}", perm.Authenticated, s.interceptGetOne)
	s.handle(mux, "POST /api/intercept/pending/{id}/decide", perm.Authenticated, s.interceptDecide)
	s.handle(mux, "POST /api/intercept/pending/batch-decide", perm.Authenticated, s.interceptBatchDecide)
	s.handle(mux, "POST /api/intercept/pending/{id}/always-allow", perm.Admin, s.interceptAlwaysAllow) // creates an argv allow rule; the request stays pending
	s.handle(mux, "GET /api/intercept/history", perm.Authenticated, s.interceptHistory)
	s.handle(mux, "GET /api/intercept/history/{id}", perm.Authenticated, s.interceptDetail)
	s.handle(mux, "GET /api/intercept/history/{id}/execution", perm.Authenticated, s.interceptExecution)
	s.handle(mux, "GET /api/intercept/task/{taskID}", perm.Authenticated, s.interceptListTaskItems)
	s.handle(mux, "GET /api/intercept/task/{taskID}/pending-summary", perm.Authenticated, s.interceptTaskPendingSummary)
	s.handle(mux, "GET /api/intercept/tool-config", perm.Authenticated, s.interceptGetToolConfig)
	s.handle(mux, "PUT /api/intercept/tool-config", perm.Admin, s.interceptSetToolConfig)
	s.handle(mux, "GET /api/target-gate/exemptions", perm.Authenticated, s.targetGateGetExemptions)
	s.handle(mux, "PUT /api/target-gate/exemptions", perm.Admin, s.targetGateSetExemptions)
	s.handle(mux, "GET /api/target-gate/exemptions/history", perm.Authenticated, s.targetGateExemptionHistory)
	s.handle(mux, "GET /api/target-gate/posture", perm.Authenticated, s.targetGatePosture)
	s.handle(mux, "GET /api/intercept/judge", perm.Authenticated, s.interceptGetJudgeConfig)
	s.handle(mux, "PUT /api/intercept/judge", perm.Admin, s.interceptSetJudgeConfig)
	s.handle(mux, "GET /api/intercept/judge/usage", perm.Authenticated, s.interceptJudgeUsage) // cumulative token usage of fallback approval

	return mux
}

func (s *Server) Handler() http.Handler {
	return s.handlerFor(s.apiRoutes())
}

// handlerFor builds the production handler around an API mux. Handler uses
// it with the real route table; tests use it with their own routes, so they
// exercise the same chain.
func (s *Server) handlerFor(mux *apiMux) http.Handler {
	// /api/* goes through CORS, JWT and the route permission check (routes.go);
	// everything else is served by the embedded frontend (public — auth is
	// enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	securedAPI := cors(s.requireAuth(s.requirePerm(mux)))
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set no-store before auth so live security data and 401/503 responses
		// cannot be reused from a browser or proxy cache.
		if r.URL.Path == "/api/target-gate/posture" {
			w.Header().Set("Cache-Control", "no-store")
		}
		// Model timings and capabilities also vary with the caller's login.
		if r.URL.Path == "/api/llm/telemetry" || r.URL.Path == "/api/health" {
			w.Header().Set("Cache-Control", "no-store")
		}
		securedAPI.ServeHTTP(w, r)
	})
	root := http.NewServeMux()
	root.Handle("/api/", api)
	webui := s.webuiHandler()
	root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Document-only headers; the shared ones come from securityHeaders.
		consoleHeaders(w.Header())
		webui.ServeHTTP(w, r)
	})
	return s.securityHeaders(limitRequestBody(root))
}

// --- handlers ---

// health answers without a token (requireAuth exempts it), but only a caller
// with a valid session gets the service name and version; the web UI's
// preferences panel reads the version, and sends its token.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if _, err := s.authenticate(r); err != nil {
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	out := map[string]any{"ok": true, "service": "artex", "version": BuildVersion, "build": currentBuildInfo(BuildVersion, BuildCommit)}
	out["capabilities"] = map[string]bool{"model_telemetry_v1": true}
	// The web UI shows a banner on every page for a degraded isolation (isolation.go).
	if s.isolation.Mode != "" {
		out["isolation"] = s.isolation
	}
	// Whether a hunt keeps to its scope without the target gate too (scopeguard.go).
	out["scope_guard"] = agent.NetworkGuarded()
	// Opt-in only (ARTEX_UPDATE_CHECK); off, this returns "" without any request.
	// AutoAR ships its own copy, so the upstream releases never matter there.
	if s.autoar == nil {
		if latest := updates.newerVersion(r.Context(), time.Now(), BuildVersion); latest != "" {
			out["latest_version"] = latest
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		log.Printf("[tasks] list metrics query failed — metrics zeroed: %v", err)
	}
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	// company keeps the tasks scoped to that company (the sidebar switcher). A
	// non-numeric id, or one no task is scoped to, returns an empty list.
	companyParam := strings.TrimSpace(r.URL.Query().Get("company"))
	companyID, companyErr := strconv.ParseInt(companyParam, 10, 64)
	// goal=excerpt cuts long goals, for clients that poll the list.
	excerpt := r.URL.Query().Get("goal") == "excerpt" && s.secretMasker(r, "") == nil // AutoAR: a cut secret is not recognised
	dtos := make([]TaskDTO, 0, len(list))
	opensHosts, bugHunts, noAccounts := s.opensHosts(r.Context()), s.bugHunts(r.Context()), s.noAccountsHunts(r.Context()) // AutoAR
	for _, t := range list {
		if companyParam != "" && (companyErr != nil || !slices.Contains(t.lifecycleSnapshot().CompanyIDs, companyID)) {
			continue
		}
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		dto.AutoOpenHosts, dto.BugHunt, dto.NoAccounts = opensHosts[t.ID], bugHunts[t.ID], noAccounts[t.ID]
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		s.applyTaskMetrics(&dto, t, metrics[t.ExpID])
		if excerpt {
			excerptGoal(&dto)
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

// applyTaskMetrics fills the aggregate DTO fields (tokens, goal progress,
// running intents, findings, last activity) from the list-metrics query so the
// detail and list endpoints report identical numbers. A zero metric leaves the
// DTO zeroed, which is why callers log the query error instead of assuming it.
func (s *Server) applyTaskMetrics(dto *TaskDTO, t *Task, metric db.TaskListMetrics) {
	dto.Tokens = tokenTotalDTO(metric.Tokens)
	dto.Cost = s.huntCost(t.ID) // AutoAR
	// prefer the live in-memory heartbeat (fresher) and fall back to the
	// persisted max activity time (survives restarts) for run-duration display.
	dto.LastActivity = metric.LastActivity
	if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
		dto.LastActivity = live
	}
	dto.GoalsTotal = metric.Goals.Total
	dto.GoalsMet = metric.Goals.Met
	dto.InFlight = metric.RunningIntents
	dto.Findings = FindingSeverityDTO{
		Critical: metric.Findings.Critical,
		High:     metric.Findings.High,
		Medium:   metric.Findings.Medium,
		Low:      metric.Findings.Low,
	}
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// A task can be visible before bootstrap creates its goals. Viewing it
	// may wake admitted loops, but must never start them ahead of admission.
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued && s.engine.Started(t.ID) {
		t.nudge()
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers);
// resume_planning clears the planner recovery state of a running task.
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "resume_planning" {
		writeErr(w, 400, "action must be pause|resume|resume_planning")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot control intents")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // required for cancel (delete): deletion reason
		Mode   string `json:"mode"`   // cancel only: soft (default, soft delete) | hard (real delete, cascades away exclusively-owned descendants)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent re-runs an intent that did not succeed (blocked/exhausted/stopped): it is set back to open, the worker
// re-claims it and runs from scratch (facts/findings/assets already written back to the graph are kept); a terminal/paused task is revived as a side effect.
// Powers "click continue on an errored work" — one-click retry after network/LLM jitter caused a blocked state.
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	if err := s.checkSandboxCleanup(t.ID); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s intent #%d reopened (rerun)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked batch-reruns every blocked intent of this task (handy for one-click retry of the many blocked
// intents one network/LLM disconnection leaves behind), setting them back to open and reviving the task; returns how many were reopened.
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot rerun intents")
		return
	}
	defer s.engine.decInflight(t.ID)
	if err := s.checkSandboxCleanup(t.ID); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s batch-reopened %d blocked intents", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            maskedSecret(s.llmCfg.Proxy),
		"proxy_set":        s.llmCfg.Proxy != "",
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key on its saved route.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
		CustomHeaders   string  `json:"custom_headers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if isMaskedSecret(req.Proxy) { // getLLM returns the proxy masked: keep the current one
		s.cfgMu.Lock()
		req.Proxy = s.llmCfg.Proxy
		s.cfgMu.Unlock()
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	cfg.CustomHeaders = req.CustomHeaders
	agent.ApplyOpenAIDefaults(&cfg)
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	// This endpoint always edits the profile named "default", which can
	// differ from the active provider. Check the submitted key before any
	// fallback, including for formats where a key is optional.
	stored, err := s.m.pg.ProfileByName("default")
	if err != nil {
		writeErr(w, 500, "load provider settings failed: "+err.Error())
		return
	}
	sameRoute := stored != nil && sameLLMRoute(req.Provider, req.BaseURL, cfg.Proxy, stored.Format, stored.BaseURL, stored.Proxy)
	if stored != nil && !sameRoute && stored.APIKey != "" && cfg.APIKey == "" {
		writeErr(w, 400, db.ErrLLMProfileRouteKeyRequired.Error())
		return
	}
	if stored == nil {
		// First save can still import the current configuration on its own route.
		current, _ := s.currentLLMConfig()
		if sameLLMRoute(req.Provider, req.BaseURL, cfg.Proxy, current.Provider(), current.BaseURL, current.Proxy) {
			if cfg.APIKey == "" && cfg.NeedsAPIKey() {
				cfg.APIKey = current.APIKey
			}
			if cfg.CustomHeaders == "" && cfg.Format == agent.FormatBedrockGateway {
				cfg.CustomHeaders = current.CustomHeaders
			}
		}
	}
	profile := prepareLegacyLLMProfile(cfg, stored, sameRoute)
	if sameRoute {
		// Validate with the saved credentials without passing them back as replacements.
		if cfg.APIKey == "" {
			cfg.APIKey = strings.TrimSpace(stored.APIKey)
		}
		if cfg.CustomHeaders == "" && cfg.Format == agent.FormatBedrockGateway {
			cfg.CustomHeaders = stored.CustomHeaders
		}
	}
	// Keyless formats (Ollama) need no key; the others keep/require one.
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		writeErr(w, 400, "api_key required")
		return
	}
	// Same endpoint and proxy guard as a saved profile (checkModelRoute).
	if err := s.checkModelRoute(r.Context(), cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Validate the settings that will actually be saved, including affinity
	// overrides that this legacy request cannot express.
	cfg.Options, cfg.SessionHeaderKey = profile.Options, profile.SessionHeaderKey
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	id, err := s.m.pg.SaveProfile(profile)
	if errors.Is(err, db.ErrLLMProfileRouteKeyRequired) {
		writeErr(w, 400, err.Error())
		return
	}
	if err == nil {
		err = s.m.pg.SetActiveProfile(id)
	}
	if err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	// Build the runtime provider from the complete persisted configuration.
	// This also keeps global and profile-bound calls on the same settings.
	cfg, ok, err := s.reloadLLM(s.loadLLMConfig)
	if !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string  `json:"provider"`
		Model            string  `json:"model"`
		BaseURL          string  `json:"base_url"`
		Proxy            string  `json:"proxy"`
		APIKey           string  `json:"api_key"`
		ThinkingType     string  `json:"thinking_type"`
		ReasoningEffort  string  `json:"reasoning_effort"`
		ProfileID        *int64  `json:"profile_id"`         // passed when testing a stored profile: if api_key is empty, its stored key is used
		Streaming        *bool   `json:"streaming"`          // omitted = streaming, the same defaults as when saving a profile
		SessionHeaderKey *string `json:"session_header_key"` // non-empty = the test also sends this custom session header, with a one-off random session id as the value
		UserAgent        string  `json:"user_agent"`         // non-empty = the test overrides the User-Agent header with this value (mirrors production)
		CustomHeaders    string  `json:"custom_headers"`
		// Which request key carries the output cap (openai format only): "" = max_tokens,
		// "max_completion_tokens" = the newer key. Omitted (nil) = the stored profile's choice.
		MaxTokensField        *string `json:"max_tokens_field"`
		RequestTimeoutSeconds *int    `json:"request_timeout_seconds"`
		ExtraBody             *string `json:"extra_body"`
		SessionHeaderMode     *string `json:"session_header_mode"`
		SessionRecoveryMode   *string `json:"session_recovery_mode"`
		PromptCacheKeyMode    *string `json:"prompt_cache_key_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// A stored profile must be tested AS STORED: the list-view test button
	// sends only profile_id, and ConfigFrom's defaults for an empty
	// provider/base_url point at the canonical provider endpoint, sending this
	// profile's key to the wrong host (the stored-key 401s). Fill whatever the
	// form left empty from the row first; explicit form values still win.
	var stored *db.LLMProfile
	savedOnly := req.ProfileID != nil && strings.TrimSpace(req.Provider) == "" && strings.TrimSpace(req.Model) == ""
	if req.ProfileID != nil {
		p, err := s.m.pg.ProfileByID(*req.ProfileID)
		// A saved-profile retest must never fall back to a different profile.
		if savedOnly && (err != nil || p == nil) {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "saved profile unavailable"})
			return
		}
		if err == nil {
			stored = p
		}
	}
	useStoredDefault := savedOnly && stored != nil && stored.BaseURL == agent.DefaultOllamaBaseURL &&
		strings.TrimSpace(req.BaseURL) == "" && strings.TrimSpace(req.Proxy) == ""
	if isMaskedSecret(req.Proxy) { // the form echoes the masked proxy: test with the stored one
		req.Proxy = ""
		if stored == nil {
			s.cfgMu.Lock()
			req.Proxy = s.llmCfg.Proxy
			s.cfgMu.Unlock()
		}
	}
	if stored != nil {
		if strings.TrimSpace(req.Provider) == "" {
			req.Provider = stored.Format
		}
		if strings.TrimSpace(req.Model) == "" {
			req.Model = stored.Model
		}
		if strings.TrimSpace(req.BaseURL) == "" {
			req.BaseURL = stored.BaseURL
		}
		if strings.TrimSpace(req.Proxy) == "" {
			req.Proxy = stored.Proxy
		}
		if req.Streaming == nil {
			st := stored.Streaming
			req.Streaming = &st
		}
		if strings.TrimSpace(req.ThinkingType) == "" {
			req.ThinkingType = stored.ThinkingType
		}
		if strings.TrimSpace(req.ReasoningEffort) == "" {
			req.ReasoningEffort = stored.ReasoningEffort
		}
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// Likewise, the streaming mode follows that profile's choice: endpoints supporting only one of the two channels must fail
	// here already, instead of discovering mid-conversation that "the profile that passed the test cannot run at all".
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	cfg.RequestTimeout = time.Duration(profileTimeoutSeconds(req.RequestTimeoutSeconds, stored)) * time.Second
	// The output-cap key follows the profile as well: OpenAI reasoning models reject
	// max_tokens with unsupported_parameter, so a profile set to max_completion_tokens
	// must be tested with that key, or the test 400s while conversations would work.
	// Same normalization as saving a profile: only openai + the known value survives.
	if req.MaxTokensField != nil {
		cfg.MaxTokensField = strings.TrimSpace(*req.MaxTokensField)
	} else if stored != nil {
		cfg.MaxTokensField = stored.MaxTokensField
	}
	if cfg.Format != llm.FormatOpenAI || cfg.MaxTokensField != llm.MaxTokensFieldCompletion {
		cfg.MaxTokensField = ""
	}
	agent.ApplyOpenAIDefaults(&cfg)
	cfg.ExtraBody = resolveExtraBody(req.ExtraBody, stored,
		stored != nil && sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy))
	extra, err := agent.ParseExtraBody(cfg.ExtraBody)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(extra) > 0 && cfg.Format != llm.FormatOpenAIResponses {
		writeErr(w, 400, "extra arguments require the OpenAI Responses format")
		return
	}
	// The custom session header name follows that profile too: when non-empty, the test request also sends it (value is a one-off random session id,
	// see TestConnection). Endpoints like opencode zen that mandate x-opencode-session return
	// 400 without it, so the test path must send it too — otherwise "chat works, test 400s".
	key, opts, affinityErr := resolveAffinityInput(affinityInput{req.SessionHeaderKey, req.SessionHeaderMode, req.SessionRecoveryMode, req.PromptCacheKeyMode}, stored)
	if affinityErr != nil {
		writeErr(w, 400, affinityErr.Error())
		return
	}
	cfg.SessionHeaderKey, cfg.Options = key, opts

	// The custom User-Agent follows the profile too, so the test request uses the
	// exact UA a real conversation would; the form value wins, else the stored one.
	cfg.UserAgent = strings.TrimSpace(req.UserAgent)
	if stored != nil && cfg.UserAgent == "" {
		cfg.UserAgent = strings.TrimSpace(stored.UserAgent)
	}
	// Same rule as saving a profile: a value with control characters or over the
	// length cap never reaches the wire, not even from the test button.
	ua, err := agent.ValidateUserAgent(cfg.UserAgent)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg.UserAgent = ua
	cfg.CustomHeaders = req.CustomHeaders
	if stored != nil && cfg.CustomHeaders == "" && sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy) {
		cfg.CustomHeaders = stored.CustomHeaders
	}
	if _, err := agent.ParseBedrockGatewayHeaders(cfg.CustomHeaders); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Ollama gateways may have an optional profile key. Never substitute
	// the global key for a keyless profile.
	if savedOnly && cfg.Format == agent.FormatOllama && stored != nil && cfg.APIKey == "" &&
		sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy) {
		cfg.APIKey = strings.TrimSpace(stored.APIKey)
	}
	if cfg.NeedsAPIKey() {
		// API key resolution precedence: form input > the named profile's stored key > the global config's key.
		// A stored profile's key is never sent back to the browser, so the form is empty when testing a stored profile and the key comes from the DB.
		// Saved credentials follow only their saved endpoint and proxy. An HTTP
		// proxy can observe a plaintext gateway request even when its URL is unchanged.
		withheld := false
		if stored != nil && cfg.APIKey == "" {
			if sameLLMCredentialRoute(cfg, stored.Format, stored.BaseURL, stored.Proxy) {
				// Trim like ConfigFrom does for form values: a key stored with
				// surrounding whitespace runs fine in conversations (the runtime
				// path re-trims) but would be sent raw here and fail auth.
				cfg.APIKey = strings.TrimSpace(stored.APIKey)
			} else {
				withheld = true
			}
		}
		if cfg.APIKey == "" && !savedOnly {
			s.cfgMu.Lock()
			global := s.llmCfg
			s.cfgMu.Unlock()
			if global.APIKey != "" {
				if sameLLMCredentialRoute(cfg, global.Provider(), global.BaseURL, global.Proxy) {
					cfg.APIKey = global.APIKey
					if cfg.CustomHeaders == "" {
						cfg.CustomHeaders = global.CustomHeaders
					}
				} else {
					withheld = true
				}
			}
		}
		if cfg.APIKey == "" {
			msg := "no API key provided"
			if withheld {
				msg = "no API key provided: the saved key is only sent through its saved endpoint and proxy; enter the key to test a different base URL, provider, or proxy"
			}
			writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
			return
		}
	}
	// The test sends a real request to the base URL and proxy the form names and
	// returns the reply or the error text. Same guard as POST /api/llm/models:
	// both URLs are validated before anything is sent (only public addresses,
	// or an exact host:port listed in ARTEX_LLM_PRIVATE_ENDPOINTS), and every
	// connection and redirect goes through it, so the button cannot reach
	// loopback, private or instance-metadata addresses.
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if p := strings.TrimSpace(cfg.Proxy); p != "" {
		if proxyURL, err = guard.validateURL(r.Context(), p, "proxy"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	if isDefaultOllama(cfg) && (strings.TrimSpace(req.BaseURL) == "" || useStoredDefault) {
		guard.allowDefaultOllama()
	} else if strings.TrimSpace(cfg.BaseURL) != "" {
		if _, err := guard.validateURL(r.Context(), cfg.BaseURL, "endpoint"); err != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	transport := s.modelTransport(guard, proxyURL)
	transport.ResponseHeaderTimeout, _ = cfg.ResponseTimeouts()
	defer transport.CloseIdleConnections()
	cfg.HTTPTransport = transport
	if s.autoar != nil && proxyURL == nil {
		cfg.HTTPTransport = autoarTransport{s: s, base: transport}
	}
	cfg.RedirectPolicy = guard
	// Retry params do [not] go into the connection test: the test has a 30s hard timeout, and stacking the configured retry counts/long intervals on top
	// would only turn a perfectly usable endpoint into a "timeout failure". The test asks "does this endpoint work at all"; retry pacing
	// is a runtime concern.
	lat, reply, err := agent.TestConnection(s.chatModelCaller(withStarter(r.Context(), requestStarter(r)), ""), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// Return the model's actual reply so a "passed" test has evidence: you can see it really spoke, not just an HTTP 200.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
		"request_timeout_seconds": int(cfg.RequestTimeout / time.Second),
		"policy":                  func() llmpolicy.Policy { p, _ := cfg.CachePolicy(); return p }(),
	})
}

// sameLLMEndpoint reports whether two provider/base URL pairs resolve to the same
// endpoint after ConfigFrom's normalization (trimmed, endpoint suffix stripped;
// an empty base URL means the provider's canonical host). A saved API key may only
// be sent when the request's endpoint matches the one it was saved for.
func sameLLMEndpoint(provA, baseA, provB, baseB string) bool {
	a := agent.ConfigFrom(provA, "", baseA, "", "")
	b := agent.ConfigFrom(provB, "", baseB, "", "")
	return a.Format == b.Format && a.BaseURL == b.BaseURL
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type createTaskReq struct {
	Name                 string   `json:"name,omitempty"` // optional task name; omitted/empty = unnamed
	CategoryID           *int64   `json:"category_id,omitempty"`
	Description          string   `json:"description"`
	Goal                 string   `json:"goal"`
	LLMProfileID         *int64   `json:"llm_profile_id,omitempty"`  // the LLM profile to run this task on; omitted/null = use the active profile
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"` // ordered task-level profile chain; the first entry takes effect initially
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"` // direct, read-only inherited source tasks
	CompanyIDs           []int64  `json:"company_ids,omitempty"`     // links the company scope and snapshots its current assets; does not copy assets or force intent generation
	TimeoutSeconds       int      `json:"timeout_seconds"`
	LLMRotate            *bool    `json:"llm_rotate"`                      // distribute worker intents across the ordered profiles
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds"`          // planner heartbeat interval (seconds); 0/omitted = default 600 (10min); lower values are raised to the floor, ARTEX_MIN_PLAN_HEARTBEAT_S (default 600, at least 60)
	PlanQuietMode        *bool    `json:"plan_quiet_mode,omitempty"`       // planner quiet-mode switch (#86); omitted = default on (off in ctf mode); false = edge rounds always plan
	TargetGate           *bool    `json:"target_gate,omitempty"`           // approval gate for asset targets; omitted/null defaults ON for scoped tasks (company_ids or intercept_rules) and OFF otherwise; pass false to explicitly opt out
	Turbo                *bool    `json:"turbo,omitempty"`                 // Turbo mode: approval requests of the task are accepted automatically and recorded as decided by turbo; omitted/null/true = on, false = off. It does not change target_gate, block rules or sandbox egress.
	SeedFirstIntent      *bool    `json:"seed_first_intent,omitempty"`     // issue one seed intent at creation (content = description + goal) so a worker can start right away without waiting for the first planner round; omitted/null = default off, the standard plan-then-execute flow. Pass true explicitly to enable (for CTF tasks often solved in one work, this skips the pre-start planner round).
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"`      // asset coverage feature; omitted/null = default on (true). false = disables coverage calculation/display/auto-accumulated scope + hides add_task_scope/list_untested_assets. company links are unaffected.
	TaskMode             string   `json:"task_mode,omitempty"`             // "goal" (default), "coverage" (Active-SLAM frontier mode) or "ctf" (isolated lab or benchmark: no pacing rules for production targets, see docs/ctf-mode.md)
	WorkerMemoryProfile  string   `json:"worker_memory_profile,omitempty"` // immutable task worker memory profile: standard (default) or heavy
	// SkipGoalDecomposition makes the goal, as typed, the single goal of the task, without
	// the model call that decomposes it. Omitted = false (true in ctf mode).
	SkipGoalDecomposition *bool `json:"skip_goal_decomposition,omitempty"`
	// EscalationLLMProfileID: the LLM profile that takes over the task's workers, and single
	// planning rounds, after repeated dead ends (stall escalation). Omitted = ARTEX_ESCALATION_LLM_PROFILE, 0 = off.
	EscalationLLMProfileID *int64 `json:"escalation_llm_profile_id,omitempty"`
	// HypothesisBranches: how many workers with different angles compete on a stuck
	// objective, 2 or 3. Omitted = ARTEX_HYPOTHESIS_TOURNAMENT, 0 = off.
	HypothesisBranches *int `json:"hypothesis_branches,omitempty"`
	// BootstrapGraceSeconds: how long the seed intent works alone before its own writes
	// wake the planner, 0 (default) to 600. It has no effect without seed_first_intent.
	BootstrapGraceSeconds int      `json:"bootstrap_grace_seconds,omitempty"`
	CoverageProfile       string   `json:"coverage_profile,omitempty"` // built-in profile: web_api, auth_access, recon_surface
	CoverageRiskClasses   []string `json:"coverage_risk_classes,omitempty"`
	// InterceptRules: task-level asset interception/allow rules (entered at creation, stored in task_intercept_rules, never the global table).
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	// Credentials: test accounts declared at creation (#3). An empty password means
	// "agent generates": the agent registers that account and records it back.
	Credentials []taskCredentialReq `json:"credentials,omitempty"`
	taskStartReq
	// StartedBy and StartedByRole name the AutoAR user the task runs for. Read
	// only from AutoAR itself (role service); for others it is the signed-in user.
	StartedBy     string `json:"started_by,omitempty"`
	StartedByRole string `json:"started_by_role,omitempty"`
	// Workers is how many workers the task may have at once; 0 = the global setting.
	Workers int `json:"workers,omitempty"`
	// Identity is what every request of the task carries (request_identity.go).
	Identity *intercept.Identity `json:"identity,omitempty"`
}

// maxTaskWorkers bounds createTaskReq.Workers.
const maxTaskWorkers = 20

type taskCredentialReq struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`

	// Optional: password holds another kind of secret (db.TaskSecretKinds).
	SecretKind string `json:"secret_kind,omitempty"`
	SPN        string `json:"spn,omitempty"`
	ExpiresAt  string `json:"expires_at,omitempty"` // RFC 3339
}

func (c taskCredentialReq) input() (db.TaskCredentialInput, error) {
	in := db.TaskCredentialInput{
		Domain: c.Domain, Username: c.Username, Password: c.Password,
		Source: "user", Note: c.Note,
		SecretKind: c.SecretKind, SPN: c.SPN,
	}
	if end := strings.TrimSpace(c.ExpiresAt); end != "" {
		at, err := time.Parse(time.RFC3339, end)
		if err != nil { // without the text: a secret may stand in its place
			return in, errors.New("expires_at must be RFC 3339, e.g. 2026-12-29T18:00:00Z")
		}
		in.ExpiresAt = &at
	}
	return in, nil
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Workers < 0 || req.Workers > maxTaskWorkers {
		writeErr(w, 400, fmt.Sprintf("workers must be between 0 and %d", maxTaskWorkers))
		return
	}
	by, err := starterFor(r, req.StartedBy, req.StartedByRole)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	identity, err := identityForStore(req.Identity)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.AutoOpenHosts { // AutoAR
		if err := s.mayOpenHosts(r); err != nil {
			writeErr(w, openHostsStatus(err), err.Error())
			return
		}
	}
	req.by, req.from = s.approver(r), clientIP(r, s.trustedProxies) // AutoAR
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "Unnamed task"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if id := req.EscalationLLMProfileID; id != nil && *id != 0 {
		if err := s.validateTaskProfileIDs([]int64{*id}); err != nil {
			writeErr(w, 400, "escalation_llm_profile_id: "+err.Error())
			return
		}
	}
	if req.BootstrapGraceSeconds < 0 || req.BootstrapGraceSeconds > db.MaxBootstrapGraceSeconds {
		writeErr(w, 400, fmt.Sprintf("bootstrap_grace_seconds must be between 0 and %d", db.MaxBootstrapGraceSeconds))
		return
	}
	if n := req.HypothesisBranches; n != nil && *n != 0 && (*n < db.MinBranches || *n > db.MaxBranches) {
		writeErr(w, 400, fmt.Sprintf("hypothesis_branches must be 0 or between %d and %d", db.MinBranches, db.MaxBranches))
		return
	}
	if err := goalGateCheck(req.Goal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d not found", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rules: "+err.Error())
		return
	}
	workerMemoryProfile, err := db.NormalizeWorkerMemoryProfile(req.WorkerMemoryProfile)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.URL.Path == "/api/tasks-heavy" && workerMemoryProfile != db.WorkerMemoryProfileHeavy {
		writeErr(w, http.StatusBadRequest, "tasks-heavy requires worker_memory_profile=heavy")
		return
	}
	if err := s.checkSandboxWorkerMemoryProfile(r.Context(), workerMemoryProfile); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	credentials := make([]db.TaskCredentialInput, 0, len(req.Credentials))
	for _, c := range req.Credentials {
		if isMaskedSecret(c.Password) {
			writeErr(w, 400, "invalid credential for "+c.Domain+": the password is a masked placeholder")
			return
		}
		in, err := c.input()
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		credentials = append(credentials, in)
	}
	ctx := r.Context()
	if len(credentials) > 0 && len(req.CompanyIDs) > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	// Files attached in the new-task form were staged before this task existed, so
	// the description names a staging path no worker can reach. Promotion runs
	// inside creation, before the task is published to readers, so no request can
	// observe the staging path or race the rewrite.
	finalizeTask := func(t *Task) {
		taskID, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil || taskID <= 0 {
			return
		}
		if rewritten := s.promoteTaskUploads(taskID, t.Description); rewritten != t.Description {
			t.Description = rewritten
		}
	}
	t, err := s.m.createTaskWithContext(ctx, req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds, PlanQuietMode: s.planQuietMode(req.PlanQuietMode),
		CoverageEnabled:     req.CoverageEnabled,
		TaskMode:            req.TaskMode,
		WorkerMemoryProfile: workerMemoryProfile,
		CoverageProfile:     req.CoverageProfile,
		CoverageRiskClasses: req.CoverageRiskClasses,
		InterceptRules:      interceptRules,
		Credentials:         credentials,
		LLMRotate:           req.LLMRotate,
		TargetGate:          req.TargetGate,
		Turbo:               req.Turbo == nil || *req.Turbo,
		TurboChangedBy:      s.approver(r), TurboClientIP: clientIP(r, s.trustedProxies),
		StartedBy: by.User, StartedByRole: by.Role, Workers: req.Workers, Identity: identity,
		Launch: db.TaskLaunchOptions{EscalationLLMProfileID: req.EscalationLLMProfileID, BootstrapGraceSeconds: req.BootstrapGraceSeconds, HypothesisBranches: req.HypothesisBranches},
	}, finalizeTask)
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "task category not found or invalid")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "linked company not found or invalid")
			return
		}
		if errors.Is(err, db.ErrTaskCredentialInvalid) || errors.Is(err, db.ErrTaskSecretInvalid) || errors.Is(err, db.ErrTaskModeInvalid) || errors.Is(err, db.ErrCoverageProfileInvalid) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] created task #%s description=%q goal=%q", t.ID, req.Description, req.Goal)
	if err := s.prepareTask(t, req.taskStartReq); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The description is final now: promotion already ran before the task was
	// published, so the launch text and the task row carry the same paths.
	req.Description = t.Description
	// Seed exact-host operator scope from the operator-typed Goal before launchTask
	// starts workers, when no company or manual scope was supplied. A scope that came
	// with the call is all there is, also an empty one: AutoAR has programs whose
	// entries open nothing by themselves.
	if req.Scope == nil {
		s.seedInitialOperatorScope(t, req.Goal, len(req.CompanyIDs) > 0)
	}
	skipGoals := t.ctf()
	if req.SkipGoalDecomposition != nil {
		skipGoals = *req.SkipGoalDecomposition
	}
	// Shared post-create flow (seed + seed intent + background goal decomposition + engine.Run), reusing the same launchTask as spawn_task.
	// launchTask is async internally and never blocks the UI — goal decomposition visibly proceeds in the background.
	seedText := req.Description + " " + req.Goal
	if req.Scope != nil {
		seedText = req.Goal // AutoAR names the program's targets there; the description may link anywhere
	}
	seedFirst := req.SeedFirstIntent != nil && *req.SeedFirstIntent
	if s.seedFirstCheck(t, req.FirstCheck) && !skipGoals { // AutoAR: the rest is planned after it
		seedFirst = false
	}
	s.launchTask(t, seedText, seedFirst, skipGoals)
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	dto.AutoOpenHosts, dto.BugHunt, dto.NoAccounts = req.AutoOpenHosts, req.BugHunt, req.NoAccounts
	writeJSON(w, 201, dto)
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("invalid or duplicate LLM profile id")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// Any lifecycle state (including terminal) may edit the chain: after the task ends, main-agent conversations still run on it,
	// and not switching when the model is unavailable would lock interactions of finished tasks too.
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
		LLMRotate          *bool   `json:"llm_rotate"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active, req.LLMRotate)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"llm_rotate":            llmState.Rotate,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL               = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort            = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reIPv4PrefixedHost  = regexp.MustCompile(`\b(?:\d{1,3}\.){4}(?:[a-zA-Z0-9-]+\.)*(?:(?i:xn--)[a-zA-Z0-9-]+|[a-zA-Z]{2,})(?::\d{1,5})?(?:[/?#][^\s'"]*)?`)
	reNameContinues     = regexp.MustCompile(`^\.?[a-zA-Z0-9_-]`)
	reDomain            = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+(?:(?i:xn--)[a-zA-Z0-9-]+|[a-zA-Z]{2,}))(?::(\d{1,5}))?`)
	androidPkgContextRe = regexp.MustCompile("(?i)(?:^|[\\s(\"'`/,;])(?:android|package(?:\\s+(?:id|name))?|application(?:\\s*id)?|apk|app|bundle)\\s*[:=]?\\s*[\"'`]?$")
	privateLabTLDs      = map[string]bool{
		"local":     true,
		"localhost": true,
		"internal":  true,
		"lan":       true,
		"home":      true,
		"corp":      true,
		"intranet":  true,
		"private":   true,
		"test":      true,
		"example":   true,
		"invalid":   true,
		"arpa":      true,
		"lab":       true,
		"ctf":       true,
		"htb":       true,
		"thm":       true,
	}
	reverseDNSPrefixLabels = map[string]bool{
		"com": true,
		"org": true,
		"net": true,
		"io":  true,
		"edu": true,
		"gov": true,
		"mil": true,
	}
)

func hasWebDomainTLD(host string) bool {
	lastDot := strings.LastIndexByte(host, '.')
	if lastDot < 0 || lastDot == len(host)-1 {
		return false
	}
	tld := host[lastDot+1:]
	if privateLabTLDs[tld] {
		return true
	}
	if _, icann := publicsuffix.PublicSuffix(host); icann {
		return true
	}
	// Private PSL entries (e.g. github.io, herokuapp.com) report icann=false
	// for the full host even though their top-level label is an ICANN TLD.
	_, tldICANN := publicsuffix.PublicSuffix("a." + tld)
	return tldICANN
}

func looksLikeReverseDNSPackage(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return false
	}
	if !reverseDNSPrefixLabels[parts[0]] {
		return false
	}
	// A real subdomain like com.example.com ends in a generic web TLD.
	if reverseDNSPrefixLabels[parts[len(parts)-1]] {
		return false
	}
	return true
}

func isExcludedDomainCandidate(text string, hostStart, hostEnd int, host, portStr string, appScopes map[string]bool, androidTask bool) bool {
	if appScopes[host] {
		return true
	}
	before := text[:hostStart]
	after := text[hostEnd:]
	if strings.HasSuffix(before, "://") || strings.HasSuffix(before, "/") || strings.HasSuffix(before, `\`) {
		return true
	}
	if strings.HasPrefix(after, "/.") {
		return true
	}
	beforeLower := strings.ToLower(before)
	if strings.HasSuffix(beforeLower, "android:") || strings.HasSuffix(beforeLower, "package:") {
		return true
	}
	if portStr == "" {
		if !hasWebDomainTLD(host) {
			return true
		}
		if looksLikeReverseDNSPackage(host) && (androidTask || androidPkgContextRe.MatchString(before)) {
			return true
		}
	}
	return false
}

// trimURLTail drops sentence punctuation that free text puts after a URL
// ("Assess http://host:3000."). A closing bracket is dropped only when it has no
// opener in the URL, so "http://[::1]" keeps its "]".
func trimURLTail(s string) string {
	for s != "" {
		r, size := utf8.DecodeLastRuneInString(s)
		switch r {
		case '.', ',', ';', ':', '!', '?', '。', '，', '、', '；', '：', '！', '？', '”', '’':
		case ')', ']', '}', '>':
			open := string("([{<"[strings.IndexRune(")]}>", r)])
			if strings.Count(s, open) >= strings.Count(s, string(r)) {
				return s
			}
		default:
			return s
		}
		s = s[:len(s)-size]
	}
	return s
}

// maskIPv4PrefixedHosts blanks host names that start with an IPv4 address, such
// as 10.0.0.1.nip.io, with their port and path, so reIPPort finds no IP in them.
// The length stays the same, so indexes are valid in the original text. Ranges
// (10.0.0.1-20) are kept. With a single label after the address, only a port or
// a path and a real TLD make it a host (10.0.0.1.com:8080): 10.0.0.1.Then is a
// sentence and 10.0.0.1.md may be a file.
//
// A match after "@" (an email address), or one that ends inside a longer name
// (10.0.0.1.foo.com1), is kept too.
func maskIPv4PrefixedHosts(text string) string {
	masked := []byte(text)
	for _, r := range reIPv4PrefixedHost.FindAllStringIndex(text, -1) {
		m := text[r[0]:r[1]]
		host := m
		if i := strings.IndexAny(m, ":/?#"); i >= 0 {
			host = m[:i]
		}
		if strings.Count(host, ".") == 4 && (host == m || !hasWebDomainTLD(strings.ToLower(host))) {
			continue
		}
		if strings.HasSuffix(text[:r[0]], "@") || (host == m && reNameContinues.MatchString(text[r[1]:min(r[1]+2, len(text))])) {
			continue
		}
		for i := r[0]; i < r[1]; i++ {
			masked[i] = ' '
		}
	}
	return string(masked)
}

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	return parseTargetForTask(text, nil, false)
}

// parseTargetForTask extracts a web/network target from free text while
// skipping declared Android app scopes and Android package identifiers so they
// are never seeded as bogus web service/domain assets.
func parseTargetForTask(text string, appScopes map[string]bool, androidTask bool) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		m = trimURLTail(m)
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	masked := maskIPv4PrefixedHosts(text)
	var ip []int // the first valid IP
	for _, idx := range reIPPort.FindAllStringSubmatchIndex(masked, -1) {
		if net.ParseIP(text[idx[2]:idx[3]]) != nil {
			ip = idx
			break
		}
	}
	ipTarget := func() (string, string, int, bool) {
		port := 80
		if ip[4] >= 0 {
			port = portOr(text[ip[4]:ip[5]], 80)
		}
		return schemeForPort(port), text[ip[2]:ip[3]], port, true
	}
	// An IPv4-prefixed host before the IP is the target, as in parseInitialGoalTarget.
	if ip != nil && masked[:ip[0]] == text[:ip[0]] {
		return ipTarget()
	}
	for _, idx := range reDomain.FindAllStringSubmatchIndex(text, -1) {
		hostStart, hostEnd := idx[2], idx[3]
		host = strings.ToLower(text[hostStart:hostEnd])
		portStr := ""
		if idx[4] >= 0 && idx[5] >= 0 {
			portStr = text[idx[4]:idx[5]]
		}
		if isExcludedDomainCandidate(text, hostStart, hostEnd, host, portStr, appScopes, androidTask) {
			continue
		}
		if ip != nil && ip[0] < hostStart {
			break
		}
		if portStr == "" {
			return "https", host, 443, true
		}
		port = portOr(portStr, 443)
		return schemeForPort(port), host, port, true
	}
	if ip != nil {
		return ipTarget()
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	var appScopes map[string]bool
	androidTask := t != nil && strings.EqualFold(t.CoverageProfile, "android_apk")
	if t != nil && s != nil && s.m != nil {
		if as := s.m.Assets(); as != nil {
			if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 {
				if rows, err := as.ListTaskScope(taskID); err == nil {
					for _, row := range rows {
						if row.Kind == "app" && strings.TrimSpace(row.Value) != "" {
							if appScopes == nil {
								appScopes = map[string]bool{}
							}
							appScopes[strings.ToLower(strings.TrimSpace(row.Value))] = true
							androidTask = true
						}
					}
				}
			}
		}
	}
	scheme, host, port, ok := parseTargetForTask(text, appScopes, androidTask)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q; no site created (configure scope manually)", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is the LLM gateway; refusing it as a penetration-testing target", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "initialized from the task description or goal", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	// No Notify here: whether the first round fires is decided solely by engine.Run's HasActiveIntent (seed-intent tasks
	// skip the first round). seed runs before Run; a Notify here would buffer into the channel and be consumed when plannerLoop
	// starts, bypassing Run's gate → seed tasks would wrongly fire a first round.
}

// seedFirstIntent writes ONE open intent (summary = description + goal) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("Complete the task goal: %s (task: %s)", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: failed to issue seed intent: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: seed intent #%d issued", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	dto.AutoOpenHosts, dto.BugHunt, dto.NoAccounts = s.opensHosts(r.Context())[t.ID], s.bugHunts(r.Context())[t.ID], s.noAccountsHunts(r.Context())[t.ID] // AutoAR
	metrics, err := s.m.PG().TaskListMetrics(t.ExpID)
	if err != nil {
		log.Printf("[tasks] detail metrics query failed for %s — metrics zeroed: %v", t.ID, err)
	}
	s.applyTaskMetrics(&dto, t, metrics)
	// Best effort: only this task's blocker, not the whole relation table.
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	blocker, _ := s.m.PG().TaskArchiveBlocker(taskID)
	applyTaskArchiveBlockerID(&dto, blocker)
	// Best effort: a failed read leaves planning out, as when no row exists.
	if t.Store != nil {
		if progress, err := t.Store.PlanningProgress(r.Context()); err != nil {
			log.Printf("[tasks] detail planning state query failed for %s: %v", t.ID, err)
		} else if !s.engine.isSettling(t.ID) { // AutoAR: a task that ends at its limit plans no more
			dto.Planning = planningDTO(progress)
		}
		if isTerminalStatus(dto.Status) {
			reason, err := t.Store.EndReason(r.Context(), dto.Status == "failed")
			if err != nil {
				log.Printf("[tasks] reason of the end of %s: %v", t.ID, err)
			}
			if mask := s.secretMasker(r, t.ID); mask != nil {
				reason = mask.Replace(reason)
			}
			dto.EndReason = plainError(reason)
		}
	}
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	// Asset coverage off → short-circuits {enabled:false}; the frontend hides the coverage card/progress accordingly.
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		log.Printf("[coverage] coverage query failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage query failed")
		return
	}
	cov.Enabled = true
	if cov.CoverageLedger, err = as.CoverageLedger(taskID); err != nil {
		log.Printf("[coverage] ledger query failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage ledger query failed")
		return
	}
	if t.TaskMode == db.TaskModeCoverage {
		_, _, _ = as.RefreshFrontierFromTaskAssets(taskID)
		if frontier, ferr := s.searchDB(r).Assets().CoverageFrontierSummary(taskID, 50); ferr == nil {
			cov.Frontier = frontier
		}
	}
	writeJSON(w, 200, cov)
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (of every type) + the connecting root-domain/company nodes, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — powers the coverage-graph node drawer's "linked intents / linked facts".
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id required")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// The banner needs the same grants the target gate honors, including the
	// CIDRs frozen from approved company grants (task_scope_egress). They are
	// not task_scope rows, so they cannot be derived from the list above.
	grants, err := s.m.PG().TaskEgressGrants(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if grants == nil {
		grants = []db.ScopeEgress{}
	}
	writeJSON(w, 200, map[string]any{"scope": rows, "egress": grants})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Port   *int   `json:"port,omitempty"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	explicitPort := 0
	if body.Port != nil {
		if *body.Port < 0 || *body.Port > 65535 {
			writeErr(w, 400, fmt.Sprintf("invalid port %d: must be between 0 and 65535", *body.Port))
			return
		}
		explicitPort = *body.Port
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddOperatorScopeWithPort(taskID, body.Kind, body.Value, explicitPort, body.Reason)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The edit is committed, so a failed refresh only leaves the filter stale.
	if err := s.m.refreshTaskCompanies(t); err != nil {
		log.Printf("[tasks] refresh companies of task %s: %v", t.ID, err)
	}
	s.resetTaskFrontierGate(t.ID)
	notifyScopeApproval(t, ts)
	writeJSON(w, 200, ts)
}

// notifyScopeApproval tells the planner that the operator approved a task scope
// row an agent requested, for example a host asked for with network_access. A
// call that returned approval_pending no longer waits on the row, so without
// this the planner would not learn that the blocked work can run (#1690). A
// scope row the operator adds or re-adds without a pending request is not an
// approval and leaves the planner alone.
func notifyScopeApproval(t *Task, ts db.TaskScope) bool {
	if t == nil || !ts.ApprovedRequest {
		return false
	}
	t.NotifyApproval(approvalText(fmt.Sprintf("scope request for %s", scopeApprovalTarget(ts)), true))
	return true
}

// scopeApprovalTarget names a task scope row in an approval trigger.
func scopeApprovalTarget(ts db.TaskScope) string {
	if ts.Domain != "" {
		return db.FormatScopeDomainWire(ts.Domain, false, ts.Port)
	}
	if ts.Net != "" {
		return db.FormatScopeCIDRWire(ts.Net, ts.Port)
	}
	for _, label := range []string{ts.Value, ts.CompanyName} {
		if label != "" {
			return label
		}
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		return fmt.Sprintf("company #%d", *ts.CompanyID)
	}
	return ts.Kind
}

// taskPathScopeList returns the task's filesystem grant requests and approvals.
// Approved rows are what artex-runner forwards to the worker's Landlock policy.
func (s *Server) taskPathScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskPathScopeContext(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"path_scope": rows})
}

// taskPathScopeAdd is the operator's approval: it records (and approves) one
// extra directory for the task's worker policy.
func (s *Server) taskPathScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	var body struct {
		Path   string `json:"path"`
		Access string `json:"access"`
		Reason string `json:"reason"`
	}
	dec := json.NewDecoder(r.Body)
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddOperatorPathScopeContext(r.Context(), taskID, body.Path, body.Access, body.Reason)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrPathScopeBusy):
			writeErr(w, http.StatusConflict, "path grant in use, retry approval after the active command ends")
		case errors.Is(err, db.ErrPathScopeInvalid):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrPathScopeTaskNotFound):
			writeErr(w, http.StatusNotFound, "task not found")
		default:
			writeErr(w, http.StatusInternalServerError, "could not save path scope")
		}
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskPathScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rowID, err := strconv.ParseInt(r.PathValue("row"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid path scope id")
		return
	}
	removed, err := as.DeleteTaskPathScopeContext(r.Context(), taskID, rowID)
	if errors.Is(err, db.ErrPathScopeBusy) {
		writeErr(w, http.StatusConflict, "path grant in use, retry removal after the active command ends")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !removed {
		writeErr(w, 404, "path scope not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

// approvalText is the planner trigger text of a decided approval.
func approvalText(what string, allowed bool) string {
	if allowed {
		return what + " was allowed by the operator"
	}
	return what + " was denied by the operator"
}

// wireTargetDecisions passes human decisions on a task's target requests to
// the task's planner (#1690).
func (s *Server) wireTargetDecisions() {
	s.m.interceptor.SetTargetDecided(func(d intercept.TargetDecision) {
		if t, ok := s.m.Task(d.TaskID); ok {
			t.NotifyApproval(approvalText(fmt.Sprintf("target request #%d for %s", d.PendingID, d.Target), d.Allowed))
		}
	})
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	s.resetTaskFrontierGate(t.ID)
	if err := s.m.refreshTaskCompanies(t); err != nil {
		log.Printf("[tasks] refresh companies of task %s: %v", t.ID, err)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// No task param → the global "Findings" page: read from the standalone findings table (findings survive task deletion).
	// With a task param → that task only (task overview/Findings tab), read from exploration_nodes (nodes live as long as the task does).
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// With page/limit → server-side pagination {items,total,...}; without → a bare array (for dashboard aggregation,
		// same compat policy as the intents endpoint). Filtering/sorting is pushed down to SQL uniformly, and the bare
		// array honours the filters too: the dashboard narrows by the active company through asset_scope.
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.searchDB(r).ListFindingsFiltered(findingFilterFromQuery(q), 500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				out = append(out, findingFromDB(f, assets))
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.searchDB(r).ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// for the paginated Findings page.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	// company narrows the cards to the sidebar's company, with the list's rule.
	st, err := s.m.pg.FindingStatsForCompany(r.URL.Query().Get("company"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// findingsExport exports the Findings page's vulnerabilities.
//
//	scope   = filtered (keep the page filters) | all (everything) | selected (checked ids)
//	format  = md-single (one combined .md) | md-zip (one .md per vulnerability, zipped)
//	          | csv | json
//	ids     = comma-separated finding ids (required when scope=selected)
//	Filter params severity/status/report_state/vulnclass/task_id/q/sort match the list endpoint (used when scope=filtered).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for part := range strings.SplitSeq(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// empty filter = no conditions added.
	case "filtered", "":
		if severity, ok := q["severity"]; ok && len(severity) > 0 && severity[0] != "" && strings.TrimSpace(severity[0]) == "" {
			writeErr(w, 400, "severity filter must not be whitespace only")
			return
		}
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.searchDB(r).ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	stage, err := os.MkdirTemp("", "artex-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdown(fs, now)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now, s.secretMasker(r, maskedTask(r))); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSV(fs))
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(f, assets))
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of
// {status, severity, name, vulnclass, report_state, cvss_vector}.
// The id is the standalone findings-table id (DTO finding_id). Severity edits are
// mirrored onto the originating exploration node so the per-task view stays in
// sync. Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status      *string         `json:"status"`
		ReportState *string         `json:"report_state"`
		Severity    *string         `json:"severity"`
		Name        *string         `json:"name"`
		VulnClass   *string         `json:"vulnclass"`
		CVSSVector  *string         `json:"cvss_vector"` // "" clears the vector
		CVSSScore   json.RawMessage `json:"cvss_score"`
		CVSSRating  json.RawMessage `json:"cvss_rating"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(body.CVSSScore) > 0 || len(body.CVSSRating) > 0 {
		writeErr(w, 400, "cvss_score and cvss_rating are computed from cvss_vector and cannot be set")
		return
	}
	if body.Status == nil && body.ReportState == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil && body.CVSSVector == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/report_state/cvss_vector")
		return
	}
	if body.CVSSVector != nil && strings.TrimSpace(*body.CVSSVector) != "" {
		canonical, err := cvss.Canonical(*body.CVSSVector)
		if err != nil {
			writeErr(w, 400, "bad cvss_vector: "+err.Error())
			return
		}
		body.CVSSVector = &canonical
	}
	if body.Status != nil && !db.ValidFindingStatus(*body.Status) {
		writeErr(w, 400, "bad status: "+*body.Status)
		return
	}
	if body.ReportState != nil && !db.ValidFindingReportState(*body.ReportState) {
		writeErr(w, 400, "bad report_state: "+*body.ReportState)
		return
	}
	if body.Severity != nil && !db.ValidSeverity(*body.Severity) {
		writeErr(w, 400, "bad severity: "+*body.Severity)
		return
	}
	for _, f := range []struct {
		key string
		val *string
	}{{"name", body.Name}, {"vulnclass", body.VulnClass}} {
		if f.val == nil {
			continue
		}
		// PostgreSQL text cannot hold a NUL byte.
		if strings.ContainsRune(*f.val, 0) {
			writeErr(w, 400, "bad "+f.key+": NUL byte not allowed")
			return
		}
		*f.val = strings.TrimSpace(*f.val)
	}
	// Every field, the node mirror and the "status-change push event" land in one transaction, so an error leaves
	// nothing half-applied. Event-registration failure does not affect the update, so it is only logged.
	from, found, notified, err := s.m.pg.PatchFinding(r.Context(), id, db.FindingPatch{
		Status:      body.Status,
		ReportState: body.ReportState,
		Severity:    body.Severity,
		Name:        body.Name,
		VulnClass:   body.VulnClass,
		CVSSVector:  body.CVSSVector,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskArchiveState) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if !found {
		writeErr(w, 404, "finding not found")
		return
	}
	if body.Status != nil && !notified && from != *body.Status {
		log.Printf("[notify] status-change event not registered finding=%d %s→%s (status was updated)", id, from, *body.Status)
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)))
}

// maxBulkFindingStatus caps one bulk status request. The UI acts on a page at a
// time, so this is far above a normal selection and still bounds the work.
const maxBulkFindingStatus = 500

// bulkPatchFindingStatus sets the same triage status on a batch of findings in
// one transaction. Ids that do not exist are reported per id, not as a batch
// failure, and the notification semantics are the single-row ones: one event per
// finding whose status actually changed. The node payload mirror (#289) runs in
// the same transaction, so the per-task view stays in sync.
func (s *Server) bulkPatchFindingStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !db.ValidFindingStatus(body.Status) {
		writeErr(w, 400, "bad status: "+body.Status)
		return
	}
	ids := normalizeFindingIDs(body.IDs, maxBulkFindingStatus)
	if len(ids) == 0 {
		writeErr(w, 400, "no finding ids")
		return
	}
	results, err := s.m.pg.SetFindingStatusesWithNotify(r.Context(), ids, body.Status)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	updated, missing := 0, 0
	for _, res := range results {
		if res.Changed {
			updated++
		}
		if !res.Found {
			missing++
		}
	}
	writeJSON(w, 200, map[string]any{"updated": updated, "missing": missing, "results": results})
}

// normalizeFindingIDs drops non-positive and duplicate ids, then caps the list.
func normalizeFindingIDs(ids []int64, capN int) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if capN > 0 && len(out) == capN {
			break
		}
	}
	return out
}

// bulkPatchFindingReportState sets the same report stage on a batch of findings
// in one transaction. Same cap/dedupe/per-id result as bulk status, without
// status-change notifications: report_state is a workflow stage, not a verdict.
func (s *Server) bulkPatchFindingReportState(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs         []int64 `json:"ids"`
		ReportState string  `json:"report_state"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if !db.ValidFindingReportState(body.ReportState) {
		writeErr(w, 400, "bad report_state: "+body.ReportState)
		return
	}
	ids := normalizeFindingIDs(body.IDs, maxBulkFindingStatus)
	if len(ids) == 0 {
		writeErr(w, 400, "no finding ids")
		return
	}
	results, err := s.m.pg.SetFindingReportStates(r.Context(), ids, body.ReportState)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	updated, missing := 0, 0
	for _, res := range results {
		if res.Changed {
			updated++
		}
		if !res.Found {
			missing++
		}
	}
	writeJSON(w, 200, map[string]any{"updated": updated, "missing": missing, "results": results})
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if errors.Is(err, db.ErrTaskArchiveState) {
		writeErr(w, 409, "The AutoAi run of this finding is archived or being archived. Restore the run first, then delete the finding.")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	if limit <= 0 {
		limit = 300
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes serves the broadcast board: this task's own exploration nodes as a
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	if i := slices.Index(filter.Kinds, "blocker"); i >= 0 {
		filter.Kinds, filter.Blockers = slices.Delete(filter.Kinds, i, i+1), operatorQuestionLead
	}
	nodes, total, err := s.searchDB(r).Exploration(t.Store.ID()).NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the broadcast board — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for part := range strings.SplitSeq(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq, or
// the newest ?limit steps with ?latest=1).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	switch {
	case intentPtr != nil:
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	case r.URL.Query().Get("latest") == "1":
		items, _, err = t.Store.ActivityPage(db.ActivitySessionFilter{}, 0, limit)
		if len(items) > 0 {
			cursor = items[len(items)-1].ID
		}
	default:
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(s.shownActivities(r, t.ID, items)), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	items = maskActivities(s.secretMasker(r, t.ID), items)
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	query := r.URL.Query()
	before, err := strconv.ParseInt(query.Get("before"), 10, 64)
	if err != nil {
		before = 0
	}
	limit := min(atoiDefault(query.Get("limit"), 200), 500)
	if limit <= 0 {
		limit = 200
	}
	// Fetch one extra row to distinguish a full final page from one with more
	// history. IDs can have gaps, so the oldest ID alone cannot tell us.
	ctx, cancel := context.WithTimeout(r.Context(), logDatabaseTimeout)
	defer cancel()
	var rows []*db.DBLog
	if before <= 0 {
		rows, err = s.m.pg.RecentLogsContext(ctx, limit+1)
	} else {
		rows, err = s.m.pg.ListLogsBeforeContext(ctx, before, limit+1)
	}
	if err != nil {
		switch {
		case r.Context().Err() == context.Canceled:
			return // The client has gone away.
		case ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded):
			writeErr(w, http.StatusGatewayTimeout, "log history query timed out")
		default:
			// Keep database diagnostics out of both the response and the log sink.
			fmt.Fprintln(os.Stderr, "[logsink] history read: failed")
			writeErr(w, http.StatusInternalServerError, "log history unavailable")
		}
		return
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[1:] // Both queries return oldest first.
	}
	items := make([]LogLine, len(rows))
	for i, row := range rows {
		items[i] = logLineFromDB(row)
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": hasMore})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	s.streamLogsFrom(w, r, logSink)
}

// endWritesOnStop makes the writes of a stream fail shortly after the server stops.
// A client that no longer reads blocks them, and http.Server.Shutdown waits for the
// handler. The second lets the other clients get the end of the stream.
func (s *Server) endWritesOnStop(w http.ResponseWriter) (release func()) {
	done := make(chan struct{})
	stop := context.AfterFunc(s.ctx, func() {
		defer close(done)
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Second))
	})
	return func() {
		if !stop() {
			<-done // w must not be used after the handler returns
		}
	}
}

func (s *Server) streamLogsFrom(w http.ResponseWriter, r *http.Request, sink *logSinkT) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	live := s.streamSession(r) // checked again on every line and keep-alive
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Subscribe before replay so a write during the snapshot or a slow flush
	// always leaves a wake-up. The cursor filters any overlap with the replay.
	ch, unsub := sink.subscribe()
	defer unsub()
	defer s.endWritesOnStop(w)()
	ctx := r.Context()
	sendRecent := func(tail, batch int) bool {
		for {
			lines, cursor := sink.readWindow(since, tail, batch)
			if len(lines) == 0 {
				// A wake-up already covered by replay still checks for logout.
				return live()
			}
			for _, l := range lines {
				if ctx.Err() != nil || s.ctx.Err() != nil || !live() {
					return false
				}
				b, _ := json.Marshal(l)
				if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
					return false
				}
				flusher.Flush()
				since = l.Seq
			}
			if since >= cursor {
				return true
			}
		}
	}
	if !sendRecent(1000, 0) {
		return
	}
	flusher.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return // http.Server.Shutdown waits for this handler
		case _, ok := <-ch:
			// Bound the live snapshot held across a slow flush to the
			// former per-subscriber queue size, even for a full ring.
			if !ok || !sendRecent(0, 256) {
				return
			}
		case <-ping.C:
			if !live() {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	live := s.streamSession(r) // checked again on every event and keep-alive
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE opening the stream and replaying history so events in
	// between aren't lost; dedup the overlap by skipping channel events whose
	// id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()
	defer s.endWritesOnStop(w)()

	// Open the stream before the history replay below, which runs DB queries:
	// until the first bytes arrive the client keeps showing "Reconnecting".
	// A comment line is body data, so buffering proxies pass it on too.
	_, _ = io.WriteString(w, ": ok\n\n")
	flusher.Flush()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	rc := http.NewResponseController(w) // unlike http.Flusher, its Flush reports errors
	sendSSE := func(a db.Activity) error {
		// Read again for every event: the agent can add an account at any time.
		a = maskActivities(s.secretMasker(r, t.ID), []db.Activity{a})[0]
		b, _ := json.Marshal(activityDTO(a))
		if _, err := fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b); err != nil {
			return err
		}
		return rc.Flush()
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	ctx := r.Context()
	queryCtx, cancelQuery := context.WithCancel(ctx) // a slow page must not hold the shutdown either
	defer cancelQuery()
	defer context.AfterFunc(s.ctx, cancelQuery)()
	for {
		if ctx.Err() != nil || s.ctx.Err() != nil {
			return
		}
		items, cursor, err := t.Store.ActivityListContext(queryCtx, intentPtr, since, replayBatch)
		if queryCtx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			if ctx.Err() != nil || s.ctx.Err() != nil || !live() {
				return
			}
			if sendSSE(a) != nil {
				return // the client resumes from the last id it received
			}
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return // http.Server.Shutdown waits for this handler
		case a, ok := <-ch:
			if !ok || !live() {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			if sendSSE(a) != nil {
				return
			}
		case <-ping.C:
			if !live() {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m := s.secretMasker(r, t.ID); m != nil {
		d = m.Replace(d)
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}, "rewrite": traffic.RewriteStats{}})
		return
	}
	q := r.URL.Query()
	// page and size are read like every other filter: a value that is not a
	// non-negative integer is refused, not quietly replaced by the default, so a
	// client asking for page 3 never receives page 1 and reads it as the result.
	page, size, err := parseTrafficPaging(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// company narrows the list to the hosts that company owns, so the page
	// follows the sidebar switcher like every other asset-backed view.
	hosts, err := s.companyHosts(int64(atoiDefault(q.Get("company"), 0)))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	pq, err := parseTrafficPageQuery(q)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	pq.Hosts = hosts
	pq.MatchNone = q.Get("company") != "" && len(hosts) == 0 // a company owning no host matches nothing
	pq.Hidden = hiddenBy(s.secretMasker(r, ""), s.secretMasker(r, maskedTask(r)))
	ex, matched, err := tr.Page(pq, int(page), size)
	if err != nil {
		// A failed query is not an empty result: answering 200 with no exchanges
		// would read as "this filter matched nothing".
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	count, err := tr.Count() // global total, for the stat card
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	enabled := s.m.TrafficEnabled()
	// The proxy agents use: the local recording proxy with capture on, else
	// the global egress proxy, which may carry user:pass and is masked as in
	// GET /api/settings.
	proxy := maskedSecret(s.m.GlobalProxy())
	if enabled {
		proxy = tr.ProxyAddr()
	}
	s.writeMasked(w, r, "", map[string]any{
		"enabled":   enabled, // reflect the capture toggle
		"proxy":     proxy,
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
		"rewrite":   tr.RewriteStats(),
	})
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteShownHost(host, hiddenBy(s.secretMasker(r, ""), s.secretMasker(r, maskedTask(r))))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	// The store keeps the bytes as sent; show the text of a compressed body.
	if decoded, ok := tr.DecodedResponse(id); ok {
		resp = decoded
	}
	mask := s.secretMasker(r, "")
	req, resp = mask.unchunked(req), mask.unchunked(resp)
	// A WebSocket or SSE exchange carries its messages separately
	// (GET /api/traffic/stream); stream_kind is "" for an ordinary exchange.
	count, kind, err := tr.StreamInfo(id)
	if err != nil {
		log.Printf("[traffic] stream info for %s: %v", id, err)
	}
	// The bodies alone do not say which exchange they belong to or when it was
	// captured; the benchmark's R2 check needs both to credit a finding that
	// references this exchange.
	out := map[string]any{"req": req, "resp": resp, "stream_count": count, "stream_kind": kind}
	if meta, merr := tr.Meta(id); merr == nil {
		out["id"], out["ts"] = meta.ID, meta.TS
	} else {
		log.Printf("[traffic] metadata for %s: %v", id, merr)
	}
	s.writeMasked(w, r, "", out)
}

// getTrafficStream returns one page of a WebSocket/SSE exchange's messages in
// order (limit 1..200, default 50). direction=c2s or s2c keeps one side of the
// conversation (plus the meta limit marker); any other non-empty value is a 400.
// total counts rows for pagination; message_total excludes meta limit markers.
func (s *Server) getTrafficStream(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("exchange"))
	if id == "" {
		writeErr(w, 400, "missing exchange")
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	direction := strings.ToLower(strings.TrimSpace(q.Get("direction")))
	page, err := tr.StreamMessagePageByDirection(id, direction, offset, limit)
	if errors.Is(err, traffic.ErrBadStreamDirection) {
		writeErr(w, 400, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.writeMasked(w, r, "", page)
}

// maxReplayRequestBytes bounds the replay request body (JSON, with the payload
// possibly base64-encoded); traffic.Replay applies its own body limit after
// decoding.
const maxReplayRequestBytes = 16 << 20

// replayTraffic sends an edited request through the recording proxy and returns
// the response; the proxy records the exchange like any other.
//
// Operator-only: this is the equivalent of pointing a browser at the proxy, and
// no agent tool exposes it. If an agent tool is ever added, it must go through
// the target gate and the task's scope like every other outbound request.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReplayRequestBytes)
	var body struct {
		Method     string                 `json:"method"`
		URL        string                 `json:"url"`
		Headers    []traffic.ReplayHeader `json:"headers"`
		Body       string                 `json:"body"`
		BodyBase64 bool                   `json:"body_base64"`
		ApplyRules bool                   `json:"apply_rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "replay request too large")
			return
		}
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	payload := []byte(body.Body)
	if body.BodyBase64 {
		decoded, err := base64.StdEncoding.DecodeString(body.Body)
		if err != nil {
			writeErr(w, 400, "body is not valid base64: "+err.Error())
			return
		}
		payload = decoded
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	req := traffic.ReplayRequest{Method: body.Method, URL: body.URL, Headers: body.Headers, Body: payload, ApplyRules: body.ApplyRules}
	var private atomic.Pointer[privateAddress]
	if isMember(r) {
		req.Dial = s.publicDial(&private)
	}
	res, err := tr.Replay(ctx, req)
	switch {
	case private.Load() != nil:
		writeErr(w, 403, private.Load().Error())
		return
	case errors.Is(err, traffic.ErrReplayTooLarge):
		writeErr(w, 413, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "replay timed out")
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"status": res.Status, "headers": res.Headers, "raw": res.Raw, "duration_ms": res.DurationMS,
		"truncated": res.Truncated, "recorded": res.Recorded,
	})
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	mask, head := s.secretMasker(r, ""), ""
	if mask != nil {
		if head, err = tr.BlobHead(hash); err != nil {
			writeErr(w, 422, err.Error())
			return
		}
	}
	body, size, err := maskBody(mask, head, f, size)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, body); err != nil {
		log.Printf("[traffic] blob %s download interrupted: %v", hash, err)
	}
}

// settingsSandboxHealthTimeout bounds the runner health lookup performed when
// building the settings payload so GET/PUT /api/settings never hangs when
// artex-runner is down or unreachable.
var settingsSandboxHealthTimeout = 1500 * time.Millisecond

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayloadContext(r.Context()))
}

func (s *Server) settingsPayload() map[string]any {
	return s.settingsPayloadContext(context.Background())
}

func (s *Server) settingsPayloadContext(ctx context.Context) map[string]any {
	if ctx == nil {
		ctx = context.Background()
	}
	on, backend, braveKey, tavilyKey, keenableKey, proxy := s.m.WebSearch()
	globalProxy, poolEntry := s.globalProxyView()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	proxyCheckURL, _, _ := s.m.pg.GetSetting(settingProxyCheckURL)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // when off, still echo a sane default to the UI
	}
	limits := notifyLimits(s.m.pg)
	var egressUpstreamProxyConfigured *bool
	if s.sandboxMode == sandbox.ModeRequired && s.sandboxClient != nil {
		hctx, cancel := context.WithTimeout(ctx, settingsSandboxHealthTimeout)
		h, err := s.sandboxClient.Health(hctx)
		cancel()
		if err == nil {
			configured := h.EgressUpstreamProxyConfigured
			egressUpstreamProxyConfigured = &configured
		}
	}
	return map[string]any{
		"traffic_capture":                  s.m.TrafficEnabled(),
		"traffic_retention_days":           trafficRetentionDays(s.m.pg),
		"side_question_retention_days":     s.m.pg.SideQuestionRetentionDays(),
		"agent_traffic_binding":            boolSettingOrFailClosed(s.m.pg, settingAgentTrafficBinding, defaultAgentTrafficBinding),
		"triage_profile_id":                s.triageProfileID(),
		"triage_min_confidence":            s.triageMinConfidence(),
		"llm_record":                       s.m.LLMRecordEnabled(),
		"web_search_enabled":               on,
		"web_search_backend":               backend,
		"brave_key_set":                    strings.TrimSpace(braveKey) != "",
		"tavily_key_set":                   strings.TrimSpace(tavilyKey) != "",
		"keenable_key_set":                 strings.TrimSpace(keenableKey) != "",
		"web_search_proxy":                 maskedSecret(proxy), // proxies may carry user:pass: masked when set, "" = direct
		"web_search_proxy_set":             proxy != "",
		"global_proxy":                     maskedSecret(globalProxy), // global egress proxy, masked when set, "" = direct
		"global_proxy_set":                 globalProxy != "",
		"global_proxy_pool_entry":          poolEntry,                   // {id,label} of the active pool entry, null when set by hand or direct
		"proxy_check_url":                  maskedSecret(proxyCheckURL), // echo URL for the pool health check, masked when set (a path or query can hold a token), "" = reachability only
		"proxy_check_url_set":              proxyCheckURL != "",
		"sandbox_mode":                     s.sandboxMode,
		"egress_upstream_proxy_configured": egressUpstreamProxyConfigured, // true/false when sandbox=required and runner answered; null otherwise
		"python_interpreter":               strings.TrimSpace(pyStored),   // user/auto-set value (empty = use runtime detection)
		"workers":                          s.m.Workers(),                 // number of concurrent worker agents (default 3); applies to tasks started afterwards
		"task_concurrency_enabled":         concOn,                        // task concurrency cap switch (default off)
		"task_concurrency_limit":           concLimit,                     // max simultaneously running tasks (default 5 when enabled)
		// LLM failover pool. Default off; when on, agents on the global active profile automatically
		// switch to the next profile when the current one is unavailable. bind_fallback only matters when the pool is on (default off).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// operation-constraint injection scope (default both on): splices this task's allow/deny constraints into the matching agents' system prompts.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// Experimental: noa model-driven context compaction (default off). When on, noa takes over context
		// compaction for the platform's four agent kinds, replacing built-in compaction; read once per run, applies to runs started afterwards.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// Vulnerability IM push global settings. Channels are standalone resources managed via /api/notify/*;
		// only the three items that "apply to all channels" live here.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// Render limits of IM messages; 0 = no truncation.
		"notify_summary_max_runes": limits.SummaryRunes,
		"notify_assets_max_shown":  limits.AssetsShown,
		// Effective target noise profile (off by default): the stored setting, else ARTEX_NOISE_PROFILE.
		"noise_profile": egress.ConfiguredProfile().Name,
	}
}

// notifyPublicBaseURL reads the external address used in push backlinks.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can fill the effective value into the input.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture      *bool `json:"traffic_capture"`
		AgentTrafficBinding *bool `json:"agent_traffic_binding"`
		// Traffic retention window in days; 0 keeps recorded traffic forever.
		TrafficRetentionDays      *int  `json:"traffic_retention_days"`
		SideQuestionRetentionDays *int  `json:"side_question_retention_days"`
		LLMRecord                 *bool `json:"llm_record"` // LLM recording switch (default off); takes effect immediately, no agent rebuild needed
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey/KeenableKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear. The Keenable
		// key is optional even when its backend is selected: empty uses the keyless public endpoint.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		KeenableKey      *string `json:"keenable_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = keep, "" = clear
		GlobalProxy      *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = keep, "" = clear (direct)
		ProxyCheckURL    *string `json:"proxy_check_url"`    // echo URL for the pool health check (http/https); null or masked = keep, "" = clear
		PythonInterp     *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers          *int    `json:"workers"`            // number of concurrent worker agents (>0); applies to tasks started afterwards
		// task concurrency cap: max simultaneously "running" tasks. Off = unlimited; on, new tasks beyond the cap queue and start automatically as slots free up.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// LLM failover pool switch + the "fall back to the pool chain even when a bound profile fails" switch. Both need the
		// provider chain rebuilt to take effect, via the changed → applyLLM path below.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// operation-constraint injection scope switches (default both on); take effect immediately (planner/worker read them every round), no agent rebuild needed.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// Triage profile: an llm_profiles row serving the decision-model (/v1/systemone)
		// contract, used for closed-list judgements (report_finding dedup). 0/null-safe:
		// omit = keep, 0 = off. Read per agent run, so it applies to runs started afterwards.
		TriageProfileID *int64 `json:"triage_profile_id"`
		// Suppression threshold for a duplicate answer (0..1). Lower catches more real
		// duplicates and risks suppressing a distinct one; the caller is told to
		// re-register in that case, which is what makes the low end affordable.
		TriageMinConfidence *float64 `json:"triage_min_confidence"`
		// Experimental: noa context compaction switch (default off); read per run, applies to runs started afterwards, no agent rebuild needed.
		NoaCompaction *bool `json:"noa_compaction"`
		notifySettingsPatch
		// Target noise profile: off|quiet|balanced|aggressive; null = unchanged. Applies to the next request, no agent rebuild.
		NoiseProfile *string `json:"noise_profile"`
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The decoder replaces invalid UTF-8 instead of refusing it.
	if !utf8.Valid(raw) {
		writeErr(w, 400, "the request body is not valid UTF-8")
		return
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// PostgreSQL cannot store a NUL byte in a text column.
	for _, f := range []struct {
		name  string
		value *string
	}{
		{"web_search_backend", req.WebSearchBackend},
		{"brave_search_api_key", req.BraveKey},
		{"tavily_search_api_key", req.TavilyKey},
		{"keenable_search_api_key", req.KeenableKey},
		{"web_search_proxy", req.WebSearchProxy},
		{"global_proxy", req.GlobalProxy},
		{"proxy_check_url", req.ProxyCheckURL},
		{"python_interpreter", req.PythonInterp},
		{"notify_public_base_url", req.PublicBaseURL},
		{"noise_profile", req.NoiseProfile},
	} {
		if f.value != nil && strings.ContainsRune(*f.value, 0) {
			writeErr(w, 400, f.name+" must not contain a NUL character")
			return
		}
	}
	// The echo URL is masked in GET: echoing the placeholder keeps it. It is
	// validated before any field is written, so a bad value changes nothing.
	req.ProxyCheckURL = keepIfMasked(req.ProxyCheckURL)
	var proxyCheckURL string
	if req.ProxyCheckURL != nil {
		u, err := validateProxyCheckURL(*req.ProxyCheckURL)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if u != nil {
			proxyCheckURL = u.String()
		}
	}
	values, err := req.notifySettingsPatch.values()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Validated before any other field is written, so a bad value changes nothing.
	var noise egress.Profile
	if req.NoiseProfile != nil {
		var ok bool
		if noise, ok = egress.ProfileByName(*req.NoiseProfile); !ok {
			writeErr(w, 400, "noise_profile must be off, quiet, balanced or aggressive")
			return
		}
	}
	// Triage settings are checked before either is stored. A profile id that does
	// not exist resolves to "off" at run time, which reads as a broken dedup rather
	// than as a rejected setting; a threshold outside 0..1 is silently ignored by
	// the agent. Reject both here instead of storing them.
	if req.TriageProfileID != nil {
		if *req.TriageProfileID < 0 {
			writeErr(w, 400, "triage_profile_id must be >= 0 (0 turns the duplicate check off)")
			return
		}
		if *req.TriageProfileID > 0 {
			if p, err := s.m.pg.ProfileByID(*req.TriageProfileID); err != nil || p == nil {
				writeErr(w, 400, fmt.Sprintf("triage_profile_id %d does not match any LLM profile", *req.TriageProfileID))
				return
			}
		}
	}
	if req.TriageMinConfidence != nil && (*req.TriageMinConfidence < 0 || *req.TriageMinConfidence > 1) {
		writeErr(w, 400, "triage_min_confidence must be between 0 and 1")
		return
	}
	// A masked placeholder echoed back keeps the stored secret, like null.
	req.BraveKey, req.TavilyKey, req.KeenableKey = keepIfMasked(req.BraveKey), keepIfMasked(req.TavilyKey), keepIfMasked(req.KeenableKey)
	req.WebSearchProxy, req.GlobalProxy = keepIfMasked(req.WebSearchProxy), keepIfMasked(req.GlobalProxy)
	if req.TrafficRetentionDays != nil && (*req.TrafficRetentionDays < 0 || *req.TrafficRetentionDays > maxTrafficRetentionDays) {
		writeErr(w, 400, fmt.Sprintf("traffic_retention_days must be between 0 and %d", maxTrafficRetentionDays))
		return
	}
	if days := req.SideQuestionRetentionDays; days != nil && (*days < 0 || *days > db.MaxSideQuestionRetentionDays) {
		writeErr(w, 400, fmt.Sprintf("side_question_retention_days must be between 0 and %d", db.MaxSideQuestionRetentionDays))
		return
	}
	if req.Workers != nil && *req.Workers <= 0 {
		writeErr(w, 400, "workers must be >0")
		return
	}
	if req.GlobalProxy != nil {
		v := strings.TrimSpace(*req.GlobalProxy)
		if v != "" {
			if _, err := traffic.ValidateProxyURL(v); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		req.GlobalProxy = &v
	}
	// Nothing is written or applied before this point. All rows are saved in
	// one transaction, and the running state follows only once it is committed.
	if values == nil {
		values = map[string]string{}
	}
	if req.TrafficRetentionDays != nil {
		values[settingTrafficRetentionDays] = strconv.Itoa(*req.TrafficRetentionDays)
	}
	if req.SideQuestionRetentionDays != nil {
		values[db.SettingSideQuestionRetentionDays] = strconv.Itoa(*req.SideQuestionRetentionDays)
	}
	if req.TriageMinConfidence != nil {
		values[settingTriageMinConfidence] = strconv.FormatFloat(*req.TriageMinConfidence, 'f', 3, 64)
	}
	if req.TriageProfileID != nil {
		values[settingTriageProfile] = strconv.FormatInt(*req.TriageProfileID, 10)
	}
	if req.Workers != nil {
		values[settingWorkers] = strconv.Itoa(*req.Workers)
	}
	if req.PythonInterp != nil {
		values[settingPythonInterp] = strings.TrimSpace(*req.PythonInterp)
	}
	if req.ProxyCheckURL != nil {
		// Read per check, so no rebuild: it only changes what the next check fetches.
		values[settingProxyCheckURL] = proxyCheckURL
	}
	// The constraint and noa switches are read per round or run, so they need no rebuild.
	for key, v := range map[string]*bool{
		settingConstraintsInjectPlanner: req.ConstraintsInjectPlanner,
		settingConstraintsInjectWorker:  req.ConstraintsInjectWorker,
		settingNoaCompaction:            req.NoaCompaction,
		settingLLMPoolOn:                req.LLMPoolEnabled,
		settingLLMPoolBindFallback:      req.LLMPoolBindFallback,
		settingAgentTrafficBinding:      req.AgentTrafficBinding,
	} {
		if v != nil {
			values[key] = strconv.FormatBool(*v)
		}
	}
	update := settingsUpdate{
		values: values, concurrencyOn: req.ConcurrencyEnabled, concurrencyLimit: req.ConcurrencyLimit,
		llmRecord: req.LLMRecord, trafficCapture: req.TrafficCapture, globalProxy: req.GlobalProxy,
		webSearchOn: req.WebSearchEnabled, webSearchBackend: req.WebSearchBackend, webSearchProxy: req.WebSearchProxy,
		braveKey: req.BraveKey, tavilyKey: req.TavilyKey, keenableKey: req.KeenableKey,
	}
	if req.NoiseProfile != nil {
		update.noise = &noise
	}
	browserSync, err := s.m.saveSettings(r.Context(), update)
	if err != nil {
		if req.ProxyCheckURL != nil || req.GlobalProxy != nil {
			// The error is logged, not returned: it can be about a secret setting.
			log.Printf("[settings] settings not saved or applied: %v", err)
			writeErr(w, 500, "the settings could not be saved or applied")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if req.TriageMinConfidence != nil {
		s.applyTriageThreshold()
	}
	if req.TrafficCapture != nil {
		s.stopUnrecorded()
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// Reconcile immediately: turning off releases all queued tasks, raising the cap backfills starts — no need to wait for the next tick.
		go s.reconcileConcurrency()
	}
	poolChanged := req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil
	if poolChanged {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	// The provider chain, capture-off egress and web search are baked into agents at build time.
	changed := poolChanged || req.TrafficCapture != nil || req.GlobalProxy != nil ||
		req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.WebSearchProxy != nil ||
		req.BraveKey != nil || req.TavilyKey != nil || req.KeenableKey != nil
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		_, on, err := s.reloadLLM(s.currentLLMConfig)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !on {
			s.invalidateTaskAgents()
		}
		s.resumeRecorded() // not before: they would run on with agents that have no proxy
	}
	out := s.settingsPayloadContext(r.Context())
	// The browser MCP step of a capture toggle. The flag is saved even when it
	// failed, so it is reported in the answer instead of failing the request.
	if req.TrafficCapture != nil {
		out["browser_sync"] = browserSync
	}
	writeJSON(w, 200, out)
}

// testWebSearch probes the form settings. Saved credentials are only used
// on the configured route.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend     string  `json:"web_search_backend"`
		Proxy       *string `json:"web_search_proxy"`
		BraveKey    string  `json:"brave_search_api_key"`
		TavilyKey   string  `json:"tavily_search_api_key"`
		KeenableKey string  `json:"keenable_search_api_key"`
	}
	// An omitted proxy uses the saved route. An explicit empty proxy means direct.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, "invalid search test request")
		return
	}
	_, storedBackend, braveKey, tavilyKey, keenableKey, storedProxy := s.m.WebSearch()
	backend := strings.ToLower(strings.TrimSpace(req.Backend))
	if backend == "" {
		backend = storedBackend
	}
	proxy := strings.TrimSpace(storedProxy)
	if req.Proxy != nil && !isMaskedSecret(*req.Proxy) {
		proxy = strings.TrimSpace(*req.Proxy)
	}
	fail := func(msg string) { writeJSON(w, 200, map[string]any{"ok": false, "error": msg, "backend": backend}) }
	cfg := actool.WebSearchConfig{Backend: backend, KeenableTitle: agent.KeenableSearchTitle}
	wall := 30 * time.Second
	probeQuery := "test"
	// Only select the active backend's key. A saved key is bound to the
	// backend and proxy it was configured for, even when the key is optional.
	sameRoute := backend == storedBackend && proxy == strings.TrimSpace(storedProxy)
	var supplied, stored string
	var key *string
	// These are the fixed origins used by the search providers.
	endpoint := &url.URL{Scheme: "https"}
	switch backend {
	case "brave-free":
		endpoint.Host = "api.search.brave.com"
		supplied, stored, key = req.BraveKey, braveKey, &cfg.BraveAPIKey
	case "tavily":
		endpoint.Host = "api.tavily.com"
		supplied, stored, key = req.TavilyKey, tavilyKey, &cfg.TavilyAPIKey
	case "keenable":
		endpoint.Host = "api.keenable.ai"
		supplied, stored, key = req.KeenableKey, keenableKey, &cfg.KeenableAPIKey
	case deepSeekWebSearchBackend:
		if !sameRoute {
			fail("the saved profile requires its configured search route")
			return
		}
		profile, err := s.m.pg.ActiveProfile()
		if err != nil || profile == nil || proxy != strings.TrimSpace(profile.Proxy) {
			fail("an active profile with the same proxy is required")
			return
		}
		// The probe cannot enforce a redirect policy. Only use the official
		// messages endpoint, never a custom profile host or redirect path.
		u, err := url.Parse(strings.TrimSpace(profile.BaseURL))
		if err != nil || profile.Format != "anthropic" || u.Scheme != "https" ||
			!strings.EqualFold(u.Hostname(), "api.deepseek.com") || (u.Port() != "" && u.Port() != "443") ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			fail("the active profile must use the official messages endpoint")
			return
		}
		switch strings.TrimRight(u.EscapedPath(), "/") {
		case "/anthropic", "/anthropic/v1", "/anthropic/v1/messages":
			cfg.DeepSeekBaseURL = "https://api.deepseek.com/anthropic"
		default:
			fail("the active profile must use the official messages endpoint")
			return
		}
		cfg.DeepSeekAPIKey, cfg.DeepSeekModel = profile.APIKey, profile.Model
		wall = 120 * time.Second
		probeQuery = "DeepSeek company official website"
	case "ddgs":
		endpoint.Host = "html.duckduckgo.com"
	default:
		writeJSON(w, 200, map[string]any{"ok": false, "error": "unknown search backend"})
		return
	}
	if key != nil {
		*key = strings.TrimSpace(supplied)
		if *key == "" || isMaskedSecret(*key) {
			if !sameRoute && strings.TrimSpace(stored) != "" {
				fail("enter the API key to test a different backend or proxy")
				return
			}
			*key = stored
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	guard := newModelURLGuard(s)
	if proxy != "" {
		u, err := guard.validateModelURL(ctx, proxy, "proxy", true)
		if err != nil {
			fail("search proxy is invalid or not allowed")
			return
		}
		// The probe cannot set a separate TLS server name. An HTTPS proxy
		// must present a certificate valid for the pinned IP address.
		cfg.Proxy = u.String()
	}
	if backend == deepSeekWebSearchBackend {
		var err error
		endpoint, err = guard.validateURL(ctx, cfg.DeepSeekBaseURL, "endpoint")
		if err != nil {
			fail("search endpoint is invalid or not allowed")
			return
		}
	}
	// Without a configured proxy, the probe uses http.DefaultTransport.
	// Refuse any implicit change of route before releasing credentials.
	if cfg.Proxy == "" {
		if via, err := http.ProxyFromEnvironment(&http.Request{URL: endpoint}); err != nil || via != nil {
			fail("an environment proxy would override direct search. Configure the search proxy explicitly")
			return
		}
	}
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		var hostnameError x509.HostnameError
		if strings.HasPrefix(cfg.Proxy, "https://") && errors.As(err, &hostnameError) {
			fail("TLS name verification failed. HTTPS proxy certificates must cover the validated IP address")
			return
		}
		fail("search test failed. Check the backend, API key and proxy")
		return
	}
	if len(results) == 0 {
		fail("search returned 0 results (possibly rate-limited or the proxy is unreachable)")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// globalProxyTestURL is fetched through the proxy by testGlobalProxy: a cheap
// HTTPS GET whose plain-text body is the caller's (the proxy's egress) IP.
var globalProxyTestURL = "https://api.ipify.org"

// testGlobalProxy checks that a request through the global proxy works, without
// saving anything. It uses the proxy from the form, or the saved one when the
// form echoes the masked placeholder, and reports latency and the egress IP.
// The proxy address itself is never echoed back: it may carry credentials.
func (s *Server) testGlobalProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy string `json:"global_proxy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	proxy := strings.TrimSpace(req.Proxy)
	if isMaskedSecret(proxy) {
		proxy = s.m.GlobalProxy()
	}
	if proxy == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no proxy configured"})
		return
	}
	pu, err := traffic.ValidateProxyURL(proxy)
	if err != nil {
		// The validation error quotes the raw address, credentials included.
		writeJSON(w, 200, map[string]any{"ok": false, "error": "invalid proxy address: use http://, https:// or socks5://host:port"})
		return
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, globalProxyTestURL, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	start := time.Now()
	resp, err := (&http.Client{Transport: tr}).Do(hreq)
	if err != nil {
		// Never echo err.Error(): it can carry the proxy address or a proxy
		// response line (for example a 407 on an HTTPS CONNECT comes back here).
		msg := "could not connect through the proxy"
		if errors.Is(err, context.DeadlineExceeded) {
			msg = "proxy did not respond within 15s"
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	latency := time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusOK {
		// A plain-HTTP proxy surfaces 407 here. Map it to a fixed message so the
		// raw proxy response line never reaches the UI.
		if resp.StatusCode == http.StatusProxyAuthRequired {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "proxy authentication failed", "latency_ms": latency})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": false, "error": "unexpected response: " + resp.Status, "latency_ms": latency})
		return
	}
	ip := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(string(body))); err == nil {
		ip = addr.String()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": latency, "ip": ip})
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under Main Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot create a new session")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, errTaskChatDeleting.Error())
		return
	}
	// Note: a paused task does not block main-agent conversations. The main-agent orchestration session is independent of the
	// planner/worker pause; chat continues while paused (pausing only aborts the turn in flight — see control()).
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // files uploaded via method 1 (paths relative to the task work dir)
		Seg         *int             `json:"seg,omitempty"`         // target main-session segment; omitted = newest segment
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	by := requestStarter(r)
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	mode, reply, err := s.startTaskChat(t, taskChatTurn{Message: req.Message, AgentMessage: agentMessage, Attachments: req.Attachments, Seg: req.Seg, By: by})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if mode == "llm" {
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

// taskChatTurn is one human message to a task's main agent, from the web chat
// or from a chat bridge. Both write into the same main-agent conversation.
type taskChatTurn struct {
	Message      string           // the text shown in the transcript
	AgentMessage string           // the text the agent receives (with mention snapshots); "" = Message
	Attachments  []chatAttachment // files uploaded via method 1
	Seg          *int             // target main-session segment; nil = newest segment
	By           starter          // the AutoAR user who wrote the message
	// Done, when set, is called once an LLM turn has ended and the task is
	// free for the next message, with the agent's final answer or the reason
	// the turn ended without one. Rule mode does not call it: startTaskChat
	// returns that reply directly.
	Done func(answer string, err error)
}

var (
	errTaskChatDeleting = errors.New("task is being deleted; cannot send a new message")
	errTaskChatBusy     = errors.New("the main agent is still processing the previous message, please wait")
)

// The scheduler lock protects this check through chatBusy publication. Chat on
// a stopped task borrows a slot for just this turn, without resuming it.
func (s *Server) canStartHeavyChat(t *Task) bool {
	state := t.lifecycleSnapshot()
	if state.Queued || t.localPauseIncomplete {
		return false
	}
	if !state.stopped() {
		return s.engine.Started(t.ID) && !s.engine.IsPaused(t.ID)
	}
	return s.hasExecutionSlot(t, false)
}

// A heavy chat borrows a scheduler slot. As for Resume, wait for cleanup
// before locking the scheduler and pin the task until chatBusy is published.
func (s *Server) lockChatAdmission(t *Task, heavy bool) (func(), error) {
	if heavy {
		unlock, err := s.lockTaskControl(t, "chat")
		if err != nil && !errors.Is(err, errSandboxCleanupPending) {
			return nil, errTaskChatDeleting
		}
		return unlock, err
	}
	unlock := s.lockTaskSandbox(t.ID)
	if err := s.checkSandboxCleanup(t.ID); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

// startTaskChat admits one turn for t's main agent. With an LLM it starts the
// turn in the background and returns mode "llm"; the steps and the answer
// stream to the web UI as activity, and turn.Done receives the answer. Without
// one it answers with the rule handler and returns mode "rule" and the reply.
// It fails with errTaskChatDeleting or errTaskChatBusy.
func (s *Server) startTaskChat(t *Task, turn taskChatTurn) (mode, reply string, err error) {
	if problem := s.guardProblem(); problem != "" {
		return "", "", errors.New("cannot start chat: " + problem)
	}
	heavyChat := t.isHeavy()
	stopGen := t.stopGen.Load()
	useLLM := s.taskRuntimeAvailable(t, "mainagent")
	// Check the runner before taking the scheduler lock or recording a turn.
	// Local rule replies need no worker, but heavy tasks still require sandbox mode.
	if heavyChat && (useLLM || s.sandboxMode != sandbox.ModeRequired) {
		if err := s.checkSandboxWorkerMemoryProfile(s.ctx, db.WorkerMemoryProfileHeavy); err != nil {
			return "", "", err
		}
	}
	agentMessage := turn.AgentMessage
	if agentMessage == "" {
		agentMessage = turn.Message
	}
	unlock, err := s.lockChatAdmission(t, heavyChat)
	if err != nil {
		return "", "", err
	}
	// Counting other heavy chats reads chatBusy. Do this under concMu before
	// taking chatMu, then check for a concurrent mirrored stop at publication.
	hasSlot := !heavyChat || s.canStartHeavyChat(t)
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// A completed deletion clears its barrier. Reject the old handle too.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) || s.m.ResolveTask(t.ID) != t {
		s.chatMu.Unlock()
		unlock()
		return "", "", errTaskChatDeleting
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		unlock()
		return "", "", errTaskChatBusy
	}
	// A new turn can borrow a slot on a stopped task. A request that
	// predates the stop must not use that exception after a slow probe.
	if heavyChat && t.stopGen.Load() != stopGen {
		s.chatMu.Unlock()
		unlock()
		return "", "", errors.New("task stopped during chat admission, retry to start a new turn")
	}
	if !hasSlot || (heavyChat && t.mirroredStopCleanupOwed()) {
		s.chatMu.Unlock()
		unlock()
		return "", "", errors.New("no execution slot available for heavy task chat, retry later")
	}
	ctx, cancel := context.WithCancelCause(withStarter(s.ctx, turn.By))
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: turn.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	if s.chatTurn == nil {
		s.chatTurn = map[string]uint64{}
	}
	s.chatTurnSeq++
	s.chatTurn[t.ID] = s.chatTurnSeq
	s.clearPausedSandboxSeen(t.ID)
	s.chatMu.Unlock()
	unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if turn.Seg != nil && *turn.Seg >= 0 {
		mainSeg = *turn.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the main-agent orchestration session survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", turn.Message, turn.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if useLLM {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT the request context): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			var answer string
			var turnErr error
			defer func() {
				if heavyChat && s.m.HeavyConcurrencyLimit() > 0 {
					s.stopIdleChatWorker(t)
				}
				s.finishTaskChat(t.ID, cancel)
				if turn.Done != nil {
					turn.Done(answer, turnErr)
				}
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // an operator turn in the chat adds a goal → resumes the task like the console; the admission guards still refuse a settling or budget-exhausted task
			// Splice the list of [absolute paths] of uploaded attachments into the message sent to the agent; it uses them to open files via Read/Bash.
			// mainDir = the main agent's run directory (its CWD, tasks/<id>/main), the same call as chatUpload's target dir and the agent itself.
			mainDir := agent.EnsureRunDir(s.m.dir, maTaskID, 0)
			agentMsg := composeAgentMessage(agentMessage, turn.Attachments, taskChatAttachmentBase(mainDir))
			// Tag the turn for the target gate: the task, the "mainagent" lane and the approval scope.
			gctx := intercept.WithTaskContext(ctx, t.ID, "mainagent", func(a db.Activity) {
				a.Worker = "mainagent"
				emit(a)
			})
			gctx = intercept.WithTargetScope(gctx, t.targetScope(intercept.DefaultTargetWaitBound))
			gctx = s.engine.withTaskSandbox(gctx, t.ID)
			s.engine.BeginLLMCall(t.ID)
			out, err := ma.Chat(gctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, t.TargetGuard.Hooks(), emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			answer = out
			if err != nil {
				turnErr = err
				if ctx.Err() == nil {
					s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")", MainSeg: segPtr})
				} else {
					// Stopped by the user, paused with the task, or the server
					// is shutting down: report why rather than the bare cancel.
					turnErr = context.Cause(ctx)
				}
			}
		}()
		return "llm", "", nil
	}
	reply = s.fallbackChat(t, turn.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	return "rule", reply, nil
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

// currentChatTurn returns the id of the chat turn registered for the task,
// or 0 when no turn is registered. The planner gate captures it while
// mirroring a persisted pause, under taskStateMu, so the pause's delayed
// cleanup can identify the turn it covers.
func (s *Server) currentChatTurn(t *Task) uint64 {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	return s.chatTurn[t.ID]
}

// cancelTaskChatTurn cancels the registered chat turn only when it is the
// turn identified by turn. A turn accepted after the pause was mirrored
// (for example after an operator Resume) carries a different id and is
// left alone.
func (s *Server) cancelTaskChatTurn(taskID string, turn uint64, cause error) bool {
	if turn == 0 {
		return false
	}
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if s.chatTurn[taskID] != turn {
		cancel = nil
	}
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

// A shell command may leave background processes after the final reply.
// Serialize with Resume so cleanup cannot stop a newly admitted worker.
func (s *Server) stopIdleChatWorker(t *Task) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	state := t.lifecycleSnapshot()
	if !state.stopped() {
		return
	}
	if err := s.engine.killSandboxTask(t.ID); err != nil && !t.localPauseIncomplete {
		// Transfer the reservation to the scheduler's stop retry before
		// finishTaskChat clears chatBusy.
		t.localPauseIncomplete, t.sandboxParkPending = true, true
	}
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	delete(s.chatTurn, taskID)
	// End of chat counts as activity: restart the idle-paused grace timer while
	// still holding chatMu so the reaper cannot observe chatBusy=false with the
	// old timestamp.
	s.clearPausedSandboxSeen(taskID)
	s.chatMu.Unlock()
	if s.m != nil {
		if t, ok := s.m.Task(taskID); ok && isTerminalStatus(t.lifecycleSnapshot().Status) {
			s.releaseFinishedTaskSandbox(taskID)
		}
	}
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple commands + situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "intent") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "intent"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "Injected one high-priority intent: " + text
	case strings.HasPrefix(m, "hint") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "hint"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "Hint recorded; the planner will read it next time: " + text
	default:
		assetCounts, assetsErr := s.reportStatsStore().CountsByType()
		fnd, findingsErr := t.Store.ListAllByKind(db.KindFinding, 1000)
		fr, frontierErr := t.Store.Frontier(1000)
		// The operator reads this as the deployment's current situation, so a failed
		// read must not print as zero assets or zero findings.
		if err := errors.Join(assetsErr, findingsErr, frontierErr); err != nil {
			log.Printf("[chat] rule-mode situation summary: %v", err)
			return "(rule mode, no LLM configured) Current situation unavailable: a statistics read failed, retry.\n" +
				"Available commands: \"intent ...\" injects an intent, \"hint ...\" leaves the planner a hint."
		}
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		return fmt.Sprintf("(rule mode, no LLM configured) Current situation: assets %d, open intents %d, confirmed findings %d.\nAvailable commands: \"intent ...\" injects an intent, \"hint ...\" leaves the planner a hint.", assets, len(fr), len(fnd))
	}
}

// reportStats are the report's two reads outside the exploration graph.
type reportStats interface {
	CountsByType() (map[string]int, error)
	CountsByTypeForTask(int64) (map[string]int, error)
	CoverageLedger(int64) (*db.CoverageLedger, error)
	CoverageResidual(int64) (*db.CoverageResidual, error)
}

func (s *Server) reportStatsStore() reportStats {
	if s.reportStats != nil {
		return s.reportStats
	}
	return s.m.Assets()
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, err := t.Store.ListAllByKind(db.KindFinding, 1000) // pure vulnerabilities (facts are a separate KindFact and never enter the report)
	if err != nil {
		log.Printf("[report] task=%s findings: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: could not load findings, retry")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	// Same rule as the quality lookup below: a failed read says nothing about the
	// task, and the deliverable is generated on demand, so a retry is always
	// available. Rendering zeros would claim the task has no assets, and a missing
	// ledger would claim it has no coverage gaps.
	stats := s.reportStatsStore()
	counts, err := stats.CountsByTypeForTask(taskID)
	if err != nil {
		log.Printf("[report] task=%s asset counts: %v", t.ID, err)
		writeErr(w, 500, "report unavailable: the asset count lookup failed, retry")
		return
	}
	var ledger *db.CoverageLedger
	var residual *db.CoverageResidual
	if t.CoverageEnabled {
		if ledger, err = stats.CoverageLedger(taskID); err != nil {
			log.Printf("[report] task=%s coverage ledger: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the coverage ledger lookup failed, retry")
			return
		}
		if residual, err = stats.CoverageResidual(taskID); err != nil {
			log.Printf("[report] task=%s coverage residual: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the coverage frontier lookup failed, retry")
			return
		}
	}
	// The exploration node payload carries only name/summary/evidence/severity/
	// vulnclass. Everything the report says about proof strength (poe level,
	// verification state and note, counterevidence, confidence rationale, both
	// evidence versions, the reporter-written body) lives on the standalone findings
	// row, joined by node_id, and one report-only query fetches all of it. The
	// findings list keeps its own lean meta query: folding report bodies into it
	// would fetch multi-KB text for rows that never render it.
	//
	// A lookup failure is not an absence. The report is generated on demand and can
	// be retried, so a failed read fails loudly instead of rendering every finding as
	// "not assessed" — a database error must never become a claim about the finding.
	quality := map[int64]db.FindingQuality{} // pg-less deployments have no standalone rows at all
	if s.m.pg != nil {
		var err error
		if quality, err = s.m.pg.FindingQualityByNodeID(taskID); err != nil {
			log.Printf("[report] task=%s finding quality: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the finding quality lookup failed, retry")
			return
		}
	}
	md := report.Markdown(report.Input{
		Title: cmp.Or(t.Name, t.Description), Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Coverage: ledger,
		Quality: quality, Residual: residual,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

// cors answers browser preflight only for the console's own origin, plus the
// loopback console that `next dev` serves on another port. The API previously
// sent Access-Control-Allow-Origin: * on every response; with no
// Allow-Credentials and a Content-Type-only allow-list that could not grant a
// cross-origin session, but it was still the wrong default for an authenticated
// API. The loopback exception only reflects a loopback Origin against a
// loopback target, so a remote page cannot read the API through it.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && (originMatchesRequest(r) || loopbackOrigin(r))
		if origin != "" {
			w.Header().Add("Vary", "Origin")
		}
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Last-Event-ID")
			if r.Method == http.MethodOptions {
				w.WriteHeader(204)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

const maxExtendTaskSeconds = 3600

func (s *Server) extendTaskHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Seconds <= 0 || req.Seconds > maxExtendTaskSeconds {
		writeErr(w, 400, fmt.Sprintf("seconds must be between 1 and %d", maxExtendTaskSeconds))
		return
	}
	if isTerminalStatus(s.resolvedTaskStatus(t)) {
		writeErr(w, 409, "cannot extend a terminal task")
		return
	}
	if t.lifecycleSnapshot().TimeoutSeconds <= 0 {
		writeErr(w, 409, "task has no timeout configured (timeout_seconds=0); cannot extend an unbounded task")
		return
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, 409, "task is being deleted")
			return
		}
		defer s.engine.decInflight(id)
	}
	var (
		newTimeout int
		dlUnix     int64
		err        error
	)
	if s.engine != nil {
		newTimeout, dlUnix, err = s.engine.extendTaskTimeout(s.ctx, t, req.Seconds)
	} else {
		newTimeout, dlUnix, err = s.m.ExtendTaskTimeout(id, req.Seconds)
	}
	if err != nil {
		switch {
		case errors.Is(err, db.ErrTaskNotFound):
			writeErr(w, 404, "task not found")
		case errors.Is(err, db.ErrTaskTerminal):
			writeErr(w, 409, "cannot extend a terminal task")
		case errors.Is(err, db.ErrTaskTimeoutUnbounded):
			writeErr(w, 409, "task has no timeout configured (timeout_seconds=0); cannot extend an unbounded task")
		case errors.Is(err, errTaskSettling):
			writeErr(w, 409, "task is settling; cannot extend the time limit")
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	if s.engine != nil {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: fmt.Sprintf("Task timeout extended by +%ds (total budget=%ds)", req.Seconds, newTimeout),
		})
	}
	var remS int64
	if dlUnix > 0 {
		remS = dlUnix - time.Now().Unix()
		if remS < 0 {
			remS = 0
		}
	}
	t.Notify()
	writeJSON(w, 200, map[string]any{
		"id":                id,
		"added_seconds":     req.Seconds,
		"timeout_seconds":   newTimeout,
		"deadline_at":       dlUnix,
		"remaining_seconds": remS,
	})
}

// clearTaskTimeoutHandler removes a task's time limit and absolute deadline so
// a running task continues without a task-level timeout. The call is idempotent
// while the task is non-terminal.
func (s *Server) clearTaskTimeoutHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if isTerminalStatus(s.resolvedTaskStatus(t)) {
		writeErr(w, 409, "cannot remove the time limit of a terminal task")
		return
	}
	if s.engine != nil {
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, 409, "task is being deleted")
			return
		}
		defer s.engine.decInflight(id)
	}
	var (
		changed bool
		err     error
	)
	if s.engine != nil {
		changed, err = s.engine.clearTaskTimeout(t)
	} else {
		changed, err = s.m.ClearTaskTimeout(id)
	}
	if err != nil {
		switch {
		case errors.Is(err, db.ErrTaskNotFound):
			writeErr(w, 404, "task not found")
		case errors.Is(err, db.ErrTaskTerminal):
			writeErr(w, 409, "cannot remove the time limit of a terminal task")
		case errors.Is(err, errTaskSettling):
			writeErr(w, 409, "task is settling; cannot remove the time limit")
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	if s.engine != nil && changed {
		s.engine.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: "Task time limit removed (task is now unlimited)",
		})
	}
	writeJSON(w, 200, map[string]any{
		"id":                id,
		"timeout_seconds":   0,
		"deadline_at":       0,
		"remaining_seconds": 0,
	})
}
