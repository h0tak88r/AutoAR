package db

import "time"

// DB is the interface that all database implementations must satisfy
type DB interface {
	// Init initializes the database connection
	Init() error

	// InitSchema initializes the database schema
	InitSchema() error

	// InsertOrGetDomain inserts a domain or returns existing domain ID
	InsertOrGetDomain(domain string) (int, error)

	// BatchInsertSubdomains inserts multiple subdomains for a domain
	BatchInsertSubdomains(domain string, subdomains []string, isLive bool) error

	// InsertSubdomain inserts or updates a single subdomain
	InsertSubdomain(domain, subdomain string, isLive bool, httpURL, httpsURL string, httpStatus, httpsStatus int) error

	// InsertJSFile inserts or updates a JS file for a subdomain
	InsertJSFile(domain, jsURL, contentHash string) error

	// ListJSEndpoints returns all known JS-derived endpoints for a domain (for diffing).
	ListJSEndpoints(domain string) ([]string, error)
	// InsertJSEndpoints records JS-derived endpoints for a domain (idempotent: existing rows are kept).
	InsertJSEndpoints(domain string, endpoints []JSEndpoint) error

	// InsertKeyhackTemplate inserts or updates a KeyHack template
	InsertKeyhackTemplate(keyname, commandTemplate, method, url, header, body, notes, description string) error

	// ListKeyhackTemplates returns all keyhack templates
	ListKeyhackTemplates() ([]KeyhackTemplate, error)

	// SearchKeyhackTemplates searches keyhack templates by keyname or description
	SearchKeyhackTemplates(query string) ([]KeyhackTemplate, error)

	// Report templates
	UpsertReportTemplate(name, content string) error
	GetReportTemplate(name string) (*ReportTemplate, error)
	ListReportTemplates() ([]ReportTemplate, error)
	DeleteReportTemplate(name string) error

	// ListDomains returns all distinct domains stored in the database
	ListDomains() ([]string, error)

	// ListDomainsWithCounts returns every domain with its subdomain and live
	// counts in ONE aggregate query. Replaces the old pattern of calling
	// ListSubdomainsWithStatus per domain (an N+1 that pulled all ~800k
	// subdomain rows through Go just to count them).
	ListDomainsWithCounts() ([]DomainWithCounts, error)

	// ListSubdomains returns all subdomains for a given domain
	ListSubdomains(domain string) ([]string, error)
	// ListSubdomainsWithStatus returns all subdomains with their status codes for a given domain
	ListSubdomainsWithStatus(domain string) ([]SubdomainStatus, error)
	// ListAllSubdomainsPaginated returns one page of the subdomains of all domains.
	ListAllSubdomainsPaginated(limit, offset int) ([]GlobalSubdomain, error)

	// UpdateSubdomainTech updates the technology stack string for a resolved subdomain
	UpdateSubdomainTech(domain, subdomain, techs string) error
	// UpdateSubdomainFull updates multiple recon fields for a subdomain at once
	UpdateSubdomainFull(domain, subdomain string, techs, title string, statusCode int, isLive bool) error
	// UpdateSubdomainCNAME updates the mapped CNAME record for a subdomain
	UpdateSubdomainCNAME(domain, subdomain, cnames string) error
	// ListLiveSubdomains returns only live subdomains (is_live=true) with their URLs for a given domain
	ListLiveSubdomains(domain string) ([]SubdomainStatus, error)
	// CountSubdomains returns the count of subdomains for a given domain
	CountSubdomains(domain string) (int, error)

	// DeleteDomain deletes a domain and all its related data
	DeleteDomain(domain string) error

	// ListMonitorTargets returns all monitoring targets
	ListMonitorTargets() ([]MonitorTarget, error)

	// AddMonitorTarget adds a new monitoring target
	AddMonitorTarget(url, strategy, pattern string) error

	// RemoveMonitorTarget removes a monitoring target by URL
	RemoveMonitorTarget(url string) error

	// SetMonitorRunningStatus updates the running status of a monitor target
	SetMonitorRunningStatus(id int, isRunning bool) error

	// GetMonitorTargetByID returns a single monitor target by ID
	GetMonitorTargetByID(id int) (*MonitorTarget, error)

	// Subdomain monitoring targets
	// ListSubdomainMonitorTargets returns all subdomain monitoring targets
	ListSubdomainMonitorTargets() ([]SubdomainMonitorTarget, error)

	// AddSubdomainMonitorTarget adds a new subdomain monitoring target.
	// monitorJS enables the (heavier) per-cycle JS endpoint diff for the domain.
	AddSubdomainMonitorTarget(domain string, interval int, threads int, checkNew, monitorJS bool) error

	// RemoveSubdomainMonitorTarget removes a subdomain monitoring target by domain
	RemoveSubdomainMonitorTarget(domain string) error

	// SetSubdomainMonitorRunningStatus updates the running status of a subdomain monitor target
	SetSubdomainMonitorRunningStatus(id int, isRunning bool) error

	// GetSubdomainMonitorTargetByID returns a single subdomain monitor target by ID
	GetSubdomainMonitorTargetByID(id int) (*SubdomainMonitorTarget, error)

	// UpdateSubdomainMonitorLastRun updates last_run_at to now for a subdomain monitor target
	UpdateSubdomainMonitorLastRun(id int) error

	// JS file monitor (per-domain inventory of JS files, diffed for
	// new-file / content-change / new-secret / new-endpoint alerts).
	ListJSMonitorTargets() ([]JSMonitorTarget, error)
	AddJSMonitorTarget(domain string, intervalSeconds, threads int) (int, error)
	DeleteJSMonitorTarget(id int) error
	SetJSMonitorRunning(id int, running bool) error
	TouchJSMonitorRun(id int) error
	ListJSMonitorFiles(targetID int) ([]JSMonitorFile, error)
	GetJSMonitorFileByURL(rawURL string) (*JSMonitorFile, error)
	UpsertJSMonitorFile(f JSMonitorFile) error
	MarkJSMonitorFileSeen(id int64, status int) error

	// CountRunningScansForTarget reports in-flight (status='running') scans
	// for a target — the watcher's auto-run gate against double global scans.
	CountRunningScansForTarget(target string) (int, error)

	// Hunter monitoring targets (tracks a HackerOne username's public reputation
	// and resolved-report hacktivity, alerting on Discord when either changes).
	ListHunterMonitorTargets() ([]HunterMonitorTarget, error)
	AddHunterMonitorTarget(username string, intervalSeconds int) (int64, error)
	RemoveHunterMonitorTarget(id int64) error
	SetHunterMonitorRunningStatus(id int64, isRunning bool) error
	GetHunterMonitorTargetByID(id int64) (*HunterMonitorTarget, error)
	// UpdateHunterMonitorSnapshot persists the latest known reputation/signal/rank
	// and the resolved H1 numeric user ID (cached after first resolution), and
	// stamps last_run_at to now.
	UpdateHunterMonitorSnapshot(id int64, userID string, reputation, signal, rank float64) error

	// HasSeenHunterReport reports whether a resolved-report ID has already been
	// recorded for this target (so the daemon only alerts on genuinely new ones).
	HasSeenHunterReport(targetID int64, reportID string) (bool, error)
	// RecordSeenHunterReport stores a resolved report as seen for this target.
	RecordSeenHunterReport(targetID int64, reportID, programHandle, programName string, resolvedAt time.Time) error
	// ResetHunterMonitorLastRun clears last_run_at so the next daemon pass treats
	// the target as a fresh baseline: it re-records silently and posts one
	// snapshot of the hunter's latest activity (used when resuming a monitor).
	ResetHunterMonitorLastRun(id int64) error

	// UpdateMonitorTargetLastRun updates last_hash and last_run_at for a URL monitor target
	UpdateMonitorTargetLastRun(id int, hash string, changed bool) error

	// InsertMonitorChange records a detected change in the monitor_changes table
	InsertMonitorChange(change *MonitorChange) error

	// ListMonitorChanges lists recent monitor changes, optionally filtered by domain
	ListMonitorChanges(domain string, limit int) ([]MonitorChange, error)

	// ClearMonitorChanges deletes all rows in monitor_changes and resets URL target change_count.
	ClearMonitorChanges() error

	// ListProgramScopeAssets returns the stored in-scope assets for a program (key = "platform:handle").
	ListProgramScopeAssets(programKey string) ([]string, error)
	// RecordProgramScopeAssets stores the current asset set for a program and returns the
	// newly-seen assets. firstRun is true when the program had no stored assets yet — in
	// that case the assets are baselined silently and newAssets is empty (no alert).
	RecordProgramScopeAssets(programKey string, assets []string) (newAssets []string, firstRun bool, err error)
	// DeleteProgramScopeAssetsByKey removes every asset row stored under the given key.
	// Used at boot to clean rows poisoned by past identifier-collision bugs (e.g. all
	// Intigriti programs ending up under "it:detail").
	DeleteProgramScopeAssetsByKey(programKey string) (int64, error)
	// TruncateProgramScopeAssets wipes every program_assets row. Used by the one-shot
	// program-monitor reset so all programs re-baseline silently after a known-bad build.
	TruncateProgramScopeAssets() (int64, error)
	// DeleteMonitorChangesByType clears monitor_changes rows of the given change type.
	// Used to scrub the historical flood of false "new_program_asset" entries.
	DeleteMonitorChangesByType(changeType string) (int64, error)

	// UpsertProgramScope persists the last-known-good scope summary for a single
	// program. Only called on SUCCESSFUL fetches — a failed/rate-limited fetch must
	// NOT call this, otherwise we'd overwrite good data with empty values.
	UpsertProgramScope(s PersistedProgramScope) error
	// LoadProgramScopes returns every persisted scope row keyed by
	// "<lower(platform)>:<handle>" so the warmer can overlay it onto a fresh
	// catalogue payload (preserving prior scope when a refresh's enrichment fails).
	LoadProgramScopes() (map[string]PersistedProgramScope, error)

	// DNS Takeover Providers
	ListVulnerableDNSProviders() (map[string]string, error)
	AddVulnerableDNSProvider(name, fingerprint string) error

	// Scan tracking
	CreateScan(scan *ScanRecord) error
	// ReactivateScan re-opens an existing scan row for a phase-level resume:
	// status→running, clears failed_phases, keeps completed_phases.
	ReactivateScan(scanID string) error
	// StartQueuedScan moves a queued scan row to running once it has a scan
	// slot (started_at = now). false: the row is no longer queued (cancelled
	// or deleted while it waited) and must not run.
	StartQueuedScan(scanID string) (bool, error)
	UpdateScanProgress(scanID string, progress *ScanProgress) error
	UpdateScanStatus(scanID string, status string) error
	UpdateScanResult(scanID, status, resultURL string) error
	GetScan(scanID string) (*ScanRecord, error)
	ListActiveScans() ([]*ScanRecord, error)
	ListRecentScans(limit int) ([]*ScanRecord, error)
	ListScanArtifacts(scanID string) ([]*ScanArtifact, error)
	// FailStaleActiveScans marks queued/running/starting/cancelling scans as failed (e.g. after API restart);
	// a paused scan has no worker to lose and stays paused.
	FailStaleActiveScans() (int64, error)
	DeleteScan(scanID string) error
	// AppendScanPhase atomically appends a phase name to completed_phases or failed_phases.
	AppendScanPhase(scanID, phaseName string, failed bool) error
	// ListAllScanIDs returns every scan_id in the scans table (newest first).
	ListAllScanIDs() ([]string, error)
	// ListScanIDsForDomainRoot returns scan IDs whose target is the root domain or a host under it (sub.example.com for example.com).
	ListScanIDsForDomainRoot(domain string) ([]string, error)
	// IsPhaseCompleted checks if a specific phase was already successfully completed for a scan.
	IsPhaseCompleted(scanID, phaseName string) bool

	// Settings key-value store (persists across redeployments)
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	GetAllSettings() (map[string]string, error)

	// Bug-bounty platform accounts (multi-account per platform).
	// ListBBPAccounts with platform=="" returns every account.
	ListBBPAccounts(platform string) ([]BBPAccount, error)
	UpsertBBPAccount(a BBPAccount) (int64, error)
	SetBBPAccountEnabled(id int64, enabled bool) error
	SetBBPAccountMoneyShare(id int64, share int) error
	UpdateBBPAccountToken(id int64, token string) error
	DeleteBBPAccount(id int64) error

	// Claude subscription accounts (multi-account pool for hunts).
	ListClaudePlans() ([]ClaudePlan, error)
	InsertClaudePlan(p ClaudePlan) (int64, error)
	SetClaudePlanEnabled(id int64, enabled bool) error
	TouchClaudePlan(id int64) error
	DeleteClaudePlan(id int64) error
	GetClaudePlan(id int64) (*ClaudePlan, error)
	EnabledClaudePlanTokens() ([]ClaudePlanToken, error)

	// Anthropic API keys (multi-account pool for the anthropic provider).
	ListAnthropicKeys() ([]AnthropicKey, error)
	InsertAnthropicKey(k AnthropicKey) (int64, error)
	SetAnthropicKeyEnabled(id int64, enabled bool) error
	TouchAnthropicKey(id int64) error
	DeleteAnthropicKey(id int64) error
	GetAnthropicKey(id int64) (*AnthropicKey, error)
	EnabledAnthropicKeyTokens() ([]AnthropicKeyToken, error)

	// Scan nodes: remote VPSes that run nuclei/heavy scans.
	ListScanNodes() ([]ScanNode, error)
	InsertScanNode(n ScanNode) (int64, error)
	SetScanNodeEnabled(id int64, enabled bool) error
	SetScanNodeHealth(id int64, healthy bool, version, checkError string) error
	SetScanNodeFullScans(id int64, n int) error
	SetScanNodeImage(id int64, image string) error
	SetScanNodeHostKey(id int64, hostKey string) error
	DeleteScanNode(id int64) error
	GetScanNode(id int64) (*ScanNode, error)

	// Dashboard users (multi-user auth: roles admin/viewer, shared workspace).
	ListUsers() ([]User, error)
	GetUserByID(id int64) (*User, error)
	GetUserByUsername(username string) (*User, error)
	CreateUser(username, passwordHash, role string) (int64, error)
	UpdateUserPassword(id int64, passwordHash string) error
	UpdateUserRole(id int64, role string) error
	SetUserDisabled(id int64, disabled bool) error
	SetUserPlatformNames(id int64, names []string) error
	TouchUserLogin(id int64) error
	DeleteUser(id int64) error
	CountUsers() (int, error)
	CountAdmins() (int, error)
	SetUserTokensValidAfter(id int64, unix int64) error

	// Audit log (who did what — admin-visible activity trail).
	InsertAuditEvent(e AuditEvent) error
	ListAuditEvents(limit int, actor, action string) ([]AuditEvent, error)

	// Bug-bounty program catalog (for keyword/domain program lookup).
	UpsertCatalogProgram(p CatalogProgram) (int64, error)
	ReplaceCatalogDomains(programID int64, domains []CatalogDomain) error
	ClearCatalogSource(source string) error
	SearchCatalogByKeyword(q string, limit int) ([]CatalogProgram, error)
	SearchCatalogByDomain(q string, limit int) ([]CatalogDomainMatch, error)
	CatalogProgramsBySource(source string) (map[string]CatalogProgram, error)
	CatalogCounts() (programs int, domains int, err error)

	// UpdateScanStats updates the counts for findings/files and errors.
	UpdateScanStats(scanID string, filesUploaded, errorCount int) error
	// IncrementScanResultCount adds n to a scan's files_uploaded atomically.
	IncrementScanResultCount(scanID string, n int) error
	// IncrementScanErrorCount adds n to a scan's error_count atomically.
	IncrementScanErrorCount(scanID string, n int) error

	// Close closes the database connection
	Close()
}

// BBPAccount is one bug-bounty platform account (a platform can have several).
// Token/Username/Email/Password are used per platform's auth model:
//
//	h1  -> Username + Token          bc/it/ywh -> Token (ywh may use Email+Password)
type BBPAccount struct {
	ID         int64     `json:"id"`
	Platform   string    `json:"platform"`
	Label      string    `json:"label"`
	Username   string    `json:"username"`
	Token      string    `json:"token"`
	Email      string    `json:"email"`
	Password   string    `json:"password"`
	TOTPSecret string    `json:"totp_secret"` // base32 2FA seed, for auto-reauth (YWH)
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`

	// MoneyShare is the percentage (0-100) of this account's bounties counted
	// in Money: 100 for the operator's own accounts, 50 for a shared/collab
	// account, 0 for an account that belongs to someone else. Upsert never
	// touches it; only SetBBPAccountMoneyShare does.
	MoneyShare int `json:"money_share"`
}

// User is one dashboard login account. Roles: "admin" (full access, can manage
// users) or "viewer" (read-only — the auth middleware rejects mutating requests).
// PasswordHash is a bcrypt hash and is never serialized to API responses.
type User struct {
	ID           int64      `json:"id"`
	Username     string     `json:"username"`
	PasswordHash string     `json:"-"`
	Role         string     `json:"role"`
	Disabled     bool       `json:"disabled"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	// TokensValidAfter (unix seconds) is the per-user session revocation
	// cutoff: tokens with an iat before it are rejected. Bumped on logout,
	// password change, disable and role change.
	TokensValidAfter int64 `json:"-"`
	// PlatformNames are the usernames this person has on the platforms, next to Username:
	// the news of the reports with one of them is theirs.
	PlatformNames []string `json:"platform_names,omitempty"`
}

// AuditEvent is one entry in the admin activity log: who (Actor) did what
// (Action, e.g. "scan.launch", "user.delete", "settings.update") to what
// (Target), with optional Detail and the source IP.
type AuditEvent struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	IP        string    `json:"ip,omitempty"`
}

// CatalogProgram is one bug-bounty program in the lookup catalog.
type CatalogProgram struct {
	ID           int64     `json:"id"`
	Source       string    `json:"source"` // h1, bc, it, ywh, as93
	Company      string    `json:"company"`
	Handle       string    `json:"handle"`
	URL          string    `json:"url"`
	Rewards      string    `json:"rewards"`
	SafeHarbor   string    `json:"safe_harbor"`
	OffersBounty bool      `json:"offers_bounty"`
	Status       string    `json:"status"` // active, paused, closed, draft
	UpdatedAt    time.Time `json:"updated_at"`
}

// CatalogDomain is one in/out-of-scope domain for a catalog program.
type CatalogDomain struct {
	Domain  string `json:"domain"`
	InScope bool   `json:"in_scope"`
}

// CatalogDomainMatch is a domain-search hit: the owning program plus whether the
// matched domain is in or out of scope.
type CatalogDomainMatch struct {
	CatalogProgram
	MatchedDomain string `json:"matched_domain"`
	InScope       bool   `json:"in_scope"`
	MatchKind     string `json:"match_kind,omitempty"`     // exact | wildcard | related | below (see db.CatalogMatch*)
	InScopeHosts  int    `json:"in_scope_hosts,omitempty"` // below: how many of its hosts under the searched one are in scope
}

// ScanRecord represents a scan stored in the database
type ScanRecord struct {
	ID              int        `json:"id"`
	ScanID          string     `json:"scan_id"`
	ScanType        string     `json:"scan_type"`
	Target          string     `json:"target"`
	Status          string     `json:"status"`
	ChannelID       string     `json:"channel_id,omitempty"`
	ThreadID        string     `json:"thread_id,omitempty"`
	MessageID       string     `json:"message_id,omitempty"`
	CurrentPhase    int        `json:"current_phase"`
	TotalPhases     int        `json:"total_phases"`
	PhaseName       string     `json:"phase_name,omitempty"`
	PhaseStartTime  *time.Time `json:"phase_start_time,omitempty"`
	CompletedPhases []string   `json:"completed_phases,omitempty"`
	FailedPhases    []string   `json:"failed_phases,omitempty"`
	FilesUploaded   int        `json:"files_uploaded"`
	ErrorCount      int        `json:"error_count"`
	StartedAt       time.Time  `json:"started_at"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
	LastUpdate      time.Time  `json:"last_update"`
	Command         string     `json:"command,omitempty"`
	ResultURL       string     `json:"result_url,omitempty"`
	CreatedBy       string     `json:"created_by,omitempty"`  // dashboard username that started the scan ("" = system/automated)
	Name            string     `json:"name,omitempty"`        // operator-supplied display name ("" = none)
	Description     string     `json:"description,omitempty"` // operator notes on what the scan is for
	// Private is not a scans column: the API layer fills it from the
	// private_scans table (admin-only scans; see scan_private.go).
	Private bool `json:"private,omitempty"`
	// CanPause (Pause works for this running scan) and PauseRequested (it
	// pauses after the batch it is running) are no columns either: the API
	// layer fills them from the running worker (scan_pause.go).
	CanPause       bool `json:"can_pause,omitempty"`
	PauseRequested bool `json:"pause_requested,omitempty"`
	// How far a nuclei sweep over all hosts is, and whether it waits for its
	// turn behind another one. The API layer fills these in too.
	HostsDone    int  `json:"hosts_done,omitempty"`
	HostsTotal   int  `json:"hosts_total,omitempty"`
	WaitsForTurn bool `json:"waits_for_turn,omitempty"`
	// RunFirst: it waits, and someone put it before all others that do.
	RunFirst bool `json:"run_first,omitempty"`
}

// ScanArtifact is a result file of a scan; scan_files.go holds its content.
type ScanArtifact struct {
	ID          int       `json:"id"`
	ScanID      string    `json:"scan_id"`
	FileName    string    `json:"file_name"`
	LocalPath   string    `json:"local_path,omitempty"`
	Key         string    `json:"key"` // the path below the results directory; unique within the scan
	SizeBytes   int64     `json:"size_bytes"`
	LineCount   int       `json:"line_count"`
	ContentType string    `json:"content_type,omitempty"`
	Module      string    `json:"module,omitempty"`   // The module that produced this artifact (e.g., "nuclei", "subfinder", "httpx")
	Category    string    `json:"category,omitempty"` // Artifact category (e.g., "vulnerability", "recon", "config")
	CreatedAt   time.Time `json:"created_at"`
	Stored      bool      `json:"stored"` // the database holds its content
}

// ScanProgress represents progress update for a scan
type ScanProgress struct {
	CurrentPhase    int
	TotalPhases     int
	PhaseName       string
	PhaseStartTime  time.Time
	CompletedPhases []string
	FailedPhases    []string
	FilesUploaded   int
	ErrorCount      int
}

// KeyhackTemplate represents a stored key validation template
type KeyhackTemplate struct {
	Keyname         string
	CommandTemplate string
	Method          string
	URL             string
	Header          string
	Body            string
	Notes           string
	Description     string
}

// ReportTemplate represents a report template stored in database.
type ReportTemplate struct {
	Name      string
	Content   string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// MonitorTarget represents a URL/page monitoring target
type MonitorTarget struct {
	ID          int
	URL         string
	Strategy    string
	Pattern     string
	IsRunning   bool
	LastHash    string     // hash of last fetched content (for change detection)
	LastRunAt   *time.Time // when this target was last actually checked
	ChangeCount int        // total number of changes detected
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// SubdomainMonitorTarget represents a subdomain monitoring target
type SubdomainMonitorTarget struct {
	ID        int
	Domain    string
	Interval  int  // Check interval in seconds
	Threads   int  // Threads for httpx
	CheckNew  bool // Check for new subdomains (drives passive re-enumeration each cycle)
	MonitorJS bool // Diff JS endpoints each cycle (heavier: crawls live hosts' bundles)
	IsRunning bool
	LastRunAt *time.Time // when this target was last actually checked (NOT the same as UpdatedAt)
	CreatedAt time.Time
	UpdatedAt time.Time
}

// HunterMonitorTarget tracks a HackerOne username's public reputation/signal/rank
// and resolved-report hacktivity. UserID is the platform's numeric user ID,
// resolved from the username on first check and cached (avoids re-resolving it
// every poll). Last* fields hold the most recent known snapshot for diffing.
type HunterMonitorTarget struct {
	ID              int64
	Username        string
	UserID          string // H1 numeric user ID, cached after first resolution
	IntervalSeconds int
	IsRunning       bool
	LastReputation  *float64
	LastSignal      *float64
	LastRank        *float64
	LastRunAt       *time.Time
	CreatedAt       time.Time
}

// HunterResolvedReport is one resolved-report hacktivity entry already recorded
// as seen for a hunter monitor target (used to detect newly-resolved reports).
type HunterResolvedReport struct {
	ID            int64
	TargetID      int64
	ReportID      string
	ProgramHandle string
	ProgramName   string
	ResolvedAt    time.Time
	FirstSeenAt   time.Time
}

// JSEndpoint is a single API endpoint extracted from a domain's JavaScript bundles.
type JSEndpoint struct {
	Endpoint string // e.g. /api/v2/users
	SourceJS string // the JS URL it was found in (best-effort)
}

// PersistedProgramScope is the last-known-good scope summary for a single
// bug-bounty program. UpsertProgramScope writes one of these PER successful
// fetch; a failed/rate-limited fetch must never call upsert. The serving layer
// overlays this on top of the freshly-built catalogue so the dashboard keeps
// showing real values even when this refresh's enrichment came back empty.
type PersistedProgramScope struct {
	Platform              string // "h1" | "bc" | "it"
	Handle                string // platform handle (e.g. "acme-bbp")
	ScopeTargets          int
	LatestTarget          string
	LatestTargetUpdatedAt string
	LatestTargetBrief     string
	FetchedAt             time.Time
}

// MonitorChange records a detected change for history/querying
type MonitorChange struct {
	ID         int
	TargetType string // "subdomain" | "url"
	TargetID   int    // FK to subdomain_monitor_targets or updates_targets
	Domain     string // domain or URL being monitored
	ChangeType string // "new_subdomain", "became_live", "became_dead", "status_changed", "content_changed", "new_js_endpoint"
	Detail     string // JSON blob with old/new values
	DetectedAt time.Time
	Notified   bool // whether a webhook alert was sent
}

// SubdomainStatus represents a subdomain with its status information
type SubdomainStatus struct {
	Subdomain   string `json:"subdomain"`
	HTTPURL     string `json:"http_url"`
	HTTPSURL    string `json:"https_url"`
	HTTPStatus  int    `json:"http_status"`
	HTTPSStatus int    `json:"https_status"`
	IsLive      bool   `json:"is_live"`
	Techs       string `json:"techs,omitempty"`
	CNAMEs      string `json:"cnames,omitempty"`
	Source      string `json:"source,omitempty"` // "hunt": a hunt found the name
	// SeenBy is "hunt" while what is known about the host answering is a hunt's word:
	// AutoAR itself has not looked, or had no answer.
	SeenBy string `json:"-"`
	// Host is the scheme-prefixed probed URL (https://sub.domain.com) for display
	// and export. It is computed from the probe results via BestURL, not stored —
	// the subdomain column stays a bare hostname (the unique dedup key). Populated
	// by the API layer before returning; empty in raw DB reads.
	Host string `json:"host,omitempty"`
}

// BestURL returns the scheme-prefixed URL to use for this subdomain, preferring
// the scheme that actually responded (https first). Used so downstream nuclei
// scans can target the already-probed URL and skip re-running httpx.
func (s SubdomainStatus) BestURL() string {
	switch {
	case s.HTTPSStatus > 0 && s.HTTPSURL != "":
		return s.HTTPSURL
	case s.HTTPStatus > 0 && s.HTTPURL != "":
		return s.HTTPURL
	case s.HTTPSURL != "":
		return s.HTTPSURL
	case s.HTTPURL != "":
		return s.HTTPURL
	case s.Subdomain != "":
		return "https://" + s.Subdomain
	default:
		return ""
	}
}

// GlobalSubdomain extends SubdomainStatus with the root domain
type GlobalSubdomain struct {
	SubdomainStatus
	Domain string `json:"domain"`
}

// DomainWithCounts is one row of the domain listing aggregate.
type DomainWithCounts struct {
	Domain         string `json:"domain"`
	SubdomainCount int    `json:"subdomain_count"`
	LiveCount      int    `json:"live_count"`
}

// JSMonitorTarget is one root domain enrolled in the JS-file monitor.
type JSMonitorTarget struct {
	ID              int
	Domain          string
	IntervalSeconds int
	Threads         int
	IsRunning       bool
	LastRunAt       *time.Time
	FileCount       int // filled by ListJSMonitorTargets for the dashboard
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// JSMonitorFile is one discovered JS file with its last-seen content fingerprint
// and the endpoints/secrets extracted from that snapshot.
type JSMonitorFile struct {
	ID            int64
	TargetID      int
	Domain        string
	URL           string
	SHA256        string
	Endpoints     string // JSON array of endpoint paths
	Secrets       string // JSON array of "type: value" strings
	ContentLength int64
	LastStatus    int
	FirstSeen     time.Time
	LastSeen      time.Time
}
