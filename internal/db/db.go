package db

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	dbInstance DB
	initMu     sync.Mutex

	schemaMu   sync.Mutex
	schemaDone atomic.Bool
	schemaErr  error     // of the last try, while it is not done
	schemaAt   time.Time // of the last try
)

// schemaRetry is the shortest time between two tries to set up the schema.
const schemaRetry = 5 * time.Second

// SetDB replaces the global DB instance. Use for test injection. The replaced
// instance's EnsureSchema latch is reset too, so the next EnsureSchema call
// initializes the schema of the instance that is actually in use.
func SetDB(newDB DB) {
	initMu.Lock()
	dbInstance = newDB
	initMu.Unlock()
	schemaMu.Lock()
	defer schemaMu.Unlock()
	schemaDone.Store(false)
	schemaErr = nil
}

// EnsureSchema runs InitSchema until it worked once, and then never again in this
// process. A database that was away when the first call came is set up by a later one.
func EnsureSchema() error {
	if schemaDone.Load() {
		return nil
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if schemaDone.Load() || schemaErr != nil && time.Since(schemaAt) < schemaRetry {
		return schemaErr
	}
	schemaErr = InitSchema()
	schemaAt = time.Now()
	schemaDone.Store(schemaErr == nil)
	return schemaErr
}

// Wait connects to the database and gives it up to limit to come up: after a reboot
// of the server it starts at the same moment as AutoAR. A database that answers with
// a refusal, such as a wrong password, is not waited for, nor is a wrong DB_TYPE.
func Wait(limit time.Duration) error {
	if err := CheckType(); err != nil {
		return err
	}
	const startingUp = "57P03"
	for start, told := time.Now(), false; ; time.Sleep(time.Second) {
		err := Init()
		var answer *pgconn.PgError
		if err == nil || errors.As(err, &answer) && answer.Code != startingUp || time.Since(start) >= limit {
			return err
		}
		if !told {
			told = true
			logger.GetLogger().Infof("[INFO] The database does not answer yet, waiting up to %s: %v", limit, err)
		}
	}
}

// Init connects to the PostgreSQL database that the DB_* environment variables name.
func Init() error {
	// Reuse a single pool / connection — calling Init() on every HTTP handler must not
	// allocate new pools (Supabase and other hosts enforce max connections).
	initMu.Lock()
	defer initMu.Unlock()
	if dbInstance != nil {
		return nil
	}

	if err := CheckType(); err != nil {
		return err
	}
	pgDB := &PostgresDB{}
	if err := pgDB.Init(); err != nil {
		return err
	}
	dbInstance = pgDB
	if os.Getenv("AUTOAR_SILENT") != "true" {
		logger.GetLogger().Info("[INFO] Using PostgreSQL database")
	}
	return nil
}

// CheckType refuses a DB_TYPE that names another database than PostgreSQL. No later try
// can heal that, so AutoAR does not start with it.
func CheckType() error {
	switch dbType := getEnv("DB_TYPE", "postgresql"); strings.ToLower(dbType) {
	case "postgresql", "postgres":
		return nil
	case "sqlite", "sqlite3":
		return errors.New("SQLite is no longer supported since AutoAR 7.3.0: set DB_TYPE=postgresql, and DB_HOST to the address of a PostgreSQL database")
	default:
		return fmt.Errorf("unsupported database type: %s (supported: postgresql)", dbType)
	}
}

// InitSchema initializes the database schema
func InitSchema() error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.InitSchema()
}

// InsertOrGetDomain inserts a domain or returns existing domain ID
func InsertOrGetDomain(domain string) (int, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.InsertOrGetDomain(domain)
}

// BatchInsertSubdomains inserts multiple subdomains for a domain
func BatchInsertSubdomains(domain string, subdomains []string, isLive bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.BatchInsertSubdomains(domain, subdomains, isLive)
}

// InsertSubdomain inserts or updates a single subdomain
func InsertSubdomain(domain, subdomain string, isLive bool, httpURL, httpsURL string, httpStatus, httpsStatus int) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.InsertSubdomain(domain, subdomain, isLive, httpURL, httpsURL, httpStatus, httpsStatus)
}

// ListJSEndpoints returns all known JS-derived endpoints for a domain (for diffing).
func ListJSEndpoints(domain string) ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListJSEndpoints(domain)
}

// InsertJSEndpoints records JS-derived endpoints for a domain (idempotent).
func InsertJSEndpoints(domain string, endpoints []JSEndpoint) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.InsertJSEndpoints(domain, endpoints)
}

// ListProgramScopeAssets returns the stored in-scope assets for a program.
func ListProgramScopeAssets(programKey string) ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListProgramScopeAssets(programKey)
}

// RecordProgramScopeAssets diffs+stores a program's assets, returning newly-seen ones.
func RecordProgramScopeAssets(programKey string, assets []string) ([]string, bool, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, false, err
		}
	}
	return dbInstance.RecordProgramScopeAssets(programKey, assets)
}

// TruncateProgramScopeAssets wipes every program_assets row.
func TruncateProgramScopeAssets() (int64, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.TruncateProgramScopeAssets()
}

// DeleteMonitorChangesByType clears monitor_changes rows of the given change type.
func DeleteMonitorChangesByType(changeType string) (int64, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.DeleteMonitorChangesByType(changeType)
}

// UpsertProgramScope persists last-known-good scope for one program.
func UpsertProgramScope(s PersistedProgramScope) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpsertProgramScope(s)
}

// LoadProgramScopes returns every persisted scope row keyed by platform:handle.
func LoadProgramScopes() (map[string]PersistedProgramScope, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.LoadProgramScopes()
}

// InsertKeyhackTemplate inserts or updates one keyhack validation template,
// keyed on keyname. Restored for the catalog seeder (internal/api/keyhack_seed.go):
// nothing called it, so the table was always empty.
func InsertKeyhackTemplate(keyname, commandTemplate, method, url, header, body, notes, description string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.InsertKeyhackTemplate(keyname, commandTemplate, method, url, header, body, notes, description)
}

// ListKeyhackTemplates returns all keyhack templates.
func ListKeyhackTemplates() ([]KeyhackTemplate, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListKeyhackTemplates()
}

// SearchKeyhackTemplates searches keyhack templates by keyname or description.
func SearchKeyhackTemplates(query string) ([]KeyhackTemplate, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.SearchKeyhackTemplates(query)
}

// UpsertReportTemplate inserts or updates a report template.
func UpsertReportTemplate(name, content string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpsertReportTemplate(name, content)
}

// GetReportTemplate returns a report template by name.
func GetReportTemplate(name string) (*ReportTemplate, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.GetReportTemplate(name)
}

// ListReportTemplates returns all report templates.
func ListReportTemplates() ([]ReportTemplate, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListReportTemplates()
}

// DeleteReportTemplate deletes a report template by name.
func DeleteReportTemplate(name string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.DeleteReportTemplate(name)
}

// ListDomains returns all distinct domains stored in the database.
func ListDomains() ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListDomains()
}

// ListDomainsWithCounts returns every domain with subdomain/live counts in one
// aggregate query (see the DB interface for why this exists).
func ListDomainsWithCounts() ([]DomainWithCounts, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListDomainsWithCounts()
}

// ListSubdomains returns all subdomains for a given domain.
func ListSubdomains(domain string) ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListSubdomains(domain)
}

// ListSubdomainsWithStatus returns all subdomains with their status codes for a given domain.
func ListSubdomainsWithStatus(domain string) ([]SubdomainStatus, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListSubdomainsWithStatus(domain)
}

// ListLiveSubdomainURLs returns the stored, scheme-prefixed URL for every live
// subdomain of a domain (e.g. https://api.example.com). Using these as nuclei
// targets lets a scan skip the httpx probing step, since the scheme was already
// resolved when the subdomain was probed. Returns nothing if the domain has no
// live subdomains stored yet (caller should then run httpx).
func ListLiveSubdomainURLs(domain string) ([]string, error) {
	subs, err := ListSubdomainsWithStatus(domain)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(subs))
	for _, s := range subs {
		if !s.IsLive {
			continue
		}
		if u := s.BestURL(); u != "" {
			out = append(out, u)
		}
	}
	return out, nil
}

// ListAllSubdomainsPaginated returns one page of the subdomains of all domains.
func ListAllSubdomainsPaginated(limit, offset int) ([]GlobalSubdomain, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListAllSubdomainsPaginated(limit, offset)
}

// UpdateSubdomainTech updates the technology stack string for a resolved subdomain
func UpdateSubdomainTech(domain, subdomain, techs string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateSubdomainTech(domain, subdomain, techs)
}

// UpdateSubdomainFull updates multiple recon fields for a subdomain at once
func UpdateSubdomainFull(domain, subdomain string, techs, title string, statusCode int, isLive bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateSubdomainFull(domain, subdomain, techs, title, statusCode, isLive)
}

// UpdateSubdomainCNAME updates the mapped CNAME record for a subdomain
func UpdateSubdomainCNAME(domain, subdomain, cnames string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateSubdomainCNAME(domain, subdomain, cnames)
}

// ListLiveSubdomains returns only live subdomains (is_live=true) with their URLs for a given domain.
func ListLiveSubdomains(domain string) ([]SubdomainStatus, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListLiveSubdomains(domain)
}

// CountSubdomains returns the count of subdomains for a given domain.
func CountSubdomains(domain string) (int, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.CountSubdomains(domain)
}

// DeleteDomain deletes a domain row (cascades subdomains, js_files), related scans + artifacts,
// monitor history under that root, its routes, scripts and addresses, and the subdomain
// monitor target row when present.
func DeleteDomain(domain string) error {
	if _, err := ensureAssetTables(); err != nil {
		return err
	}
	if err := ensureHostPorts(); err != nil {
		return err
	}
	if err := keepPrivateTargets(); err != nil {
		return err
	}
	domainsMu.Lock()
	defer domainsMu.Unlock()
	if err := dbInstance.DeleteDomain(domain); err != nil {
		return err
	}
	_ = DeleteOrphanScanResults() // the domain's scans went without DeleteScan
	return nil
}

// ListAllScanIDs returns all scan IDs (newest first).
func ListAllScanIDs() ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListAllScanIDs()
}

// ListScanIDsForDomainRoot lists scans for a root domain and its subdomains.
func ListScanIDsForDomainRoot(domain string) ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListScanIDsForDomainRoot(domain)
}

// ListMonitorTargets returns all monitoring targets
func ListMonitorTargets() ([]MonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListMonitorTargets()
}

// AddMonitorTarget adds a new monitoring target
func AddMonitorTarget(url, strategy, pattern string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.AddMonitorTarget(url, strategy, pattern)
}

// RemoveMonitorTarget removes a monitoring target by URL
func RemoveMonitorTarget(url string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.RemoveMonitorTarget(url)
}

// SetMonitorRunningStatus updates the running status of a monitor target
func SetMonitorRunningStatus(id int, isRunning bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.SetMonitorRunningStatus(id, isRunning)
}

// GetMonitorTargetByID returns a single monitor target by ID.
func GetMonitorTargetByID(id int) (*MonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.GetMonitorTargetByID(id)
}

// ListSubdomainMonitorTargets returns all subdomain monitoring targets
func ListSubdomainMonitorTargets() ([]SubdomainMonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListSubdomainMonitorTargets()
}

// AddSubdomainMonitorTarget adds a new subdomain monitoring target.
// monitorJS enables the (heavier) per-cycle JS endpoint diff for the domain.
func AddSubdomainMonitorTarget(domain string, interval int, threads int, checkNew, monitorJS bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.AddSubdomainMonitorTarget(domain, interval, threads, checkNew, monitorJS)
}

// RemoveSubdomainMonitorTarget removes a subdomain monitoring target by domain
func RemoveSubdomainMonitorTarget(domain string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.RemoveSubdomainMonitorTarget(domain)
}

// SetSubdomainMonitorRunningStatus updates the running status of a subdomain monitor target
func SetSubdomainMonitorRunningStatus(id int, isRunning bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.SetSubdomainMonitorRunningStatus(id, isRunning)
}

// GetSubdomainMonitorTargetByID returns a single subdomain monitor target by ID
func GetSubdomainMonitorTargetByID(id int) (*SubdomainMonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.GetSubdomainMonitorTargetByID(id)
}

// UpdateSubdomainMonitorLastRun updates last_run_at for a subdomain monitor target (fixes timer bug)
func UpdateSubdomainMonitorLastRun(id int) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateSubdomainMonitorLastRun(id)
}

// ListHunterMonitorTargets returns all hunter monitoring targets
func ListHunterMonitorTargets() ([]HunterMonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListHunterMonitorTargets()
}

// AddHunterMonitorTarget adds (or updates the interval of) a hunter monitoring target
func AddHunterMonitorTarget(username string, intervalSeconds int) (int64, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.AddHunterMonitorTarget(username, intervalSeconds)
}

// RemoveHunterMonitorTarget removes a hunter monitoring target by ID
func RemoveHunterMonitorTarget(id int64) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.RemoveHunterMonitorTarget(id)
}

// SetHunterMonitorRunningStatus updates the running status of a hunter monitor target
func SetHunterMonitorRunningStatus(id int64, isRunning bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.SetHunterMonitorRunningStatus(id, isRunning)
}

// GetHunterMonitorTargetByID returns a single hunter monitor target by ID
func GetHunterMonitorTargetByID(id int64) (*HunterMonitorTarget, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.GetHunterMonitorTargetByID(id)
}

// UpdateHunterMonitorSnapshot updates the cached user id and reputation/signal/rank snapshot for a hunter monitor target
func UpdateHunterMonitorSnapshot(id int64, userID string, reputation, signal, rank float64) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateHunterMonitorSnapshot(id, userID, reputation, signal, rank)
}

// ResetHunterMonitorLastRun clears last_run_at so the next pass re-baselines and posts a snapshot
func ResetHunterMonitorLastRun(id int64) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.ResetHunterMonitorLastRun(id)
}

// HasSeenHunterReport reports whether a resolved report has already been recorded for a hunter monitor target
func HasSeenHunterReport(targetID int64, reportID string) (bool, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return false, err
		}
	}
	return dbInstance.HasSeenHunterReport(targetID, reportID)
}

// RecordSeenHunterReport records a resolved report as seen for a hunter monitor target
func RecordSeenHunterReport(targetID int64, reportID, programHandle, programName string, resolvedAt time.Time) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.RecordSeenHunterReport(targetID, reportID, programHandle, programName, resolvedAt)
}

// UpdateMonitorTargetLastRun updates last_hash and last_run_at for a URL monitor target
func UpdateMonitorTargetLastRun(id int, hash string, changed bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateMonitorTargetLastRun(id, hash, changed)
}

// InsertMonitorChange records a detected change in the monitor_changes table
func InsertMonitorChange(change *MonitorChange) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.InsertMonitorChange(change)
}

// ListMonitorChanges lists recent monitor changes, optionally filtered by domain
func ListMonitorChanges(domain string, limit int) ([]MonitorChange, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListMonitorChanges(domain, limit)
}

// ClearMonitorChanges deletes monitor change history and resets per-URL change counters.
func ClearMonitorChanges() error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.ClearMonitorChanges()
}

// CreateScan creates a new scan record
func CreateScan(scan *ScanRecord) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.CreateScan(scan)
}

// ErrScanNotResumable is returned by ReactivateScan when the scan row is gone or
// no longer in a resumable state (failed / timed_out / cancelled / stopped) —
// e.g. a concurrent resume already flipped it to running.
var ErrScanNotResumable = errors.New("scan is not in a resumable state")

// resumableScanStatusesSQL lists the (lowercase) statuses ReactivateScan may
// re-open.
const resumableScanStatusesSQL = `'failed', 'timed_out', 'cancelled', 'stopped'`

// ScanStatusQueued is a launched scan waiting for a free scan slot. The row is
// written at launch, so the scan is visible (scan detail, lists, deploy
// checks) and cancellable before it runs.
const ScanStatusQueued = "queued"

// defaultScanTimestamps fills a new scan row's zero started_at/last_update with
// now. CLI-created rows used to be inserted without them, so the orphan reaper
// saw them as idle since year 1 and closed running CLI scans within minutes.
func defaultScanTimestamps(scan *ScanRecord) {
	if scan == nil {
		return
	}
	if scan.StartedAt.IsZero() {
		scan.StartedAt = time.Now()
	}
	if scan.LastUpdate.IsZero() {
		scan.LastUpdate = scan.StartedAt
	}
}

// backfillScanTimestamps substitutes a row's created_at for zero
// started_at/last_update values (legacy CLI rows), so idle-time checks see a
// real age instead of "idle since year 1".
func backfillScanTimestamps(scan *ScanRecord, createdAt time.Time) {
	if scan == nil || createdAt.IsZero() {
		return
	}
	if scan.StartedAt.IsZero() {
		scan.StartedAt = createdAt
	}
	if scan.LastUpdate.IsZero() {
		scan.LastUpdate = createdAt
	}
}

// ReactivateScan re-opens an existing scan for a phase-level resume.
func ReactivateScan(scanID string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.ReactivateScan(scanID)
}

// StartQueuedScan moves a queued scan to running (see DB.StartQueuedScan).
func StartQueuedScan(scanID string) (bool, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return false, err
		}
	}
	return dbInstance.StartQueuedScan(scanID)
}

// UpdateScanProgress updates scan progress
func UpdateScanProgress(scanID string, progress *ScanProgress) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateScanProgress(scanID, progress)
}

// UpdateScanStatus updates scan status
func UpdateScanStatus(scanID string, status string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateScanStatus(scanID, status)
}

// AppendScanPhase atomically appends a phase name to completed_phases or failed_phases.
func AppendScanPhase(scanID, phaseName string, failed bool) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.AppendScanPhase(scanID, phaseName, failed)
}

// IsPhaseCompleted checks if a specific phase was already successfully completed for a scan.
func IsPhaseCompleted(scanID, phaseName string) bool {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return false
		}
	}
	return dbInstance.IsPhaseCompleted(scanID, phaseName)
}

// UpdateScanResult updates scan status and result URL
func UpdateScanResult(scanID, status, resultURL string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateScanResult(scanID, status, resultURL)
}

// GetScan retrieves a scan by ID
func GetScan(scanID string) (*ScanRecord, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.GetScan(scanID)
}

// ListActiveScans lists all active scans
func ListActiveScans() ([]*ScanRecord, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListActiveScans()
}

// FailStaleActiveScans marks in-progress DB scans as failed (no worker after restart).
func FailStaleActiveScans() (int64, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return 0, err
		}
	}
	return dbInstance.FailStaleActiveScans()
}

// ListRecentScans lists recent scans
func ListRecentScans(limit int) ([]*ScanRecord, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListRecentScans(limit)
}

// AppendScanArtifact stores an artifact generated by a scan.
func AppendScanArtifact(artifact *ScanArtifact) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.AppendScanArtifact(artifact)
}

// ListScanArtifacts returns artifacts for a scan ordered by newest first.
func ListScanArtifacts(scanID string) ([]*ScanArtifact, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListScanArtifacts(scanID)
}

// DeleteScan deletes a scan record
func DeleteScan(scanID string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	if err := keepPrivateTargets(); err != nil {
		return err
	}
	if err := dbInstance.DeleteScan(scanID); err != nil {
		return err
	}
	_ = DeleteScanLaunchSpec(scanID) // best effort: an orphan spec only costs a row
	_ = DeleteScanResults(scanID)    // best effort: orphan rows are swept with the next domain delete
	return nil
}

// r2KeyQueryChunk bounds how many keys one ListR2KeysReferencedByOtherScans
// query carries.
const r2KeyQueryChunk = 500

// ListR2KeysReferencedByOtherScans returns which of keys are still indexed by
// a scan other than scanID — artifact keys are path-based, so scans of the
// same target share objects and a delete must not remove them from under the
// scans that remain.
func ListR2KeysReferencedByOtherScans(scanID string, keys []string) (map[string]bool, error) {
	if len(keys) == 0 {
		return map[string]bool{}, nil
	}
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListR2KeysReferencedByOtherScans(scanID, keys)
}

// ListScanTargetsContaining returns other scans' targets containing needle
// (case-insensitive pre-filter; callers normalize and compare).
func ListScanTargetsContaining(excludeScanID, needle string) ([]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListScanTargetsContaining(excludeScanID, needle)
}

// UpdateScanStats updates the counts for findings/files and errors.
// IncrementScanResultCount adds n to a scan's result count (files_uploaded).
func IncrementScanResultCount(scanID string, n int) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.IncrementScanResultCount(scanID, n)
}

// IncrementScanErrorCount adds n to a scan's error_count (see RecordScanWarning).
func IncrementScanErrorCount(scanID string, n int) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.IncrementScanErrorCount(scanID, n)
}

func UpdateScanStats(scanID string, filesUploaded, errorCount int) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.UpdateScanStats(scanID, filesUploaded, errorCount)
}

// Close closes the database connection pool
func Close() {
	if dbInstance != nil {
		dbInstance.Close()
	}
}

// ListVulnerableDNSProviders returns all vulnerable DNS providers from the database
func ListVulnerableDNSProviders() (map[string]string, error) {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return nil, err
		}
	}
	return dbInstance.ListVulnerableDNSProviders()
}

// AddVulnerableDNSProvider adds or updates a vulnerable DNS provider
func AddVulnerableDNSProvider(name, fingerprint string) error {
	if dbInstance == nil {
		if err := Init(); err != nil {
			return err
		}
	}
	return dbInstance.AddVulnerableDNSProvider(name, fingerprint)
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// ── JS file monitor (package-level wrappers) ─────────────────────────────────

func ListJSMonitorTargets() ([]JSMonitorTarget, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListJSMonitorTargets()
}

func AddJSMonitorTarget(domain string, intervalSeconds, threads int) (int, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.AddJSMonitorTarget(domain, intervalSeconds, threads)
}

func DeleteJSMonitorTarget(id int) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.DeleteJSMonitorTarget(id)
}

func TouchJSMonitorRun(id int) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.TouchJSMonitorRun(id)
}

func ListJSMonitorFiles(targetID int) ([]JSMonitorFile, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListJSMonitorFiles(targetID)
}

func GetJSMonitorFileByURL(rawURL string) (*JSMonitorFile, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetJSMonitorFileByURL(rawURL)
}

func UpsertJSMonitorFile(f JSMonitorFile) error {
	if err := Init(); err != nil {
		return err
	}
	if err := dbInstance.UpsertJSMonitorFile(f); err != nil {
		return err
	}
	return saveScriptFile(f)
}

func MarkJSMonitorFileSeen(id int64, status int) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.MarkJSMonitorFileSeen(id, status)
}

func CountRunningScansForTarget(target string) (int, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.CountRunningScansForTarget(target)
}
