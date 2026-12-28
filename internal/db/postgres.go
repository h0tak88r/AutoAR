package db

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresDB implements the DB interface for PostgreSQL
type PostgresDB struct {
	pool *pgxpool.Pool
	ctx  context.Context
}

// Init initializes the PostgreSQL database connection pool
func (p *PostgresDB) Init() error {
	// The effective connection string (DB_HOST URI, or assembled from DB_*;
	// DATABASE_URL as fallback) comes from one shared helper so backup tooling
	// always targets the same database as the app. See pgconninfo.go.
	connStr := postgresDSNFromEnv()

	config, err := pgxpool.ParseConfig(connStr)
	if err != nil {
		return fmt.Errorf("failed to parse connection string: %v", err)
	}

	// Disable prepared statements for compatibility with PgBouncer/Supabase poolers
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol

	// Pool size: default low for Supabase transaction pooler (shared max connections).
	maxConns := int32(10)
	if v := os.Getenv("DB_MAX_CONNS"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 32); err == nil && n > 0 && n <= 100 {
			maxConns = int32(n)
		}
	}
	minConns := int32(2)
	if maxConns < minConns {
		minConns = maxConns
	}

	config.MaxConns = maxConns
	config.MinConns = minConns
	config.MaxConnLifetime = time.Hour
	config.MaxConnIdleTime = time.Minute * 30

	p.ctx = context.Background()
	p.pool, err = pgxpool.NewWithConfig(p.ctx, config)
	if err != nil {
		return fmt.Errorf("failed to create connection pool: %v", err)
	}

	// Test connection
	if err := p.pool.Ping(p.ctx); err != nil {
		p.pool.Close()
		p.pool = nil
		return fmt.Errorf("failed to ping database: %w", err)
	}

	if os.Getenv("AUTOAR_SILENT") != "true" {
		logger.GetLogger().Info("[INFO] Connected to PostgreSQL database")
	}
	return nil
}

// InitSchema initializes the database schema
func (p *PostgresDB) InitSchema() error {
	if p.pool == nil {
		if err := p.Init(); err != nil {
			return err
		}
	}

	schema := `
	-- Create domains table with proper constraints
	CREATE TABLE IF NOT EXISTS domains (
		id SERIAL PRIMARY KEY,
		domain VARCHAR(255) NOT NULL,
		created_at TIMESTAMP DEFAULT NOW()
	);
	
	-- Create unique index if it doesn't exist, handling duplicates
	DO $$ 
	BEGIN
		-- Check if index already exists
		IF NOT EXISTS (
			SELECT 1 FROM pg_indexes 
			WHERE schemaname = 'public' 
			AND indexname = 'domains_domain_key'
		) THEN
			-- Remove duplicates before creating unique index (keep the one with highest id)
			DELETE FROM domains d1
			WHERE EXISTS (
				SELECT 1 FROM domains d2 
				WHERE d2.domain = d1.domain 
				AND d2.id > d1.id
			);
			
			-- Now create the unique index
			CREATE UNIQUE INDEX domains_domain_key ON domains (domain);
		END IF;
	END $$;

	-- Create report_templates table
	CREATE TABLE IF NOT EXISTS report_templates (
		id SERIAL PRIMARY KEY,
		name TEXT NOT NULL UNIQUE,
		content TEXT NOT NULL,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_report_templates_name ON report_templates(name);
	
	-- Ensure updated_at column exists (for backward compatibility)
	DO $$ 
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='domains' AND column_name='updated_at') THEN
			ALTER TABLE domains ADD COLUMN updated_at TIMESTAMP DEFAULT NOW();
		END IF;
		-- 'hunt' while only hunts have found hosts below the domain (see OwnDomains).
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='domains' AND column_name='source') THEN
			ALTER TABLE domains ADD COLUMN source TEXT NOT NULL DEFAULT '';
		END IF;
	END $$;
	
	-- Create subdomains table with proper constraints
	CREATE TABLE IF NOT EXISTS subdomains (
		id SERIAL PRIMARY KEY,
		domain_id INTEGER REFERENCES domains(id) ON DELETE CASCADE,
		subdomain VARCHAR(255) NOT NULL,
		is_live BOOLEAN DEFAULT FALSE,
		http_url VARCHAR(512),
		https_url VARCHAR(512),
		http_status INTEGER,
		https_status INTEGER,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

	-- Asked for first: ALTER TABLE waits for a backup that is reading the table.
	DO $$
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='subdomains' AND column_name='techs') THEN
			ALTER TABLE subdomains ADD COLUMN IF NOT EXISTS techs TEXT DEFAULT '';
		END IF;
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='subdomains' AND column_name='cnames') THEN
			ALTER TABLE subdomains ADD COLUMN IF NOT EXISTS cnames TEXT DEFAULT '';
		END IF;
	END $$;

	-- source: 'hunt' when a hunt found the name. seen_by: 'hunt' while a hunt's word
	-- is all there is on the host being live (see SubdomainStatus).
	DO $$
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='subdomains' AND column_name='seen_by') THEN
			ALTER TABLE subdomains ADD COLUMN source TEXT NOT NULL DEFAULT '', ADD COLUMN seen_by TEXT NOT NULL DEFAULT '';
		END IF;
	END $$;
	
	-- Create unique index if it doesn't exist, handling duplicates
	DO $$ 
	BEGIN
		-- Check if index already exists
		IF NOT EXISTS (
			SELECT 1 FROM pg_indexes 
			WHERE schemaname = 'public' 
			AND indexname = 'subdomains_subdomain_key'
		) THEN
			-- Remove duplicates before creating unique index (keep the one with highest id)
			DELETE FROM subdomains s1
			WHERE EXISTS (
				SELECT 1 FROM subdomains s2 
				WHERE s2.subdomain = s1.subdomain 
				AND s2.id > s1.id
			);
			
			-- Now create the unique index
			CREATE UNIQUE INDEX subdomains_subdomain_key ON subdomains (subdomain);
		END IF;
	END $$;
	
	-- Create js_files table with proper constraints
	CREATE TABLE IF NOT EXISTS js_files (
		id SERIAL PRIMARY KEY,
		subdomain_id INTEGER REFERENCES subdomains(id) ON DELETE CASCADE,
		js_url VARCHAR(1024) NOT NULL,
		content_hash VARCHAR(64),
		last_scanned TIMESTAMP,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	
	-- Create unique index if it doesn't exist, handling duplicates
	DO $$ 
	BEGIN
		-- Check if index already exists
		IF NOT EXISTS (
			SELECT 1 FROM pg_indexes 
			WHERE schemaname = 'public' 
			AND indexname = 'js_files_js_url_key'
		) THEN
			-- Remove duplicates before creating unique index (keep the one with highest id)
			DELETE FROM js_files j1
			WHERE EXISTS (
				SELECT 1 FROM js_files j2 
				WHERE j2.js_url = j1.js_url 
				AND j2.id > j1.id
			);
			
			-- Now create the unique index
			CREATE UNIQUE INDEX js_files_js_url_key ON js_files (js_url);
		END IF;
	END $$;

	-- Create js_endpoints table for JS endpoint-diff monitoring
	CREATE TABLE IF NOT EXISTS js_endpoints (
		id SERIAL PRIMARY KEY,
		domain VARCHAR(255) NOT NULL,
		endpoint VARCHAR(1024) NOT NULL,
		source_js VARCHAR(1024) DEFAULT '',
		first_seen_at TIMESTAMP DEFAULT NOW(),
		UNIQUE(domain, endpoint)
	);
	CREATE INDEX IF NOT EXISTS idx_js_endpoints_domain ON js_endpoints(domain);

	-- Create program_assets table for bug-bounty scope-change monitoring
	CREATE TABLE IF NOT EXISTS program_assets (
		id SERIAL PRIMARY KEY,
		program_key VARCHAR(255) NOT NULL,
		asset VARCHAR(1024) NOT NULL,
		first_seen_at TIMESTAMP DEFAULT NOW(),
		UNIQUE(program_key, asset)
	);
	CREATE INDEX IF NOT EXISTS idx_program_assets_key ON program_assets(program_key);

	-- Persistent last-known-good scope per program. Catalogue payload overlays
	-- these onto the freshly-fetched program list — a rate-limited refresh never
	-- wipes a program's previously-known scope.
	CREATE TABLE IF NOT EXISTS program_scope (
		platform VARCHAR(16) NOT NULL,
		handle VARCHAR(255) NOT NULL,
		scope_targets INTEGER DEFAULT 0,
		latest_target VARCHAR(1024) DEFAULT '',
		latest_target_updated_at VARCHAR(64) DEFAULT '',
		latest_target_brief VARCHAR(2048) DEFAULT '',
		fetched_at TIMESTAMP DEFAULT NOW(),
		PRIMARY KEY (platform, handle)
	);

	-- Create keyhack_templates table with proper constraints
	CREATE TABLE IF NOT EXISTS keyhack_templates (
		id SERIAL PRIMARY KEY,
		keyname VARCHAR(255) NOT NULL,
		command_template TEXT NOT NULL,
		method VARCHAR(10) DEFAULT 'GET',
		url TEXT NOT NULL,
		header TEXT,
		body TEXT,
		description TEXT,
		notes TEXT,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	
	-- Ensure notes column exists (for backward compatibility)
	DO $$ 
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='keyhack_templates' AND column_name='notes') THEN
			ALTER TABLE keyhack_templates ADD COLUMN notes TEXT;
		END IF;
	END $$;
	
	-- Create unique index if it doesn't exist, handling duplicates
	DO $$ 
	BEGIN
		-- Check if index already exists
		IF NOT EXISTS (
			SELECT 1 FROM pg_indexes 
			WHERE schemaname = 'public' 
			AND indexname = 'keyhack_templates_keyname_key'
		) THEN
			-- Remove duplicates before creating unique index (keep the one with highest id)
			DELETE FROM keyhack_templates k1
			WHERE EXISTS (
				SELECT 1 FROM keyhack_templates k2 
				WHERE k2.keyname = k1.keyname 
				AND k2.id > k1.id
			);
			
			-- Now create the unique index
			CREATE UNIQUE INDEX keyhack_templates_keyname_key ON keyhack_templates (keyname);
		END IF;
	END $$;
	
	-- Create updates_targets table for monitoring
	CREATE TABLE IF NOT EXISTS updates_targets (
		id SERIAL PRIMARY KEY,
		url TEXT NOT NULL UNIQUE,
		strategy TEXT NOT NULL,
		pattern TEXT,
		is_running BOOLEAN DEFAULT FALSE,
		last_hash TEXT,
		last_run_at TIMESTAMP,
		change_count INTEGER DEFAULT 0,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	
	-- Ensure new columns exist (for backward compatibility)
	DO $$ 
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='updates_targets' AND column_name='is_running') THEN
			ALTER TABLE updates_targets ADD COLUMN is_running BOOLEAN DEFAULT FALSE;
		END IF;
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='updates_targets' AND column_name='last_hash') THEN
			ALTER TABLE updates_targets ADD COLUMN last_hash TEXT;
		END IF;
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='updates_targets' AND column_name='last_run_at') THEN
			ALTER TABLE updates_targets ADD COLUMN last_run_at TIMESTAMP;
		END IF;
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='updates_targets' AND column_name='change_count') THEN
			ALTER TABLE updates_targets ADD COLUMN change_count INTEGER DEFAULT 0;
		END IF;
	END $$;
	
	-- Create subdomain_monitor_targets table for subdomain monitoring
	CREATE TABLE IF NOT EXISTS subdomain_monitor_targets (
		id SERIAL PRIMARY KEY,
		domain VARCHAR(255) NOT NULL UNIQUE,
		interval_seconds INTEGER DEFAULT 3600,
		threads INTEGER DEFAULT 100,
		check_new BOOLEAN DEFAULT TRUE,
		monitor_js BOOLEAN DEFAULT FALSE,
		is_running BOOLEAN DEFAULT FALSE,
		last_run_at TIMESTAMP,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

	-- Ensure last_run_at exists (for backward compatibility)
	DO $$
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='subdomain_monitor_targets' AND column_name='last_run_at') THEN
			ALTER TABLE subdomain_monitor_targets ADD COLUMN last_run_at TIMESTAMP;
		END IF;
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='subdomain_monitor_targets' AND column_name='monitor_js') THEN
			ALTER TABLE subdomain_monitor_targets ADD COLUMN monitor_js BOOLEAN DEFAULT FALSE;
		END IF;
	END $$;

	-- Create monitor_changes table for change history
	CREATE TABLE IF NOT EXISTS monitor_changes (
		id SERIAL PRIMARY KEY,
		target_type VARCHAR(20) NOT NULL,
		target_id INTEGER NOT NULL,
		domain TEXT NOT NULL,
		change_type VARCHAR(50) NOT NULL,
		detail TEXT,
		detected_at TIMESTAMP DEFAULT NOW(),
		notified BOOLEAN DEFAULT FALSE
	);
	CREATE INDEX IF NOT EXISTS idx_monitor_changes_domain ON monitor_changes(domain);
	CREATE INDEX IF NOT EXISTS idx_monitor_changes_detected_at ON monitor_changes(detected_at);
	CREATE INDEX IF NOT EXISTS idx_monitor_changes_change_type ON monitor_changes(change_type);

	-- Hunter monitor: track a HackerOne username's public reputation/signal/rank
	-- and resolved-report hacktivity, alerting on Discord when either changes.
	CREATE TABLE IF NOT EXISTS hunter_monitor_targets (
		id               BIGSERIAL PRIMARY KEY,
		username         TEXT NOT NULL UNIQUE,
		user_id          TEXT NOT NULL DEFAULT '',
		interval_seconds INTEGER NOT NULL DEFAULT 86400,
		is_running       BOOLEAN NOT NULL DEFAULT TRUE,
		last_reputation  DOUBLE PRECISION,
		last_signal      DOUBLE PRECISION,
		last_rank        DOUBLE PRECISION,
		last_run_at      TIMESTAMP,
		created_at       TIMESTAMP DEFAULT NOW()
	);

	CREATE TABLE IF NOT EXISTS hunter_monitor_seen_reports (
		id             BIGSERIAL PRIMARY KEY,
		target_id      BIGINT NOT NULL REFERENCES hunter_monitor_targets(id) ON DELETE CASCADE,
		report_id      TEXT NOT NULL,
		program_handle TEXT NOT NULL DEFAULT '',
		program_name   TEXT NOT NULL DEFAULT '',
		resolved_at    TIMESTAMP,
		first_seen_at  TIMESTAMP DEFAULT NOW(),
		UNIQUE(target_id, report_id)
	);
	CREATE INDEX IF NOT EXISTS idx_hunter_monitor_seen_target ON hunter_monitor_seen_reports(target_id);

	-- JS file monitor: per-domain inventory of discovered JS files with content hashes,
	-- extracted endpoints and secrets, diffed every interval (new file / content change alerts).
	CREATE TABLE IF NOT EXISTS js_monitor_targets (
		id SERIAL PRIMARY KEY,
		domain VARCHAR(255) NOT NULL UNIQUE,
		interval_seconds INTEGER DEFAULT 21600,
		threads INTEGER DEFAULT 30,
		is_running BOOLEAN DEFAULT TRUE,
		last_run_at TIMESTAMP,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_js_monitor_targets_is_running ON js_monitor_targets(is_running);

	CREATE TABLE IF NOT EXISTS js_monitor_files (
		id BIGSERIAL PRIMARY KEY,
		target_id INTEGER NOT NULL REFERENCES js_monitor_targets(id) ON DELETE CASCADE,
		domain TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL UNIQUE,
		sha256 VARCHAR(64) NOT NULL DEFAULT '',
		endpoints TEXT NOT NULL DEFAULT '[]',
		secrets TEXT NOT NULL DEFAULT '[]',
		content_length BIGINT DEFAULT 0,
		last_status INTEGER DEFAULT 0,
		first_seen TIMESTAMP DEFAULT NOW(),
		last_seen TIMESTAMP DEFAULT NOW()
	);
	CREATE INDEX IF NOT EXISTS idx_js_monitor_files_target ON js_monitor_files(target_id);

	-- Create scans table for scan progress tracking
	CREATE TABLE IF NOT EXISTS scans (
		id SERIAL PRIMARY KEY,
		scan_id VARCHAR(255) NOT NULL UNIQUE,
		scan_type VARCHAR(50) NOT NULL,
		target TEXT NOT NULL,
		status VARCHAR(50) NOT NULL,
		channel_id VARCHAR(100),
		thread_id VARCHAR(100),
		message_id VARCHAR(100),
		current_phase INTEGER DEFAULT 0,
		total_phases INTEGER DEFAULT 0,
		phase_name VARCHAR(255),
		phase_start_time TIMESTAMP,
		completed_phases JSONB,
		failed_phases JSONB,
		files_uploaded INTEGER DEFAULT 0,
		error_count INTEGER DEFAULT 0,
		started_at TIMESTAMP NOT NULL,
		completed_at TIMESTAMP,
		last_update TIMESTAMP NOT NULL,
		command TEXT,
		result_url TEXT,
		created_by TEXT NOT NULL DEFAULT '',
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);

	-- The result files of the scans; scan_files.go holds what is in them.
	-- r2_key is the path of the file below the results directory; public_url is
	-- of the time when the files were on R2.
	CREATE TABLE IF NOT EXISTS scan_artifacts (
		id SERIAL PRIMARY KEY,
		scan_id VARCHAR(255) NOT NULL,
		file_name TEXT,
		local_path TEXT,
		r2_key TEXT NOT NULL,
		public_url TEXT NOT NULL,
		size_bytes BIGINT DEFAULT 0,
		line_count INTEGER DEFAULT 0,
		content_type TEXT,
		created_at TIMESTAMP DEFAULT NOW()
	);
	
	-- Create dns_takeover_providers table
	CREATE TABLE IF NOT EXISTS dns_takeover_providers (
		id SERIAL PRIMARY KEY,
		name VARCHAR(255) NOT NULL UNIQUE,
		fingerprint TEXT NOT NULL,
		created_at TIMESTAMP DEFAULT NOW(),
		updated_at TIMESTAMP DEFAULT NOW()
	);
	
	CREATE INDEX IF NOT EXISTS idx_subdomains_domain_id ON subdomains(domain_id);
	CREATE INDEX IF NOT EXISTS idx_subdomains_is_live ON subdomains(is_live);
	-- Covering index for per-domain count aggregates (index-only scans):
	-- ListDomainsWithCounts and the liveOnly COUNT both avoid heap fetches.
	CREATE INDEX IF NOT EXISTS idx_subdomains_domain_live ON subdomains(domain_id, is_live);
	CREATE INDEX IF NOT EXISTS idx_js_files_subdomain_id ON js_files(subdomain_id);
	CREATE INDEX IF NOT EXISTS idx_keyhack_templates_keyname ON keyhack_templates(keyname);
	CREATE INDEX IF NOT EXISTS idx_updates_targets_url ON updates_targets(url);
	CREATE INDEX IF NOT EXISTS idx_subdomain_monitor_targets_domain ON subdomain_monitor_targets(domain);
	CREATE INDEX IF NOT EXISTS idx_subdomain_monitor_targets_is_running ON subdomain_monitor_targets(is_running);
	CREATE INDEX IF NOT EXISTS idx_scans_scan_id ON scans(scan_id);
	CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
	CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
	CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);
	CREATE INDEX IF NOT EXISTS idx_scan_artifacts_scan_id ON scan_artifacts(scan_id);
	CREATE INDEX IF NOT EXISTS idx_scan_artifacts_created_at ON scan_artifacts(created_at);

	-- Settings key-value store (survives redeployments)
	CREATE TABLE IF NOT EXISTS settings (
		key   TEXT NOT NULL PRIMARY KEY,
		value TEXT NOT NULL DEFAULT '',
		updated_at TIMESTAMP DEFAULT NOW()
	);

	-- Bug-bounty platform accounts (multiple accounts per platform).
	CREATE TABLE IF NOT EXISTS bbp_accounts (
		id          BIGSERIAL PRIMARY KEY,
		platform    TEXT NOT NULL,
		label       TEXT NOT NULL DEFAULT '',
		username    TEXT NOT NULL DEFAULT '',
		token       TEXT NOT NULL DEFAULT '',
		email       TEXT NOT NULL DEFAULT '',
		password    TEXT NOT NULL DEFAULT '',
		totp_secret TEXT NOT NULL DEFAULT '',
		enabled     BOOLEAN NOT NULL DEFAULT TRUE,
		created_at  TIMESTAMP DEFAULT NOW(),
		UNIQUE(platform, label)
	);

	-- Dashboard login accounts (multi-user auth: role admin/viewer).
	CREATE TABLE IF NOT EXISTS users (
		id            BIGSERIAL PRIMARY KEY,
		username      TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		role          TEXT NOT NULL DEFAULT 'member',
		disabled      BOOLEAN NOT NULL DEFAULT FALSE,
		created_at    TIMESTAMP DEFAULT NOW(),
		updated_at    TIMESTAMP DEFAULT NOW(),
		last_login_at TIMESTAMP,
		tokens_valid_after BIGINT NOT NULL DEFAULT 0
	);

	-- Admin activity log (who did what).
	CREATE TABLE IF NOT EXISTS audit_events (
		id     BIGSERIAL PRIMARY KEY,
		ts     TIMESTAMP DEFAULT NOW(),
		actor  TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		ip     TEXT NOT NULL DEFAULT ''
	);

	-- Bug-bounty program catalog for keyword/domain lookup.
	CREATE TABLE IF NOT EXISTS bbp_catalog_programs (
		id            BIGSERIAL PRIMARY KEY,
		source        TEXT NOT NULL,
		company       TEXT NOT NULL DEFAULT '',
		handle        TEXT NOT NULL DEFAULT '',
		url           TEXT NOT NULL DEFAULT '',
		rewards       TEXT NOT NULL DEFAULT '',
		safe_harbor   TEXT NOT NULL DEFAULT '',
		offers_bounty BOOLEAN NOT NULL DEFAULT TRUE,
		updated_at    TIMESTAMP DEFAULT NOW(),
		UNIQUE(source, handle)
	);
	CREATE INDEX IF NOT EXISTS idx_bbp_catalog_company ON bbp_catalog_programs(lower(company));
	CREATE TABLE IF NOT EXISTS bbp_catalog_domains (
		program_id BIGINT NOT NULL REFERENCES bbp_catalog_programs(id) ON DELETE CASCADE,
		domain     TEXT NOT NULL,
		in_scope   BOOLEAN NOT NULL DEFAULT TRUE,
		UNIQUE(program_id, domain)
	);
	CREATE INDEX IF NOT EXISTS idx_bbp_catalog_domain ON bbp_catalog_domains(lower(domain));
	`

	_, err := p.pool.Exec(p.ctx, schema)
	if err != nil {
		return fmt.Errorf("failed to create schema: %v", err)
	}

	// subdomain_hosts presents each subdomain as a probed URL (https://host) while
	// the base table keeps the bare hostname as its unique dedup key. This is the
	// SQL twin of SubdomainStatus.BestURL, so raw queries and external tooling see
	// URLs without the storage ever holding one. CREATE OR REPLACE keeps it in
	// sync if the formula changes.
	// DROP+CREATE rather than CREATE OR REPLACE: the view selects s.*, and
	// CREATE OR REPLACE VIEW cannot reorder existing columns. The next time a
	// column is added to subdomains (via the idempotent ALTER pattern used
	// elsewhere), s.* would shift `host`'s position and CREATE OR REPLACE would
	// fail with "cannot change name of view column" — breaking InitSchema and
	// the whole boot. Dropping first sidesteps that; the view is a leaf nothing
	// depends on, so a plain DROP (no CASCADE) is safe. The three statements are one
	// transaction: nobody finds the view missing, and two processes take turns.
	_, err = p.pool.Exec(p.ctx, `
		SELECT pg_advisory_xact_lock(hashtext('subdomain_hosts'));
		DROP VIEW IF EXISTS subdomain_hosts;
		CREATE VIEW subdomain_hosts AS
		SELECT s.*,
		       COALESCE(NULLIF(s.https_url, ''), NULLIF(s.http_url, ''), 'https://' || s.subdomain) AS host
		FROM subdomains s`)
	if err != nil {
		return fmt.Errorf("failed to create subdomain_hosts view: %v", err)
	}

	// Migrate legacy DBs: CREATE TABLE IF NOT EXISTS does not add new columns to existing scans tables.
	_ = p.addColumn("scans", "created_by", `TEXT NOT NULL DEFAULT ''`)
	_ = p.addColumn("scans", "name", `TEXT NOT NULL DEFAULT ''`)
	_ = p.addColumn("scans", "description", `TEXT NOT NULL DEFAULT ''`)
	// scans.target was VARCHAR(255), so a long URL target failed CreateScan,
	// after the client had been told "started". varchar→text is binary-compatible (no table rewrite, the
	// target index stays valid); check first so boots don't take the ALTER lock
	// when there is nothing to do.
	var targetType string
	if qerr := p.pool.QueryRow(p.ctx, `
		SELECT data_type FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'scans' AND column_name = 'target'`).Scan(&targetType); qerr == nil && targetType == "character varying" {
		if _, aerr := p.pool.Exec(p.ctx, `ALTER TABLE scans ALTER COLUMN target TYPE TEXT`); aerr != nil {
			logger.GetLogger().Warnf("[WARN] Could not widen scans.target to TEXT: %v", aerr)
		}
	}
	err = p.addColumn("scans", "result_url", `TEXT`)
	if err != nil {
		return fmt.Errorf("failed to migrate scans.result_url: %v", err)
	}

	// Migrate scan_artifacts table: add module and category columns
	_ = p.addColumn("scan_artifacts", "module", `TEXT`)
	_ = p.addColumn("scan_artifacts", "category", `TEXT`)

	// Migrate bbp_accounts: totp_secret for YWH auto-reauth (email+password+2FA).
	_, _ = p.pool.Exec(p.ctx, `UPDATE users SET role = 'member' WHERE role = 'viewer'`)
	_ = p.addColumn("bbp_accounts", "totp_secret", `TEXT NOT NULL DEFAULT ''`)
	// Migrate bbp_accounts: share of the account's bounties counted in Money.
	_ = p.addColumn("bbp_accounts", "money_share", `INTEGER NOT NULL DEFAULT 100`)
	// Migrate users: per-user session revocation cutoff (unix seconds).
	_ = p.addColumn("users", "tokens_valid_after", `BIGINT NOT NULL DEFAULT 0`)
	// Migrate bbp_catalog_programs: add status column for pause/unpause tracking.
	_ = p.addColumn("bbp_catalog_programs", "status", `TEXT NOT NULL DEFAULT 'active'`)

	// Deduplicate legacy artifact rows before enforcing uniqueness.
	_, _ = p.pool.Exec(p.ctx, `
		DELETE FROM scan_artifacts a
		USING scan_artifacts b
		WHERE a.scan_id = b.scan_id
		  AND a.r2_key = b.r2_key
		  AND a.id < b.id;
	`)
	if _, idxErr := p.pool.Exec(p.ctx, `
		CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_artifacts_scan_r2_key_uniq
		ON scan_artifacts(scan_id, r2_key);
	`); idxErr != nil {
		logger.GetLogger().Warnf("[WARN] Could not enforce unique scan artifact index: %v", idxErr)
	}
	_, _ = p.pool.Exec(p.ctx, `
		CREATE TABLE IF NOT EXISTS claude_plans (
			id          BIGSERIAL PRIMARY KEY,
			label       TEXT NOT NULL,
			token       TEXT NOT NULL,
			owner       TEXT NOT NULL DEFAULT '',
			enabled     BOOLEAN NOT NULL DEFAULT TRUE,
			last_used_at TIMESTAMP,
			created_at  TIMESTAMP DEFAULT NOW(),
			UNIQUE(owner, label)
		)`)
	_, _ = p.pool.Exec(p.ctx, `
		CREATE TABLE IF NOT EXISTS anthropic_keys (
			id          BIGSERIAL PRIMARY KEY,
			label       TEXT NOT NULL,
			key         TEXT NOT NULL,
			owner       TEXT NOT NULL DEFAULT '',
			enabled     BOOLEAN NOT NULL DEFAULT TRUE,
			last_used_at TIMESTAMP,
			created_at  TIMESTAMP DEFAULT NOW(),
			UNIQUE(owner, label)
		)`)

	_, _ = p.pool.Exec(p.ctx, `
		CREATE TABLE IF NOT EXISTS scan_nodes (
			id               BIGSERIAL PRIMARY KEY,
			label            TEXT NOT NULL UNIQUE,
			host             TEXT NOT NULL,
			port             INTEGER NOT NULL DEFAULT 22,
			ssh_user         TEXT NOT NULL DEFAULT 'root',
			ssh_key          TEXT NOT NULL,
			host_key         TEXT NOT NULL DEFAULT '',
			enabled          BOOLEAN NOT NULL DEFAULT TRUE,
			healthy          BOOLEAN NOT NULL DEFAULT FALSE,
			nuclei_version   TEXT NOT NULL DEFAULT '',
			last_check_at    TIMESTAMP,
			last_check_error TEXT NOT NULL DEFAULT '',
			created_at       TIMESTAMP DEFAULT NOW()
		)`)

	if os.Getenv("AUTOAR_SILENT") != "true" {
		logger.GetLogger().Info("[OK] Database schema initialized")
	}
	return nil
}

// InsertOrGetDomain inserts a domain or returns existing domain ID. A domain that only
// a hunt had brought in is AutoAR's own from then on.
func (p *PostgresDB) InsertOrGetDomain(domain string) (int, error) {
	// First, try to get existing domain
	var domainID int
	var source string
	err := p.pool.QueryRow(p.ctx, `
		SELECT id, source FROM domains WHERE domain = $1 LIMIT 1;
	`, domain).Scan(&domainID, &source)

	if err == nil {
		// Domain exists, return its ID
		if source != "" {
			_, err = p.pool.Exec(p.ctx, `UPDATE domains SET source = '' WHERE id = $1;`, domainID)
		}
		return domainID, err
	}

	if err != pgx.ErrNoRows {
		// Unexpected error
		return 0, fmt.Errorf("failed to query domain: %v", err)
	}

	// Domain doesn't exist, insert it
	err = p.pool.QueryRow(p.ctx, `
		INSERT INTO domains (domain) 
		VALUES ($1) 
		RETURNING id;
	`, domain).Scan(&domainID)

	if err != nil {
		// If insert failed due to race condition (another goroutine inserted it), try to get it again
		if err := p.pool.QueryRow(p.ctx, `
			SELECT id FROM domains WHERE domain = $1 LIMIT 1;
		`, domain).Scan(&domainID); err != nil {
			return 0, fmt.Errorf("failed to insert/get domain: %v", err)
		}
	}

	return domainID, nil
}

// BatchInsertSubdomains inserts multiple subdomains for a domain
func (p *PostgresDB) BatchInsertSubdomains(domain string, subdomains []string, isLive bool) error {
	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return fmt.Errorf("failed to get domain ID: %v", err)
	}

	logger.GetLogger().Infof("[INFO] Batch inserting %d subdomains for %s (domain_id: %d)", len(subdomains), domain, domainID)

	// Use a transaction for atomic batch insert.
	// #14: Do NOT use tx.Prepare with a named statement ("batch_insert_subdomains") —
	// with pgxpool each connection is different and the name can collide across goroutines.
	// Use inline SQL with direct tx.Exec instead.
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %v", err)
	}
	defer tx.Rollback(p.ctx)

	const batchSQL = `
		INSERT INTO subdomains (domain_id, subdomain, is_live, http_url, https_url, http_status, https_status)
		VALUES ($1, $2, $3, '', '', 0, 0)
		ON CONFLICT (subdomain) DO UPDATE SET
			updated_at = CASE WHEN NOT EXCLUDED.is_live AND ` + hadAnswer + ` THEN subdomains.updated_at ELSE $4 END,
			domain_id  = EXCLUDED.domain_id,
			-- Never downgrade is_live from true→false; only upgrade false→true
			is_live    = CASE WHEN EXCLUDED.is_live = true THEN true ELSE subdomains.is_live END;
	`

	count := 0
	for _, subdomain := range subdomains {
		subdomain = SanitizeHostname(subdomain)
		if subdomain == "" {
			continue
		}

		_, err := tx.Exec(p.ctx, batchSQL, domainID, subdomain, isLive, time.Now())
		if err != nil {
			logger.GetLogger().Warnf("[WARN] Failed to insert subdomain %s: %v", subdomain, err)
			continue
		}
		count++
	}

	if err := tx.Commit(p.ctx); err != nil {
		return fmt.Errorf("failed to commit transaction: %v", err)
	}

	logger.GetLogger().Infof("[OK] Inserted %d subdomains for %s", count, domain)
	return nil
}

// InsertSubdomain inserts or updates a single subdomain
func (p *PostgresDB) InsertSubdomain(domain, subdomain string, isLive bool, httpURL, httpsURL string, httpStatus, httpsStatus int) error {
	if subdomain = SanitizeHostname(subdomain); subdomain == "" {
		return nil
	}
	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return fmt.Errorf("failed to get domain ID: %v", err)
	}

	// Check if subdomain already exists
	var existingID int
	err = p.pool.QueryRow(p.ctx, `
		SELECT id FROM subdomains WHERE domain_id = $1 AND subdomain = $2 LIMIT 1;
	`, domainID, subdomain).Scan(&existingID)

	if errors.Is(err, pgx.ErrNoRows) {
		// Insert new subdomain
		_, err = p.pool.Exec(p.ctx, `
			INSERT INTO subdomains (domain_id, subdomain, is_live, http_url, https_url, http_status, https_status)
			VALUES ($1, $2, $3, $4, $5, $6, $7);
		`, domainID, subdomain, isLive, httpURL, httpsURL, httpStatus, httpsStatus)
	} else if err == nil {
		// Update existing subdomain
		_, err = p.pool.Exec(p.ctx, `
			UPDATE subdomains SET
				is_live = $1,
				http_url = $2,
				https_url = $3,
				http_status = $4,
				https_status = $5,
				seen_by = '',
				updated_at = NOW()
			WHERE id = $6;
		`, isLive, httpURL, httpsURL, httpStatus, httpsStatus, existingID)
	}

	if err != nil {
		return fmt.Errorf("failed to insert/update subdomain: %v", err)
	}

	return nil
}

// InsertJSFile inserts or updates a JS file for a subdomain.
// #15: Use net/url.Parse to correctly extract hostnames (handles ports, auth, etc.).
func (p *PostgresDB) InsertJSFile(domain, jsURL, contentHash string) error {
	// Extract hostname from JS URL — correctly handles ports. SanitizeHostname
	// additionally normalizes case and rejects over-long/non-UTF-8 values so the
	// row lands on the same unique key as every other writer (and can't violate
	// the VARCHAR(255) column).
	var subdomain string
	if parsed, err := url.Parse(jsURL); err == nil && parsed.Hostname() != "" {
		subdomain = SanitizeHostname(parsed.Hostname()) // strips port correctly (e.g. sub.example.com:8080 → sub.example.com)
	} else {
		subdomain = SanitizeHostname(jsURL) // fallback: store normalized if not a valid URL
	}
	if subdomain == "" {
		// Not a usable hostname — there is no subdomains row to attach the JS
		// file to; skip rather than insert an empty key.
		return nil
	}

	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return fmt.Errorf("failed to get domain ID: %v", err)
	}

	// Get or create subdomain
	var subdomainID int
	err = p.pool.QueryRow(p.ctx, `
		SELECT id FROM subdomains WHERE domain_id = $1 AND subdomain = $2 LIMIT 1;
	`, domainID, subdomain).Scan(&subdomainID)

	if errors.Is(err, pgx.ErrNoRows) {
		// Create subdomain first
		err = p.pool.QueryRow(p.ctx, `
			INSERT INTO subdomains (domain_id, subdomain, is_live, http_url, https_url, http_status, https_status)
			VALUES ($1, $2, false, '', '', 0, 0)
			RETURNING id;
		`, domainID, subdomain).Scan(&subdomainID)
	}

	if err != nil {
		return fmt.Errorf("failed to get/create subdomain: %v", err)
	}

	// Insert or update JS file
	_, err = p.pool.Exec(p.ctx, `
		INSERT INTO js_files (subdomain_id, js_url, content_hash, last_scanned)
		VALUES ($1, $2, $3, NOW())
		ON CONFLICT (js_url) DO UPDATE SET
			content_hash = EXCLUDED.content_hash,
			last_scanned = NOW(),
			updated_at = NOW();
	`, subdomainID, jsURL, contentHash)

	if err != nil {
		return fmt.Errorf("failed to insert/update JS file: %v", err)
	}

	return nil
}

// ListJSEndpoints returns all known JS-derived endpoints for a domain.
func (p *PostgresDB) ListJSEndpoints(domain string) ([]string, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT endpoint FROM js_endpoints WHERE domain = $1 ORDER BY endpoint;`, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to query js_endpoints: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ep string
		if err := rows.Scan(&ep); err != nil {
			return nil, fmt.Errorf("failed to scan js_endpoint: %v", err)
		}
		out = append(out, ep)
	}
	return out, rows.Err()
}

// InsertJSEndpoints records JS-derived endpoints for a domain (idempotent on (domain, endpoint)).
func (p *PostgresDB) InsertJSEndpoints(domain string, endpoints []JSEndpoint) error {
	if len(endpoints) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	queued := 0
	for _, ep := range endpoints {
		if strings.TrimSpace(ep.Endpoint) == "" {
			continue
		}
		batch.Queue(`
			INSERT INTO js_endpoints (domain, endpoint, source_js)
			VALUES ($1, $2, $3)
			ON CONFLICT (domain, endpoint) DO NOTHING;
		`, domain, ep.Endpoint, ep.SourceJS)
		queued++
	}
	if queued == 0 {
		return nil
	}
	br := p.pool.SendBatch(p.ctx, batch)
	defer br.Close()
	for i := 0; i < queued; i++ {
		if _, err := br.Exec(); err != nil {
			return fmt.Errorf("failed to insert js_endpoint: %v", err)
		}
	}
	return nil
}

// ListProgramScopeAssets returns the stored in-scope assets for a program.
func (p *PostgresDB) ListProgramScopeAssets(programKey string) ([]string, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT asset FROM program_assets WHERE program_key = $1 ORDER BY asset;`, programKey)
	if err != nil {
		return nil, fmt.Errorf("failed to query program_assets: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, fmt.Errorf("failed to scan program_asset: %v", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteProgramScopeAssetsByKey clears every stored asset for a program key.
func (p *PostgresDB) DeleteProgramScopeAssetsByKey(programKey string) (int64, error) {
	tag, err := p.pool.Exec(p.ctx, `DELETE FROM program_assets WHERE program_key = $1;`, programKey)
	if err != nil {
		return 0, fmt.Errorf("failed to delete program_assets: %v", err)
	}
	return tag.RowsAffected(), nil
}

// UpsertProgramScope writes the last-known-good scope for one program. Only
// called on a SUCCESSFUL fetch — failed/rate-limited fetches don't touch the
// row, so prior data is preserved.
func (p *PostgresDB) UpsertProgramScope(s PersistedProgramScope) error {
	platform := strings.ToLower(strings.TrimSpace(s.Platform))
	handle := strings.TrimSpace(s.Handle)
	if platform == "" || handle == "" {
		return nil
	}
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO program_scope (platform, handle, scope_targets, latest_target, latest_target_updated_at, latest_target_brief, fetched_at)
		VALUES ($1, $2, $3, $4, $5, $6, NOW())
		ON CONFLICT (platform, handle) DO UPDATE SET
			scope_targets = EXCLUDED.scope_targets,
			latest_target = EXCLUDED.latest_target,
			latest_target_updated_at = EXCLUDED.latest_target_updated_at,
			latest_target_brief = EXCLUDED.latest_target_brief,
			fetched_at = EXCLUDED.fetched_at;
	`, platform, handle, s.ScopeTargets, s.LatestTarget, s.LatestTargetUpdatedAt, s.LatestTargetBrief)
	if err != nil {
		return fmt.Errorf("failed to upsert program_scope: %v", err)
	}
	return nil
}

// LoadProgramScopes returns every persisted scope row keyed by "<platform>:<handle>".
func (p *PostgresDB) LoadProgramScopes() (map[string]PersistedProgramScope, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT platform, handle, scope_targets, latest_target, latest_target_updated_at, latest_target_brief, fetched_at
		FROM program_scope;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query program_scope: %v", err)
	}
	defer rows.Close()
	out := make(map[string]PersistedProgramScope)
	for rows.Next() {
		var s PersistedProgramScope
		if err := rows.Scan(&s.Platform, &s.Handle, &s.ScopeTargets, &s.LatestTarget, &s.LatestTargetUpdatedAt, &s.LatestTargetBrief, &s.FetchedAt); err != nil {
			return nil, fmt.Errorf("failed to scan program_scope: %v", err)
		}
		out[strings.ToLower(s.Platform)+":"+s.Handle] = s
	}
	return out, rows.Err()
}

// TruncateProgramScopeAssets wipes every program_assets row.
func (p *PostgresDB) TruncateProgramScopeAssets() (int64, error) {
	tag, err := p.pool.Exec(p.ctx, `DELETE FROM program_assets;`)
	if err != nil {
		return 0, fmt.Errorf("failed to truncate program_assets: %v", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteMonitorChangesByType clears monitor_changes rows of the given change type.
func (p *PostgresDB) DeleteMonitorChangesByType(changeType string) (int64, error) {
	tag, err := p.pool.Exec(p.ctx, `DELETE FROM monitor_changes WHERE change_type = $1;`, changeType)
	if err != nil {
		return 0, fmt.Errorf("failed to delete monitor_changes by type: %v", err)
	}
	return tag.RowsAffected(), nil
}

// RecordProgramScopeAssets diffs+stores the current asset set, returning newly-seen assets.
func (p *PostgresDB) RecordProgramScopeAssets(programKey string, assets []string) ([]string, bool, error) {
	existing, err := p.ListProgramScopeAssets(programKey)
	if err != nil {
		return nil, false, err
	}
	have := make(map[string]bool, len(existing))
	for _, a := range existing {
		have[a] = true
	}
	firstRun := len(existing) == 0

	batch := &pgx.Batch{}
	var newAssets []string
	seen := make(map[string]bool, len(assets))
	for _, a := range assets {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] || have[a] {
			continue
		}
		seen[a] = true
		batch.Queue(`INSERT INTO program_assets (program_key, asset) VALUES ($1, $2) ON CONFLICT (program_key, asset) DO NOTHING;`, programKey, a)
		if !firstRun {
			newAssets = append(newAssets, a)
		}
	}
	if batch.Len() == 0 {
		return newAssets, firstRun, nil
	}
	br := p.pool.SendBatch(p.ctx, batch)
	defer br.Close()
	for i := 0; i < batch.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			return nil, false, fmt.Errorf("failed to insert program_asset: %v", err)
		}
	}
	return newAssets, firstRun, nil
}

// InsertKeyhackTemplate inserts or updates a KeyHack template
func (p *PostgresDB) InsertKeyhackTemplate(keyname, commandTemplate, method, url, header, body, notes, description string) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO keyhack_templates (keyname, command_template, method, url, header, body, description, notes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (keyname) DO UPDATE SET
			command_template = EXCLUDED.command_template,
			method = EXCLUDED.method,
			url = EXCLUDED.url,
			header = EXCLUDED.header,
			body = EXCLUDED.body,
			description = EXCLUDED.description,
			notes = EXCLUDED.notes,
			updated_at = NOW();
	`, keyname, commandTemplate, method, url, header, body, description, notes)

	if err != nil {
		return fmt.Errorf("failed to insert/update keyhack template: %v", err)
	}

	return nil
}

// ListKeyhackTemplates returns all keyhack templates.
func (p *PostgresDB) ListKeyhackTemplates() ([]KeyhackTemplate, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT 
			keyname, 
			command_template, 
			COALESCE(method, 'GET') as method, 
			COALESCE(url, '') as url, 
			COALESCE(header, '') as header, 
			COALESCE(body, '') as body, 
			COALESCE(notes, '') as notes, 
			COALESCE(description, '') as description
		FROM keyhack_templates
		ORDER BY keyname;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query keyhack templates: %v", err)
	}
	defer rows.Close()

	var out []KeyhackTemplate
	for rows.Next() {
		var t KeyhackTemplate
		if err := rows.Scan(&t.Keyname, &t.CommandTemplate, &t.Method, &t.URL, &t.Header, &t.Body, &t.Notes, &t.Description); err != nil {
			return nil, fmt.Errorf("failed to scan keyhack template: %v", err)
		}
		out = append(out, t)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate keyhack templates: %v", rows.Err())
	}
	return out, nil
}

// SearchKeyhackTemplates searches keyhack templates by keyname or description.
func (p *PostgresDB) SearchKeyhackTemplates(query string) ([]KeyhackTemplate, error) {
	q := "%" + query + "%"
	rows, err := p.pool.Query(p.ctx, `
		SELECT 
			keyname, 
			command_template, 
			COALESCE(method, 'GET') as method, 
			COALESCE(url, '') as url, 
			COALESCE(header, '') as header, 
			COALESCE(body, '') as body, 
			COALESCE(notes, '') as notes, 
			COALESCE(description, '') as description
		FROM keyhack_templates
		WHERE keyname ILIKE $1 OR description ILIKE $1
		ORDER BY keyname;
	`, q)
	if err != nil {
		return nil, fmt.Errorf("failed to search keyhack templates: %v", err)
	}
	defer rows.Close()

	var out []KeyhackTemplate
	for rows.Next() {
		var t KeyhackTemplate
		if err := rows.Scan(&t.Keyname, &t.CommandTemplate, &t.Method, &t.URL, &t.Header, &t.Body, &t.Notes, &t.Description); err != nil {
			return nil, fmt.Errorf("failed to scan keyhack template: %v", err)
		}
		out = append(out, t)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate keyhack templates: %v", rows.Err())
	}
	return out, nil
}

// UpsertReportTemplate inserts or updates a report template by name.
func (p *PostgresDB) UpsertReportTemplate(name, content string) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO report_templates (name, content)
		VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET
			content = EXCLUDED.content,
			updated_at = NOW();
	`, name, content)
	if err != nil {
		return fmt.Errorf("failed to upsert report template: %v", err)
	}
	return nil
}

// GetReportTemplate fetches a report template by name.
func (p *PostgresDB) GetReportTemplate(name string) (*ReportTemplate, error) {
	var t ReportTemplate
	err := p.pool.QueryRow(p.ctx, `
		SELECT name, content, created_at, updated_at
		FROM report_templates
		WHERE name = $1
		LIMIT 1;
	`, name).Scan(&t.Name, &t.Content, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("report template not found: %s", name)
		}
		return nil, fmt.Errorf("failed to get report template: %v", err)
	}
	return &t, nil
}

// ListReportTemplates returns all report templates ordered by name.
func (p *PostgresDB) ListReportTemplates() ([]ReportTemplate, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT name, content, created_at, updated_at
		FROM report_templates
		ORDER BY name ASC;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to list report templates: %v", err)
	}
	defer rows.Close()

	var out []ReportTemplate
	for rows.Next() {
		var t ReportTemplate
		if err := rows.Scan(&t.Name, &t.Content, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan report template: %v", err)
		}
		out = append(out, t)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate report templates: %v", rows.Err())
	}
	return out, nil
}

// DeleteReportTemplate deletes a report template by name.
func (p *PostgresDB) DeleteReportTemplate(name string) error {
	tag, err := p.pool.Exec(p.ctx, `DELETE FROM report_templates WHERE name = $1;`, name)
	if err != nil {
		return fmt.Errorf("failed to delete report template: %v", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("report template not found: %s", name)
	}
	return nil
}

// ListDomains returns all distinct domains stored in the database.
func (p *PostgresDB) ListDomains() ([]string, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT DISTINCT domain FROM domains ORDER BY domain;`)
	if err != nil {
		return nil, fmt.Errorf("failed to query domains: %v", err)
	}
	defer rows.Close()

	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, fmt.Errorf("failed to scan domain: %v", err)
		}
		domains = append(domains, d)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate domains: %v", rows.Err())
	}
	return domains, nil
}

// ListDomainsWithCounts returns every domain with subdomain/live counts in one
// aggregate. With idx_subdomains_domain_live this runs as an index-only scan.
func (p *PostgresDB) ListDomainsWithCounts() ([]DomainWithCounts, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT d.domain,
		       COUNT(s.id) AS subdomain_count,
		       COUNT(s.id) FILTER (WHERE s.is_live) AS live_count
		FROM domains d
		LEFT JOIN subdomains s ON s.domain_id = d.id
		GROUP BY d.id, d.domain
		ORDER BY d.domain;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query domain counts: %v", err)
	}
	defer rows.Close()

	out := make([]DomainWithCounts, 0, 128)
	for rows.Next() {
		var r DomainWithCounts
		if err := rows.Scan(&r.Domain, &r.SubdomainCount, &r.LiveCount); err != nil {
			return nil, fmt.Errorf("failed to scan domain counts: %v", err)
		}
		out = append(out, r)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate domain counts: %v", rows.Err())
	}
	return out, nil
}

// ListSubdomains returns all subdomains for a given domain.
func (p *PostgresDB) ListSubdomains(domain string) ([]string, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT s.subdomain
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		WHERE d.domain = $1
		ORDER BY s.subdomain;
	`, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to query subdomains: %v", err)
	}
	defer rows.Close()

	var subs []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("failed to scan subdomain: %v", err)
		}
		subs = append(subs, s)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate subdomains: %v", rows.Err())
	}
	return subs, nil
}

// ListSubdomainsWithStatus returns all subdomains with their status codes for a given domain.
func (p *PostgresDB) ListSubdomainsWithStatus(domain string) ([]SubdomainStatus, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()

	rows, err := p.pool.Query(ctx, `
		SELECT s.subdomain, 
		       COALESCE(s.http_url, ''), 
		       COALESCE(s.https_url, ''), 
		       COALESCE(s.http_status, 0), 
		       COALESCE(s.https_status, 0),
		       COALESCE(s.is_live, false),
		       COALESCE(s.techs, ''),
		       COALESCE(s.cnames, ''),
		       s.source, s.seen_by
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		WHERE d.domain = $1
		ORDER BY s.subdomain;
	`, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to query subdomains with status: %v", err)
	}
	defer rows.Close()

	var subs []SubdomainStatus
	for rows.Next() {
		var s SubdomainStatus
		if err := rows.Scan(&s.Subdomain, &s.HTTPURL, &s.HTTPSURL, &s.HTTPStatus, &s.HTTPSStatus, &s.IsLive, &s.Techs, &s.CNAMEs, &s.Source, &s.SeenBy); err != nil {
			return nil, fmt.Errorf("failed to scan subdomain status: %v", err)
		}
		subs = append(subs, s)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate subdomains: %v", rows.Err())
	}
	return subs, nil
}

// ListAllSubdomainsPaginated returns one page of the subdomains of all domains.
func (p *PostgresDB) ListAllSubdomainsPaginated(limit, offset int) ([]GlobalSubdomain, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	rows, err := p.pool.Query(ctx, `
		SELECT d.domain, s.subdomain,
		       COALESCE(s.http_url, ''),
		       COALESCE(s.https_url, ''),
		       COALESCE(s.http_status, 0),
		       COALESCE(s.https_status, 0),
		       COALESCE(s.is_live, false),
		       COALESCE(s.techs, ''),
		       COALESCE(s.cnames, '')
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		ORDER BY d.domain ASC, s.subdomain ASC
		LIMIT $1 OFFSET $2;
	`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("failed to query global subdomains paginated: %v", err)
	}
	defer rows.Close()

	var subs []GlobalSubdomain
	for rows.Next() {
		var s GlobalSubdomain
		if err := rows.Scan(&s.Domain, &s.Subdomain, &s.HTTPURL, &s.HTTPSURL, &s.HTTPStatus, &s.HTTPSStatus, &s.IsLive, &s.Techs, &s.CNAMEs); err != nil {
			return nil, fmt.Errorf("failed to scan global subdomain: %v", err)
		}
		subs = append(subs, s)
	}

	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate global subdomains: %v", rows.Err())
	}
	return subs, nil
}

// ListLiveSubdomains returns only live subdomains (is_live=true) with their URLs for a given domain.
func (p *PostgresDB) ListLiveSubdomains(domain string) ([]SubdomainStatus, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT s.subdomain, 
		       COALESCE(s.http_url, ''), 
		       COALESCE(s.https_url, ''), 
		       COALESCE(s.http_status, 0), 
		       COALESCE(s.https_status, 0),
		       COALESCE(s.is_live, false),
		       COALESCE(s.techs, ''),
		       s.source, s.seen_by
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		WHERE d.domain = $1 AND s.is_live = true
		ORDER BY s.subdomain;
	`, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to query live subdomains: %v", err)
	}
	defer rows.Close()

	var subs []SubdomainStatus
	for rows.Next() {
		var s SubdomainStatus
		if err := rows.Scan(&s.Subdomain, &s.HTTPURL, &s.HTTPSURL, &s.HTTPStatus, &s.HTTPSStatus, &s.IsLive, &s.Techs, &s.Source, &s.SeenBy); err != nil {
			return nil, fmt.Errorf("failed to scan live subdomain status: %v", err)
		}
		subs = append(subs, s)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate live subdomains: %v", rows.Err())
	}
	return subs, nil
}

// CountSubdomains returns the count of subdomains for a given domain.
func (p *PostgresDB) CountSubdomains(domain string) (int, error) {
	var count int
	err := p.pool.QueryRow(p.ctx, `
		SELECT COUNT(s.id)
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		WHERE d.domain = $1;
	`, domain).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count subdomains: %v", err)
	}
	return count, nil
}

// DeleteDomain deletes scan history, monitor rows, monitor target, then the domain (cascades subdomains / js_files).
func (p *PostgresDB) DeleteDomain(domain string) error {
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return fmt.Errorf("failed to begin delete domain: %v", err)
	}
	defer tx.Rollback(p.ctx)

	scanMatch := `target = $1 OR (char_length(target) > char_length($1) AND right(target, char_length($1) + 1) = '.' || $1)`
	domainMatch := `domain = $1 OR (char_length(domain) > char_length($1) AND right(domain, char_length($1) + 1) = '.' || $1)`

	if _, err := tx.Exec(p.ctx, `DELETE FROM scan_artifacts WHERE scan_id IN (SELECT scan_id FROM scans WHERE `+scanMatch+`);`, domain); err != nil {
		return fmt.Errorf("failed to delete scan artifacts for domain %s: %v", domain, err)
	}
	if _, err := tx.Exec(p.ctx, `DELETE FROM scans WHERE `+scanMatch+`;`, domain); err != nil {
		return fmt.Errorf("failed to delete scans for domain %s: %v", domain, err)
	}
	if _, err := tx.Exec(p.ctx, `DELETE FROM monitor_changes WHERE `+domainMatch+`;`, domain); err != nil {
		return fmt.Errorf("failed to delete monitor changes for domain %s: %v", domain, err)
	}
	if _, err := tx.Exec(p.ctx, `DELETE FROM subdomain_monitor_targets WHERE domain = $1;`, domain); err != nil {
		return fmt.Errorf("failed to delete subdomain monitor target: %v", err)
	}
	if err := deleteAssetsOf(pgProgramAssetsTx{p: p, tx: tx}, domain); err != nil {
		return fmt.Errorf("failed to delete assets of domain %s: %v", domain, err)
	}
	cmdTag, err := tx.Exec(p.ctx, `DELETE FROM domains WHERE domain = $1;`, domain)
	if err != nil {
		return fmt.Errorf("failed to delete domain %s: %v", domain, err)
	}
	if cmdTag.RowsAffected() == 0 {
		return fmt.Errorf("domain not found: %s", domain)
	}
	if err := tx.Commit(p.ctx); err != nil {
		return fmt.Errorf("failed to commit delete domain: %v", err)
	}
	return nil
}

// ListAllScanIDs returns all scan_id values, newest first.
func (p *PostgresDB) ListAllScanIDs() ([]string, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT scan_id FROM scans ORDER BY started_at DESC NULLS LAST, id DESC;`)
	if err != nil {
		return nil, fmt.Errorf("failed to list scan ids: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan scan_id: %v", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListScanIDsForDomainRoot returns scan IDs for the root domain or hosts under it.
func (p *PostgresDB) ListScanIDsForDomainRoot(domain string) ([]string, error) {
	q := `
		SELECT scan_id FROM scans
		WHERE target = $1
		   OR (char_length(target) > char_length($1) AND right(target, char_length($1) + 1) = '.' || $1)
		ORDER BY started_at DESC NULLS LAST, id DESC;
	`
	rows, err := p.pool.Query(p.ctx, q, domain)
	if err != nil {
		return nil, fmt.Errorf("failed to list scans for domain: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan scan_id: %v", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListMonitorTargets returns all monitoring targets
func (p *PostgresDB) ListMonitorTargets() ([]MonitorTarget, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, url, strategy, COALESCE(pattern, '') AS pattern, is_running,
		       COALESCE(last_hash, '') AS last_hash, last_run_at, COALESCE(change_count, 0) AS change_count,
		       created_at, updated_at
		FROM updates_targets
		ORDER BY created_at DESC;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query monitor targets: %v", err)
	}
	defer rows.Close()

	var targets []MonitorTarget
	for rows.Next() {
		var t MonitorTarget
		if err := rows.Scan(&t.ID, &t.URL, &t.Strategy, &t.Pattern, &t.IsRunning,
			&t.LastHash, &t.LastRunAt, &t.ChangeCount, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan monitor target: %v", err)
		}
		targets = append(targets, t)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate monitor targets: %v", rows.Err())
	}
	return targets, nil
}

// AddMonitorTarget adds a new monitoring target
func (p *PostgresDB) AddMonitorTarget(url, strategy, pattern string) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO updates_targets (url, strategy, pattern)
		VALUES ($1, $2, $3)
		ON CONFLICT (url) DO UPDATE SET
			strategy = EXCLUDED.strategy,
			pattern = EXCLUDED.pattern,
			updated_at = NOW();
	`, url, strategy, pattern)

	if err != nil {
		return fmt.Errorf("failed to add monitor target: %v", err)
	}
	return nil
}

// RemoveMonitorTarget removes a monitoring target by URL
func (p *PostgresDB) RemoveMonitorTarget(url string) error {
	cmdTag, err := p.pool.Exec(p.ctx, `DELETE FROM updates_targets WHERE url = $1;`, url)
	if err != nil {
		return fmt.Errorf("failed to remove monitor target: %v", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return fmt.Errorf("monitor target not found: %s", url)
	}
	return nil
}

// oneTarget makes a change that met no target an error, so that nobody is told it worked.
func oneTarget(done pgconn.CommandTag, err error) error {
	if err == nil && done.RowsAffected() == 0 {
		return errors.New("monitor target not found")
	}
	return err
}

// SetMonitorRunningStatus updates the running status of a monitor target
func (p *PostgresDB) SetMonitorRunningStatus(id int, isRunning bool) error {
	err := oneTarget(p.pool.Exec(p.ctx, `
		UPDATE updates_targets 
		SET is_running = $1, updated_at = NOW()
		WHERE id = $2;
	`, isRunning, id))
	if err != nil {
		return fmt.Errorf("failed to update monitor running status: %v", err)
	}
	return nil
}

// GetMonitorTargetByID returns a single monitor target by ID.
func (p *PostgresDB) GetMonitorTargetByID(id int) (*MonitorTarget, error) {
	var t MonitorTarget
	err := p.pool.QueryRow(p.ctx, `
		SELECT id, url, strategy, COALESCE(pattern, '') AS pattern, is_running,
		       COALESCE(last_hash, '') AS last_hash, last_run_at, COALESCE(change_count, 0) AS change_count,
		       created_at, updated_at
		FROM updates_targets
		WHERE id = $1;
	`, id).Scan(&t.ID, &t.URL, &t.Strategy, &t.Pattern, &t.IsRunning,
		&t.LastHash, &t.LastRunAt, &t.ChangeCount, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("monitor target not found with id: %d", id)
		}
		return nil, fmt.Errorf("failed to get monitor target by id: %v", err)
	}
	return &t, nil
}

// ListSubdomainMonitorTargets returns all subdomain monitoring targets
func (p *PostgresDB) ListSubdomainMonitorTargets() ([]SubdomainMonitorTarget, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, domain, interval_seconds, threads, check_new, monitor_js, is_running, last_run_at, created_at, updated_at
		FROM subdomain_monitor_targets
		ORDER BY domain;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query subdomain monitor targets: %v", err)
	}
	defer rows.Close()

	var targets []SubdomainMonitorTarget
	for rows.Next() {
		var t SubdomainMonitorTarget
		if err := rows.Scan(&t.ID, &t.Domain, &t.Interval, &t.Threads, &t.CheckNew, &t.MonitorJS, &t.IsRunning, &t.LastRunAt, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan subdomain monitor target: %v", err)
		}
		targets = append(targets, t)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate subdomain monitor targets: %v", rows.Err())
	}
	return targets, nil
}

// AddSubdomainMonitorTarget adds a new subdomain monitoring target
func (p *PostgresDB) AddSubdomainMonitorTarget(domain string, interval int, threads int, checkNew, monitorJS bool) error {
	if interval <= 0 {
		interval = 3600 // Default 1 hour
	}
	if threads <= 0 {
		threads = 100
	}
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO subdomain_monitor_targets (domain, interval_seconds, threads, check_new, monitor_js)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (domain) DO UPDATE SET
			interval_seconds = EXCLUDED.interval_seconds,
			threads = EXCLUDED.threads,
			check_new = EXCLUDED.check_new,
			monitor_js = EXCLUDED.monitor_js,
			updated_at = NOW();
	`, domain, interval, threads, checkNew, monitorJS)

	if err != nil {
		return fmt.Errorf("failed to add subdomain monitor target: %v", err)
	}
	return nil
}

// RemoveSubdomainMonitorTarget removes a subdomain monitoring target by domain
func (p *PostgresDB) RemoveSubdomainMonitorTarget(domain string) error {
	cmdTag, err := p.pool.Exec(p.ctx, `DELETE FROM subdomain_monitor_targets WHERE domain = $1;`, domain)
	if err != nil {
		return fmt.Errorf("failed to remove subdomain monitor target: %v", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return fmt.Errorf("subdomain monitor target not found: %s", domain)
	}
	return nil
}

// SetSubdomainMonitorRunningStatus updates the running status of a subdomain monitor target
func (p *PostgresDB) SetSubdomainMonitorRunningStatus(id int, isRunning bool) error {
	err := oneTarget(p.pool.Exec(p.ctx, `
		UPDATE subdomain_monitor_targets 
		SET is_running = $1, updated_at = NOW()
		WHERE id = $2;
	`, isRunning, id))
	if err != nil {
		return fmt.Errorf("failed to update subdomain monitor running status: %v", err)
	}
	return nil
}

// GetSubdomainMonitorTargetByID returns a single subdomain monitor target by ID
func (p *PostgresDB) GetSubdomainMonitorTargetByID(id int) (*SubdomainMonitorTarget, error) {
	var t SubdomainMonitorTarget
	err := p.pool.QueryRow(p.ctx, `
		SELECT id, domain, interval_seconds, threads, check_new, monitor_js, is_running, last_run_at, created_at, updated_at
		FROM subdomain_monitor_targets
		WHERE id = $1;
	`, id).Scan(&t.ID, &t.Domain, &t.Interval, &t.Threads, &t.CheckNew, &t.MonitorJS, &t.IsRunning, &t.LastRunAt, &t.CreatedAt, &t.UpdatedAt)

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("subdomain monitor target not found with id: %d", id)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get subdomain monitor target by id: %v", err)
	}
	return &t, nil
}

// UpdateSubdomainMonitorLastRun updates last_run_at to now for a subdomain monitor target
func (p *PostgresDB) UpdateSubdomainMonitorLastRun(id int) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE subdomain_monitor_targets
		SET last_run_at = NOW()
		WHERE id = $1;
	`, id)
	if err != nil {
		return fmt.Errorf("failed to update subdomain monitor last_run_at: %v", err)
	}
	return nil
}

// ── Hunter monitor ───────────────────────────────────────────────────────────

func (p *PostgresDB) ListHunterMonitorTargets() ([]HunterMonitorTarget, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, username, user_id, interval_seconds, is_running,
		       last_reputation, last_signal, last_rank, last_run_at, created_at
		FROM hunter_monitor_targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HunterMonitorTarget
	for rows.Next() {
		var t HunterMonitorTarget
		if err := rows.Scan(&t.ID, &t.Username, &t.UserID, &t.IntervalSeconds, &t.IsRunning,
			&t.LastReputation, &t.LastSignal, &t.LastRank, &t.LastRunAt, &t.CreatedAt); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresDB) AddHunterMonitorTarget(username string, intervalSeconds int) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `
		INSERT INTO hunter_monitor_targets (username, interval_seconds, is_running)
		VALUES ($1, $2, TRUE)
		ON CONFLICT (username) DO UPDATE SET interval_seconds = EXCLUDED.interval_seconds
		RETURNING id`, username, intervalSeconds).Scan(&id)
	return id, err
}

func (p *PostgresDB) RemoveHunterMonitorTarget(id int64) error {
	return oneTarget(p.pool.Exec(p.ctx, `DELETE FROM hunter_monitor_targets WHERE id = $1`, id))
}

func (p *PostgresDB) SetHunterMonitorRunningStatus(id int64, isRunning bool) error {
	return oneTarget(p.pool.Exec(p.ctx, `UPDATE hunter_monitor_targets SET is_running = $2 WHERE id = $1`, id, isRunning))
}

func (p *PostgresDB) GetHunterMonitorTargetByID(id int64) (*HunterMonitorTarget, error) {
	var t HunterMonitorTarget
	err := p.pool.QueryRow(p.ctx, `
		SELECT id, username, user_id, interval_seconds, is_running,
		       last_reputation, last_signal, last_rank, last_run_at, created_at
		FROM hunter_monitor_targets WHERE id = $1`, id).Scan(
		&t.ID, &t.Username, &t.UserID, &t.IntervalSeconds, &t.IsRunning,
		&t.LastReputation, &t.LastSignal, &t.LastRank, &t.LastRunAt, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (p *PostgresDB) UpdateHunterMonitorSnapshot(id int64, userID string, reputation, signal, rank float64) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE hunter_monitor_targets
		SET user_id = $2, last_reputation = $3, last_signal = $4, last_rank = $5, last_run_at = NOW()
		WHERE id = $1`, id, userID, reputation, signal, rank)
	return err
}

func (p *PostgresDB) ResetHunterMonitorLastRun(id int64) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE hunter_monitor_targets SET last_run_at = NULL WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) HasSeenHunterReport(targetID int64, reportID string) (bool, error) {
	var exists bool
	err := p.pool.QueryRow(p.ctx, `
		SELECT EXISTS(SELECT 1 FROM hunter_monitor_seen_reports WHERE target_id = $1 AND report_id = $2)`,
		targetID, reportID).Scan(&exists)
	return exists, err
}

func (p *PostgresDB) RecordSeenHunterReport(targetID int64, reportID, programHandle, programName string, resolvedAt time.Time) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO hunter_monitor_seen_reports (target_id, report_id, program_handle, program_name, resolved_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (target_id, report_id) DO NOTHING`,
		targetID, reportID, programHandle, programName, resolvedAt)
	return err
}

// UpdateMonitorTargetLastRun updates last_hash, last_run_at, and optionally increments change_count
func (p *PostgresDB) UpdateMonitorTargetLastRun(id int, hash string, changed bool) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE updates_targets
		SET last_hash = $1,
		    last_run_at = NOW(),
		    change_count = CASE WHEN $2 THEN change_count + 1 ELSE change_count END
		WHERE id = $3;
	`, hash, changed, id)
	if err != nil {
		return fmt.Errorf("failed to update monitor target last run: %v", err)
	}
	return nil
}

// InsertMonitorChange records a detected change in the monitor_changes table
func (p *PostgresDB) InsertMonitorChange(change *MonitorChange) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO monitor_changes (target_type, target_id, domain, change_type, detail, notified)
		VALUES ($1, $2, $3, $4, $5, $6);
	`, change.TargetType, change.TargetID, change.Domain, change.ChangeType, change.Detail, change.Notified)
	if err != nil {
		return fmt.Errorf("failed to insert monitor change: %v", err)
	}
	return nil
}

// ClearMonitorChanges deletes all monitor change rows and resets URL monitor change_count.
func (p *PostgresDB) ClearMonitorChanges() error {
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(p.ctx)
	if _, err := tx.Exec(p.ctx, `DELETE FROM monitor_changes;`); err != nil {
		return fmt.Errorf("clear monitor_changes: %w", err)
	}
	if _, err := tx.Exec(p.ctx, `UPDATE updates_targets SET change_count = 0;`); err != nil {
		return fmt.Errorf("reset change_count: %w", err)
	}
	if err := tx.Commit(p.ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// ListMonitorChanges lists recent monitor changes, optionally filtered by domain
func (p *PostgresDB) ListMonitorChanges(domain string, limit int) ([]MonitorChange, error) {
	if limit <= 0 {
		limit = 100
	}
	var err error
	var query string
	var args []any

	if domain != "" {
		query = `SELECT id, target_type, target_id, domain, change_type, COALESCE(detail,'') as detail, detected_at, notified
				 FROM monitor_changes WHERE domain = $1 ORDER BY detected_at DESC LIMIT $2;`
		args = []any{domain, limit}
	} else {
		query = `SELECT id, target_type, target_id, domain, change_type, COALESCE(detail,'') as detail, detected_at, notified
				 FROM monitor_changes ORDER BY detected_at DESC LIMIT $1;`
		args = []any{limit}
	}

	pgRows, pgErr := p.pool.Query(p.ctx, query, args...)
	if pgErr != nil {
		return nil, fmt.Errorf("failed to query monitor changes: %v", pgErr)
	}
	defer pgRows.Close()

	var changes []MonitorChange
	for pgRows.Next() {
		var c MonitorChange
		if err = pgRows.Scan(&c.ID, &c.TargetType, &c.TargetID, &c.Domain, &c.ChangeType, &c.Detail, &c.DetectedAt, &c.Notified); err != nil {
			return nil, fmt.Errorf("failed to scan monitor change: %v", err)
		}
		changes = append(changes, c)
	}
	if pgRows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate monitor changes: %v", pgRows.Err())
	}
	return changes, nil
}

// CreateScan creates a new scan record
func (p *PostgresDB) CreateScan(scan *ScanRecord) error {
	defaultScanTimestamps(scan)
	completedPhasesJSON := marshalPhaseJSON(scan.CompletedPhases)
	failedPhasesJSON := marshalPhaseJSON(scan.FailedPhases)

	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO scans (
			scan_id, scan_type, target, status, channel_id, thread_id, message_id,
			current_phase, total_phases, phase_name, phase_start_time,
			completed_phases, failed_phases, files_uploaded, error_count,
			started_at, last_update, command, result_url, created_by, name
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21);
	`, scan.ScanID, scan.ScanType, scan.Target, scan.Status, scan.ChannelID, scan.ThreadID, scan.MessageID,
		scan.CurrentPhase, scan.TotalPhases, scan.PhaseName, scan.PhaseStartTime,
		completedPhasesJSON, failedPhasesJSON, scan.FilesUploaded, scan.ErrorCount,
		scan.StartedAt, scan.LastUpdate, scan.Command, scan.ResultURL, scan.CreatedBy, scan.Name)

	if err != nil {
		return fmt.Errorf("failed to create scan: %v", err)
	}
	return nil
}

// StartQueuedScan moves a queued scan to running once it holds a scan slot,
// stamping started_at with the real start. Only a row still queued is flipped:
// a scan cancelled or deleted while it waited reports false and never runs.
func (p *PostgresDB) StartQueuedScan(scanID string) (bool, error) {
	now := time.Now()
	tag, err := p.pool.Exec(p.ctx, `UPDATE scans SET status = 'running', started_at = $2, last_update = $2, completed_at = NULL, updated_at = NOW() WHERE scan_id = $1 AND status = 'queued'`, scanID, now)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReactivateScan re-opens an existing scan for a phase-resume: sets status
// running and clears failed_phases while KEEPING completed_phases so finished
// phases are skipped on the resumed run. Only a row still in a resumable state
// is flipped (ErrScanNotResumable otherwise), so two racing resumes can't both
// win and a running scan is never "reactivated" underneath its worker.
func (p *PostgresDB) ReactivateScan(scanID string) error {
	tag, err := p.pool.Exec(p.ctx, `UPDATE scans SET status = 'running', failed_phases = '[]'::jsonb, completed_at = NULL, last_update = $2, updated_at = NOW() WHERE scan_id = $1 AND LOWER(status) IN (`+resumableScanStatusesSQL+`)`, scanID, time.Now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrScanNotResumable
	}
	return nil
}

// UpdateScanProgress updates scan progress
func (p *PostgresDB) UpdateScanProgress(scanID string, progress *ScanProgress) error {
	completedPhasesJSON := marshalPhaseJSON(progress.CompletedPhases)
	failedPhasesJSON := marshalPhaseJSON(progress.FailedPhases)

	_, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			current_phase = $1,
			total_phases = $2,
			phase_name = $3,
			phase_start_time = $4,
			completed_phases = CASE WHEN $5 = '[]' THEN completed_phases ELSE $5 END,
			failed_phases = CASE WHEN $6 = '[]' THEN failed_phases ELSE $6 END,
			files_uploaded = GREATEST(files_uploaded, $7),
			error_count = GREATEST(error_count, $8),
			last_update = $9,
			updated_at = NOW()
		WHERE scan_id = $10;
	`, progress.CurrentPhase, progress.TotalPhases, progress.PhaseName, progress.PhaseStartTime,
		completedPhasesJSON, failedPhasesJSON, progress.FilesUploaded, progress.ErrorCount,
		time.Now(), scanID)

	if err != nil {
		return fmt.Errorf("failed to update scan progress: %v", err)
	}
	return nil
}

// AppendScanPhase atomically appends a phase name to completed_phases or failed_phases.
func (p *PostgresDB) AppendScanPhase(scanID, phaseName string, failed bool) error {
	// col is a fixed identifier (never user input), so interpolating it is safe.
	col := "completed_phases"
	if failed {
		col = "failed_phases"
	}
	// Single atomic statement instead of read-modify-write: concurrent phases of the
	// same scan (runParallelPhase launches each in its own goroutine) both used to
	// SELECT the same array, append locally, and clobber each other's UPDATE — losing
	// completed-phase entries so IsPhaseCompleted re-ran finished work. The `@>`
	// containment guard keeps the dedup the old code had; `||` appends. If the phase
	// is already present the WHERE excludes the row → no-op, no error.
	sql := fmt.Sprintf(`
		UPDATE scans
		SET %s = COALESCE(%s, '[]'::jsonb) || to_jsonb($1::text),
		    last_update = NOW(), updated_at = NOW()
		WHERE scan_id = $2
		  AND NOT (COALESCE(%s, '[]'::jsonb) @> to_jsonb($1::text))`, col, col, col)
	if _, err := p.pool.Exec(p.ctx, sql, phaseName, scanID); err != nil {
		return fmt.Errorf("AppendScanPhase write: %v", err)
	}
	return nil
}

// IsPhaseCompleted checks if a specific phase was already successfully completed for a scan.
func (p *PostgresDB) IsPhaseCompleted(scanID, phaseName string) bool {
	var raw []byte
	err := p.pool.QueryRow(p.ctx, `SELECT completed_phases FROM scans WHERE scan_id = $1`, scanID).Scan(&raw)
	if err != nil || len(raw) == 0 {
		return false
	}
	var phases []string
	unmarshalPhaseJSON(string(raw), &phases)
	for _, ph := range phases {
		if ph == phaseName {
			return true
		}
	}
	return false
}

// UpdateScanResult updates scan status and result URL
func (p *PostgresDB) UpdateScanResult(scanID, status, resultURL string) error {
	now := time.Now()
	_, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			status = $1,
			result_url = $2,
			completed_at = $3,
			last_update = $4,
			updated_at = NOW()
		WHERE scan_id = $5;
	`, status, resultURL, now, now, scanID)

	if err != nil {
		return fmt.Errorf("failed to update scan result: %v", err)
	}
	return nil
}

// UpdateScanStatus updates scan status
func (p *PostgresDB) UpdateScanStatus(scanID string, status string) error {
	now := time.Now()
	var err error

	if status == "completed" || status == "failed" || status == "cancelled" || status == "timed_out" {
		_, err = p.pool.Exec(p.ctx, `
			UPDATE scans SET
				status = $1,
				completed_at = $2,
				last_update = $3,
				updated_at = NOW()
			WHERE scan_id = $4;
		`, status, now, now, scanID)
	} else {
		_, err = p.pool.Exec(p.ctx, `
			UPDATE scans SET
				status = $1,
				completed_at = NULL,
				last_update = $2,
				updated_at = NOW()
			WHERE scan_id = $3;
		`, status, now, scanID)
	}

	if err != nil {
		return fmt.Errorf("failed to update scan status: %v", err)
	}
	return nil
}

// GetScan retrieves a scan by ID
func (p *PostgresDB) GetScan(scanID string) (*ScanRecord, error) {
	var scan ScanRecord
	var completedPhasesJSON, failedPhasesJSON []byte
	var phaseStartTime, completedAt *time.Time

	err := p.pool.QueryRow(p.ctx, `
		SELECT id, scan_id, scan_type, target, status, 
			COALESCE(channel_id, ''), COALESCE(thread_id, ''), COALESCE(message_id, ''),
			current_phase, total_phases, COALESCE(phase_name, ''), phase_start_time,
			COALESCE(completed_phases, '[]'::jsonb), COALESCE(failed_phases, '[]'::jsonb),
			files_uploaded, error_count, started_at, completed_at, last_update, 
			COALESCE(command, ''), COALESCE(result_url, ''), COALESCE(created_by, ''), COALESCE(name, ''), COALESCE(description, '')
		FROM scans WHERE scan_id = $1;
	`, scanID).Scan(
		&scan.ID, &scan.ScanID, &scan.ScanType, &scan.Target, &scan.Status,
		&scan.ChannelID, &scan.ThreadID, &scan.MessageID,
		&scan.CurrentPhase, &scan.TotalPhases, &scan.PhaseName, &phaseStartTime,
		&completedPhasesJSON, &failedPhasesJSON,
		&scan.FilesUploaded, &scan.ErrorCount, &scan.StartedAt, &completedAt, &scan.LastUpdate, &scan.Command, &scan.ResultURL, &scan.CreatedBy, &scan.Name, &scan.Description)

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("scan not found: %s", scanID)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get scan: %v", err)
	}

	scan.PhaseStartTime = phaseStartTime
	scan.CompletedAt = completedAt

	// Unmarshal JSON arrays
	unmarshalPhaseJSON(string(completedPhasesJSON), &scan.CompletedPhases)
	unmarshalPhaseJSON(string(failedPhasesJSON), &scan.FailedPhases)

	return &scan, nil
}

// ListActiveScans lists all active scans
func (p *PostgresDB) ListActiveScans() ([]*ScanRecord, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, scan_id, scan_type, target, status,
			COALESCE(channel_id, ''), COALESCE(thread_id, ''), COALESCE(message_id, ''),
			current_phase, total_phases, COALESCE(phase_name, ''), phase_start_time,
			COALESCE(completed_phases, '[]'::jsonb), COALESCE(failed_phases, '[]'::jsonb),
			files_uploaded, error_count, started_at, completed_at, last_update, COALESCE(command, ''), COALESCE(result_url, ''), COALESCE(created_by, ''), COALESCE(name, ''), COALESCE(description, ''),
			created_at
		FROM scans
		WHERE status IN ('queued', 'running', 'starting', 'paused')
		ORDER BY started_at DESC;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to list active scans: %v", err)
	}
	defer rows.Close()

	var scans []*ScanRecord
	for rows.Next() {
		var scan ScanRecord
		var completedPhasesJSON, failedPhasesJSON []byte
		var phaseStartTime, completedAt, createdAt *time.Time

		err := rows.Scan(
			&scan.ID, &scan.ScanID, &scan.ScanType, &scan.Target, &scan.Status,
			&scan.ChannelID, &scan.ThreadID, &scan.MessageID,
			&scan.CurrentPhase, &scan.TotalPhases, &scan.PhaseName, &phaseStartTime,
			&completedPhasesJSON, &failedPhasesJSON,
			&scan.FilesUploaded, &scan.ErrorCount, &scan.StartedAt, &completedAt, &scan.LastUpdate, &scan.Command, &scan.ResultURL, &scan.CreatedBy, &scan.Name, &scan.Description,
			&createdAt)

		if err != nil {
			return nil, fmt.Errorf("failed to scan row: %v", err)
		}
		if createdAt != nil {
			backfillScanTimestamps(&scan, *createdAt)
		}

		scan.PhaseStartTime = phaseStartTime
		scan.CompletedAt = completedAt

		// Unmarshal JSON arrays
		unmarshalPhaseJSON(string(completedPhasesJSON), &scan.CompletedPhases)
		unmarshalPhaseJSON(string(failedPhasesJSON), &scan.FailedPhases)

		scans = append(scans, &scan)
	}

	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate scans: %v", rows.Err())
	}
	return scans, nil
}

// FailStaleActiveScans sets non-terminal scans to failed — workers are gone after process restart.
// Paused scans have none: they wait for Resume, also after a restart.
func (p *PostgresDB) FailStaleActiveScans() (int64, error) {
	now := time.Now()
	tag, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			status = 'failed',
			completed_at = $1,
			last_update = $1,
			updated_at = NOW()
		WHERE status IN ('queued', 'running', 'starting', 'cancelling');
	`, now)
	if err != nil {
		return 0, fmt.Errorf("failed to fail stale scans: %v", err)
	}
	return tag.RowsAffected(), nil
}

// ListRecentScans lists recent scans (completed, failed, cancelled)
func (p *PostgresDB) ListRecentScans(limit int) ([]*ScanRecord, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, scan_id, scan_type, target, status,
			COALESCE(channel_id, ''), COALESCE(thread_id, ''), COALESCE(message_id, ''),
			current_phase, total_phases, COALESCE(phase_name, ''), phase_start_time,
			COALESCE(completed_phases, '[]'::jsonb), COALESCE(failed_phases, '[]'::jsonb),
			files_uploaded, error_count, started_at, completed_at, last_update, COALESCE(command, ''), COALESCE(result_url, ''), COALESCE(created_by, ''), COALESCE(name, ''), COALESCE(description, '')
		FROM scans
		WHERE status IN ('completed', 'failed', 'cancelled', 'timed_out')
		ORDER BY started_at DESC NULLS LAST
		LIMIT $1;
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list recent scans: %v", err)
	}
	defer rows.Close()

	var scans []*ScanRecord
	for rows.Next() {
		var scan ScanRecord
		var completedPhasesJSON, failedPhasesJSON []byte
		var phaseStartTime, completedAt *time.Time

		err := rows.Scan(
			&scan.ID, &scan.ScanID, &scan.ScanType, &scan.Target, &scan.Status,
			&scan.ChannelID, &scan.ThreadID, &scan.MessageID,
			&scan.CurrentPhase, &scan.TotalPhases, &scan.PhaseName, &phaseStartTime,
			&completedPhasesJSON, &failedPhasesJSON,
			&scan.FilesUploaded, &scan.ErrorCount, &scan.StartedAt, &completedAt, &scan.LastUpdate, &scan.Command, &scan.ResultURL, &scan.CreatedBy, &scan.Name, &scan.Description)

		if err != nil {
			return nil, fmt.Errorf("failed to scan row: %v", err)
		}

		scan.PhaseStartTime = phaseStartTime
		scan.CompletedAt = completedAt

		// Unmarshal JSON arrays
		unmarshalPhaseJSON(string(completedPhasesJSON), &scan.CompletedPhases)
		unmarshalPhaseJSON(string(failedPhasesJSON), &scan.FailedPhases)

		scans = append(scans, &scan)
	}

	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate scans: %v", rows.Err())
	}
	return scans, nil
}

// ListScanArtifacts returns artifacts for a scan, newest first.
func (p *PostgresDB) ListScanArtifacts(scanID string) ([]*ScanArtifact, error) {
	if _, err := scanFilesDB(); err != nil { // makes file_hash
		return nil, err
	}
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, scan_id, COALESCE(file_name, ''), COALESCE(local_path, ''), r2_key,
			COALESCE(size_bytes, 0), COALESCE(line_count, 0),
			COALESCE(content_type, ''), COALESCE(module, ''), COALESCE(category, ''), created_at, file_hash IS NOT NULL
		FROM scan_artifacts
		WHERE scan_id = $1
		ORDER BY created_at DESC, id DESC
	`, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to list scan artifacts: %v", err)
	}
	defer rows.Close()

	var out []*ScanArtifact
	for rows.Next() {
		var a ScanArtifact
		if err := rows.Scan(&a.ID, &a.ScanID, &a.FileName, &a.LocalPath, &a.Key, &a.SizeBytes, &a.LineCount, &a.ContentType, &a.Module, &a.Category, &a.CreatedAt, &a.Stored); err != nil {
			return nil, fmt.Errorf("failed to scan artifact row: %v", err)
		}
		out = append(out, &a)
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate scan artifacts: %v", rows.Err())
	}
	return out, nil
}

// addColumn gives a table from before the column that column. ALTER TABLE is not
// even sent when it is there: with IF NOT EXISTS too it waits for a backup that is
// reading the table, and everybody else then waits behind it.
func (p *PostgresDB) addColumn(table, column, definition string) error {
	var there bool
	err := p.pool.QueryRow(p.ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`, table, column).Scan(&there)
	if err != nil || there {
		return err
	}
	_, err = p.pool.Exec(p.ctx, `ALTER TABLE `+table+` ADD COLUMN IF NOT EXISTS `+column+` `+definition)
	return err
}

// DeleteScan deletes a scan record
func (p *PostgresDB) DeleteScan(scanID string) error {
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %v", err)
	}
	defer tx.Rollback(p.ctx)

	if _, err := tx.Exec(p.ctx, `DELETE FROM scan_artifacts WHERE scan_id = $1;`, scanID); err != nil {
		return fmt.Errorf("failed to delete scan artifacts: %v", err)
	}
	if _, err := tx.Exec(p.ctx, `DELETE FROM scans WHERE scan_id = $1;`, scanID); err != nil {
		return fmt.Errorf("failed to delete scan: %v", err)
	}
	if err := tx.Commit(p.ctx); err != nil {
		return fmt.Errorf("failed to commit delete scan: %v", err)
	}
	return nil
}

// ListVulnerableDNSProviders returns all vulnerable DNS providers from the database
func (p *PostgresDB) ListVulnerableDNSProviders() (map[string]string, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT name, fingerprint FROM dns_takeover_providers;
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query dns_takeover_providers: %v", err)
	}
	defer rows.Close()

	providers := make(map[string]string)
	for rows.Next() {
		var name, fingerprint string
		if err := rows.Scan(&name, &fingerprint); err != nil {
			return nil, fmt.Errorf("failed to scan dns provider: %v", err)
		}
		providers[name] = fingerprint
	}
	if rows.Err() != nil {
		return nil, fmt.Errorf("failed to iterate dns providers: %v", rows.Err())
	}
	return providers, nil
}

// AddVulnerableDNSProvider adds or updates a vulnerable DNS provider
func (p *PostgresDB) AddVulnerableDNSProvider(name, fingerprint string) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO dns_takeover_providers (name, fingerprint)
		VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET
			fingerprint = EXCLUDED.fingerprint,
			updated_at = NOW();
	`, name, fingerprint)
	if err != nil {
		return fmt.Errorf("failed to add dns provider: %v", err)
	}
	return nil
}

// UpdateSubdomainTech updates the technology stack string for a resolved subdomain
func (p *PostgresDB) UpdateSubdomainTech(domain, subdomain, techs string) error {
	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return err
	}

	_, err = p.pool.Exec(p.ctx, `
		UPDATE subdomains 
		SET techs = $1, updated_at = NOW() 
		WHERE domain_id = $2 AND subdomain = $3
	`, techs, domainID, subdomain)
	return err
}

// UpdateSubdomainFull updates multiple recon fields for a subdomain at once
func (p *PostgresDB) UpdateSubdomainFull(domain, subdomain string, techs, title string, statusCode int, isLive bool) error {
	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return err
	}

	_, err = p.pool.Exec(p.ctx, `
		UPDATE subdomains 
		SET techs = $1, 
		    http_status = CASE WHEN $2 > 0 THEN $2 ELSE http_status END,
		    https_status = CASE WHEN $2 > 0 THEN $2 ELSE https_status END,
		    is_live = CASE WHEN $3 = true THEN true ELSE is_live END,
		    updated_at = NOW() 
		WHERE domain_id = $4 AND subdomain = $5
	`, techs, statusCode, isLive, domainID, subdomain)
	return err
}

// UpdateSubdomainCNAME updates the mapped CNAME record for a subdomain
func (p *PostgresDB) UpdateSubdomainCNAME(domain, subdomain, cnames string) error {
	domainID, err := p.InsertOrGetDomain(domain)
	if err != nil {
		return err
	}

	_, err = p.pool.Exec(p.ctx, `
		UPDATE subdomains 
		SET cnames = $1, updated_at = CASE WHEN `+hadAnswer+` THEN updated_at ELSE NOW() END
		WHERE domain_id = $2 AND subdomain = $3
	`, cnames, domainID, subdomain)
	return err
}

// GetSetting retrieves a setting value by key. Returns "" if not found.
func (p *PostgresDB) GetSetting(key string) (string, error) {
	var value string
	err := p.pool.QueryRow(p.ctx, `SELECT value FROM settings WHERE key = $1 LIMIT 1`, key).Scan(&value)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil // genuinely absent — not an error
		}
		// A real failure (pool exhausted, query error, cancellation) must NOT be
		// masked as "" — that made a transient blip indistinguishable from "setting
		// absent", so a configured API key (settings now back the provider keys)
		// would read as unset instead of surfacing the failure.
		return "", fmt.Errorf("GetSetting %q: %w", key, err)
	}
	return value, nil
}

// SetSetting stores a key/value setting, creating or overwriting it.
func (p *PostgresDB) SetSetting(key, value string) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO settings (key, value, updated_at)
		VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
	`, key, value)
	return err
}

// ── Bug-bounty platform accounts ─────────────────────────────────────────────

// ListBBPAccounts returns accounts, optionally filtered by platform ("" = all).
func (p *PostgresDB) ListBBPAccounts(platform string) ([]BBPAccount, error) {
	q := `SELECT id, platform, label, username, token, email, password, totp_secret, enabled, money_share, created_at
	      FROM bbp_accounts`
	args := []any{}
	if platform != "" {
		q += ` WHERE platform = $1`
		args = append(args, platform)
	}
	q += ` ORDER BY platform, label, id`
	rows, err := p.pool.Query(p.ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BBPAccount
	for rows.Next() {
		var a BBPAccount
		if err := rows.Scan(&a.ID, &a.Platform, &a.Label, &a.Username, &a.Token, &a.Email, &a.Password, &a.TOTPSecret, &a.Enabled, &a.MoneyShare, &a.CreatedAt); err != nil {
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpsertBBPAccount inserts a new account or updates the existing one for
// (platform,label). Returns the row id.
func (p *PostgresDB) UpsertBBPAccount(a BBPAccount) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `
		INSERT INTO bbp_accounts (platform, label, username, token, email, password, totp_secret, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (platform, label) DO UPDATE SET
			username = EXCLUDED.username, token = EXCLUDED.token,
			email = EXCLUDED.email, password = EXCLUDED.password,
			totp_secret = EXCLUDED.totp_secret, enabled = EXCLUDED.enabled
		RETURNING id
	`, a.Platform, a.Label, a.Username, a.Token, a.Email, a.Password, a.TOTPSecret, a.Enabled).Scan(&id)
	return id, err
}

// SetBBPAccountEnabled toggles an account's enabled flag.
func (p *PostgresDB) SetBBPAccountEnabled(id int64, enabled bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE bbp_accounts SET enabled = $2 WHERE id = $1`, id, enabled)
	return err
}

// SetBBPAccountMoneyShare sets the percentage (0-100) of an account's bounties
// counted in Money.
func (p *PostgresDB) SetBBPAccountMoneyShare(id int64, share int) error {
	if share < 0 || share > 100 {
		return fmt.Errorf("money share must be between 0 and 100")
	}
	tag, err := p.pool.Exec(p.ctx, `UPDATE bbp_accounts SET money_share = $2 WHERE id = $1`, id, share)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("account not found")
	}
	return nil
}

// UpdateBBPAccountToken persists a refreshed token (e.g. a freshly re-authed YWH JWT).
func (p *PostgresDB) UpdateBBPAccountToken(id int64, token string) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE bbp_accounts SET token = $2 WHERE id = $1`, id, token)
	return err
}

// DeleteBBPAccount removes an account by id.
func (p *PostgresDB) DeleteBBPAccount(id int64) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM bbp_accounts WHERE id = $1`, id)
	return err
}

// ── Claude subscription plans ────────────────────────────────────────────────

func (p *PostgresDB) ListClaudePlans() ([]ClaudePlan, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, label, token, owner, enabled, last_used_at, created_at FROM claude_plans ORDER BY owner, label, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClaudePlan
	for rows.Next() {
		var r ClaudePlan
		if err := rows.Scan(&r.ID, &r.Label, &r.Token, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresDB) ListClaudePlansOf(owner string) ([]ClaudePlan, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, label, token, owner, enabled, last_used_at, created_at FROM claude_plans WHERE owner = $1 ORDER BY label, id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClaudePlan
	for rows.Next() {
		var r ClaudePlan
		if err := rows.Scan(&r.ID, &r.Label, &r.Token, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresDB) InsertClaudePlan(plan ClaudePlan) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `INSERT INTO claude_plans (label, token, owner, enabled) VALUES ($1, $2, $3, $4) RETURNING id`,
		plan.Label, plan.Token, plan.Owner, plan.Enabled).Scan(&id)
	return id, err
}

func (p *PostgresDB) SetClaudePlanEnabled(id int64, enabled bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE claude_plans SET enabled = $2 WHERE id = $1`, id, enabled)
	return err
}

func (p *PostgresDB) TouchClaudePlan(id int64) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE claude_plans SET last_used_at = NOW() WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) DeleteClaudePlan(id int64) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM claude_plans WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) GetClaudePlan(id int64) (*ClaudePlan, error) {
	var r ClaudePlan
	err := p.pool.QueryRow(p.ctx, `SELECT id, label, token, owner, enabled, last_used_at, created_at FROM claude_plans WHERE id = $1`, id).
		Scan(&r.ID, &r.Label, &r.Token, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (p *PostgresDB) EnabledClaudePlanTokens() ([]ClaudePlanToken, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, token FROM claude_plans WHERE enabled ORDER BY last_used_at NULLS FIRST, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClaudePlanToken
	for rows.Next() {
		var t ClaudePlanToken
		if err := rows.Scan(&t.ID, &t.Token); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ── Anthropic API keys ──────────────────────────────────────────────────────

func (p *PostgresDB) ListAnthropicKeys() ([]AnthropicKey, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, label, key, owner, enabled, last_used_at, created_at FROM anthropic_keys ORDER BY owner, label, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnthropicKey
	for rows.Next() {
		var r AnthropicKey
		if err := rows.Scan(&r.ID, &r.Label, &r.Key, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresDB) ListAnthropicKeysOf(owner string) ([]AnthropicKey, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, label, key, owner, enabled, last_used_at, created_at FROM anthropic_keys WHERE owner = $1 ORDER BY label, id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnthropicKey
	for rows.Next() {
		var r AnthropicKey
		if err := rows.Scan(&r.ID, &r.Label, &r.Key, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresDB) InsertAnthropicKey(k AnthropicKey) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `INSERT INTO anthropic_keys (label, key, owner, enabled) VALUES ($1, $2, $3, $4) RETURNING id`,
		k.Label, k.Key, k.Owner, k.Enabled).Scan(&id)
	return id, err
}

func (p *PostgresDB) SetAnthropicKeyEnabled(id int64, enabled bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE anthropic_keys SET enabled = $2 WHERE id = $1`, id, enabled)
	return err
}

func (p *PostgresDB) TouchAnthropicKey(id int64) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE anthropic_keys SET last_used_at = NOW() WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) DeleteAnthropicKey(id int64) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM anthropic_keys WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) GetAnthropicKey(id int64) (*AnthropicKey, error) {
	var r AnthropicKey
	err := p.pool.QueryRow(p.ctx, `SELECT id, label, key, owner, enabled, last_used_at, created_at FROM anthropic_keys WHERE id = $1`, id).
		Scan(&r.ID, &r.Label, &r.Key, &r.Owner, &r.Enabled, &r.LastUsedAt, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (p *PostgresDB) EnabledAnthropicKeyTokens() ([]AnthropicKeyToken, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, key FROM anthropic_keys WHERE enabled ORDER BY last_used_at NULLS FIRST, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AnthropicKeyToken
	for rows.Next() {
		var t AnthropicKeyToken
		if err := rows.Scan(&t.ID, &t.Key); err != nil {
			continue
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ── Scan nodes ───────────────────────────────────────────────────────────────

const scanNodeCols = `id, label, host, port, ssh_user, ssh_key, host_key, enabled, healthy, nuclei_version, last_check_at, last_check_error, created_at`

func scanPgNode(s interface{ Scan(...any) error }) (ScanNode, error) {
	var n ScanNode
	err := s.Scan(&n.ID, &n.Label, &n.Host, &n.Port, &n.User, &n.SSHKey, &n.HostKey,
		&n.Enabled, &n.Healthy, &n.NucleiVersion, &n.LastCheckAt, &n.LastCheckError, &n.CreatedAt)
	return n, err
}

func (p *PostgresDB) ListScanNodes() ([]ScanNode, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT `+scanNodeCols+` FROM scan_nodes ORDER BY label, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanNode
	for rows.Next() {
		n, err := scanPgNode(rows)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *PostgresDB) InsertScanNode(n ScanNode) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `INSERT INTO scan_nodes (label, host, port, ssh_user, ssh_key, enabled) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		n.Label, n.Host, n.Port, n.User, n.SSHKey, n.Enabled).Scan(&id)
	return id, err
}

func (p *PostgresDB) UpdateScanNode(n ScanNode) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE scan_nodes SET label=$2, host=$3, port=$4, ssh_user=$5, ssh_key=$6 WHERE id=$1`,
		n.ID, n.Label, n.Host, n.Port, n.User, n.SSHKey)
	return err
}

func (p *PostgresDB) SetScanNodeEnabled(id int64, enabled bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE scan_nodes SET enabled = $2 WHERE id = $1`, id, enabled)
	return err
}

func (p *PostgresDB) SetScanNodeHealth(id int64, healthy bool, nucleiVersion, checkError string) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE scan_nodes SET healthy=$2, nuclei_version=$3, last_check_error=$4, last_check_at=NOW() WHERE id=$1`,
		id, healthy, nucleiVersion, checkError)
	return err
}

func (p *PostgresDB) SetScanNodeHostKey(id int64, hostKey string) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE scan_nodes SET host_key=$2 WHERE id=$1`, id, hostKey)
	return err
}

func (p *PostgresDB) DeleteScanNode(id int64) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM scan_nodes WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) GetScanNode(id int64) (*ScanNode, error) {
	n, err := scanPgNode(p.pool.QueryRow(p.ctx, `SELECT `+scanNodeCols+` FROM scan_nodes WHERE id = $1`, id))
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (p *PostgresDB) HealthyScanNodes() ([]ScanNode, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT `+scanNodeCols+` FROM scan_nodes WHERE enabled AND healthy ORDER BY last_check_at NULLS LAST, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanNode
	for rows.Next() {
		n, err := scanPgNode(rows)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ── Dashboard users ──────────────────────────────────────────────────────────

func scanPgUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var last *time.Time
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Disabled, &u.CreatedAt, &u.UpdatedAt, &last, &u.TokensValidAfter); err != nil {
		return nil, err
	}
	u.LastLoginAt = last
	return &u, nil
}

func (p *PostgresDB) ListUsers() ([]User, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT id, username, password_hash, role, disabled, created_at, updated_at, last_login_at, tokens_valid_after FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanPgUser(rows)
		if err != nil {
			continue
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (p *PostgresDB) GetUserByID(id int64) (*User, error) {
	row := p.pool.QueryRow(p.ctx, `SELECT id, username, password_hash, role, disabled, created_at, updated_at, last_login_at, tokens_valid_after FROM users WHERE id = $1`, id)
	return scanPgUser(row)
}

func (p *PostgresDB) GetUserByUsername(username string) (*User, error) {
	row := p.pool.QueryRow(p.ctx, `SELECT id, username, password_hash, role, disabled, created_at, updated_at, last_login_at, tokens_valid_after FROM users WHERE username = $1`, username)
	return scanPgUser(row)
}

func (p *PostgresDB) CreateUser(username, passwordHash, role string) (int64, error) {
	var id int64
	err := p.pool.QueryRow(p.ctx, `INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id`, username, passwordHash, role).Scan(&id)
	return id, err
}

func (p *PostgresDB) UpdateUserPassword(id int64, passwordHash string) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, id, passwordHash)
	return err
}

func (p *PostgresDB) UpdateUserRole(id int64, role string) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE users SET role = $2, updated_at = NOW() WHERE id = $1`, id, role)
	return err
}

func (p *PostgresDB) SetUserDisabled(id int64, disabled bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE users SET disabled = $2, updated_at = NOW() WHERE id = $1`, id, disabled)
	return err
}

func (p *PostgresDB) TouchUserLogin(id int64) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) DeleteUser(id int64) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM users WHERE id = $1`, id)
	return err
}

func (p *PostgresDB) CountUsers() (int, error) {
	var n int
	err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (p *PostgresDB) CountAdmins() (int, error) {
	var n int
	err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = FALSE`).Scan(&n)
	return n, err
}

func (p *PostgresDB) SetUserTokensValidAfter(id int64, unix int64) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE users SET tokens_valid_after = $2 WHERE id = $1`, id, unix)
	return err
}

// ── Audit log ────────────────────────────────────────────────────────────────

func (p *PostgresDB) InsertAuditEvent(e AuditEvent) error {
	_, err := p.pool.Exec(p.ctx, `INSERT INTO audit_events (actor, action, target, detail, ip) VALUES ($1, $2, $3, $4, $5)`,
		e.Actor, e.Action, e.Target, e.Detail, e.IP)
	return err
}

func (p *PostgresDB) ListAuditEvents(limit int, actor, action string) ([]AuditEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id, ts, actor, action, target, detail, ip FROM audit_events`
	var conds []string
	var args []any
	i := 1
	if actor != "" {
		conds = append(conds, fmt.Sprintf("actor = $%d", i))
		args = append(args, actor)
		i++
	}
	if action != "" {
		conds = append(conds, fmt.Sprintf("action = $%d", i))
		args = append(args, action)
		i++
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", i)
	args = append(args, limit)
	rows, err := p.pool.Query(p.ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			continue
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ── Bug-bounty program catalog ───────────────────────────────────────────────

// pgCatalogQ is the subset of *pgxpool.Pool / pgx.Tx the catalog writes use,
// so the same statements run standalone or inside a source-replace tx.
type pgCatalogQ interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults
}

func pgUpsertCatalogProgram(ctx context.Context, q pgCatalogQ, c CatalogProgram) (int64, error) {
	status := c.Status
	if status == "" {
		status = "active"
	}
	var id int64
	err := q.QueryRow(ctx, `
		INSERT INTO bbp_catalog_programs (source, company, handle, url, rewards, safe_harbor, offers_bounty, status, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NOW())
		ON CONFLICT (source, handle) DO UPDATE SET
			company = EXCLUDED.company, url = EXCLUDED.url, rewards = EXCLUDED.rewards,
			safe_harbor = EXCLUDED.safe_harbor, offers_bounty = EXCLUDED.offers_bounty,
			status = EXCLUDED.status, updated_at = NOW()
		RETURNING id
	`, c.Source, c.Company, c.Handle, c.URL, c.Rewards, c.SafeHarbor, c.OffersBounty, status).Scan(&id)
	return id, err
}

// pgReplaceCatalogDomains deletes and re-inserts a program's domains in one
// batch round trip.
func pgReplaceCatalogDomains(ctx context.Context, q pgCatalogQ, programID int64, domains []CatalogDomain) error {
	b := &pgx.Batch{}
	b.Queue(`DELETE FROM bbp_catalog_domains WHERE program_id = $1`, programID)
	for _, d := range domains {
		if d.Domain == "" {
			continue
		}
		b.Queue(`
			INSERT INTO bbp_catalog_domains (program_id, domain, in_scope) VALUES ($1,$2,$3)
			ON CONFLICT (program_id, domain) DO UPDATE SET in_scope = EXCLUDED.in_scope
		`, programID, d.Domain, d.InScope)
	}
	br := q.SendBatch(ctx, b)
	for i := 0; i < b.Len(); i++ {
		if _, err := br.Exec(); err != nil {
			br.Close()
			return err
		}
	}
	return br.Close()
}

func (p *PostgresDB) UpsertCatalogProgram(c CatalogProgram) (int64, error) {
	return pgUpsertCatalogProgram(p.ctx, p.pool, c)
}

// ReplaceCatalogDomains swaps a program's domain rows in one transaction, so
// a failure mid-way never leaves the program with a partial (or empty) scope.
func (p *PostgresDB) ReplaceCatalogDomains(programID int64, domains []CatalogDomain) error {
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(p.ctx)
	if err := pgReplaceCatalogDomains(p.ctx, tx, programID, domains); err != nil {
		return err
	}
	return tx.Commit(p.ctx)
}

func (p *PostgresDB) ClearCatalogSource(source string) error {
	_, err := p.pool.Exec(p.ctx, `DELETE FROM bbp_catalog_programs WHERE source = $1`, source)
	return err
}

// replaceCatalogSource atomically replaces every program (and, via ON DELETE
// CASCADE, every domain) of one source.
func (p *PostgresDB) replaceCatalogSource(source string, progs []CatalogSourceProgram) error {
	tx, err := p.pool.Begin(p.ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(p.ctx)
	if _, err := tx.Exec(p.ctx, `DELETE FROM bbp_catalog_programs WHERE source = $1`, source); err != nil {
		return err
	}
	for _, prog := range progs {
		c := prog.Program
		c.Source = source
		id, err := pgUpsertCatalogProgram(p.ctx, tx, c)
		if err != nil {
			return err
		}
		if err := pgReplaceCatalogDomains(p.ctx, tx, id, prog.Domains); err != nil {
			return err
		}
	}
	return tx.Commit(p.ctx)
}

func (p *PostgresDB) catalogSourceCount(source string) (int, error) {
	var n int
	err := p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM bbp_catalog_programs WHERE source = $1`, source).Scan(&n)
	return n, err
}

// catalogSyncAdvisoryKey is the first of the two pg_advisory_lock ids for
// catalog syncs; the second is the source.
const catalogSyncAdvisoryKey int32 = 0x41415201 // "AAR" + 0x01

// tryCatalogSyncLock takes a session-level advisory lock on a dedicated pool
// connection held until release. If the holder process dies, its session —
// and the lock — end with it.
func (p *PostgresDB) tryCatalogSyncLock(source string) (func(), bool, error) {
	conn, err := p.pool.Acquire(p.ctx)
	if err != nil {
		return nil, false, err
	}
	var ok bool
	if err := conn.QueryRow(p.ctx, `SELECT pg_try_advisory_lock($1, hashtext($2))`, catalogSyncAdvisoryKey, source).Scan(&ok); err != nil {
		conn.Release()
		return nil, false, err
	}
	if !ok {
		conn.Release()
		return nil, false, nil
	}
	release := func() {
		_, _ = conn.Exec(p.ctx, `SELECT pg_advisory_unlock($1, hashtext($2))`, catalogSyncAdvisoryKey, source)
		conn.Release()
	}
	return release, true, nil
}

func (p *PostgresDB) SearchCatalogByKeyword(q string, limit int) ([]CatalogProgram, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, source, company, handle, url, rewards, safe_harbor, offers_bounty, status, updated_at
		FROM bbp_catalog_programs
		WHERE company ILIKE '%'||$1||'%' ESCAPE '\' OR handle ILIKE '%'||$1||'%' ESCAPE '\'
		ORDER BY offers_bounty DESC, company LIMIT $2
	`, escapeLike(q), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CatalogProgram
	for rows.Next() {
		var c CatalogProgram
		if err := rows.Scan(&c.ID, &c.Source, &c.Company, &c.Handle, &c.URL, &c.Rewards, &c.SafeHarbor, &c.OffersBounty, &c.Status, &c.UpdatedAt); err != nil {
			continue
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SearchCatalogByDomain returns the RAW catalog rows whose key exactly equals
// the host, a parent of it, or a "*." wildcard of either (see
// catalogDomainCandidates). The package-level wrapper turns them into one
// verdict per program.
func (p *PostgresDB) SearchCatalogByDomain(q string, limit int) ([]CatalogDomainMatch, error) {
	cands := catalogDomainCandidates(strings.ToLower(strings.TrimSpace(q)))
	if len(cands) == 0 {
		return nil, nil
	}
	rows, err := p.pool.Query(p.ctx, `
		SELECT p.id, p.source, p.company, p.handle, p.url, p.rewards, p.safe_harbor, p.offers_bounty, p.status, p.updated_at,
		       d.domain, d.in_scope
		FROM bbp_catalog_domains d JOIN bbp_catalog_programs p ON d.program_id = p.id
		WHERE lower(d.domain) = ANY($1)
		ORDER BY d.in_scope DESC, p.company LIMIT $2
	`, cands, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CatalogDomainMatch
	for rows.Next() {
		var m CatalogDomainMatch
		if err := rows.Scan(&m.ID, &m.Source, &m.Company, &m.Handle, &m.URL, &m.Rewards, &m.SafeHarbor, &m.OffersBounty, &m.Status, &m.UpdatedAt, &m.MatchedDomain, &m.InScope); err != nil {
			continue
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (p *PostgresDB) CatalogProgramsBySource(source string) (map[string]CatalogProgram, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, source, company, handle, url, rewards, safe_harbor, offers_bounty, status, updated_at
		FROM bbp_catalog_programs WHERE source = $1
	`, source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]CatalogProgram{}
	for rows.Next() {
		var c CatalogProgram
		if err := rows.Scan(&c.ID, &c.Source, &c.Company, &c.Handle, &c.URL, &c.Rewards, &c.SafeHarbor, &c.OffersBounty, &c.Status, &c.UpdatedAt); err != nil {
			continue
		}
		out[c.Handle] = c
	}
	return out, rows.Err()
}

func (p *PostgresDB) CatalogCounts() (int, int, error) {
	var progs, doms int
	_ = p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM bbp_catalog_programs`).Scan(&progs)
	_ = p.pool.QueryRow(p.ctx, `SELECT COUNT(*) FROM bbp_catalog_domains`).Scan(&doms)
	return progs, doms, nil
}

// GetAllSettings returns every setting as a key→value map.
func (p *PostgresDB) GetAllSettings() (map[string]string, error) {
	rows, err := p.pool.Query(p.ctx, `SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		out[k] = v
	}
	return out, rows.Err()
}

// UpdateScanStats updates the counts for findings/files and errors.
func (p *PostgresDB) UpdateScanStats(scanID string, filesUploaded, errorCount int) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			files_uploaded = $1,
			error_count = GREATEST(error_count, $2),
			last_update = NOW(),
			updated_at = NOW()
		WHERE scan_id = $3
	`, filesUploaded, errorCount, scanID)
	return err
}

// IncrementScanResultCount adds n to a scan's result count (files_uploaded) in
// one statement, so modules finishing in parallel never overwrite each other.
func (p *PostgresDB) IncrementScanResultCount(scanID string, n int) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			files_uploaded = COALESCE(files_uploaded, 0) + $1,
			last_update = NOW(),
			updated_at = NOW()
		WHERE scan_id = $2
	`, n, scanID)
	return err
}

// IncrementScanErrorCount adds n to a scan's error_count in one statement, so
// parallel phases recording warnings never overwrite each other.
func (p *PostgresDB) IncrementScanErrorCount(scanID string, n int) error {
	_, err := p.pool.Exec(p.ctx, `
		UPDATE scans SET
			error_count = COALESCE(error_count, 0) + $1,
			last_update = NOW(),
			updated_at = NOW()
		WHERE scan_id = $2
	`, n, scanID)
	return err
}

// Close closes the database connection pool
func (p *PostgresDB) Close() {
	if p.pool != nil {
		p.pool.Close()
	}
}

// ── JS file monitor ──────────────────────────────────────────────────────────

// ListJSMonitorTargets returns all JS-monitor domains with their file counts.
func (p *PostgresDB) ListJSMonitorTargets() ([]JSMonitorTarget, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT t.id, t.domain, t.interval_seconds, t.threads, t.is_running, t.last_run_at, t.created_at, t.updated_at,
		       (SELECT count(*) FROM js_monitor_files f WHERE f.target_id = t.id)
		FROM js_monitor_targets t ORDER BY t.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list js monitor targets: %w", err)
	}
	defer rows.Close()
	var out []JSMonitorTarget
	for rows.Next() {
		var t JSMonitorTarget
		if err := rows.Scan(&t.ID, &t.Domain, &t.IntervalSeconds, &t.Threads, &t.IsRunning, &t.LastRunAt, &t.CreatedAt, &t.UpdatedAt, &t.FileCount); err != nil {
			return nil, fmt.Errorf("scan js monitor target: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddJSMonitorTarget enrolls a root domain (upsert on domain).
func (p *PostgresDB) AddJSMonitorTarget(domain string, intervalSeconds, threads int) (int, error) {
	if intervalSeconds <= 0 {
		intervalSeconds = 21600
	}
	if threads <= 0 {
		threads = 30
	}
	var id int
	err := p.pool.QueryRow(p.ctx, `
		INSERT INTO js_monitor_targets (domain, interval_seconds, threads, is_running)
		VALUES ($1, $2, $3, TRUE)
		ON CONFLICT (domain) DO UPDATE SET interval_seconds = EXCLUDED.interval_seconds, threads = EXCLUDED.threads, is_running = TRUE, updated_at = NOW()
		RETURNING id`, domain, intervalSeconds, threads).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("add js monitor target: %w", err)
	}
	return id, nil
}

// DeleteJSMonitorTarget removes a domain and its file inventory (cascade).
func (p *PostgresDB) DeleteJSMonitorTarget(id int) error {
	err := oneTarget(p.pool.Exec(p.ctx, `DELETE FROM js_monitor_targets WHERE id = $1`, id))
	if err != nil {
		return fmt.Errorf("delete js monitor target: %w", err)
	}
	return nil
}

// SetJSMonitorRunning toggles a domain's daemon participation.
func (p *PostgresDB) SetJSMonitorRunning(id int, running bool) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE js_monitor_targets SET is_running = $2, updated_at = NOW() WHERE id = $1`, id, running)
	if err != nil {
		return fmt.Errorf("set js monitor running: %w", err)
	}
	return nil
}

// TouchJSMonitorRun stamps last_run_at for a domain.
func (p *PostgresDB) TouchJSMonitorRun(id int) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE js_monitor_targets SET last_run_at = NOW(), updated_at = NOW() WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("touch js monitor run: %w", err)
	}
	return nil
}

// ListJSMonitorFiles returns the file inventory for one target.
func (p *PostgresDB) ListJSMonitorFiles(targetID int) ([]JSMonitorFile, error) {
	rows, err := p.pool.Query(p.ctx, `
		SELECT id, target_id, domain, url, sha256, endpoints, secrets, content_length, last_status, first_seen, last_seen
		FROM js_monitor_files WHERE target_id = $1 ORDER BY url`, targetID)
	if err != nil {
		return nil, fmt.Errorf("list js monitor files: %w", err)
	}
	defer rows.Close()
	var out []JSMonitorFile
	for rows.Next() {
		var f JSMonitorFile
		if err := rows.Scan(&f.ID, &f.TargetID, &f.Domain, &f.URL, &f.SHA256, &f.Endpoints, &f.Secrets, &f.ContentLength, &f.LastStatus, &f.FirstSeen, &f.LastSeen); err != nil {
			return nil, fmt.Errorf("scan js monitor file: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetJSMonitorFileByURL loads one inventory row (nil if absent).
func (p *PostgresDB) GetJSMonitorFileByURL(rawURL string) (*JSMonitorFile, error) {
	var f JSMonitorFile
	err := p.pool.QueryRow(p.ctx, `
		SELECT id, target_id, domain, url, sha256, endpoints, secrets, content_length, last_status, first_seen, last_seen
		FROM js_monitor_files WHERE url = $1`, rawURL).Scan(
		&f.ID, &f.TargetID, &f.Domain, &f.URL, &f.SHA256, &f.Endpoints, &f.Secrets, &f.ContentLength, &f.LastStatus, &f.FirstSeen, &f.LastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get js monitor file: %w", err)
	}
	return &f, nil
}

// UpsertJSMonitorFile inserts or updates one inventory row keyed by URL.
func (p *PostgresDB) UpsertJSMonitorFile(f JSMonitorFile) error {
	_, err := p.pool.Exec(p.ctx, `
		INSERT INTO js_monitor_files (target_id, domain, url, sha256, endpoints, secrets, content_length, last_status, first_seen, last_seen)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
		ON CONFLICT (url) DO UPDATE SET
			sha256 = EXCLUDED.sha256, endpoints = EXCLUDED.endpoints, secrets = EXCLUDED.secrets,
			content_length = EXCLUDED.content_length, last_status = EXCLUDED.last_status, last_seen = NOW()`,
		f.TargetID, f.Domain, f.URL, f.SHA256, f.Endpoints, f.Secrets, f.ContentLength, f.LastStatus)
	if err != nil {
		return fmt.Errorf("upsert js monitor file: %w", err)
	}
	return nil
}

// MarkJSMonitorFileSeen touches last_seen for an unchanged file.
func (p *PostgresDB) MarkJSMonitorFileSeen(id int64, status int) error {
	_, err := p.pool.Exec(p.ctx, `UPDATE js_monitor_files SET last_seen = NOW(), last_status = $2 WHERE id = $1`, id, status)
	if err != nil {
		return fmt.Errorf("mark js monitor file seen: %w", err)
	}
	return nil
}

// CountRunningScansForTarget reports how many scans are currently in a
// non-terminal state for a target (e.g. "global-subdomains") — used by the
// template watcher to avoid launching a second global scan on a busy box.
func (p *PostgresDB) CountRunningScansForTarget(target string) (int, error) {
	var n int
	err := p.pool.QueryRow(p.ctx,
		`SELECT count(*) FROM scans WHERE target = $1 AND status = 'running'`, target).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count running scans: %w", err)
	}
	return n, nil
}
