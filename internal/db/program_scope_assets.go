package db

// Normalized, cross-account bug-bounty asset inventory. This store is additive:
// the web catalog and the autopilot/watch snapshots remain independent sources
// of truth. The table is lazily created here, like the triage/autopilot stores,
// using portable SQL for SQLite and PostgreSQL.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	scopemod "github.com/h0tak88r/AutoAR/internal/scanner/scope"
	"github.com/jackc/pgx/v5"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
)

const (
	ProgramAssetWeb           = "web"
	ProgramAssetIOS           = "ios"
	ProgramAssetAndroid       = "android"
	ProgramAssetDesktop       = "desktop"
	ProgramAssetAPI           = "api"
	ProgramAssetSourceCode    = "source_code"
	ProgramAssetSmartContract = "smart_contract"
	ProgramAssetHardware      = "hardware"
	ProgramAssetAIModel       = "ai_model"
	ProgramAssetIPRange       = "ip_range"
	ProgramAssetOther         = "other"
)

var programAssetClasses = []string{
	ProgramAssetWeb, ProgramAssetIOS, ProgramAssetAndroid, ProgramAssetDesktop,
	ProgramAssetAPI, ProgramAssetSourceCode, ProgramAssetSmartContract,
	ProgramAssetHardware, ProgramAssetAIModel, ProgramAssetIPRange, ProgramAssetOther,
}

// NormalizeProgramAssetType maps platform-specific raw scope categories to the
// stable inventory enum. Unknown and empty categories are retained as other.
func NormalizeProgramAssetType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "apple_store_app_id", "other_ipa", "testflight", "mobile-application-ios", "ios":
		return ProgramAssetIOS
	case "google_play_app_id", "other_apk", "mobile-application-android", "android":
		return ProgramAssetAndroid
	case "downloadable_executables", "windows_app_store_app_id", "desktop", "executable":
		return ProgramAssetDesktop
	case "url", "wildcard", "web-application", "web_application", "web", "website", "domain":
		return ProgramAssetWeb
	case "api":
		return ProgramAssetAPI
	case "source_code", "sourcecode", "source-code":
		return ProgramAssetSourceCode
	case "cidr", "ip_address", "iprange", "ip-address", "ip_range", "ip":
		return ProgramAssetIPRange
	case "hardware":
		return ProgramAssetHardware
	case "smart_contract", "smart-contract":
		return ProgramAssetSmartContract
	case "ai_model", "aimodel", "ai-model":
		return ProgramAssetAIModel
	default:
		return ProgramAssetOther
	}
}

func IsProgramAssetClass(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, class := range programAssetClasses {
		if s == class {
			return true
		}
	}
	return false
}

// ProgramScopeAsset is one logical platform+handle+asset row. SeenAt is used
// only by non-authoritative backfills; live syncs stamp all observations now.
type ProgramScopeAsset struct {
	ID          int64    `json:"id"`
	Platform    string   `json:"platform"`
	Handle      string   `json:"handle"`
	ProgramName string   `json:"program_name"`
	ProgramURL  string   `json:"url"`
	Asset       string   `json:"asset"`
	AssetType   string   `json:"asset_type"`
	TypeClass   string   `json:"type_class"`
	InScope     bool     `json:"in_scope"`
	Present     bool     `json:"present"`
	Accounts    []string `json:"accounts"`
	FirstSeenAt int64    `json:"first_seen_at"`
	LastSeenAt  int64    `json:"last_seen_at"`
	UpdatedAt   int64    `json:"updated_at"`
	SeenAt      int64    `json:"-"`
}

type ProgramScopeAssetFilter struct {
	Platform string
	Scope    string // all | in | out
	Type     string
	Query    string
	Account  string
	Present  string // current | removed | all
	Limit    int
	Offset   int
}

type ProgramScopeAssetFacet struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

type ProgramScopeAssetFacets struct {
	Platforms []ProgramScopeAssetFacet `json:"platforms"`
	Types     []ProgramScopeAssetFacet `json:"types"`
	Scopes    []ProgramScopeAssetFacet `json:"scopes"`
	Accounts  []ProgramScopeAssetFacet `json:"accounts"`
}

type ProgramScopeAssetPage struct {
	Assets []ProgramScopeAsset     `json:"assets"`
	Total  int                     `json:"total"`
	Limit  int                     `json:"limit"`
	Offset int                     `json:"offset"`
	Facets ProgramScopeAssetFacets `json:"facets"`
}

const programScopeAssetCols = `id, platform, handle, program_name, program_url, asset, asset_type,
	type_class, in_scope, present, accounts, first_seen_at, last_seen_at, updated_at`

var (
	programAssetsMu      sync.Mutex
	programAssetsReadyOn DB
)

func programScopeAssetsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	idCol := "id INTEGER PRIMARY KEY AUTOINCREMENT"
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c, idCol = pgTriage{p: d}, "id BIGSERIAL PRIMARY KEY"
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, fmt.Errorf("program scope assets: unsupported backend %T", dbInstance)
	}
	programAssetsMu.Lock()
	defer programAssetsMu.Unlock()
	if programAssetsReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS program_scope_assets (
			` + idCol + `,
			platform TEXT NOT NULL,
			handle TEXT NOT NULL,
			program_name TEXT NOT NULL DEFAULT '',
			program_url TEXT NOT NULL DEFAULT '',
			asset TEXT NOT NULL,
			asset_key TEXT NOT NULL,
			asset_type TEXT NOT NULL DEFAULT '',
			type_class TEXT NOT NULL DEFAULT 'other',
			in_scope INTEGER NOT NULL DEFAULT 1,
			present INTEGER NOT NULL DEFAULT 1,
			accounts TEXT NOT NULL DEFAULT '[]',
			first_seen_at BIGINT NOT NULL DEFAULT 0,
			last_seen_at BIGINT NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL DEFAULT 0,
			UNIQUE(platform, handle, asset_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_program_scope_assets_updated ON program_scope_assets(updated_at, id)`,
		`CREATE INDEX IF NOT EXISTS idx_program_scope_assets_filter ON program_scope_assets(platform, type_class, in_scope, present)`,
		`CREATE INDEX IF NOT EXISTS idx_program_scope_assets_key ON program_scope_assets(asset_key)`,
	} {
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("program scope assets schema: %w", err)
		}
	}
	programAssetsReadyOn = dbInstance
	return c, nil
}

func programAssetKey(asset string) string {
	return strings.ToLower(strings.TrimSpace(asset))
}

// ProgramScopeAssetKey returns the stable identity key without changing the
// raw Asset/AssetType display fields. Web targets use the exact same
// normalization as scanner/scope.CatalogEntries, so a live URL/path and its
// backfilled catalog host share one row. Every non-web class keeps its raw
// (trimmed, lowercased) identity: source repositories, mobile packages and
// other asset types must never be reinterpreted as URLs. An excluded page keeps
// its path ("www.acme.com/contact"): it excludes that page, not the site around it.
func ProgramScopeAssetKey(a ProgramScopeAsset) string {
	raw := programAssetKey(a.Asset)
	if NormalizeProgramAssetType(a.AssetType) != ProgramAssetWeb || midLabelWildcard(a.Asset) {
		return raw
	}
	entries := scopemod.CatalogEntries(bbscope.ProgramData{InScope: []bbscope.ScopeElement{{
		Target: a.Asset, Category: a.AssetType,
	}}})
	if len(entries) != 1 {
		// CatalogEntries deliberately rejects IPs, public suffixes and some
		// SaaS paths. Inventory still retains those raw assets; it just cannot
		// safely equate them with a host-form catalog entry.
		return raw
	}
	if !a.InScope {
		return entries[0].Domain + scopeAssetPath(a.Asset)
	}
	return entries[0].Domain
}

// scopeAssetPath is the page a scope address names, "" for a whole host.
func scopeAssetPath(asset string) string {
	s := strings.ToLower(strings.TrimSpace(asset))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	i := strings.IndexAny(s, "/?#")
	if i < 0 {
		return ""
	}
	path := strings.TrimRight(s[i:], "/*")
	if path != "" && path[0] != '/' {
		path = "/" + path
	}
	return path
}

func programAssetIdentity(a ProgramScopeAsset) string {
	return a.Platform + "\x00" + a.Handle + "\x00" + ProgramScopeAssetKey(a)
}

func normalizeAccountLabels(labels []string) []string {
	byKey := map[string]string{}
	for _, label := range labels {
		label = strings.TrimSpace(label)
		if label == "" {
			continue
		}
		key := strings.ToLower(label)
		if _, ok := byKey[key]; !ok {
			byKey[key] = label
		}
	}
	out := make([]string, 0, len(byKey))
	for _, label := range byKey {
		out = append(out, label)
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i]), strings.ToLower(out[j])
		if li == lj {
			return out[i] < out[j]
		}
		return li < lj
	})
	return out
}

func mergeAccountLabels(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return normalizeAccountLabels(out)
}

func marshalAccountLabels(labels []string) string {
	labels = normalizeAccountLabels(labels)
	if len(labels) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(labels)
	return string(b)
}

// normalizeProgramScopeAssets validates and merges observations. An explicit
// out-of-scope observation wins over an in-scope one for the same logical key.
func normalizeProgramScopeAssets(input []ProgramScopeAsset, now int64, authoritative bool) []ProgramScopeAsset {
	byKey := map[string]ProgramScopeAsset{}
	var order []string
	for _, in := range input {
		in.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
		in.Handle = strings.ToLower(strings.TrimSpace(in.Handle))
		in.ProgramName = strings.TrimSpace(in.ProgramName)
		in.ProgramURL = strings.TrimSpace(in.ProgramURL)
		in.Asset = strings.TrimSpace(in.Asset)
		in.AssetType = strings.TrimSpace(in.AssetType)
		in.TypeClass = NormalizeProgramAssetType(in.AssetType)
		in.Accounts = normalizeAccountLabels(in.Accounts)
		if in.Platform == "" || in.Handle == "" || in.Asset == "" {
			continue
		}
		if in.ProgramName == "" {
			in.ProgramName = in.Handle
		}
		seen := in.SeenAt
		if authoritative || seen <= 0 {
			seen = now
		}
		in.FirstSeenAt, in.LastSeenAt, in.UpdatedAt = seen, seen, seen
		in.Present = true
		key := programAssetIdentity(in)
		cur, ok := byKey[key]
		if !ok {
			byKey[key] = in
			order = append(order, key)
			continue
		}
		if cur.InScope && !in.InScope {
			cur.Asset = in.Asset // the exclusion's own words: an excluded host is not the page of it that was in scope
		}
		cur.InScope = cur.InScope && in.InScope
		cur.Accounts = mergeAccountLabels(cur.Accounts, in.Accounts)
		if cur.ProgramURL == "" {
			cur.ProgramURL = in.ProgramURL
		}
		if cur.ProgramName == "" || cur.ProgramName == cur.Handle {
			if in.ProgramName != "" {
				cur.ProgramName = in.ProgramName
			}
		}
		if cur.AssetType == "" || (!in.InScope && in.AssetType != "") {
			cur.AssetType = in.AssetType
			cur.TypeClass = NormalizeProgramAssetType(in.AssetType)
		}
		if in.FirstSeenAt < cur.FirstSeenAt {
			cur.FirstSeenAt = in.FirstSeenAt
		}
		if in.LastSeenAt > cur.LastSeenAt {
			cur.LastSeenAt = in.LastSeenAt
			cur.UpdatedAt = in.UpdatedAt
		}
		byKey[key] = cur
	}
	out := make([]ProgramScopeAsset, 0, len(order))
	for _, key := range order {
		out = append(out, byKey[key])
	}
	sort.Slice(out, func(i, j int) bool { return programAssetIdentity(out[i]) < programAssetIdentity(out[j]) })
	return out
}

// Transaction adapters keep the upsert and all removal marks atomic.
type pgProgramAssetsTx struct {
	p  *PostgresDB
	tx pgx.Tx
}

func (c pgProgramAssetsTx) exec(q string, args ...any) error {
	_, err := c.tx.Exec(c.p.ctx, rebind(q), args...)
	return err
}

func (c pgProgramAssetsTx) query(q string, scan func(rowScanner) error, args ...any) error {
	rows, err := c.tx.Query(c.p.ctx, rebind(q), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

type sqliteProgramAssetsTx struct{ tx *sql.Tx }

func (c sqliteProgramAssetsTx) exec(q string, args ...any) error {
	_, err := c.tx.Exec(q, args...)
	return err
}

func (c sqliteProgramAssetsTx) query(q string, scan func(rowScanner) error, args ...any) error {
	rows, err := c.tx.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// programAssetsWriteKey is the pg_advisory_xact_lock id for inventory writes.
const programAssetsWriteKey int64 = 0x4175746f415202 // "AutoAR" + 0x02

// withProgramAssetsTx runs fn in a transaction that waits for any other writer
// of the inventory first: fn reads rows and then writes what changed, and two
// reads of one program must not mix. (A SQLite transaction that reads before it
// writes also fails when another connection wrote in between.)
func withProgramAssetsTx(fn func(triageConn) error) error {
	if _, err := programScopeAssetsDB(); err != nil {
		return err
	}
	switch d := dbInstance.(type) {
	case *PostgresDB:
		tx, err := d.pool.Begin(d.ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(d.ctx)
		if _, err := tx.Exec(d.ctx, `SELECT pg_advisory_xact_lock($1)`, programAssetsWriteKey); err != nil {
			return err
		}
		if err := fn(pgProgramAssetsTx{p: d, tx: tx}); err != nil {
			return err
		}
		return tx.Commit(d.ctx)
	case *SQLiteDB:
		tx, err := d.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DELETE FROM program_scope_assets WHERE 0`); err != nil { // takes the write lock
			return err
		}
		if err := fn(sqliteProgramAssetsTx{tx: tx}); err != nil {
			return err
		}
		return tx.Commit()
	default:
		return fmt.Errorf("program scope assets: unsupported backend %T", dbInstance)
	}
}

const upsertProgramScopeAssetSQL = `INSERT INTO program_scope_assets (
	platform, handle, program_name, program_url, asset, asset_key, asset_type, type_class,
	in_scope, present, accounts, first_seen_at, last_seen_at, updated_at)
	VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT (platform, handle, asset_key) DO UPDATE SET
	program_name = CASE WHEN program_scope_assets.program_name = '' OR
		lower(program_scope_assets.program_name) = lower(program_scope_assets.handle)
		THEN excluded.program_name ELSE program_scope_assets.program_name END,
	program_url = excluded.program_url,
	asset = excluded.asset,
	asset_type = excluded.asset_type,
	type_class = excluded.type_class,
	in_scope = excluded.in_scope,
	present = 1,
	accounts = excluded.accounts,
	last_seen_at = excluded.last_seen_at,
	updated_at = CASE WHEN
		(program_scope_assets.program_name <> excluded.program_name AND
			(program_scope_assets.program_name = '' OR
				lower(program_scope_assets.program_name) = lower(program_scope_assets.handle))) OR
		program_scope_assets.program_url <> excluded.program_url OR
		program_scope_assets.asset <> excluded.asset OR
		program_scope_assets.asset_type <> excluded.asset_type OR
		program_scope_assets.type_class <> excluded.type_class OR
		program_scope_assets.in_scope <> excluded.in_scope OR
		program_scope_assets.present <> 1 OR
		program_scope_assets.accounts <> excluded.accounts
		THEN excluded.updated_at ELSE program_scope_assets.updated_at END`

const backfillProgramScopeAssetSQL = `INSERT INTO program_scope_assets (
	platform, handle, program_name, program_url, asset, asset_key, asset_type, type_class,
	in_scope, present, accounts, first_seen_at, last_seen_at, updated_at)
	VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT (platform, handle, asset_key) DO UPDATE SET
	program_name = CASE WHEN program_scope_assets.program_name = '' OR program_scope_assets.program_name = program_scope_assets.handle
		THEN excluded.program_name ELSE program_scope_assets.program_name END,
	program_url = CASE WHEN program_scope_assets.program_url = '' THEN excluded.program_url ELSE program_scope_assets.program_url END,
	asset_type = CASE WHEN program_scope_assets.asset_type = '' THEN excluded.asset_type ELSE program_scope_assets.asset_type END,
	type_class = CASE WHEN program_scope_assets.type_class = '' THEN excluded.type_class ELSE program_scope_assets.type_class END,
	accounts = excluded.accounts,
	last_seen_at = CASE WHEN excluded.last_seen_at > program_scope_assets.last_seen_at
		THEN excluded.last_seen_at ELSE program_scope_assets.last_seen_at END`

// ReplaceProgramScopeFor applies one program's complete scope, in and out. Only
// what changed is written: new and changed rows, and rows that are not in assets
// become present=false (no history is deleted). One statement then stamps the
// program's rows as seen now, which is also the date of its last complete read.
// Assets that name no account keep the labels the program has.
func ReplaceProgramScopeFor(platform, handle string, assets []ProgramScopeAsset) error {
	platform, handle = strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle))
	if platform == "" || handle == "" {
		return errors.New("program scope assets: platform and handle are required")
	}
	next := slices.Clone(assets)
	for i := range next {
		next[i].Platform, next[i].Handle = platform, handle
	}
	return withProgramAssetsTx(func(tx triageConn) error {
		return replaceProgramScope(tx, platform, handle, next, time.Now().UTC().Unix())
	})
}

func replaceProgramScope(tx triageConn, platform, handle string, assets []ProgramScopeAsset, now int64) error {
	present := map[string]ProgramScopeAsset{}
	var labels []string
	if err := tx.query(`SELECT `+programScopeAssetCols+`, asset_key FROM program_scope_assets
			WHERE platform = ? AND handle = ? AND present = 1`, func(r rowScanner) error {
		var key string
		a, err := scanProgramScopeAssetWith(r, &key)
		if err == nil {
			present[key] = a
			labels = mergeAccountLabels(labels, a.Accounts)
		}
		return err
	}, platform, handle); err != nil {
		return err
	}
	if len(present) == 0 && len(assets) > 0 {
		visibility, err := programVisibility(tx)
		if err != nil {
			return err
		}
		for key, l := range visibility {
			if strings.EqualFold(key, platform+"|"+handle) {
				labels = l
			}
		}
	}
	for _, a := range normalizeProgramScopeAssets(assets, now, true) {
		key := ProgramScopeAssetKey(a)
		if len(a.Accounts) == 0 {
			a.Accounts = labels
		}
		old, ok := present[key]
		delete(present, key)
		if ok && sameProgramScopeRow(old, a) {
			continue
		}
		if err := tx.exec(upsertProgramScopeAssetSQL, programScopeAssetArgs(a, key)...); err != nil {
			return err
		}
	}
	for _, gone := range present {
		if err := tx.exec(`UPDATE program_scope_assets SET present = 0, updated_at = ? WHERE id = ?`, now, gone.ID); err != nil {
			return err
		}
	}
	return tx.exec(`UPDATE program_scope_assets SET last_seen_at = ? WHERE platform = ? AND handle = ? AND present = 1`, now, platform, handle)
}

// sameProgramScopeRow reports whether writing next over a present row would
// change nothing but its last-seen time (a stored real program name is kept).
func sameProgramScopeRow(old, next ProgramScopeAsset) bool {
	named := old.ProgramName != "" && !strings.EqualFold(old.ProgramName, old.Handle)
	return (named || old.ProgramName == next.ProgramName) && old.ProgramURL == next.ProgramURL &&
		old.Asset == next.Asset && old.AssetType == next.AssetType && old.TypeClass == next.TypeClass &&
		old.InScope == next.InScope && slices.Equal(old.Accounts, normalizeAccountLabels(next.Accounts))
}

func programScopeAssetArgs(a ProgramScopeAsset, key string) []any {
	return []any{a.Platform, a.Handle, a.ProgramName, a.ProgramURL, a.Asset, key, a.AssetType, a.TypeClass,
		boolInt(a.InScope), 1, marshalAccountLabels(a.Accounts), a.FirstSeenAt, a.LastSeenAt, a.UpdatedAt}
}

// ProgramAccountsKey is the setting that says which accounts see each program, as
// JSON: "<source>|<handle>" -> ["label", ...]. A finding shows from it which
// account to submit from.
const ProgramAccountsKey = "bbp_program_accounts"

func programVisibility(c triageConn) (map[string][]string, error) {
	out := map[string][]string{}
	err := c.query(`SELECT value FROM settings WHERE key = ?`, func(r rowScanner) error {
		var raw string
		if err := r.Scan(&raw); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(raw), &out)
		return nil
	}, ProgramAccountsKey)
	return out, err
}

// UpdateProgramAccounts changes which accounts see the programs of a source
// (handle -> labels), in the setting and on the inventory's rows, in one step:
// the API process and the catalog sync's child write both. A program left
// without labels leaves the setting; its rows keep theirs.
func UpdateProgramAccounts(source string, edit func(map[string][]string)) error {
	source = strings.TrimSpace(source)
	return withProgramAssetsTx(func(tx triageConn) error {
		all, err := programVisibility(tx)
		if err != nil {
			return err
		}
		before, _ := json.Marshal(all)
		mine := map[string][]string{}
		for key, labels := range all {
			if handle, ok := strings.CutPrefix(key, source+"|"); ok {
				mine[handle] = labels
				delete(all, key)
			}
		}
		edit(mine)
		want := map[string]string{}
		for handle, labels := range mine {
			if labels = normalizeAccountLabels(labels); len(labels) > 0 {
				all[source+"|"+handle] = labels
				want[strings.ToLower(handle)] = marshalAccountLabels(labels)
			}
		}
		if after, _ := json.Marshal(all); string(after) != string(before) {
			if err := tx.exec(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, ProgramAccountsKey, string(after)); err != nil {
				return err
			}
		}
		wrong := map[string]bool{}
		if err := tx.query(`SELECT DISTINCT handle, accounts FROM program_scope_assets WHERE platform = ? AND present = 1`, func(r rowScanner) error {
			var handle, have string
			err := r.Scan(&handle, &have)
			if w, ok := want[handle]; ok && w != have {
				wrong[handle] = true
			}
			return err
		}, strings.ToLower(source)); err != nil {
			return err
		}
		for handle := range wrong {
			if err := tx.exec(`UPDATE program_scope_assets SET accounts = ? WHERE platform = ? AND handle = ? AND present = 1`,
				want[handle], strings.ToLower(source), handle); err != nil {
				return err
			}
		}
		return nil
	})
}

// ProgramScopeRead is what the inventory holds of one program: how many assets,
// and when they were last read (0 = no date).
type ProgramScopeRead struct {
	Assets int
	ReadAt int64
}

// ProgramScopeReads returns a platform's programs, by lower-case handle, that
// have current assets.
func ProgramScopeReads(platform string) (map[string]ProgramScopeRead, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	out := map[string]ProgramScopeRead{}
	err = c.query(`SELECT handle, COUNT(*), MIN(last_seen_at) FROM program_scope_assets
		WHERE platform = ? AND present = 1 GROUP BY handle`, func(r rowScanner) error {
		var handle string
		var p ProgramScopeRead
		if err := r.Scan(&handle, &p.Assets, &p.ReadAt); err != nil {
			return err
		}
		out[handle] = p
		return nil
	}, strings.ToLower(strings.TrimSpace(platform)))
	return out, err
}

// MergeProgramScopeInventory adds non-authoritative observations without
// changing an existing row's scope or present state and without marking missing
// rows removed. It is used by the idempotent source-table backfill.
func MergeProgramScopeInventory(input []ProgramScopeAsset) error {
	assets := normalizeProgramScopeAssets(input, time.Now().UTC().Unix(), false)
	return withProgramAssetsTx(func(tx triageConn) error {
		existingAccounts := map[string][]string{}
		if err := tx.query(`SELECT platform, handle, asset_key, accounts FROM program_scope_assets`, func(r rowScanner) error {
			var p, h, key, raw string
			if err := r.Scan(&p, &h, &key, &raw); err != nil {
				return err
			}
			var labels []string
			_ = json.Unmarshal([]byte(raw), &labels)
			existingAccounts[p+"\x00"+h+"\x00"+key] = labels
			return nil
		}); err != nil {
			return err
		}
		for _, a := range assets {
			a.Accounts = mergeAccountLabels(existingAccounts[programAssetIdentity(a)], a.Accounts)
			if err := tx.exec(backfillProgramScopeAssetSQL, programScopeAssetArgs(a, ProgramScopeAssetKey(a))...); err != nil {
				return err
			}
		}
		return nil
	})
}

func scanProgramScopeAsset(r rowScanner) (ProgramScopeAsset, error) {
	return scanProgramScopeAssetWith(r)
}

// scanProgramScopeAssetWith scans programScopeAssetCols followed by extra
// columns into extra.
func scanProgramScopeAssetWith(r rowScanner, extra ...any) (ProgramScopeAsset, error) {
	var a ProgramScopeAsset
	var inScope, present any
	var accounts string
	dest := append([]any{&a.ID, &a.Platform, &a.Handle, &a.ProgramName, &a.ProgramURL, &a.Asset, &a.AssetType,
		&a.TypeClass, &inScope, &present, &accounts, &a.FirstSeenAt, &a.LastSeenAt, &a.UpdatedAt}, extra...)
	err := r.Scan(dest...)
	a.InScope, a.Present = truthy(inScope), truthy(present)
	_ = json.Unmarshal([]byte(accounts), &a.Accounts)
	a.Accounts = normalizeAccountLabels(a.Accounts)
	if a.Accounts == nil {
		a.Accounts = []string{}
	}
	return a, err
}

func programScopeAssetWhere(f ProgramScopeAssetFilter) (string, []any) {
	where := []string{"1=1"}
	var args []any
	if p := strings.ToLower(strings.TrimSpace(f.Platform)); p != "" {
		where = append(where, "platform = ?")
		args = append(args, p)
	}
	switch f.Scope {
	case "in":
		where = append(where, "in_scope = 1")
	case "out":
		where = append(where, "in_scope = 0")
	}
	if typ := strings.ToLower(strings.TrimSpace(f.Type)); typ != "" {
		where = append(where, "type_class = ?")
		args = append(args, typ)
	}
	switch f.Present {
	case "", "current":
		where = append(where, "present = 1")
	case "removed":
		where = append(where, "present = 0")
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		like := "%" + escapeLike(q) + "%"
		where = append(where, `(lower(asset) LIKE ? ESCAPE '\' OR lower(program_name) LIKE ? ESCAPE '\' OR
			lower(handle) LIKE ? ESCAPE '\' OR lower(accounts) LIKE ? ESCAPE '\')`)
		args = append(args, like, like, like, like)
	}
	if account := strings.TrimSpace(f.Account); account != "" {
		// The quoted JSON string token matches a complete account label, not a
		// substring of another label, and uses the same JSON escaping as writes.
		b, _ := json.Marshal([]string{strings.ToLower(account)})
		token := strings.TrimSuffix(strings.TrimPrefix(string(b), "["), "]")
		where = append(where, `lower(accounts) LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(token)+"%")
	}
	return strings.Join(where, " AND "), args
}

func sortProgramAssetFacets(facets []ProgramScopeAssetFacet) {
	sort.Slice(facets, func(i, j int) bool {
		if facets[i].Count != facets[j].Count {
			return facets[i].Count > facets[j].Count
		}
		return facets[i].Value < facets[j].Value
	})
}

func programScopeAssetFacets(c triageConn, f ProgramScopeAssetFilter) (ProgramScopeAssetFacets, error) {
	where, args := programScopeAssetWhere(f)
	accountFilter := f
	accountFilter.Account = ""
	accountWhere, accountArgs := programScopeAssetWhere(accountFilter)
	platformFilter := f
	platformFilter.Platform = ""
	platformWhere, platformArgs := programScopeAssetWhere(platformFilter)
	out := ProgramScopeAssetFacets{
		Platforms: []ProgramScopeAssetFacet{}, Types: []ProgramScopeAssetFacet{},
		Scopes: []ProgramScopeAssetFacet{}, Accounts: []ProgramScopeAssetFacet{},
	}
	queries := []struct {
		q    string
		args []any
		dest *[]ProgramScopeAssetFacet
	}{
		{`SELECT platform, COUNT(*) FROM program_scope_assets WHERE ` + platformWhere + ` GROUP BY platform`, platformArgs, &out.Platforms},
		{`SELECT type_class, COUNT(*) FROM program_scope_assets WHERE ` + where + ` GROUP BY type_class`, args, &out.Types},
		{`SELECT CASE WHEN in_scope = 1 THEN 'in' ELSE 'out' END, COUNT(*) FROM program_scope_assets WHERE ` + where + ` GROUP BY in_scope`, args, &out.Scopes},
	}
	for _, item := range queries {
		if err := c.query(item.q, func(r rowScanner) error {
			var f ProgramScopeAssetFacet
			if err := r.Scan(&f.Value, &f.Count); err != nil {
				return err
			}
			*item.dest = append(*item.dest, f)
			return nil
		}, item.args...); err != nil {
			return out, err
		}
		sortProgramAssetFacets(*item.dest)
	}
	accounts := map[string]ProgramScopeAssetFacet{}
	// Keep every account switch visible while the page and all other facets
	// continue to honor the selected account.
	if err := c.query(`SELECT accounts FROM program_scope_assets WHERE `+accountWhere, func(r rowScanner) error {
		var raw string
		if err := r.Scan(&raw); err != nil {
			return err
		}
		var labels []string
		_ = json.Unmarshal([]byte(raw), &labels)
		for _, label := range normalizeAccountLabels(labels) {
			key := strings.ToLower(label)
			f := accounts[key]
			if f.Value == "" {
				f.Value = label
			}
			f.Count++
			accounts[key] = f
		}
		return nil
	}, accountArgs...); err != nil {
		return out, err
	}
	for _, f := range accounts {
		out.Accounts = append(out.Accounts, f)
	}
	sortProgramAssetFacets(out.Accounts)
	return out, nil
}

// ListProgramScopeInventory returns one filtered page plus unpaginated facet
// counts over the same filtered set. Newest updates sort first, with id as a
// deterministic tie break.
func ListProgramScopeInventory(f ProgramScopeAssetFilter) (ProgramScopeAssetPage, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return ProgramScopeAssetPage{}, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	if f.Limit > 500 {
		f.Limit = 500
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	if f.Scope == "" {
		f.Scope = "all"
	}
	if f.Present == "" {
		f.Present = "current"
	}
	switch f.Present {
	case "current", "removed", "all":
	default:
		return ProgramScopeAssetPage{}, fmt.Errorf("program scope assets: unknown present filter %q", f.Present)
	}
	where, args := programScopeAssetWhere(f)
	page := ProgramScopeAssetPage{Assets: []ProgramScopeAsset{}, Limit: f.Limit, Offset: f.Offset}
	if err := c.query(`SELECT COUNT(*) FROM program_scope_assets WHERE `+where, func(r rowScanner) error {
		return r.Scan(&page.Total)
	}, args...); err != nil {
		return page, err
	}
	listArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	if err := c.query(`SELECT `+programScopeAssetCols+` FROM program_scope_assets WHERE `+where+
		` ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`, func(r rowScanner) error {
		a, err := scanProgramScopeAsset(r)
		if err == nil {
			page.Assets = append(page.Assets, a)
		}
		return err
	}, listArgs...); err != nil {
		return page, err
	}
	page.Facets, err = programScopeAssetFacets(c, f)
	return page, err
}

// BackfillProgramScopeAssets imports the existing typed in-scope snapshots and
// web catalog without deleting or replacing either source, for the programs the
// platform sync has not read itself. It is safe to run at every API startup:
// existing scope/present state and first-seen timestamps are retained, source
// observations are merged, and account labels are unioned.
func BackfillProgramScopeAssets() (int, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return 0, err
	}
	// Ensure the snapshot source exists on a fresh SQLite installation too.
	if _, err := autopilotDB(); err != nil {
		return 0, err
	}
	visibility, err := programVisibility(c)
	if err != nil {
		return 0, err
	}
	labelsFor := func(source, handle string) []string {
		return visibility[strings.ToLower(source)+"|"+strings.ToLower(handle)]
	}
	// What the sync read of a program is complete and newer than the snapshots
	// (in-scope assets only) and the catalog (hosts only): only a program it never
	// read is taken from them.
	read := map[string]bool{}
	if err := c.query(`SELECT DISTINCT platform, handle FROM program_scope_assets
		WHERE platform IN ('h1', 'bc', 'it', 'ywh', 'sa')`, func(r rowScanner) error {
		var platform, handle string
		err := r.Scan(&platform, &handle)
		read[platform+"|"+handle] = true
		return err
	}); err != nil {
		return 0, err
	}
	var input []ProgramScopeAsset
	type programMetadata struct {
		name, url string
	}
	metadata := map[string]programMetadata{}
	// The catalog knows hosts only: a page a program excludes is there as its whole
	// host. The inventory has the page, so that host is not copied into it.
	pageOf := map[string]bool{}
	if err := c.query(`SELECT platform, handle, asset_key FROM program_scope_assets WHERE in_scope = 0 AND type_class = 'web' AND asset_key LIKE '%/%'`, func(r rowScanner) error {
		var platform, handle, key string
		if err := r.Scan(&platform, &handle, &key); err != nil {
			return err
		}
		host, _, _ := strings.Cut(key, "/")
		pageOf[platform+"|"+handle+"|"+host] = true
		return nil
	}); err != nil {
		return 0, err
	}
	if err := c.query(`SELECT program_key, assets, updated_at FROM program_asset_snapshots`, func(r rowScanner) error {
		var key, raw string
		var updated int64
		if err := r.Scan(&key, &raw, &updated); err != nil {
			return err
		}
		platform, handle, ok := strings.Cut(key, "|")
		if !ok {
			platform, handle, ok = strings.Cut(key, ":")
		}
		platform, handle = strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle))
		if !ok || platform == "" || handle == "" {
			return nil
		}
		var assets []ScopeAsset
		if json.Unmarshal([]byte(raw), &assets) != nil {
			return nil
		}
		for _, asset := range assets {
			input = append(input, ProgramScopeAsset{
				Platform: platform, Handle: handle, ProgramName: handle,
				Asset: asset.Asset, AssetType: asset.Type, InScope: true,
				Accounts: labelsFor(platform, handle), SeenAt: updated,
			})
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := c.query(`SELECT p.source, p.handle, p.company, p.url, p.updated_at, d.domain, d.in_scope
		FROM bbp_catalog_programs p LEFT JOIN bbp_catalog_domains d ON d.program_id = p.id`, func(r rowScanner) error {
		var source, handle, company, programURL string
		var updated any
		var domain sql.NullString
		var inScope any
		if err := r.Scan(&source, &handle, &company, &programURL, &updated, &domain, &inScope); err != nil {
			return err
		}
		platform := strings.ToLower(strings.TrimSpace(source))
		// Keep manual and manual:<platform> as distinct inventory namespaces.
		// Folding manual:h1 into h1 would let the next authoritative HackerOne
		// sync mark these operator-maintained assets removed.
		metadata[platform+"|"+strings.ToLower(strings.TrimSpace(handle))] = programMetadata{name: company, url: programURL}
		if !domain.Valid || strings.TrimSpace(domain.String) == "" {
			return nil
		}
		own, _, _ := strings.Cut(platform, ":") // "manual:h1" is the catalog's copy of "manual"
		if !truthy(inScope) && pageOf[own+"|"+strings.ToLower(strings.TrimSpace(handle))+"|"+strings.ToLower(strings.TrimSpace(domain.String))] {
			return nil
		}
		rawType := "URL"
		if strings.HasPrefix(strings.TrimSpace(domain.String), "*.") {
			rawType = "WILDCARD"
		}
		input = append(input, ProgramScopeAsset{
			Platform: platform, Handle: handle, ProgramName: company, ProgramURL: programURL,
			Asset: domain.String, AssetType: rawType, InScope: truthy(inScope),
			Accounts: labelsFor(source, handle), SeenAt: programAssetSQLTime(updated),
		})
		return nil
	}); err != nil {
		return 0, err
	}
	input = slices.DeleteFunc(input, func(a ProgramScopeAsset) bool {
		return read[a.Platform+"|"+strings.ToLower(strings.TrimSpace(a.Handle))]
	})
	for i := range input {
		meta, ok := metadata[input[i].Platform+"|"+strings.ToLower(input[i].Handle)]
		if !ok {
			continue
		}
		if input[i].ProgramName == "" || input[i].ProgramName == input[i].Handle {
			input[i].ProgramName = meta.name
		}
		if input[i].ProgramURL == "" {
			input[i].ProgramURL = meta.url
		}
	}
	assets := normalizeProgramScopeAssets(input, time.Now().UTC().Unix(), false)
	if err := MergeProgramScopeInventory(input); err != nil {
		return 0, err
	}
	return len(assets), nil
}

func programAssetSQLTime(v any) int64 {
	switch t := v.(type) {
	case time.Time:
		return t.Unix()
	case *time.Time:
		if t != nil {
			return t.Unix()
		}
	case []byte:
		return programAssetSQLTime(string(t))
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, t); err == nil {
				return parsed.Unix()
			}
		}
	}
	return 0
}

// ListProgramInScopeAssets returns one program's current in-scope assets from
// the synced scope inventory (every asset type), web first then by asset.
func ListProgramInScopeAssets(platform, handle string) ([]ProgramScopeAsset, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	var out []ProgramScopeAsset
	err = c.query(`SELECT `+programScopeAssetCols+` FROM program_scope_assets
		WHERE platform = ? AND lower(handle) = ? AND in_scope = 1 AND present = 1
		ORDER BY CASE WHEN type_class = 'web' THEN 0 ELSE 1 END, type_class, asset LIMIT 2000`,
		func(r rowScanner) error {
			a, err := scanProgramScopeAsset(r)
			if err == nil {
				out = append(out, a)
			}
			return err
		}, strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle)))
	return out, err
}

// midLabelWildcard reports a host pattern with a "*" beyond a leading "*."
// (boards.*.example.com, api-*.example.com). The catalog form widens it to
// "*.example.com", so it would share, and overwrite, the real wildcard's row:
// an out-of-scope boards.* made all of *.example.com out of scope, an
// in-scope api.* made all of it in scope. Such patterns keep their raw key.
func midLabelWildcard(asset string) bool {
	s := strings.ToLower(strings.TrimSpace(asset))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return strings.Contains(strings.TrimPrefix(s, "*."), "*")
}

// midLabelPatternRE turns a mid-label wildcard key into a host matcher: each
// "*" is one or more characters of a single label.
func midLabelPatternRE(key string) *regexp.Regexp {
	s := strings.ToLower(key)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	wildApex := strings.HasPrefix(s, "*.")
	s = strings.TrimPrefix(s, "*.")
	parts := strings.Split(s, "*")
	for i := range parts {
		parts[i] = regexp.QuoteMeta(parts[i])
	}
	expr := strings.Join(parts, `[a-z0-9_-]+`)
	if wildApex {
		expr = `(?:[a-z0-9_-]+\.)+` + expr
	}
	re, err := regexp.Compile(`^` + expr + `$`)
	if err != nil {
		return nil
	}
	return re
}

// ProgramScopeAssetsCoveringHost returns the present web inventory rows that
// cover host: the exact host or a "*.parent" wildcard (a wildcard does not
// cover its own apex, as in the catalog). Out-of-scope rows are included, with
// those that exclude only a page of the host.
func ProgramScopeAssetsCoveringHost(host string) ([]ProgramScopeAsset, error) {
	h := NormalizeCatalogHost(host)
	if h == "" {
		return nil, nil
	}
	labels := strings.Split(h, ".")
	keys := []string{h}
	for i := 1; i+2 <= len(labels); i++ {
		keys = append(keys, "*."+strings.Join(labels[i:], "."))
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	var args []any
	for _, k := range keys {
		args = append(args, k)
	}
	for _, k := range keys {
		args = append(args, k+"/%")
	}
	var out []ProgramScopeAsset
	err = c.query(`SELECT `+programScopeAssetCols+`, asset_key FROM program_scope_assets
		WHERE present = 1 AND type_class = 'web' AND (asset_key IN (?`+strings.Repeat(", ?", len(keys)-1)+`)
		OR (in_scope = 0 AND (asset_key LIKE ?`+strings.Repeat(" OR asset_key LIKE ?", len(keys)-1)+`)))
		ORDER BY platform, handle LIMIT 200`,
		func(r rowScanner) error {
			var key string
			a, err := scanProgramScopeAssetWith(r, &key)
			if err == nil && slices.ContainsFunc(keys, func(k string) bool { return key == k || strings.HasPrefix(key, k+"/") }) {
				out = append(out, a)
			}
			return err
		}, args...)
	if err != nil {
		return out, err
	}
	// Mid-label wildcards (boards.*.example.com) cannot be matched by key:
	// fetch the ones under the host's last two labels and match them here.
	if len(labels) >= 2 {
		suffix := "%." + strings.Join(labels[len(labels)-2:], ".")
		err = c.query(`SELECT `+programScopeAssetCols+`, asset_key FROM program_scope_assets
			WHERE present = 1 AND type_class = 'web' AND asset_key LIKE ? AND asset_key LIKE '%*%' LIMIT 500`,
			func(r rowScanner) error {
				var key string
				a, err := scanProgramScopeAssetWith(r, &key)
				if err != nil {
					return err
				}
				if midLabelWildcard(key) {
					if re := midLabelPatternRE(key); re != nil && re.MatchString(h) {
						out = append(out, a)
					}
				}
				return nil
			}, suffix)
	}
	return out, err
}
