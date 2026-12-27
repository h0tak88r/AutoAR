package db

// Links between the embedded hunt engine and AutoAR: which engine finding is
// which AutoAR finding, and which program an engine task was started for.
//
// The engine numbers its rows from 1 again when its database is replaced, so a
// finding is identified by its engine id and its creation time together.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// HuntEngineFinding is the link for one engine finding.
type HuntEngineFinding struct {
	EngineID      int64
	EngineCreated string // the engine's creation time, as it reports it
	TaskID        int64  // its hunt; 0 until the next look at the engine for a link from before v7.13
	FindingID     int64  // 0 = claimed, the AutoAR finding is not written yet
	// Linked marks a finding AutoAR already had: it is never changed by the sync.
	Linked bool
	// State identifies the engine-side values last copied over.
	State string
	// Fields is the hash of the AutoAR finding right after the last copy. A
	// different hash later means somebody changed it in AutoAR.
	Fields    string
	Notified  bool // it was announced as confirmed
	TakenBack bool // and later that the hunt took it back
	Told      bool // it was announced as proven at a lower level, and not yet as confirmed
	CreatedAt int64
	SyncedAt  int64
	// Sent is what AutoAR itself put on the hunt's page of the finding: "status/report
	// stage", the old one and the new one while it changes them.
	Sent string
}

// HuntEngineTask records the program an engine task was created for.
type HuntEngineTask struct {
	TaskID      int64
	Platform    string
	Handle      string
	StartedBy   string
	StartedRole string // admin or member; "" for a hunt from before v7.3
	CreatedAt   int64
	Targets     []string // none for a hunt from before AutoAR kept them
	// Records lets its agents look up what AutoAR has on the program. It is off for a blind
	// hunt, and for one from before this was kept: nothing says whether that one was blind.
	Records bool
}

var huntEngineSchema = []string{
	`CREATE TABLE IF NOT EXISTS hunt_engine_findings (
		engine_id BIGINT NOT NULL,
		engine_created TEXT NOT NULL DEFAULT '',
		finding_id BIGINT NOT NULL DEFAULT 0,
		linked INTEGER NOT NULL DEFAULT 0,
		state TEXT NOT NULL DEFAULT '',
		fields TEXT NOT NULL DEFAULT '',
		notified INTEGER NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		synced_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (engine_id, engine_created)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_engine_findings_finding ON hunt_engine_findings(finding_id)`,
	`CREATE TABLE IF NOT EXISTS hunt_engine_tasks (
		task_id BIGINT PRIMARY KEY,
		platform TEXT NOT NULL DEFAULT '',
		handle TEXT NOT NULL DEFAULT '',
		started_by TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		targets TEXT NOT NULL DEFAULT '',
		records INTEGER NOT NULL DEFAULT 0
	)`,
}

var huntEngineReady lazyTables

func huntEngineDB() (triageConn, error) {
	return huntEngineReady.open("hunt engine", huntEngineSchema, func(c triageConn) error {
		// For hunt_finding_states.go: said and sent since v7.2, seen since v7.3.
		if err := addColumns(c, "hunt_engine_findings", `said TEXT NOT NULL DEFAULT ''`, `sent TEXT NOT NULL DEFAULT ''`, `seen TEXT NOT NULL DEFAULT ''`,
			`task_id BIGINT NOT NULL DEFAULT 0`); err != nil {
			return err
		}
		// The first two since v7.3.
		return addColumns(c, "hunt_engine_tasks", `started_role TEXT NOT NULL DEFAULT ''`, `targets TEXT NOT NULL DEFAULT ''`, `records INTEGER NOT NULL DEFAULT 0`)
	})
}

// HuntEngineFindings returns every link, keyed by HuntEngineFindingKey.
func HuntEngineFindings() (map[string]HuntEngineFinding, error) {
	c, err := huntEngineDB()
	if err != nil {
		return nil, err
	}
	out := map[string]HuntEngineFinding{}
	err = c.query(`SELECT engine_id, engine_created, task_id, finding_id, linked, state, fields, notified, created_at, synced_at, sent
		FROM hunt_engine_findings`, func(r rowScanner) error {
		var m HuntEngineFinding
		var linked, notified int
		if err := r.Scan(&m.EngineID, &m.EngineCreated, &m.TaskID, &m.FindingID, &linked, &m.State, &m.Fields, &notified,
			&m.CreatedAt, &m.SyncedAt, &m.Sent); err != nil {
			return err
		}
		m.Linked = linked != 0
		m.setTold(notified)
		out[HuntEngineFindingKey(m.EngineID, m.EngineCreated)] = m
		return nil
	})
	return out, err
}

// HuntEngineFindingKey identifies one engine finding. It is also the fkey of the
// AutoAR finding made from it, so one engine finding is never added twice.
func HuntEngineFindingKey(engineID int64, created string) string {
	return "hunt-engine:" + strconv.FormatInt(engineID, 10) + ":" + created
}

// SaveHuntEngineFinding inserts or replaces one link, except Sent (SaveHuntFindingState).
func SaveHuntEngineFinding(m HuntEngineFinding) error {
	if m.EngineID <= 0 {
		return errors.New("hunt engine: a finding link needs the engine's id")
	}
	c, err := huntEngineDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	return c.exec(`INSERT INTO hunt_engine_findings
		(engine_id, engine_created, task_id, finding_id, linked, state, fields, notified, created_at, synced_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (engine_id, engine_created) DO UPDATE SET finding_id = excluded.finding_id, linked = excluded.linked,
			state = excluded.state, fields = excluded.fields, notified = excluded.notified, synced_at = excluded.synced_at,
			task_id = CASE WHEN excluded.task_id > 0 THEN excluded.task_id ELSE hunt_engine_findings.task_id END`, // a deleted hunt keeps what it found
		m.EngineID, m.EngineCreated, m.TaskID, m.FindingID, boolInt(m.Linked), m.State, m.Fields, m.told(), now, now)
}

// told is what was announced, as the column notified has it.
func (m HuntEngineFinding) told() int {
	switch {
	case m.Notified && m.TakenBack:
		return 2
	case m.Notified:
		return 1
	case m.Told:
		return 3
	}
	return 0
}

func (m *HuntEngineFinding) setTold(n int) {
	m.Notified, m.TakenBack, m.Told = n == 1 || n == 2, n == 2, n == 3
}

// SetHuntEngineFindingTask notes the hunt of a link and nothing else: a report can be
// written into the same row meanwhile.
func SetHuntEngineFindingTask(engineID int64, engineCreated string, taskID int64) error {
	c, err := huntEngineDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_engine_findings SET task_id = ? WHERE engine_id = ? AND engine_created = ?`, taskID, engineID, engineCreated)
}

// SaveHuntEngineTask records the program of an engine task. A reused id (the
// engine's database was replaced) takes the new program.
func SaveHuntEngineTask(t HuntEngineTask) error {
	c, err := huntEngineDB()
	if err != nil {
		return err
	}
	targets, err := json.Marshal(t.Targets)
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO hunt_engine_tasks (task_id, platform, handle, started_by, started_role, created_at, targets, records) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT (task_id) DO UPDATE SET platform = excluded.platform, handle = excluded.handle,
			started_by = excluded.started_by, started_role = excluded.started_role, created_at = excluded.created_at, targets = excluded.targets, records = excluded.records`,
		t.TaskID, t.Platform, t.Handle, t.StartedBy, t.StartedRole, time.Now().UTC().Unix(), string(targets), boolInt(t.Records))
}

// GetHuntEngineTask returns the recorded program of a task; ok is false for a
// task AutoAR did not create.
func GetHuntEngineTask(id int64) (t HuntEngineTask, ok bool, err error) {
	c, err := huntEngineDB()
	if err != nil {
		return t, false, err
	}
	var targets string
	var records int
	err = c.query(`SELECT task_id, platform, handle, started_by, started_role, created_at, targets, records FROM hunt_engine_tasks WHERE task_id = ?`,
		func(r rowScanner) error {
			ok = true
			return r.Scan(&t.TaskID, &t.Platform, &t.Handle, &t.StartedBy, &t.StartedRole, &t.CreatedAt, &targets, &records)
		}, id)
	t.Records = records != 0
	_ = json.Unmarshal([]byte(targets), &t.Targets)
	return t, ok, err
}

// HuntEngineTasksOf returns the tasks started for a program, newest first.
func HuntEngineTasksOf(platform, handle string) ([]HuntEngineTask, error) {
	c, err := huntEngineDB()
	if err != nil {
		return nil, err
	}
	var out []HuntEngineTask
	err = c.query(`SELECT task_id, platform, handle, started_by, created_at FROM hunt_engine_tasks
		WHERE LOWER(platform) = LOWER(?) AND LOWER(handle) = LOWER(?) ORDER BY task_id DESC LIMIT 50`,
		func(r rowScanner) error {
			var t HuntEngineTask
			if err := r.Scan(&t.TaskID, &t.Platform, &t.Handle, &t.StartedBy, &t.CreatedAt); err != nil {
				return err
			}
			out = append(out, t)
			return nil
		}, platform, handle)
	return out, err
}

// HuntFindingFields hashes what a person can change on a finding. Program and
// owner are left out: AutoAR fills those in by itself.
func HuntFindingFields(f *Finding) string {
	h := sha256.New()
	for _, s := range []string{f.Title, f.CVE, f.Host, f.Severity, strconv.FormatFloat(f.CVSS, 'f', -1, 64), f.Status,
		f.ReportRef, f.PocRef, f.Notes, f.ReportMD, f.MatchedAt, f.Evidence} {
		fmt.Fprintf(h, "%d:%s;", len(s), s)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// UpdateHuntFinding writes what the engine knows by now to a finding made by the
// sync, only while it still is what the sync left there (fields is that hash).
// It returns the new hash, or ok=false when somebody changed the finding.
func UpdateHuntFinding(id int64, fields string, to *Finding) (newFields string, ok bool, err error) {
	cur, err := GetFinding(id)
	if err != nil {
		return "", false, err
	}
	if HuntFindingFields(cur) != fields {
		return "", false, nil
	}
	if !ValidFindingStatuses[to.Status] {
		return "", false, fmt.Errorf("invalid status %q", to.Status)
	}
	evidence := clipText(to.Evidence, MaxFindingEvidence)
	// Closing a finding or correcting its text makes no new claim.
	if to.Severity != cur.Severity || (pocGatedStatuses[to.Status] && to.Status != cur.Status) {
		if err := CheckPoCGate(to.Severity, to.Status, evidence, cur.PocRef); err != nil {
			return "", false, err
		}
	}
	c, _, err := findingDB()
	if err != nil {
		return "", false, err
	}
	// The WHERE repeats the check for an edit that lands in between.
	err = c.query(`UPDATE findings SET title = ?, severity = ?, status = ?, template_id = ?, matched_at = ?, notes = ?,
		evidence = ?, report_md = ?, updated_at = ?
		WHERE id = ? AND title = ? AND severity = ? AND status = ? AND notes = ? AND updated_at = ? RETURNING id`,
		func(r rowScanner) error { ok = true; return r.Scan(&id) },
		to.Title, to.Severity, to.Status, to.TemplateID, to.MatchedAt, to.Notes, evidence, to.ReportMD, time.Now().UTC().Unix(),
		id, cur.Title, cur.Severity, cur.Status, cur.Notes, cur.UpdatedAt)
	if err != nil || !ok {
		return "", false, err
	}
	after, err := GetFinding(id)
	if err != nil {
		return "", true, err
	}
	return HuntFindingFields(after), true, nil
}

// FindingsOnHost returns the findings on exactly this host, oldest first. The
// caller compares class and URL.
func FindingsOnHost(host string) ([]*Finding, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return nil, nil
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out []*Finding
	err = c.query(`SELECT id, title, host, module, template_id, matched_at, fkey, notes FROM findings
		WHERE LOWER(host) = ? OR LOWER(matched_at) = ? OR LOWER(matched_at) LIKE ? ESCAPE '!' OR LOWER(matched_at) LIKE ? ESCAPE '!'
		ORDER BY id LIMIT 5000`,
		func(r rowScanner) error {
			f := &Finding{}
			if err := r.Scan(&f.ID, &f.Title, &f.Host, &f.Module, &f.TemplateID, &f.MatchedAt, &f.FKey, &f.Notes); err != nil {
				return err
			}
			out = append(out, f)
			return nil
		}, host, host, "http://"+likeEscape(host)+"%", "https://"+likeEscape(host)+"%")
	return out, err
}

// ListProgramOutOfScopeAssets returns everything a program excludes, from the
// synced scope inventory. No limit: an exclusion left out would be hunted.
func ListProgramOutOfScopeAssets(platform, handle string) ([]ProgramScopeAsset, error) {
	return allProgramAssets(platform, handle, 0)
}

// AllProgramInScopeAssets is ListProgramInScopeAssets without its limit.
func AllProgramInScopeAssets(platform, handle string) ([]ProgramScopeAsset, error) {
	return allProgramAssets(platform, handle, 1)
}

func allProgramAssets(platform, handle string, inScope int) ([]ProgramScopeAsset, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	var out []ProgramScopeAsset
	err = c.query(`SELECT `+programScopeAssetCols+` FROM program_scope_assets
		WHERE platform = ? AND lower(handle) = ? AND in_scope = ? AND present = 1
		ORDER BY CASE WHEN type_class = 'web' THEN 0 ELSE 1 END, type_class, asset`,
		func(r rowScanner) error {
			a, err := scanProgramScopeAsset(r)
			if err == nil {
				out = append(out, a)
			}
			return err
		}, strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle)), inScope)
	return out, err
}

// RemovedProgramAssets are the assets a program had and its platform no longer
// lists: asset key -> when that was noticed. When there are any, listed is whether
// the platform still lists something of the program.
func RemovedProgramAssets(platform, handle string) (gone map[string]int64, listed bool, err error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, false, err
	}
	program := []any{strings.ToLower(strings.TrimSpace(platform)), strings.ToLower(strings.TrimSpace(handle))}
	gone = map[string]int64{}
	if err := c.query(`SELECT asset_key, updated_at FROM program_scope_assets WHERE platform = ? AND handle = ? AND present = 0`,
		func(r rowScanner) error {
			var key string
			var at int64
			err := r.Scan(&key, &at)
			gone[key] = at
			return err
		}, program...); err != nil || len(gone) == 0 {
		return gone, false, err
	}
	err = c.query(`SELECT id FROM program_scope_assets WHERE platform = ? AND handle = ? AND present = 1 LIMIT 1`,
		func(rowScanner) error { listed = true; return nil }, program...)
	return gone, listed, err
}
