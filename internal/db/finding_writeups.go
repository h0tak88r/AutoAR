package db

// The report AutoAR writes for a finding (internal/writeup): what it was made of, what the
// readiness check says about it, and the queue of the reports still to write. The text
// itself is findings.report_md. Passwords and tokens stand as {{secret-1}} in all of it;
// their values are in secrets, encrypted with the key the test accounts have too.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// What can be asked of the queue.
const (
	WriteupDraft = "draft" // the shape, the accounts and the requests, without an AI
	WriteupHit   = "hit"   // the short report of a scan's hit, by an AI, unasked and not checked
	WriteupCheck = "check" // look at the text there is, and change nothing
	WriteupWrite = "write" // write it, check it, correct it; a text of a person is only checked
	// WriteupRewrite writes over a person's text as well: only they ask for it.
	WriteupRewrite = "rewrite"
)

// What an AI said about a scan's hit when it looked at it: FindingWriteup.Look, "" before.
const (
	LookConfirmed  = "confirmed"    // the server's answer shows the bug
	LookNotThisBug = "not_this_bug" // it shows something else, Finding.AILookWhy says what
	LookUndecided  = "undecided"    // there was no answer to go by
	LookNone       = "not_looked"   // only a filter: no AI looked at this hit yet
)

// AILooks are the values of FindingFilter.AILook.
var AILooks = []string{LookConfirmed, LookNotThisBug, LookUndecided, LookNone}

// findingScanHitCond is a hit of a scan: the findings an AI looks at.
const findingScanHitCond = `f.source LIKE 'scan:%' AND f.module NOT IN ('hunt', 'platform-report')`

// FindingWriteup is the report of one finding, apart from its text.
type FindingWriteup struct {
	FindingID int64
	Source    string // what the hunt or a person wrote before AutoAR did: the facts for the next time
	Traffic   string // JSON: further captured requests that belong to it, by traffic id
	Draft     string // JSON of writeup.Draft
	Material  string // JSON of writeup.Material
	Checked   string // JSON of writeup.Result, "" before the first check
	Verdict   string
	Ready     bool   // every point of the readiness check is there, for the text as it is now
	Written   string // WriteupHash of the text AutoAR wrote: another one now is a person's
	Look      string // of a scan's hit: what the AI said about it, one of the Look values
	State     string // "", queued or running
	Ask       string // what is or was asked last
	ByAdmin   bool   // an admin asked, or started the hunt: their Claude plan may answer
	ForHunt   bool   // ByAdmin only because an admin started the hunt
	Error     string
	QueuedAt  int64
	UpdatedAt int64

	Secrets []string // opened
	had     int      // how many there were when this was read
}

const (
	writeupSealName = "finding-writeup"
	writeupCols     = `finding_id, source, traffic, draft, material, checked, verdict, ready, written, state, ask, by_admin, error, queued_at, updated_at, secrets, look`
	// MaxFindingReport caps a stored report: the captured requests are in it.
	MaxFindingReport = 400000
)

var findingWriteupSchema = []string{
	`CREATE TABLE IF NOT EXISTS finding_writeups (
		finding_id BIGINT PRIMARY KEY,
		source TEXT NOT NULL DEFAULT '',
		traffic TEXT NOT NULL DEFAULT '',
		draft TEXT NOT NULL DEFAULT '',
		material TEXT NOT NULL DEFAULT '',
		checked TEXT NOT NULL DEFAULT '',
		verdict TEXT NOT NULL DEFAULT '',
		ready INTEGER NOT NULL DEFAULT 0,
		written TEXT NOT NULL DEFAULT '',
		state TEXT NOT NULL DEFAULT '',
		ask TEXT NOT NULL DEFAULT '',
		by_admin INTEGER NOT NULL DEFAULT 0,
		error TEXT NOT NULL DEFAULT '',
		queued_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0,
		secrets TEXT NOT NULL DEFAULT '',
		look TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_writeups_state ON finding_writeups(state)`,
}

// addWriteupLook adds the column for what the AI said about a hit, and fills it for the hits
// it looked at before there was one.
func addWriteupLook(c triageConn) error {
	if err := c.exec(`ALTER TABLE finding_writeups ADD COLUMN look TEXT NOT NULL DEFAULT ''`); err != nil {
		if alreadyThere(err) {
			return nil
		}
		return err
	}
	_ = c.exec(`UPDATE finding_writeups w SET look = CASE
			WHEN w.checked LIKE '%The answer does not show this bug: %' THEN '` + LookNotThisBug + `'
			WHEN w.material LIKE '%"resp_head":"HTTP/%' THEN '` + LookConfirmed + `' ELSE '` + LookUndecided + `' END
		FROM findings f WHERE f.id = w.finding_id AND ` + findingScanHitCond + ` AND w.ask IN ('hit', 'write', 'rewrite')
			AND w.state = '' AND w.error = '' AND w.written <> '' AND w.checked NOT LIKE '%"no_ai":"%'`)
	return nil
}

// TemplateJudged tells whether a person or an AI has said of any hit of a template what it is.
func TemplateJudged(template string) (yes bool, err error) {
	c, _, err := findingDB()
	if err != nil {
		return false, err
	}
	err = c.query(`SELECT 1`+findingFrom+`WHERE LOWER(f.template_id) = LOWER(?) AND (COALESCE(t.human_verdict, '') NOT IN ('', 'not_reviewed')
		OR w.look IN ('`+LookConfirmed+`', '`+LookNotThisBug+`')) LIMIT 1`, func(r rowScanner) error {
		yes = true
		var one int
		return r.Scan(&one)
	}, template)
	return yes, err
}

// WriteupHash stands for a report's text.
func WriteupHash(text string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(text)))
	return hex.EncodeToString(h[:])
}

func scanWriteup(r rowScanner, w *FindingWriteup) error {
	var ready, admin int
	var secrets string
	if err := r.Scan(&w.FindingID, &w.Source, &w.Traffic, &w.Draft, &w.Material, &w.Checked, &w.Verdict, &ready, &w.Written, &w.State, &w.Ask, &admin,
		&w.Error, &w.QueuedAt, &w.UpdatedAt, &secrets, &w.Look); err != nil {
		return err
	}
	w.Ready, w.ByAdmin, w.ForHunt = ready != 0, admin != 0, admin == writeupByAdminHunt
	if secrets == "" {
		return nil
	}
	key, err := huntengine.Keys()
	if err == nil {
		secrets, err = key.Open(writeupSealName, secrets)
	}
	if err != nil {
		return nil // another key: the report stays readable, with {{secret-1}} in it
	}
	err = json.Unmarshal([]byte(secrets), &w.Secrets)
	w.had = len(w.Secrets)
	return err
}

// GetFindingWriteup returns nil for a finding without one.
func GetFindingWriteup(id int64) (*FindingWriteup, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out *FindingWriteup
	err = c.query(`SELECT `+writeupCols+` FROM finding_writeups WHERE finding_id = ?`, func(r rowScanner) error {
		out = &FindingWriteup{}
		return scanWriteup(r, out)
	}, id)
	if err != nil {
		return nil, err
	}
	return out, nil
}

var writeupMu sync.Mutex // the queue's rows are read and changed in two steps

// SetFindingWriteupSource keeps a hunt's own report beside the finding.
func SetFindingWriteupSource(id int64, source string) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO finding_writeups (finding_id, source, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (finding_id) DO UPDATE SET source = excluded.source`, id, clipText(source, MaxFindingReport), time.Now().UTC().Unix())
}

// SetFindingWriteupTraffic keeps which further captured requests belong to the report.
func SetFindingWriteupTraffic(id int64, traffic string) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO finding_writeups (finding_id, traffic, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (finding_id) DO UPDATE SET traffic = excluded.traffic`, id, traffic, time.Now().UTC().Unix())
}

// ClaimFindingWriteup takes the turn of a finding's report for work done off the queue:
// it gives the finding a row when it has none, and takes a queued turn of the same ask
// (or one that waits for nothing) so that a worker does not repeat it. It returns the row
// with what is known already, or nil: a turn is running, or the row waits for another ask.
func ClaimFindingWriteup(id int64, ask string) (*FindingWriteup, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	writeupMu.Lock()
	defer writeupMu.Unlock()
	now := time.Now().UTC().Unix()
	if err := c.exec(`INSERT INTO finding_writeups (finding_id, ask, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (finding_id) DO NOTHING`, id, ask, now); err != nil {
		return nil, err
	}
	claimed := false
	if err := c.query(`WITH claimed AS (UPDATE finding_writeups SET state = 'running', error = '', ask = ?, updated_at = ?
		WHERE finding_id = ? AND state IN ('', 'queued') AND ask IN (?, '') RETURNING finding_id)
		SELECT finding_id FROM claimed`, func(r rowScanner) error {
		claimed = true
		var got int64
		return r.Scan(&got)
	}, ask, now, id, ask); err != nil || !claimed {
		return nil, err
	}
	return GetFindingWriteup(id)
}

// QueueFindingWriteup puts a report into the queue. Asked twice, the larger piece of work
// is done once; asked while it is being written, it is done again afterwards.
func QueueFindingWriteup(id int64, ask string, byAdmin bool) error {
	return queueFindingWriteup(id, ask, boolInt(byAdmin), false)
}

// QueueHuntWriteup is QueueFindingWriteup for a report nobody asked for: the hunt that an
// admin started, or somebody else, has found it.
func QueueHuntWriteup(id int64, ask string, adminHunt bool) error {
	return queueFindingWriteup(id, ask, boolInt(adminHunt)*writeupByAdminHunt, false)
}

// QueueFindingCheck has a new text of a person looked at. Whatever was asked for the text
// before it is off: it would write over this one.
func QueueFindingCheck(id int64, byAdmin bool) error {
	return queueFindingWriteup(id, WriteupCheck, boolInt(byAdmin), true)
}

// writeupByAdminHunt is by_admin of a report an admin's hunt brought; 1 is an admin who asked.
const writeupByAdminHunt = 2

func queueFindingWriteup(id int64, ask string, by int, instead bool) error {
	size := map[string]int{WriteupDraft: 1, WriteupHit: 2, WriteupCheck: 3, WriteupWrite: 4, WriteupRewrite: 5}
	if size[ask] == 0 {
		return fmt.Errorf("unknown request %q", ask)
	}
	if _, err := GetFinding(id); err != nil {
		return err
	}
	writeupMu.Lock()
	defer writeupMu.Unlock()
	cur, err := GetFindingWriteup(id)
	if err != nil {
		return err
	}
	at := time.Now().UTC().Unix()
	if cur != nil && cur.State == "queued" {
		if size[cur.Ask] > size[ask] && !instead {
			ask = cur.Ask
		}
		if cur.ByAdmin && (by == 0 || !cur.ForHunt) {
			by = 1
			if cur.ForHunt {
				by = writeupByAdminHunt
			}
		}
		at = cur.QueuedAt
	}
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO finding_writeups (finding_id, state, ask, by_admin, queued_at) VALUES (?, 'queued', ?, ?, ?)
		ON CONFLICT (finding_id) DO UPDATE SET state = excluded.state, ask = excluded.ask, by_admin = excluded.by_admin, queued_at = excluded.queued_at, error = ''`,
		id, ask, by, at)
}

// NextFindingWriteup takes the next report out of the queue, the quick ones first and those
// nobody asked for last, the worst hits of these first; nil when there is none. running are
// the findings that have a turn now: one that was asked for again waits for its end.
func NextFindingWriteup(running ...int64) (*FindingWriteup, error) {
	writeupMu.Lock()
	defer writeupMu.Unlock()
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	where, args := "", make([]any, len(running))
	if len(running) > 0 {
		where = " AND finding_id NOT IN (?" + strings.Repeat(",?", len(running)-1) + ")"
	}
	for i, id := range running {
		args[i] = id
	}
	var out *FindingWriteup
	err = c.query(`SELECT `+writeupCols+` FROM finding_writeups WHERE state = 'queued'`+where+`
		ORDER BY CASE ask WHEN 'draft' THEN 0 WHEN 'hit' THEN 2 ELSE 1 END,
			CASE WHEN ask = 'hit' THEN (SELECT CASE LOWER(f.severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END
				FROM findings f WHERE f.id = finding_id) END, queued_at, finding_id LIMIT 1`, func(r rowScanner) error {
		out = &FindingWriteup{}
		return scanWriteup(r, out)
	}, args...)
	if err != nil || out == nil {
		return nil, err
	}
	out.State = "running"
	return out, c.exec(`UPDATE finding_writeups SET state = 'running' WHERE finding_id = ?`, out.FindingID)
}

// RequeueFindingWriteups puts back what a restart interrupted, and the drafts that failed:
// those cost no AI.
func RequeueFindingWriteups() error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE finding_writeups SET state = 'queued' WHERE state = 'running' OR state = '' AND ask = 'draft' AND error <> '' AND draft = ''`)
}

// FinishFindingWriteup ends a turn that brought nothing new; why is shown to the reader.
func FinishFindingWriteup(id int64, why string) error {
	writeupMu.Lock()
	defer writeupMu.Unlock()
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE finding_writeups SET error = ?, updated_at = ?, state = CASE WHEN state = 'running' THEN '' ELSE state END WHERE finding_id = ?`,
		clipText(why, 1000), time.Now().UTC().Unix(), id)
}

// ErrFindingReportChanged says that a person wrote on the report in the meantime.
var ErrFindingReportChanged = errors.New("the report was changed in the meantime")

func sealWriteupSecrets(values []string) (string, error) {
	if len(values) == 0 {
		return "", nil
	}
	key, err := huntengine.Keys()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return key.Seal(writeupSealName, string(raw))
}

// AddFindingWriteupSecrets keeps further passwords and tokens for a report. before is the
// row they were added to, nil without one; it fails when somebody else added some.
func AddFindingWriteupSecrets(id int64, before *FindingWriteup, values []string) error {
	secrets, err := sealWriteupSecrets(values)
	if err != nil {
		return err
	}
	writeupMu.Lock()
	defer writeupMu.Unlock()
	cur, err := GetFindingWriteup(id)
	if err != nil {
		return err
	}
	if cur != nil && (before == nil && cur.had > 0 || before != nil && cur.had != before.had) {
		return ErrFindingReportChanged
	}
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO finding_writeups (finding_id, secrets, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (finding_id) DO UPDATE SET secrets = excluded.secrets`, id, secrets, time.Now().UTC().Unix())
}

// SaveFindingWriteup stores what a turn brought. The text of the report comes with it when
// text is not nil, only while it still is the one of before; Ready counts for that text.
func SaveFindingWriteup(w *FindingWriteup, before string, text *string) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	secrets, err := sealWriteupSecrets(w.Secrets)
	if err != nil {
		return err
	}
	writeupMu.Lock()
	defer writeupMu.Unlock()
	if cur, err := GetFindingWriteup(w.FindingID); err != nil {
		return err
	} else if cur != nil && cur.had != w.had { // a text with new ones is on its way
		return ErrFindingReportChanged
	}
	now := before
	if text != nil {
		now = clipText(*text, MaxFindingReport)
	}
	if text != nil && (w.Ask != WriteupCheck || w.Written == WriteupHash(before)) { // a checked text stays its author's
		w.Written = WriteupHash(now)
	}
	// One statement, so that the finding is locked until ready is there: who saves another
	// text meanwhile waits for it, and takes ready away after that (reportChanged).
	at, same := time.Now().UTC().Unix(), false
	if err := c.query(`WITH same AS (UPDATE findings SET report_md = ?, updated_at = ? WHERE id = ? AND report_md = ? RETURNING id),
		saved AS (UPDATE finding_writeups SET draft = ?, material = ?, checked = ?, verdict = ?, written = ?, secrets = ?, error = ?, updated_at = ?, ready = ?, look = ?,
			state = CASE WHEN state = 'running' THEN '' ELSE state END FROM same WHERE finding_id = same.id)
		SELECT id FROM same`, func(r rowScanner) error {
		same = true
		var id int64
		return r.Scan(&id)
	}, now, at, w.FindingID, before,
		w.Draft, w.Material, w.Checked, w.Verdict, w.Written, secrets, clipText(w.Error, 1000), at, boolInt(w.Ready), w.Look); err != nil {
		return err
	}
	if !same {
		return ErrFindingReportChanged
	}
	return nil
}

// reportChanged takes the "ready to submit" from a finding whose report is another one now.
func reportChanged(c triageConn, id int64) error {
	return c.exec(`UPDATE finding_writeups SET ready = 0 WHERE finding_id = ? AND ready <> 0`, id)
}

// HuntEngineFindingOf returns the engine's finding behind one of AutoAR's: the one it was
// copied from, else the newest that found it again.
func HuntEngineFindingOf(findingID int64) (m HuntEngineFinding, ok bool, err error) {
	c, err := huntEngineDB()
	if err != nil {
		return m, false, err
	}
	err = c.query(`SELECT engine_id, engine_created, task_id, finding_id, linked, state, fields, notified, created_at, synced_at, sent
		FROM hunt_engine_findings WHERE finding_id = ? ORDER BY linked, engine_id DESC LIMIT 1`, func(r rowScanner) error {
		var linked, notified int
		ok = true
		err := r.Scan(&m.EngineID, &m.EngineCreated, &m.TaskID, &m.FindingID, &linked, &m.State, &m.Fields, &notified, &m.CreatedAt, &m.SyncedAt, &m.Sent)
		m.Linked = linked != 0
		m.setTold(notified)
		return err
	}, findingID)
	return m, ok, err
}
