package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"
)

var dreamerArchiveTables = [...]string{"task_dreamer_state", "task_dreamer_activity", "task_dreamer_batches"}

// An archived task has no live settings row. Serialize with restore so late
// usage lands either in the archive metadata or in the restored row, once.
func (d *DB) recordLateDreamerUsage(ctx context.Context, taskID int64, input, output int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var archived bool
	err = tx.QueryRowContext(ctx, `SELECT t.archived_at IS NOT NULL FROM task_archives a
JOIN tasks t ON t.id=a.task_id WHERE a.task_id=$1 FOR UPDATE OF a,t`, taskID).Scan(&archived)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	query := `UPDATE task_dreamer_state SET input_tokens=input_tokens+$2,output_tokens=output_tokens+$3 WHERE task_id=$1`
	if archived {
		query = `UPDATE task_archives SET aggregate_stats=aggregate_stats || jsonb_build_object(
'dreamer_late_input',COALESCE((aggregate_stats->>'dreamer_late_input')::bigint,0)+$2,
'dreamer_late_output',COALESCE((aggregate_stats->>'dreamer_late_output')::bigint,0)+$3)
WHERE task_id=$1 AND data_counts->>'task_dreamer_state'='1'`
	}
	var updated int64
	if err := tx.QueryRowContext(ctx, query+" RETURNING task_id", taskID, input, output).Scan(&updated); err != nil {
		return err
	}
	return tx.Commit()
}

// CompleteTaskArchive performs the hot-store compaction only after the external
// package has been fully written and checksummed. The task/exploration rows remain
// as minimal ID stubs; all heavyweight task-owned rows move into the package.
func (d *DB) CompleteTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	archivePath, sha256 string,
	originalSize, compressedSize int64,
) error {
	if snapshot == nil || snapshot.FormatVersion != TaskArchiveFormatVersion {
		return ErrTaskArchiveFormatMismatch
	}
	countsRaw, err := json.Marshal(snapshot.DataCounts)
	if err != nil {
		return err
	}
	statsRaw, err := json.Marshal(snapshot.AggregateStats)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Archiving || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return fmt.Errorf("%w: archive snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	// A setting or late usage charge may have committed while the package was
	// being written. Roll back compaction rather than discard a newer value.
	current, _, err := queryArchiveRows(tx, archiveDreamerState+" FOR UPDATE", taskID)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, snapshot.Tables["task_dreamer_state"]) {
		return fmt.Errorf("%w: Dreamer settings changed during archive", ErrTaskArchiveState)
	}
	// Notes and decisions can change without changing the number of rows.
	paths, n, err := queryArchiveRows(tx, archivePathScope+" FOR UPDATE", taskID)
	if err != nil {
		return err
	}
	if count, ok := snapshot.DataCounts["task_path_scope"]; !ok || count != n || !bytes.Equal(paths, snapshot.Tables["task_path_scope"]) {
		return fmt.Errorf("%w: path records changed during archive", ErrTaskArchiveState)
	}
	for _, table := range dreamerArchiveTables {
		if len(snapshot.Tables[table]) == 0 {
			return fmt.Errorf("%w: missing %s", ErrTaskArchiveFormatMismatch, table)
		}
		res, err := tx.Exec("DELETE FROM "+table+" WHERE task_id=$1", taskID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != snapshot.DataCounts[table] {
			return fmt.Errorf("%w: %s changed during archive", ErrTaskArchiveState, table)
		}
	}
	var dependent int64
	err = tx.QueryRow(`SELECT child.id FROM task_relations relation
JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
WHERE relation.source_task_id=$1 LIMIT 1`, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDependent, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// Prevent task/asset ownership from changing while exclusivity is rechecked.
	if _, err := tx.Exec(`LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1`, strconv.FormatInt(taskID, 10)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2`, strconv.FormatInt(taskID, 10), expID); err != nil {
		return err
	}
	for _, table := range []string{"skill_usage", "tool_usage"} {
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE task_id=$1 OR exploration_id=$2`, taskID, expID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM side_question_sessions WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM findings WHERE task_id=$1`, taskID); err != nil {
		return err
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1`, []any{taskID}},
		{`DELETE FROM task_asset_links WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_llm_profiles WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM task_path_scope WHERE task_id=$1`, []any{taskID}},
		{`DELETE FROM planner_progress WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM task_constraints WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM activity WHERE exploration_id=$1`, []any{expID}},
		{`DELETE FROM exploration_nodes WHERE exploration_id=$1`, []any{expID}},
	} {
		if _, err := tx.Exec(statement.query, statement.args...); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)`, taskID); err != nil {
		return err
	}
	if len(snapshot.ExclusiveAssetIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM assets asset
WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
AND NOT EXISTS (
 SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
 JOIN tasks task ON task.exploration_id=node.exploration_id
 WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
)`, taskID, snapshot.ExclusiveAssetIDs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE explorations SET description='',goal='',status='open' WHERE id=$1`, expID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET
 name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
 company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
 first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
WHERE id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE task_archives SET
	 state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
	 original_size=$5,compressed_size=$6,data_counts=$7,aggregate_stats=$8,
	 format_version=$9,archived_at=now(),warnings='[]'
WHERE id=$1`, archiveID, ArchiveReady, archivePath, sha256, originalSize, compressedSize,
		string(countsRaw), string(statsRaw), snapshot.FormatVersion); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreTaskArchive restores PostgreSQL rows from a verified manifest. It is
// idempotent for accounting/traffic retry scenarios and returns non-fatal
// warnings for global objects that intentionally are not recreated.
func (d *DB) RestoreTaskArchive(archiveID int64, snapshot *TaskArchiveSnapshot, remainingTimeoutSeconds int64) ([]string, error) {
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, nil)
}

// RestoreTaskArchiveWithLLMRecords restores a v2 package whose heavyweight LLM
// record history is stored as a sequence of JSON objects outside manifest.json.
func (d *DB) RestoreTaskArchiveWithLLMRecords(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if llmRecords == nil {
		return nil, errors.New("nil streamed LLM record reader")
	}
	return d.restoreTaskArchive(archiveID, snapshot, remainingTimeoutSeconds, llmRecords)
}

func (d *DB) restoreTaskArchive(
	archiveID int64,
	snapshot *TaskArchiveSnapshot,
	remainingTimeoutSeconds int64,
	llmRecords io.Reader,
) ([]string, error) {
	if snapshot == nil || !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, ErrTaskArchiveFormatMismatch
	}
	streamedLLMRecords := snapshot.StreamedTables["llm_records"]
	if (len(snapshot.StreamedTables) > 0 && snapshot.FormatVersion < 2) ||
		len(snapshot.StreamedTables) > 1 ||
		(len(snapshot.StreamedTables) == 1 && streamedLLMRecords != TaskArchiveLLMRecordsPath) {
		return nil, fmt.Errorf("%w: unsupported streamed table metadata", ErrTaskArchiveFormatMismatch)
	}
	if streamedLLMRecords != "" && llmRecords == nil {
		return nil, fmt.Errorf("%w: streamed LLM records are missing", ErrTaskArchiveFormatMismatch)
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, err
	}
	var taskID, expID int64
	var state string
	var hasDreamer bool
	var pathCount sql.NullInt64
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state,
archive.data_counts ? 'task_dreamer_state', archive.data_counts->>'task_path_scope'
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state, &hasDreamer, &pathCount); err != nil {
		return nil, err
	}
	if state != Restoring || taskID != snapshot.TaskID || expID != snapshot.ExplorationID {
		return nil, fmt.Errorf("%w: restore snapshot identity/state mismatch", ErrTaskArchiveState)
	}
	// Older packages did not move path records out of the database.
	raw, present := snapshot.Tables["task_path_scope"]
	count, counted := snapshot.DataCounts["task_path_scope"]
	if pathCount.Valid || present || counted {
		if !pathCount.Valid || !present || !counted || count != pathCount.Int64 || rawRowCount(raw) != count {
			return nil, fmt.Errorf("%w: incomplete path records", ErrTaskArchiveFormatMismatch)
		}
		res, err := tx.Exec(`INSERT INTO task_path_scope
SELECT * FROM json_populate_recordset(NULL::task_path_scope,$1::json)
WHERE task_id=$2 AND review_claim='' AND review_claimed_at IS NULL`, string(raw), taskID)
		if err != nil {
			return nil, fmt.Errorf("restore path records: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != count {
			return nil, fmt.Errorf("%w: invalid path records", ErrTaskArchiveFormatMismatch)
		}
	}
	warnings := []string{}
	assetMap, assetWarnings, err := restoreArchiveAssets(tx, taskID, snapshot.Tables["assets"])
	if err != nil {
		return nil, err
	}
	warnings = append(warnings, assetWarnings...)

	// The task row exists as an archived stub. Restore its global references only
	// when the current instance still owns them; never recreate categories/profiles.
	taskRows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(taskRows) != 1 {
		return nil, fmt.Errorf("restore task row: expected one row: %w", err)
	}
	taskRow := taskRows[0]
	categoryID, _ := jsonInt64(taskRow["category_id"])
	if categoryID > 0 && !rowExists(tx, "task_categories", categoryID) {
		taskRow["category_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task category %d has been deleted; restored as uncategorized", categoryID))
	}
	companyID, _ := jsonInt64(taskRow["company_id"])
	if companyID > 0 && !rowExists(tx, "companies", companyID) {
		taskRow["company_id"] = nil
		warnings = append(warnings, fmt.Sprintf("task company %d has been deleted; company association skipped", companyID))
	}
	for _, key := range []string{"llm_profile_id", "active_llm_profile_id"} {
		profileID, _ := jsonInt64(taskRow[key])
		if profileID > 0 && !rowExists(tx, "llm_profiles", profileID) {
			taskRow[key] = nil
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; removed from the task configuration", profileID))
		}
	}
	if err := restoreExplorationStub(tx, snapshot.Tables["explorations"], expID); err != nil {
		return nil, err
	}
	if err := restoreTaskStub(tx, taskRow, taskID, remainingTimeoutSeconds); err != nil {
		return nil, err
	}
	missing := 0
	for _, table := range dreamerArchiveTables {
		raw, present := snapshot.Tables[table]
		count, counted := snapshot.DataCounts[table]
		if !present && !counted {
			missing++
			continue
		}
		if !present || !counted {
			return nil, fmt.Errorf("%w: incomplete %s", ErrTaskArchiveFormatMismatch, table)
		}
		// Restrict every row to the archived task, including its opt-in.
		query := "INSERT INTO " + table + " SELECT * FROM json_populate_recordset(NULL::" + table + ",$1::json) WHERE task_id=$2"
		if table == "task_dreamer_state" {
			query += " AND lease_token='' AND lease_until IS NULL"
		}
		res, err := tx.Exec(query, string(raw), taskID)
		if err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
		if n, err := res.RowsAffected(); err != nil || n != count {
			return nil, fmt.Errorf("%w: invalid %s rows", ErrTaskArchiveFormatMismatch, table)
		}
	}

	// Legacy archives omit the entire group, including all three counts.
	if missing != 0 && (hasDreamer || missing != len(dreamerArchiveTables)) {
		return nil, fmt.Errorf("%w: incomplete Dreamer archive", ErrTaskArchiveFormatMismatch)
	}
	if _, err := tx.Exec(`UPDATE task_dreamer_state s SET
input_tokens=s.input_tokens+(a.aggregate_stats->>'dreamer_late_input')::bigint,
output_tokens=s.output_tokens+(a.aggregate_stats->>'dreamer_late_output')::bigint
FROM task_archives a WHERE a.id=$1 AND a.task_id=s.task_id AND a.aggregate_stats ? 'dreamer_late_input'`, archiveID); err != nil {
		return nil, err
	}

	remappedTables, err := remapArchiveAssetReferences(snapshot.Tables, assetMap)
	if err != nil {
		return nil, err
	}
	remappedTables["findings"], err = normalizeArchivedFindingVersions(remappedTables["findings"])
	if err != nil {
		return nil, err
	}
	// Insert graph rows in foreign-key order. The archived stub has no graph rows,
	// so an ID conflict signals external corruption and must stop the restore.
	for _, table := range []string{"exploration_nodes", "exploration_edges", "exploration_anchors", "task_constraints", "activity"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	// Archives can predate migration 0016. Repair the graph and its digests
	// before any restored node becomes visible to readers.
	if _, err := tx.Exec(`SELECT repair_legacy_fact_captures($1)`, expID); err != nil {
		return nil, fmt.Errorf("restore fact provenance: %w", err)
	}
	if warning, err := restoreTaskRelations(tx, taskID, remappedTables["task_relations"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"side_question_sessions", "side_question_requests"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreTaskScopes(tx, remappedTables["task_scope"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	if warning, err := restoreTaskLLMProfiles(tx, remappedTables["task_llm_profiles"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	for _, table := range []string{"task_asset_links", "findings"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if err := restoreFindingRetests(tx, remappedTables["finding_retests"], snapshot.DataCounts["finding_retests"]); err != nil {
		return nil, fmt.Errorf("restore finding retests: %w", err)
	}
	if err := restoreFindingTrafficTx(tx, snapshot); err != nil {
		return nil, fmt.Errorf("restore finding traffic: %w", err)
	}
	if streamedLLMRecords != "" {
		count, err := insertArchiveJSONSequenceRows(tx, "llm_records", llmRecords)
		if err != nil {
			return nil, fmt.Errorf("restore llm_records: %w", err)
		}
		if expected := snapshot.DataCounts["llm_records"]; count != expected {
			return nil, fmt.Errorf("restore llm_records: row count %d does not match manifest %d", count, expected)
		}
	} else if err := insertArchiveRows(tx, "llm_records", remappedTables["llm_records"]); err != nil {
		return nil, fmt.Errorf("restore llm_records: %w", err)
	}
	for _, table := range []string{"llm_usage", "skill_usage", "tool_usage"} {
		if err := insertArchiveRows(tx, table, remappedTables[table]); err != nil {
			return nil, fmt.Errorf("restore %s: %w", table, err)
		}
	}
	if warning, err := restoreInterceptRows(tx, remappedTables["intercept_pending"]); err != nil {
		return nil, err
	} else {
		warnings = append(warnings, warning...)
	}
	warningsRaw, _ := json.Marshal(warnings)
	if _, err := tx.Exec(`UPDATE task_archives SET warnings=$2,phase='database_restored',progress=85,error='' WHERE id=$1`, archiveID, string(warningsRaw)); err != nil {
		return nil, err
	}
	return warnings, tx.Commit()
}

func restoreExplorationStub(tx *sql.Tx, raw json.RawMessage, expID int64) error {
	_, err := tx.Exec(`UPDATE explorations current SET
 description=archived.description,goal=archived.goal,status=archived.status,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::explorations,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, expID, string(firstArchiveRow(raw)))
	return err
}

// restoreTaskStub puts the archived task row back. A paused task gets its old
// deadline together with its old paused_at, because resuming credits the time
// since paused_at onto the deadline. Tasks paused before paused_at existed have
// no such credit, so their deadline is rebuilt from the remaining seconds.
func restoreTaskStub(tx *sql.Tx, row map[string]any, taskID, remaining int64) error {
	raw, err := json.Marshal(row)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE tasks current SET
 name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
 status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
 llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
 llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
 timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
 worker_memory_profile=COALESCE(archived.worker_memory_profile,'standard'),
 coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
 paused_at=archived.paused_at,
 deadline_at=CASE WHEN archived.paused AND archived.paused_at IS NULL AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                  ELSE archived.deadline_at END,
 deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
 created_at=archived.created_at,updated_at=archived.updated_at
FROM json_populate_record(NULL::tasks,$2::json) archived
WHERE current.id=$1 AND archived.id=$1`, taskID, string(raw), remaining)
	return err
}

func firstArchiveRow(raw json.RawMessage) json.RawMessage {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) == 0 {
		return json.RawMessage("{}")
	}
	return rows[0]
}

func decodeArchiveRows(raw json.RawMessage) ([]map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var rows []map[string]any
	if err := decoder.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}

// restoreFindingRetests puts back the retest history of the restored findings.
// The retest conversation stays in the database while the task is archived, so
// it can be gone by now. A retest that was still active cannot resume.
// Archives written before retests were included have no rows.
func restoreFindingRetests(tx *sql.Tx, raw json.RawMessage, count int64) error {
	if rawRowCount(raw) != count {
		return fmt.Errorf("%w: incomplete finding retests", ErrTaskArchiveFormatMismatch)
	}
	if count == 0 {
		return nil
	}
	// Hold the conversations, so that none is deleted between the check below
	// and the insert that refers to it.
	if _, err := tx.Exec(`SELECT id FROM conversations WHERE id IN (
 SELECT (r->>'conversation_id')::bigint FROM jsonb_array_elements($1::jsonb) r
) ORDER BY id FOR KEY SHARE`, string(raw)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO finding_retests
SELECT * FROM json_populate_recordset(NULL::finding_retests,(
 SELECT json_agg(CASE WHEN c.id IS NULL THEN jsonb_set(r,'{conversation_id}','null') ELSE r END)
 FROM jsonb_array_elements($1::jsonb) r LEFT JOIN conversations c ON c.id=(r->>'conversation_id')::bigint
))`, string(raw)); err != nil {
		return err
	}
	stopped, err := queryList(tx, scanInt64, `UPDATE finding_retests SET status='stopped', error='the task was archived during the retest', finished_at=now()
WHERE status IN ('pending','running') AND id IN (SELECT (r->>'id')::bigint FROM jsonb_array_elements($1::jsonb) r) RETURNING id`, string(raw))
	if err != nil || len(stopped) == 0 {
		return err
	}
	return settleStoppedCleanRooms(tx, "the task was archived during the run; save the report again to start another", stopped)
}

func rowExists(tx *sql.Tx, table string, id int64) bool {
	if table != "task_categories" && table != "llm_profiles" && table != "companies" && table != "tasks" && table != "assets" {
		return false
	}
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id=$1)`, id).Scan(&exists)
	return exists
}

// archiveDefaults are the columns that did not exist when older archives were
// written. json_populate_recordset inserts NULL for an absent key, bypassing the
// SQL default, and a NOT NULL column then rejects the whole restore.
var archiveDefaults = map[string]map[string]string{
	"side_question_sessions": {"memory": `{}`},
	"side_question_requests": {"context_info": `{}`},
	"findings":               {"report_state": `"none"`},
}

// fillArchiveDefaults restores the default of a column an older archive
// predates, so a restore keeps working across schema additions.
func fillArchiveDefaults(table string, raw json.RawMessage) (json.RawMessage, error) {
	defaults, ok := archiveDefaults[table]
	if !ok || len(raw) == 0 {
		return raw, nil
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		for field, def := range defaults {
			if len(row[field]) == 0 || string(row[field]) == "null" {
				row[field] = json.RawMessage(def)
			}
		}
	}
	return json.Marshal(rows)
}

func insertArchiveRows(tx *sql.Tx, table string, raw json.RawMessage) error {
	raw, err := fillArchiveDefaults(table, raw)
	if err != nil {
		return err
	}
	allowed := map[string]bool{
		"exploration_nodes": true, "exploration_edges": true, "exploration_anchors": true,
		"task_constraints": true, "activity": true, "task_asset_links": true, "findings": true,
		"llm_records": true, "llm_usage": true, "skill_usage": true, "tool_usage": true,
		"side_question_sessions": true, "side_question_requests": true,
	}
	if !allowed[table] {
		return fmt.Errorf("archive restore table %q is not allowed", table)
	}
	if rawRowCount(raw) == 0 {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO `+table+` SELECT * FROM json_populate_recordset(NULL::`+table+`,$1::json)`, string(raw))
	return err
}

func insertArchiveJSONSequenceRows(tx *sql.Tx, table string, reader io.Reader) (int64, error) {
	if table != "llm_records" {
		return 0, fmt.Errorf("archive streamed restore table %q is not allowed", table)
	}
	statement, err := tx.Prepare(`INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)`)
	if err != nil {
		return 0, err
	}
	defer statement.Close()
	decoder := json.NewDecoder(reader)
	var count int64
	for {
		var raw json.RawMessage
		if err := decoder.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, errors.New("streamed archive row must be a JSON object")
		}
		if _, err := statement.Exec(string(trimmed)); err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

func restoreArchiveAssets(tx *sql.Tx, taskID int64, raw json.RawMessage) (map[int64]int64, []string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, nil, err
	}
	mapping := make(map[int64]int64, len(rows))
	warnings := []string{}
	for _, row := range rows {
		oldID, ok := jsonInt64(row["id"])
		if !ok || oldID <= 0 {
			return nil, nil, errors.New("archived asset has invalid id")
		}
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			row["company_id"] = nil
			row["company_source"] = "explicit"
			warnings = append(warnings, fmt.Sprintf("asset %d's company %d has been deleted; restored as unaffiliated", oldID, companyID))
		}
		// Archives taken before normalizeURL stripped userinfo can hold
		// http://user:pass@host URLs. Normalise like the live upserts so the
		// restore neither stores the credential nor misses the clean row.
		if typeName, _ := row["type"].(string); typeName == "service" || typeName == "endpoint" {
			if rawURL, ok := row["url"].(string); ok {
				row["url"] = normalizeURL(rawURL)
			}
		}
		if existing, found, err := findArchiveAssetNaturalID(tx, row); err != nil {
			return nil, nil, err
		} else if found {
			mapping[oldID] = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
			continue
		}
		candidate := oldID
		if rowExists(tx, "assets", oldID) {
			if err := tx.QueryRow(`SELECT nextval(pg_get_serial_sequence('assets','id'))`).Scan(&candidate); err != nil {
				return nil, nil, err
			}
			row["id"] = candidate
			warnings = append(warnings, fmt.Sprintf("asset ID %d is already taken; restored as %d", oldID, candidate))
		}
		row["task_ids"] = mergeJSONTaskID(row["task_ids"], taskID)
		assetRaw, _ := json.Marshal(row)
		res, err := tx.Exec(`INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING`, string(assetRaw))
		if err != nil {
			return nil, nil, err
		}
		inserted, _ := res.RowsAffected()
		if inserted == 0 {
			existing, found, findErr := findArchiveAssetNaturalID(tx, row)
			if findErr != nil || !found {
				return nil, nil, errors.Join(findErr, fmt.Errorf("could not restore asset %d", oldID))
			}
			candidate = existing
			if _, err := tx.Exec(`UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2`, taskID, existing); err != nil {
				return nil, nil, err
			}
		}
		mapping[oldID] = candidate
	}
	return mapping, warnings, nil
}

func mergeJSONTaskID(value any, taskID int64) []int64 {
	out := []int64{}
	seen := map[int64]bool{}
	if values, ok := value.([]any); ok {
		for _, item := range values {
			if id, ok := jsonInt64(item); ok && id > 0 && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	if !seen[taskID] {
		out = append(out, taskID)
	}
	return out
}

func findArchiveAssetNaturalID(tx *sql.Tx, row map[string]any) (int64, bool, error) {
	typeName, _ := row["type"].(string)
	stringValue := func(key string) string {
		value, _ := row[key].(string)
		return value
	}
	var query string
	var args []any
	switch typeName {
	case "root_domain":
		query, args = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, []any{stringValue("domain")}
	case "ip":
		query, args = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, []any{stringValue("ip")}
	case "subdomain":
		query, args = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2`, []any{stringValue("domain"), stringValue("record_type")}
	case "app":
		if bundle := stringValue("bundle_id"); bundle != "" {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id=$1`, []any{bundle}
		} else {
			query, args = `SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1`, []any{stringValue("app_name")}
		}
	case "service":
		if stringValue("service_type") == "http" {
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, []any{stringValue("url")}
		} else {
			port, _ := jsonInt64(row["port"])
			query, args = `SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`, []any{stringValue("domain"), stringValue("ip"), port, stringValue("service_name")}
		}
	case "endpoint":
		query, args = `SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, []any{stringValue("url"), stringValue("method")}
	default:
		return 0, false, fmt.Errorf("unsupported archived asset type %q", typeName)
	}
	var id int64
	err := tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		if legacyURL := explicitDefaultPortURL(stringValue("url")); legacyURL != "" {
			if typeName == "service" && stringValue("service_type") == "http" {
				err = tx.QueryRow(`SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, legacyURL).Scan(&id)
			} else if typeName == "endpoint" {
				err = tx.QueryRow(`SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2`, legacyURL, stringValue("method")).Scan(&id)
			}
			if err == nil {
				if _, upErr := tx.Exec(`UPDATE assets SET url=$1 WHERE id=$2`, stringValue("url"), id); upErr != nil {
					return 0, false, upErr
				}
				return id, true, nil
			}
			if errors.Is(err, sql.ErrNoRows) {
				return 0, false, nil
			}
			return 0, false, err
		}
		return 0, false, nil
	}
	return id, err == nil, err
}

// Preserve ordinary archive rows verbatim. Older writers could store both
// their input spelling and the canonical UTC timestamp on the same intent.
func restoreIntentSchedule(payload map[string]any, open bool) (map[string]any, error) {
	for key := range payload {
		if (key != "not_before" && strings.EqualFold(key, "not_before")) ||
			(key != "not_before_unix" && strings.EqualFold(key, "not_before_unix")) {
			normalized, err := canonicalIntentSchedule(payload, true)
			if err == nil || open {
				return normalized, err
			}
			// Retain malformed inactive declarations for repair. A canonical
			// key without an epoch prevents an early claim after reopening.
			if _, ok := payload["not_before"]; !ok {
				payload["not_before"] = nil
			}
			delete(payload, "not_before_unix")
			break
		}
	}
	return payload, nil
}

func remapArchiveAssetReferences(tables map[string]json.RawMessage, mapping map[int64]int64) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage, len(tables))
	maps.Copy(out, tables)
	for _, table := range []string{"exploration_anchors", "task_asset_links"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		parentKey := "node_id"
		if table == "task_asset_links" {
			parentKey = "task_id"
		}
		type compositeKey struct {
			parent int64
			asset  int64
		}
		seen := make(map[compositeKey]int, len(rows))
		deduped := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			assetID, okAsset := jsonInt64(row["asset_id"])
			if okAsset {
				if replacement, exists := mapping[assetID]; exists {
					row["asset_id"] = replacement
					assetID = replacement
				}
			}
			parentID, okParent := jsonInt64(row[parentKey])
			if okParent && okAsset {
				k := compositeKey{parent: parentID, asset: assetID}
				if idx, dup := seen[k]; dup {
					if table == "task_asset_links" {
						// Prefer explicit provenance over a bare system row when
						// two legacy asset IDs collapse onto one canonical asset.
						prevSrc, _ := deduped[idx]["source"].(string)
						curSrc, _ := row["source"].(string)
						if (prevSrc == "" || prevSrc == "system") && curSrc != "" && curSrc != "system" {
							deduped[idx] = row
						}
					}
					continue
				}
				seen[k] = len(deduped)
			}
			deduped = append(deduped, row)
		}
		out[table], _ = json.Marshal(deduped)
	}
	for _, table := range []string{"exploration_nodes", "findings"} {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			key := "asset_ids"
			container := row
			if table == "exploration_nodes" {
				payload, ok := row["payload"].(map[string]any)
				if !ok {
					continue
				}
				if row["kind"] == KindIntent {
					payload, err = restoreIntentSchedule(payload, row["state"] == "open")
					if err != nil {
						return nil, fmt.Errorf("restore intent: %w", err)
					}
					row["payload"] = payload
				}
				container = payload
			}
			if values, ok := container[key].([]any); ok {
				seenIDs := make(map[int64]bool, len(values))
				deduped := make([]any, 0, len(values))
				for _, value := range values {
					if old, ok := jsonInt64(value); ok {
						if replacement, exists := mapping[old]; exists {
							value = replacement
							old = replacement
						}
						if seenIDs[old] {
							continue
						}
						seenIDs[old] = true
					}
					deduped = append(deduped, value)
				}
				container[key] = deduped
			}
		}
		out[table], _ = json.Marshal(rows)
	}
	return out, nil
}

func restoreTaskRelations(tx *sql.Tx, taskID int64, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, row := range rows {
		sourceID, ok := jsonInt64(row["source_task_id"])
		if !ok || !liveTaskExists(tx, sourceID) {
			warnings = append(warnings, fmt.Sprintf("source task %d is unavailable; inheritance skipped", sourceID))
			continue
		}
		created, _ := row["created_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING`, taskID, sourceID, nilIfEmptyString(created)); err != nil {
			return nil, err
		}
	}
	return warnings, nil
}

func restoreTaskScopes(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	kept := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if companyID, ok := jsonInt64(row["company_id"]); ok && companyID > 0 && !rowExists(tx, "companies", companyID) {
			warnings = append(warnings, fmt.Sprintf("company %d has been deleted; associated scope skipped", companyID))
			continue
		}
		if _, ok := row["approved_by_operator"]; !ok {
			row["approved_by_operator"] = false
		}
		if _, ok := row["port"]; !ok {
			row["port"] = 0
		}
		kept = append(kept, row)
	}
	if len(kept) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(kept)
	_, err = tx.Exec(`INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING`, string(encoded))
	return warnings, err
}

func restoreTaskLLMProfiles(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	position := 0
	for _, row := range rows {
		profileID, ok := jsonInt64(row["profile_id"])
		if !ok || !rowExists(tx, "llm_profiles", profileID) {
			warnings = append(warnings, fmt.Sprintf("LLM profile %d has been deleted; chain entry skipped", profileID))
			continue
		}
		taskID, _ := jsonInt64(row["task_id"])
		status, _ := row["status"].(string)
		lastError, _ := row["last_error"].(string)
		exhaustedAt, _ := row["exhausted_at"].(string)
		createdAt, _ := row["created_at"].(string)
		updatedAt, _ := row["updated_at"].(string)
		if _, err := tx.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
	VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
	ON CONFLICT DO NOTHING`, taskID, profileID, position, status, lastError,
			nilIfEmptyString(exhaustedAt), nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return nil, err
		}
		position++
	}
	return warnings, nil
}

func restoreInterceptRows(tx *sql.Tx, raw json.RawMessage) ([]string, error) {
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	// Existence of each referenced rule/conversation is checked once, however
	// many archived rows point at it, and each deleted reference warns once.
	exists := map[string]bool{}
	for _, row := range rows {
		// Archives predating approval snapshots lack this NOT NULL column.
		if source, _ := row["decision_source"].(string); source == "" {
			source = "unknown"
			if row["rule_id"] != nil {
				source = "rule"
			} else if reason, _ := row["reason"].(string); isModelReason(reason) {
				source = "model"
			}
			row["decision_source"] = source
		}
		// Archives predating decided_by lack this NOT NULL column too.
		if row["decided_by"] == nil {
			row["decided_by"] = ""
		}
		if status, _ := row["status"].(string); status == "pending" {
			row["status"] = "timeout"
			row["decided_by"] = "system"
			row["reason"] = "approval timed out while the task was archived"
			row["decided_at"] = time.Now().UTC()
			if audit, ok := row["audit"].(map[string]any); ok {
				audit["effective_action"] = "deny"
				audit["decision_reason"] = "approval timed out while the task was archived"
				audit["execution_status"] = "not_executed"
			}
		} else if audit, ok := row["audit"].(map[string]any); ok && audit["execution_status"] == "awaiting_result" {
			// An archived run cannot resume its former result callback.
			audit["execution_status"] = "unknown"
		}
		// A rule or conversation deleted while the task was archived leaves a
		// stale foreign key in the snapshot: inserting it as-is fails the
		// whole restore, and every retry replays the same insert. Null the
		// reference instead, mirroring ON DELETE SET NULL for rule_id and
		// preserving the audit row for conversation_id. This runs after the
		// decision_source backfill so a legacy row still records that a rule
		// made the decision even when that rule is gone.
		for _, ref := range []struct{ key, table, label string }{
			{"rule_id", "intercept_rules", "intercept rule"},
			{"conversation_id", "conversations", "conversation"},
		} {
			id, ok := jsonInt64(row[ref.key])
			if !ok || id <= 0 {
				continue
			}
			cacheKey := ref.table + "/" + strconv.FormatInt(id, 10)
			live, checked := exists[cacheKey]
			if !checked {
				var err error
				live, err = lockArchivedReference(tx, ref.table, id)
				if err != nil {
					return nil, err
				}
				exists[cacheKey] = live
				if !live {
					warnings = append(warnings, fmt.Sprintf("%s %d has been deleted; restored approval history no longer references it", ref.label, id))
				}
			}
			if !live {
				row[ref.key] = nil
			}
		}
	}
	if len(rows) == 0 {
		return warnings, nil
	}
	encoded, _ := json.Marshal(rows)
	_, err = tx.Exec(`INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)`, string(encoded))
	return warnings, err
}

// lockArchivedReference reports whether an intercept_pending foreign key
// parent (an intercept rule or a conversation) still exists, and holds it
// for the rest of the restore transaction. FOR KEY SHARE keeps the parent
// from being deleted between this check and the restore INSERT, which would
// otherwise fail the whole restore with SQLSTATE 23503, while still allowing
// concurrent shared access and non-key updates. Only sql.ErrNoRows means the
// parent is gone; any other error is a genuine query failure and propagates
// instead of being mistaken for a deleted parent.
func lockArchivedReference(tx *sql.Tx, table string, id int64) (bool, error) {
	if table != "intercept_rules" && table != "conversations" {
		return false, fmt.Errorf("unsupported archived reference table %q", table)
	}
	var lockedID int64
	err := tx.QueryRow(`SELECT id FROM `+table+` WHERE id=$1 FOR KEY SHARE`, id).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func liveTaskExists(tx *sql.Tx, id int64) bool {
	var exists bool
	_ = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists)
	return exists
}

func nilIfEmptyString(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// CompleteTaskArchiveRestore removes compact metadata after every external
// component has been verified and the package has been consumed.
func (d *DB) CompleteTaskArchiveRestore(archiveID int64) error {
	res, err := d.Exec(`DELETE FROM task_archives archive USING tasks task
WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL`, archiveID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return ErrTaskArchiveState
	}
	return nil
}

// DeleteTaskArchiveStub permanently removes the cold task after its package has
// been staged for deletion. Dependency protection is rechecked transactionally.
func (d *DB) DeleteTaskArchiveStub(archiveID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	var taskID, expID int64
	var state string
	if err := tx.QueryRow(`SELECT archive.task_id,task.exploration_id,archive.state
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 FOR UPDATE OF archive,task`, archiveID).Scan(&taskID, &expID, &state); err != nil {
		return err
	}
	if state != Deleting {
		return ErrTaskArchiveState
	}
	var dependent int64
	err = tx.QueryRow(`SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1`, archiveID, taskID).Scan(&dependent)
	if err == nil {
		return fmt.Errorf("%w: task %d", ErrTaskArchiveDeleteBlocked, dependent)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// As in DeleteTaskCascadePrepared: pins stay as revoked history.
	if err := revokeTaskPins(tx, taskID); err != nil {
		return err
	}
	if err := settleTaskTargetRequests(tx, taskID); err != nil {
		return err
	}
	if err := deleteCoverageEpochs(tx, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}

// ArchivedAggregateStats returns compact summaries used by global dashboards so
// cold data does not disappear from historical totals.
func (d *DB) ArchivedAggregateStats() ([]json.RawMessage, error) {
	return archivedAggregateStats(d)
}

func archivedAggregateStats(q rowsQuerier) ([]json.RawMessage, error) {
	rows, err := q.Query(`SELECT archive.aggregate_stats
FROM task_archives archive
JOIN tasks task ON task.id=archive.task_id
WHERE task.archived_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []json.RawMessage
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}
