package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type archiveJSONTestRows struct {
	values [][]byte
	next   int
}

func (r *archiveJSONTestRows) Next() bool {
	if r.next >= len(r.values) {
		return false
	}
	r.next++
	return true
}

func (r *archiveJSONTestRows) Scan(dest ...any) error {
	if len(dest) != 1 || r.next == 0 || r.next > len(r.values) {
		return fmt.Errorf("invalid archive test row scan")
	}
	target, ok := dest[0].(*[]byte)
	if !ok {
		return fmt.Errorf("archive test row destination is %T", dest[0])
	}
	*target = append((*target)[:0], r.values[r.next-1]...)
	return nil
}

func (r *archiveJSONTestRows) Err() error { return nil }

func TestQueryArchiveRowsStreamsJSON(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("large request/response payload ", 64*1024)
	values := make([][]byte, 2)
	var err error
	values[0], err = json.Marshal(map[string]any{"id": int64(1), "body": payload})
	if err != nil {
		t.Fatal(err)
	}
	values[1], err = json.Marshal(map[string]any{"id": int64(2), "body": "quoted: \"value\"\nline"})
	if err != nil {
		t.Fatal(err)
	}
	raw, count, err := encodeArchiveRows(&archiveJSONTestRows{values: values})
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("row count=%d, want 2", count)
	}
	var rows []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("decoded row count=%d, want 2", len(rows))
	}
	if rows[0].ID != 1 || rows[0].Body != payload || rows[1].ID != 2 || rows[1].Body != "quoted: \"value\"\nline" {
		t.Fatal("streamed rows were reordered or truncated")
	}
}

func TestWriteArchiveRowsProducesJSONSequence(t *testing.T) {
	t.Parallel()
	values := [][]byte{
		json.RawMessage(`{"id":1,"body":"first"}`),
		json.RawMessage(`{"id":2,"body":"second\\nline"}`),
	}
	var output bytes.Buffer
	count, err := writeArchiveRows(&archiveJSONTestRows{values: values}, &output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("streamed row count=%d, want 2", count)
	}
	decoder := json.NewDecoder(&output)
	for wantID := int64(1); wantID <= 2; wantID++ {
		var row struct {
			ID int64 `json:"id"`
		}
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.ID != wantID {
			t.Fatalf("streamed row id=%d, want %d", row.ID, wantID)
		}
	}
}

func TestTaskArchiveFormatCompatibility(t *testing.T) {
	t.Parallel()
	for _, version := range []int{TaskArchiveLegacyFormatVersion, TaskArchiveFormatVersion} {
		if !IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be supported", version)
		}
	}
	for _, version := range []int{0, TaskArchiveFormatVersion + 1} {
		if IsTaskArchiveFormatSupported(version) {
			t.Fatalf("archive format %d should be rejected", version)
		}
	}
	invalidSnapshots := []*TaskArchiveSnapshot{
		{FormatVersion: TaskArchiveLegacyFormatVersion, StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath}},
		{FormatVersion: TaskArchiveFormatVersion, StreamedTables: map[string]string{"unknown": "database/unknown.ndjson"}},
	}
	for _, snapshot := range invalidSnapshots {
		if _, err := (&DB{}).RestoreTaskArchive(1, snapshot, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("invalid streamed table metadata returned %v", err)
		}
	}
}

func TestPathScopeLegacyArchive(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	id, snapshot, records := archiveTargetTask(t, d, task.ID)
	if _, err := d.Assets().AddAgentPathScope(task.ID, "/srv/late", "read", "late"); !errors.Is(err, ErrPathScopeTaskNotFound) {
		t.Fatalf("write to archived task: %v", err)
	}
	// Earlier archives left the records on the task stub.
	delete(snapshot.Tables, "task_path_scope")
	delete(snapshot.DataCounts, "task_path_scope")
	if _, err := d.Exec(`UPDATE task_archives SET data_counts=data_counts-'task_path_scope' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_path_scope (task_id,path,access) VALUES ($1,'/srv/legacy','read')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if job, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || job == nil || job.ID != id {
		t.Fatalf("restore claim = %+v, %v", job, err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snapshot, 0, records); err != nil {
		t.Fatal(err)
	}
	var path string
	if err := d.QueryRow(`SELECT path FROM task_path_scope WHERE task_id=$1`, task.ID).Scan(&path); err != nil || path != "/srv/legacy" {
		t.Fatalf("legacy path = %q, %v", path, err)
	}
}

func TestTaskArchiveLegacyWorkerMemoryProfile(t *testing.T) {
	d := openTargetDB(t)
	task := targetTask(t, d, TaskCreateOptions{})
	id, snapshot, records := archiveTargetTask(t, d, task.ID)
	// Pre-profile archives have no worker_memory_profile on the task row.
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(snapshot.Tables["tasks"], &rows); err != nil || len(rows) != 1 {
		t.Fatalf("archived tasks: %v", err)
	}
	delete(rows[0], "worker_memory_profile")
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.Tables["tasks"] = raw
	if _, err := d.Exec(`UPDATE tasks SET worker_memory_profile='heavy' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if job, err := d.ClaimTaskArchiveJob(t.Context()); err != nil || job == nil || job.ID != id {
		t.Fatalf("restore claim = %+v, %v", job, err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snapshot, 0, records); err != nil {
		t.Fatal(err)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil || live.WorkerMemoryProfile != "standard" {
		t.Fatalf("legacy archive should restore as standard: %+v, %v", live, err)
	}
}

func TestTaskArchiveDatabaseRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	branches := 2
	task, err := d.CreateTaskWithOptions("archive database roundtrip", "restore exact graph", TaskCreateOptions{Name: "cold task", WorkerMemoryProfile: "heavy", Launch: TaskLaunchOptions{BootstrapGraceSeconds: 120, HypothesisBranches: &branches}})
	if err != nil {
		t.Fatal(err)
	}
	var companyID, llmProfileID int64
	if err := d.QueryRow(`INSERT INTO companies(name,nkey) VALUES($1,$2) RETURNING id`,
		fmt.Sprintf("archive-company-%d", task.ID), fmt.Sprintf("archive-company-%d", task.ID)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model) VALUES($1,'openai','archive-model') RETURNING id`,
		fmt.Sprintf("archive-chain-%d", task.ID)).Scan(&llmProfileID); err != nil {
		t.Fatal(err)
	}
	exhaustedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	chainCreatedAt := exhaustedAt.Add(-time.Hour)
	if _, err := d.Exec(`UPDATE tasks SET company_id=$2,llm_profile_id=$3,active_llm_profile_id=$3 WHERE id=$1`, task.ID, companyID, llmProfileID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
VALUES($1,$2,0,'quota_exhausted','balance exhausted',$3,$4,$3)`, task.ID, llmProfileID, exhaustedAt, chainCreatedAt); err != nil {
		t.Fatal(err)
	}
	var assetID, findingID int64
	defer func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1 OR exploration_id=$2`, fmt.Sprint(task.ID), task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID))
		_, _ = d.Exec(`DELETE FROM skill_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE task_id=$1 OR exploration_id=$2`, task.ID, task.ExplorationID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		if findingID != 0 {
			_, _ = d.DeleteFinding(findingID)
		}
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
		if assetID != 0 {
			_, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
		}
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, llmProfileID)
		_, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, companyID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	assetID, err = d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("archive-%d.example", task.ID), TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	// Older archives can contain a capture ID from another task. Retain the
	// independent activity link and unrelated fact fields on restore.
	legacyFactID := insertFactCaptureFixture(t, d, task.ExplorationID, KindFact, "confirmed", legacyFactCaptureFixture)
	strayFactID := insertFactCaptureFixture(t, d, task.ExplorationID, KindFact, "confirmed", strayFactCaptureFixture)
	staleDigestID, err := store.AddDigest(map[string]any{"body": "old capture classification"}, []int64{strayFactID})
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := store.AddNode(KindFact, map[string]any{"summary": "archived fact", "asset_ids": []int64{assetID}}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Anchor(nodeID, assetID); err != nil {
		t.Fatal(err)
	}
	profileName := fmt.Sprintf("archive-profile-%d", task.ID)
	skillName := fmt.Sprintf("archive-skill-%d", task.ID)
	toolName := fmt.Sprintf("archive-tool-%d", task.ID)
	vulnclass := fmt.Sprintf("archive-vuln-%d", task.ID)
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: fmt.Sprint(task.ID), ExplorationID: task.ExplorationID, Worker: "worker", Model: "test", ProfileName: profileName, InputTokens: 11, OutputTokens: 7}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertSkillUsage(&SkillUsage{Skill: skillName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID, Found: true}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: toolName, AgentKey: "worker", TaskID: task.ID, ExplorationID: task.ExplorationID}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertLLMRecord(&LLMRecord{
		TaskID: fmt.Sprint(task.ID), Model: "archive-model", SessionID: "archive-session",
		Status: "ok", RawRequest: strings.Repeat("request", 1024), RawResponse: strings.Repeat("response", 1024),
	}); err != nil {
		t.Fatal(err)
	}
	if findingID, err = d.AddFinding(task.ID, nodeID, vulnclass, "archive finding", SeverityCritical, "summary", "evidence", "worker", []int64{assetID}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_state(task_id,enabled,passes_today,input_tokens,output_tokens,cursor_id,lease_token,lease_until)
VALUES ($1,true,3,17,23,9007199254740993,'expired-fixture',now()-interval '1 hour')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_activity(task_id,activity_id) VALUES ($1,9007199254740993)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_batches(task_id,input_hash,payload,record_ids)
VALUES ($1,repeat('a',64),'{"proposals":[{"text":"preserved note"}]}',ARRAY[9007199254740995])`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_path_scope
		(task_id,path,access,request_reason,decision_audit,review_claim,review_claimed_at)
		VALUES ($1,'/srv/example','read','original','{"action":"pending"}','old-claim',now())`, task.ID); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if archive.Storage != "" {
		t.Fatalf("queued archive without a location has storage %q", archive.Storage)
	}
	encoded, err := json.Marshal(archive)
	if err != nil || bytes.Contains(encoded, []byte(`"storage"`)) {
		t.Fatalf("unknown storage must be omitted from JSON: %s, %v", encoded, err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.StreamedTables["llm_records"] != TaskArchiveLLMRecordsPath || snapshot.DataCounts["llm_records"] != 1 {
		t.Fatalf("unexpected streamed LLM metadata: paths=%v counts=%v", snapshot.StreamedTables, snapshot.DataCounts)
	}
	if rawRowCount(snapshot.Tables["llm_records"]) != 0 {
		t.Fatal("streamed LLM records were also retained in manifest memory")
	}
	if snapshot.DataCounts["assets"] != 1 || snapshot.DataCounts["exploration_nodes"] < 2 {
		t.Fatalf("unexpected snapshot counts: %#v", snapshot.DataCounts)
	}
	dreamerTables := []string{"task_dreamer_state", "task_dreamer_activity", "task_dreamer_batches"}
	for _, table := range dreamerTables {
		if snapshot.DataCounts[table] != 1 || rawRowCount(snapshot.Tables[table]) != 1 {
			t.Errorf("missing archive data for %s", table)
		}
	}
	if bytes.Contains(snapshot.Tables["task_dreamer_state"], []byte("expired-fixture")) {
		t.Fatal("archive retained a lease")
	}
	if snapshot.DataCounts["task_path_scope"] != 1 || bytes.Contains(snapshot.Tables["task_path_scope"], []byte("old-claim")) {
		t.Fatal("expected one archived path record without its transient claim")
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET input_tokens=18 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatal("compacted a stale archive", err)
	}
	llmRecords.Reset()
	snapshot, err = d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_path_scope SET request_reason='updated' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("stale path data: %v", err)
	}
	llmRecords.Reset()
	snapshot, err = d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	for _, table := range append(dreamerTables, "task_path_scope") {
		var n int
		if err := d.QueryRow("SELECT count(*) FROM "+table+" WHERE task_id=$1", task.ID).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s retained %d rows after compaction: %v", table, n, err)
		}
	}
	late := DreamerClaim{TaskID: task.ID, Token: "expired-fixture", InputTokens: 7, OutputTokens: 9}
	if err := d.FinishDreamerAttempt(t.Context(), late, "canceled"); err != nil {
		t.Error("usage after archive", err)
	}
	if err := d.FinishDreamerAttempt(t.Context(), late, "commit_unknown"); err == nil {
		t.Error("ambiguous commit charged twice")
	}
	var nodes, assets, usage int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes != 0 || assets != 0 || usage != 0 {
		t.Fatalf("hot compaction left nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady || ready.Storage != "local" {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	var stats map[string]any
	if err := json.Unmarshal(ready.AggregateStats, &stats); err != nil {
		t.Fatal(err)
	}
	if _, ok := stats["tokens"]; !ok {
		t.Fatalf("archive token summary missing: %#v", stats)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	pathRows := snapshot.Tables["task_path_scope"]
	delete(snapshot.Tables, "task_path_scope")
	delete(snapshot.DataCounts, "task_path_scope")
	if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snapshot, 0, bytes.NewReader(llmRecords.Bytes())); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
		t.Fatalf("missing path records: %v", err)
	}
	snapshot.Tables["task_path_scope"] = pathRows
	snapshot.DataCounts["task_path_scope"] = 1
	activityRows := snapshot.Tables["task_dreamer_activity"]
	delete(snapshot.Tables, "task_dreamer_activity")
	for _, dropCount := range []bool{false, true} {
		if dropCount {
			delete(snapshot.DataCounts, "task_dreamer_activity")
		}
		if _, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snapshot, 0, bytes.NewReader(llmRecords.Bytes())); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("incomplete Dreamer archive (missing count=%v): %v", dropCount, err)
		}
	}
	snapshot.DataCounts["task_dreamer_activity"] = 1
	snapshot.Tables["task_dreamer_activity"] = activityRows
	// Restore from the manifest even if the retained stub lost its profile.
	if _, err := d.Exec(`UPDATE tasks SET worker_memory_profile='standard' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	warnings, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	)
	if err != nil {
		t.Fatal(err)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(warning, fmt.Sprintf("task company %d has been deleted", companyID)) {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("missing deleted company warning: %v", warnings)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	if live.Name != "cold task" || !live.Paused || live.WorkerMemoryProfile != "heavy" {
		t.Fatalf("restored task metadata mismatch: %+v", live)
	}
	var restored int
	if err := d.QueryRow(`SELECT count(*) FROM task_path_scope
		WHERE task_id=$1 AND path='/srv/example' AND access='read' AND request_reason='updated'
		AND decision_audit->>'action'='pending' AND reviewed_at IS NULL AND decided_by=''
		AND NOT approved_by_operator AND review_claim='' AND review_claimed_at IS NULL`, task.ID).Scan(&restored); err != nil || restored != 1 {
		t.Fatalf("restored path records = %d, err = %v", restored, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_state s
JOIN task_dreamer_activity a USING(task_id) JOIN task_dreamer_batches b USING(task_id)
WHERE s.task_id=$1 AND s.enabled AND s.passes_today=3 AND s.input_tokens=25 AND s.output_tokens=32
AND s.cursor_id=9007199254740993 AND a.activity_id=9007199254740993 AND s.lease_token='' AND s.lease_until IS NULL
AND b.payload->'proposals'->0->>'text'='preserved note' AND b.record_ids[1]=9007199254740995`, task.ID).Scan(&restored); err != nil || restored != 1 {
		t.Fatalf("restored Dreamer data mismatch: %d, %v", restored, err)
	}
	assertFactCaptureFixture(t, d, legacyFactID, repairedFactCaptureFixture, 1)
	assertFactCaptureFixture(t, d, strayFactID, repairedStrayFactCaptureFixture, 1)
	digest, err := store.GetNode(staleDigestID)
	if err != nil || digest == nil || digest.State != StateDigestSuperseded {
		t.Fatalf("restored stale digest = %+v: %v", digest, err)
	}
	if opts, err := store.LaunchOptions(t.Context()); err != nil || opts.BootstrapGraceSeconds != 120 || opts.HypothesisBranches == nil || *opts.HypothesisBranches != 2 {
		t.Fatalf("restored launch options = %+v: %v", opts, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE id=$1 AND $2=ANY(task_ids)`, assetID, task.ID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE task_id=$1`, fmt.Sprint(task.ID)).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if nodes < 2 || assets != 1 || usage != 1 {
		t.Fatalf("restore incomplete nodes=%d assets=%d usage=%d", nodes, assets, usage)
	}
	var restoredRawRequest, restoredRawResponse string
	if err := d.QueryRow(`SELECT COALESCE(raw_request,''),COALESCE(raw_response,'') FROM llm_records WHERE task_id=$1`, fmt.Sprint(task.ID)).
		Scan(&restoredRawRequest, &restoredRawResponse); err != nil {
		t.Fatal(err)
	}
	if restoredRawRequest != strings.Repeat("request", 1024) || restoredRawResponse != strings.Repeat("response", 1024) {
		t.Fatal("restored streamed LLM record body was truncated")
	}
	var restoredCompanyID *int64
	var restoredStatus, restoredError string
	var restoredExhaustedAt, restoredCreatedAt time.Time
	if err := d.QueryRow(`SELECT company_id FROM tasks WHERE id=$1`, task.ID).Scan(&restoredCompanyID); err != nil {
		t.Fatal(err)
	}
	if restoredCompanyID != nil {
		t.Fatalf("deleted legacy company restored as %v", *restoredCompanyID)
	}
	if err := d.QueryRow(`SELECT status,COALESCE(last_error,''),exhausted_at,created_at FROM task_llm_profiles WHERE task_id=$1 AND profile_id=$2`,
		task.ID, llmProfileID).Scan(&restoredStatus, &restoredError, &restoredExhaustedAt, &restoredCreatedAt); err != nil {
		t.Fatal(err)
	}
	if restoredStatus != "quota_exhausted" || restoredError != "balance exhausted" ||
		!restoredExhaustedAt.Equal(exhaustedAt) || !restoredCreatedAt.Equal(chainCreatedAt) {
		t.Fatalf("LLM chain state/time mismatch: status=%s error=%q exhausted=%s created=%s",
			restoredStatus, restoredError, restoredExhaustedAt, restoredCreatedAt)
	}
	assertArchiveGlobalStats(t, d, profileName, skillName, toolName, vulnclass)
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}

func TestTaskArchiveBlockersIgnoreQueuedDependents(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	source, err := d.CreateTaskWithOptions("archive blocker source", "source", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dependent, err := d.CreateTaskWithOptions("archive blocker dependent", "dependent", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id IN ($1,$2)`, source.ID, dependent.ID)
		_ = d.DeleteTask(dependent.ID)
		_ = d.DeleteTask(source.ID)
	}()

	blockers, err := d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blockers[source.ID] != dependent.ID {
		t.Fatalf("source blocker=%d, want dependent %d", blockers[source.ID], dependent.ID)
	}
	assertPerTaskBlockers(t, d, blockers, map[int64]int64{source.ID: dependent.ID, dependent.ID: 0})
	if err := d.SetPaused(dependent.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(dependent.ID); err != nil {
		t.Fatal(err)
	}
	blockers, err = d.TaskArchiveBlockers()
	if err != nil {
		t.Fatal(err)
	}
	if blocker := blockers[source.ID]; blocker != 0 {
		t.Fatalf("queued dependent must not block source, got %d", blocker)
	}
	assertPerTaskBlockers(t, d, blockers, map[int64]int64{source.ID: 0, dependent.ID: 0})
}

// assertPerTaskBlockers checks TaskArchiveBlocker against the expected blocker
// of each task and against the global TaskArchiveBlockers map.
func assertPerTaskBlockers(t *testing.T, d *DB, global map[int64]int64, want map[int64]int64) {
	t.Helper()
	for taskID, wantBlocker := range want {
		got, err := d.TaskArchiveBlocker(taskID)
		if err != nil {
			t.Fatal(err)
		}
		if got != wantBlocker {
			t.Fatalf("TaskArchiveBlocker(%d)=%d, want %d", taskID, got, wantBlocker)
		}
		if got != global[taskID] {
			t.Fatalf("TaskArchiveBlocker(%d)=%d, TaskArchiveBlockers()[%d]=%d", taskID, got, taskID, global[taskID])
		}
	}
}

func TestRecoverInterruptedArchiveRequiresManualRetry(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("interrupted archive", "must not restart automatically", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase='snapshot_database',progress=10 WHERE id=$1`, queued.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverTaskArchiveJobs(); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetTaskArchive(queued.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || recovered.State != ArchiveFailed || recovered.Phase != "interrupted" || recovered.Error == "" {
		t.Fatalf("recovered archive=%+v, want explicit-retry failure", recovered)
	}
}

func assertArchiveGlobalStats(t *testing.T, d *DB, profileName, skillName, toolName, vulnclass string) {
	t.Helper()
	profiles, err := d.UsageByProfile()
	if err != nil {
		t.Fatal(err)
	}
	matchedProfile := false
	for _, profile := range profiles {
		if profile.ProfileName != profileName {
			continue
		}
		matchedProfile = true
		if profile.Calls != 1 || profile.Tasks != 1 || profile.InputTokens != 11 || profile.OutputTokens != 7 {
			t.Fatalf("archive profile aggregate double-counted or missing: %+v", profile)
		}
	}
	if !matchedProfile {
		t.Fatalf("archive profile aggregate %q missing", profileName)
	}
	skills, err := d.SkillStats()
	if err != nil {
		t.Fatal(err)
	}
	matchedSkill := false
	for _, skill := range skills {
		if skill.Skill == skillName {
			matchedSkill = skill.Calls == 1 && skill.Tasks == 1
		}
	}
	if !matchedSkill {
		t.Fatalf("archive skill aggregate %q missing or double-counted: %+v", skillName, skills)
	}
	tools, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if tools[toolName] != 1 {
		t.Fatalf("archive tool aggregate %q=%d, want 1", toolName, tools[toolName])
	}
	findings, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	foundClass := false
	for _, item := range findings.VulnClasses {
		if item == vulnclass {
			foundClass = true
		}
	}
	if !foundClass {
		t.Fatalf("archive finding class %q missing", vulnclass)
	}
}

// An archive written before report_state existed restores with the column's
// default instead of failing on the NOT NULL constraint.
func TestFillArchiveDefaults(t *testing.T) {
	t.Parallel()
	raw := json.RawMessage(`[{"id":1,"summary":"old"},{"id":2,"report_state":null},{"id":3,"report_state":"submitted"}]`)
	out, err := fillArchiveDefaults("findings", raw)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(out, &rows); err != nil {
		t.Fatal(err)
	}
	want := []string{`"none"`, `"none"`, `"submitted"`}
	for i, row := range rows {
		if string(row["report_state"]) != want[i] {
			t.Fatalf("row %d report_state=%s, want %s", i, row["report_state"], want[i])
		}
	}

	// Side memory keeps its own default, and other tables pass through.
	out, err = fillArchiveDefaults("side_question_sessions", json.RawMessage(`[{"id":1}]`))
	if err != nil || !strings.Contains(string(out), `"memory":{}`) {
		t.Fatalf("side memory default missing: %s err=%v", out, err)
	}
	in := json.RawMessage(`[{"id":1}]`)
	out, err = fillArchiveDefaults("activity", in)
	if err != nil || string(out) != string(in) {
		t.Fatalf("activity changed: %s err=%v", out, err)
	}
}

// FailTaskArchiveJob fails a job that is still running. A failure reported after
// the archive committed (the worker recovers a panic in the cleanup that follows
// the commit) must not turn a ready archive into archive_failed: it could then
// be neither restored nor deleted.
func TestFailTaskArchiveJobKeepsCommittedState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("late archive failure", "must stay ready", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ state, want string }{{Archiving, ArchiveFailed}, {ArchiveReady, ArchiveReady}} {
		if _, err := d.Exec(`UPDATE task_archives SET state=$2,error='' WHERE id=$1`, queued.ID, c.state); err != nil {
			t.Fatal(err)
		}
		if err := d.FailTaskArchiveJob(queued.ID, Archiving, errors.New("late failure")); err != nil {
			t.Fatal(err)
		}
		item, err := d.GetTaskArchive(queued.ID)
		if err != nil || item == nil {
			t.Fatalf("archive %d: %v", queued.ID, err)
		}
		if item.State != c.want || (c.want == ArchiveFailed) != (item.Error == "late failure") {
			t.Fatalf("failing a job in state %s: state=%s error=%q, want state %s", c.state, item.State, item.Error, c.want)
		}
	}
}
