package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func taskStr(s string) *string { return &s }

func taskMustCreate(t *testing.T, p taskPatch) TaskEngagement {
	t.Helper()
	e, err := taskCreate(p)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return e
}

func taskStored(t *testing.T, id string) TaskEngagement {
	t.Helper()
	list, err := loadTasks()
	if err != nil {
		t.Fatal(err)
	}
	i := taskFind(list, id)
	if i < 0 {
		t.Fatalf("engagement %s not stored", id)
	}
	return list[i]
}

func taskFinding(t *testing.T, title, severity, status string) int64 {
	t.Helper()
	f := &db.Finding{Title: title, Severity: severity, Status: status, Host: "app.example.test"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if f.ID == 0 {
		t.Fatal("finding id not set")
	}
	return f.ID
}

func taskIsInputErr(err error) bool {
	var input taskInputError
	return errors.As(err, &input)
}

func TestTaskCreateDefaultsAndStatusDates(t *testing.T) {
	withTestSQLite(t)
	today := taskNow().Format("2006-01-02")

	if _, err := taskCreate(taskPatch{}); !taskIsInputErr(err) {
		t.Fatalf("create without a name = %v, want an input error", err)
	}
	e := taskMustCreate(t, taskPatch{Name: taskStr("  Acme Corp  ")})
	if e.Name != "Acme Corp" || e.Status != "not_started" || e.Priority != "normal" || e.Platform != "other" ||
		len(e.Checklist) != len(taskDefaultChecklist) || e.StartDate != "" || e.ID == "" {
		t.Fatalf("defaults = %+v", e)
	}
	if len(e.Entries) != 1 || e.Entries[0].Kind != "event" || e.Entries[0].Text != "Created" {
		t.Fatalf("timeline = %+v", e.Entries)
	}

	started := taskMustCreate(t, taskPatch{Name: taskStr("Beta"), Status: taskStr("in_progress"), Platform: taskStr("H1")})
	if started.Status != "in_progress" || started.StartDate != today || started.Platform != "h1" {
		t.Fatalf("started = %+v", started)
	}
	if got := started.Entries[len(started.Entries)-1].Text; got != "Moved to In progress" {
		t.Fatalf("last event = %q", got)
	}

	// done stamps the done date; reopening clears it; the start date stays.
	done, err := taskUpdate(started.ID, taskPatch{Status: taskStr("done")})
	if err != nil || done.DoneDate != today || done.StartDate != today {
		t.Fatalf("done = %+v %v", done, err)
	}
	reopened, err := taskUpdate(started.ID, taskPatch{Status: taskStr("on_hold")})
	if err != nil || reopened.DoneDate != "" || reopened.Status != "on_hold" {
		t.Fatalf("reopened = %+v %v", reopened, err)
	}
	// A status the card already has records nothing.
	before := len(reopened.Entries)
	same, _ := taskUpdate(started.ID, taskPatch{Status: taskStr("on_hold")})
	if len(same.Entries) != before {
		t.Fatal("an unchanged status was logged")
	}
}

func TestTaskValidationLeavesStoredCardUnchanged(t *testing.T) {
	withTestSQLite(t)
	e := taskMustCreate(t, taskPatch{Name: taskStr("Gamma"), ProgramURL: taskStr("https://hackerone.com/gamma")})
	tooMany := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	for name, p := range map[string]taskPatch{
		"empty name":     {Name: taskStr("  ")},
		"bad platform":   {Platform: taskStr("myspace")},
		"bad status":     {Status: taskStr("finished")},
		"bad priority":   {Priority: taskStr("urgent")},
		"javascript url": {ProgramURL: taskStr("javascript:alert(1)")},
		"ftp url":        {ProgramURL: taskStr("ftp://example.test/")},
		"hostless url":   {ProgramURL: taskStr("https://")},
		"bad due date":   {DueDate: taskStr("05/12/2026")},
		"bad start date": {StartDate: taskStr("2026-13-40")},
		"too many tags":  {Tags: &tooMany},
		"finding zero":   {FindingIDs: &[]int64{0}},
	} {
		// A valid change alongside the bad one must not be saved either.
		p.Priority = func() *string {
			if p.Priority != nil {
				return p.Priority
			}
			return taskStr("high")
		}()
		if _, err := taskUpdate(e.ID, p); !taskIsInputErr(err) {
			t.Errorf("%s: err = %v, want an input error", name, err)
		}
	}
	stored := taskStored(t, e.ID)
	if stored.Name != "Gamma" || stored.Priority != "normal" || stored.ProgramURL != "https://hackerone.com/gamma" {
		t.Fatalf("a rejected update changed the card: %+v", stored)
	}
	if _, err := taskUpdate("nope", taskPatch{Name: taskStr("x")}); !errors.Is(err, errTaskNotFound) {
		t.Fatalf("unknown id = %v", err)
	}
	// Clearing optional fields is allowed.
	cleared, err := taskUpdate(e.ID, taskPatch{ProgramURL: taskStr(""), DueDate: taskStr(""), Platform: taskStr("")})
	if err != nil || cleared.ProgramURL != "" || cleared.Platform != "other" {
		t.Fatalf("clear = %+v %v", cleared, err)
	}
	tags := []string{" web ", "WEB", "api", ""}
	tagged, err := taskUpdate(e.ID, taskPatch{Tags: &tags})
	if err != nil || strings.Join(tagged.Tags, ",") != "web,api" {
		t.Fatalf("tags = %v %v", tagged.Tags, err)
	}
}

func TestTaskFindingsResolveLive(t *testing.T) {
	withTestSQLite(t)
	high := taskFinding(t, "IDOR on invoices", "high", "validated")
	low := taskFinding(t, "Verbose error", "low", "submitted")

	if _, err := taskCreate(taskPatch{Name: taskStr("Delta"), FindingIDs: &[]int64{high, 999999}}); !taskIsInputErr(err) || !strings.Contains(err.Error(), "#999999") {
		t.Fatalf("missing finding = %v", err)
	}
	e := taskMustCreate(t, taskPatch{Name: taskStr("Delta"), FindingIDs: &[]int64{high, high}})
	if len(e.FindingIDs) != 1 {
		t.Fatalf("ids not deduplicated: %v", e.FindingIDs)
	}
	linked, err := taskLinkFindings(e.ID, []int64{low})
	if err != nil || len(linked.FindingIDs) != 2 {
		t.Fatalf("link = %v %v", linked.FindingIDs, err)
	}
	if last := linked.Entries[len(linked.Entries)-1]; last.Kind != "event" || !strings.Contains(last.Text, "#") {
		t.Fatalf("link event = %+v", last)
	}

	v := taskViewOf(linked)
	if len(v.Findings) != 2 || v.Findings[0].Title != "IDOR on invoices" || v.Findings[0].Severity != "high" ||
		v.Findings[0].Stage != "reportable" || v.Findings[1].Stage != "reported" || v.Reportable != 1 {
		t.Fatalf("findings view = %+v", v.Findings)
	}

	// A finding deleted later stays listed, marked missing, and the board still loads.
	if _, err := db.DeleteFindings([]int64{low}); err != nil {
		t.Fatal(err)
	}
	v = taskViewOf(taskStored(t, e.ID))
	if !v.Findings[1].Missing || v.Findings[1].ID != low {
		t.Fatalf("deleted finding = %+v", v.Findings[1])
	}
}

func TestTaskNotesTimeline(t *testing.T) {
	withTestSQLite(t)
	e := taskMustCreate(t, taskPatch{Name: taskStr("Epsilon")})
	if _, err := taskAddNote(e.ID, "   "); !taskIsInputErr(err) {
		t.Fatalf("empty note = %v", err)
	}
	if _, err := taskAddNote(e.ID, strings.Repeat("x", tasksMaxNoteLen+1)); !taskIsInputErr(err) {
		t.Fatalf("long note = %v", err)
	}
	withNote, err := taskAddNote(e.ID, "Found /api/v2 with no auth, see #12")
	if err != nil {
		t.Fatal(err)
	}
	note := withNote.Entries[len(withNote.Entries)-1]
	if note.Kind != "note" || note.ID == "" || note.At == "" {
		t.Fatalf("note = %+v", note)
	}
	if taskViewOf(withNote).Notes != 1 {
		t.Fatal("note count")
	}
	gone, err := taskDeleteEntry(e.ID, note.ID)
	if err != nil || len(gone.Entries) != len(withNote.Entries)-1 {
		t.Fatalf("delete note = %v", err)
	}
	if _, err := taskDeleteEntry(e.ID, "missing"); !taskIsInputErr(err) {
		t.Fatalf("delete unknown note = %v", err)
	}

	// At the cap the oldest event makes room for a note; notes are never dropped.
	full := TaskEngagement{}
	now := taskNow()
	for i := 0; i < tasksMaxEntries; i++ {
		kind := "note"
		if i == 3 {
			kind = "event"
		}
		full.Entries = append(full.Entries, TaskEntry{ID: taskNewID(), Kind: kind, Text: "x"})
	}
	if err := taskAddEntry(&full, "note", "new", now); err != nil || len(full.Entries) != tasksMaxEntries {
		t.Fatalf("note at cap = %v (%d)", err, len(full.Entries))
	}
	for _, x := range full.Entries {
		if x.Kind == "event" {
			t.Fatal("the event was not the one dropped")
		}
	}
	if err := taskAddEntry(&full, "note", "one more", now); !taskIsInputErr(err) {
		t.Fatalf("note on a full timeline = %v", err)
	}
	if err := taskAddEntry(&full, "event", "ignored", now); err != nil || len(full.Entries) != tasksMaxEntries {
		t.Fatalf("event on a full timeline = %v", err)
	}
}

func TestTaskViewsBadgesStatsAndOrder(t *testing.T) {
	withTestSQLite(t)
	now := taskNow()
	old := now.Add(-8 * 24 * time.Hour).Format(time.RFC3339)
	yesterday := now.Add(-24 * time.Hour).Format("2006-01-02")
	tomorrow := now.Add(24 * time.Hour).Format("2006-01-02")
	list := []TaskEngagement{
		{ID: "a", Name: "low later", Status: "not_started", Priority: "low", UpdatedAt: now.Format(time.RFC3339)},
		{ID: "b", Name: "stale", Status: "in_progress", Priority: "normal", UpdatedAt: old},
		{ID: "c", Name: "overdue", Status: "in_progress", Priority: "high", DueDate: yesterday, UpdatedAt: now.Format(time.RFC3339)},
		{ID: "d", Name: "done late", Status: "done", Priority: "high", DueDate: yesterday, UpdatedAt: old},
		{ID: "e", Name: "high soon", Status: "on_hold", Priority: "high", DueDate: tomorrow, UpdatedAt: now.Format(time.RFC3339)},
	}
	views, stats := taskViews(list, now)
	var order []string
	byID := map[string]taskView{}
	for _, v := range views {
		order = append(order, v.ID)
		byID[v.ID] = v
	}
	if strings.Join(order, "") != "cdeba" {
		t.Fatalf("order = %v", order)
	}
	if !byID["b"].Stale || byID["d"].Stale || !byID["c"].Overdue || byID["d"].Overdue || byID["e"].Overdue {
		t.Fatalf("badges = %+v", byID)
	}
	if stats.ByStatus["in_progress"] != 2 || stats.ByStatus["done"] != 1 || stats.Overdue != 1 || stats.Stale != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func taskRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/tasks", apiListTasks)
	r.POST("/api/tasks", apiCreateTask)
	r.GET("/api/tasks/programs", apiTaskProgramSuggest)
	r.POST("/api/tasks/:id", apiUpdateTask)
	r.POST("/api/tasks/:id/delete", apiDeleteTask)
	r.POST("/api/tasks/:id/notes", apiAddTaskNote)
	r.POST("/api/tasks/:id/notes/:entry/delete", apiDeleteTaskNote)
	return r
}

func taskDo(t *testing.T, r *gin.Engine, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestTaskHTTPFlow(t *testing.T) {
	withTestSQLite(t)
	r := taskRouter()
	code, out := taskDo(t, r, http.MethodPost, "/api/tasks", `{"name":"Zeta","platform":"ywh","program_url":"https://yeswehack.com/programs/zeta","status":"in_progress"}`)
	if code != http.StatusOK {
		t.Fatalf("create = %d %v", code, out)
	}
	task := out["task"].(map[string]any)
	id := task["id"].(string)
	if task["status"] != "in_progress" || task["findings"] == nil {
		t.Fatalf("created = %v", task)
	}
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks", `{"name":"x","status":"bogus"}`); code != http.StatusBadRequest {
		t.Fatalf("bad create = %d", code)
	}
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks", `not json`); code != http.StatusBadRequest {
		t.Fatalf("bad json = %d", code)
	}
	if code, out := taskDo(t, r, http.MethodPost, "/api/tasks/"+id, `{"priority":"high","due_date":"2027-01-31"}`); code != http.StatusOK || out["task"].(map[string]any)["priority"] != "high" {
		t.Fatalf("update = %d %v", code, out)
	}
	code, out = taskDo(t, r, http.MethodPost, "/api/tasks/"+id+"/notes", `{"text":"started recon"}`)
	if code != http.StatusOK || out["task"].(map[string]any)["notes"].(float64) != 1 {
		t.Fatalf("note = %d %v", code, out)
	}
	entries := out["task"].(map[string]any)["entries"].([]any)
	noteID := entries[len(entries)-1].(map[string]any)["id"].(string)
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks/"+id+"/notes/"+noteID+"/delete", ``); code != http.StatusOK {
		t.Fatalf("delete note = %d", code)
	}
	code, out = taskDo(t, r, http.MethodGet, "/api/tasks", ``)
	if code != http.StatusOK || len(out["tasks"].([]any)) != 1 || out["stats"].(map[string]any)["by_status"].(map[string]any)["in_progress"].(float64) != 1 {
		t.Fatalf("list = %d %v", code, out)
	}
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks/unknown", `{"name":"x"}`); code != http.StatusNotFound {
		t.Fatalf("unknown = %d", code)
	}
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks/"+id+"/delete", ``); code != http.StatusOK {
		t.Fatalf("delete = %d", code)
	}
	if code, _ := taskDo(t, r, http.MethodPost, "/api/tasks/"+id+"/delete", ``); code != http.StatusNotFound {
		t.Fatalf("second delete = %d", code)
	}
}

func TestTaskProgramSuggestions(t *testing.T) {
	withTestSQLite(t)
	r := taskRouter()
	if code, out := taskDo(t, r, http.MethodGet, "/api/tasks/programs?q=ac", ``); code != http.StatusOK || len(out["programs"].([]any)) != 0 {
		t.Fatalf("no cache = %d %v", code, out)
	}
	saveProgramsCache(programsCachePayload{Programs: []ProgramSummary{
		{Name: "Zacme Labs", Handle: "zacme", Platform: "bc", URL: "https://bugcrowd.com/zacme"},
		{Name: "Acme", Handle: "acme", Platform: "h1", URL: "https://hackerone.com/acme"},
		{Name: "Other", Handle: "other", Platform: "h1", URL: "https://hackerone.com/other"},
	}})
	code, out := taskDo(t, r, http.MethodGet, "/api/tasks/programs?q=ACM", ``)
	got := out["programs"].([]any)
	if code != http.StatusOK || len(got) != 2 || got[0].(map[string]any)["handle"] != "acme" {
		t.Fatalf("suggest = %d %v", code, out)
	}
	if _, out := taskDo(t, r, http.MethodGet, "/api/tasks/programs?q=a", ``); len(out["programs"].([]any)) != 0 {
		t.Fatal("one-letter query should not search")
	}
}

func TestMCPTasksUmbrella(t *testing.T) {
	withTestSQLite(t)
	fid := taskFinding(t, "SSRF in webhook", "critical", "discovered")
	text := func(res map[string]any) string {
		content, _ := res["content"].([]map[string]any)
		if len(content) == 0 {
			return ""
		}
		s, _ := content[0]["text"].(string)
		return s
	}
	res := mcpCallTool("tasks", map[string]any{"action": "add", "name": "Eta", "platform": "h1", "tags": "web, api", "status": "in_progress"})
	var created map[string]any
	if res["isError"] == true || json.Unmarshal([]byte(text(res)), &created) != nil {
		t.Fatalf("add = %v", res)
	}
	id := created["id"].(string)
	if tags := created["tags"].([]any); len(tags) != 2 {
		t.Fatalf("tags = %v", created["tags"])
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "link", "id": id, "ids": []any{float64(fid)}}); res["isError"] == true {
		t.Fatalf("link = %v", res)
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "link", "id": id}); res["isError"] != true {
		t.Fatal("link without ids accepted")
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "note", "id": id, "text": "triaged"}); res["isError"] == true {
		t.Fatalf("note = %v", res)
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "update", "id": id, "status": "done"}); res["isError"] == true {
		t.Fatalf("update = %v", res)
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "update", "id": id, "status": "nope"}); res["isError"] != true {
		t.Fatal("bad status accepted")
	}
	res = mcpCallTool("tasks", map[string]any{"action": "list", "status": "done"})
	var listed struct {
		Tasks []map[string]any `json:"tasks"`
	}
	if res["isError"] == true || json.Unmarshal([]byte(text(res)), &listed) != nil || len(listed.Tasks) != 1 || listed.Tasks[0]["findings"].(float64) != 1 {
		t.Fatalf("list = %v", res)
	}
	res = mcpCallTool("tasks", map[string]any{"action": "get", "id": id})
	var got map[string]any
	if res["isError"] == true || json.Unmarshal([]byte(text(res)), &got) != nil || got["notes"].(float64) != 1 ||
		got["findings"].([]any)[0].(map[string]any)["title"] != "SSRF in webhook" {
		t.Fatalf("get = %v", res)
	}
	if res := mcpCallTool("tasks", map[string]any{"action": "get", "id": "missing"}); res["isError"] != true {
		t.Fatal("unknown id accepted")
	}
}

func TestMCPTasksChecklist(t *testing.T) {
	withTestSQLite(t)
	call := func(args map[string]any) (map[string]any, bool) {
		t.Helper()
		res := mcpCallTool("tasks", args)
		content, _ := res["content"].([]map[string]any)
		var out map[string]any
		if len(content) > 0 {
			s, _ := content[0]["text"].(string)
			_ = json.Unmarshal([]byte(s), &out)
		}
		return out, res["isError"] == true
	}
	steps := func(id string) []TaskCheckItem {
		t.Helper()
		return taskStored(t, id).Checklist
	}

	created, isErr := call(map[string]any{"action": "add", "name": "Theta", "checklist": []any{"Install in a VM", " ", "DLL hijacking", "IPC"}})
	if isErr {
		t.Fatalf("add with checklist = %v", created)
	}
	id := created["id"].(string)
	got := steps(id)
	if len(got) != 3 || got[0].Text != "Install in a VM" || got[0].ID == "" || got[0].Done {
		t.Fatalf("checklist from add = %+v", got)
	}

	// Tick by number, by unique text fragment (number sent as a JSON number), untick.
	if out, isErr := call(map[string]any{"action": "check", "id": id, "item": float64(2)}); isErr || out["progress"] != "1/3" {
		t.Fatalf("check by number = %v", out)
	}
	if _, isErr := call(map[string]any{"action": "check", "id": id, "item": "ipc"}); isErr {
		t.Fatal("check by text failed")
	}
	if got := steps(id); !got[1].Done || !got[2].Done || got[0].Done {
		t.Fatalf("ticks = %+v", got)
	}
	if _, isErr := call(map[string]any{"action": "check", "id": id, "item": "IPC", "done": false}); isErr || steps(id)[2].Done {
		t.Fatal("untick failed")
	}
	for _, bad := range []any{"9", "nothing like it", "", "i"} { // "i": matches several steps
		if _, isErr := call(map[string]any{"action": "check", "id": id, "item": bad}); !isErr {
			t.Errorf("check item %q accepted", bad)
		}
	}

	// Replacing the checklist keeps ticked steps whose text survives (and their ids).
	ticked := steps(id)[1]
	if _, isErr := call(map[string]any{"action": "update", "id": id, "checklist": "Read scope\nDLL hijacking\nUpdater integrity"}); isErr {
		t.Fatal("update checklist failed")
	}
	got = steps(id)
	if len(got) != 3 || got[0].Text != "Read scope" || got[0].Done || got[1].Text != "DLL hijacking" || !got[1].Done || got[1].ID != ticked.ID || got[2].Done {
		t.Fatalf("merged checklist = %+v", got)
	}
	// Steps may repeat a text: each keeps its own tick, matched in order.
	dup := []TaskCheckItem{{ID: "a", Text: "Retest", Done: true}, {ID: "b", Text: "Retest", Done: false}, {ID: "c", Text: "Report", Done: true}}
	merged := mcpMergeChecklist(dup, []string{"Retest", "retest", "Report", "Retest"})
	if len(merged) != 4 || merged[0].ID != "a" || !merged[0].Done || merged[1].ID != "b" || merged[1].Done ||
		merged[2].ID != "c" || !merged[2].Done || merged[3].ID != "" || merged[3].Done {
		t.Fatalf("duplicate-text merge = %+v", merged)
	}

	// An update without a checklist leaves it alone.
	if _, isErr := call(map[string]any{"action": "update", "id": id, "priority": "high"}); isErr || len(steps(id)) != 3 {
		t.Fatal("update without checklist changed it")
	}

	// The note reply counts notes, not timeline events.
	if out, isErr := call(map[string]any{"action": "note", "id": id, "text": "first note"}); isErr || out["notes"].(float64) != 1 {
		t.Fatalf("note reply = %v", out)
	}
}
