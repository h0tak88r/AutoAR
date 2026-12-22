package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Task company scope edits must reach the live task handle: GET
// /api/tasks?company=<id> filters on it, so a stale copy hides the task (or keeps
// listing it) until the panel restarts.

type taskCompanyFilterFixture struct {
	*companyEgressFixture
	companyA, companyB int64
}

func newTaskCompanyFilterFixture(t *testing.T) *taskCompanyFilterFixture {
	t.Helper()
	f := &taskCompanyFilterFixture{companyEgressFixture: newCompanyEgressFixture(t)}
	f.s.engine = NewEngine(f.m)
	stamp := strconv.FormatInt(time.Now().UnixNano(), 36)
	f.companyA = f.operatorCreateCompany("FilterA-"+stamp, nil)
	f.companyB = f.operatorCreateCompany("FilterB-"+stamp, nil)
	return f
}

func (f *taskCompanyFilterFixture) liveTask(opts db.TaskCreateOptions) *Task {
	f.t.Helper()
	task, err := f.m.CreateTaskWithOptions("company filter", "goal", opts)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

func (f *taskCompanyFilterFixture) addCompany(task *Task, companyID int64) {
	f.t.Helper()
	body, _ := json.Marshal(map[string]string{"kind": "company", "value": strconv.FormatInt(companyID, 10)})
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/x/scope", bytes.NewReader(body))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	f.s.taskScopeAdd(rec, req)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("add company scope: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func (f *taskCompanyFilterFixture) removeCompany(task *Task, companyID int64) {
	f.t.Helper()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	rows, err := f.as.ListTaskScope(taskID)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, row := range rows {
		if row.Kind != "company" || row.CompanyID == nil || *row.CompanyID != companyID {
			continue
		}
		req := httptest.NewRequest(http.MethodDelete, "/api/tasks/x/scope/y", nil)
		req.SetPathValue("id", task.ID)
		req.SetPathValue("sid", strconv.FormatInt(row.ID, 10))
		rec := httptest.NewRecorder()
		f.s.taskScopeDelete(rec, req)
		if rec.Code != http.StatusOK {
			f.t.Fatalf("delete company scope: status=%d body=%s", rec.Code, rec.Body.String())
		}
		return
	}
	f.t.Fatalf("task %s has no scope row for company %d: %+v", task.ID, companyID, rows)
}

func (f *taskCompanyFilterFixture) listed(task *Task, companyID int64) bool {
	f.t.Helper()
	rec := httptest.NewRecorder()
	f.s.listTasks(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks?company=%d", companyID), nil))
	if rec.Code != http.StatusOK {
		f.t.Fatalf("list tasks: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Tasks []TaskDTO `json:"tasks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		f.t.Fatal(err)
	}
	return slices.ContainsFunc(resp.Tasks, func(dto TaskDTO) bool { return dto.ID == task.ID })
}

// wantCompanies checks the filter, the live handle, and that a restarted manager
// would load the same companies.
func (f *taskCompanyFilterFixture) wantCompanies(step string, task *Task, want ...int64) {
	f.t.Helper()
	for _, companyID := range []int64{f.companyA, f.companyB} {
		if got := f.listed(task, companyID); got != slices.Contains(want, companyID) {
			f.t.Errorf("%s: ?company=%d listed=%v, want %v", step, companyID, got, !got)
		}
	}
	if got := task.lifecycleSnapshot().CompanyIDs; !slices.Equal(got, want) {
		f.t.Errorf("%s: live companies=%v, want %v", step, got, want)
	}
	restarted, err := NewManager(f.t.TempDir(), "")
	if err != nil {
		f.t.Fatal(err)
	}
	defer restarted.Close()
	restarted.LoadExisting()
	reloaded, ok := restarted.Task(task.ID)
	if !ok {
		f.t.Fatalf("%s: task %s not reloaded", step, task.ID)
	}
	if got := reloaded.lifecycleSnapshot().CompanyIDs; !slices.Equal(got, want) {
		f.t.Errorf("%s: companies after restart=%v, want %v", step, got, want)
	}
}

func TestTaskCompanyScopeEditsRefreshListFilter(t *testing.T) {
	f := newTaskCompanyFilterFixture(t)
	task := f.liveTask(db.TaskCreateOptions{})
	f.wantCompanies("created without company", task)

	f.addCompany(task, f.companyA)
	f.wantCompanies("first company added", task, f.companyA)
	f.addCompany(task, f.companyA)
	f.wantCompanies("same company added again", task, f.companyA)
	f.addCompany(task, f.companyB)
	f.wantCompanies("second company added", task, f.companyA, f.companyB)

	f.removeCompany(task, f.companyA)
	f.wantCompanies("first company removed", task, f.companyB)
	f.removeCompany(task, f.companyB)
	f.wantCompanies("last company removed", task)
}

// A company linked by spawn_task without an operator-approved caller is
// coverage-only, yet the task is listed under it (#626). Editing another company
// must not drop that link from the filter.
func TestTaskCompanyScopeEditKeepsAgentLinkedCompanyListed(t *testing.T) {
	f := newTaskCompanyFilterFixture(t)
	task := f.liveTask(db.TaskCreateOptions{CompanyIDs: []int64{f.companyA}, CompanyScopeByAgent: true})
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if approved, err := f.pg.TaskCompanyIDs(taskID); err != nil || len(approved) != 0 {
		t.Fatalf("agent link must start unapproved: approved=%v err=%v", approved, err)
	}
	f.wantCompanies("spawned by agent", task, f.companyA)

	f.addCompany(task, f.companyB)
	f.wantCompanies("operator added another company", task, f.companyA, f.companyB)
	f.removeCompany(task, f.companyB)
	f.wantCompanies("operator removed it", task, f.companyA)
}
