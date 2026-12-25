package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// Only an operator approval of a scope row an agent requested wakes the
// planner; a scope row the operator adds on its own, approves from auto
// discovery or adds again does not. A wider grant that covers the request
// counts as approving it (#1690).
func TestTaskScopeAddWakesPlannerOnlyForRequestedRow(t *testing.T) {
	f := newCompanyEgressFixture(t)
	task, err := f.m.CreateTask("scope approval wake", "owned fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = f.pg.DeleteTask(tid) })
	if _, err := f.as.AddAgentScope(tid, "ip", "198.51.100.8", "Network access requested: owned fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.as.AddAgentScope(tid, "ip", "203.0.113.9", "Network access requested: owned fixture", "agent"); err != nil {
		t.Fatal(err)
	}
	if err := f.as.AddAutoScope(tid, "ip", "", "", "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	post := func(kind, value string) bool {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope", strings.NewReader(`{"kind":"`+kind+`","value":"`+value+`","reason":"operator"}`))
		r.SetPathValue("id", task.ID)
		w := httptest.NewRecorder()
		f.s.taskScopeAdd(w, r)
		if w.Code != 200 {
			t.Fatalf("scope API %s: %d %s", value, w.Code, w.Body)
		}
		queued := task.hasPendingApproval()
		task.drainTriggers()
		return queued
	}
	if post("ip", "198.51.100.9") {
		t.Fatal("an operator scope row nobody requested queued an approval trigger")
	}
	if post("ip", "198.51.100.10") {
		t.Fatal("approving an auto-discovered row queued an approval trigger")
	}
	if !post("ip", "198.51.100.8") {
		t.Fatal("approving the requested row queued no approval trigger")
	}
	if post("ip", "198.51.100.8") {
		t.Fatal("re-adding an approved row queued an approval trigger")
	}
	if !post("cidr", "203.0.113.0/24") {
		t.Fatal("a grant covering the requested row queued no approval trigger")
	}
}
