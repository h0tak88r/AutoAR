package server

import (
	"net/url"
	"testing"
)

func TestParseTrafficPageQueryTaskID(t *testing.T) {
	t.Parallel()
	f, err := parseTrafficPageQuery(url.Values{"task_id": {"42"}})
	if err != nil {
		t.Fatal(err)
	}
	if f.TaskID != "42" {
		t.Fatalf("TaskID = %q, want 42", f.TaskID)
	}
	if f.RespMin != -1 || f.RespMax != -1 {
		t.Fatalf("unset response bounds = (%d,%d), want (-1,-1)", f.RespMin, f.RespMax)
	}
}
