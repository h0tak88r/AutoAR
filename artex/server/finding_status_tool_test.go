package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestParseFindingStatusToolInput(t *testing.T) {
	t.Parallel()
	ids, status, err := parseFindingStatusToolInput(json.RawMessage(`{
		"finding_id":7,
		"finding_ids":[7,8,7],
		"status":"risk_accepted"
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids, []int64{7, 8}) || status != db.FindingRiskAccepted {
		t.Fatalf("ids=%v status=%q", ids, status)
	}
	for _, input := range []string{
		`{"finding_id":7,"status":"not_a_status"}`,
		`{"finding_ids":[],"status":"confirmed"}`,
		`{"finding_id":0,"status":"confirmed"}`,
		`{"finding_id":-1,"status":"confirmed"}`,
		`{"finding_id":"not-a-number","status":"confirmed"}`,
		`{"finding_id":"9223372036854775808","status":"confirmed"}`,
		`{"finding_ids":[7,0],"status":"confirmed"}`,
		`{"finding_ids":[7,"bad"],"status":"confirmed"}`,
	} {
		if _, _, err := parseFindingStatusToolInput(json.RawMessage(input)); err == nil {
			t.Errorf("input should fail: %s", input)
		}
	}
	overflow := `{"finding_ids":[` + strings.Repeat("1,", maxBulkFindingStatus) + `1],"status":"confirmed"}`
	if _, _, err := parseFindingStatusToolInput(json.RawMessage(overflow)); err == nil || !strings.Contains(err.Error(), "maximum is 500") {
		t.Fatalf("overflow error = %v", err)
	}
}

func TestSetFindingStatusToolRegistrationAndGates(t *testing.T) {
	t.Parallel()
	s := &Server{}
	found := false
	for _, tool := range s.platformTools() {
		if tool.Name() == "set_finding_status" {
			found = true
			break
		}
	}
	if !found || !slices.Contains(platformToolKeys, "set_finding_status") {
		t.Fatal("set_finding_status is not registered and default-bound")
	}
	input := []byte(`{"finding_ids":[7],"status":"risk_accepted","note":"https://app.example.com/"}`)
	if targets := intercept.ExtractTargets("set_finding_status", input); len(targets) != 0 {
		t.Fatalf("status tool input was treated as a network target: %+v", targets)
	}
}
