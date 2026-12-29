package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Unit proof (no PostgreSQL needed) that a non-string cvss_vector is
// rejected as optional metadata instead of failing the whole
// report_finding decode, while absent/null/blank stay silent and a valid
// string is canonicalized.
func TestDecodeCVSSVectorInput(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		raw        string // "" means the field was absent
		wantVector string
		wantErr    bool
	}{
		{"absent", "", "", false},
		{"null", `null`, "", false},
		{"blank", `"  "`, "", false},
		{"valid", `"CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"`, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"invalid string", `"9.8"`, "", true},
		{"number", `9.8`, "", true},
		{"object", `{"score":9.8}`, "", true},
		{"array", `["CVSS:3.1/AV:N"]`, "", true},
		{"bool", `true`, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var raw json.RawMessage
			if tc.raw != "" {
				raw = json.RawMessage(tc.raw)
			}
			vector, cvssErr := decodeCVSSVectorInput(raw)
			if vector != tc.wantVector {
				t.Fatalf("vector = %q, want %q", vector, tc.wantVector)
			}
			if tc.wantErr && cvssErr == "" {
				t.Fatalf("expected cvss error for %s, got none", tc.raw)
			}
			if !tc.wantErr && cvssErr != "" {
				t.Fatalf("unexpected cvss error for %s: %s", tc.raw, cvssErr)
			}
		})
	}
}

func TestCVSSErrorWithOutcome(t *testing.T) {
	t.Parallel()
	if got := cvssErrorWithOutcome("", false); got != "" {
		t.Fatalf("empty error gained an outcome: %q", got)
	}
	if got := cvssErrorWithOutcome("bad vector", false); !strings.Contains(got, "was recorded without a CVSS vector") {
		t.Fatalf("recorded outcome = %q", got)
	}
	dup := cvssErrorWithOutcome("bad vector", true)
	if strings.Contains(dup, "was recorded without") ||
		!strings.Contains(dup, "no new finding was registered") ||
		!strings.Contains(dup, "existing finding's CVSS vector was not updated") ||
		strings.Contains(dup, "existing finding was not updated") {
		t.Fatalf("duplicate outcome contradicts itself: %q", dup)
	}
}

// A model that supplies cvss_vector as a number/object (e.g. the score 9.8
// instead of a vector) must not lose the confirmed finding: the optional
// CVSS metadata is dropped with cvss_error and the finding is recorded
// without a vector, exactly like an invalid vector string.
func TestReportFindingNonStringCVSSVectorFallsBack(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"number", `9.8`},
		{"object", `{"score":9.8}`},
		{"array", `["CVSS:3.1/AV:N"]`},
		{"bool", `true`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("non-string cvss "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"SQLI","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows","cvss_vector":` + tc.value + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("non-string cvss_vector rejected the finding: %s", res.Flatten())
			}
			text := res.Flatten()
			if !strings.HasPrefix(text, "finding recorded: ") {
				t.Fatalf("finding not recorded: %s", text)
			}
			if !strings.Contains(text, `"cvss_error"`) || !strings.Contains(text, "recorded without a CVSS vector") {
				t.Fatalf("expected cvss_error noting the dropped vector, got: %s", text)
			}
			if nodes := findingNodes(t, ts); len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
		})
	}
}

// Absent, null, and valid-string cvss_vector keep their existing behavior:
// no cvss_error, and a valid vector is stored canonically.
func TestReportFindingCVSSVectorAbsentNullAndValid(t *testing.T) {
	cases := []struct {
		name      string
		field     string
		wantInOut string
	}{
		{"absent", ``, ""},
		{"null", `,"cvss_vector":null`, ""},
		{"valid", `,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`, `"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := testDB(t)
			t.Cleanup(func() { _ = d.Close() })
			task, err := d.CreateTaskWithOptions("cvss "+tc.name, "fixture", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = d.DeleteFindingsByTask(task.ID)
				_ = d.DeleteTask(task.ID)
			})
			ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
			ts.SetTaskID(task.ID)

			body := `{"vulnclass":"SQLI","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable","evidence":"UNION returns rows"` + tc.field + `}`
			res := callGuardTool(t, ts.addFinding(), body)
			if res.IsError {
				t.Fatalf("report_finding failed: %s", res.Flatten())
			}
			text := res.Flatten()
			if strings.Contains(text, `"cvss_error"`) {
				t.Fatalf("unexpected cvss_error: %s", text)
			}
			if tc.wantInOut != "" && !strings.Contains(text, tc.wantInOut) {
				t.Fatalf("expected %s in result, got: %s", tc.wantInOut, text)
			}
			if nodes := findingNodes(t, ts); len(nodes) != 1 {
				t.Fatalf("expected 1 recorded finding, got %d", len(nodes))
			}
		})
	}
}

// On a duplicate suppression the cvss_error must describe what actually
// happened: the submitted vector was rejected, no new finding was
// registered, and the existing finding's CVSS vector was not updated —
// it must not claim the finding itself was unchanged (a duplicate can still
// bind new traffic evidence to it), nor that a finding "was recorded
// without a CVSS vector".
func TestReportFindingDuplicateCVSSErrorMatchesOutcome(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("duplicate cvss", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	first := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"POST https://target.lab.local/api/login?user=admin vulnerable to boolean SQLi"}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}

	dup := `{"vulnclass":"sqli","severity":"high","name":"Re-verified login SQLi","summary":"Re-confirmed SQL injection on https://TARGET.LAB.LOCAL/api/login/?user=test","cvss_vector":9.8}`
	res := callGuardTool(t, ts.addFinding(), dup)
	if res.IsError {
		t.Fatalf("duplicate suppression returned error: %s", res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("expected duplicate suppression, got: %s", text)
	}
	if !strings.Contains(text, `"cvss_error"`) {
		t.Fatalf("expected cvss_error for the rejected submitted vector, got: %s", text)
	}
	if strings.Contains(text, "was recorded without a CVSS vector") {
		t.Fatalf("cvss_error contradicts the duplicate outcome: %s", text)
	}
	if !strings.Contains(text, "no new finding was registered") || !strings.Contains(text, "existing finding's CVSS vector was not updated") || strings.Contains(text, "existing finding was not updated") {
		t.Fatalf("cvss_error must tie the rejection to the duplicate outcome, got: %s", text)
	}
	if nodes := findingNodes(t, ts); len(nodes) != 1 {
		t.Fatalf("expected still 1 finding after duplicate, got %d", len(nodes))
	}
}
