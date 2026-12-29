package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Pure: report_finding advertises counterevidence / confidence_rationale as
// optional string properties.
func TestReportFindingSchemaReasoningFieldsOptional(t *testing.T) {
	t.Parallel()
	schema := NewToolSet(nil, "").addFinding().InputSchema()
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]string)
	if !slices.Contains(required, "vulnclass") {
		t.Fatalf("unexpected required list shape: %#v", schema["required"])
	}
	for _, name := range []string{"counterevidence", "confidence_rationale"} {
		p, ok := props[name].(map[string]any)
		if !ok {
			t.Fatalf("report_finding schema missing %s", name)
		}
		if p["type"] != "string" {
			t.Fatalf("%s type = %v, want string", name, p["type"])
		}
		if desc, _ := p["description"].(string); !strings.HasPrefix(desc, "optional") {
			t.Fatalf("%s description should say optional: %q", name, desc)
		}
		if slices.Contains(required, name) {
			t.Fatalf("%s must not be required: %v", name, required)
		}
	}
}

// PG: the tool passes both fields into storage, and omitting them never blocks
// a finding.
func TestReportFindingStoresReasoningFields(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("reasoning fields", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	for _, tc := range []struct{ extra, counter, rationale string }{
		{`,"counterevidence":"WAF blocked 4 of 5 encodings","confidence_rationale":"the 5th returned the other tenant's row"`, "WAF blocked 4 of 5 encodings", "the 5th returned the other tenant's row"},
		{"", "", ""},
	} {
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"SQLI","severity":"high","summary":"reasoning fixture","evidence":"output"`+tc.extra+`}`), nil)
		if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
			t.Fatalf("report_finding rejected: %v %s", err, res.Flatten())
		}
		var out db.RecordedFinding
		if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
			t.Fatal(err)
		}
		f, err := d.GetFinding(out.FindingID)
		if err != nil || f == nil {
			t.Fatalf("GetFinding: %v %v", f, err)
		}
		if f.Counterevidence != tc.counter || f.ConfidenceRationale != tc.rationale {
			t.Fatalf("stored (%q, %q), want (%q, %q)", f.Counterevidence, f.ConfidenceRationale, tc.counter, tc.rationale)
		}
	}
}

type capturingInputRecorder struct {
	got db.RecordFindingInput
}

func (r *capturingInputRecorder) Record(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	r.got = in
	return &db.RecordedFinding{FindingID: 7, NodeID: 11, Traffic: &db.FindingTraffic{FindingID: 7}}, nil
}

func TestReportFindingPopulatesEmptyName(t *testing.T) {
	t.Parallel()
	schema := NewToolSet(nil, "").addFinding().InputSchema()
	required, _ := schema["required"].([]string)
	if !slices.Contains(required, "name") {
		t.Fatalf("report_finding schema should require name: %v", required)
	}

	rec := &capturingInputRecorder{}
	ts := NewToolSet(&db.ExplorationStore{}, "worker-1")
	ts.SetFindingRecorder(rec)

	cases := []struct {
		label string
		body  string
		want  string
	}{
		{
			label: "missing name derives from summary",
			body:  `{"vulnclass":"intent_redirection","severity":"high","summary":"Intent redirection in oversecured.ovaa.activities.LoginActivity","evidence":"adb shell am start ...","force_register":true}`,
			want:  "Intent redirection in oversecured.ovaa.activities.LoginActivity",
		},
		{
			label: "blank name uses title alias",
			body:  `{"vulnclass":"intent_redirection","name":"   ","title":"LoginActivity intent redirection","severity":"high","summary":"Longer explanation here","evidence":"proof","force_register":true}`,
			want:  "LoginActivity intent redirection",
		},
		{
			label: "blank name and summary fall back to vulnclass",
			body:  `{"vulnclass":"exported_component","name":"","severity":"medium","summary":" ","evidence":"proof","force_register":true}`,
			want:  "exported_component",
		},
		{
			label: "explicit name is preserved",
			body:  `{"vulnclass":"sqli","name":"SQL injection in login","severity":"high","summary":"Summary text","evidence":"proof","force_register":true}`,
			want:  "SQL injection in login",
		},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			rec.got = db.RecordFindingInput{}
			res, err := ts.addFinding().Call(t.Context(), json.RawMessage(tc.body), nil)
			if err != nil || res.IsError {
				t.Fatalf("report_finding failed: err=%v out=%s", err, res.Flatten())
			}
			if rec.got.Name != tc.want {
				t.Fatalf("recorded Name = %q, want %q", rec.got.Name, tc.want)
			}
		})
	}
}
