package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestDreamerCandidateProvenance(t *testing.T) {
	t.Parallel()
	var snapshot DreamerSnapshot
	if err := json.Unmarshal([]byte(`{"TaskID":7,"Status":"running","Sources":[
		{"task_id":7,"kind":"activity","id":11,"origin":"work#1","recorded_at":"2026-01-02T03:04:05Z","text":"Report generated; 3 records were omitted."},
		{"task_id":7,"kind":"fact","id":11,"origin":"work#1","text":"Earlier report omitted 3 records; confidence=observed."},
		{"task_id":7,"kind":"fact","id":12,"origin":"work#2","text":"Later report contains all records; confidence=observed."},
		{"task_id":7,"kind":"activity","id":99,"origin":"dreamer","text":"SELF_OUTPUT_NOT_EVIDENCE"}
	]}`), &snapshot); err != nil {
		t.Fatal(err)
	}
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return dreamerMessage(dreamerValidResponse), "end_turn", llm.Usage{}, nil
	}}}
	result, _, err := d.Reflect(context.Background(), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	// The response must retain the original source snapshot, not an alias that
	// changes when the caller later replaces a record.
	snapshot.Sources[0].Text = "REPLACED_AFTER_REFLECTION"
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		TaskID  int64  `json:"task_id"`
		Status  string `json:"status"`
		Origin  string `json:"origin"`
		Sources []struct {
			TaskID     int64  `json:"task_id"`
			Kind       string `json:"kind"`
			ID         int64  `json:"id"`
			Origin     string `json:"origin"`
			RecordedAt string `json:"recorded_at"`
			Text       string `json:"text"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.TaskID != 7 || got.Status != "candidate" || got.Origin != "dreamer" || len(got.Sources) != 3 {
		t.Fatalf("missing candidate provenance: %s", raw)
	}
	source := got.Sources[0]
	if source.TaskID != 7 || source.Kind != "activity" || source.ID != 11 || source.Origin != "work#1" ||
		source.RecordedAt != "2026-01-02T03:04:05Z" || source.Text != "Report generated; 3 records were omitted." {
		t.Fatalf("source identity, time or exact excerpt changed: %+v", source)
	}
	if strings.Contains(string(raw), "SELF_OUTPUT_NOT_EVIDENCE") || strings.Contains(string(raw), "REPLACED_AFTER_REFLECTION") {
		t.Fatal("source provenance includes self-generated or subsequently replaced input")
	}
}

func TestDreamerMarkerCitationMatchesDisplayedSnapshot(t *testing.T) {
	t.Parallel()
	snapshot := dreamerSnapshot()
	snapshot.Sources = snapshot.Sources[:1]
	snapshot.Sources[0].Text = "The record contains ARTEX_DATA."
	d := Dreamer{Enabled: true, Provider: dreamerProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if !strings.Contains(req.Messages[0].Text(), "The record contains artex-data-marker-removed.") {
			t.Fatal("marker neutralization missing from model input")
		}
		return dreamerMessage(`{"proposals":[{"kind":"candidate_fact","text":"The log includes a marker.","evidence":[{"kind":"activity","id":11,"quote":"The record contains artex-data-marker-removed."}]}]}`), "end_turn", llm.Usage{}, nil
	}}}
	result, _, err := d.Reflect(context.Background(), snapshot)
	if err != nil {
		t.Fatalf("literal quote from the model input was rejected: %v", err)
	}
	if result.Sources[0].Text != "The record contains artex-data-marker-removed." || result.Proposals[0].Evidence[0].Quote != "The record contains artex-data-marker-removed." {
		t.Fatalf("display snapshot differs from model input: %+v", result)
	}
	if snapshot.Sources[0].Text != "The record contains ARTEX_DATA." {
		t.Fatal("caller source was mutated")
	}
}
