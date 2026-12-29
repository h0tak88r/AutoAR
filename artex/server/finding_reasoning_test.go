package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Pure: FindingDTO carries both reasoning fields and omits them when empty.
func TestFindingDTOReasoningFields(t *testing.T) {
	t.Parallel()
	d := findingFromDB(&db.DBFinding{ID: 1, Counterevidence: "blocked by WAF", ConfidenceRationale: "row of tenant B returned"}, nil)
	if d.Counterevidence != "blocked by WAF" || d.ConfidenceRationale != "row of tenant B returned" {
		t.Fatalf("DTO lost reasoning fields: %+v", d)
	}
	raw, _ := json.Marshal(d)
	if !strings.Contains(string(raw), `"counterevidence":"blocked by WAF"`) || !strings.Contains(string(raw), `"confidence_rationale":"row of tenant B returned"`) {
		t.Fatalf("JSON missing reasoning fields: %s", raw)
	}
	raw, _ = json.Marshal(findingFromDB(&db.DBFinding{ID: 2}, nil))
	if strings.Contains(string(raw), "counterevidence") || strings.Contains(string(raw), "confidence_rationale") {
		t.Fatalf("empty reasoning fields should be omitted: %s", raw)
	}
}

func TestFindingDTOReportState(t *testing.T) {
	t.Parallel()
	raw, _ := json.Marshal(findingFromDB(&db.DBFinding{ID: 1}, nil))
	if !strings.Contains(string(raw), `"report_state":"none"`) {
		t.Fatalf("empty report_state should serialize as none: %s", raw)
	}
	d := findingFromDB(&db.DBFinding{ID: 2, ReportState: db.FindingReportSubmitted}, nil)
	if d.ReportState != db.FindingReportSubmitted {
		t.Fatalf("report_state lost: %q", d.ReportState)
	}
}

func TestFindingDTONameFallback(t *testing.T) {
	t.Parallel()
	// Legacy standalone DBFinding row with empty name derives from summary.
	d := findingFromDB(&db.DBFinding{
		ID:        163,
		VulnClass: "intent_redirection",
		Name:      "",
		Summary:   "Intent redirection in oversecured.ovaa.activities.LoginActivity",
	}, nil)
	if d.Name != "Intent redirection in oversecured.ovaa.activities.LoginActivity" {
		t.Fatalf("findingFromDB Name = %q", d.Name)
	}
	raw, _ := json.Marshal(d)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["name"] != "Intent redirection in oversecured.ovaa.activities.LoginActivity" {
		t.Fatalf("serialized finding missing derived name: %s", raw)
	}

	// Legacy exploration node with JSON null name falls back to summary (and title if present).
	nodeNull := &db.Node{
		ID:      10,
		Kind:    db.KindFinding,
		Payload: json.RawMessage(`{"vulnclass":"intent_redirection","name":null,"severity":"high","summary":"Intent redirection in LoginActivity"}`),
	}
	nd := findingDTO(nodeNull)
	if nd.Name != "Intent redirection in LoginActivity" {
		t.Fatalf("findingDTO null name = %q", nd.Name)
	}

	nodeTitle := &db.Node{
		ID:      11,
		Kind:    db.KindFinding,
		Payload: json.RawMessage(`{"vulnclass":"intent_redirection","title":"Custom Finding Title","severity":"high","summary":"Longer summary"}`),
	}
	nt := findingDTO(nodeTitle)
	if nt.Name != "Custom Finding Title" {
		t.Fatalf("findingDTO title fallback = %q", nt.Name)
	}

	// Empty name and summary still fall back to vulnclass.
	vc := findingFromDB(&db.DBFinding{ID: 166, VulnClass: "hardcoded_secret"}, nil)
	if vc.Name != "hardcoded_secret" {
		t.Fatalf("vulnclass fallback Name = %q", vc.Name)
	}
}

func TestFindingDTOAddsKnownCWEAndNormalizesSeverity(t *testing.T) {
	t.Parallel()
	d := findingFromDB(&db.DBFinding{ID: 1, VulnClass: "cwe-79", Severity: " Moderate "}, nil)
	if d.CWE != "CWE-79" || d.Severity != db.SeverityMedium {
		t.Fatalf("canonical CWE/severity = %q/%q, want CWE-79/medium", d.CWE, d.Severity)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cwe":"CWE-79"`) {
		t.Fatalf("finding JSON missing canonical CWE: %s", raw)
	}

	unknown := findingFromDB(&db.DBFinding{ID: 2, VulnClass: "invented-class", Severity: "unrecognized", Status: db.FindingConfirmed}, nil)
	if unknown.CWE != "" || unknown.Severity != "unrecognized" {
		t.Fatalf("unknown finding metadata = %+v", unknown)
	}
	if unknown.Status != db.FindingConfirmed {
		t.Fatalf("CWE enrichment changed finding triage status: %+v", unknown)
	}
}

func TestFindingDTODerivesCVSSFromVector(t *testing.T) {
	t.Parallel()
	d := findingFromDB(&db.DBFinding{ID: 1, Severity: "high",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, nil)
	if d.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" ||
		d.CVSSScore == nil || *d.CVSSScore != 9.8 || d.CVSSRating != "critical" {
		t.Fatalf("derived CVSS = %q/%v/%q, want vector/9.8/critical", d.CVSSVector, d.CVSSScore, d.CVSSRating)
	}
	// Severity stays authoritative even when the rating disagrees.
	if d.Severity != db.SeverityHigh {
		t.Fatalf("severity = %q, want high (unchanged by CVSS rating)", d.Severity)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`, `"cvss_score":9.8`, `"cvss_rating":"critical"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("finding JSON missing %s: %s", want, raw)
		}
	}

	// No vector: fields absent, exactly as before CVSS existed.
	plain := findingFromDB(&db.DBFinding{ID: 2, Severity: "low"}, nil)
	raw, _ = json.Marshal(plain)
	if strings.Contains(string(raw), "cvss") {
		t.Fatalf("unscored finding JSON carries CVSS fields: %s", raw)
	}

	// A scored 0.0 is present and distinct from unscored.
	zero := findingFromDB(&db.DBFinding{ID: 3, Severity: "low",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, nil)
	if zero.CVSSScore == nil || *zero.CVSSScore != 0 || zero.CVSSRating != "none" {
		t.Fatalf("zero CVSS = %v/%q, want 0/none", zero.CVSSScore, zero.CVSSRating)
	}

	// An unparseable stored vector exposes nothing derived.
	bad := findingFromDB(&db.DBFinding{ID: 4, Severity: "low", CVSSVector: "not-a-vector"}, nil)
	if bad.CVSSVector != "" || bad.CVSSScore != nil || bad.CVSSRating != "" {
		t.Fatalf("invalid stored vector exposed CVSS fields: %+v", bad)
	}
}

// PG: the detail endpoint returns the stored fields, and the report_finding
// schema upgrade adds both properties to an existing (customized) row without
// overwriting it.
func TestFindingReasoningDetailAndSchemaUpgrade(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	pg := s.m.pg
	var taskID int64
	if err := pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, f.FindingID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	var expID int64
	if err := pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	rec, err := pg.Exploration(expID).RecordFinding(context.Background(), db.RecordFindingInput{TaskID: taskID, VulnClass: "TEST", Severity: "low", Summary: "reasoning detail", Worker: "test",
		Counterevidence: "admin path returned 403", ConfidenceRationale: "user path returned the admin record"})
	if err != nil {
		t.Fatal(err)
	}
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d", rec.FindingID), "")
	if w.Code != 200 {
		t.Fatalf("detail status %d: %s", w.Code, w.Body)
	}
	var got FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Counterevidence != "admin path returned 403" || got.ConfidenceRationale != "user path returned the admin record" {
		t.Fatalf("detail DTO lost reasoning fields: %+v", got)
	}

	old, err := pg.GetTool("report_finding")
	if err != nil || old == nil {
		t.Fatal("missing report_finding", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
	})
	custom := json.RawMessage(`{"type":"object","properties":{"evidence":{"type":"string","description":"user evidence instructions"}},"required":["evidence"]}`)
	if err := pg.UpdateTool("report_finding", "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	for range 2 { // idempotent
		s.seedFindingEvidenceSchema()
	}
	tool, err := pg.GetTool("report_finding")
	if err != nil || tool == nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]map[string]any `json:"properties"`
		Required   []string                  `json:"required"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"counterevidence", "confidence_rationale"} {
		if schema.Properties[name]["type"] != "string" {
			t.Fatalf("upgrade did not add %s: %s", name, tool.Schema)
		}
	}
	if schema.Properties["grants"]["type"] != "array" {
		t.Fatalf("upgrade did not add grants: %s", tool.Schema)
	}
	if tool.Enabled || tool.Description != "user description" || len(schema.Required) != 1 || schema.Required[0] != "evidence" || schema.Properties["evidence"]["description"] != "user evidence instructions" {
		t.Fatalf("custom configuration overwritten: %+v %s", tool, tool.Schema)
	}
}
