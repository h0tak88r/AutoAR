package nuclei

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestPlannedPassesMatchTheRunOrder(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"nuclei_templates/vulns", "nuclei-templates/http", "nuclei-templates/http/cves", "nuclei-templates/dns", "nuclei_templates/panels"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, p := range plannedPasses(ModeFull, root) {
		got = append(got, p.out)
	}
	// http/ ran, so the public cves/panels/technologies passes are not planned.
	want := []string{"nuclei-custom-others.json", "nuclei-public-http.json", "nuclei-public-dns.json", "nuclei-custom-panels.json"}
	if len(got) != len(want) {
		t.Fatalf("full plan = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("full plan = %v, want %v", got, want)
		}
	}
	if p := plannedPasses(ModeCVEs, root); len(p) != 1 || p[0].out != "nuclei-public-cves.json" {
		t.Fatalf("cves plan = %+v", p)
	}
}

func TestPassLabel(t *testing.T) {
	for dir, want := range map[string]string{
		"nuclei_templates/vulns":                "Custom vulns",
		"nuclei-templates/http":                 "Public HTTP",
		"nuclei-templates/http/cves":            "Public CVEs",
		"nuclei-templates/http/exposed-panels":  "Public exposed panels",
		"nuclei-templates/dast/vulnerabilities": "Public DAST vulnerabilities",
	} {
		if got := passLabel(dir); got != want {
			t.Errorf("passLabel(%q) = %q, want %q", dir, got, want)
		}
	}
}

// A planned pass goes pending -> running -> completed; one the plan missed is
// added after the plan; one that never ran ends as skipped.
func TestScanStepsLifecycle(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "steps.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	t.Cleanup(func() { db.Close(); db.SetDB(nil) })
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, d := range []string{"nuclei_templates/cves", "nuclei-templates/http/cves"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	scanID := "scan-steps"
	planScanSteps(scanID, ModeCVEs, root)
	markPassStep(scanID, filepath.Join(root, "nuclei_templates/cves"), "/out/nuclei-custom-cves.json", "running")
	markPassStep(scanID, filepath.Join(root, "nuclei_templates/cves"), "/out/nuclei-custom-cves.json", "completed")
	markPassStep(scanID, filepath.Join(root, "nuclei_templates/extra"), "/out/nuclei-custom-extra.json", "running")
	finishScanSteps(scanID)

	steps, err := db.ListScanSteps(scanID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]db.ScanStep{}
	for _, s := range steps {
		got[s.Key] = s
	}
	if s := got["nuclei-custom-cves"]; s.Status != "completed" || s.Ord != 1 || s.StartedAt == 0 || s.FinishedAt == 0 || s.Source != "nuclei-custom-cves.json" {
		t.Fatalf("custom cves step = %+v", s)
	}
	if s := got["nuclei-public-cves"]; s.Status != "skipped" || s.Ord != 2 {
		t.Fatalf("never-run step = %+v", s)
	}
	if s := got["nuclei-custom-extra"]; s.Status != "failed" || s.Ord != 3 {
		t.Fatalf("unplanned step left running = %+v", s)
	}

	// A restart plans the steps again: pending, times cleared.
	planScanSteps(scanID, ModeCVEs, root)
	steps, _ = db.ListScanSteps(scanID)
	for _, s := range steps {
		if s.Key == "nuclei-custom-cves" && (s.Status != "pending" || s.StartedAt != 0 || s.FinishedAt != 0) {
			t.Fatalf("restarted step kept its old run: %+v", s)
		}
	}
}
