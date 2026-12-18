package db

import (
	"testing"
)

// The scan results store runs the same contract on both backends: SQLite
// always, Postgres — what prod runs — when AUTOAR_TEST_PG_URL is set.

func TestScanResultsStoreSQLite(t *testing.T) {
	huntStoreSQLite(t)
	scanResultsContract(t)
}

func TestScanResultsStorePostgres(t *testing.T) {
	huntStorePostgres(t)
	drop := func() {
		if c, err := scanResultsDB(); err == nil {
			for _, tbl := range []string{"scan_results", "scan_result_sources", "scan_steps"} {
				_ = c.exec(`DROP TABLE IF EXISTS ` + tbl)
			}
		}
		scanResultsReadyOn = nil
	}
	drop()
	t.Cleanup(drop)
	scanResultsContract(t)
}

func scanResultsContract(t *testing.T) {
	t.Helper()
	const scan = "scan-store-1"
	row := func(key, sev string) ScanResultRow {
		return ScanResultRow{Source: "nuclei-public-http.json", Category: "vulnerability", Severity: sev, RowKey: key, Data: `{"k":"` + key + `"}`}
	}

	// Live rows: a repeated key is stored once.
	n, err := AppendLiveScanResults(scan, "nuclei-public-http.json", []ScanResultRow{row("a", "high"), row("b", "low"), row("a", "high")})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("live insert stored %d rows, want 2", n)
	}
	src, err := ListScanResultSources(scan)
	if err != nil {
		t.Fatal(err)
	}
	if s := src["nuclei-public-http.json"]; !s.Live || s.Rows != 2 || s.SizeBytes != 0 {
		t.Fatalf("live source = %+v", s)
	}

	// The file lands: a live source only gains rows.
	if err := StoreScanResultFile(scan, "nuclei-public-http.json", 300, 42, []ScanResultRow{row("a", "high"), row("c", "medium")}); err != nil {
		t.Fatal(err)
	}
	if c, last, err := ScanResultsStats(scan); err != nil || c != 3 || last == 0 {
		t.Fatalf("stats = %d, %d, %v; want 3 rows", c, last, err)
	}
	src, _ = ListScanResultSources(scan)
	if s := src["nuclei-public-http.json"]; s.Rows != 3 || s.SizeBytes != 300 || s.ModTime != 42 || !s.Live {
		t.Fatalf("source after its file landed = %+v", s)
	}

	// A plain file's rows are replaced when it changes.
	recon := func(key string) ScanResultRow {
		return ScanResultRow{Source: "subdomains.json", Category: "recon", Severity: "info", RowKey: key, Data: `{}`}
	}
	if err := StoreScanResultFile(scan, "subdomains.json", 10, 1, []ScanResultRow{recon("s1"), recon("s2")}); err != nil {
		t.Fatal(err)
	}
	if err := StoreScanResultFile(scan, "subdomains.json", 20, 2, []ScanResultRow{recon("s3")}); err != nil {
		t.Fatal(err)
	}
	rows, err := ListScanResults(scan, "recon", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].RowKey != "s3" {
		t.Fatalf("recon rows after rewrite = %+v", rows)
	}
	if all, _ := ListScanResults(scan, "", 100); len(all) != 4 {
		t.Fatalf("all rows = %d, want 4", len(all))
	}
	if two, _ := ListScanResults(scan, "", 2); len(two) != 2 || two[0].RowKey != "a" {
		t.Fatalf("limit/order: %+v", two)
	}

	// Skipping a source drops its rows.
	if err := SkipScanResultSource(scan, "subdomains.json", 20, 2); err != nil {
		t.Fatal(err)
	}
	if c, _ := CountScanResults(scan); c != 3 {
		t.Fatalf("after skip: %d rows, want 3", c)
	}
	src, _ = ListScanResultSources(scan)
	if s := src["subdomains.json"]; !s.Skipped || s.Rows != 0 {
		t.Fatalf("skipped source = %+v", s)
	}

	// Steps: upsert keeps label/source/times unless given; pending resets.
	if err := UpsertScanStep(scan, ScanStep{Key: "p1", Label: "Public HTTP", Status: "pending", Source: "nuclei-public-http.json", Ord: 1}); err != nil {
		t.Fatal(err)
	}
	if err := UpsertScanStep(scan, ScanStep{Key: "p1", Status: "running", StartedAt: 100}); err != nil {
		t.Fatal(err)
	}
	if err := UpsertScanStep(scan, ScanStep{Key: "p1", Status: "completed", FinishedAt: 160}); err != nil {
		t.Fatal(err)
	}
	steps, err := ListScanSteps(scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].Label != "Public HTTP" || steps[0].Source != "nuclei-public-http.json" || steps[0].StartedAt != 100 || steps[0].FinishedAt != 160 || steps[0].Status != "completed" {
		t.Fatalf("step = %+v", steps)
	}
	if ord, err := NextScanStepOrd(scan); err != nil || ord != 2 {
		t.Fatalf("next ord = %d, %v", ord, err)
	}
	if err := UpsertScanStep(scan, ScanStep{Key: "p1", Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	steps, _ = ListScanSteps(scan)
	if steps[0].StartedAt != 0 || steps[0].FinishedAt != 0 || steps[0].Label != "Public HTTP" {
		t.Fatalf("pending must clear the run's times: %+v", steps[0])
	}

	// Deleting the scan's results removes rows, sources and steps.
	if err := DeleteScanResults(scan); err != nil {
		t.Fatal(err)
	}
	if c, _ := CountScanResults(scan); c != 0 {
		t.Fatalf("rows left: %d", c)
	}
	if s, _ := ListScanResultSources(scan); len(s) != 0 {
		t.Fatalf("sources left: %v", s)
	}
	if s, _ := ListScanSteps(scan); len(s) != 0 {
		t.Fatalf("steps left: %v", s)
	}
}
