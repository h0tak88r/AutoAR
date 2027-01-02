package api

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Everything stored with a whole key has none afterwards, and keeps the rest.
func TestMaskStoredKeys(t *testing.T) {
	withTestDB(t)
	const key = "kkkk-this-is-the-whole-key"
	row := map[string]any{"DetectorName": "Slack", "Verified": true, "Redacted": "kk…", "SecretParts": map[string]string{"key": key},
		"SourceMetadata": map[string]any{"Data": map[string]any{"Docker": map[string]any{"image": "acme/app", "tag": "1", "file": "/a"}}}}
	if err := db.CreateScan(&db.ScanRecord{ScanID: "old", ScanType: dockerScanType, Target: "acme.com", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := utils.WriteJSONToScanDir("old", "docker-layer-secrets.json", []map[string]any{row}); err != nil {
		t.Fatal(err)
	}
	if hits, _ := ingestScanFindings("old", false); hits != 1 { // stores the rows too
		t.Fatalf("%d hits", hits)
	}
	list, _, err := db.ListFindings(db.FindingFilter{ScanID: "old", Limit: 5})
	if err != nil || len(list) != 1 {
		t.Fatalf("before: %v %v", list, err)
	}
	if f, err := db.GetFinding(list[0].ID); err != nil || !strings.Contains(f.Evidence, key) { // a list has no evidence
		t.Fatalf("before: %v %+v", err, f)
	}
	if err := db.UpdateFindingReport(list[0].ID, "the key is "+key); err != nil {
		t.Fatal(err)
	}

	rows, files, err := maskStoredKeys()
	if err != nil || rows != 2 || files != 1 {
		t.Fatalf("%d rows, %d files, %v", rows, files, err)
	}
	f, err := db.GetFinding(list[0].ID)
	if err != nil || strings.Contains(f.Evidence+f.ReportMD, key) || !strings.Contains(f.ReportMD, "the key is kkkk…") || !strings.Contains(f.Evidence, "Slack") {
		t.Errorf("finding: %v %q %s", err, f.ReportMD, f.Evidence)
	}
	arts, _ := db.ListScanArtifacts("old")
	disk, _ := os.ReadFile(arts[0].LocalPath)
	stored, err := db.OpenScanFile("old", arts[0].FileName)
	if err != nil {
		t.Fatal(err)
	}
	inDB, _ := io.ReadAll(stored)
	for where, text := range map[string]string{"disk": string(disk), "database": string(inDB)} {
		if strings.Contains(text, key) || !strings.Contains(text, "acme/app") {
			t.Errorf("%s: %s", where, text)
		}
	}
	if rows, files, err := maskStoredKeys(); rows+files != 0 || err != nil {
		t.Errorf("again: %d %d %v", rows, files, err)
	}
}
