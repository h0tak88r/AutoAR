package utils

import (
	"path/filepath"
	"testing"
)

func TestResultFileSinkOnlyGetsTheScansOwnFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("AUTOAR_RESULTS_DIR", "res")
	var got []string
	SetResultFileSink(func(scanID, path string) { got = append(got, scanID+":"+filepath.Base(path)) })
	t.Cleanup(func() { SetResultFileSink(nil) })

	notifyResultFile("scan-1", filepath.Join(GetScanResultsDir("scan-1"), "nuclei-public-http.json"))
	notifyResultFile("scan-1", filepath.Join(GetResultsDir(), "example.com", "vulnerabilities", "nuclei-public-http.json"))
	notifyResultFile("scan-1", filepath.Join(GetScanResultsDir("scan-10"), "x.json"))
	notifyResultFile("", filepath.Join(GetScanResultsDir(""), "x.json"))
	if len(got) != 1 || got[0] != "scan-1:nuclei-public-http.json" {
		t.Fatalf("sink got %v, want only the scan's own file", got)
	}
}

func TestEmitLiveResultNamesTheFile(t *testing.T) {
	var got []string
	SetLiveResultSink(func(scanID, source string, line []byte) { got = append(got, scanID+":"+source+":"+string(line)) })
	t.Cleanup(func() { SetLiveResultSink(nil) })
	EmitLiveResult("scan-1", "/x/vulnerabilities/nuclei-public-http.json", []byte("{}"))
	EmitLiveResult("", "/x/a.json", []byte("{}"))
	EmitLiveResult("scan-1", "/x/a.json", nil)
	if len(got) != 1 || got[0] != "scan-1:nuclei-public-http.json:{}" {
		t.Fatalf("sink got %v", got)
	}
}
