package intercept

import (
	"encoding/json"
	"testing"
)

// The noa compaction tool rewrites a context block: its input is a summary that
// mentions hosts the task already worked with, not a request to any of them.
// Scanning it opened approval requests for a compression that never connects
// anywhere, and the round was denied.
func TestCompressDeclaresNoTargets(t *testing.T) {
	t.Parallel()
	in, err := json.Marshal(map[string]any{
		"content": []map[string]string{{
			"startId": "m00119",
			"topic":   "static pass",
			"summary": "checked https://app.example.com and 198.51.100.9:8443; next api.example.org",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ExtractTargets("Compress", in); len(got) != 0 {
		t.Fatalf("Compress declared targets %v", got)
	}
}
