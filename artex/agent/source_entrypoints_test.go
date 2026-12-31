package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sourceintel"
)

// The entry points of a source are in the result by their number and in the fact by
// their first names. A source without any has neither.
func TestIngestSourceSurfaceEntrypoints(t *testing.T) {
	entries := make([]string, 0, sourceIngestMaxFactEntrypoints+3)
	for i := range cap(entries) {
		entries = append(entries, fmt.Sprintf(`{"kind":"network","name":"serve_%d","file":"net.c","line":%d}`, i, i+1))
	}
	ingest := func(backend *fakeSourceIngestBackend, extra string) map[string]any {
		t.Helper()
		ts := NewToolSet(nil, "worker-1")
		ts.SetTaskID(7)
		in, _ := json.Marshal(map[string]any{
			"target_host":  "https://app.example.test",
			"surface_json": `{"schema":"artex.source_surface.v1","sinks":[{"kind":"buffer_overflow","file":"net.c","line":4,"symbol":"strcpy","snippet":"strcpy(a, b);"}]` + extra + `}`,
		})
		res, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
		if err != nil || res.IsError {
			t.Fatalf("ingest: %v %s", err, res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	backend := newFakeSourceIngestBackend("app.example.test")
	list := `,"entrypoints":[` + strings.Join(entries, ",") + `]`
	for _, again := range []bool{false, true} {
		out := ingest(backend, list)
		if out["already_ingested"] != again || out["entrypoints_total"] != float64(len(entries)) {
			t.Errorf("result = %v", out)
		}
	}
	detail, ok := ingestFactDetail(backend.facts[0], sourceSurfaceIngestSummaryPrefix)
	var meta sourceSurfaceIngestMeta
	if !ok || json.Unmarshal([]byte(detail), &meta) != nil {
		t.Fatalf("fact = %s", backend.facts[0].Payload)
	}
	if meta.EntrypointsTotal != len(entries) || len(meta.Entrypoints) != sourceIngestMaxFactEntrypoints || meta.Entrypoints[1] != "network serve_1 net.c:2" {
		t.Errorf("entry points of the fact = %d, %q", meta.EntrypointsTotal, meta.Entrypoints)
	}
	cell := fakeFrontierKey{"https://app.example.test", "source:memory_safety", "native_code", ""}
	if len(backend.frontier) != 1 || backend.frontier[cell] == "" {
		t.Errorf("frontier = %v", backend.frontier)
	}

	backend = newFakeSourceIngestBackend("app.example.test")
	for range 2 {
		if out := ingest(backend, ""); out["entrypoints_total"] != nil {
			t.Errorf("result = %v", out)
		}
	}
	if payload := string(backend.facts[0].Payload); strings.Contains(payload, "entrypoints") {
		t.Errorf("fact = %s", payload)
	}
}

func TestMemorySafetyRiskArea(t *testing.T) {
	area := sourceSinkRiskArea(sourceintel.SinkMemorySafety)
	classes, _ := db.CoverageProfileClasses("android_apk")
	if area != "native_code" || !slices.Contains(classes, area) {
		t.Errorf("risk area = %q, known are %v", area, classes)
	}
}
