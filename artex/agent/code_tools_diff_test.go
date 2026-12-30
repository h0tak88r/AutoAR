package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Two workers in one task analyzing distinct local directories both named relative "repo"
// must not overwrite or clear each other's diff leads, while keeping displayed file paths
// relative.
func TestCodeDiffMultiWorkerSourceIdentity(t *testing.T) {
	f1 := newCodeFixture(t)
	f2 := &codeFixture{
		t:    t,
		base: f1.base,
		dir:  ensureRunDir(f1.base, codeTask, 2),
		ts:   f1.ts,
	}

	makeBefore := func(route string) string {
		return strings.Replace(diffBefore, "/admin", route, 1)
	}
	makeBad := func(route string) string {
		return strings.Replace(makeBefore(route), "func show(name string) {}", "func show(name string) { exec.Command(name).Run() }", 1)
	}

	base1 := f1.gitCommit("repo", map[string]string{"web.go": makeBefore("/alpha")})
	bad1 := f1.gitCommit("repo", map[string]string{"web.go": makeBad("/alpha")}, base1)
	good1 := f1.gitCommit("repo", map[string]string{"web.go": makeBefore("/alpha"), "README": "clean\n"}, bad1)

	base2 := f2.gitCommit("repo", map[string]string{"web.go": makeBefore("/beta")})
	bad2 := f2.gitCommit("repo", map[string]string{"web.go": makeBad("/beta")}, base2)
	good2 := f2.gitCommit("repo", map[string]string{"web.go": makeBefore("/beta"), "README": "clean\n"}, bad2)

	backend := newFakeSourceIngestBackend("app.example.test")

	// Worker 1 ingests diff leads from its own local "repo".
	var out1 diffOut
	f1.runDiff(codeDiffInput{RepoDir: "repo", BaseRef: base1, HeadRef: bad1, TargetHost: "app.example.test"}, backend, &out1)
	if out1.Error != "" {
		t.Fatalf("worker 1 ingest error: %q", out1.Error)
	}
	sources := sourceExposures.leadSources(codeTask)
	if len(sources) != 1 || len(sources[0].leads) != 1 {
		t.Fatalf("after worker 1 diff: got %+v, want 1 source with 1 lead", sources)
	}
	if got := sources[0].leads[0]; got.Path != "/alpha" || got.File != "repo/web.go" {
		t.Fatalf("worker 1 lead = %+v, want path /alpha and relative file repo/web.go", got)
	}
	// Fact details must keep relative displayed paths and must not leak worker directory paths.
	if len(backend.facts) != 1 {
		t.Fatalf("facts after worker 1 = %d, want 1", len(backend.facts))
	}
	var fact1 struct{ Detail string }
	_ = json.Unmarshal(backend.facts[0].Payload, &fact1)
	if !strings.Contains(fact1.Detail, "repo/web.go") || strings.Contains(fact1.Detail, f1.dir) {
		t.Errorf("worker 1 fact detail should show relative path only: %s", fact1.Detail)
	}

	// Worker 2 ingests diff leads from its own local "repo" for the same target_host:
	// Worker 1's leads must remain intact alongside Worker 2's leads.
	var out2 diffOut
	f2.runDiff(codeDiffInput{RepoDir: "repo", BaseRef: base2, HeadRef: bad2, TargetHost: "app.example.test"}, backend, &out2)
	if out2.Error != "" {
		t.Fatalf("worker 2 ingest error: %q", out2.Error)
	}
	sources = sourceExposures.leadSources(codeTask)
	if len(sources) != 2 {
		t.Fatalf("after worker 2 diff: got %d sources (%+v), want 2", len(sources), sources)
	}
	byPath := map[string]string{}
	for _, s := range sources {
		for _, l := range s.leads {
			byPath[l.Path] = l.File
		}
	}
	if byPath["/alpha"] != "repo/web.go" || byPath["/beta"] != "repo/web.go" {
		t.Fatalf("expected both workers' leads with relative paths, got %v", byPath)
	}

	// Worker 2 runs an empty diff on its local "repo":
	// Worker 2's leads must clear, while Worker 1's leads must NOT be cleared.
	f2.runDiff(codeDiffInput{RepoDir: "repo", BaseRef: base2, HeadRef: good2, TargetHost: "app.example.test"}, backend, &diffOut{})
	sources = sourceExposures.leadSources(codeTask)
	if len(sources) != 1 || len(sources[0].leads) != 1 || sources[0].leads[0].Path != "/alpha" || sources[0].leads[0].File != "repo/web.go" {
		t.Fatalf("after worker 2 empty diff: got %+v, want only worker 1 /alpha lead intact", sources)
	}

	// Worker 1 runs an empty diff on its own local "./repo/" (normalized to same abs repo):
	// Worker 1's own leads must now clear.
	if _, err := f1.ts.runCodeDiff(context.Background(), f1.dir, codeDiffInput{RepoDir: "./repo/", BaseRef: base1, HeadRef: good1, TargetHost: "app.example.test"}, backend); err != nil {
		t.Fatalf("worker 1 empty diff error: %v", err)
	}
	if sources = sourceExposures.leadSources(codeTask); len(sources) != 0 {
		t.Fatalf("after worker 1 empty diff: got %+v, want 0 sources", sources)
	}
}
