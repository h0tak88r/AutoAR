package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestActivityTraceSearchSummaryOnlyAndDetailOptIn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("trace search scope", "trace search scope")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	intentID, err := store.AddIntent(map[string]any{"summary": "trace search work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	appendStep := func(kind, summary, detail string) int64 {
		t.Helper()
		id, appendErr := store.AppendActivity(Activity{
			NodeID: &intentID, Worker: "worker", Kind: kind, Summary: summary, Detail: detail,
		})
		if appendErr != nil {
			t.Fatal(appendErr)
		}
		return id
	}
	summaryID := appendStep("tool_result", "summary needle present", "unrelated detail")
	detailID := appendStep("tool_result", "plain summary", "detail-only needle hidden")
	appendStep("thinking", "thinking needle summary", "thinking needle hidden")

	hits, err := store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "summary needle", 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].ID != summaryID {
		t.Fatalf("summary-only search: hits=%+v, want only step %d", hits, summaryID)
	}

	hits, err = store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "detail-only needle", 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("summary-only search matched detail: hits=%+v", hits)
	}

	hits, err = store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "detail-only needle", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].ID != detailID {
		t.Fatalf("detail search: hits=%+v, want only step %d", hits, detailID)
	}

	hits, err = store.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "thinking needle", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 0 {
		t.Fatalf("thinking rows leaked into trace search: hits=%+v", hits)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.ActivityTraceSearchAllWithSourcesContext(ctx, 0, "summary needle", 10, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context search error=%v, want context.Canceled", err)
	}
}

func TestActivityTraceSearchSummaryOnlyInheritedSource(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	source, err := d.CreateTask("trace search source", "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	current, err := d.CreateTaskWithOptions("trace search current", "current goal", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "current task", d.DeleteTask(current.ID))
		cleanupErr(t, "source task", d.DeleteTask(source.ID))
	})

	sourceStore := d.Exploration(source.ExplorationID)
	sourceIntent, err := sourceStore.AddIntent(map[string]any{"summary": "source trace work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := sourceStore.SetIntentState(sourceIntent, "done"); err != nil {
		t.Fatal(err)
	}
	summaryID, err := sourceStore.AppendActivity(Activity{
		NodeID: &sourceIntent, Worker: "source-worker", Kind: "tool_result",
		Summary: "source summary marker", Detail: "source unrelated detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	detailID, err := sourceStore.AppendActivity(Activity{
		NodeID: &sourceIntent, Worker: "source-worker", Kind: "tool_result",
		Summary: "source plain summary", Detail: "source detail-only marker",
	})
	if err != nil {
		t.Fatal(err)
	}

	currentStore := d.Exploration(current.ExplorationID)
	hits, err := currentStore.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "source summary marker", 20, false)
	if err != nil || len(hits) != 1 || hits[0].ID != summaryID || !hits[0].Inherited || hits[0].SourceTaskID != source.ID {
		t.Fatalf("inherited summary search: hits=%+v err=%v", hits, err)
	}

	hits, err = currentStore.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "source detail-only marker", 20, false)
	if err != nil || len(hits) != 0 {
		t.Fatalf("inherited summary-only search matched detail: hits=%+v err=%v", hits, err)
	}

	hits, err = currentStore.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "source detail-only marker", 20, true)
	if err != nil || len(hits) != 1 || hits[0].ID != detailID || !hits[0].Inherited || hits[0].SourceTaskID != source.ID {
		t.Fatalf("inherited detail search: hits=%+v err=%v", hits, err)
	}

	// Result cap applies after merging local and inherited matches.
	localIntent, err := currentStore.AddIntent(map[string]any{"summary": "local cap work"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 60 {
		if _, err := sourceStore.AppendActivity(Activity{
			NodeID: &sourceIntent, Worker: "source-worker", Kind: "tool_result",
			Summary: fmt.Sprintf("cap marker source %d", i), Detail: "unrelated",
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := currentStore.AppendActivity(Activity{
			NodeID: &localIntent, Worker: "local-worker", Kind: "tool_result",
			Summary: fmt.Sprintf("cap marker local %d", i), Detail: "unrelated",
		}); err != nil {
			t.Fatal(err)
		}
	}
	hits, err = currentStore.ActivityTraceSearchAllWithSourcesContext(context.Background(), 0, "cap marker", 100, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 100 {
		t.Fatalf("merged cap hits=%d, want 100", len(hits))
	}
	var hasLocal, hasInherited bool
	for _, hit := range hits {
		if hit.Inherited {
			hasInherited = true
		} else {
			hasLocal = true
		}
	}
	if !hasLocal || !hasInherited {
		t.Fatalf("merged cap lost provenance: hasLocal=%v hasInherited=%v", hasLocal, hasInherited)
	}
}
