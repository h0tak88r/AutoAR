package db

import "testing"

func TestRejectedFindingsIncludesDirectSourcesOnly(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	grand, err := d.CreateTask("grand rejected", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	source, err := d.CreateTaskWithOptions("source rejected", "goal", TaskCreateOptions{
		SourceTaskIDs: []int64{grand.ID},
	})
	if err != nil {
		_ = d.DeleteTask(grand.ID)
		t.Fatal(err)
	}
	current, err := d.CreateTaskWithOptions("current rejected", "goal", TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		_ = d.DeleteTask(source.ID)
		_ = d.DeleteTask(grand.ID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "current task", d.DeleteTask(current.ID))
		cleanupErr(t, "source task", d.DeleteTask(source.ID))
		cleanupErr(t, "grand task", d.DeleteTask(grand.ID))
	})

	addFindingNode := func(expID int64, status string) int64 {
		t.Helper()
		id, addErr := d.Exploration(expID).AddNode(KindFinding, map[string]any{
			"summary": "finding " + status,
			"status":  status,
		}, 0, "confirmed", "worker", nil)
		if addErr != nil {
			t.Fatal(addErr)
		}
		return id
	}

	grandFP := addFindingNode(grand.ExplorationID, FindingFalsePositive)
	sourceFP := addFindingNode(source.ExplorationID, FindingFalsePositive)
	sourceConfirmed := addFindingNode(source.ExplorationID, FindingConfirmed)
	sourceDup := addFindingNode(source.ExplorationID, FindingDuplicate)
	currentFP := addFindingNode(current.ExplorationID, FindingFalsePositive)

	rejected, err := d.Exploration(current.ExplorationID).RejectedFindings()
	if err != nil {
		t.Fatal(err)
	}
	if !rejected[currentFP] {
		t.Errorf("expected current false_positive %d in rejected set %v", currentFP, rejected)
	}
	if !rejected[sourceFP] {
		t.Errorf("expected direct source false_positive %d in rejected set %v", sourceFP, rejected)
	}
	if rejected[sourceConfirmed] || rejected[sourceDup] {
		t.Errorf("non-false-positive source findings should not be rejected: %v", rejected)
	}
	if rejected[grandFP] {
		t.Errorf("indirect grand-source false_positive %d should not be included: %v", grandFP, rejected)
	}
}
