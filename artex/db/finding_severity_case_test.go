package db

import (
	"context"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// A model can write the severity of report_finding as "High" or " critical ".
// The finding must be stored with the canonical lowercase level, or the
// severity counters and every min_severity notification channel skip it.
func TestRecordFindingStoresCanonicalSeverity(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"min_severity":"high"}`)

	tk, err := d.CreateTask("severity case test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	f, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "SQL injection", Name: "severity case",
		Severity: " High ", Summary: "summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, f.FindingID)
		_, _ = d.DeleteFinding(f.FindingID)
	})

	var severity string
	if err := d.QueryRow(`SELECT severity FROM findings WHERE id=$1`, f.FindingID).Scan(&severity); err != nil {
		t.Fatal(err)
	}
	if severity != SeverityHigh {
		t.Fatalf("stored severity = %q, want %q", severity, SeverityHigh)
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries dl JOIN notification_events ev ON ev.id=dl.event_id
WHERE dl.channel_id=$1 AND ev.finding_id=$2`, ch.ID, f.FindingID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("a high finding must reach the min_severity=high channel, got %d deliveries", deliveries)
	}

	moderate, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "SQL injection", Name: "moderate severity",
		Severity: " Moderate ", Summary: "summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, moderate.FindingID)
		_, _ = d.DeleteFinding(moderate.FindingID)
	})
	var moderateSeverity string
	if err := d.QueryRow(`SELECT severity FROM findings WHERE id=$1`, moderate.FindingID).Scan(&moderateSeverity); err != nil {
		t.Fatal(err)
	}
	if moderateSeverity != SeverityMedium {
		t.Fatalf("stored moderate severity = %q, want %q", moderateSeverity, SeverityMedium)
	}
	if _, err := d.Exec(`UPDATE findings SET severity=E'\tmoderate\n' WHERE id=$1`, moderate.FindingID); err != nil {
		t.Fatal(err)
	}

	filter := FindingFilter{TaskID: fmt.Sprint(tk.ID), Severity: " Medium "}
	page, total, err := d.ListFindingsPage(filter, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(page) != 1 || page[0].ID != moderate.FindingID {
		t.Fatalf("legacy moderate severity filter = %#v (total %d), want the medium finding", page, total)
	}
	groups, _, findingTotal, err := d.ListFindingGroups(filter, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if findingTotal != 1 || len(groups) != 1 || groups[0].Medium != 1 {
		t.Fatalf("legacy moderate group = %#v (total %d), want one medium finding", groups, findingTotal)
	}
	stats, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Medium < 1 {
		t.Fatalf("legacy moderate finding missing from medium stats: %+v", stats)
	}
	sorted, total, err := d.ListFindingsPage(FindingFilter{TaskID: fmt.Sprint(tk.ID), Sort: "severity"}, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || len(sorted) != 2 || sorted[0].ID != f.FindingID || sorted[1].ID != moderate.FindingID {
		t.Fatalf("severity sort = %#v (total %d), want high then legacy moderate", sorted, total)
	}
}

func TestNormalizeArchivedFindingStatsFoldsLegacyModerateBucket(t *testing.T) {
	t.Parallel()
	aggregate := taskArchiveAggregate{
		Findings:     map[string]int{"moderate": 2, "high": 1},
		FindingStats: FindingStats{Total: 3, High: 1},
	}
	normalizeArchivedFindingStats(&aggregate)
	if aggregate.FindingStats.Total != 3 || aggregate.FindingStats.High != 1 || aggregate.FindingStats.Medium != 2 {
		t.Fatalf("normalized archived stats = %+v, want 3 total with 1 high and 2 medium", aggregate.FindingStats)
	}
}

func TestWhitespaceOnlySeverityFilterRemainsRestrictive(t *testing.T) {
	t.Parallel()
	where, args := (FindingFilter{Severity: " \t "}).where()
	if where != " WHERE FALSE" || len(args) != 0 {
		t.Fatalf("whitespace-only severity filter = (%q, %#v), want restrictive FALSE", where, args)
	}
}
