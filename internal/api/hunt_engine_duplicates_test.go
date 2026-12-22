package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The weaker finding was copied as reportable, then the hunt closed it for a
// stronger one: one entry stays reportable, the other one is rejected and names
// it, in whatever order the hunt lists them.
func TestHuntStrongerFindingTakesOver(t *testing.T) {
	for _, strongFirst := range []bool{true, false} {
		for _, seenBefore := range []bool{true, false} {
			t.Run(fmt.Sprintf("strong first %v, seen before %v", strongFirst, seenBefore), func(t *testing.T) {
				huntTestDB(t)
				e := newFakeEngine(t)
				huntCatchNotifications(t)
				now := time.Now().UTC().Format(time.RFC3339)
				weak, strong := huntTestFinding(8, "ts", now, "severity", "medium"), huntTestFinding(6, "ts", now, "severity", "medium")
				huntVerify(weak)
				e.findings = []map[string]any{weak}
				if seenBefore {
					e.findings = append(e.findings, strong)
				}
				huntSync(t)

				huntVerify(strong)
				huntReject(weak, "Duplicate: of finding 6. That one proves more")
				if e.findings = []map[string]any{weak, strong}; strongFirst {
					e.findings = []map[string]any{strong, weak}
				}
				huntSync(t)
				open, closed := huntStage(t, "reportable"), huntStage(t, "not_reportable")
				if len(open) != 1 || len(closed) != 1 {
					t.Fatalf("after one round: %d reportable, %d not", len(open), len(closed))
				}
				huntSync(t)
				open, closed = huntStage(t, "reportable"), huntStage(t, "not_reportable")
				if len(open) != 1 || len(closed) != 1 || huntFindingCount(t) != 2 {
					t.Fatalf("%d reportable, %d not", len(open), len(closed))
				}
				if want := fmt.Sprintf("finding #%d.", open[0].ID); !strings.Contains(closed[0].AI.Reason, want) {
					t.Errorf("the closed one says %q, want %q", closed[0].AI.Reason, want)
				}
				if id, err := db.HuntEngineFindingCopy(6); err != nil || id != open[0].ID {
					t.Errorf("finding 6 is entry %d, reportable is %d (%v)", id, open[0].ID, err)
				}
			})
		}
	}
}
