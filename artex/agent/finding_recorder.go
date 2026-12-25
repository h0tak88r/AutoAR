package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// DuplicateTrafficBinder is implemented by a FindingRecorder that can add
// verified traffic to a finding of the given task that is already registered.
// report_finding uses it when it refuses a report as a duplicate, so that the
// traffic the report carried is not lost with it. A finding of another task
// must be refused.
type DuplicateTrafficBinder interface {
	BindForTask(ctx context.Context, taskID, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error)
}

// DuplicateProofImprover is implemented by a FindingRecorder that can also tell,
// from the traffic it verifies, whether a duplicate report proves the finding
// better than what is recorded, and then adds the evidence text of the report to
// the finding. It returns the committed binding list and what got better (empty
// when nothing did). On an error nothing is written and the report is handled
// as any other duplicate.
type DuplicateProofImprover interface {
	BindBetterForTask(ctx context.Context, taskID, findingID int64, refs []db.TrafficRef, evidence string) (*db.FindingTraffic, []string, error)
}

// TrafficCaptureChecker is implemented by a FindingRecorder that owns the live
// traffic capture (the host's evidence store). Plan() hands it to prove_goal so
// a finding's bound traffic_ref must still exist in that capture. Without it,
// finding proofs are refused (#124, P4.3).
type TrafficCaptureChecker interface {
	TrafficExists(ctx context.Context, trafficID string) (bool, error)
}

// TaskTrafficCaptureChecker is implemented by a FindingRecorder that can check
// whether a captured exchange exists AND belongs to a specific task.
// record_coverage uses it so one task cannot cite another task's or unowned
// traffic as clean-coverage evidence.
type TaskTrafficCaptureChecker interface {
	TrafficExistsForTask(ctx context.Context, taskID int64, trafficID string) (bool, error)
}

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
