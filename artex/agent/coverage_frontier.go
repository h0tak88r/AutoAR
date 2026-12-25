package agent

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	coverageFrontierField       = "coverage_frontier"
	plannerFrontierTopUncovered = 10
	plannerFrontierGatePreview  = 5
	workerFrontierTopUncovered  = 25
)

func (t *ToolSet) loadCoverageFrontier(topN int) (*db.CoverageFrontierReport, error) {
	if t.frontierSummaryFn != nil {
		return t.frontierSummaryFn(t.taskID)
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, nil
	}
	_, _, _ = t.as.RefreshFrontierFromTaskAssets(t.taskID)
	return t.as.CoverageFrontierSummary(t.taskID, topN)
}

func (t *ToolSet) loadWorkerCoverageFrontier(topN int) (*db.CoverageFrontierReport, error) {
	if t.frontierSummaryFn != nil {
		return t.frontierSummaryFn(t.taskID)
	}
	if t.as == nil || t.taskID <= 0 {
		return nil, nil
	}
	return t.as.CoverageFrontierSummary(t.taskID, topN)
}

// workerCoverageFrontierBlock returns a concise, bounded, untrusted-data-framed
// block of the task's seeded open frontier cells for a worker prompt in coverage
// mode. In goal mode, when coverage is disabled, or when no open frontier cells
// exist, it returns "" so non-coverage tasks incur zero prompt overhead.
func (t *ToolSet) workerCoverageFrontierBlock(env dataEnvelope) string {
	if t.coverageDisabled {
		return ""
	}
	rep, err := t.loadWorkerCoverageFrontier(workerFrontierTopUncovered)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage || len(rep.TopUncovered) == 0 {
		return ""
	}
	return renderWorkerCoverageFrontier(rep, env)
}

func renderWorkerCoverageFrontier(rep *db.CoverageFrontierReport, env dataEnvelope) string {
	if rep == nil || rep.TaskMode != db.TaskModeCoverage || len(rep.TopUncovered) == 0 {
		return ""
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		parts := []string{
			"surface=" + c.Surface,
			"risk_area=" + c.RiskArea,
		}
		if c.Vector != "" {
			parts = append(parts, "vector="+c.Vector)
		}
		if c.Actor != "" {
			parts = append(parts, "actor="+c.Actor)
		}
		line := "- " + strings.Join(parts, " | ")
		if c.RequiresDevice {
			line += " [device]"
		}
		lines = append(lines, line)
	}
	var b strings.Builder
	if rep.DeviceOpenCount > 0 {
		fmt.Fprintf(&b, "\n\n[Seeded open coverage frontier cells (reference for record_coverage; static open %d, device %d / total %d)]:\n",
			rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount)
	} else {
		fmt.Fprintf(&b, "\n\n[Seeded open coverage frontier cells (reference for record_coverage; open %d / total %d)]:\n",
			rep.OpenCount, rep.TotalCount)
	}
	b.WriteString("Stay on your assigned intent. When calling record_coverage for any cell below, reuse its exact seeded surface, risk_area, vector, and actor verbatim instead of inventing custom variants. A vector http:<method> is one HTTP method of the surface: a test of another method does not cover it. A cell closes only when evidence cites what shows the result: the traffic id of a recorded exchange with that surface and method, or an observed fact tied to recorded tool output (for reported, the finding). Cells marked [device] require runtime device/emulator evidence.\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more open frontier cells", rem)
	}
	return b.String()
}

// coverageFrontierBlock returns the planner's Active-SLAM frontier block when
// the task is in coverage mode. In goal mode it returns "".
func (t *ToolSet) coverageFrontierBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled {
		return ""
	}
	limit := plannerFrontierTopUncovered
	if wrapup {
		limit = plannerWrapupMaxGaps
	}
	rep, err := t.loadCoverageFrontier(limit)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return ""
	}
	return renderCoverageFrontier(rep, wrapup, env)
}

func renderCoverageFrontier(rep *db.CoverageFrontierReport, wrapup bool, env dataEnvelope) string {
	return renderCoverageFrontierForDevice(rep, wrapup, env, sandbox.ADBDeviceConfigured())
}

func renderCoverageFrontierForDevice(rep *db.CoverageFrontierReport, wrapup bool, env dataEnvelope, hasDevice bool) string {
	if rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return ""
	}
	var stateParts []string
	for _, st := range []string{
		db.FrontierStateUntested,
		db.FrontierStateRunning,
		db.FrontierStateVerifiedClean,
		db.FrontierStateVulnerable,
		db.FrontierStateOutOfScope,
		db.FrontierStateWaived,
	} {
		if n := rep.CountsByState[st]; n > 0 {
			stateParts = append(stateParts, fmt.Sprintf("%s %d", st, n))
		}
	}
	stateSummary := "empty"
	if len(stateParts) > 0 {
		stateSummary = strings.Join(stateParts, ", ")
	}
	var b strings.Builder
	if wrapup {
		if rep.DeviceOpenCount > 0 && hasDevice {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): open %d (static %d, device %d) / total %d (%s).]\n", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else if rep.DeviceOpenCount > 0 {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): static open %d (device %d) / total %d (%s).]\n", rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): %d uncovered blind spot(s) remaining out of %d total (%s).]\n", rep.OpenCount, rep.TotalCount, stateSummary)
		}
	} else {
		if rep.DeviceOpenCount > 0 && hasDevice {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): open %d (static %d, device %d) / total %d (%s); task completion requires 0 uncovered cells (ADB device configured) or operator waiver]", rep.OpenCount, rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else if rep.DeviceOpenCount > 0 {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): static open %d (device %d) / total %d (%s); static-phase completion requires 0 static open cells or operator waiver]", rep.StaticOpenCount, rep.DeviceOpenCount, rep.TotalCount, stateSummary)
		} else {
			fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): open %d / total %d (%s); task completion requires 0 uncovered cells or operator waiver]", rep.OpenCount, rep.TotalCount, stateSummary)
		}
		if len(rep.RiskClasses) > 0 {
			fmt.Fprintf(&b, " risk_classes=[%s]", strings.Join(rep.RiskClasses, ", "))
		}
	}
	if rep.DeviceOpenCount > 0 {
		if hasDevice {
			fmt.Fprintf(&b, "\n%d open cell(s) require a device and count toward task completion because an ADB device is configured; if the device is unavailable, have an operator waive them.", rep.DeviceOpenCount)
		} else {
			fmt.Fprintf(&b, "\n%d open cell(s) require a device and do not count toward the static-phase completion stop.", rep.DeviceOpenCount)
		}
	}
	if rep.CandidatesOmitted {
		fmt.Fprintf(&b, "\n(candidate enumeration stopped at the %d-cell cap; scope-declared candidates beyond the cap are not represented)", db.MaxFrontierCellsPerTask)
	}
	b.WriteString(renderCoverageEpoch(rep, hasDevice))
	if len(rep.TopUncovered) == 0 {
		return b.String()
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		line := "- " + c.String()
		if c.Late {
			line += " [late]"
		}
		lines = append(lines, line)
	}
	b.WriteString("\nTop uncovered blind spots (dispatch intents targeting these and record outcomes via record_coverage; a cell closes only on cited recorded proof, and vector=http:<method> is one HTTP method):\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more uncovered cells", rem)
	}
	return b.String()
}

// renderCoverageEpoch says which open cells hold the task open. It is empty when
// all of them do.
func renderCoverageEpoch(rep *db.CoverageFrontierReport, hasDevice bool) string {
	if rep.Epoch == 0 || rep.LateOpenCount == 0 {
		return ""
	}
	text := fmt.Sprintf("\nCoverage epoch %d of at most %d is frozen: %d open cell(s) gate completion. %d open cell(s) marked [late] were found after that", rep.Epoch, rep.MaxEpochs, rep.BlockingOpenCountForDevice(hasDevice), rep.LateOpenCount)
	if rep.Epoch < rep.MaxEpochs {
		return text + ": they gate the next epoch, which starts once this one is covered."
	}
	return text + " and no longer gate completion: test them while the task runs, whatever stays open is reported as untested."
}

// coverageFrontierBlocker returns a non-empty refusal message when the task is
// in coverage mode and still has uncovered frontier cells. In goal mode (or
// when 0 open cells remain), it returns "".
func (t *ToolSet) coverageFrontierBlocker() (string, error) {
	rep, err := t.loadCoverageFrontier(plannerFrontierGatePreview)
	if err != nil {
		return "", err
	}
	if rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return "", nil
	}
	hasDevice := sandbox.ADBDeviceConfigured()
	blocking := rep.BlockingOpenCountForDevice(hasDevice)
	if blocking == 0 {
		if rep.CandidatesOmitted {
			return "coverage mode candidate enumeration was capped; candidates beyond the cap are not represented, so completion cannot be claimed from the open count alone", nil
		}
		return "", nil
	}
	preview := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		if c.Late || c.RequiresDevice && !hasDevice {
			continue
		}
		preview = append(preview, c.String())
	}
	if len(preview) == 0 {
		return fmt.Sprintf("coverage mode requires 0 uncovered frontier cells (%d remaining); cover them via record_coverage or have an operator waive them", blocking), nil
	}
	detail := strings.Join(preview, "; ")
	if rem := blocking - len(preview); rem > 0 {
		detail += fmt.Sprintf(" (+%d more)", rem)
	}
	return fmt.Sprintf("coverage mode requires 0 uncovered frontier cells (%d remaining: %s); cover them via record_coverage or have an operator waive them", blocking, detail), nil
}

// coverageFrontierOpen returns the number of uncovered frontier cells of a
// coverage-mode task, and 0 in goal mode.
func (t *ToolSet) coverageFrontierOpen() (int, error) {
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return 0, err
	}
	return rep.BlockingOpenCountForDevice(sandbox.ADBDeviceConfigured()), nil
}

// coverageFrontierCandidatesOmitted reports whether a coverage-mode
// ingestion stopped enumerating candidates at the cap, so stored rows do not
// cover the whole candidate set.
func (t *ToolSet) coverageFrontierCandidatesOmitted() (bool, error) {
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return false, err
	}
	return rep.CandidatesOmitted, nil
}
