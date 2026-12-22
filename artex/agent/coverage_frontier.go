package agent

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	coverageFrontierField       = "coverage_frontier"
	plannerFrontierTopUncovered = 10
	plannerFrontierGatePreview  = 5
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
		fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode, wrap-up): %d uncovered blind spot(s) remaining out of %d total (%s).]\n", rep.OpenCount, rep.TotalCount, stateSummary)
	} else {
		fmt.Fprintf(&b, "\n\n[Coverage frontier (coverage mode): open %d / total %d (%s); task completion requires 0 uncovered cells or operator waiver]", rep.OpenCount, rep.TotalCount, stateSummary)
		if len(rep.RiskClasses) > 0 {
			fmt.Fprintf(&b, " risk_classes=[%s]", strings.Join(rep.RiskClasses, ", "))
		}
	}
	if len(rep.TopUncovered) == 0 {
		return b.String()
	}
	lines := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		lines = append(lines, "- "+c.String())
	}
	b.WriteString("\nTop uncovered blind spots (dispatch intents targeting these and record outcomes via record_coverage):\n")
	b.WriteString(env.wrap(coverageFrontierField, strings.Join(lines, "\n")))
	if rem := rep.OpenCount - len(rep.TopUncovered); rem > 0 {
		fmt.Fprintf(&b, "\n- and %d more uncovered cells", rem)
	}
	return b.String()
}

// coverageFrontierBlocker returns a non-empty refusal message when the task is
// in coverage mode and still has uncovered frontier cells. In goal mode (or
// when 0 open cells remain), it returns "".
func (t *ToolSet) coverageFrontierBlocker() (string, error) {
	rep, err := t.loadCoverageFrontier(plannerFrontierGatePreview)
	if err != nil {
		return "", err
	}
	if rep == nil || rep.TaskMode != db.TaskModeCoverage || rep.OpenCount == 0 {
		return "", nil
	}
	preview := make([]string, 0, len(rep.TopUncovered))
	for _, c := range rep.TopUncovered {
		preview = append(preview, c.String())
	}
	detail := strings.Join(preview, "; ")
	if rem := rep.OpenCount - len(preview); rem > 0 {
		detail += fmt.Sprintf(" (+%d more)", rem)
	}
	return fmt.Sprintf("coverage mode requires 0 uncovered frontier cells (%d remaining: %s); cover them via record_coverage or have an operator waive them", rep.OpenCount, detail), nil
}

// coverageFrontierOpen returns the number of uncovered frontier cells of a
// coverage-mode task, and 0 in goal mode.
func (t *ToolSet) coverageFrontierOpen() (int, error) {
	rep, err := t.loadCoverageFrontier(1)
	if err != nil || rep == nil || rep.TaskMode != db.TaskModeCoverage {
		return 0, err
	}
	return rep.OpenCount, nil
}
