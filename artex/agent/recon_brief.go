package agent

import (
	"context"
	"strconv"

	"github.com/Autumn-27/artex/traffic"
)

// reconFirstRule is code-owned and sent only while traffic is recorded, when
// recon_covered exists. It names the order of route discovery, not a limit: the
// wordlist run that record_coverage asks for stays one of its steps.
const reconFirstRule = "\n- Route discovery order: first read what the application gives by itself: the HTML, the scripts and source maps, the manifests, robots.txt, the sitemap and the OpenAPI or GraphQL description. Then run at most one wordlist per prefix, one tool at a time, starting with the curated list. recon_covered in task_brief lists the prefixes this task already swept (not_found and routes count the distinct paths directly below each one): do not sweep them again unless you have a new identity, a new Host header or another kind of wordlist, and say which. A new prefix found on the way is always worth a run."

type reconCoverageKey struct{}

// WithReconCoverage gives the agents of ctx the path prefixes that a task
// already tested, for task_brief.
func WithReconCoverage(ctx context.Context, covered func(taskID string) []traffic.ReconCoverage) context.Context {
	return context.WithValue(ctx, reconCoverageKey{}, covered)
}

func (t *ToolSet) reconCovered(ctx context.Context) []traffic.ReconCoverage {
	covered, _ := ctx.Value(reconCoverageKey{}).(func(string) []traffic.ReconCoverage)
	if covered == nil || t.taskID <= 0 {
		return nil
	}
	return covered(strconv.FormatInt(t.taskID, 10))
}
