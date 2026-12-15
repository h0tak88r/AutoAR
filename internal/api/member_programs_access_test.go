package api

import "testing"

// Members read the Programs tab (catalog, watch status, decision log) but keep
// no other bug-bounty surface, and may send only the read-only scope-summaries
// POST — never a decision write or the watch test.
func TestMemberProgramsAccessGating(t *testing.T) {
	// Readable by a member: carved out of the blocked /api/scope and
	// /api/programs prefixes.
	for _, p := range []string{
		"/api/scope/programs",
		"/api/scope/program-detail",
		"/api/scope/program-policy",
		"/api/scope/watch-status",
		"/api/scope/program-summaries",
		"/api/programs/decisions",
		"/api/programs/decisions/export",
		"/api/programs/intel",
		// The Findings tab and the AI agent are shared with members.
		"/api/findings",
		"/api/findings/:id",
		"/api/ai/agent/chat",
	} {
		if memberBlockedPath(p) {
			t.Errorf("%s should be readable by a member (not blocked)", p)
		}
	}

	// Still blocked for members: the rest of the bug-bounty surface, including
	// the Programs-tab write routes.
	for _, p := range []string{
		"/api/cves",
		"/api/ports/discovered",
		"/api/scope/watch-test",
		"/api/scope/debug",
	} {
		if !memberBlockedPath(p) {
			t.Errorf("%s must stay blocked for members", p)
		}
	}

	// The scope-summaries POST is the only Programs-tab write a read-only member
	// may send; a decision write is not.
	if !memberProgramsSummaryAllowed("/api/scope/program-summaries") {
		t.Error("scope/program-summaries POST should be allowed for members")
	}
	for _, p := range []string{"/api/programs/decisions", "/api/scope/watch-test", "/api/findings"} {
		if memberProgramsSummaryAllowed(p) {
			t.Errorf("%s must not be an allowed member mutation", p)
		}
	}
}
