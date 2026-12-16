package api

import "testing"

// Members see every dashboard page except Money Management: no path is
// closed to them by prefix except the stored platform credentials (the other
// admin-only routes carry requireAdmin). The Programs-tab writes still fail
// the read-only check, except the scope-summaries POST.
func TestMemberProgramsAccessGating(t *testing.T) {
	for _, p := range []string{
		"/api/scope/programs",
		"/api/scope/program-detail",
		"/api/scope/program-policy",
		"/api/scope/watch-status",
		"/api/scope/program-summaries",
		"/api/scope/platforms",
		"/api/scope-autopilot",
		"/api/programs/decisions",
		"/api/programs/decisions/export",
		"/api/programs/intel",
		"/api/programs/assets",
		"/api/cves",
		"/api/ports",
		"/api/digest/preview",
		"/api/subdomains/discovered",
		"/api/triage",
		"/api/findings",
		"/api/findings/:id",
		"/api/ai/agent/chat",
	} {
		if memberBlockedPath(p) {
			t.Errorf("%s should be readable by a member (not blocked)", p)
		}
	}

	// Closed to members whatever the method: the stored platform credentials.
	for _, p := range []string{"/api/credentials", "/api/credentials/:id/reveal"} {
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
