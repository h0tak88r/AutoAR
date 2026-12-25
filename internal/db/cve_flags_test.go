package db

import (
	"errors"
	"testing"
)

func flagTestCVE(t *testing.T, id string, poc bool) {
	t.Helper()
	if err := UpsertCVE(CVERecord{CVEID: id, Description: "RCE in example product", CVSSScore: 9.1,
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", FirstSeenAt: 100, LastSeenAt: 100}); err != nil {
		t.Fatal(err)
	}
	if poc {
		if err := MarkCVEPoC(id, 9.1, "github", "https://github.com/example/"+id, 200); err != nil {
			t.Fatal(err)
		}
	}
}

func listIDs(t *testing.T, f CVEFilter) []string {
	t.Helper()
	rows, total, err := ListCVEs(f)
	if err != nil {
		t.Fatal(err)
	}
	if total != len(rows) {
		t.Fatalf("total %d, rows %d", total, len(rows))
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.CVEID)
	}
	return ids
}

func sameSet(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]bool{}
	for _, x := range a {
		m[x] = true
	}
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

// A flag saves and reads back; flagging again changes it; the kind is
// normalised and checked; only tracked CVEs can be flagged; unflagging
// deletes the row.
func TestCVEFlagRoundTrip(t *testing.T) {
	testDB(t)
	flagTestCVE(t, "CVE-2026-7001", true)

	f, err := FlagCVE(" cve-2026-7001 ", "False positive", "  the PoC   only prints a banner ", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if f.CVEID != "CVE-2026-7001" || f.Kind != CVEFlagFalsePositive || f.Reason != "the PoC only prints a banner" || f.FlaggedBy != "alice" || f.FlaggedAt == 0 {
		t.Fatalf("saved: %+v", f)
	}
	got, err := GetCVEFlag("CVE-2026-7001")
	if err != nil || got == nil || got.Reason != f.Reason || !CVEFlagged("cve-2026-7001") {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if f, err = FlagCVE("CVE-2026-7001", "not valid", "", "bob"); err != nil || f.Kind != CVEFlagInvalid || f.Reason != "" || f.FlaggedBy != "bob" {
		t.Fatalf("re-flag: %+v %v", f, err)
	}
	if _, err := FlagCVE("CVE-2026-7001", "someday", "", "x"); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
	if _, err := FlagCVE("CVE-2026-9999", "", "", "x"); !errors.Is(err, ErrCVENotFound) {
		t.Fatalf("untracked CVE: %v", err)
	}
	for in, want := range map[string]string{"": CVEFlagFalsePositive, "FP": CVEFlagFalsePositive, "false-positive": CVEFlagFalsePositive,
		"invalid": CVEFlagInvalid, "Not Valid": CVEFlagInvalid, "maybe": ""} {
		if got := NormalizeCVEFlagKind(in); got != want {
			t.Errorf("NormalizeCVEFlagKind(%q) = %q, want %q", in, got, want)
		}
	}

	had, err := UnflagCVE("CVE-2026-7001")
	if err != nil || !had || CVEFlagged("CVE-2026-7001") {
		t.Fatalf("unflag: had=%v err=%v", had, err)
	}
	if had, err = UnflagCVE("CVE-2026-7001"); err != nil || had {
		t.Fatalf("unflag twice: had=%v err=%v", had, err)
	}
}

// The radar list hides flagged CVEs by default, shows only them on request,
// or both; the run=waiting filter lists CVEs waiting for an approval; the
// backlog counts and worklists leave flagged CVEs out.
func TestCVEFlagFiltersLists(t *testing.T) {
	testDB(t)
	for _, id := range []string{"CVE-2026-7101", "CVE-2026-7102", "CVE-2026-7103"} {
		flagTestCVE(t, id, true)
	}
	if _, err := FlagCVE("CVE-2026-7102", CVEFlagFalsePositive, "fake PoC", "alice"); err != nil {
		t.Fatal(err)
	}

	if ids := listIDs(t, CVEFilter{}); !sameSet(ids, "CVE-2026-7101", "CVE-2026-7103") {
		t.Fatalf("default list must hide the flagged CVE: %v", ids)
	}
	if ids := listIDs(t, CVEFilter{Flagged: CVEFlaggedOnly}); !sameSet(ids, "CVE-2026-7102") {
		t.Fatalf("only flagged: %v", ids)
	}
	if ids := listIDs(t, CVEFilter{Flagged: CVEFlaggedAny}); len(ids) != 3 {
		t.Fatalf("any: %v", ids)
	}
	if _, _, err := ListCVEs(CVEFilter{Flagged: "maybe"}); err == nil {
		t.Fatal("an unknown flag filter was accepted")
	}
	if n, err := CountRemovedCVEs(); err != nil || n != 0 {
		t.Fatalf("a false positive is not a removed CVE: %d %v", n, err)
	}
	set, err := FlaggedCVEIDs()
	if err != nil || len(set) != 1 || !set["CVE-2026-7102"] {
		t.Fatalf("flagged set: %v %v", set, err)
	}
	flags, err := CVEFlagsFor([]string{"cve-2026-7101", "CVE-2026-7102"})
	if err != nil || len(flags) != 1 || flags["CVE-2026-7102"] == nil || flags["CVE-2026-7102"].Reason != "fake PoC" {
		t.Fatalf("flags for ids: %+v %v", flags, err)
	}

	// Waiting for approval: 7101 (not flagged) and 7102 (flagged, hidden).
	for _, id := range []string{"CVE-2026-7101", "CVE-2026-7102"} {
		if err := SavePocdayRun(&PocdayRun{CVEID: id, Status: "awaiting_approval", PendingSHA: "abc"}); err != nil {
			t.Fatal(err)
		}
	}
	if ids := listIDs(t, CVEFilter{RunState: CVERunWaiting}); !sameSet(ids, "CVE-2026-7101") {
		t.Fatalf("waiting: %v", ids)
	}
	if ids := listIDs(t, CVEFilter{RunState: CVERunWaiting, Flagged: CVEFlaggedAny}); !sameSet(ids, "CVE-2026-7101", "CVE-2026-7102") {
		t.Fatalf("waiting incl. flagged: %v", ids)
	}

	// Backlog and worklists: the flagged CVE is not counted or offered.
	counts, err := CountPoCCVEsByRunState()
	if err != nil {
		t.Fatal(err)
	}
	if counts[CVERunNever]+counts[CVERunTried] != 2 || counts[CVERunNever] != 1 {
		t.Fatalf("counts must leave the flagged CVE out: %v", counts)
	}
	unraced, total, err := ListUnracedPoCCVEs(10, 0)
	if err != nil || total != 1 || len(unraced) != 1 || unraced[0].CVEID != "CVE-2026-7103" {
		t.Fatalf("unraced: %v %d %v", unraced, total, err)
	}
	if _, err := FlagCVE("CVE-2026-7103", CVEFlagInvalid, "", "alice"); err != nil {
		t.Fatal(err)
	}
	if recs, err := ActionableCVEs(10); err != nil || len(recs) != 1 || recs[0].CVEID != "CVE-2026-7101" {
		t.Fatalf("actionable must leave flagged CVEs out: %v %v", recs, err)
	}

	// Unflagged, it is listed again.
	if _, err := UnflagCVE("CVE-2026-7102"); err != nil {
		t.Fatal(err)
	}
	if ids := listIDs(t, CVEFilter{}); !sameSet(ids, "CVE-2026-7101", "CVE-2026-7102") {
		t.Fatalf("after unflag: %v", ids)
	}
}
