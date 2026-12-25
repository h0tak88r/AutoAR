package db

import (
	"errors"
	"testing"
)

func TestCVETemplateRoundTrip(t *testing.T) {
	testDB(t)
	flagTestCVE(t, "CVE-2026-7201", true)
	flagTestCVE(t, "CVE-2026-7202", true)
	if got, err := GetCVETemplate("CVE-2026-7201"); err != nil || got != nil {
		t.Fatalf("no template yet: %+v %v", got, err)
	}
	if err := SaveCVETemplate(CVETemplate{CVEID: "CVE-2026-7201", Body: " \n"}); err == nil {
		t.Fatal("an empty template was saved")
	}
	for _, v := range []CVETemplate{
		{CVEID: " cve-2026-7201 ", Source: "agent", TemplateID: "a", Body: "id: a\n", SavedBy: "MCP"},
		{CVEID: "CVE-2026-7201", Source: "edited", TemplateID: "b", Body: "id: b\n# it's 100% ours\n", SavedBy: "alice"},
	} {
		if err := SaveCVETemplate(v); err != nil {
			t.Fatal(err)
		}
	}
	got, err := GetCVETemplate("cve-2026-7201")
	if err != nil || got == nil || got.Source != "edited" || got.TemplateID != "b" || got.Body != "id: b\n# it's 100% ours\n" || got.SavedBy != "alice" || got.SavedAt == 0 {
		t.Fatalf("the last save counts: %+v %v", got, err)
	}
	if m, err := CVETemplateSources([]string{"cve-2026-7201", "CVE-2026-7202"}); err != nil || len(m) != 1 || m["CVE-2026-7201"] != "edited" {
		t.Fatalf("sources: %v %v", m, err)
	}
	if m, err := CVETemplateSources(nil); err != nil || len(m) != 0 {
		t.Fatalf("no ids: %v %v", m, err)
	}
	// A CVE with a template needs none written: it is not on that worklist.
	if recs, err := ActionableCVEs(10); err != nil || len(recs) != 1 || recs[0].CVEID != "CVE-2026-7202" {
		t.Fatalf("worklist: %+v %v", recs, err)
	}
	if err := DeleteCVETemplate("CVE-2026-7201"); err != nil {
		t.Fatal(err)
	}
	if got, _ := GetCVETemplate("CVE-2026-7201"); got != nil {
		t.Fatalf("still there: %+v", got)
	}
}

func TestCVEVerdict(t *testing.T) {
	testDB(t)
	const id, other = "CVE-2026-7301", "CVE-2026-7302"
	flagTestCVE(t, id, true)
	flagTestCVE(t, other, true)
	set := func(verdict string) {
		t.Helper()
		if err := SetCVEVerdict(id, verdict, "seen on a lab", "alice"); err != nil {
			t.Fatalf("%s: %v", verdict, err)
		}
	}
	state := func() (validated bool, by, flag string) {
		t.Helper()
		rec, err := GetCVE(id)
		if err != nil {
			t.Fatal(err)
		}
		if f, _ := GetCVEFlag(id); f != nil {
			flag = f.Kind
		}
		return rec.ValidatedAt > 0, rec.ValidatedBy, flag
	}
	list := func(verdict string) []string { return listIDs(t, CVEFilter{Verdict: verdict}) }

	set(CVEVerdictValidated)
	if ok, by, flag := state(); !ok || by != "alice" || flag != "" {
		t.Fatalf("validated: %v %q %q", ok, by, flag)
	}
	if ids := list(CVEVerdictValidated); !sameSet(ids, id) {
		t.Fatalf("validated filter: %v", ids)
	}
	// The radar's next read of the CVE keeps the verdict.
	if err := UpsertCVE(CVERecord{CVEID: id, Description: "new text", CVSSScore: 9.8}); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := state(); !ok {
		t.Fatal("a radar update cleared the verdict")
	}
	// The two verdicts exclude each other.
	set(CVEFlagFalsePositive)
	if ok, by, flag := state(); ok || by != "" || flag != CVEFlagFalsePositive {
		t.Fatalf("false positive: %v %q %q", ok, by, flag)
	}
	if ids := list(CVEFlagFalsePositive); !sameSet(ids, id) || len(list(CVEVerdictValidated)) != 0 || len(list(CVEFlagRemoved)) != 0 {
		t.Fatalf("false positive filter: %v", ids)
	}
	if ids := listIDs(t, CVEFilter{}); !sameSet(ids, other) {
		t.Fatalf("a false positive leaves the list: %v", ids)
	}
	set(CVEVerdictValidated)
	if ok, _, flag := state(); !ok || flag != "" {
		t.Fatalf("back to validated: %v %q", ok, flag)
	}
	set(CVEVerdictNone)
	if ok, by, flag := state(); ok || by != "" || flag != "" {
		t.Fatalf("cleared: %v %q %q", ok, by, flag)
	}
	if err := SetCVEVerdict(id, CVEFlagRemoved, "", "alice"); err == nil {
		t.Fatal("removed is not a verdict")
	}
	if err := SetCVEVerdict("CVE-2026-9999", CVEVerdictValidated, "", "alice"); !errors.Is(err, ErrCVENotFound) {
		t.Fatalf("untracked: %v", err)
	}
	// A removed CVE stays removed.
	if _, err := RemoveCVEs([]string{id}, "", "alice"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{CVEVerdictNone, CVEVerdictValidated, CVEFlagFalsePositive} {
		if err := SetCVEVerdict(id, v, "", "bob"); !errors.Is(err, ErrCVERemoved) {
			t.Fatalf("%q on a removed CVE: %v", v, err)
		}
	}
	if n, err := CountRemovedCVEs(); err != nil || n != 1 || !sameSet(list(CVEFlagRemoved), id) {
		t.Fatalf("removed: %d %v", n, err)
	}
	if _, _, err := ListCVEs(CVEFilter{Verdict: "maybe"}); err == nil {
		t.Fatal("an unknown verdict was accepted")
	}
}
