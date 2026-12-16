package api

import (
	"strings"
	"testing"
	"time"
)

func watchProgram(platform, handle, state string, bounty bool, labels ...string) ProgramSummary {
	return ProgramSummary{Platform: platform, Handle: handle, Name: strings.ToUpper(handle) + " Corp",
		SubmissionState: state, OffersBounties: bounty, Sources: labels,
		URL: "https://hackerone.com/" + handle}
}

func TestNewProgramAlertAddsTask(t *testing.T) {
	sent := setupWatchTestDB(t)
	t.Setenv(programTasksKey, "")
	now := time.Now()

	programWatchPauseDiff([]ProgramSummary{watchProgram("h1", "p1", "open", true, "a")}, now)
	if list, _ := loadTasks(); len(list) != 0 {
		t.Fatalf("the silent baseline must add no tasks: %d", len(list))
	}

	programWatchPauseDiff([]ProgramSummary{
		watchProgram("h1", "p1", "open", true, "a"),
		watchProgram("h1", "newbounty", "open", true, "a"),
		watchProgram("h1", "newvdp", "open", false, "a"),
	}, now)
	if countPrefix(*sent, watchMarkerNew+" **New program**") != 2 {
		t.Fatalf("want 2 new-program alerts: %v", *sent)
	}
	list, err := loadTasks()
	if err != nil || len(list) != 2 {
		t.Fatalf("want 2 cards, got %d (%v)", len(list), err)
	}
	byName := map[string]TaskEngagement{}
	for _, e := range list {
		byName[e.Name] = e
	}
	b, ok := byName["NEWBOUNTY Corp (H1)"]
	if !ok {
		t.Fatalf("bounty card missing: %+v", list)
	}
	if b.Kind != "engagement" || b.Status != "not_started" || b.Platform != "h1" || b.Priority != "high" ||
		b.ProgramURL != "https://hackerone.com/newbounty" || b.Source != "program:h1|newbounty" ||
		len(b.Checklist) != len(taskDefaultChecklist) || strings.Join(b.Tags, ",") != "new-program,bounty" {
		t.Fatalf("bounty card = %+v", b)
	}
	v := byName["NEWVDP Corp (H1)"]
	if v.Priority != "normal" || strings.Join(v.Tags, ",") != "new-program,vdp" {
		t.Fatalf("vdp card = %+v", v)
	}
	for _, e := range list {
		for _, en := range e.Entries {
			if strings.Contains(en.Text, "`a`") || strings.Contains(en.Text, "Visible to") {
				t.Fatalf("a card must not name the operator's accounts: %q", en.Text)
			}
		}
	}

	// A pause or return alert adds no card, and the same program never gets two.
	*sent = nil
	programWatchPauseDiff([]ProgramSummary{
		watchProgram("h1", "p1", "paused", true, "a"),
		watchProgram("h1", "newbounty", "open", true, "a"),
		watchProgram("h1", "newvdp", "open", false, "a"),
	}, now)
	if len(*sent) != 1 {
		t.Fatalf("want only the pause alert: %v", *sent)
	}
	if list, _ := loadTasks(); len(list) != 2 {
		t.Fatalf("pause must add no card: %d", len(list))
	}
}

func TestProgramTasksDedupAndSwitch(t *testing.T) {
	sent := setupWatchTestDB(t)
	now := time.Now()

	// A card made by hand for the same program URL counts.
	name, url := "Acme by hand", "https://hackerone.com/acme"
	if _, err := taskCreate(taskPatch{Name: &name, ProgramURL: &url}); err != nil {
		t.Fatal(err)
	}
	acme := watchProgram("h1", "acme", "open", true)
	if n, err := addProgramTasks([]ProgramSummary{acme, acme}, now); err != nil || n != 0 {
		t.Fatalf("program with a card by URL: added %d (%v)", n, err)
	}
	other := watchProgram("bc", "other", "open", false)
	other.URL = "https://bugcrowd.com/engagements/other"
	if n, _ := addProgramTasks([]ProgramSummary{other, other}, now); n != 1 {
		t.Fatalf("same program twice in one cycle: added %d, want 1", n)
	}
	if n, _ := addProgramTasks([]ProgramSummary{other}, now); n != 0 {
		t.Fatalf("program with a card by source: added %d", n)
	}

	// PROGRAM_TASKS=off keeps the alert and adds no card.
	t.Setenv(programTasksKey, "off")
	programWatchPauseDiff([]ProgramSummary{watchProgram("h1", "p1", "open", true, "a")}, now)
	programWatchPauseDiff([]ProgramSummary{watchProgram("h1", "p1", "open", true, "a"), watchProgram("h1", "p9", "open", true, "a")}, now)
	if countPrefix(*sent, watchMarkerNew+" **New program**") != 1 {
		t.Fatalf("the alert must still go out: %v", *sent)
	}
	if list, _ := loadTasks(); len(list) != 2 {
		t.Fatalf("PROGRAM_TASKS=off must add no card: %d cards", len(list))
	}
}

func TestProgramTaskPlatformMapping(t *testing.T) {
	for _, tc := range []struct {
		p                   ProgramSummary
		wantPlatform, label string
	}{
		{ProgramSummary{Platform: "hackerone"}, "h1", "H1"},
		{ProgramSummary{Platform: "yeswehack"}, "ywh", "YWH"},
		{ProgramSummary{Platform: "ha", ExternalPlatform: "Immunefi"}, "other", "Immunefi"},
	} {
		if got := programTaskPlatform(tc.p); got != tc.wantPlatform {
			t.Errorf("%+v platform = %q want %q", tc.p, got, tc.wantPlatform)
		}
		if got := programTaskPlatformLabel(tc.p); got != tc.label {
			t.Errorf("%+v label = %q want %q", tc.p, got, tc.label)
		}
	}
}
