package api

// New programs become Tasks: every "New program" alert the program watch posts
// to Discord also adds an engagement card to the Tasks board (Not started,
// methodology checklist, program link, tags new-program + bounty/vdp; bounty
// programs start at high priority). A program that already has a card (same
// source key or program URL) gets no second one. The watch announces a program
// once, so a card you delete stays deleted.
//
// The card leaves out which of the operator's platform accounts can see the
// program: members read the Tasks board, and accounts are admin-only.
//
// PROGRAM_TASKS=off (setting or env) stops it; the Discord alert is unchanged.

import (
	"os"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

const programTasksKey = "PROGRAM_TASKS"

func programTasksEnabled() bool {
	if v, _ := db.GetSetting(programTasksKey); strings.EqualFold(strings.TrimSpace(v), "off") {
		return false
	}
	return !strings.EqualFold(strings.TrimSpace(os.Getenv(programTasksKey)), "off")
}

// programTaskSource is the card's link back to the program ("program:h1|acme").
func programTaskSource(p ProgramSummary) string {
	return "program:" + canonicalWatchPlatform(p.Platform) + "|" + strings.ToLower(strings.TrimSpace(p.Handle))
}

// programTaskPlatform maps a watch platform to a Tasks platform.
func programTaskPlatform(p ProgramSummary) string {
	switch pl := canonicalWatchPlatform(p.Platform); pl {
	case "h1", "bc", "it", "ywh", "sa":
		return pl
	}
	return "other"
}

// programTaskPlatformLabel is the platform shown in the card name; aggregator
// listings (HackAdvisor) name the real platform when they know it.
func programTaskPlatformLabel(p ProgramSummary) string {
	if ext := strings.TrimSpace(p.ExternalPlatform); ext != "" {
		return ext
	}
	return strings.ToUpper(canonicalWatchPlatform(p.Platform))
}

// newProgramTask builds the card for one new program.
func newProgramTask(p ProgramSummary, now time.Time) (TaskEngagement, error) {
	e := TaskEngagement{
		ID: taskNewID(), Kind: "engagement", Platform: "other", Status: "not_started", Priority: "normal",
		Tags: []string{}, Entries: []TaskEntry{}, FindingIDs: []int64{},
		CreatedAt: now.Format(time.RFC3339), Source: programTaskSource(p),
	}
	for _, text := range taskDefaultChecklist {
		e.Checklist = append(e.Checklist, TaskCheckItem{ID: taskNewID(), Text: text})
	}
	name := programWatchName(p) + " (" + programTaskPlatformLabel(p) + ")"
	platform := programTaskPlatform(p)
	programURL := discordSafeURL(p.URL)
	kind, priority, what := "vdp", "normal", "Response"
	if p.OffersBounties {
		kind, priority, what = "bounty", "high", "Bounty"
	}
	tags := []string{"new-program", kind}
	if err := taskApply(&e, taskPatch{Name: &name, Platform: &platform, ProgramURL: &programURL, Priority: &priority, Tags: &tags}, now); err != nil {
		return TaskEngagement{}, err
	}
	text := "Added from the new-program alert: " + what + " program, handle " + strings.TrimSpace(p.Handle)
	if st := pauseNormalize(p.SubmissionState); st != "" {
		text += ", submissions " + st
	}
	if err := taskAddEntry(&e, "event", text, now); err != nil {
		return TaskEngagement{}, err
	}
	e.normalize()
	e.UpdatedAt = now.Format(time.RFC3339)
	return e, nil
}

// addProgramTasks adds a card for each new program that has none yet and
// returns how many it added.
func addProgramTasks(progs []ProgramSummary, now time.Time) (int, error) {
	if len(progs) == 0 || !programTasksEnabled() {
		return 0, nil
	}
	tasksMu.Lock()
	defer tasksMu.Unlock()
	list, err := loadTasks()
	if err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, e := range list {
		if e.Source != "" {
			have[e.Source] = true
		}
		if e.ProgramURL != "" {
			have["url:"+strings.ToLower(e.ProgramURL)] = true
		}
	}
	added := 0
	for _, p := range progs {
		if strings.TrimSpace(p.Handle) == "" {
			continue
		}
		src := programTaskSource(p)
		u := strings.ToLower(discordSafeURL(p.URL))
		if have[src] || (u != "" && have["url:"+u]) {
			continue
		}
		if len(list) >= tasksMaxEngagement {
			logger.GetLogger().Infof("[PROGRAM-WATCH] Tasks board is full (%d cards): no card for new program %s", tasksMaxEngagement, src)
			break
		}
		e, err := newProgramTask(p, now)
		if err != nil {
			logger.GetLogger().Infof("[PROGRAM-WATCH] no task for new program %s: %v", src, err)
			continue
		}
		list = append(list, e)
		have[src] = true
		if u != "" {
			have["url:"+u] = true
		}
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := saveTasks(list); err != nil {
		return 0, err
	}
	return added, nil
}
