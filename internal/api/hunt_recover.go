package api

// Built-in Hunt Runs after a restart: a run lives in this process, so when the
// process ends every run marked running is interrupted. It is paused with its
// checks back in the queue. While no separate hunt engine is configured, the
// runs that worked within the last hours also continue by themselves, one after
// the other (compare scan_resume.go).

import (
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/hunt"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Seams for tests.
var (
	huntResumeDelay = 30 * time.Second // lets the server finish starting
	huntResumePoll  = 2 * time.Second
	huntResumes     sync.WaitGroup // done when the resumed runs have ended
)

// RecoverInterruptedHuntRuns gives the built-in engine's runs a truthful status
// after a restart. Call it once at boot, before the API serves.
func RecoverInterruptedHuntRuns() {
	log := utils.GetLogger()
	n, waiting, err := db.RecoverInterruptedRuns(!huntengine.Enabled())
	if err != nil {
		log.Errorf("[hunt-engine] could not check for interrupted runs: %v", err)
	}
	if n > 0 {
		log.Infof("[hunt-engine] %d run(s) were stopped by the restart", n)
	}
	if len(waiting) == 0 {
		return
	}
	huntResumes.Add(1)
	utils.SafeGo("hunt:resume-after-restart", func() {
		defer huntResumes.Done()
		time.Sleep(huntResumeDelay)
		resumeHuntRuns(waiting)
	})
}

// resumeHuntRuns continues the runs one at a time: each has ended or paused
// before the next starts, so a run that takes AutoAR down again is known by its
// own count of resumes.
func resumeHuntRuns(runs []*db.HuntRun) {
	log := utils.GetLogger()
	for _, run := range runs {
		started, err := huntSvc.StartIf(run.ID, func() (bool, error) { return db.ClaimAutoResume(run.ID) })
		if err != nil && err != hunt.ErrAlreadyRunning {
			log.Errorf("[hunt-engine] run %s: not resumed: %v", run.ID, err)
		}
		if !started {
			continue // someone started or stopped it, or it keeps failing
		}
		log.Infof("[hunt-engine] run %s resumed after the restart", run.ID)
		for huntSvc.IsRunning(run.ID) {
			time.Sleep(huntResumePoll)
		}
	}
}
