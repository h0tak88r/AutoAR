package api

// Scheduled hunts: the New hunt form with a time. The schedule keeps the form and the
// hunt is started from it like one that somebody starts by hand: the program is read
// again first, so a new scope counts, and a paused program or a target that is out of
// scope by now stops it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	scheduleKindHunt = "hunt"

	// scheduleHuntWait is how long a hunt that is due waits for an engine that does not
	// answer, as after an update.
	scheduleHuntWait = time.Hour

	// scheduleKindKey is set on the routes that are only for schedules of one kind.
	scheduleKindKey = "schedule_kind"
)

// registerHuntScheduleRoutes serves the schedules of hunts to the hunts' own pages and
// tools. /api/scan-schedules has them too, among the scans.
func registerHuntScheduleRoutes(g *gin.RouterGroup) {
	g = g.Group("/schedules", func(c *gin.Context) { c.Set(scheduleKindKey, scheduleKindHunt) })
	g.GET("", apiListScanSchedules)
	g.POST("", apiCreateScanSchedule)
	g.PATCH("/:id", apiUpdateScanSchedule)
	g.POST("/:id/run", apiRunScanScheduleNow)
	g.DELETE("/:id", apiDeleteScanSchedule)
}

// readHuntSchedule reads the stored form of a hunt.
func readHuntSchedule(raw []byte) (huntTaskInput, error) {
	var in huntTaskInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return in, errors.New("the AutoAi run's settings are not valid")
	}
	return in, nil
}

// checkHuntSchedule refuses a hunt that could not start now either, and keeps the rest.
func checkHuntSchedule(s *db.ScanSchedule) error {
	in, err := readHuntSchedule(s.Body)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(in.Credentials, func(a huntCredential) bool { return a.Password != "" }) {
		return huntRefuse(http.StatusBadRequest, "A schedule keeps no passwords. Save the test account under Test accounts and tick it in the AutoAi run.")
	}
	if _, herr := huntNewClient(); herr != nil {
		return herr
	}
	plan, herr := planHunt(in)
	if herr != nil {
		return herr
	}
	if in.Signups {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if herr := checkHuntSignups(ctx); herr != nil {
			return herr
		}
	}
	in.Platform, in.Handle = plan.p.id.Platform, plan.p.id.Handle
	in.TimeoutMinutes, in.TimeoutSeconds = plan.in.TimeoutSeconds/60, 0
	s.Scan, s.Name = scheduleKindHunt, cleanScanText(in.Name, scanNameMax, false)
	s.Form, _ = json.Marshal(huntScheduleForm{Program: plan.p.Name})
	s.Body, err = json.Marshal(in)
	return err
}

// huntScheduleForm is what the lists and the form show besides the request itself.
type huntScheduleForm struct {
	Program string `json:"program"`
}

// huntScheduleTarget says what a scheduled hunt is on.
func huntScheduleTarget(s *db.ScanSchedule) string {
	in, _ := readHuntSchedule(s.Body)
	var form huntScheduleForm
	_ = json.Unmarshal(s.Form, &form)
	where := "everything in scope"
	if n := len(in.Targets); n > 0 {
		where = in.Targets[0]
		if n > 1 {
			where += fmt.Sprintf(" and %d more", n-1)
		}
	}
	return firstNonEmptyStr(form.Program, in.Handle) + " · " + where
}

// launchHuntSchedule starts the hunt of s in the name of who saved it.
func launchHuntSchedule(s *db.ScanSchedule) (id, note string, err error) {
	in, err := readHuntSchedule(s.Body)
	if err != nil {
		return "", "", err
	}
	in.Name = s.Name
	id, note, herr := createHuntTask(context.Background(), firstNonEmptyStr(s.RunAs, "admin"), huntScheduleRole(s), in)
	if herr != nil {
		return "", "", herr
	}
	return id, note, nil
}

// huntScheduleRole is the role a scheduled hunt starts with: that of who saved it, and
// never more than they have by now.
func huntScheduleRole(s *db.ScanSchedule) string { return huntRoleNow(s.RunAs, s.RunRole) }

// huntRoleNow is the role of a hunt that AutoAR starts for somebody who had this role when
// they set it up.
func huntRoleNow(user, role string) string {
	if role != huntengine.RoleAdmin {
		return huntengine.RoleMember
	}
	// The admin's agent and the one login of a server without users have no account.
	u, err := db.GetUserByUsername(user)
	if db.IsNoRows(err) || err == nil && u.Role == roleAdmin {
		return huntengine.RoleAdmin
	}
	return huntengine.RoleMember
}

// huntScheduleDue tells whether a hunt that is due starts now. wait leaves it due: the
// engine does not answer yet. going: the last hunt has not ended.
func huntScheduleDue(s *db.ScanSchedule, now time.Time) (wait, going bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tasks, err := huntEngineTaskList(ctx)
	if err != nil {
		return !errors.Is(err, huntengine.ErrOff) && now.Sub(time.Unix(s.NextRunAt, 0)) < scheduleHuntWait, false
	}
	return false, slices.ContainsFunc(tasks, func(t huntEngineTask) bool {
		return slices.Contains(s.LastScans, t.ID) && t.Status != "done" && t.Status != "failed" && t.Status != "timeout"
	})
}

// scheduleWord is what s starts, for a sentence.
func scheduleWord(s *db.ScanSchedule) string {
	if s.Kind == scheduleKindHunt {
		return "hunt"
	}
	return "scan"
}

// scheduleStarted says what a run out of turn has started.
func scheduleStarted(s *db.ScanSchedule, scans []string, note string) string {
	switch {
	case s.Kind == scheduleKindHunt:
		return strings.TrimSpace("Started AutoAi run " + strings.Join(scans, ", ") + ". " + note)
	case note == "":
		return "Started " + strings.Join(scans, ", ")
	}
	return note
}

func scheduleErrorStatus(err error) int {
	if herr := (*huntError)(nil); errors.As(err, &herr) {
		return herr.Status
	}
	return http.StatusBadRequest
}
