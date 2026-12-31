package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// scheduleView is a schedule with what the Scans page and MCP show of it.
type scheduleView struct {
	*db.ScanSchedule
	State    string `json:"state"` // on | paused | ended
	ScanType string `json:"scan_type"`
	Target   string `json:"target"`
	When     string `json:"when"`
}

func viewSchedule(s *db.ScanSchedule) scheduleView {
	shown := *s // nobody is shown the whole webhook again
	if hook := scheduleWebhook(s.Body); hook != "" {
		shown.Body = withScheduleWebhook(s.Body, utils.MaskWebhook(hook))
	}
	v := scheduleView{ScanSchedule: &shown, State: "on", ScanType: scheduleScanType(s), Target: scheduleTarget(s), When: scheduleWhen(s)}
	switch {
	case s.NextRunAt == 0:
		v.State = "ended"
	case !s.Enabled:
		v.State = "paused"
	}
	return v
}

// visibleSchedules lists the schedules a role sees: a member all but the
// private ones, like the scans.
func visibleSchedules(admin bool) ([]scheduleView, error) {
	list, err := db.ListScanSchedules()
	if err != nil {
		return nil, err
	}
	out := []scheduleView{}
	for _, s := range list {
		if admin || !s.Private {
			out = append(out, viewSchedule(s))
		}
	}
	return out, nil
}

var errNoSchedule = errors.New("schedule not found")

func visibleSchedule(id int64, admin bool) (*db.ScanSchedule, error) {
	s, err := db.GetScanSchedule(id)
	if err != nil {
		return nil, err
	}
	if s == nil || s.Private && !admin {
		return nil, errNoSchedule
	}
	return s, nil
}

// scheduleEdit is what a person or an agent sets; nil leaves it as it is.
type scheduleEdit struct {
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Private     *bool           `json:"private"`
	Enabled     *bool           `json:"enabled"`
	Endpoint    string          `json:"endpoint"` // a launch request's path, "cves" or "hunt"
	Payload     json.RawMessage `json:"payload"`
	Form        json.RawMessage `json:"form"`
	At          *string         `json:"at"`
	Timezone    *string         `json:"timezone"`
	Repeat      *string         `json:"repeat"`

	scanType string // run_scan type, from MCP
}

// saveSchedule applies e to s (a new one has no id) and stores it.
func saveSchedule(s *db.ScanSchedule, e scheduleEdit, actor string, admin bool) error {
	if e.Private != nil && *e.Private && !admin {
		return errors.New("private schedules are admin only")
	}
	if e.Name != nil {
		s.Name = cleanScanText(*e.Name, scanNameMax, false)
	}
	if e.Description != nil {
		s.Description = cleanScanText(*e.Description, scanDescMax, true)
	}
	if e.Private != nil {
		s.Private = *e.Private
	}
	if e.Endpoint != "" || e.scanType != "" || s.ID == 0 {
		s.Kind, s.Scan, s.Body, s.Form = scheduleKindRoute, e.Endpoint, keepScheduleWebhook(s.Body, e.Payload), e.Form
		switch {
		case e.Endpoint == scheduleKindCVEs || e.scanType == scheduleKindCVEs:
			s.Kind = scheduleKindCVEs
		case e.Endpoint == scheduleKindHunt:
			s.Kind = scheduleKindHunt
		case e.scanType != "":
			s.Kind, s.Scan = scheduleKindType, e.scanType
		}
		if len(s.Form) > scheduleBodyMax {
			s.Form = nil
		}
		if err := checkScheduleScan(s); err != nil {
			return err
		}
	}
	if s.Kind == scheduleKindHunt && s.Private {
		return errors.New("a scheduled AutoAi run cannot be private: members see every run")
	}
	at, zone, repeat := s.StartsAt, s.Timezone, s.Repeat
	for _, f := range []struct {
		to   *string
		from *string
	}{{&at, e.At}, {&zone, e.Timezone}, {&repeat, e.Repeat}} {
		if f.from != nil {
			*f.to = strings.TrimSpace(*f.from)
		}
	}
	if s.ID == 0 || at != s.StartsAt || zone != s.Timezone || repeat != s.Repeat {
		if err := setScheduleWhen(s, at, zone, repeat); err != nil {
			return err
		}
		s.Enabled = true
	}
	if e.Enabled != nil && *e.Enabled != s.Enabled {
		s.Enabled = *e.Enabled
		if s.Enabled {
			next, err := scheduleNext(s, scheduleNow())
			if err != nil {
				return err
			}
			if next == 0 {
				return errors.New("its time has passed: set a new one")
			}
			s.NextRunAt = next
		}
	}
	s.RunAs, s.RunRole = actor, huntengine.RoleMember
	if admin {
		s.RunRole = huntengine.RoleAdmin
	}
	if s.ID != 0 {
		return db.UpdateScanSchedule(s)
	}
	all, err := db.ListScanSchedules()
	if err != nil {
		return err
	}
	if len(all) >= scheduleListMax {
		return fmt.Errorf("there are %d schedules already: delete the ended ones first", len(all))
	}
	s.CreatedBy = actor
	return db.CreateScanSchedule(s)
}

// runScheduleNow starts a schedule out of turn. It answers with the outcome,
// or, when finding the templates takes longer, that it is on its way.
func runScheduleNow(s *db.ScanSchedule) (string, error) {
	type outcome struct {
		msg string
		err error
	}
	done := make(chan outcome, 1)
	utils.SafeGo("scan-schedule:now", func() {
		scans, note, err := runSchedule(s)
		if err == nil {
			note = scheduleStarted(s, scans, note)
		}
		done <- outcome{note, err}
	})
	select {
	case o := <-done:
		return o.msg, o.err
	case <-time.After(8 * time.Second):
		if s.Kind == scheduleKindHunt {
			return "Starting: it shows up under AutoAi runs in a moment", nil
		}
		return "Starting: the scans show up on the Scans page in a moment", nil
	}
}

// ── HTTP ─────────────────────────────────────────────────────────────────────

func apiListScanSchedules(c *gin.Context) {
	list, err := visibleSchedules(requestIsAdmin(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if kind := c.GetString(scheduleKindKey); kind != "" {
		list = slices.DeleteFunc(list, func(v scheduleView) bool { return v.Kind != kind })
	}
	c.JSON(http.StatusOK, gin.H{"schedules": list})
}

func scheduleOfRequest(c *gin.Context) *db.ScanSchedule {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	s, err := visibleSchedule(id, requestIsAdmin(c))
	if kind := c.GetString(scheduleKindKey); err == nil && kind != "" && s.Kind != kind {
		err = errNoSchedule
	}
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errNoSchedule) {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return nil
	}
	return s
}

func apiCreateScanSchedule(c *gin.Context) { writeSchedule(c, &db.ScanSchedule{}) }

func apiUpdateScanSchedule(c *gin.Context) {
	if s := scheduleOfRequest(c); s != nil {
		writeSchedule(c, s)
	}
}

func writeSchedule(c *gin.Context, s *db.ScanSchedule) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 3*scheduleBodyMax)
	var e scheduleEdit
	if err := c.ShouldBindJSON(&e); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if kind := c.GetString(scheduleKindKey); kind != "" && (s.ID == 0 || len(e.Payload) > 0) {
		e.Endpoint = kind
	}
	if err := saveSchedule(s, e, currentUsername(c), requestIsAdmin(c)); err != nil {
		c.JSON(scheduleErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	if s.Kind == scheduleKindHunt {
		audit(c, "hunt.schedule.save", scheduleTitle(s), scheduleWhen(s))
	}
	c.JSON(http.StatusOK, viewSchedule(s))
}

func apiRunScanScheduleNow(c *gin.Context) {
	s := scheduleOfRequest(c)
	if s == nil {
		return
	}
	if s.Kind == scheduleKindHunt { // by the person who asks for it, with their rights
		s.RunAs, s.RunRole = currentUsername(c), huntRoleOf(c)
	}
	msg, err := runScheduleNow(s)
	if err != nil {
		c.JSON(scheduleErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": msg})
}

func apiDeleteScanSchedule(c *gin.Context) {
	s := scheduleOfRequest(c)
	if s == nil {
		return
	}
	if err := db.DeleteScanSchedule(s.ID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "scan_schedule.delete", scheduleTitle(s), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── MCP ──────────────────────────────────────────────────────────────────────

// scheduleScanArgs are the run_scan arguments a schedule keeps.
var scheduleScanArgs = []string{"target", "root", "template", "hosts", "max_hosts", "targeted", "webhook", "corpus", "mode",
	"skip_ffuf", "cves", "region", "no_verify", "namespaces", "min_age_days", "per_run",
	"threads", "recursion", "bypass_403", "new_roots_only", "max_roots", "collect_only", "urls", "changes"}

func scheduleTool() mcpTool {
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	num := func(d string) map[string]any { return map[string]any{"type": "integer", "description": d} }
	yes := func(d string) map[string]any { return map[string]any{"type": "boolean", "description": d} }
	list := func(d string) map[string]any {
		return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": d}
	}
	return mcpTool{Name: "schedules",
		Description: "Scans that start by themselves at a set time, once or every day, week or month (shown on the Scans page). " +
			"action=list | add | update | pause | resume | run (start it now, out of turn) | delete. " +
			"add takes type and its options exactly as run_scan does, plus at, timezone and repeat. " +
			"type=cves scans CVEs a few at a time, each one once, with its official nuclei template on every live host: cves=[...] (or none = the newest on the CVE Radar), " +
			"min_age_days (wait until a CVE has been public that long, e.g. 30) and per_run. Example, 5 CVEs a day once they are 30 days old: " +
			"{action:add, type:cves, min_age_days:30, per_run:5, at:\"03:00\", repeat:daily, timezone:\"Africa/Cairo\"}. " +
			"The scans queue like any other; a run is left out while the last one is still going. scope_check the target first. " +
			"Scheduled AutoAi runs are in the list too (type hunt): pause and delete work here, everything else is hunt_runs action=schedule, schedule_edit and schedule_run.",
		InputSchema: map[string]any{"type": "object", "required": []string{"action"}, "properties": map[string]any{
			"action":       map[string]any{"type": "string", "enum": []string{"list", "add", "update", "pause", "resume", "run", "delete"}},
			"id":           num("schedule id (update, pause, resume, run, delete)"),
			"confirm":      str("the same id once more (delete)"),
			"type":         map[string]any{"type": "string", "enum": append([]string{scheduleKindCVEs, scanTypePipeline}, mcpScanTypeNames()...), "description": "what to scan: cves, or any run_scan type. In update it replaces the scan and its options"},
			"at":           str("first run: \"2026-12-26 03:00\", or \"03:00\" for the next time it is that late"),
			"timezone":     str("time zone of at, e.g. Africa/Cairo (default UTC); use the operator's"),
			"repeat":       map[string]any{"type": "string", "enum": []string{"once", "daily", "weekly", "monthly"}, "description": "default once; weekly and monthly keep the weekday or the day of the first run"},
			"name":         str("title of the schedule and its scans"),
			"description":  str("why it runs, what to look for"),
			"private":      yes("admin token only: hide the schedule and its scans from members"),
			"cves":         list("type=cves: the CVE ids to run, none = the newest on the CVE Radar; type=zerodays: only these checks"),
			"min_age_days": num("type=cves: days since the CVE was published before it runs (default 0)"),
			"per_run":      num(fmt.Sprintf("type=cves: how many CVEs each run starts (default %d, at most %d)", schedulePerRun, schedulePerRunMax)),
			"target":       str("as in run_scan"),
			"template":     str("as in run_scan: nuclei template path, id or raw YAML"),
			"hosts":        str("as in run_scan (type=nuclei)"),
			"max_hosts":    num("as in run_scan (type=nuclei)"),
			"targeted":     yes("as in run_scan (type=nuclei)"),
			"webhook":      str("as in run_scan (type=nuclei, swagger); an update without it keeps the one there is, \"\" takes it away"),
			"corpus":       yes("as in run_scan (ports, csp_gadget, pipeline)"),
			"mode":         str("as in run_scan"),
			"skip_ffuf":    yes("as in run_scan"),
			"region":       str("as in run_scan"),
			"no_verify":    yes("as in run_scan"),
			"namespaces":   list("as in run_scan"),
			"urls":         list("as in run_scan (swagger)"),
			"changes":      yes("as in run_scan (swagger)"),

			"threads":        num("as in run_scan (ffuf, pipeline)"),
			"recursion":      yes("as in run_scan (ffuf)"),
			"bypass_403":     yes("as in run_scan (ffuf)"),
			"collect_only":   yes("as in run_scan (pipeline)"),
			"max_roots":      num("as in run_scan (pipeline)"),
			"new_roots_only": yes("as in run_scan (pipeline)"),
		}},
	}
}

// errScheduleOfHunt: a hunt starts in the name of its caller, whom only hunt_runs knows.
var errScheduleOfHunt = errors.New("AutoAi runs are scheduled with hunt_runs: action=schedule, schedule_edit (enabled=true resumes it) or schedule_run")

func mcpSchedules(role string, args map[string]any) map[string]any {
	admin := role == mcpRoleAdmin
	str := func(k string) *string {
		if v, ok := args[k].(string); ok {
			return &v
		}
		return nil
	}
	action, _ := args["action"].(string)
	say := func(s *db.ScanSchedule, what string) map[string]any {
		v := viewSchedule(s)
		msg := fmt.Sprintf("%s schedule %d: %s · %s, %s (%s)", what, s.ID, v.ScanType, v.Target, v.When, s.Timezone)
		if v.State == "on" {
			msg += ". Next run " + scheduleClock(s, s.NextRunAt)
		}
		return mcpText(msg)
	}
	edit := func(s *db.ScanSchedule) error {
		if s.Kind == scheduleKindHunt || argStr(args, "type") == scheduleKindHunt {
			return errScheduleOfHunt
		}
		e := scheduleEdit{Name: str("name"), Description: str("description"), At: str("at"), Timezone: str("timezone"), Repeat: str("repeat")}
		if p, ok := args["private"].(bool); ok {
			e.Private = &p
		}
		if t := str("type"); t != nil && *t != "" {
			e.scanType = normalizeMCPScanType(*t)
			body := map[string]any{}
			for _, k := range scheduleScanArgs {
				if v, ok := args[k]; ok && v != nil {
					body[k] = v
				}
			}
			_, given := args["webhook"]
			switch was := scheduleWebhook(s.Body); {
			case e.scanType == scheduleKindCVEs && argStr(args, "webhook") != "":
				return errNoWebhook
			case !given && was != "" && takesWebhook(e.scanType, argStr(args, "template")):
				body["webhook"] = utils.MaskWebhook(was) // an update that does not name it keeps it
			}
			if e.scanType == scanTypePipeline { // the New scan window's own request
				var err error
				if body, err = mcpPipelineBody(firstNonEmptyStr(argStr(args, "target"), argStr(args, "root")), argStr(args, "template"), args); err != nil {
					return err
				}
				e.scanType, e.Endpoint = "", routePipeline
			}
			e.Payload, _ = json.Marshal(body)
		} else if s.ID == 0 {
			return errors.New("type is required: cves, or a run_scan type")
		} else if slices.ContainsFunc(scheduleScanArgs, func(k string) bool { return args[k] != nil }) {
			return errors.New("to change what it scans give type and all its options again")
		}
		if s.ID == 0 && e.At == nil {
			return errors.New("at is required, e.g. \"2026-12-26 03:00\" or \"03:00\"")
		}
		return saveSchedule(s, e, mcpActorOf(role), admin)
	}
	switch action {
	case "", "list":
		list, err := visibleSchedules(admin)
		if err != nil {
			return mcpErr(err)
		}
		type row struct {
			ID        int64    `json:"id"`
			Name      string   `json:"name,omitempty"`
			State     string   `json:"state"`
			Type      string   `json:"type"`
			Target    string   `json:"target"`
			When      string   `json:"when"`
			Timezone  string   `json:"timezone"`
			NextRun   string   `json:"next_run,omitempty"`
			LastRun   string   `json:"last_run,omitempty"`
			LastScans []string `json:"last_scan_ids,omitempty"`
			LastNote  string   `json:"last_note,omitempty"`
			Failed    bool     `json:"last_failed,omitempty"`
			By        string   `json:"created_by,omitempty"`
			Private   bool     `json:"private,omitempty"`
			Webhook   string   `json:"webhook,omitempty"` // masked
		}
		rows := make([]row, 0, len(list))
		for _, v := range list {
			r := row{ID: v.ID, Name: v.Name, State: v.State, Type: v.ScanType, Target: v.Target, When: v.When, Timezone: v.Timezone,
				LastScans: v.LastScans, LastNote: v.LastNote, Failed: v.LastFailed, By: v.CreatedBy, Private: v.Private, Webhook: scheduleWebhook(v.Body)}
			if v.State == "on" {
				r.NextRun = scheduleClock(v.ScanSchedule, v.NextRunAt)
			}
			if v.LastRunAt > 0 {
				r.LastRun = scheduleClock(v.ScanSchedule, v.LastRunAt)
			}
			rows = append(rows, r)
		}
		return mcpText(mcpJSON(map[string]any{"schedules": rows}))
	case "add":
		s := &db.ScanSchedule{}
		if err := edit(s); err != nil {
			return mcpErr(err)
		}
		return say(s, "Added")
	}
	id, _ := args["id"].(float64)
	s, err := visibleSchedule(int64(id), admin)
	if err != nil {
		return mcpErr(err)
	}
	switch action {
	case "update":
		if err := edit(s); err != nil {
			return mcpErr(err)
		}
		return say(s, "Updated")
	case "pause", "resume":
		on := action == "resume"
		if on && s.Kind == scheduleKindHunt {
			return mcpErr(errScheduleOfHunt)
		}
		if err := saveSchedule(s, scheduleEdit{Enabled: &on}, s.RunAs, s.RunRole == huntengine.RoleAdmin); err != nil {
			return mcpErr(err)
		}
		return say(s, map[bool]string{true: "Resumed", false: "Paused"}[on])
	case "run":
		if s.Kind == scheduleKindHunt {
			return mcpErr(errScheduleOfHunt)
		}
		msg, err := runScheduleNow(s)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(msg)
	case "delete":
		if err := mcpSaidTwice(args, strconv.FormatInt(s.ID, 10), "deleting a schedule"); err != nil {
			return mcpErr(err)
		}
		if err := db.DeleteScanSchedule(s.ID); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("Deleted schedule %d. The %ss it started stay", s.ID, scheduleWord(s)))
	}
	return mcpErr(fmt.Errorf("unknown action %q", action))
}
