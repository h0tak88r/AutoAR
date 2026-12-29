package api

// Scan schedules: any scan of the New scan window or of run_scan, the templates of
// CVEs, and hunts, started at a set time, once or every day, week or month.
//
// A schedule stores the request itself. When it is due the request goes to the
// same handler, in the name of the person who saved it, so a scheduled scan is
// checked, queued, named and shown like one started by hand. A run that was
// missed while AutoAR was down starts once when it is up again. While the last
// run is still going the next one is left out, so scans never pile up.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // time zones by name on a server without them

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	scheduleKindRoute = "route"
	scheduleKindType  = "type"
	scheduleKindCVEs  = "cves"

	scheduleTick      = 20 * time.Second
	scheduleBodyMax   = 256 << 10
	scheduleListMax   = 300 // schedules in all
	scheduleCVEsMax   = 200 // CVEs in one schedule
	schedulePerRunMax = 25
	schedulePerRun    = 5
	scheduleLookUpMax = 25 // templates looked up on GitHub in one run of the radar's CVEs

	scheduleTimeLayout = "2006-01-02T15:04"

	scheduleNotifKind        = "scan_schedule"
	privateScheduleNotifKind = "scan_schedule_private"
)

const (
	routeDiscover = "/api/subdomains/discover"
	routeTemplate = "/api/subdomains/nuclei/run"
	routePipeline = "/api/pipeline/root-scan"
	routePorts    = "/api/ports/run"
)

// scheduleRoutes are the launch requests of the New scan window outside /scan/.
var scheduleRoutes = map[string]gin.HandlerFunc{
	routeDiscover: apiRunAssetDiscovery,
	routeTemplate: apiRunGlobalNuclei,
	routePipeline: apiRunRootPipeline,
	routePorts:    apiRunPortSurface,
}

var scheduleNow = time.Now // a seam for tests

// scheduleRunMu keeps one schedule starting at a time.
var scheduleRunMu sync.Mutex

func scheduleHandler(path string) gin.HandlerFunc {
	if name, ok := strings.CutPrefix(path, "/scan/"); ok {
		return scanRouteHandlers[name]
	}
	return scheduleRoutes[path]
}

// StartScanSchedules starts the scans that are due, for as long as AutoAR runs.
func StartScanSchedules() {
	utils.SafeGo("scan-schedules", func() {
		for {
			time.Sleep(scheduleTick)
			runDueSchedules()
		}
	})
}

func runDueSchedules() {
	defer func() {
		if r := recover(); r != nil {
			logger.GetLogger().Infof("[SCHEDULE] tick failed: %v", r)
		}
	}()
	now := scheduleNow()
	due, err := db.DueScanSchedules(now.Unix())
	if err != nil {
		logger.GetLogger().Infof("[SCHEDULE] cannot read the schedules: %v", err)
		return
	}
	for _, s := range due {
		going := false
		if s.Kind == scheduleKindHunt {
			var wait bool
			if wait, going = huntScheduleDue(s, now); wait {
				continue
			}
		}
		next, err := scheduleNext(s, now)
		if err != nil {
			next = 0
		}
		mine, err := db.ClaimScanSchedule(s.ID, s.NextRunAt, next)
		if err != nil || !mine {
			continue
		}
		if next != 0 && (going || scheduleStillRunning(s)) {
			_ = db.NoteScanSchedule(s.ID, "Left out "+scheduleClock(s, s.NextRunAt)+": the last run was still going")
			continue
		}
		runSchedule(s)
	}
}

func scheduleStillRunning(s *db.ScanSchedule) bool {
	for _, id := range s.LastScans {
		rec, err := db.GetScan(id)
		if err != nil || rec == nil {
			continue
		}
		switch strings.ToLower(rec.Status) {
		case "running", "starting", "paused", "cancelling", db.ScanStatusQueued:
			return true
		}
	}
	return false
}

// runSchedule starts the scans of s now and records what came of it.
func runSchedule(s *db.ScanSchedule) (scans []string, note string, err error) {
	scheduleRunMu.Lock()
	defer scheduleRunMu.Unlock()
	launch := launchSchedule
	if s.Kind == scheduleKindHunt {
		launch = launchHuntSchedule
	}
	if s.Kind == scheduleKindCVEs {
		scans, note, err = runScheduledCVEs(s)
	} else {
		var id string
		if id, note, err = launch(s); err == nil {
			scans = []string{id}
		}
	}
	at := scheduleNow().Unix()
	switch {
	case err != nil:
		note = err.Error()
		logger.GetLogger().Infof("[SCHEDULE] %d did not start: %v", s.ID, err)
		kind := scheduleNotifKind
		if s.Private {
			kind = privateScheduleNotifKind
		}
		_ = db.CreateNotification(db.Notification{Kind: kind, Title: "Scheduled " + scheduleWord(s) + " did not start: " + scheduleTitle(s), Body: note, Link: "/scans"})
		if s.Kind == scheduleKindHunt {
			scans = s.LastScans // the last hunt may still be running
		}
		_ = db.ScanScheduleRan(s.ID, at, scans, note, true)
	case len(scans) == 0:
		_ = db.NoteScanSchedule(s.ID, note)
	default:
		_ = db.ScanScheduleRan(s.ID, at, scans, note, false)
	}
	return scans, note, err
}

// launchSchedule sends the stored request. A webhook that does not work any more
// is left out and noted: the scan is worth more than where it is told of.
func launchSchedule(s *db.ScanSchedule) (id, note string, err error) {
	body := s.Body
	if _, err := readScanWebhook(scheduleWebhook(body)); err != nil {
		body, note = withScheduleWebhook(body, ""), fmt.Sprintf("Started without its webhook, its alerts went to the usual channel: %v", err)
	}
	if s.Kind == scheduleKindType {
		args := map[string]any{}
		if err := json.Unmarshal(body, &args); err != nil {
			return "", "", fmt.Errorf("its settings are unreadable: %w", err)
		}
		launch, err := planScheduledType(s.Scan, args)
		if err != nil {
			return "", "", err
		}
		if id, _, err = launch(s.RunAs, s.Name); err != nil {
			return "", "", err
		}
	} else {
		h := scheduleHandler(s.Scan)
		if h == nil {
			return "", "", fmt.Errorf("unknown scan %q", s.Scan)
		}
		body := []byte(body)
		var launch *pendingLaunch
		if name, ok := strings.CutPrefix(s.Scan, "/scan/"); ok {
			launch = &pendingLaunch{kind: scanLaunchKindRoute, name: name, body: string(body)}
		} else {
			// These take the title in the request.
			m := map[string]any{}
			if json.Unmarshal(body, &m) == nil {
				m["name"] = s.Name
				body, _ = json.Marshal(m)
			}
		}
		if id, _, err = invokeScanHandler(h, body, s.RunAs, launch, ""); err != nil {
			return "", "", err
		}
	}
	return id, note, scheduleMeta(s, id, s.Name)
}

// scheduleMeta gives a started scan the title, description and privacy of its schedule.
func scheduleMeta(s *db.ScanSchedule, scanID, name string) error {
	if s.Private {
		if err := db.SetScanPrivate(scanID, s.RunAs, true); err != nil {
			return fmt.Errorf("scan %s started but is NOT private: %w", scanID, err)
		}
	}
	var title *string
	if name != "" {
		title = &name
	}
	desc := s.Description
	if desc == "" {
		desc = "Scheduled: " + scheduleWhen(s)
	}
	_, _ = applyScanMeta(scanID, title, &desc)
	return nil
}

// planScheduledType plans a run_scan type. A full sweep waits in line when
// another one runs: nobody is there to try again later.
func planScheduledType(typ string, args map[string]any) (scanLaunch, error) {
	str := func(k string) string { v, _ := args[k].(string); return strings.TrimSpace(v) }
	args["queue"] = true
	return planScanByType(typ, firstNonEmptyStr(str("target"), str("root")), str("template"), args)
}

// ── when ─────────────────────────────────────────────────────────────────────

// scheduleStart reads the first run ("2026-12-26 03:00", or "03:00" for the
// next time it is that late) in a time zone and returns it as it is stored.
func scheduleStart(at, zone string, now time.Time) (startsAt, tz string, err error) {
	loc, err := scheduleZone(zone)
	if err != nil {
		return "", "", err
	}
	tz = loc.String()
	at = strings.Replace(strings.TrimSpace(at), " ", "T", 1)
	if t, err := time.Parse("15:04", at); err == nil {
		here := now.In(loc)
		day := time.Date(here.Year(), here.Month(), here.Day(), t.Hour(), t.Minute(), 0, 0, loc)
		if !day.After(now) {
			day = time.Date(here.Year(), here.Month(), here.Day()+1, t.Hour(), t.Minute(), 0, 0, loc)
		}
		return day.Format(scheduleTimeLayout), tz, nil
	}
	t, err := time.ParseInLocation(scheduleTimeLayout, at, loc)
	if err != nil {
		return "", "", errors.New("the time must look like 2026-12-26 03:00, or 03:00 for the next time it is that late")
	}
	return t.Format(scheduleTimeLayout), tz, nil
}

func scheduleZone(zone string) (*time.Location, error) {
	zone = firstNonEmptyStr(strings.TrimSpace(zone), "UTC")
	loc, err := time.LoadLocation(zone)
	if err != nil || strings.EqualFold(zone, "local") {
		return nil, fmt.Errorf("unknown time zone %q: use a name like Africa/Cairo", zone)
	}
	return loc, nil
}

// scheduleNext returns the first run of s after a moment, 0 when there is none.
func scheduleNext(s *db.ScanSchedule, after time.Time) (int64, error) {
	loc, err := time.LoadLocation(s.Timezone)
	if err != nil {
		return 0, err
	}
	first, err := time.ParseInLocation(scheduleTimeLayout, s.StartsAt, loc)
	if err != nil {
		return 0, err
	}
	switch s.Repeat {
	case "once":
		if first.After(after) {
			return first.Unix(), nil
		}
		return 0, nil
	case "daily", "weekly", "monthly":
		return repeatNext(first, s.Repeat, after).Unix(), nil
	}
	return 0, fmt.Errorf("repeat must be once, daily, weekly or monthly")
}

// repeatSteps are the days or the months from one time to the next.
var repeatSteps = map[string]struct{ days, months int }{
	"daily": {days: 1}, "weekly": {days: 7}, "biweekly": {days: 14},
	"monthly": {months: 1}, "quarterly": {months: 3}, "yearly": {months: 12},
}

// repeatNext returns the first time after a moment of what began at first. It keeps the
// clock of first's time zone, and the 31st is the last day in a shorter month.
func repeatNext(first time.Time, repeat string, after time.Time) time.Time {
	step := repeatSteps[repeat]
	y, m, d := first.Date()
	nth := func(i int) time.Time {
		y, m, d := y, m, d+i*step.days
		if step.months > 0 {
			m += time.Month(i * step.months)
			d = min(d, time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day())
		}
		return time.Date(y, m, d, first.Hour(), first.Minute(), 0, 0, first.Location())
	}
	for i := max(0, int(after.Sub(first)/(24*time.Hour))/(step.days+31*step.months)-1); ; i++ {
		if t := nth(i); t.After(after) {
			return t
		}
	}
}

// setScheduleWhen sets and checks the times of s.
func setScheduleWhen(s *db.ScanSchedule, at, zone, repeat string) error {
	now := scheduleNow()
	startsAt, tz, err := scheduleStart(at, zone, now)
	if err != nil {
		return err
	}
	s.StartsAt, s.Timezone, s.Repeat = startsAt, tz, firstNonEmptyStr(strings.ToLower(strings.TrimSpace(repeat)), "once")
	if s.NextRunAt, err = scheduleNext(s, now); err != nil {
		return err
	}
	if s.NextRunAt == 0 {
		return errors.New("that time has passed")
	}
	return nil
}

// scheduleWhen says when s runs, in its own time zone.
func scheduleWhen(s *db.ScanSchedule) string {
	t, err := time.Parse(scheduleTimeLayout, s.StartsAt)
	if err != nil {
		return s.Repeat
	}
	clock := t.Format("15:04")
	switch s.Repeat {
	case "daily":
		return "every day at " + clock
	case "weekly":
		return "every " + t.Weekday().String() + " at " + clock
	case "monthly":
		return fmt.Sprintf("every month on day %d at %s", t.Day(), clock)
	}
	return "once, " + t.Format("2 Jan 2006 15:04")
}

// scheduleClock is a moment in the time zone of s.
func scheduleClock(s *db.ScanSchedule, at int64) string {
	if at == 0 {
		return "never"
	}
	t := time.Unix(at, 0).UTC()
	if loc, err := time.LoadLocation(s.Timezone); err == nil {
		t = t.In(loc)
	}
	return t.Format("2 Jan 2006 15:04")
}

// ── what ─────────────────────────────────────────────────────────────────────

// checkScheduleScan refuses a request that cannot start, so a mistake shows
// when the schedule is made and not in the night it runs.
func checkScheduleScan(s *db.ScanSchedule) error {
	s.Body = json.RawMessage(bytes.TrimSpace(s.Body))
	if len(s.Body) > scheduleBodyMax {
		return errors.New("the scan's settings are too large")
	}
	m := map[string]any{}
	if err := json.Unmarshal(s.Body, &m); err != nil {
		return errors.New("the scan's settings must be a JSON object")
	}
	switch s.Kind {
	case scheduleKindType:
		s.Scan = normalizeMCPScanType(s.Scan)
		if _, err := planScheduledType(s.Scan, m); err != nil {
			return err
		}
		if t, _ := m["template"].(string); strings.TrimSpace(t) != "" {
			if err := checkScheduleTemplate(t); err != nil {
				return err
			}
		}
		if t, _ := m["target"].(string); strings.TrimSpace(t) != "" {
			return validateScanTarget(strings.TrimSpace(t))
		}
		return nil
	case scheduleKindCVEs:
		s.Scan = scheduleKindCVEs
		b, err := readCVEBatch(s.Body)
		if err != nil {
			return err
		}
		s.Body, err = json.Marshal(b)
		return err
	case scheduleKindRoute:
		return checkScheduleRoute(s)
	case scheduleKindHunt:
		return checkHuntSchedule(s)
	}
	return fmt.Errorf("unknown schedule kind %q", s.Kind)
}

func checkScheduleRoute(s *db.ScanSchedule) error {
	if scheduleHandler(s.Scan) == nil {
		return fmt.Errorf("unknown scan %q", s.Scan)
	}
	switch s.Scan {
	case routeTemplate:
		var r GlobalNucleiReq
		if err := json.Unmarshal(s.Body, &r); err != nil {
			return errors.New("invalid template settings")
		}
		if _, err := readScanWebhook(r.Webhook); err != nil {
			return err
		}
		return checkScheduleTemplate(r.Template)
	case routePipeline:
		var r RootPipelineReq
		if err := json.Unmarshal(s.Body, &r); err != nil {
			return errors.New("invalid pipeline settings")
		}
		if r.CollectOnly {
			return nil
		}
		return checkPipelineTemplate(r.Template)
	case routeDiscover, routePorts:
		var r struct {
			Root string `json:"root"`
		}
		if err := json.Unmarshal(s.Body, &r); err != nil {
			return errors.New("invalid settings")
		}
		if r.Root == "" && s.Scan == routePorts {
			return nil // every live host
		}
		return validateScanTarget(strings.TrimSpace(r.Root))
	}
	var r ScanRequest
	if err := json.Unmarshal(s.Body, &r); err != nil {
		return errors.New("invalid scan settings")
	}
	if r.APIKey != nil && *r.APIKey != "" {
		return errors.New("a schedule does not keep keys: set the key in Settings")
	}
	if s.Scan == "/scan/"+swaggerScan {
		if r.Webhook != nil {
			if _, err := readScanWebhook(*r.Webhook); err != nil {
				return err
			}
		}
		if r.URLs != nil && len(*r.URLs) > 0 {
			_, err := swaggerURLs(*r.URLs)
			return err
		}
	}
	some := r.All != nil && *r.All || r.CVEs != nil && len(*r.CVEs) > 0 || r.Namespaces != nil && *r.Namespaces != ""
	for _, t := range []*string{r.Domain, r.Subdomain, r.URL, r.Target, r.Repo, r.Bucket} {
		if t == nil || *t == "" {
			continue
		}
		if err := validateScanTarget(*t); err != nil {
			return err
		}
		some = true
	}
	if !some {
		return errors.New("the scan needs a target")
	}
	return nil
}

// checkScheduleTemplate: a path or id must exist, a pasted template must have an
// id, and nuclei must accept it.
func checkScheduleTemplate(template string) error {
	template = strings.TrimSpace(template)
	if template == "" {
		return errors.New("template is required")
	}
	if strings.Contains(template, "\n") || strings.HasPrefix(template, "id:") {
		if _, err := templateFromRaw(template, "", false); err != nil {
			return err
		}
		return checkTemplateLoads(template)
	}
	path, err := nucleiTemplatePath(template)
	if err != nil {
		return err
	}
	return checkTemplateLoads(path)
}

// scheduleTarget says in a few words what a schedule scans.
func scheduleTarget(s *db.ScanSchedule) string {
	if s.Kind == scheduleKindHunt {
		return huntScheduleTarget(s)
	}
	if s.Kind == scheduleKindCVEs {
		b, err := readCVEBatch(s.Body)
		if err != nil {
			return ""
		}
		what := "new CVEs of the radar"
		if n := len(b.CVEs); n > 0 {
			what = strings.Join(b.CVEs[:min(n, 3)], ", ")
			if n > 3 {
				what += fmt.Sprintf(" and %d more", n-3)
			}
		}
		if b.MinAgeDays > 0 {
			what += fmt.Sprintf(", from %d days old", b.MinAgeDays)
		}
		return what + fmt.Sprintf(", %d a run", b.PerRun)
	}
	m := map[string]any{}
	_ = json.Unmarshal(s.Body, &m)
	str := func(k string) string { v, _ := m[k].(string); return strings.TrimSpace(v) }
	where := ""
	for _, k := range []string{"domain", "subdomain", "url", "target", "root", "repo", "bucket", "namespaces"} {
		if where = str(k); where != "" {
			break
		}
	}
	if list, _ := m["urls"].([]any); len(list) > 0 {
		if where == "" {
			where, _ = list[0].(string)
			list = list[1:]
		}
		if len(list) > 0 {
			where += fmt.Sprintf(" and %d more", len(list))
		}
		return where
	}
	if t := strings.TrimPrefix(nucleiTemplateTitle(str("template")), "Nuclei: "); t != "" {
		on := "every live host"
		if hosts := str("hosts"); hosts != "" {
			on = hosts + " hosts"
		} else if targeted, _ := m["targeted"].(bool); targeted {
			on = "matching hosts"
		}
		return t + " on " + firstNonEmptyStr(where, on)
	}
	if s.Scan == routePipeline {
		return "every program"
	}
	return firstNonEmptyStr(where, "every live host")
}

// scheduleScanType is the scan type a schedule starts, as the Scans page names it.
func scheduleScanType(s *db.ScanSchedule) string {
	switch s.Scan {
	case routeDiscover:
		return "discover"
	case routeTemplate:
		return "nuclei"
	case routePipeline:
		return "pipeline"
	case routePorts:
		return "ports"
	}
	return strings.TrimPrefix(s.Scan, "/scan/")
}

func scheduleTitle(s *db.ScanSchedule) string {
	return firstNonEmptyStr(s.Name, scheduleScanType(s)+" · "+scheduleTarget(s))
}

func pauseSchedulesOf(username string) {
	if err := db.PauseScanSchedulesOf(username); err != nil {
		logger.GetLogger().Infof("[SCHEDULE] cannot pause the schedules of a closed account: %v", err)
	}
}

// ── the templates of CVEs ────────────────────────────────────────────────────

// cveBatch is the body of a "cves" schedule: a few CVEs a run, each one once,
// with its official template on every live host.
type cveBatch struct {
	CVEs       []string `json:"cves,omitempty"` // empty = the newest on the CVE Radar
	MinAgeDays int      `json:"min_age_days"`   // days since the CVE was published
	PerRun     int      `json:"per_run"`
}

func readCVEBatch(raw []byte) (cveBatch, error) {
	var b cveBatch
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, errors.New("cves must be a list, min_age_days and per_run numbers")
	}
	seen, list := map[string]bool{}, []string{}
	for _, c := range b.CVEs {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		if !mcpCVERe.MatchString(c) {
			return b, fmt.Errorf("%q is not a CVE id", c)
		}
		seen[c] = true
		list = append(list, c)
	}
	if len(list) > scheduleCVEsMax {
		return b, fmt.Errorf("at most %d CVEs in one schedule", scheduleCVEsMax)
	}
	b.CVEs = list
	if b.PerRun == 0 {
		b.PerRun = schedulePerRun
	}
	if b.PerRun < 1 || b.PerRun > schedulePerRunMax {
		return b, fmt.Errorf("per_run must be 1 to %d", schedulePerRunMax)
	}
	if b.MinAgeDays < 0 || b.MinAgeDays > 3650 {
		return b, errors.New("min_age_days must be 0 to 3650")
	}
	return b, nil
}

// Seams for tests.
var (
	scheduleCVELaunch   = launchGlobalNuclei
	scheduleCVETemplate = officialCVETemplate
)

// errNoCVETemplate: there is no official template yet; another day may have one.
var errNoCVETemplate = errors.New("no official template yet")

// officialCVETemplate returns the template to scan for a CVE with: the one a
// person approved on the CVE Radar page, else the official one. A pull
// request's template is not used, nobody has read it.
func officialCVETemplate(cve string, library map[string]string) (string, error) {
	if run, err := db.GetPocdayRun(cve); err == nil && run != nil && run.ApprovedSHA != "" && run.TemplatePath != "" {
		if raw, err := os.ReadFile(run.TemplatePath); err == nil && templateSHA(string(raw)) == run.ApprovedSHA {
			return string(raw), nil
		}
	}
	var t *pdcpTemplate
	if path := library[cve]; path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			if l, err := templateFromRaw(string(raw), path, true); err == nil {
				t = &l
			}
		}
	}
	if t == nil {
		if t = githubMergedTemplate(cve); t == nil {
			return "", errNoCVETemplate
		}
	}
	switch pick := pocScanPickTemplate([]pdcpTemplate{*t}); {
	case pick != nil:
		return pick.Raw, nil
	case templateVersionOnlyReason(t.Raw) != "":
		return "", errors.New("its template only reads the version")
	}
	return "", errors.New("its template cannot run here")
}

// cveTemplateLibrary maps the CVEs in the template folders to their files.
func cveTemplateLibrary() map[string]string {
	out := map[string]string{}
	for _, dir := range nucleiTemplateDirs() {
		for _, pat := range []string{"http/cves/*/*.yaml", "network/cves/*/*.yaml"} {
			files, _ := filepath.Glob(filepath.Join(dir, pat))
			for _, f := range files {
				if id := strings.ToUpper(strings.TrimSuffix(filepath.Base(f), ".yaml")); mcpCVERe.MatchString(id) && out[id] == "" {
					out[id] = f
				}
			}
		}
	}
	return out
}

// runScheduledCVEs starts the scans of the next CVEs of s.
func runScheduledCVEs(s *db.ScanSchedule) (scans []string, note string, err error) {
	b, err := readCVEBatch(s.Body)
	if err != nil {
		return nil, "", err
	}
	done, err := db.ScanScheduleCVEsDone(s.ID)
	if err != nil {
		return nil, "", err
	}
	library := cveTemplateLibrary()
	next, young, err := scheduledCVEs(s, b, done, library)
	if err != nil {
		return nil, "", err
	}
	var started []string
	why := map[string][]string{}
	left, missing := 0, 0 // still to run, still without a template
	skip := func(cve string, reason error) {
		if errors.Is(reason, errNoCVETemplate) {
			missing++
		} else if len(b.CVEs) == 0 {
			_ = db.ScanScheduleCVERan(s.ID, cve, "") // not looked at again
		}
		if len(b.CVEs) > 0 {
			why[reason.Error()] = append(why[reason.Error()], cve)
		}
	}
	for _, cve := range next {
		if len(started) == b.PerRun {
			left++
			continue
		}
		if len(b.CVEs) == 0 && missing >= scheduleLookUpMax && library[cve] == "" {
			continue
		}
		raw, terr := scheduleCVETemplate(cve, library)
		if terr != nil {
			skip(cve, terr)
			continue
		}
		name := strings.TrimPrefix(nucleiTemplateTitle(raw), "Nuclei: ")
		if !strings.Contains(strings.ToUpper(name), cve) {
			name = cve + " · " + name
		}
		id, _, lerr := scheduleCVELaunch(raw, cleanScanText(name, scanNameMax, false), s.RunAs, false, "")
		if errors.Is(lerr, nuclei.ErrTemplateRefused) { // the other CVEs still run
			skip(cve, lerr)
			continue
		}
		if lerr != nil {
			err = lerr
			break
		}
		started, scans = append(started, cve), append(scans, id)
		_ = db.ScanScheduleCVERan(s.ID, cve, id)
		_ = db.MarkCVEScanState(cve, "merged", id)
		if merr := scheduleMeta(s, id, ""); merr != nil {
			err = merr
			break
		}
	}
	if err != nil {
		return scans, "", err
	}
	var parts []string
	if len(started) > 0 {
		parts = append(parts, "Started "+strings.Join(started, ", "))
	}
	if young > 0 {
		parts = append(parts, fmt.Sprintf("%d not %d days old yet", young, b.MinAgeDays))
	}
	for _, reason := range slices.Sorted(maps.Keys(why)) {
		cves := why[reason]
		ids := strings.Join(cves[:min(len(cves), 5)], ", ")
		if len(cves) > 5 {
			ids += fmt.Sprintf(" and %d more", len(cves)-5)
		}
		parts = append(parts, ids+": "+reason)
	}
	if len(b.CVEs) > 0 && left > 0 {
		parts = append(parts, fmt.Sprintf("%d to go", left))
	}
	if len(b.CVEs) > 0 && young+left+missing == 0 {
		parts = append(parts, "that was the last one")
		_ = db.EndScanSchedule(s.ID)
	}
	if len(parts) == 0 {
		parts = append(parts, "No new CVE to run")
	}
	return scans, strings.Join(parts, "; "), nil
}

// scheduledCVEs lists the CVEs s has yet to run and may run today, and counts
// the listed ones that are too young.
func scheduledCVEs(s *db.ScanSchedule, b cveBatch, done map[string]bool, library map[string]string) (next []string, young int, err error) {
	age := int64(b.MinAgeDays) * 86400
	now := scheduleNow().Unix()
	if len(b.CVEs) > 0 {
		for _, cve := range b.CVEs {
			if done[cve] || db.CVEFlagged(cve) { // removed or not real: no scan
				continue
			}
			known := s.CreatedAt // not on the radar: count from the day it was asked for
			if rec, err := db.GetCVE(cve); err == nil && rec != nil {
				known = db.CVEKnownAt(rec.PublishedAt, rec.FirstSeenAt)
			}
			if age > 0 && known+age > now {
				young++
				continue
			}
			next = append(next, cve)
		}
		return next, young, nil
	}
	list, err := db.CVEsToRun()
	if err != nil {
		return nil, 0, err
	}
	for _, v := range list {
		if done[v.ID] || v.KnownAt+age > now || v.LastRunAt > 0 && v.LastRunAt >= v.KnownAt+age {
			continue // run already, too young, or somebody ran it at that age
		}
		if v.Approved || v.Template == "merged" || library[v.ID] != "" {
			next = append(next, v.ID)
		}
	}
	return next, 0, nil
}
