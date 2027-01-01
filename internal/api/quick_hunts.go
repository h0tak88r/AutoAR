package api

// Quick hunts: a full hunt on one address that is new, started by AutoAR itself and without a
// time limit. An address is noticed when a known domain gets a new live name, or when a
// platform adds it to a program's scope; a person can name one too. A scan's hit gets a short
// run of its own (quick_hunts_hits.go). AutoAR first finds out
// whether it is really new (quick_hunts_new.go). What stays unclear waits for a person on
// the page Quick hunts.
//
// They run on the DeepSeek model of an OpenScale Unlimited plan and on nothing else: a hunt
// nobody asked for and without an end must cost neither money nor the Claude plan. Such a
// plan answers few calls at once, so few of them run at once and the others wait.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	quickSettingsKey = "quick_hunts"
	quickPage        = "/quick-hunts"

	quickTick      = time.Minute
	quickHostsTick = 5 * time.Minute
	quickHostAge   = 14 * 24 * time.Hour // a name found longer ago that answers only now is left to the monitor
	quickHostsMost = 50                  // names of one domain within an hour; more are an import
	quickPassTime  = 6 * time.Hour       // until a name outside every program is looked at again
	quickScopeMost = 50                  // addresses of one scope update

	quickWorkers    = 3
	quickAtOnceMax  = 4
	quickSkipMax    = 200
	quickStartRetry = 10 * time.Minute
	quickStartFor   = 24 * time.Hour // then a hunt that cannot start has failed

	quickProvider = "openscale"
	quickModel    = "deepseek/deepseek-v4.1-flash"
)

// quickSettings are the switches of the page.
type quickSettings struct {
	Subdomains bool     `json:"subdomains"` // hunt new live names of known domains
	Scope      bool     `json:"scope"`      // hunt what a platform adds to a scope
	Hits       bool     `json:"hits"`       // test the high and critical hits of scans live
	AtOnce     int      `json:"at_once"`
	Skip       []string `json:"skip"` // programs without quick hunts, "platform handle"
	By         string   `json:"by"`   // who switched them on: the hunts start in this name
	Role       string   `json:"role"`
	Since      int64    `json:"since"` // names found before are no news
}

func loadQuickSettings() quickSettings {
	var s quickSettings
	if raw, _ := db.GetSetting(quickSettingsKey); raw != "" {
		_ = json.Unmarshal([]byte(raw), &s)
	}
	s.AtOnce = min(max(s.AtOnce, 1), quickAtOnceMax)
	if s.Skip == nil {
		s.Skip = []string{}
	}
	return s
}

func (s quickSettings) skips(platform, handle string) bool {
	return slices.Contains(s.Skip, quickProgramName(platform, handle))
}

// quickProgramName is a program as the list "Never on" has it.
func quickProgramName(platform, handle string) string {
	return canonicalWatchPlatform(platform) + " " + strings.ToLower(strings.TrimSpace(handle))
}

// quickProgramKey is a program as the history of the scopes has it.
func quickProgramKey(platform, handle string) string {
	return canonicalWatchPlatform(platform) + "|" + strings.ToLower(strings.TrimSpace(handle))
}

// quickReady says why no quick hunt can start, "" when one can.
var quickReady = func() string {
	if _, herr := huntNewClient(); herr != nil {
		return herr.Message
	}
	p, ok := brain.ProviderByID(quickProvider)
	switch {
	case brain.OnlyActive() && brain.Active().ID != quickProvider:
		return "Quick runs use OpenScale, and AutoAR uses only " + brain.Active().Name + " now. Change that in Settings, AI Providers."
	case !ok || !p.Configured():
		return "Quick runs use OpenScale. Save its API key in Settings, AI Providers."
	case !onlyPlanKeys(p):
		return "Quick runs have no time limit, so they use only an OpenScale Unlimited plan. A key saved for OpenScale in Settings, AI Providers, bills every call: replace it with the key of the plan."
	}
	return ""
}

// ── Which hunts are quick ones ───────────────────────────────────────────────

// quickTasks tells the model gateway which hunts are quick. The engine's agents ask for a
// model as soon as their hunt is there, before AutoAR has its number, so a number nobody
// has seen waits for the end of the start that is going on.
var quickTasks = quickTaskSet{ids: map[int64]bool{}, others: map[int64]bool{}}

type quickTaskSet struct {
	mu       sync.Mutex
	loaded   bool
	ids      map[int64]bool
	others   map[int64]bool // seen, and not quick
	starting chan struct{}  // closed when the start is over
}

const quickStartWait = time.Minute

func (q *quickTaskSet) has(task string) bool {
	id, _ := strconv.ParseInt(task, 10, 64)
	if id <= 0 {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.loaded {
		ids, err := db.QuickHuntTasks()
		if err != nil {
			log.Printf("[quick-hunts] numbers of the hunts: %v", err)
			return q.ids[id]
		}
		for _, id := range ids {
			q.ids[id] = true
		}
		q.loaded = true
	}
	if q.ids[id] || q.others[id] {
		return q.ids[id]
	}
	if busy := q.starting; busy != nil {
		q.mu.Unlock()
		select {
		case <-busy:
		case <-time.After(quickStartWait):
		}
		q.mu.Lock()
	}
	if !q.ids[id] && q.starting == nil {
		q.others[id] = true
	}
	return q.ids[id]
}

// start marks that a quick hunt is being made. The answer takes its number, 0 for none.
func (q *quickTaskSet) start() (done func(id int64)) {
	busy := make(chan struct{})
	q.mu.Lock()
	q.starting = busy
	q.mu.Unlock()
	return func(id int64) {
		q.mu.Lock()
		if id > 0 {
			q.ids[id] = true
			delete(q.others, id)
		}
		q.starting = nil
		q.mu.Unlock()
		close(busy)
	}
}

// quickHuntModel is what the model gateway asks: the only provider and model for a hunt.
func quickHuntModel(task string) (provider, model string) {
	if quickTasks.has(task) {
		return quickProvider, quickModel
	}
	return "", ""
}

// ── Noticing ─────────────────────────────────────────────────────────────────

// quickTarget is an address as a quick hunt has it, or why there can be none on it.
func quickTarget(asset, typ string) (target, why string) {
	kind, target, why := scopeAssetKind(asset, typ)
	switch kind {
	case "wildcard":
		return "*." + target, ""
	case "host", "url", "ip":
		return target, ""
	case "":
		return "", why
	}
	return "", "a code repository, which an AutoAi run cannot test"
}

// quickAssetKey is an address without what platforms write now one way, now another: the
// scheme, "www.", the port and a slash at the end.
func quickAssetKey(target string) string {
	host, path, wild, _ := huntAssetHost(target)
	key := strings.TrimPrefix(host, "www.") + strings.TrimRight(path, "/")
	if wild {
		key = "*." + key
	}
	return key
}

// quickNoteScope remembers since when the addresses are in the program's scope.
func quickNoteScope(p ProgramSummary, assets []db.ScopeAsset, at time.Time) {
	var keys []string
	for _, a := range assets {
		if target, _ := quickTarget(a.Asset, a.Type); target != "" {
			keys = append(keys, quickAssetKey(target))
		}
	}
	if err := db.NoteProgramAssets(quickProgramKey(p.Platform, p.Handle), keys, at); err != nil {
		log.Printf("[quick-hunts] scope history: %v", err)
	}
}

// quickRememberScopes takes the scopes that AutoAR stored before it kept a history, once. The
// last day is left out: the watch may be about to report it as new.
func quickRememberScopes() {
	const done = quickSettingsKey + "_history"
	if v, err := db.GetSetting(done); err != nil && !db.IsNoRows(err) || v != "" {
		return
	}
	err := db.SeedProgramAssetHistory(time.Now().Add(-24*time.Hour), func(platform, handle, asset, typ string) (string, string) {
		target, _ := quickTarget(asset, typ)
		if target == "" {
			return "", ""
		}
		return quickProgramKey(strings.TrimPrefix(platform, "manual:"), handle), quickAssetKey(target)
	})
	if err == nil {
		err = db.SetSetting(done, "1")
	}
	if err != nil {
		log.Printf("[quick-hunts] scope history from the stored scopes: %v", err)
	}
}

// quickNoticeScope takes what a platform has just added to a program's scope.
func quickNoticeScope(p ProgramSummary, added []db.ScopeAsset) {
	s := loadQuickSettings()
	if !s.Scope || s.skips(p.Platform, p.Handle) {
		return
	}
	name, n := firstNonEmptyStr(p.Name, p.Handle), 0
	if p.ExternalPlatform != "" {
		name += " (" + p.ExternalPlatform + ")"
	}
	for _, a := range added {
		target, _ := quickTarget(a.Asset, a.Type)
		if target == "" {
			continue
		}
		if n++; n > quickScopeMost {
			log.Printf("[quick-hunts] a scope update of %d addresses: only the first %d are looked at", len(added), quickScopeMost)
			return
		}
		quickNotice(&db.QuickHunt{Target: target, Kind: db.QuickScope, State: db.QuickChecking, Platform: canonicalWatchPlatform(p.Platform), Handle: p.Handle,
			Program: name, ProgramURL: p.URL})
	}
}

func quickNotice(h *db.QuickHunt) {
	if _, err := db.AddQuickHunt(h); err != nil {
		log.Printf("[quick-hunts] note a new address: %v", err)
	}
}

// quickHosts are the names that were looked at and belong to no program, with the time until
// which that is taken as it is.
type quickHosts map[string]time.Time

// notice takes the new live names of the domains AutoAR watches.
func (seen quickHosts) notice(s quickSettings, now time.Time) error {
	since := time.Unix(s.Since, 0)
	if oldest := now.Add(-quickHostAge); since.Before(oldest) {
		since = oldest
	}
	list, err := db.NewLiveHosts(since, quickHostsMost)
	if err != nil {
		return err
	}
	for host, until := range seen {
		if now.After(until) {
			delete(seen, host)
		}
	}
	for _, n := range list {
		host := strings.ToLower(n.Host)
		if _, known := seen[host]; known {
			continue
		}
		sc := triageScopeFor(host)
		platform, handle, _ := strings.Cut(sc.Program, " ")
		if sc.Status != "in" || handle == "" || s.skips(platform, handle) {
			seen[host] = now.Add(quickPassTime)
			continue
		}
		h := &db.QuickHunt{Target: host, Kind: db.QuickSubdomain, State: db.QuickChecking, Platform: platform, Handle: handle, Program: handle}
		if p, err := loadHuntProgram(platform, handle); err == nil {
			h.Program, h.ProgramURL = firstNonEmptyStr(p.Name, handle), p.URL
		}
		quickNotice(h)
	}
	return nil
}

// ── The loop ─────────────────────────────────────────────────────────────────

var quickOnce sync.Once

// StartQuickHunts notices new addresses, checks them and runs their hunts.
func StartQuickHunts() {
	quickOnce.Do(func() {
		utils.SafeGo("quick-hunts:check", func() {
			quickRememberScopes()
			for {
				utils.GuardedRun("quick-hunts:check", func() { quickCheckRound(context.Background(), time.Now()) })
				time.Sleep(quickTick)
			}
		})
		utils.SafeGo("quick-hunts", func() {
			seen, hostsAt := quickHosts{}, time.Time{}
			for {
				utils.GuardedRun("quick-hunts:round", func() {
					now := time.Now()
					if s := loadQuickSettings(); s.Subdomains && now.Sub(hostsAt) >= quickHostsTick {
						hostsAt = now
						if err := seen.notice(s, now); err != nil {
							log.Printf("[quick-hunts] new names: %v", err)
						}
					}
					if err := quickRound(context.Background(), now); err != nil && !errors.Is(err, huntengine.ErrOff) {
						log.Printf("[quick-hunts] %v", err)
					}
				})
				time.Sleep(quickTick)
			}
		})
	})
}

// quickRound looks at the hunts that run, and starts the next ones where there is room.
func quickRound(ctx context.Context, now time.Time) error {
	running, err := db.QuickHuntsDue(db.QuickRunning, now, 100)
	if err != nil {
		return err
	}
	queued, err := db.QuickHuntsDue(db.QuickQueued, now, quickAtOnceMax)
	if err != nil || len(running)+len(queued) == 0 {
		return err
	}
	tasks, err := quickEngineTasks(ctx)
	if err != nil {
		return err // after an update the engine takes a moment
	}
	busy := 0
	for _, h := range running {
		if quickFollow(h, tasks, now) && (len(queued) == 0 || !quickWaits(ctx, h.TaskID)) {
			busy++
		}
	}
	if len(queued) == 0 || quickReady() != "" {
		return nil
	}
	s := loadQuickSettings()
	for _, h := range queued {
		if busy >= s.AtOnce {
			break
		}
		if s.skips(h.Platform, h.Handle) && h.DecidedBy == "" {
			h.State, h.Reason = db.QuickSkipped, "The program is on the list \"Never on\"."
			quickSave(h, db.QuickQueued)
			continue
		}
		if quickLaunch(ctx, h, s, now) {
			busy++
		}
	}
	return nil
}

var (
	quickEngineTasks = huntEngineTaskList // variables for the tests
	quickCreate      = createHuntTask
)

// quickSave stores h and says so in the log when that fails. It is false when h has changed
// in the meantime.
func quickSave(h *db.QuickHunt, was string) bool {
	ok, err := db.SaveQuickHunt(h, was)
	if err != nil {
		log.Printf("[quick-hunts] %d: %v", h.ID, err)
	}
	return ok && err == nil
}

// quickFollow brings h up to date with its hunt. It reports whether the hunt takes a place:
// one that is paused leaves it to the next.
func quickFollow(h *db.QuickHunt, tasks []huntEngineTask, now time.Time) bool {
	if h.TaskID == 0 { // AutoAR was stopped in the middle of the start
		if now.Sub(time.Unix(h.StartedAt, 0)) < huntCreateBudget+time.Minute {
			return true
		}
		at := slices.IndexFunc(tasks, func(t huntEngineTask) bool {
			return (t.Name == quickName(h.Target) || t.Name == oldQuickName(h.Target)) && t.Created >= h.StartedAt
		})
		if at < 0 {
			h.State, h.StartedAt = db.QuickQueued, 0
			quickSave(h, db.QuickRunning)
			return false
		}
		h.TaskID, _ = strconv.ParseInt(tasks[at].ID, 10, 64)
		quickTasks.start()(h.TaskID)
		quickSave(h, db.QuickRunning)
	}
	id := strconv.FormatInt(h.TaskID, 10)
	at := slices.IndexFunc(tasks, func(t huntEngineTask) bool { return t.ID == id })
	if at < 0 {
		h.State, h.EndedAt = db.QuickDone, now.Unix()
		quickSave(h, db.QuickRunning)
		return false
	}
	t := tasks[at]
	found := db.QuickFindings{Critical: t.Findings.Critical, High: t.Findings.High, Medium: t.Findings.Medium, Low: t.Findings.Low}
	switch t.Status {
	case "done", "timeout":
		h.State, h.EndedAt = db.QuickDone, now.Unix()
	case "failed":
		h.State, h.EndedAt, h.Reason = db.QuickFailed, now.Unix(), "The AutoAi run ended with an error. Open it to see what happened."
	}
	if h.State != db.QuickRunning || found != h.Findings {
		h.Findings = found
		if quickSave(h, db.QuickRunning) && h.State != db.QuickRunning {
			quickTellFinding(h)
		}
	}
	return h.State == db.QuickRunning && !t.Paused
}

// quickWaits reports whether the planner of a hunt has given up until a person acts: the usual
// end of a hunt that has nothing more to try and could not cover everything. It gives its place
// to the next one, like a hunt that is paused.
func quickWaits(ctx context.Context, task int64) bool {
	cl, err := huntengine.NewClient()
	if err != nil || task == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, huntStatusTimeout)
	defer cancel()
	var t struct {
		Planning struct {
			State string `json:"state"`
		} `json:"planning"` // only in the answer for one hunt
	}
	err = cl.JSON(ctx, http.MethodGet, "/api/tasks/"+strconv.FormatInt(task, 10), nil, &t)
	return err == nil && t.Planning.State == "needs_attention"
}

func quickName(target string) string { return clipRunes("Quick run: "+target, huntNameMax) }

// oldQuickName is what 7.32 and older called it: a start that an update cut off has it.
func oldQuickName(target string) string { return clipRunes("Quick hunt: "+target, huntNameMax) }

// quickInput is the New hunt form of a quick hunt: a full hunt in the mode Coverage, which
// goes on after its first bug, with the address alone to cover. In the mode Goal a hunt ends
// with the first bug.
func quickInput(h *db.QuickHunt) huntTaskInput {
	what := "the address " + h.Target
	if strings.HasPrefix(h.Target, "*.") {
		what = "every live host under " + h.Target
	}
	why := "The program has just added it to its scope."
	switch h.Kind {
	case db.QuickSubdomain:
		why = "It is a new live host."
	case db.QuickManual:
		why = "The operator asked for a hunt on it."
	}
	platform, handle := quickProgramRef(h)
	return huntTaskInput{
		huntTaskOptions: huntTaskOptions{TaskMode: "coverage", CoverageProfile: "web_api"},
		Name:            quickName(h.Target),
		Platform:        platform,
		Handle:          handle,
		Targets:         []string{h.Target},
		TargetsOnly:     new(true),
		Workers:         quickWorkers,
		Goal: "Find the security bugs with real, demonstrated impact on " + what + " that the program would accept. " + why +
			" Map what it is and what it does first: hosts, pages, scripts, API routes, parameters, sign-in. Then test what fits it.",
		Instructions: "This is a full hunt on " + what + ". There is no time limit, and a finding does not end the hunt: record it and go on. The hunt is over when everything on " + what + " was looked at and tested.",
	}
}

// quickLaunch starts the hunt of h. It reports whether one runs now.
func quickLaunch(ctx context.Context, h *db.QuickHunt, s quickSettings, now time.Time) bool {
	h.State, h.StartedAt, h.TaskID = db.QuickRunning, now.Unix(), 0
	if !quickSave(h, db.QuickQueued) {
		return false
	}
	by, role := h.DecidedBy, h.DecideRole
	if by == "" {
		by, role = s.By, s.Role
	}
	by = firstNonEmptyStr(by, "admin")
	quickTakeProgram(h)
	in, herr := quickInput(h), (*huntError)(nil)
	if h.Kind == db.QuickHit {
		in, herr = quickHitInput(h)
	}
	started := quickTasks.start()
	var id, note string
	if herr == nil {
		id, note, herr = quickCreate(ctx, by, huntRoleNow(by, role), in)
	}
	task, _ := strconv.ParseInt(id, 10, 64)
	started(task)
	if herr == nil {
		h.TaskID = task
		if note != "" {
			log.Printf("[quick-hunts] hunt %d: %s", task, note)
		}
		quickSave(h, db.QuickRunning)
		return true
	}
	h.StartedAt = 0
	if h.Tries++; herr.Status >= http.StatusInternalServerError && now.Sub(time.Unix(h.CreatedAt, 0)) < quickStartFor {
		h.State, h.NextTry = db.QuickQueued, now.Add(quickStartRetry).Unix()
	} else {
		h.State, h.Reason, h.EndedAt = db.QuickFailed, herr.Message, now.Unix()
	}
	quickSave(h, db.QuickRunning)
	return false
}

// ── What people do ───────────────────────────────────────────────────────────

func registerQuickHuntRoutes(g *gin.RouterGroup) {
	g.GET("/quick", apiQuickHunts)
	g.POST("/quick", apiQuickHuntAdd)
	g.POST("/quick/:id/decide", apiQuickHuntDecide)
	g.PUT("/quick/settings", apiQuickHuntSettings)
}

func quickFailed(c *gin.Context, what string, err error) {
	log.Printf("[quick-hunts] %s: %v", what, err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "The quick runs could not be " + what + ". Try again in a moment."})
}

// quickSettingsView is what everybody sees of the settings.
func quickSettingsView(s quickSettings) gin.H {
	return gin.H{"subdomains": s.Subdomains, "scope": s.Scope, "hits": s.Hits, "at_once": s.AtOnce, "skip": s.Skip, "by": s.By}
}

func apiQuickHunts(c *gin.Context) {
	state := strings.ToLower(strings.TrimSpace(c.Query("state")))
	counts, err := db.CountQuickHunts()
	if err != nil {
		quickFailed(c, "read", err)
		return
	}
	if _, ok := counts[state]; state != "" && !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "state is one of checking, waiting, queued, running, done, skipped and failed."})
		return
	}
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "50"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	list, total, err := db.ListQuickHunts(state, c.Query("q"), min(max(limit, 1), 200), max(offset, 0))
	if err != nil {
		quickFailed(c, "read", err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"settings": quickSettingsView(loadQuickSettings()), "ready": quickReady(), "counts": counts, "total": total,
		"items": append([]*db.QuickHunt{}, list...)})
}

// apiQuickHuntAdd queues a hunt on an address a person names. Whether it is new does not matter.
func apiQuickHuntAdd(c *gin.Context) {
	var in struct {
		Platform string `json:"platform"`
		Handle   string `json:"handle"`
		Target   string `json:"target"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Send platform, handle and target."})
		return
	}
	target, why := quickTarget(in.Target, "")
	switch {
	case strings.TrimSpace(in.Target) == "":
		c.JSON(http.StatusBadRequest, gin.H{"error": "Name the address to test, for example app.example.com."})
		return
	case target == "":
		c.JSON(http.StatusBadRequest, gin.H{"error": clipRunes(in.Target, 100) + " cannot be hunted: " + why + "."})
		return
	}
	plan, herr := planHunt(quickInput(&db.QuickHunt{Target: target, Platform: in.Platform, Handle: in.Handle, Kind: db.QuickManual}))
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	user, role := firstNonEmptyStr(currentUsername(c), "admin"), huntRoleOf(c)
	h := &db.QuickHunt{Target: target, Kind: db.QuickManual, State: db.QuickQueued, Platform: plan.p.id.Platform, Handle: plan.p.id.Handle, Program: plan.p.Name, ProgramURL: plan.p.URL,
		Reason: "Asked for by " + user + ".", DecidedBy: user, DecideRole: role}
	added, err := db.AddQuickHunt(h)
	if err == nil && !added {
		old, oerr := db.QuickHuntOn(target)
		if err = oerr; err == nil {
			h.ID = old.ID
			if old.State == db.QuickRunning || old.State == db.QuickQueued {
				c.JSON(http.StatusConflict, gin.H{"error": target + " has a quick run already that is " + old.State + "."})
				return
			}
			h.CreatedAt = old.CreatedAt
			added, err = db.SaveQuickHunt(h, old.State)
		}
	}
	if err != nil || !added {
		quickFailed(c, "changed", err)
		return
	}
	auditActor(user, "hunt.quick.add", target, h.Platform+" "+h.Handle)
	c.JSON(http.StatusOK, gin.H{"id": h.ID, "message": quickQueuedText(target)})
}

// quickQueuedText says when a queued hunt starts.
func quickQueuedText(target string) string {
	if why := quickReady(); why != "" {
		return "The AutoAi run on " + target + " is in the queue, but none can start yet. " + why
	}
	return "The AutoAi run on " + target + " is in the queue. It starts as soon as there is room, usually within a minute."
}

func apiQuickHuntDecide(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	var in struct {
		Hunt *bool `json:"hunt"`
	}
	if err := c.ShouldBindJSON(&in); err != nil || in.Hunt == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Send hunt: true to start a run on the address, false to skip it."})
		return
	}
	msg, herr := decideQuickHunt(id, *in.Hunt, firstNonEmptyStr(currentUsername(c), "admin"), huntRoleOf(c))
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	huntStatusReset()
	c.JSON(http.StatusOK, gin.H{"message": msg})
}

func decideQuickHunt(id int64, hunt bool, user, role string) (string, *huntError) {
	h, err := db.GetQuickHunt(id)
	if errors.Is(err, db.ErrNoQuickHunt) {
		return "", huntRefuse(http.StatusNotFound, "There is no quick run %d.", id)
	}
	if err != nil {
		log.Printf("[quick-hunts] read %d: %v", id, err)
		return "", huntRefuse(http.StatusInternalServerError, "The quick run could not be read. Try again in a moment.")
	}
	was, msg := h.State, "Skipped "+h.Target+"."
	switch {
	case was == db.QuickRunning:
		return "", huntRefuse(http.StatusConflict, "The AutoAi run on %s has started already. Pause or stop it on its own page.", h.Target)
	case hunt && was == db.QuickQueued:
		return "", huntRefuse(http.StatusConflict, "%s is in the queue already.", h.Target)
	case !hunt && (was == db.QuickSkipped || was == db.QuickDone || was == db.QuickFailed):
		return "", huntRefuse(http.StatusConflict, "%s is not waiting for anything: it is %s.", h.Target, was)
	case hunt:
		h.State, msg = db.QuickQueued, quickQueuedText(h.Target)
		h.TaskID, h.StartedAt, h.EndedAt, h.Findings = 0, 0, 0, db.QuickFindings{}
	default:
		h.State = db.QuickSkipped
	}
	h.DecidedBy, h.DecideRole, h.Tries, h.NextTry = user, role, 0, 0
	ok, err := db.SaveQuickHunt(h, was)
	if err != nil {
		log.Printf("[quick-hunts] decide %d: %v", id, err)
		return "", huntRefuse(http.StatusInternalServerError, "That was not saved. Try again in a moment.")
	}
	if !ok {
		return "", huntRefuse(http.StatusConflict, "%s has changed in the meantime. Look at it again.", h.Target)
	}
	auditActor(user, "hunt.quick.decide", h.Target, map[bool]string{true: "hunt", false: "skip"}[hunt])
	return msg, nil
}

func apiQuickHuntSettings(c *gin.Context) {
	var in struct {
		Subdomains *bool     `json:"subdomains"`
		Scope      *bool     `json:"scope"`
		Hits       *bool     `json:"hits"`
		AtOnce     *int      `json:"at_once"`
		Skip       *[]string `json:"skip"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The settings are subdomains, scope, hits (true or false), at_once (1 to 4) and skip (a list of programs)."})
		return
	}
	s := loadQuickSettings()
	user, role := firstNonEmptyStr(currentUsername(c), "admin"), huntRoleOf(c)
	if in.Subdomains != nil && *in.Subdomains && !s.Subdomains {
		s.Since = time.Now().Unix()
	}
	for _, sw := range []struct {
		to *bool
		at *bool
	}{{in.Subdomains, &s.Subdomains}, {in.Scope, &s.Scope}, {in.Hits, &s.Hits}} {
		if sw.to == nil {
			continue
		}
		if *sw.to && !*sw.at {
			s.By, s.Role = user, role
		}
		*sw.at = *sw.to
	}
	if in.AtOnce != nil {
		if *in.AtOnce < 1 || *in.AtOnce > quickAtOnceMax {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("At once must be between 1 and %d.", quickAtOnceMax)})
			return
		}
		s.AtOnce = *in.AtOnce
	}
	if in.Skip != nil {
		s.Skip = []string{}
		for _, name := range *in.Skip {
			platform, handle, ok := strings.Cut(strings.TrimSpace(name), " ")
			if handle = strings.TrimSpace(handle); !ok || handle == "" || !validProgramRef(canonicalWatchPlatform(platform), handle) {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("%q is not a program. Write the platform, a space and the handle, for example \"h1 acme\".", clipRunes(name, 80))})
				return
			}
			s.Skip = appendUniqueStr(s.Skip, quickProgramName(platform, handle))
		}
		if len(s.Skip) > quickSkipMax {
			c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("The list takes at most %d programs.", quickSkipMax)})
			return
		}
	}
	raw, _ := json.Marshal(s)
	if err := db.SetSetting(quickSettingsKey, string(raw)); err != nil {
		quickFailed(c, "changed", err)
		return
	}
	auditActor(user, "hunt.quick.settings", quickSettingsKey, fmt.Sprintf("subdomains %t, scope %t, hits %t, at once %d, never on %d programs", s.Subdomains, s.Scope, s.Hits, s.AtOnce, len(s.Skip)))
	c.JSON(http.StatusOK, quickSettingsView(s))
}
