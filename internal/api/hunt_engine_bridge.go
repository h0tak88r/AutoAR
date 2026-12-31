package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// registerHuntBridgeRoutes serves AutoAR's own API for the hunt engine.
func registerHuntBridgeRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	g := r.Group("/api/hunt/engine", auth)
	g.GET("/status", apiHuntEngineStatus)
	g.GET("/programs", apiHuntEnginePrograms)
	g.GET("/programs/:platform/:handle", apiHuntEngineProgram)
	g.GET("/test-accounts", apiHuntEngineTestAccounts)
	g.POST("/tasks", apiHuntEngineCreateTask)
	g.GET("/tasks/:id/test-accounts", apiHuntTaskAccounts)
	g.POST("/tasks/:id/test-accounts", apiHuntTaskAddAccount)
	g.GET("/agent-models", apiHuntAgentModels)
	g.GET("/agent-models/:provider", apiHuntProviderModels)
	g.PUT("/agent-models/:agent", apiHuntSetAgentModel)
	registerHuntScheduleRoutes(g)
	registerQuickHuntRoutes(g)
}

func apiHuntEnginePrograms(c *gin.Context) {
	limit, _ := strconv.Atoi(c.Query("limit"))
	c.JSON(http.StatusOK, gin.H{"programs": searchHuntPrograms(c.Query("q"), limit)})
}

func apiHuntEngineProgram(c *gin.Context) {
	p, err := loadHuntProgram(c.Param("platform"), c.Param("handle"))
	if errors.Is(err, errHuntNoProgram) {
		c.JSON(http.StatusNotFound, gin.H{"error": "AutoAR does not know this program."})
		return
	}
	if err != nil {
		log.Printf("[hunt-engine] read program %s %s: %v", c.Param("platform"), c.Param("handle"), err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "The program's scope could not be read."})
		return
	}
	from, at := "", int64(0) // nothing for a program that was added by hand
	if p.source != "" && !p.readAt.IsZero() {
		from, at = platformName(p.source), p.readAt.Unix()
	}
	c.JSON(http.StatusOK, gin.H{"platform": p.id.Platform, "handle": p.id.Handle, "name": p.Name, "url": p.URL,
		"in_scope": huntAssetNames(p.In), "out_of_scope": huntAssetNames(p.Out), "scope_from": from, "scope_read_at": at,
		"policy_notes": p.pageNotes(), "limits": huntLimits, "hunts": p.hunts(c.Request.Context())})
}

// hunts lists the engine's tasks for the program, as far as they still exist.
func (p *huntProgram) hunts(ctx context.Context) []gin.H {
	out := []gin.H{}
	mine, err := db.HuntEngineTasksOf(p.id.Platform, p.id.Handle)
	if err != nil || len(mine) == 0 {
		return out
	}
	tasks := huntEngineTasks(ctx)
	for _, m := range mine {
		for _, t := range tasks {
			if t.ID == strconv.FormatInt(m.TaskID, 10) {
				out = append(out, gin.H{"id": t.ID, "name": t.Name, "status": t.state(), "path": huntTaskPath(t.ID)})
			}
		}
	}
	return out
}

// huntEngineTasks are the hunts the engine has, none when it does not answer.
func huntEngineTasks(ctx context.Context) []huntEngineTask {
	list, _ := huntEngineTaskList(ctx)
	return list
}

func huntEngineTaskList(ctx context.Context) ([]huntEngineTask, error) {
	cl, err := huntengine.NewClient()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, huntStatusTimeout)
	defer cancel()
	var list struct {
		Tasks []huntEngineTask `json:"tasks"`
	}
	if err := cl.JSON(ctx, http.MethodGet, "/api/tasks", nil, &list); err != nil {
		return nil, err
	}
	return list.Tasks, nil
}

func apiHuntEngineCreateTask(c *gin.Context) {
	var in huntTaskInput
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The request is not valid."})
		return
	}
	id, note, herr := createHuntTask(c.Request.Context(), firstNonEmptyStr(currentUsername(c), "admin"), huntRoleOf(c), in)
	if herr != nil {
		c.JSON(herr.Status, gin.H{"error": herr.Message})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id, "path": huntTaskPath(id), "note": note})
}

func huntRoleOf(c *gin.Context) string {
	if c.GetString("auth_role") == roleAdmin {
		return huntengine.RoleAdmin
	}
	return huntengine.RoleMember
}

// ── Status ───────────────────────────────────────────────────────────────────

type huntStatusAgent struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type huntStatus struct {
	Enabled          bool              `json:"enabled"`
	Reachable        bool              `json:"reachable"`
	Version          string            `json:"version"`
	Error            string            `json:"error"`
	Running          int               `json:"running"`
	Paused           int               `json:"paused"`
	PendingApprovals int               `json:"pending_approvals"`
	QuickWaiting     int               `json:"quick_waiting"` // new addresses a person decides about
	Agents           []huntStatusAgent `json:"agents"`
	Models           string            `json:"models"` // what the hunts do without, in the words for the caller's role
}

const (
	huntStatusTTL     = 5 * time.Second
	huntStatusTimeout = 3 * time.Second
)

var (
	huntStatusMu  sync.Mutex
	huntStatusVal huntStatus
	huntStatusAt  time.Time
	huntStatusURL string
)

func huntStatusReset() {
	huntStatusMu.Lock()
	huntStatusAt = time.Time{}
	huntStatusMu.Unlock()
}

func apiHuntEngineStatus(c *gin.Context) {
	notePublicOrigin(c)
	st := huntEngineStatus()
	if gw := huntLLM.Load(); gw != nil && st.Enabled {
		st.Models = gw.Trouble(huntRoleOf(c) == huntengine.RoleAdmin)
	}
	c.JSON(http.StatusOK, st)
}

// huntEngineStatus asks the engine at most once per huntStatusTTL; callers that
// come in meanwhile wait for that one answer.
func huntEngineStatus() huntStatus {
	huntStatusMu.Lock()
	defer huntStatusMu.Unlock()
	cl, err := huntengine.NewClient()
	key := ""
	if err == nil {
		key = cl.Config().BaseURL.String()
	}
	if !huntStatusAt.IsZero() && huntStatusURL == key && time.Since(huntStatusAt) < huntStatusTTL {
		return huntStatusVal
	}
	st := huntStatus{Agents: []huntStatusAgent{}}
	switch {
	case errors.Is(err, huntengine.ErrOff):
	case err != nil:
		st.Error = "The AutoAi engine is set up wrongly. Check its URL and secret in AutoAR's environment."
	default:
		st.Enabled = true
		huntAskStatus(cl, &st)
		if counts, err := db.CountQuickHunts(); err == nil {
			st.QuickWaiting = counts[db.QuickWaiting]
		}
	}
	huntStatusVal, huntStatusAt, huntStatusURL = st, time.Now(), key
	return st
}

func huntAskStatus(cl *huntengine.Client, st *huntStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), huntStatusTimeout)
	defer cancel()
	var (
		health struct {
			Version string `json:"version"`
		}
		tasks struct {
			Tasks []huntEngineTask `json:"tasks"`
		}
		pending struct {
			Pending []struct{} `json:"pending"`
		}
		agents   []huntEngineAgent
		profiles struct {
			Profiles []struct {
				ID        huntID `json:"id"`
				Name      string `json:"name"`
				Model     string `json:"model"`
				IsDefault bool   `json:"is_default"`
			} `json:"profiles"`
		}
	)
	calls := []func() error{
		func() error { return cl.JSON(ctx, http.MethodGet, "/api/health", nil, &health) },
		func() error { return cl.JSON(ctx, http.MethodGet, "/api/tasks", nil, &tasks) },
		func() error { return cl.JSON(ctx, http.MethodGet, "/api/intercept/pending", nil, &pending) },
		func() (err error) { agents, err = huntAgents(ctx, cl); return err },
		func() error { return cl.JSON(ctx, http.MethodGet, "/api/llm/profiles", nil, &profiles) },
	}
	errs := make([]error, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = call() }()
	}
	wg.Wait()
	for _, err := range errs {
		if err == nil {
			continue
		}
		var ae *huntengine.APIError
		if !errors.As(err, &ae) {
			st.Error = "The AutoAi engine does not answer. It may still be starting."
			return
		}
		st.Reachable = true
		if ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden {
			st.Error = "The AutoAi engine refuses AutoAR's sign-in. Both need the same secret."
		} else {
			st.Error = "The AutoAi engine answers with an error."
		}
	}
	st.Reachable, st.Version = true, health.Version
	for _, t := range tasks.Tasks {
		switch t.state() {
		case "running":
			st.Running++
		case "paused":
			st.Paused++
		}
	}
	st.PendingApprovals = len(pending.Pending)
	for _, a := range agents {
		row := huntStatusAgent{Key: a.Key, Name: a.Name}
		for _, p := range profiles.Profiles {
			if (a.ProfileID != nil && *a.ProfileID == int64(p.ID)) || (a.ProfileID == nil && p.IsDefault) {
				row.Provider, row.Model = p.Name, p.Model
				if pick, ok := huntllm.SplitPick(p.Model); ok {
					row.Provider, row.Model = pick.Provider, pick.Model
				}
			}
		}
		st.Agents = append(st.Agents, row)
	}
}

type huntEngineTask struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Paused   bool   `json:"paused"`
	Queued   bool   `json:"queued"`
	Created  int64  `json:"created_unix"`
	Goals    int    `json:"goals_total"`
	GoalsMet int    `json:"goals_met"`
	Cost     *struct {
		USD  float64 `json:"usd"`
		Plan int     `json:"plan_calls"`
	} `json:"cost"`
	Findings struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
	} `json:"findings"`
}

func (t huntEngineTask) state() string {
	switch {
	case t.Status == "done" || t.Status == "failed":
		return t.Status
	case t.Paused:
		return "paused"
	case t.Queued:
		return "queued"
	}
	return strings.TrimSpace(t.Status)
}

// ── Loop ─────────────────────────────────────────────────────────────────────

const (
	huntTick       = 20 * time.Second
	huntSetupEvery = 10 * time.Minute
	huntSyncEvery  = time.Minute
	// Adding a tool server makes the engine connect to it, which can take 45 s
	// each.
	huntSetupTimeout = 5 * time.Minute
)

var huntBridgeOnce sync.Once

// StartHuntEngineBridge keeps the engine configured, copies its findings, coverage and
// assets into AutoAR, and tells running hunts of new hosts.
func StartHuntEngineBridge() {
	huntBridgeOnce.Do(func() {
		go func() {
			var b huntBridge
			for {
				b.round(time.Now())
				if err := tellHuntCallbacks(time.Now()); err != nil {
					b.report("callbacks", err)
				}
				if err := endBrowserLinks(time.Now()); err != nil {
					b.report("linked browsers", err)
				}
				time.Sleep(huntTick)
			}
		}()
	})
}

type huntBridge struct {
	print   string // settings the last setup used
	setupAt time.Time
	syncAt  time.Time
	hostsAt time.Time
	given   map[int64]map[string]uint64 // by running hunt and host, what the hunt was told of it
	lastErr string
}

// round does what is due. The engine being off, or not up yet, is not an error.
func (b *huntBridge) round(now time.Time) {
	defer utils.RecoverPanic("hunt-engine-bridge")
	cl, err := huntengine.NewClient()
	if err != nil {
		if !errors.Is(err, huntengine.ErrOff) {
			b.report("configuration", err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), huntStatusTimeout)
	err = cl.JSON(ctx, http.MethodGet, "/api/health", nil, nil)
	cancel()
	if err != nil {
		b.report("not reachable", err)
		b.setupAt = time.Time{} // it can come back with an empty database
		huntReady.Store(false)
		return
	}
	print := huntSetupFingerprint(cl.Config())
	if b.setupAt.IsZero() || b.print != print || now.Sub(b.setupAt) >= huntSetupEvery {
		ctx, cancel := context.WithTimeout(context.Background(), huntSetupTimeout)
		err := provisionHuntEngine(ctx, cl)
		cancel()
		huntStatusReset()
		if err != nil {
			b.report("setup", err)
			b.setupAt = time.Time{} // again next round
		} else {
			b.report("", nil)
			b.print, b.setupAt = print, now
		}
	}
	if b.syncAt.IsZero() || now.Sub(b.syncAt) >= huntSyncEvery {
		b.syncAt = now
		ctx, cancel := context.WithTimeout(context.Background(), huntSyncTimeout)
		err := syncHuntFindings(ctx, cl)
		if err != nil {
			b.report("findings", err)
			if ae := (*huntengine.APIError)(nil); !errors.As(err, &ae) {
				b.setupAt = time.Time{} // see above, it may have restarted meanwhile
				huntReady.Store(false)
			}
		}
		if err := syncHuntUpdates(ctx, cl); err != nil {
			b.report("coverage", err)
		}
		if err := syncHuntAssets(ctx, cl); err != nil {
			b.report("assets", err)
		}
		cancel()
	}
	if now.Sub(b.hostsAt) >= huntHostsEvery {
		b.hostsAt = now
		ctx, cancel := context.WithTimeout(context.Background(), huntSyncTimeout)
		if err := b.giveHosts(ctx, cl); err != nil {
			b.report("known hosts", err)
		}
		if err := syncHuntScripts(ctx, cl); err != nil {
			b.report("scripts", err)
		}
		cancel()
	}
}

// report logs a problem once, not every round.
func (b *huntBridge) report(what string, err error) {
	msg := ""
	if err != nil {
		msg = what + ": " + err.Error()
	}
	if msg == b.lastErr {
		return
	}
	b.lastErr = msg
	if msg == "" {
		log.Printf("[hunt-engine] set up")
		return
	}
	log.Printf("[hunt-engine] %s", msg)
}
