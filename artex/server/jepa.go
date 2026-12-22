package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/traffic"
)

const (
	// jepaDirName is the directory of the transition archive under the data
	// directory. The workspace file manager never shows it
	// (workspaceDeniedPrefixes).
	jepaDirName = "jepa"
	// jepaHintSource marks the payload of a hint the world model raised.
	jepaHintSource = "jepa_world_model"

	jepaStoreTimeout     = 5 * time.Second  // one read or write of the link in the database
	jepaAssetTTL         = 5 * time.Minute  // time a host keeps the asset found for it
	jepaMissTTL          = 30 * time.Second // time a host stays without one: assets appear while a task runs
	jepaMaxHosts         = 4096             // hosts remembered
	jepaCheckpointPrefix = 8 << 10          // bytes of a body the checkpoint detector reads
)

// jepaLink ties the world model engine to the panel. It hands the engine the
// exchanges the capture chain recorded, tells it which asset of a task a host
// belongs to, and writes what it reports: the counts and the surprise ledger
// of the task, and in active mode an advisory hint. The engine reaches
// neither the exploration graph nor a worker by itself.
type jepaLink struct {
	m      *Manager
	engine *jepa.Engine
	root   *os.Root // directory of the archive, nil when nothing is recorded
	mode   string

	mu    sync.Mutex
	hosts map[jepaHostKey]jepaHostAsset
}

type jepaHostKey struct {
	task int64
	host string
}

type jepaHostAsset struct {
	asset int64
	until time.Time
}

// startJepa starts the world model engine when cfg, already validated by
// jepa.FromEnv, asks for one. A failure is logged and leaves the feature
// off: the panel never fails to start because of the world model.
func (m *Manager) startJepa(cfg jepa.Config) {
	if !cfg.Enabled() {
		return
	}
	l := &jepaLink{m: m, mode: cfg.Mode, hosts: map[jepaHostKey]jepaHostAsset{}}
	if cfg.Record {
		root, err := openJepaDir(m.dir)
		if err != nil {
			log.Printf("[jepa] transitions are not recorded: %v", err)
			if cfg.Record = false; !cfg.Enabled() {
				return
			}
		}
		l.root = root
	}
	engine, err := jepa.New(cfg, l.root, jepa.Hooks{Resolve: l.resolve, Signal: l.signal, Save: l.save})
	if err != nil {
		log.Printf("[jepa] disabled: %v", err)
		if l.root != nil {
			l.root.Close()
		}
		return
	}
	l.engine = engine
	m.jepa = l
	if m.traffic == nil {
		log.Printf("[jepa] mode=%s recording=%v, but there is no recording proxy: the world model sees no exchange", cfg.Mode, cfg.Record)
		return
	}
	m.traffic.SetObserver(l.observed)
	log.Printf("[jepa] mode=%s recording=%v; it reads the exchanges of tasks while traffic capture is on", cfg.Mode, cfg.Record)
}

// openJepaDir opens the archive directory under the data directory, creating
// it owner-only when it is missing. A directory that is a link is refused.
// So is one the server's uid does not own, as a reused volume can hold: it is
// left as it is, since its owner could widen it again whatever mode it is
// given (jepa.CheckArchiveDir). One left wider by whoever created it (a
// container runtime making the mount point of the trainer, for instance) is
// narrowed through the opened directory, and refused when it still is not
// owner-only.
//
// It is not one of privateDataDirs: the start of the panel checks those and
// fails closed, and a directory of this optional feature must never stop it.
func openJepaDir(dataDir string) (*os.Root, error) {
	parent, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err := parent.Mkdir(jepaDirName, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	dir, err := traffic.OpenRealDir(parent, jepaDirName)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		return dir, nil // no POSIX modes to check, as for the other private directories
	}
	if err := narrowJepaDir(dir); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// narrowJepaDir makes the opened archive directory owner-only. Its owner is
// checked first, on the descriptor its mode is then changed through.
func narrowJepaDir(dir *os.Root) error {
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	fi, err := d.Stat()
	if err != nil {
		return err
	}
	if err := jepa.CheckArchiveDir(fi); err != nil {
		return fmt.Errorf("%s is %w: left as it is", jepaDirName, err)
	}
	_ = d.Chmod(0o700) // checked below
	if fi, err = d.Stat(); err != nil {
		return err
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s is not owner-only (%s)", jepaDirName, fi.Mode().Perm())
	}
	return nil
}

// close stops the engine, which saves its counts, then releases the archive.
func (l *jepaLink) close() {
	l.engine.Close()
	if l.root != nil {
		l.root.Close()
	}
}

// jepaHost names the host of a URL for the world model: its lower-case name
// and its port, the scheme's own when the URL names none. The capture side
// and the tool side both go through it, so that a call and its answer meet
// in the same cell. "" is a URL the model does not follow.
func jepaHost(u *url.URL) string {
	name := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if name == "" || port == "" {
		return ""
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return ""
	}
	return net.JoinHostPort(name, strconv.Itoa(n))
}

func jepaHeaders(h http.Header) []jepa.Header {
	out := make([]jepa.Header, 0, len(h))
	for name, values := range h {
		for _, v := range values {
			out = append(out, jepa.Header{Name: name, Value: v})
		}
	}
	return out
}

// observed hands one recorded exchange to the engine. It runs on the capture
// path and never waits: the engine queues the exchange or drops and counts it.
func (l *jepaLink) observed(o traffic.Observed) {
	task, err := strconv.ParseInt(o.TaskID, 10, 64)
	if err != nil || task <= 0 {
		return
	}
	u, err := url.Parse(o.URL)
	if err != nil {
		return
	}
	host := jepaHost(u)
	if host == "" {
		return
	}
	_, checkpoint := egress.DetectBotCheckpoint(o.Status, o.RespHeader, string(o.RespBody[:min(len(o.RespBody), jepaCheckpointPrefix)]))
	l.engine.Observe(jepa.Exchange{
		ID: o.ID, Task: task, Host: host, Template: o.Template,
		Request: jepa.Request{Method: o.Method, URL: o.URL, Headers: jepaHeaders(o.ReqHeader), Body: o.ReqBody},
		Status:  o.Status, MIME: o.RespHeader.Get("Content-Type"), Headers: jepaHeaders(o.RespHeader), Body: o.RespBody,
		Checkpoint: checkpoint,
	})
}

// cached returns the asset remembered for a host of a task. ok is false when
// nothing is remembered: only resolve then asks the database, on the
// engine's own goroutine, never on the path of a tool call.
func (l *jepaLink) cached(task int64, host string) (asset int64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.hosts[jepaHostKey{task, host}]
	if !ok || !time.Now().Before(e.until) {
		return 0, false
	}
	return e.asset, true
}

// resolve is the engine's Resolve hook: the asset the declared scope of a
// task holds for a host, 0 when it holds none. The model is never told of a
// host outside that scope as of an asset.
func (l *jepaLink) resolve(task int64, host string) int64 {
	if asset, ok := l.cached(task, host); ok {
		return asset
	}
	name, portText, err := net.SplitHostPort(host)
	if err != nil {
		return 0
	}
	port, _ := strconv.Atoi(portText)
	ctx, cancel := context.WithTimeout(context.Background(), jepaStoreTimeout)
	defer cancel()
	asset, err := l.m.assets.TaskAssetForHost(ctx, task, name, port)
	if err != nil {
		log.Printf("[jepa] task %d: asset lookup: %v", task, err)
		asset = 0
	}
	ttl := jepaAssetTTL
	if asset == 0 {
		ttl = jepaMissTTL
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hosts) >= jepaMaxHosts {
		clear(l.hosts)
	}
	l.hosts[jepaHostKey{task, host}] = jepaHostAsset{asset, time.Now().Add(ttl)}
	return asset
}

// save is the engine's Save hook. On an error the engine keeps the counts and
// hands them over again later.
func (l *jepaLink) save(task int64, d jepa.Delta) error {
	ctx, cancel := context.WithTimeout(context.Background(), jepaStoreTimeout)
	defer cancel()
	err := l.m.pg.AddJepaCounts(ctx, task, d)
	if err != nil {
		log.Printf("[jepa] task %d: save counts, kept for the next save: %v", task, err)
	}
	return err
}

// signal is the engine's Signal hook. The surprise is written to the ledger
// of its task in every mode, and the ledger refuses a row beyond its cap. In
// shadow mode nothing else happens. In active mode the surprise also becomes
// an advisory hint anchored to its asset, and the planner is woken: so a task
// is woken a bounded number of times whatever its target answers.
//
// The hint carries no traffic_refs: a finding can never take its evidence
// from a hint of the model (agent.findingRefsFromHint), and prove_goal
// accepts facts and findings only.
func (l *jepaLink) signal(s jepa.Signal) {
	ctx, cancel := context.WithTimeout(context.Background(), jepaStoreTimeout)
	defer cancel()
	id, stored, err := l.m.pg.RecordJepaSurprise(ctx, s)
	if err != nil {
		log.Printf("[jepa] task %d: record surprise: %v", s.Task, err)
		return
	}
	if !stored || l.mode != jepa.ModeActive {
		return
	}
	t, ok := l.m.Task(strconv.FormatInt(s.Task, 10))
	if !ok || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	text, ok := jepaHintText(s)
	if !ok {
		return
	}
	node, err := t.Store.AddNode(db.KindHint, map[string]any{
		"text": text, "source": jepaHintSource,
		"asset_id": s.Asset, "actor": s.Actor, "exchange_id": s.Exchange, "code": s.Code,
		"surprise": s.Surprise, "uncertainty": s.Uncertainty,
	}, 0, "active", agent.WorldModelHintOrigin, []int64{s.Asset})
	if err != nil {
		log.Printf("[jepa] task %d: write hint: %v", s.Task, err)
		return
	}
	if err := l.m.pg.SetJepaSurpriseNode(ctx, id, node); err != nil {
		log.Printf("[jepa] task %d: link hint #%d to its surprise: %v", s.Task, node, err)
	}
	t.NotifyHint(agent.WorldModelHintOrigin, []string{text})
}

var (
	jepaActorRE    = regexp.MustCompile(`^(anon|a-[0-9a-f]{12})$`)
	jepaExchangeRE = regexp.MustCompile(`^[0-9]{1,19}-[0-9]{4}$`)

	// jepaCodeText says in fixed words what each reason code of a signal means.
	jepaCodeText = map[string]string{
		jepa.CodeStructuralShift: "a route it had already seen answered with another structure",
		jepa.CodeStatusShift:     "a route it had already seen answered with another class of status",
		jepa.CodeNewRoute:        "a new route answered unlike the routes seen so far for this asset and actor",
	}
)

// jepaHintText is the text of the hint a signal raises. It is made of fixed
// words, numbers, a reason code and identifiers the panel made itself, each
// checked here: nothing a target sent can reach a prompt through it. ok is
// false for a signal that does not have that shape.
func jepaHintText(s jepa.Signal) (text string, ok bool) {
	what, known := jepaCodeText[s.Code]
	if !known || s.Asset <= 0 || !jepaActorRE.MatchString(s.Actor) || !jepaExchangeRE.MatchString(s.Exchange) {
		return "", false
	}
	return fmt.Sprintf("World model signal, advisory only: %s (code %s, asset #%d, actor %s, archived exchange %s, surprise %.2f, uncertainty %.2f). "+
		"It is a statistical surprise, not evidence and not a finding: read that exchange before deciding whether it deserves an intent.",
		what, s.Code, s.Asset, s.Actor, s.Exchange, s.Surprise, s.Uncertainty), true
}

// withJepaAdvisor returns ctx carrying the world model's advice for the tool
// calls of a worker of the task (guard.WithAdvisor): the guard asks it once
// the target gate and every other check have let a call through. ctx is
// returned as it is unless the mode is active.
func (m *Manager) withJepaAdvisor(ctx context.Context, taskID string) context.Context {
	if m == nil || m.jepa == nil || m.jepa.mode != jepa.ModeActive {
		return ctx
	}
	task, _ := strconv.ParseInt(taskID, 10, 64)
	if task <= 0 {
		return ctx
	}
	l := m.jepa
	return guard.WithAdvisor(ctx, func(ctx context.Context, tool string, input []byte) (string, bool) {
		return l.advise(ctx, task, tool, input)
	})
}

// advise asks the model about a call the guard is about to let through. Only
// WebFetch is read: it is the one built-in tool whose input is the request
// itself, a GET of one URL. RawHTTP and RaceHTTP are never held before they
// run: their value is a framing or concurrency differential the Action vector
// cannot judge, so their exchanges are scored after the fact by Observe only.
// A shell command is not a request the model can score, and its traffic is only
// read once it was recorded.
//
// The asset comes from what resolve remembered, never from the database: the
// path of a tool call makes one bounded call to the service and nothing else.
// A host without a remembered in-scope asset gets no advice.
func (l *jepaLink) advise(ctx context.Context, task int64, tool string, input []byte) (message string, hold bool) {
	if l == nil || l.engine == nil || tool != "WebFetch" {
		return "", false
	}
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return "", false
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := jepaHost(u)
	asset, ok := l.cached(task, host)
	if !ok || asset <= 0 {
		return "", false
	}
	adv, ok := l.engine.Advise(ctx, jepa.Call{
		Task: task, Asset: asset, Host: host, Template: db.TemplatePath(u.EscapedPath()),
		Request: jepa.Request{Method: http.MethodGet, URL: in.URL},
	})
	if !ok || !adv.Hold {
		return "", false
	}
	return jepaHoldMessage(adv), true
}

// jepaHoldMessage is what a worker reads in place of the result of a call
// the world model held back: fixed words, a reason code and numbers. It says
// that the call was not sent and that its repeat runs, and nothing about how
// a request could be changed.
func jepaHoldMessage(adv jepa.Advice) string {
	expects := "an answer that adds nothing to what this route already showed"
	if adv.Code == jepa.CodePredictedBlock {
		expects = "the target to refuse this request"
	}
	return fmt.Sprintf("[ARTEX platform advisory, not target defense] The world model held this call back once: it expects %s "+
		"(code %s, p_noop %.2f, p_block %.2f, uncertainty %.2f). The call was not sent. This is a prediction, not a rule and not a finding: "+
		"send the same call again and it runs.", expects, adv.Code, adv.Score.PNoop, adv.Score.PBlock, adv.Score.Uncertainty)
}

// jepaStatus reports the state of the world model: off when no engine runs.
func (m *Manager) jepaStatus(ctx context.Context) jepa.Status {
	if m.jepa == nil {
		return jepa.Status{Mode: jepa.ModeOff, Service: "off"}
	}
	return m.jepa.engine.Status(ctx)
}

// GET /api/jepa/status reports the mode of the world model, the state of its
// service and the totals since the panel started. Read-only.
func (s *Server) jepaStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.jepaStatus(r.Context()))
}

type taskJepaResponse struct {
	Status      jepa.Status       `json:"status"`
	Counters    jepa.Counters     `json:"counters"`
	Calibration jepa.Calibration  `json:"calibration"`
	Surprises   []db.JepaSurprise `json:"surprises"`
}

// GET /api/tasks/{id}/jepa reports what the world model did for one task:
// its counts, how its predictions compared with what happened, and its
// surprise ledger, newest first. Read-only.
func (s *Server) taskJepa(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if l := s.m.jepa; l != nil {
		l.engine.Flush(tid) // what the engine still holds of the task joins the stored counts
	}
	ctx, cancel := context.WithTimeout(r.Context(), jepaStoreTimeout)
	defer cancel()
	resp := taskJepaResponse{Status: s.m.jepaStatus(ctx)}
	pg := s.m.PG()
	if resp.Counters, resp.Calibration, err = pg.JepaCounts(ctx, tid); err == nil {
		resp.Surprises, err = pg.JepaSurprises(ctx, tid, db.MaxJepaSurprises)
	}
	if err != nil {
		// The raw error stays in the server log, as for the egress card.
		log.Printf("[task %s] world model read failed: %v", id, err)
		writeErr(w, 500, "the world model data of this task could not be read; see the server log")
		return
	}
	writeJSON(w, 200, resp)
}
