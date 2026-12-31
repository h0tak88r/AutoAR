package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type sideRun struct {
	key    string
	parent sidequestion.Parent
	cancel context.CancelFunc
	done   chan struct{}
}
type sideQuestionState struct {
	mu           sync.Mutex
	commands     chan struct{} // serialize admission, clear and checkpoint writes
	pending      map[string]sidequestion.Snapshot
	expiring     map[string]chan struct{} // session key to retention commit completion
	persistedAt  map[string]time.Time     // last successful checkpoint per session
	seen         map[string][2]int64
	runs         map[string]sideRun
	done         chan struct{}
	outputTokens int
}

// Only background writes are throttled. Admission, archive and shutdown
// persist the latest checkpoint immediately.
const sideSnapshotPersistInterval = 5 * time.Second

func sideModel(cfg agent.Config, id int64, name string) sidequestion.Model {
	b, _ := json.Marshal([]any{cfg.Format, cfg.BaseURL, cfg.Model, cfg.ThinkingType, cfg.ReasoningEffort, cfg.Stream, cfg.MaxTokensField, cfg.ExtraBody, cfg.SessionHeaderKey, cfg.Options, cfg.UserAgent})
	h := sha256.Sum256(b)
	return sidequestion.Model{ProfileID: id, Name: name, Format: string(cfg.Format), Model: cfg.Model, Identity: hex.EncodeToString(h[:]), Streaming: cfg.Stream, WindowTokens: cfg.ContextWindowTokens()}
}

func bindSideProvider(p llm.Provider, cfg agent.Config, id int64, name string) llm.Provider {
	return sidequestion.Bind(p, sideModel(cfg, id, name))
}

func newSideQuestionState() *sideQuestionState {
	return &sideQuestionState{
		commands:    make(chan struct{}, 1),
		pending:     make(map[string]sidequestion.Snapshot),
		expiring:    make(map[string]chan struct{}),
		persistedAt: make(map[string]time.Time),
		seen:        make(map[string][2]int64),
		runs:        make(map[string]sideRun),
		done:        make(chan struct{}),
	}
}

func (st *sideQuestionState) publish(snap sidequestion.Snapshot) {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := snap.Parent.Key()
	// If expiry already won, publish into the new session after commit.
	// Other sessions and the checkpoint flusher remain free to proceed.
	for st.expiring[key] != nil {
		done := st.expiring[key]
		st.mu.Unlock()
		<-done
		st.mu.Lock()
	}
	old, ok := st.seen[key]
	if ok && (old[0] > snap.RunID || old[0] == snap.RunID && old[1] >= snap.Version) {
		return
	}
	st.seen[key] = [2]int64{snap.RunID, snap.Version}
	st.pending[key] = snap
}

func (s *Server) initSideQuestions() {
	s.side = newSideQuestionState()
	if n, err := strconv.Atoi(os.Getenv("ARTEX_BTW_MAX_OUTPUT_TOKENS")); err == nil && n >= 256 && n <= 32768 {
		s.side.outputTokens = n
	}
	if s.m.pg == nil {
		close(s.side.done)
		return
	}
	if err := s.m.pg.InterruptSideRequests(s.ctx); err != nil {
		log.Printf("[btw] recover: %v", err)
	}
	s.ctx = sidequestion.WithPublisher(s.ctx, s.side.publish)
	go func() {
		defer close(s.side.done)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				_ = s.flushSideSnapshotsAt(s.ctx, time.Now(), 0)
			case <-s.ctx.Done():
				s.flushSideSnapshots()
				return
			}
		}
	}()
}

// Try to save early on cancellation. Wait performs the final flush with the
// caller's drain deadline once producers have finished.
func (s *Server) flushSideSnapshots() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.flushSideSnapshotsAt(ctx, time.Time{}, 0)
}

func lockSideCommands(ctx context.Context, st *sideQuestionState) error {
	if st == nil || st.commands == nil {
		return errors.New("side-question service unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case st.commands <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) unlockSideCommands() {
	<-s.side.commands
}

// A zero tick forces persistence. A nonzero taskID restricts an archive
// drain to that task, so other sessions cannot fail the archive.
func (s *Server) flushSideSnapshotsAt(ctx context.Context, tick time.Time, taskID int64) error {
	if s.side == nil || s.m.pg == nil {
		return nil
	}
	if err := lockSideCommands(ctx, s.side); err != nil {
		return err
	}
	defer s.unlockSideCommands()
	if !tick.IsZero() {
		for key, last := range s.side.persistedAt {
			if tick.Sub(last) >= sideSnapshotPersistInterval {
				delete(s.side.persistedAt, key)
			}
		}
	}
	s.side.mu.Lock()
	var batch []sidequestion.Snapshot
	for key, snap := range s.side.pending {
		if taskID != 0 && snap.Parent.TaskID != taskID {
			continue
		}
		if _, recent := s.side.persistedAt[key]; !tick.IsZero() && recent {
			continue
		}
		batch = append(batch, snap)
	}
	s.side.mu.Unlock()

	var firstErr error
	for _, snap := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		writeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.saveSideSnapshot(writeCtx, snap)
		cancel()
		if err != nil && !errors.Is(err, db.ErrSideParentGone) {
			log.Printf("[btw] checkpoint persistence: %v", err)
			if firstErr == nil {
				firstErr = errors.New("side-question checkpoint persistence failed")
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if firstErr != nil || !tick.IsZero() {
		return firstErr
	}
	// Producers should already be drained. Never report success if a newer
	// checkpoint arrived during a forced write.
	s.side.mu.Lock()
	defer s.side.mu.Unlock()
	for _, snap := range s.side.pending {
		if taskID == 0 || snap.Parent.TaskID == taskID {
			return errors.New("side-question context is not saved yet, please retry")
		}
	}
	return nil
}

// Callers hold commands. Leave a snapshot visible to readers while saving it,
// and retain any newer capture or failed write for the next flush.
func (s *Server) saveSideSnapshot(ctx context.Context, snap sidequestion.Snapshot) error {
	err := s.m.pg.SaveSideSnapshot(ctx, snap)
	if err != nil && !errors.Is(err, db.ErrSideParentGone) {
		return err
	}
	key := snap.Parent.Key()
	if err == nil {
		s.side.persistedAt[key] = time.Now()
	}
	s.side.mu.Lock()
	if cur, ok := s.side.pending[key]; ok && cur.RunID == snap.RunID && cur.Version == snap.Version {
		delete(s.side.pending, key)
	}
	s.side.mu.Unlock()
	return err
}

func (s *Server) sideSnapshot(ctx context.Context, p sidequestion.Parent) (*sidequestion.Snapshot, error) {
	s.side.mu.Lock()
	snap, ok := s.side.pending[p.Key()]
	s.side.mu.Unlock()
	if ok {
		return &snap, nil
	}
	return s.m.pg.SideSnapshot(ctx, p.Key())
}

func (s *Server) cancelSideWhere(match func(sidequestion.Parent) bool) []<-chan struct{} {
	if s.side == nil {
		return nil
	}
	s.side.mu.Lock()
	defer s.side.mu.Unlock()
	var done []<-chan struct{}
	for _, run := range s.side.runs {
		if match(run.parent) {
			run.cancel()
			done = append(done, run.done)
		}
	}
	return done
}

// Called after the task admission barrier closes and the main loops drain.
// Wait for final answer/usage writes before taking the archive snapshot.
func (s *Server) drainTaskSideQuestions(ctx context.Context, taskID string) error {
	if s.side == nil {
		return nil
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return errors.New("invalid side-question task ID")
	}
	if err := lockSideCommands(ctx, s.side); err != nil {
		return err
	}
	done := s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.TaskID == id })
	s.unlockSideCommands()
	for _, ch := range done {
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.flushSideSnapshotsAt(ctx, time.Time{}, id)
}

func (s *Server) cancelWorkerSide(taskID string, expID, iid int64) {
	if s.side == nil {
		return
	}
	id, _ := strconv.ParseInt(taskID, 10, 64)
	p := sidequestion.Parent{TaskID: id, ExplorationID: expID, IntentID: iid}
	if err := lockSideCommands(context.Background(), s.side); err != nil {
		return
	}
	defer s.unlockSideCommands()
	s.cancelSideWhere(func(parent sidequestion.Parent) bool { return parent == p })
}

func (s *Server) sideProvider(model sidequestion.Model) (llm.Provider, error) {
	var p llm.Provider
	var cfg agent.Config
	var ok bool
	if model.ProfileID > 0 {
		// Validate the persisted reference even if a previous provider is cached.
		current, exists := s.loadProfileConfig(model.ProfileID)
		if !exists || sideModel(current, model.ProfileID, model.Name).Identity != model.Identity {
			return nil, errors.New("the model profile was deleted or changed; run the main Agent first to refresh the context")
		}
		p, cfg, ok = s.providerForProfile(model.ProfileID)
	} else {
		s.cfgMu.Lock()
		p, cfg, ok = s.llmDirect, s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
	}
	if !ok || p == nil || sideModel(cfg, model.ProfileID, model.Name).Identity != model.Identity {
		return nil, errors.New("the model profile was deleted or changed; run the main Agent first to refresh the context")
	}
	return p, nil
}

func (s *Server) sideParent(w http.ResponseWriter, r *http.Request, kind string) (sidequestion.Parent, bool) {
	p := sidequestion.Parent{}
	if s.side == nil || s.m.pg == nil {
		writeErr(w, 503, "side-question service unavailable")
		return p, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad id")
		return p, false
	}
	if kind == "conversation" {
		c, err := s.m.pg.GetConversation(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return p, false
		}
		if c == nil {
			writeErr(w, 404, "conversation not found")
			return p, false
		}
		p.ConversationID = id
		return p, true
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return p, false
	}
	pt, err := s.m.pg.GetTask(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return p, false
	}
	if pt == nil || s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is archived or being deleted")
		return p, false
	}
	p.TaskID, p.ExplorationID = id, t.ExpID
	if kind == "worker" {
		iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
		if err != nil || iid <= 0 {
			writeErr(w, 400, "bad intent id")
			return p, false
		}
		n, err := t.Store.GetNode(iid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return p, false
		}
		if n == nil || n.Kind != db.KindIntent {
			writeErr(w, 404, "intent not found")
			return p, false
		}
		if n.State == "stopped" {
			writeErr(w, 409, "Worker already deleted")
			return p, false
		}
		p.IntentID = iid
	}
	return p, true
}

func (s *Server) registerSideRoutes(mux *apiMux) {
	for _, route := range []struct{ path, kind string }{{"/api/conversations/{id}", "conversation"}, {"/api/tasks/{id}/chat", "main"}, {"/api/tasks/{id}/intents/{iid}", "worker"}} {
		for _, method := range []string{"GET", "POST", "DELETE"} {
			s.handle(mux, method+" "+route.path+"/side-questions", perm.Authenticated, func(w http.ResponseWriter, r *http.Request) {
				p, ok := s.sideParent(w, r, route.kind)
				if ok {
					s.handleSideQuestions(w, r, p)
				}
			})
		}
	}
	s.handle(mux, "GET /api/side-questions/{requestID}/events", perm.Authenticated, s.sideEvents)
	s.handle(mux, "POST /api/side-questions/{requestID}/cancel", perm.Authenticated, s.cancelSideRequest)
}

func (s *Server) handleSideQuestions(w http.ResponseWriter, r *http.Request, p sidequestion.Parent) {
	key := p.Key()
	if r.Method == "DELETE" {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["latest"]) > 1 || q.Has("latest") && q.Get("latest") == "" {
			writeErr(w, 400, "invalid latest side question")
			return
		}
		if err := lockSideCommands(r.Context(), s.side); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer s.unlockSideCommands()
		if err := s.m.pg.ClearSideHistoryIfLatest(r.Context(), key, q.Get("latest")); err != nil {
			if errors.Is(err, db.ErrSideHistoryChanged) {
				writeErr(w, 409, err.Error())
			} else {
				writeErr(w, 500, err.Error())
			}
			return
		}
		s.side.mu.Lock()
		for _, run := range s.side.runs {
			if run.key == key {
				run.cancel()
			}
		}
		s.side.mu.Unlock()
		writeJSON(w, 200, map[string]bool{"cleared": true})
		return
	}
	if r.Method == "GET" {
		// Parent switches preload history and open panels poll every two seconds.
		if r.URL.Query().Get("access") == "1" {
			if err := s.m.pg.TouchSideSession(r.Context(), key); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
		snap, err := s.sideSnapshot(r.Context(), p)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		items, err := s.m.pg.SideHistory(r.Context(), key, before, 21)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var next int64
		if len(items) > 20 {
			items = items[:20]
			next = items[len(items)-1].Ordinal
		}
		current, err := s.m.pg.CurrentSideRequest(r.Context(), key)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var meta any
		if snap != nil {
			_, modelErr := s.sideProvider(snap.Model)
			reason := ""
			if modelErr != nil {
				reason = modelErr.Error()
			}
			meta = map[string]any{"captured_at": snap.CapturedAt, "model": snap.Model, "available": modelErr == nil, "reason": reason}
		}
		s.writeMasked(w, r, strconv.FormatInt(p.TaskID, 10), map[string]any{"items": items, "current": current, "next_cursor": next, "snapshot": meta})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var in struct {
		Question string `json:"question"`
		ClientID string `json:"client_request_id"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		writeErr(w, 400, "bad json")
		return
	}
	in.Question = strings.TrimSpace(in.Question)
	if in.Question == "" || len([]rune(in.Question)) > 4000 || !validWorkerMessageRequestID(in.ClientID) {
		writeErr(w, 400, "question must be 1–4000 characters with a valid request ID")
		return
	}
	if err := lockSideCommands(r.Context(), s.side); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer s.unlockSideCommands()
	if p.TaskID > 0 && s.engine.IsDeleting(strconv.FormatInt(p.TaskID, 10)) {
		writeErr(w, 409, "task is being archived or deleted")
		return
	}
	if err := s.m.pg.TouchSideSession(r.Context(), key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if existing, err := s.m.pg.ExistingSideRequest(r.Context(), key, in.ClientID); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if existing != nil {
		if existing.Question != in.Question {
			writeErr(w, 409, "the same request ID cannot be used for a different question")
			return
		}
		writeJSON(w, 200, existing)
		return
	}
	snap, err := s.sideSnapshot(r.Context(), p)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if snap == nil {
		writeErr(w, 409, "no context snapshot yet; run the main Agent first")
		return
	}
	provider, err := s.sideProvider(snap.Model)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.side.mu.Lock()
	full := len(s.side.runs) >= 4
	busy := false
	for _, run := range s.side.runs {
		if run.key == key {
			busy = true
		}
	}
	s.side.mu.Unlock()
	if busy {
		writeErr(w, 409, db.ErrSideBusy.Error())
		return
	}
	if full {
		writeErr(w, 429, "side-question requests hit the concurrency limit, please retry later")
		return
	}
	agentQuestion, ok := s.prepareChatMentionMessage(w, in.Question)
	if !ok {
		return
	}
	if err = s.saveSideSnapshot(r.Context(), *snap); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	e, created, err := s.m.pg.StartSideRequest(r.Context(), *snap, in.ClientID, in.Question)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if created {
		ctx, cancel := context.WithTimeout(withStarter(s.ctx, requestStarter(r)), 120*time.Second)
		s.side.mu.Lock()
		s.side.runs[e.ID] = sideRun{key: key, parent: p, cancel: cancel, done: make(chan struct{})}
		s.side.mu.Unlock()
		go s.runSide(ctx, cancel, *e, p, provider, *snap, agentQuestion)
	}
	writeJSON(w, 202, e)
}

// sideQuestionAgent names side questions in the X-Autoar-Agent header.
const sideQuestionAgent = "side_question"

func (s *Server) runSide(ctx context.Context, cancel context.CancelFunc, e sidequestion.Exchange, parent sidequestion.Parent, provider llm.Provider, snapshot sidequestion.Snapshot, agentQuestion string) {
	defer cancel()
	defer func() {
		s.side.mu.Lock()
		if run, ok := s.side.runs[e.ID]; ok {
			close(run.done)
		}
		delete(s.side.runs, e.ID)
		s.side.mu.Unlock()
	}()
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-btw-%s", parent.ExplorationID, e.ID))
	if parent.TaskID > 0 {
		taskID := strconv.FormatInt(parent.TaskID, 10)
		ctx = llmrec.WithTaskID(s.taskModelCaller(ctx, taskID, sideQuestionAgent), taskID)
	} else {
		ctx = s.chatModelCaller(ctx, sideQuestionAgent)
	}
	// Deletions can race between request insertion and registration. Observe the
	// persisted lifecycle even while a provider is blocked without emitting text.
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				row, err := s.m.pg.SideRequest(ctx, e.ID)
				if err == nil && (row == nil || !row.Running()) {
					cancel()
					return
				}
			}
		}
	}()
	lastSave := time.Now()
	persist := func() (bool, error) {
		e.Sequence++
		writeCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		ok, err := s.m.pg.UpdateSideRequest(writeCtx, e)
		if err != nil {
			log.Printf("[btw] answer persistence: %v", err)
			return true, err
		}
		return ok, nil
	}
	memory, runErr := s.m.pg.SideMemory(ctx, e)
	var answer sidequestion.Answer
	if runErr == nil {
		answer, e.Context, runErr = (sidequestion.SideQuestionService{Provider: provider}).Respond(ctx, snapshot, agentQuestion, sidequestion.Replay{
			Memory: memory,
			Load: func(ctx context.Context, after int64) ([]sidequestion.Exchange, error) {
				return s.m.pg.SideReplayPage(ctx, e, after)
			},
			Save: func(ctx context.Context, memory sidequestion.Memory) error {
				return s.m.pg.SaveSideMemory(ctx, e, memory)
			},
		}, sidequestion.ContextOptions{OutputTokens: s.side.outputTokens}, func(a sidequestion.Answer, info sidequestion.ContextInfo) {
			phaseChanged := e.Context.Phase != info.Phase
			e.Answer, e.Usage, e.Context = a.Text, a.Usage, info
			if phaseChanged || time.Since(lastSave) >= 250*time.Millisecond {
				lastSave = time.Now()
				if ok, _ := persist(); !ok {
					cancel()
				}
			}
		})
	}
	e.Answer, e.Usage = answer.Text, answer.Usage
	e.Status = "completed"
	if ctx.Err() != nil {
		e.Status = "cancelled"
		e.Error = "answer stopped"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			e.Status = "failed"
			e.Error = "side-question answer exceeded 120 seconds and was stopped"
		}
	} else if runErr != nil {
		e.Status = "failed"
		e.Error = runErr.Error()
	}
	for attempt := range 3 {
		if _, err := persist(); err == nil {
			break
		}
		if attempt < 2 {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func (s *Server) cancelSideRequest(w http.ResponseWriter, r *http.Request) {
	e, err := s.m.pg.SideRequest(r.Context(), r.PathValue("requestID"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if e == nil {
		writeErr(w, 404, "side question not found")
		return
	}
	s.side.mu.Lock()
	if run, ok := s.side.runs[e.ID]; ok {
		run.cancel()
	}
	s.side.mu.Unlock()
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

func (s *Server) sideEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := requestPrincipal(r); !ok {
		writeErr(w, 401, "Unauthorized")
		return
	}
	live := s.streamSession(r) // checked again on every poll
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unavailable")
		return
	}
	id := r.PathValue("requestID")
	queryCtx, cancelQuery := context.WithCancel(r.Context()) // a slow query must not hold the shutdown
	defer cancelQuery()
	defer context.AfterFunc(s.ctx, cancelQuery)()
	first, err := s.m.pg.SideRequestForStream(queryCtx, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if first == nil {
		writeErr(w, 404, "side question not found")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	defer s.endWritesOnStop(w)()
	seq := int64(-1)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		if !live() {
			return
		}
		e := first
		first = nil
		if e == nil {
			e, err = s.m.pg.SideRequest(queryCtx, id)
		}
		if err != nil {
			return
		}
		if e == nil {
			fmt.Fprint(w, "event: cleared\ndata: {}\n\n")
			flusher.Flush()
			return
		}
		if e.Sequence > seq {
			b, _ := json.Marshal(e)
			b = s.secretMasker(r, "").json(b)
			fmt.Fprintf(w, "id: %d\nevent: snapshot\ndata: %s\n\n", e.Sequence, b)
			flusher.Flush()
			seq = e.Sequence
		}
		if !e.Running() {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-heartbeat.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}
