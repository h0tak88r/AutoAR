package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// A single process-wide worker bounds optional work independently of task
// execution. The database lease also fences overlapping server processes.
type dreamerService struct {
	mu       sync.Mutex
	taskID   string
	revision int64
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func (s *Server) startDreamer() {
	// Bind the worker to the lifecycle context before starting its goroutine.
	serviceCtx := s.ctx
	s.dreamer = &dreamerService{}
	s.dreamer.wg.Add(1)
	go func() {
		defer s.dreamer.wg.Done()
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-serviceCtx.Done():
				return
			case <-ticker.C:
				for _, task := range s.m.List() {
					if serviceCtx.Err() != nil {
						return
					}
					if !s.dreamerTaskActive(task) {
						continue
					}
					id, err := strconv.ParseInt(task.ID, 10, 64)
					if err != nil {
						continue
					}
					claim, err := s.m.pg.ClaimDreamerPass(serviceCtx, id)
					if err != nil || claim == nil {
						continue
					}
					ctx, cancel := context.WithTimeout(s.engine.execContextFor(serviceCtx, task.ID), 2*time.Minute)
					stopServer := context.AfterFunc(serviceCtx, cancel)
					s.dreamer.mu.Lock()
					s.dreamer.taskID, s.dreamer.revision, s.dreamer.cancel = task.ID, claim.Revision, cancel
					s.dreamer.mu.Unlock()
					s.runDreamerPass(ctx, task, *claim, nil)
					cancel()
					stopServer()
					s.dreamer.mu.Lock()
					s.dreamer.taskID, s.dreamer.cancel = "", nil
					s.dreamer.mu.Unlock()
				}
			}
		}
	}()
}

func (s *Server) dreamerTaskActive(t *Task) bool {
	l := t.lifecycleSnapshot()
	return l.Status == "running" && !l.Paused && !l.Queued && s.engine.Started(t.ID) && !s.engine.IsPaused(t.ID) && !s.engine.IsDeleting(t.ID) && !s.engine.isSettling(t.ID)
}

func (s *Server) taskDreamerSettings(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid hunt id")
		return
	}
	if _, ok := s.m.Task(i64s(id)); !ok {
		writeErr(w, 404, "hunt not found")
		return
	}
	if r.Method == http.MethodPut {
		var input struct {
			Enabled  *bool  `json:"enabled"`
			Revision *int64 `json:"revision,string"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || input.Enabled == nil || input.Revision == nil ||
			*input.Revision < 0 || dec.Decode(new(any)) != io.EOF {
			writeErr(w, 400, "expected enabled and a settings revision")
			return
		}
		state, err := s.m.pg.SaveDreamerSettings(r.Context(), id, *input.Enabled, input.Revision)
		if errors.Is(err, db.ErrDreamerSettingsConflict) {
			writeErr(w, http.StatusConflict, "Dreamer settings changed. Reload before saving.")
			return
		}
		if err != nil {
			writeErr(w, 500, "could not save Dreamer settings")
			return
		}
		if s.dreamer != nil {
			s.dreamer.mu.Lock()
			if s.dreamer.taskID == i64s(id) && s.dreamer.revision < state.Revision && s.dreamer.cancel != nil {
				s.dreamer.cancel()
			}
			s.dreamer.mu.Unlock()
		}
		writeJSON(w, 200, state)
		return
	}
	state, err := s.m.pg.DreamerSettings(r.Context(), id)
	if err != nil {
		writeErr(w, 500, "could not load Dreamer settings")
		return
	}
	writeJSON(w, 200, state)
}

func dreamerCommitStatus(atCommit bool, err error) string {
	switch {
	case atCommit && err != nil:
		return "commit_unknown"
	case err != nil:
		return "storage_error"
	case !atCommit:
		return "canceled"
	default:
		return ""
	}
}

// override is a fake provider used by integration tests; production always
// constructs a guarded, tool-free client from the current task's model profile.
func (s *Server) runDreamerPass(parent context.Context, t *Task, claim db.DreamerClaim, override llm.Provider) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	code := "canceled"
	defer func() {
		if code == "" {
			return // Successful commits include usage.
		}
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := s.m.pg.FinishDreamerAttempt(cleanup, claim, code); err != nil {
			log.Printf("[dreamer] could not confirm usage for task %d (%s)", claim.TaskID, code)
		}
	}()
	profile, revision, err := s.m.pg.DreamerModel(ctx, claim.TaskID)
	if err != nil || profile == nil {
		code = "model_unavailable"
		return
	}
	cfg, ok := configFromProfile(profile)
	if !ok {
		code = "model_unavailable"
		return
	}
	// Optional consolidation never multiplies a pass through provider retries.
	cfg.Retry = agent.RetryConfig{ConnectAttempts: -1, EmptyAttempts: -1, StreamAttempts: -1}
	cfg.MaxTokens = 4096
	claim.Model, claim.ModelRevision = profile, revision
	valid := func() bool {
		state, err := s.m.pg.DreamerSettings(ctx, claim.TaskID)
		if err != nil || !state.Enabled || state.Revision != claim.Revision {
			return false
		}
		current, rev, err := s.m.pg.DreamerModel(ctx, claim.TaskID)
		return err == nil && current != nil && *current == *profile && rev == revision && !s.engine.IsPaused(t.ID) && !s.engine.IsDeleting(t.ID) && !s.engine.isSettling(t.ID)
	}
	if !valid() {
		return
	}
	// Disable/model changes are checked during the request as well as at publish.
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !valid() {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	brainstorm := agent.HuntingRulesOn()
	takeSnapshot := s.dreamerSnapshot
	if brainstorm {
		takeSnapshot = s.brainstormSnapshot
	}
	snapshot, processed, err := takeSnapshot(ctx, t)
	claim.ActivityIDs = processed
	next := claim.Cursor
	for _, id := range processed {
		next = max(next, id)
	}
	if err != nil {
		code = "source_error"
		return
	}
	if len(snapshot.Sources) == 0 {
		if ctx.Err() == nil && valid() {
			code = dreamerCommitStatus(s.m.pg.PublishDreamerPass(ctx, claim, next, "", nil, nil))
		}
		return
	}
	provider := override
	if provider == nil {
		provider, err = s.guardModelConfig(cfg).NewProvider()
		if err != nil {
			code = "model_unavailable"
			return
		}
	}
	if ctx.Err() != nil || !valid() {
		return
	}
	// Lists the pass among the agents at work. Its usage is in the pass itself, so nothing is stored here.
	provider = llmrec.Wrap(provider, nil, cfg.Model, profile.Name, "", "", func() bool { return false })
	call := llmrec.WithWorker(llmrec.WithTaskID(s.taskModelCaller(ctx, t.ID, "dreamer"), t.ID), "dreamer")
	result, used, err := (agent.Dreamer{Enabled: true, Provider: provider, Brainstorm: brainstorm}).Reflect(call, snapshot)
	claim.InputTokens, claim.OutputTokens = used.InputTokens, used.OutputTokens
	if ctx.Err() != nil || !valid() {
		return
	}
	if err != nil || result == nil {
		code = "reflection_failed"
		return
	}
	payload, err := json.Marshal(result)
	if err != nil {
		code = "reflection_failed"
		return
	}
	input, _ := json.Marshal(snapshot.Sources)
	hash := sha256.Sum256(input)
	records := dreamerWritebacks(result)
	if brainstorm {
		records = brainstormHints(result)
	}
	code = dreamerCommitStatus(s.m.pg.PublishDreamerPass(ctx, claim, next, hex.EncodeToString(hash[:]), payload, records))
	if code == "" && brainstorm && len(result.Proposals) > 0 {
		ideas := make([]string, len(result.Proposals))
		for i, p := range result.Proposals {
			ideas[i] = p.Text
		}
		t.NotifyHint(dreamerOrigin, ideas)
	}
}

const dreamerOrigin = "dreamer"

// brainstormHints hands the ideas to the planner. As intents they would go
// straight to a worker, past the planner's check for work already done.
func brainstormHints(review *agent.DreamerReview) []db.DreamerWriteback {
	out := make([]db.DreamerWriteback, 0, len(review.Proposals))
	for _, p := range review.Proposals {
		out = append(out, db.DreamerWriteback{Kind: db.KindHint, Payload: map[string]any{"summary": p.Text, "text": p.Text}})
	}
	return out
}

// brainstormSnapshot is what a brainstorming pass gets to read: the state of the
// hunt, not its last log lines. It is empty, and costs no model call, while no
// worker has recorded a fact or finding since the last pass.
func (s *Server) brainstormSnapshot(ctx context.Context, t *Task) (agent.DreamerSnapshot, []int64, error) {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return agent.DreamerSnapshot{}, nil, err
	}
	out := agent.DreamerSnapshot{TaskID: id, Status: "running"}
	// Fail closed, as in dreamerSnapshot: no credentials, no model call.
	creds, err := s.m.pg.TaskCredentialsContext(ctx, id)
	if err != nil {
		return out, nil, err
	}
	var secrets []string
	for _, c := range creds {
		if c.Password != "" {
			secrets = append(secrets, c.Password)
		}
	}
	seen, err := s.m.pg.UnseenDreamerActivity(ctx, id, t.ExpID)
	if err != nil {
		return out, nil, err
	}
	nodes, err := s.m.pg.BrainstormNodes(ctx, id, t.ExpID)
	if err != nil || len(nodes) == 0 {
		return out, seen, err
	}
	limits, err := t.Store.ListConstraints()
	if err != nil {
		return out, nil, err
	}
	// What is forbidden or reported already comes first: a big program's list of
	// hosts alone is longer than the block.
	var rules strings.Builder
	for _, kind := range []string{"deny", "allow"} {
		for _, c := range limits {
			if c.Kind == kind {
				rules.WriteString(c.Kind + ": " + c.Text + "\n")
			}
		}
	}
	out.Limits = chatbridge.SafeText(rules.String(), secrets, brainstormLimitsRunes)
	for _, n := range nodes {
		text := n.Text
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, chatbridge.Redacted)
		}
		text = chatbridge.SafeText(text, secrets, brainstormNodeRunes)
		if text == "" {
			continue
		}
		next := append(out.Sources, agent.DreamerSource{TaskID: id, Kind: "fact", ID: n.ID, Origin: n.Label,
			RecordedAt: n.CreatedAt.Format(time.RFC3339Nano), Text: text})
		if raw, _ := json.Marshal(next); len(raw) > 24*1024 || len(next) > 64 {
			break // the facts come last, newest first: the oldest ones are left out
		}
		out.Sources = next
	}
	return out, seen, nil
}

const (
	brainstormNodeRunes   = 1000
	brainstormLimitsRunes = 8000
)

// dreamerWritebacks routes each candidate of a published review to its
// write-back, chosen when the lead is produced from the candidate's own kind:
// recovered observations and proposed links are recorded as facts; notes
// about missing information open an exploration direction.
func dreamerWritebacks(review *agent.DreamerReview) []db.DreamerWriteback {
	out := make([]db.DreamerWriteback, 0, len(review.Proposals))
	for _, proposal := range review.Proposals {
		out = append(out, dreamerWriteback(proposal))
	}
	return out
}

// dreamerWriteback mirrors the record_fact and add_intent contracts: facts
// carry the evidence and keep the conservative inferred/unverified labels,
// because a recovered candidate proves what was recorded, not that a claim
// is true. Intent summaries trace to the origin fact at publication.
func dreamerWriteback(proposal agent.DreamerProposal) db.DreamerWriteback {
	if proposal.Kind == "advice" {
		return db.DreamerWriteback{Kind: db.KindIntent, Payload: map[string]any{"summary": proposal.Text}}
	}
	quotes := make([]string, 0, len(proposal.Evidence))
	for _, citation := range proposal.Evidence {
		quotes = append(quotes, citation.Quote)
	}
	payload := map[string]any{
		"summary":         proposal.Text,
		"evidence":        strings.Join(quotes, "\n"),
		"confidence":      "inferred",
		"source":          "inference",
		"provenance":      "unverified",
		"provenance_note": "recovered by Dreamer; evidence quotes the stored candidate batch verbatim",
	}
	if proposal.Kind == "relation" {
		payload["relation"] = proposal.Relation
		payload["from_fact_id"] = proposal.FromFactID
		payload["to_fact_id"] = proposal.ToFactID
	}
	return db.DreamerWriteback{Kind: db.KindFact, Payload: payload}
}

func (s *Server) dreamerSnapshot(ctx context.Context, t *Task) (agent.DreamerSnapshot, []int64, error) {
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return agent.DreamerSnapshot{}, nil, err
	}
	out := agent.DreamerSnapshot{TaskID: id, Status: "running"}
	// Fail closed if credentials cannot be loaded. Source records are projected,
	// scrubbed and bounded before any LLM request or display persistence.
	creds, err := s.m.pg.TaskCredentialsContext(ctx, id)
	if err != nil {
		return out, nil, err
	}
	secrets := []string{}
	for _, c := range creds {
		if c.Password != "" {
			secrets = append(secrets, c.Password)
		}
	}
	clean := func(text string) string {
		for _, secret := range secrets {
			text = strings.ReplaceAll(text, secret, chatbridge.Redacted)
		}
		return chatbridge.SafeText(text, secrets, 192)
	}
	appendSource := func(source agent.DreamerSource) bool {
		if source.Text == "" || source.Origin == "dreamer" {
			return true
		}
		if !utf8.ValidString(source.Origin) || len(source.Origin) > 128 {
			source.Origin = source.Kind
		}
		candidate := append(out.Sources, source)
		raw, _ := json.Marshal(candidate)
		if len(raw) > 24*1024 {
			return false
		}
		out.Sources = candidate
		return true
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(worker,''),COALESCE(kind,''),
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(detail,''),4096) END,
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(summary,''),1024) END,created_at
FROM activity a WHERE exploration_id=$1 AND COALESCE(kind,'') NOT IN ('thinking','usage') AND COALESCE(worker,'')<>'dreamer'
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=$2 AND seen.activity_id=a.id)
ORDER BY id LIMIT 20`, t.ExpID, id)
	if err != nil {
		return out, nil, err
	}
	var processed []int64
	for rows.Next() {
		var record int64
		var worker, kind, detail, summary string
		var at time.Time
		if err := rows.Scan(&record, &worker, &kind, &detail, &summary, &at); err != nil {
			rows.Close()
			return out, nil, err
		}
		if kind != "thinking" && kind != "usage" && worker != "dreamer" {
			if detail == "" {
				detail = summary
			}
			if worker == "" {
				worker = "activity"
			}
			if !appendSource(agent.DreamerSource{TaskID: id, Kind: "activity", ID: record, Origin: worker, RecordedAt: at.Format(time.RFC3339Nano), Text: clean(detail)}) {
				break
			}
		}
		processed = append(processed, record)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, nil, err
	}
	if len(out.Sources) == 0 {
		return out, processed, nil
	}
	facts, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(origin,'fact'),COALESCE(payload->>'summary',''),COALESCE(payload->>'confidence',''),COALESCE(payload->>'source',''),COALESCE(payload->>'provenance',''),COALESCE(payload->>'provenance_note',''),created_at
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND COALESCE(origin,'')<>'dreamer' ORDER BY id DESC LIMIT 4`, t.ExpID)
	if err != nil {
		return out, nil, err
	}
	defer facts.Close()
	for facts.Next() {
		var record int64
		var origin, summary, confidence, source, provenance, note string
		var at time.Time
		if err := facts.Scan(&record, &origin, &summary, &confidence, &source, &provenance, &note, &at); err != nil {
			return out, nil, err
		}
		if strings.TrimSpace(summary) == "" {
			continue
		}
		if origin == "" {
			origin = "fact"
		}
		summary = clean(summary)
		for _, qualifier := range []struct{ name, value string }{{"confidence", confidence}, {"source", source}, {"provenance", provenance}, {"provenance_note", note}} {
			if qualifier.value != "" {
				summary += "\n" + qualifier.name + "=" + clean(qualifier.value)
			}
		}
		if !appendSource(agent.DreamerSource{TaskID: id, Kind: "fact", ID: record, Origin: origin, RecordedAt: at.Format(time.RFC3339Nano), Text: summary}) {
			break
		}
	}
	return out, processed, facts.Err()
}
