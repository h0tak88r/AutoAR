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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpolicy"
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

const dreamerMinOutputTokens = 4096

// dreamerRequestConfig prepares the per-pass provider config for Dreamer's JSON
// reflection without changing the stored profile or task agents. A larger
// profile output cap is kept. For OpenAI Chat Completions profiles that
// configure reasoning effort (or disable thinking) without explicitly enabling
// thinking, this pass requests thinking disabled and clears reasoning effort so
// hidden reasoning cannot consume the JSON answer's budget. The bool reports
// whether this pass newly added the thinking field (the caller can fall back to
// the profile's original settings when a gateway rejects that field). A profile
// that already disables thinking does not need the compatibility fallback.
func dreamerRequestConfig(cfg agent.Config) (agent.Config, bool) {
	if cfg.MaxTokens < dreamerMinOutputTokens {
		cfg.MaxTokens = dreamerMinOutputTokens
	}
	thinkingAdded := false
	if cfg.Format == llm.FormatOpenAI && cfg.ThinkingType != "enabled" &&
		(cfg.ReasoningEffort != "" || cfg.ThinkingType == "disabled") {
		thinkingAdded = cfg.ThinkingType != "disabled"
		cfg.ThinkingType = "disabled"
		cfg.ReasoningEffort = ""
	}
	return cfg, thinkingAdded
}

var dreamerThinkingFieldRejectionRE = regexp.MustCompile(`(?i)(?:(?:unknown|unexpected|unsupported|unrecognized|invalid|extra|no\s+such|bad)\s+(?:(?:request|input|body|json|api|extra|top[- ]level)\s+)*(?:(?:keyword\s+)?(?:field|parameter|param|property|key|argument|option|member|value))?s?\s*(?:name\s*)?[:=]?\s*['"\x60]?thinking(?:\.type)?['"\x60]?(?:$|[^a-z0-9_-])|(?:^|[^a-z0-9_-])['"\x60]?thinking(?:\.type)?['"\x60]?(?:\s*[:=]\s*[^;.,\n]{0,80}?)?\s+(?:is\s+|are\s+|was\s+)?(?:not\s+supported|not\s+allowed|not\s+permitted|unsupported|invalid|unknown|unexpected|unrecognized|disallowed|not\s+recognized))`)

// dreamerThinkingFieldRejected reports whether a provider error looks like a
// 400 rejecting the optional thinking field, so an unknown OpenAI-compatible
// gateway can be retried with its profile's original request settings.
func dreamerThinkingFieldRejected(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	text = strings.ReplaceAll(text, `\"`, `"`)
	return llmpolicy.HTTPStatus(text) == 400 && dreamerThinkingFieldRejectionRE.MatchString(text)
}

func setDreamerClaimUsage(claim *db.DreamerClaim, usages ...llm.Usage) {
	var input, output int
	for _, usage := range usages {
		input += usage.InputTokens
		output += usage.OutputTokens
	}
	claim.InputTokens, claim.OutputTokens = input, output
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
				due, err := s.m.pg.DreamerDueTaskIDs(serviceCtx)
				if err != nil {
					continue
				}
				for _, id := range due {
					if serviceCtx.Err() != nil {
						return
					}
					task, ok := s.m.Task(i64s(id))
					if !ok || !s.dreamerTaskEligible(task) {
						continue
					}
					claim, err := s.m.pg.ClaimDreamerPass(serviceCtx, id)
					if err != nil || claim == nil {
						continue
					}
					ctx, cancel := context.WithTimeout(s.dreamerPassContext(serviceCtx, task), 2*time.Minute)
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

func (s *Server) dreamerTaskEligible(t *Task) bool {
	l := t.lifecycleSnapshot()
	if l.Paused || l.Queued || s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID) || s.engine.isSettling(t.ID) {
		return false
	}
	if l.Status == "done" {
		return true
	}
	return l.Status == "running" && s.engine.Started(t.ID)
}

func (s *Server) dreamerPassContext(parent context.Context, t *Task) context.Context {
	if t.lifecycleSnapshot().Status == "done" {
		return parent
	}
	return s.engine.execContextFor(parent, t.ID)
}

func (s *Server) taskDreamerSettings(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(i64s(id)); !ok {
		writeErr(w, 404, "task not found")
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
	baseCfg, ok := configFromProfile(profile)
	if !ok {
		code = "model_unavailable"
		return
	}
	// Optional consolidation never multiplies a pass through provider retries.
	baseCfg.Retry = agent.RetryConfig{ConnectAttempts: -1, EmptyAttempts: -1, StreamAttempts: -1}
	cfg, thinkingAdded := dreamerRequestConfig(baseCfg)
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
	snapshot, processed, err := s.dreamerSnapshot(ctx, t)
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
	// Lists the pass among the agents at work and counts it with the calls of the task.
	provider = llmrec.Wrap(provider, s.m.pg, cfg.Model, profile.Name, "", "", func() bool { return false })
	call := llmrec.WithWorker(llmrec.WithTaskID(s.taskModelCaller(ctx, t.ID, "dreamer"), t.ID), "dreamer")
	result, used, err := (agent.Dreamer{Enabled: true, Provider: provider, MaxTokens: cfg.MaxTokens}).Reflect(call, snapshot)
	setDreamerClaimUsage(&claim, used)
	var completionErr *agent.DreamerCompletionError
	if err != nil && override == nil && thinkingAdded && ctx.Err() == nil && valid() &&
		errors.As(err, &completionErr) && completionErr.Attempt == 1 && dreamerThinkingFieldRejected(completionErr.Err) {
		// Unknown OpenAI-compatible gateways may reject the optional thinking
		// field with a 400 on the first request. Retry once with the profile's
		// original request shape and the same raised output budget; usage from
		// both attempts is kept. A validation failure (even one mentioning
		// "thinking") or a later repair attempt never triggers this fallback.
		fallbackCfg := baseCfg
		fallbackCfg.MaxTokens = cfg.MaxTokens
		fallbackProvider, buildErr := s.guardModelConfig(fallbackCfg).NewProvider()
		if buildErr == nil {
			fallbackProvider = llmrec.Wrap(fallbackProvider, s.m.pg, fallbackCfg.Model, profile.Name, "", "", func() bool { return false })
			var retryUsed llm.Usage
			fallbackAttempts := max(agent.DreamerMaxAttempts-1, 1)
			result, retryUsed, err = (agent.Dreamer{
				Enabled: true, Provider: fallbackProvider, MaxTokens: fallbackCfg.MaxTokens,
				MaxAttempts: fallbackAttempts,
			}).Reflect(call, snapshot)
			setDreamerClaimUsage(&claim, used, retryUsed)
		}
	}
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
	code = dreamerCommitStatus(s.m.pg.PublishDreamerPass(ctx, claim, next, hex.EncodeToString(hash[:]), payload, dreamerWritebacks(result)))
}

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
	status := "running"
	if t.lifecycleSnapshot().Status == "done" {
		status = "done"
	}
	out := agent.DreamerSnapshot{TaskID: id, Status: status}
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
		text = chatbridge.MaskSecrets(text, secrets)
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
