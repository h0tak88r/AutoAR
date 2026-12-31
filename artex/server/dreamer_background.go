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
	"net/url"
	"regexp"
	"slices"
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

const (
	dreamerTextRunes      = 1500 // visible text of an activity or a fact
	dreamerQualifierRunes = 192
	// agent.Dreamer refuses a whole window when one source or their JSON is
	// larger than this, and the same window would come back at the next pass.
	dreamerSourceBytes = 4096
	dreamerWindowBytes = 24 << 10
	// The activities leave the rest of the window to the facts. One activity
	// always fits, also when JSON escaping makes its text six times longer.
	dreamerActivityBytes = 14 << 10
	// Characters read of a stored record, and how much of the end is dropped
	// from one that is longer.
	dreamerReadRunes = 16 << 10
	dreamerReadTail  = 8 << 10
)

// dreamerCut bounds text in characters and in bytes and marks a cut with an
// ellipsis.
func dreamerCut(text string, runes, size int) string {
	if len(text) <= size && utf8.RuneCountInString(text) <= runes {
		return text
	}
	const mark = "\u2026"
	end, n := 0, 0
	for i := range text {
		if n == runes || i > size-len(mark) {
			break
		}
		end = i
		n++
	}
	return strings.TrimSpace(text[:end]) + mark
}

// dreamerSecretPrefixSuffixLen returns the byte length of the longest non-empty
// proper prefix of secret that is a suffix of text (0 if none), using the KMP
// prefix function in O(len(secret)) time.
func dreamerSecretPrefixSuffixLen(secret, text string) int {
	if len(secret) <= 1 || len(text) == 0 {
		return 0
	}
	// Only the final len(secret)-1 bytes of text can form a proper prefix of secret.
	tail := text
	if len(tail) >= len(secret) {
		tail = tail[len(tail)-(len(secret)-1):]
	}
	pi := make([]int, len(secret)-1)
	for i, j := 1, 0; i < len(pi); i++ {
		for j > 0 && secret[i] != secret[j] {
			j = pi[j-1]
		}
		if secret[i] == secret[j] {
			j++
		}
		pi[i] = j
	}
	j := 0
	for i := 0; i < len(tail); i++ {
		for j > 0 && tail[i] != secret[j] {
			j = pi[j-1]
		}
		if tail[i] == secret[j] {
			j++
		}
	}
	for j > 0 && !utf8.RuneStart(secret[j]) {
		j = pi[j-1]
	}
	return j
}

// dreamerCanonEOL collapses every \r+\n sequence to \n so line-ending
// canonicalization is idempotent (dreamerCanonEOL(dreamerCanonEOL(s)) ==
// dreamerCanonEOL(s)) and matches raw, CRLF, multi-CR LF, and LF copies alike.
func dreamerCanonEOL(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\r' {
			j := i + 1
			for j < len(s) && s[j] == '\r' {
				j++
			}
			if j < len(s) && s[j] == '\n' {
				b.WriteByte('\n')
				i = j + 1
				continue
			}
			b.WriteString(s[i:j])
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// dreamerMaskSecrets masks every stored credential in text, applying idempotent
// line-ending canonicalization first so multiline credentials match regardless
// of raw, CRLF, multi-CR LF, or LF line-ending variants. When truncated is true,
// any trailing prefix of a stored credential split by the SQL read boundary is
// also masked in the same span-merging pass so no lines or fragments survive
// code omission or line trimming.
func dreamerMaskSecrets(text string, secrets []db.TaskSecret, truncated bool) string {
	norm := dreamerCanonEOL(text)
	if len(secrets) == 0 || norm == "" {
		return norm
	}
	var spans [][2]int
	var trailingCRNorm string
	if truncated && strings.HasSuffix(norm, "\r") {
		trailingCRNorm = strings.TrimRight(norm, "\r") + "\n"
	}
	lower := db.LowerHex(norm)
	for _, secret := range secrets {
		s, in := dreamerCanonEOL(secret.Value), norm
		if s == "" {
			continue
		}
		if secret.AnyCase() {
			in = lower
		}
		for from := 0; ; {
			i := strings.Index(in[from:], s)
			if i < 0 {
				break
			}
			spans = append(spans, [2]int{secret.MaskFrom(in, from+i), from + i + len(s)})
			from += i + 1
		}
		if truncated {
			if k := dreamerSecretPrefixSuffixLen(s, in); k > 0 {
				spans = append(spans, [2]int{secret.MaskFrom(in, len(norm)-k), len(norm)})
			}
			if trailingCRNorm != "" {
				if strings.HasSuffix(trailingCRNorm, s) {
					spans = append(spans, [2]int{len(trailingCRNorm) - len(s), len(norm)})
				} else if k := dreamerSecretPrefixSuffixLen(s, trailingCRNorm); k > 0 {
					spans = append(spans, [2]int{len(trailingCRNorm) - k, len(norm)})
				}
			}
		}
	}
	if len(spans) == 0 {
		return norm
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	var out strings.Builder
	end := 0
	for i, sp := range spans {
		if i == 0 || sp[0] >= end {
			out.WriteString(norm[end:sp[0]])
			out.WriteString(chatbridge.Redacted)
		}
		end = max(end, sp[1])
	}
	out.WriteString(norm[end:])
	return out.String()
}

// dreamerProjectActivityText cleans and bounds one activity text read with SQL
// left(..., dreamerReadRunes+1), masking complete stored secrets and any partial
// secret prefix split at the read boundary before code omission, marker
// neutralisation, and trailing-line/tail trimming.
func dreamerProjectActivityText(detail string, secrets []db.TaskSecret) string {
	truncated := utf8.RuneCountInString(detail) > dreamerReadRunes
	text := dreamerMaskSecrets(detail, secrets, truncated)
	text = agent.NeutraliseDataMarker(chatbridge.SafeText(text, secrets, 0))
	if truncated {
		// The read can end inside a secret not in task_credentials (e.g. a
		// pattern-matched token). Drop the final cleaned line or tail.
		text = strings.ToValidUTF8(text[:max(strings.LastIndexByte(text, '\n'), len(text)-dreamerReadTail, 0)], "")
	}
	return dreamerCut(text, dreamerTextRunes, dreamerSourceBytes)
}

// dreamerRequestConfig prepares the per-pass provider config for Dreamer's JSON
// reflection without changing the stored profile or task agents. A larger
// profile output cap is kept. For OpenAI Chat Completions profiles that
// configure reasoning effort (or disable thinking) without explicitly enabling
// thinking, this pass requests thinking disabled and clears reasoning effort so
// hidden reasoning cannot consume the JSON answer's budget. The same applies to
// a DeepSeek API profile that leaves both settings unset, because that API
// thinks by default. The bool reports whether this pass newly added the thinking
// field (the caller can fall back to the profile's original settings when a
// gateway rejects that field). A profile that already disables thinking does not
// need the compatibility fallback.
func dreamerRequestConfig(cfg agent.Config) (agent.Config, bool) {
	if cfg.MaxTokens < dreamerMinOutputTokens {
		cfg.MaxTokens = dreamerMinOutputTokens
	}
	thinkingAdded := false
	if cfg.Format == llm.FormatOpenAI && cfg.ThinkingType != "enabled" &&
		(cfg.ReasoningEffort != "" || cfg.ThinkingType == "disabled" || dreamerThinksByDefault(cfg)) {
		thinkingAdded = cfg.ThinkingType != "disabled"
		cfg.ThinkingType = "disabled"
		cfg.ReasoningEffort = ""
	}
	return cfg, thinkingAdded
}

// dreamerThinksByDefault reports whether an OpenAI Chat Completions profile
// without thinking settings still gets hidden reasoning. The DeepSeek API enables
// thinking unless the request turns it off and counts it against max_tokens.
// Other endpoints keep their request shape, also when they serve a DeepSeek model.
func dreamerThinksByDefault(cfg agent.Config) bool {
	if cfg.ThinkingType != "" || !strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.Model)), "deepseek-") {
		return false
	}
	u, err := url.Parse(llm.Config{Format: cfg.Format, BaseURL: cfg.BaseURL}.ResolvedBaseURL())
	return err == nil && strings.EqualFold(u.Hostname(), "api.deepseek.com")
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
	return !l.Paused && !l.Queued && s.dreamerEngineReady(t.ID, l.Status)
}

func (s *Server) dreamerEngineReady(id, status string) bool {
	if s.engine.IsPaused(id) || s.engine.IsDeleting(id) || s.engine.isSettling(id) {
		return false
	}
	// Ordinary active tasks keep status "created" even after startup.
	return status == "done" || ((status == "created" || status == "running") && s.engine.Started(id))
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
	noSources := false
	diag := dreamerPassDiagnostic{started: time.Now()}
	defer func() {
		diag.logSummary(code, noSources)
	}()
	defer func() {
		if code == "" {
			return // Successful commits include usage.
		}
		cleanup, done := context.WithTimeout(context.Background(), 3*time.Second)
		defer done()
		if err := s.m.pg.FinishDreamerAttempt(cleanup, claim, code); err != nil {
			log.Printf("[dreamer] could not confirm usage")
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
		return err == nil && current != nil && *current == *profile && rev == revision && s.dreamerTaskEligible(t)
	}
	if !valid() {
		return
	}
	// A status change invalidates the DB lease. Serialize the final commit
	// with local settlement too, before it has persisted a terminal status.
	// Timeout edits can hold this mutex while waiting for the task row, so
	// never block on it with database locks held.
	status := t.lifecycleSnapshot().Status
	claim.LockPublication = func() func() {
		mu := s.engine.taskTimeoutMu(t.ID)
		if !mu.TryLock() {
			return nil
		}
		if !s.dreamerEngineReady(t.ID, status) {
			mu.Unlock()
			return nil
		}
		return mu.Unlock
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
	snapshotJSON, marshalErr := json.Marshal(snapshot.Sources)
	if marshalErr == nil {
		diag.snapshotBytes = len(snapshotJSON)
	}
	for _, source := range snapshot.Sources {
		if source.Kind == "activity" {
			diag.activitySources++
		} else if source.Kind == "fact" {
			diag.factSources++
		}
	}
	if err != nil {
		code = "source_error"
		return
	}
	if len(snapshot.Sources) == 0 {
		noSources = true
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
		provider = s.llmLimits.Wrap(profile.ID, provider)
	}
	if ctx.Err() != nil || !valid() {
		return
	}
	// Lists the pass among the agents at work and counts it with the calls of the task.
	provider = llmrec.Wrap(provider, s.m.pg, cfg.Model, profile.Name, "", "", func() bool { return false })
	call := llmrec.WithWorker(llmrec.WithTaskID(s.taskModelCaller(ctx, t.ID, "dreamer"), t.ID), "dreamer")
	result, used, reflectDiag, err := (agent.Dreamer{Enabled: true, Provider: provider, MaxTokens: cfg.MaxTokens}).ReflectWithDiagnostics(call, snapshot)
	diag.addAgentDiagnostics(reflectDiag)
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
			fallbackProvider = s.llmLimits.Wrap(profile.ID, fallbackProvider)
			fallbackProvider = llmrec.Wrap(fallbackProvider, s.m.pg, fallbackCfg.Model, profile.Name, "", "", func() bool { return false })
			diag.fallbackUsed = true
			var retryUsed llm.Usage
			fallbackAttempts := max(agent.DreamerMaxAttempts-1, 1)
			var fallbackDiag agent.DreamerDiagnostics
			result, retryUsed, fallbackDiag, err = (agent.Dreamer{
				Enabled: true, Provider: fallbackProvider, MaxTokens: fallbackCfg.MaxTokens,
				MaxAttempts: fallbackAttempts,
			}).ReflectWithDiagnostics(call, snapshot)
			diag.addAgentDiagnostics(fallbackDiag)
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
	diag.proposals = len(result.Proposals)
	payload, err := json.Marshal(result)
	if err != nil {
		diag.failure = "internal_error"
		code = "reflection_failed"
		return
	}
	input := snapshotJSON
	if input == nil {
		input, _ = json.Marshal(snapshot.Sources)
	}
	hash := sha256.Sum256(input)
	writebacks := dreamerWritebacks(result)
	published, pubErr := s.m.pg.PublishDreamerPassResult(ctx, claim, next, hex.EncodeToString(hash[:]), payload, writebacks)
	diag.batchInserted = published.Inserted
	code = dreamerCommitStatus(published.Committed, pubErr)
	if code == "" && slices.ContainsFunc(writebacks, func(wb db.DreamerWriteback) bool { return wb.Kind == db.KindIntent && wb.NodeID > 0 }) {
		t.nudge() // the new intents need a worker; what else was written decides on a round
	}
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
	wb := db.DreamerWriteback{Kind: db.KindFact, Payload: payload}
	if proposal.Kind == "relation" {
		payload["relation"] = proposal.Relation
		payload["from_fact_id"] = proposal.FromFactID
		payload["to_fact_id"] = proposal.ToFactID
		wb.Relates = []int64{proposal.FromFactID, proposal.ToFactID}
	}
	return wb
}

// dreamerFactsSQL selects the newest facts of exploration $1 that Dreamer may be shown.
//
// PostgreSQL expects one row of a task that its statistics do not know yet. An index on
// the exploration then looks as good as the one on the id, and each lookup reads the whole
// task. So a node and an activity are found by the id alone, and the edges fact by fact:
// PostgreSQL moves no condition into or out of a sub-select with OFFSET 0 and makes no join
// of it. The exploration is compared outside, because inside its index could be used again.
// The ids of the facts are sorted before anything is looked up, so that the query can stop
// at the limit.
var dreamerFactsSQL = `SELECT f.id,COALESCE(f.origin,'fact'),COALESCE(f.payload->>'summary',''),COALESCE(f.payload->>'confidence',''),COALESCE(f.payload->>'source',''),COALESCE(f.payload->>'provenance',''),COALESCE(f.payload->>'provenance_note',''),f.created_at
FROM (SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' ORDER BY id DESC) newest
CROSS JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=newest.id OFFSET 0) f
WHERE COALESCE(f.origin,'')<>'dreamer'
AND COALESCE(f.payload->>'source','')<>'inference'
AND NOT EXISTS(SELECT 1 FROM exploration_edges e
JOIN LATERAL (SELECT * FROM exploration_nodes WHERE id=e.src_id OFFSET 0) n ON n.exploration_id=e.exploration_id
WHERE e.exploration_id=f.exploration_id AND e.dst_id=f.id AND e.rel='yields' AND n.origin='dreamer' OFFSET 0)
AND (
  NULLIF(f.payload->>'provenance_activity_id','') IS NULL
  OR EXISTS(SELECT 1 FROM (SELECT * FROM activity WHERE id = CASE
        WHEN f.payload->>'provenance_activity_id' ~ '^[0-9]{1,18}$' THEN (f.payload->>'provenance_activity_id')::bigint
        WHEN f.payload->>'provenance_activity_id' ~ '^[0-9]{19}$' AND f.payload->>'provenance_activity_id' <= '9223372036854775807' THEN (f.payload->>'provenance_activity_id')::bigint
      END OFFSET 0) pa
    WHERE pa.exploration_id=f.exploration_id AND ` + db.DreamerEligibleActivityByIDSQL("pa") + `)
)
ORDER BY newest.id DESC LIMIT 20`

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
	secrets := []db.TaskSecret{}
	for _, c := range creds {
		secrets = append(secrets, c.SecretValues()...)
	}
	// Cut only the result of clean: a cut before the masking could leave a part of
	// a secret, and one before the neutralising could grow beyond the limits.
	clean := func(text string) string {
		text = dreamerMaskSecrets(text, secrets, false)
		return agent.NeutraliseDataMarker(chatbridge.SafeText(text, secrets, 0))
	}
	appendSource := func(source agent.DreamerSource, window int) bool {
		if source.Text == "" || source.Origin == "dreamer" {
			return true
		}
		source.Origin = agent.NeutraliseDataMarker(source.Origin)
		if !utf8.ValidString(source.Origin) || len(source.Origin) > 128 {
			source.Origin = source.Kind
		}
		candidate := append(out.Sources, source)
		raw, _ := json.Marshal(candidate)
		if len(raw) > window {
			return false
		}
		out.Sources = candidate
		return true
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(worker,''),COALESCE(kind,''),
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(detail,''),$3) END,
CASE WHEN kind='thinking' THEN '' ELSE left(COALESCE(summary,''),$3) END,created_at
FROM activity a WHERE a.exploration_id=$1
AND `+db.DreamerEligibleActivitySQL("a")+`
AND NOT EXISTS(SELECT 1 FROM task_dreamer_activity seen WHERE seen.task_id=$2 AND seen.activity_id=a.id)
ORDER BY a.id LIMIT 20`, t.ExpID, id, dreamerReadRunes+1)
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
			text := dreamerProjectActivityText(detail, secrets)
			if !appendSource(agent.DreamerSource{TaskID: id, Kind: "activity", ID: record, Origin: worker, RecordedAt: at.Format(time.RFC3339Nano), Text: text}, dreamerActivityBytes) {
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
	facts, err := s.m.pg.QueryContext(ctx, dreamerFactsSQL, t.ExpID)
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
		qualifiers := ""
		for _, qualifier := range []struct{ name, value string }{{"confidence", confidence}, {"source", source}, {"provenance", provenance}, {"provenance_note", note}} {
			if qualifier.value != "" {
				qualifiers += "\n" + qualifier.name + "=" + dreamerCut(clean(qualifier.value), dreamerQualifierRunes, dreamerSourceBytes)
			}
		}
		summary = dreamerCut(clean(summary), dreamerTextRunes, dreamerSourceBytes-len(qualifiers)) + qualifiers
		// A fact that does not fit leaves its room to the next, smaller one.
		appendSource(agent.DreamerSource{TaskID: id, Kind: "fact", ID: record, Origin: origin, RecordedAt: at.Format(time.RFC3339Nano), Text: summary}, dreamerWindowBytes)
	}
	return out, processed, facts.Err()
}
