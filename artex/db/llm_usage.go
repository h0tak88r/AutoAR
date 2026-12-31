package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"math"
	"sort"
	"strconv"
	"time"
)

// LLMUsage is one lightweight LLM-call metering row — the always-on usage ledger,
// distinct from llm_records (which stores full request/response bodies and is a
// gated debug feature). One row per completion call, written on both success and
// error, so token accounting is complete even for interrupted/failed runs. Carries
// only the dimensions needed to slice token spend (model / profile / task / agent),
// never any prompt or response content.
type LLMUsage struct {
	TaskID        string `json:"task_id"`        // task registry id (matches llm_records.task_id)
	ExplorationID int64  `json:"exploration_id"` // exploration id parsed from the session (0 = unknown/non-task)
	Worker        string `json:"worker"`         // agent lane: worker / planner / mainagent / goals
	SessionID     string `json:"session_id"`     // transcript session, e.g. exp1-worker-i3
	Model         string `json:"model"`          // the model that answered, else the configured one
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	TTFTMs        *int   `json:"ttft_ms,omitempty"` // nil if no streaming output was observed
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Status        string `json:"status"` // ok | error
}

//go:embed llm_usage_repair.sql
var llmUsageRepairSQL string

// EnsureLLMUsageTable repairs the existing usage schema after Open. Replaying
// migration 0002 would also recreate the obsolete task-only index.
func (d *DB) EnsureLLMUsageTable() error {
	return d.execSchemaDDL(llmUsageRepairSQL)
}

func normalizeCacheFactor(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1 {
		return 1.0
	}
	return f
}

// fullWeightTokensSQL computes one llm_usage row's budgeted tokens at the
// default 1.0 cache factor, clamping input and output separately before
// summing to match live metering in agent.BudgetTokens.
const fullWeightTokensSQL = `GREATEST(u.input_tokens::bigint, 0) + GREATEST(u.output_tokens::bigint, 0)`

// budgetedTokensSQL computes one llm_usage row's budgeted tokens using $2::numeric
// as the cache_read weight in [0, 1]. Matches agent.BudgetTokens exact decimal
// half-away-from-zero per-call rounding.
const budgetedTokensSQL = `
	GREATEST(u.input_tokens::bigint, 0)
	- LEAST(GREATEST(u.cache_read::bigint, 0), GREATEST(u.input_tokens::bigint, 0))
	+ ROUND(LEAST(GREATEST(u.cache_read::bigint, 0), GREATEST(u.input_tokens::bigint, 0))::numeric * $2::numeric)::bigint
	+ GREATEST(u.output_tokens::bigint, 0)`

// TaskLLMSpend is the token and turn total the in-memory task ledger would
// already have counted at the default 1.0 cache factor. One row is one turn.
// The ledger sees planner and worker completions, plus judge and compactor
// calls made on those contexts. Main-agent chat, goal decomposition, and side
// questions write llm_usage rows for the same task and never enter the ledger,
// so they are left out: counting them would tighten the turn cap after a
// restart. Cache read and write are not added: input_tokens already includes
// them. Every status counts, because a failed call is metered too.
func (d *DB) TaskLLMSpend(taskID string) (tokens, turns int64, err error) {
	return d.TaskLLMSpendWithCacheFactor(taskID, 1.0)
}

// TaskLLMSpendWithCacheFactor returns the task's budgeted tokens and turns
// weighting prompt-cache read tokens by cacheFactor (normalized to [0, 1],
// default 1.0) per call to match live metering in agent.BudgetLedger.
func (d *DB) TaskLLMSpendWithCacheFactor(taskID string, cacheFactor float64) (tokens, turns int64, err error) {
	if d == nil || taskID == "" {
		return 0, 0, nil
	}
	f := normalizeCacheFactor(cacheFactor)
	if f == 1.0 {
		err = d.QueryRow(`SELECT COALESCE(SUM(`+fullWeightTokensSQL+`), 0), COUNT(*)
FROM llm_usage u
WHERE u.task_id=$1 AND u.worker IN ('planner', 'worker', 'judge', 'compactor')`, taskID).Scan(&tokens, &turns)
		return tokens, turns, err
	}
	factorStr := strconv.FormatFloat(f, 'f', -1, 64)
	err = d.QueryRow(`SELECT COALESCE(SUM(`+budgetedTokensSQL+`), 0), COUNT(*)
FROM llm_usage u
WHERE u.task_id=$1 AND u.worker IN ('planner', 'worker', 'judge', 'compactor')`, taskID, factorStr).Scan(&tokens, &turns)
	return tokens, turns, err
}

// UsageCostMicros computes the cost of one LLM call in micro-units (1,000,000
// micros = 1.00 currency unit) from the profile's prices per 1M tokens.
// InputTokens already includes cacheRead and cacheWrite; only the remaining
// fresh input (clamped at 0) is billed at PriceInputPerM. Returns priced=false
// when p is nil or has no positive prices configured.
func UsageCostMicros(inputTokens, outputTokens, cacheRead, cacheWrite int64, p *LLMProfile) (micros int64, priced bool) {
	if p == nil {
		return 0, false
	}
	price := func(v float64) float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return 0
		}
		return v
	}
	inP := price(p.PriceInputPerM)
	outP := price(p.PriceOutputPerM)
	crP := price(p.PriceCacheReadPerM)
	cwP := price(p.PriceCacheWritePerM)
	if inP == 0 && outP == 0 && crP == 0 && cwP == 0 {
		return 0, false
	}
	inTok := max(inputTokens, 0)
	outTok := max(outputTokens, 0)
	crTok := max(cacheRead, 0)
	cwTok := max(cacheWrite, 0)
	freshInput := max(inTok-crTok-cwTok, 0)
	cost := float64(freshInput)*inP +
		float64(outTok)*outP +
		float64(crTok)*crP +
		float64(cwTok)*cwP
	if cost <= 0 {
		return 0, true
	}
	rounded := math.Round(cost)
	if math.IsNaN(rounded) || math.IsInf(rounded, 0) || rounded >= float64(math.MaxInt64) {
		return math.MaxInt64, true
	}
	return int64(rounded), true
}

// TaskLLMSpendWithCost returns the task's spent tokens, turns, and cost (in
// micro-units) from a single query over llm_usage across the same worker lanes
// as TaskLLMSpend at the default 1.0 cache factor.
func (d *DB) TaskLLMSpendWithCost(taskID string) (tokens, turns, costMicros int64, err error) {
	return d.TaskLLMSpendWithCostAndCacheFactor(taskID, 1.0)
}

// TaskLLMSpendWithCostAndCacheFactor returns the task's budgeted tokens
// (weighted by cacheFactor in [0, 1]), turns, and cost (in micro-units) from a
// single query over llm_usage across the same worker lanes as TaskLLMSpend, so
// all three counters observe one consistent snapshot. Each call's cost is
// rounded to the nearest micro-unit before summing to match live per-call
// metering in UsageCostMicros. Rows whose profile has no prices or is missing
// contribute 0 cost while still counting toward tokens and turns.
func (d *DB) TaskLLMSpendWithCostAndCacheFactor(taskID string, cacheFactor float64) (tokens, turns, costMicros int64, err error) {
	if d == nil || taskID == "" {
		return 0, 0, 0, nil
	}
	f := normalizeCacheFactor(cacheFactor)
	tokenExpr := fullWeightTokensSQL
	args := []any{taskID}
	if f != 1.0 {
		tokenExpr = budgetedTokensSQL
		args = append(args, strconv.FormatFloat(f, 'f', -1, 64))
	}
	err = d.QueryRow(`
SELECT COALESCE(SUM(`+tokenExpr+`), 0),
       COUNT(*),
       COALESCE(SUM(ROUND(
           GREATEST(u.input_tokens::bigint - GREATEST(u.cache_read::bigint, 0) - GREATEST(u.cache_write::bigint, 0), 0)::numeric * GREATEST(COALESCE(p.price_input_per_m, 0), 0) +
           GREATEST(u.output_tokens::bigint, 0)::numeric * GREATEST(COALESCE(p.price_output_per_m, 0), 0) +
           GREATEST(u.cache_read::bigint, 0)::numeric * GREATEST(COALESCE(p.price_cache_read_per_m, 0), 0) +
           GREATEST(u.cache_write::bigint, 0)::numeric * GREATEST(COALESCE(p.price_cache_write_per_m, 0), 0)
       )), 0)::bigint
FROM llm_usage u
LEFT JOIN (
    SELECT DISTINCT ON (name)
           name,
           COALESCE(price_input_per_m, 0) AS price_input_per_m,
           COALESCE(price_output_per_m, 0) AS price_output_per_m,
           COALESCE(price_cache_read_per_m, 0) AS price_cache_read_per_m,
           COALESCE(price_cache_write_per_m, 0) AS price_cache_write_per_m
    FROM llm_profiles
    ORDER BY name, id
) p ON p.name = u.profile_name
WHERE u.task_id = $1 AND u.worker IN ('planner', 'worker', 'judge', 'compactor')`, args...).Scan(&tokens, &turns, &costMicros)
	return tokens, turns, costMicros, err
}

// TaskLLMSpendCostMicros returns the task's total spent cost in micro-units
// across the same worker lanes as TaskLLMSpend, using each profile's configured
// per-1M-token prices and rounding each row before summing. Rows whose profile
// has no prices or is missing contribute 0.
func (d *DB) TaskLLMSpendCostMicros(taskID string) (int64, error) {
	_, _, micros, err := d.TaskLLMSpendWithCost(taskID)
	return micros, err
}

// InsertLLMUsage appends one metering row. Best-effort: callers log and continue on
// error (a lost metering row must never break the LLM call).
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	var expID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	_, err := d.Exec(`
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, session_id, ttft_ms)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,NULLIF($12,''),$13)`,
		u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status, u.SessionID, u.TTFTMs)
	return err
}

// LastModels returns the model that gave the last answer in each session of an
// exploration, by session id. Answers from before sessions were stored are missing,
// and the judge's do not count: it checks a session's tool calls on its own model.
func (d *DB) LastModels(expID int64) (map[string]string, error) {
	rows, err := d.Query(`SELECT DISTINCT ON (session_id) session_id, model FROM llm_usage
WHERE exploration_id=$1 AND session_id IS NOT NULL AND status='ok' AND model IS NOT NULL AND worker IS DISTINCT FROM 'judge'
ORDER BY session_id, id DESC`, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var session, model string
		if err := rows.Scan(&session, &model); err != nil {
			return nil, err
		}
		out[session] = model
	}
	return out, rows.Err()
}

// LastModel returns the model that gave the last answer in one session, or "".
// Like LastModels it leaves out the judge.
func (d *DB) LastModel(session string) (string, error) {
	var model string
	err := d.QueryRow(`SELECT model FROM llm_usage
WHERE session_id=$1 AND status='ok' AND model IS NOT NULL AND worker IS DISTINCT FROM 'judge' ORDER BY id DESC LIMIT 1`, session).Scan(&model)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return model, err
}

// PlanCalls counts the answers Claude models gave the agents that plan a task on
// their own. A person's chat with the task does not count.
func (d *DB) PlanCalls(ctx context.Context, taskID string) (int, error) {
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM llm_usage
WHERE task_id=$1 AND model LIKE 'claude-%' AND worker IN ('goals','planner','dreamer') AND status='ok'`, taskID).Scan(&n)
	return n, err
}

// TokenByModel aggregates a task's LLM token usage grouped by model, most-used
// first, from the always-on llm_usage ledger. taskID is the task registry id.
// Accurate even with per-agent model bindings, pool rotation/failover, and
// interrupted runs, since every call (success or error) is metered.
func (d *DB) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	// Keep the predicate sargable for non-empty task IDs so PostgreSQL can use
	// idx_llm_usage_model(task_id, model) instead of sequentially scanning the
	// table via COALESCE(task_id, '').
	scan := func(rows *sql.Rows) (ModelTokenStat, error) {
		var m ModelTokenStat
		err := rows.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens, &m.CacheReadTokens, &m.CacheWriteTokens)
		return m, err
	}
	if taskID == "" {
		return queryList(d, scan, `
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE task_id IS NULL OR task_id = ''
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`)
	}
	return queryList(d, scan, `
SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE task_id = $1
GROUP BY model
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`, taskID)
}

// ProfileUsage aggregates the whole ledger's token spend for one LLM profile
// (global, all tasks). Powers the dashboard's per-profile token card (new source).
type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
	// CostEur is set only when the profile carries at least one price; nil = not priced.
	CostEur *float64 `json:"cost_eur,omitempty"`
}

// Input includes both cache subsets. Clamp each call before summing so that a
// gateway reporting excess cache cannot erase fresh input from another call.
// Widen before subtracting because the ledger counters are PostgreSQL integers.
const freshInputSumSQL = `SUM(GREATEST(input_tokens::bigint - cache_read - cache_write, 0))`

// profileUsageBucket keeps the pricing input internal to live and archived
// aggregates. Only the embedded ProfileUsage goes to the dashboard.
type profileUsageBucket struct {
	ProfileUsage
	FreshInputTokens *int `json:"fresh_input_tokens,omitempty"`
}

func (p profileUsageBucket) freshInput() int {
	if p.FreshInputTokens != nil {
		return *p.FreshInputTokens
	}
	// Older archives lack per-call splits. Estimate within this one archive
	// before merging it with other archives or live usage.
	return max(p.InputTokens-p.CacheReadTokens-p.CacheWriteTokens, 0)
}

// UsageByProfile returns global token spend grouped by profile name, most-used
// first. profile_name may be empty for calls made on env/non-persisted configs.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	return readArchiveDashboard(d, usageByProfile)
}

func usageByProfile(tx *sql.Tx) ([]ProfileUsage, error) {
	live, err := queryList(tx, func(rows *sql.Rows) (profileUsageBucket, error) {
		var p profileUsageBucket
		err := rows.Scan(&p.ProfileName, &p.Calls, &p.Tasks, &p.InputTokens, &p.OutputTokens,
			&p.CacheReadTokens, &p.CacheWriteTokens, &p.FreshInputTokens)
		return p, err
	}, `
SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
       COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0), `+freshInputSumSQL+`
FROM llm_usage
GROUP BY profile_name
ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	archived, err := archivedTaskAggregates(tx)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]profileUsageBucket, len(live))
	for _, current := range live {
		byName[current.ProfileName] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenProfiles {
			current := byName[cold.ProfileName]
			fresh := current.freshInput() + cold.freshInput()
			current.FreshInputTokens = &fresh
			current.ProfileName = cold.ProfileName
			current.Calls += cold.Calls
			current.Tasks += cold.Tasks
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			current.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = current
		}
	}
	buckets := live[:0]
	for _, current := range byName {
		buckets = append(buckets, current)
	}
	if err := applyCostEur(tx, buckets); err != nil {
		return nil, err
	}
	out := make([]ProfileUsage, len(buckets))
	for i, bucket := range buckets {
		out[i] = bucket.ProfileUsage
	}
	sort.Slice(out, func(i, j int) bool {
		left := out[i].InputTokens + out[i].OutputTokens
		right := out[j].InputTokens + out[j].OutputTokens
		if left != right {
			return left > right
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// ProfileDayUsage is one (profile, UTC calendar day) token bucket for the daily
// chart. Unlike the activity-based chart, ts is the real call time, so this is
// actual per-day consumption rather than tokens bucketed by task creation date.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"` // YYYY-MM-DD (UTC)
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// usageDayCutoff consistently selects the first of days UTC calendar days,
// including today. Use the database transaction's clock for live and cold reads.
func usageDayCutoff(tx *sql.Tx, days int) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRow(`SELECT now()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	return now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-days), nil
}

// UsageDaily returns per-(profile, day) token buckets for the last days UTC
// calendar days, including today (default 365 when days <= 0).
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	return readArchiveDashboard(d, func(tx *sql.Tx) ([]ProfileDayUsage, error) {
		return usageDaily(tx, days)
	})
}

func usageDaily(tx *sql.Tx, days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	start, err := usageDayCutoff(tx, days)
	if err != nil {
		return nil, err
	}
	out, err := queryList(tx, func(rows *sql.Rows) (ProfileDayUsage, error) {
		var p ProfileDayUsage
		err := rows.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens)
		return p, err
	}, `
SELECT COALESCE(profile_name,'') AS profile_name,
       to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage
WHERE ts >= $1
GROUP BY profile_name, day
ORDER BY day`, start)
	if err != nil {
		return nil, err
	}
	archived, err := archivedTaskAggregates(tx)
	if err != nil {
		return nil, err
	}
	cutoff := start.Format(time.DateOnly)
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, current := range out {
		byKey[current.ProfileName+"\x00"+current.Date] = current
	}
	for _, aggregate := range archived {
		for _, cold := range aggregate.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			current := byKey[key]
			current.ProfileName = cold.ProfileName
			current.Date = cold.Date
			current.InputTokens += cold.InputTokens
			current.OutputTokens += cold.OutputTokens
			current.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = current
		}
	}
	out = out[:0]
	for _, current := range byKey {
		out = append(out, current)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// JudgeDayUsage is one UTC-day token bucket for the intercept fallback judge,
// for the config page's recent-spend sparkline.
type JudgeDayUsage struct {
	Date         string `json:"date"` // YYYY-MM-DD (UTC)
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage is the cumulative token spend of the intercept fallback judge
// (worker='judge' rows in the always-on ledger), plus a recent daily series.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns lifetime fallback-judge usage and buckets for the
// most recent days UTC dates, including today (default 30). Live ledger rows
// and archived summaries are combined under one database snapshot.
func (d *DB) JudgeUsageStats(days int) (JudgeUsage, error) {
	return readArchiveDashboard(d, func(tx *sql.Tx) (JudgeUsage, error) {
		return judgeUsageStats(tx, days)
	})
}

func judgeUsageStats(tx *sql.Tx, days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	start, err := usageDayCutoff(tx, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	var u JudgeUsage
	err = tx.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage
WHERE worker = 'judge'`).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens,
		&u.CacheReadTokens, &u.CacheWriteTokens)
	if err != nil {
		return JudgeUsage{}, err
	}
	live, err := queryList(tx, func(rows *sql.Rows) (JudgeDayUsage, error) {
		var day JudgeDayUsage
		err := rows.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens)
		return day, err
	}, `
SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage
WHERE worker = 'judge' AND ts >= $1
GROUP BY day`, start)
	if err != nil {
		return JudgeUsage{}, err
	}
	archived, err := archivedTaskAggregates(tx)
	if err != nil {
		return JudgeUsage{}, err
	}
	byDate := make(map[string]JudgeDayUsage, len(live))
	for _, day := range live {
		byDate[day.Date] = day
	}
	cutoff := start.Format(time.DateOnly)
	for _, aggregate := range archived {
		for _, cold := range aggregate.JudgeDaily {
			u.Calls += cold.Calls
			u.InputTokens += cold.InputTokens
			u.OutputTokens += cold.OutputTokens
			u.CacheReadTokens += cold.CacheReadTokens
			u.CacheWriteTokens += cold.CacheWriteTokens
			if cold.Date >= cutoff {
				day := byDate[cold.Date]
				day.Date = cold.Date
				day.Calls += cold.Calls
				day.InputTokens += cold.InputTokens
				day.OutputTokens += cold.OutputTokens
				byDate[cold.Date] = day
			}
		}
	}
	u.Daily = make([]JudgeDayUsage, 0, len(byDate))
	for _, day := range byDate {
		u.Daily = append(u.Daily, day)
	}
	sort.Slice(u.Daily, func(i, j int) bool { return u.Daily[i].Date < u.Daily[j].Date })
	return u, nil
}

// ParseExpID turns the exploration-id segment parsed from a session string into an
// int64 (0 when empty/non-numeric, e.g. chat sessions keyed by conversation id).
func ParseExpID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// applyCostEur fills CostEur on each profile bucket from the stored per-profile
// prices (EUR per 1M tokens). Profiles without any price keep CostEur nil. The
// join is by profile name (llm_usage records the name, not the id); the first
// matching profile wins, and duplicate names are a configuration error the
// operator sees as a weird number, not a crash.
func applyCostEur(d rowsQuerier, out []profileUsageBucket) error {
	rows, err := d.Query(`SELECT name, COALESCE(price_input_per_m,0), COALESCE(price_output_per_m,0), COALESCE(price_cache_read_per_m,0), COALESCE(price_cache_write_per_m,0) FROM llm_profiles`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type prices struct{ in, outp, cr, cw float64 }
	byName := map[string]prices{}
	seen := map[string]bool{}
	for rows.Next() {
		var n string
		var pr prices
		if err := rows.Scan(&n, &pr.in, &pr.outp, &pr.cr, &pr.cw); err != nil {
			return err
		}
		if !seen[n] {
			byName[n] = pr
			seen[n] = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range out {
		pr, ok := byName[out[i].ProfileName]
		if !ok || (pr.in == 0 && pr.outp == 0 && pr.cr == 0 && pr.cw == 0) {
			continue
		}
		fresh := out[i].freshInput()
		cost := float64(fresh)/1e6*pr.in + float64(out[i].OutputTokens)/1e6*pr.outp +
			float64(out[i].CacheReadTokens)/1e6*pr.cr + float64(out[i].CacheWriteTokens)/1e6*pr.cw
		c := cost
		out[i].CostEur = &c
	}
	return nil
}
