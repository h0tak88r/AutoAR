package db

import (
	"context"
	"database/sql"
	"time"
)

// LLMCallTiming deliberately excludes profile names, request and response
// bodies, and connection details. Keep this projection independent of LLMUsage.
type LLMCallTiming struct {
	ID           int64     `json:"id"`
	TS           time.Time `json:"ts"`
	TaskID       string    `json:"task_id"`
	Model        string    `json:"model"`
	Status       string    `json:"status"`
	LatencyMs    *int      `json:"latency_ms"`
	TTFTMs       *int      `json:"ttft_ms"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
}

const LLMTimingSampleLimit = 200

func (d *DB) RecentLLMTimings(ctx context.Context, hours int, taskID string) ([]LLMCallTiming, time.Time, error) {
	// Use the same clock as llm_usage.ts, including for empty samples.
	var at time.Time
	if err := d.QueryRowContext(ctx, "SELECT now()").Scan(&at); err != nil {
		return nil, at, err
	}
	args := []any{at.Add(-time.Duration(hours) * time.Hour), at, LLMTimingSampleLimit}
	query := `SELECT id, ts, COALESCE(task_id,''), COALESCE(model,''), COALESCE(status,''),
       latency_ms, ttft_ms, input_tokens, output_tokens
FROM llm_usage WHERE ts >= $1 AND ts <= $2`
	if taskID != "" {
		query += " AND task_id=$4"
		args = append(args, taskID)
	}
	items, err := queryListContext(ctx, d, func(rows *sql.Rows) (LLMCallTiming, error) {
		var v LLMCallTiming
		err := rows.Scan(&v.ID, &v.TS, &v.TaskID, &v.Model, &v.Status, &v.LatencyMs, &v.TTFTMs, &v.InputTokens, &v.OutputTokens)
		return v, err
	}, query+" ORDER BY ts DESC, id DESC LIMIT $3", args...)
	return items, at.UTC(), err
}
