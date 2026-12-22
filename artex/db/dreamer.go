package db

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// DreamerBatch is a display artifact, never an exploration node or a trigger.
// Payload retains the exact sanitized source excerpts used by the reflection.
type DreamerBatch struct {
	ID        int64
	TaskID    int64
	Payload   json.RawMessage
	RecordIDs []int64
	CreatedAt time.Time
}

func validateDreamerBatch(taskID int64, hash string, payload json.RawMessage) error {
	var header struct {
		TaskID int64  `json:"task_id"`
		Origin string `json:"origin"`
		Status string `json:"status"`
	}
	digest, err := hex.DecodeString(hash)
	if err != nil || len(digest) != 32 || taskID <= 0 || len(payload) > 64*1024 ||
		json.Unmarshal(payload, &header) != nil || header.TaskID != taskID ||
		header.Origin != "dreamer" || header.Status != "candidate" {
		return errors.New("invalid Dreamer candidate batch")
	}
	return nil
}

// SaveDreamerBatch stores an already validated reflection. Retrying an identical
// input window is idempotent and cannot overwrite its original evidence snapshot.
// There is intentionally no HTTP write endpoint for model-produced metadata.
func (d *DB) SaveDreamerBatch(ctx context.Context, taskID int64, hash string, payload json.RawMessage) (bool, error) {
	if err := validateDreamerBatch(taskID, hash, payload); err != nil {
		return false, err
	}
	r, err := d.ExecContext(ctx, `INSERT INTO task_dreamer_batches(task_id,input_hash,payload)
VALUES($1,$2,$3) ON CONFLICT(task_id,input_hash) DO NOTHING`, taskID, hash, string(payload))
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// DreamerBatches returns only this task's artifacts, newest first. The cursor
// belongs to this result stream and cannot cause data from another task to leak.
func (d *DB) DreamerBatches(ctx context.Context, taskID, before int64, limit int) ([]DreamerBatch, bool, error) {
	return d.dreamerBatches(ctx, taskID, before, limit, false)
}

// Empty attempts remain in the original history but take no space on a
// candidate page. Filter before LIMIT so the cursor also skips empty rows.
func (d *DB) DreamerCandidates(ctx context.Context, taskID, before int64, limit int) ([]DreamerBatch, bool, error) {
	return d.dreamerBatches(ctx, taskID, before, limit, true)
}

func (d *DB) dreamerBatches(ctx context.Context, taskID, before int64, limit int, candidatesOnly bool) ([]DreamerBatch, bool, error) {
	if taskID <= 0 || before < 0 || limit < 1 || limit > 20 {
		return nil, false, errors.New("invalid Dreamer page")
	}
	rows, err := d.QueryContext(ctx, `SELECT id,task_id,payload,created_at,array_to_json(record_ids) FROM task_dreamer_batches
WHERE task_id=$1 AND ($2::bigint=0 OR id<$2)
AND (NOT $4 OR payload->'proposals'->0 IS NOT NULL)
ORDER BY id DESC LIMIT $3`, taskID, before, limit+1, candidatesOnly)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []DreamerBatch{}
	for rows.Next() {
		var b DreamerBatch
		var ids []byte
		if err := rows.Scan(&b.ID, &b.TaskID, &b.Payload, &b.CreatedAt, &ids); err != nil {
			return nil, false, err
		}
		if len(ids) > 0 {
			if err := json.Unmarshal(ids, &b.RecordIDs); err != nil {
				return nil, false, err
			}
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}
