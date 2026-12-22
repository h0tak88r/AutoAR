package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Autumn-27/artex/jepa"
)

// MaxJepaSurprises is the most rows the surprise ledger of one task holds.
// The engine keeps its own budget per task while it follows it; this bound
// also holds across restarts of the panel, so a task can never be woken by
// the world model more than this many times.
const MaxJepaSurprises = 20

// JepaSurprise is one row of a task's surprise ledger: display and audit
// data, never an exploration node.
type JepaSurprise struct {
	ID          int64     `json:"id"`
	CreatedAt   time.Time `json:"created_at"`
	AssetID     *int64    `json:"asset_id"`
	Actor       string    `json:"actor"`
	Endpoint    string    `json:"endpoint"`
	ExchangeID  string    `json:"exchange_id"`
	Code        string    `json:"code"`
	Surprise    float32   `json:"surprise"`
	Uncertainty float32   `json:"uncertainty"`
	NodeID      *int64    `json:"node_id"`
}

// AddJepaCounts adds what the world model engine counted for a task since
// its counts were last saved. A task that no longer exists is left alone.
func (d *DB) AddJepaCounts(ctx context.Context, taskID int64, delta jepa.Delta) error {
	c, k := delta.Counters, delta.Calibration
	_, err := d.ExecContext(ctx, `INSERT INTO task_jepa_stats(task_id, observed, advised, pruned_noop, pruned_block, surprises, suppressed,
    compared, noop_hit, noop_miss, noop_false, block_hit, block_miss, block_false, uncertainty_sum, surprise_sum)
SELECT $1::bigint, $2::bigint, $3::bigint, $4::bigint, $5::bigint, $6::bigint, $7::bigint,
    $8::bigint, $9::bigint, $10::bigint, $11::bigint, $12::bigint, $13::bigint, $14::bigint, $15::float8, $16::float8
WHERE EXISTS (SELECT 1 FROM tasks WHERE id = $1::bigint)
ON CONFLICT (task_id) DO UPDATE SET
    observed = task_jepa_stats.observed + EXCLUDED.observed,
    advised = task_jepa_stats.advised + EXCLUDED.advised,
    pruned_noop = task_jepa_stats.pruned_noop + EXCLUDED.pruned_noop,
    pruned_block = task_jepa_stats.pruned_block + EXCLUDED.pruned_block,
    surprises = task_jepa_stats.surprises + EXCLUDED.surprises,
    suppressed = task_jepa_stats.suppressed + EXCLUDED.suppressed,
    compared = task_jepa_stats.compared + EXCLUDED.compared,
    noop_hit = task_jepa_stats.noop_hit + EXCLUDED.noop_hit,
    noop_miss = task_jepa_stats.noop_miss + EXCLUDED.noop_miss,
    noop_false = task_jepa_stats.noop_false + EXCLUDED.noop_false,
    block_hit = task_jepa_stats.block_hit + EXCLUDED.block_hit,
    block_miss = task_jepa_stats.block_miss + EXCLUDED.block_miss,
    block_false = task_jepa_stats.block_false + EXCLUDED.block_false,
    uncertainty_sum = task_jepa_stats.uncertainty_sum + EXCLUDED.uncertainty_sum,
    surprise_sum = task_jepa_stats.surprise_sum + EXCLUDED.surprise_sum,
    updated_at = now()`,
		taskID, c.Observed, c.Advised, c.PrunedNoop, c.PrunedBlock, c.Surprises, c.Suppressed,
		k.Compared, k.NoopHit, k.NoopMiss, k.NoopFalse, k.BlockHit, k.BlockMiss, k.BlockFalse, k.UncertaintySum, k.SurpriseSum)
	return err
}

// JepaCounts returns the stored counts of a task, all zero when it has none.
func (d *DB) JepaCounts(ctx context.Context, taskID int64) (jepa.Counters, jepa.Calibration, error) {
	var c jepa.Counters
	var k jepa.Calibration
	err := d.QueryRowContext(ctx, `SELECT observed, advised, pruned_noop, pruned_block, surprises, suppressed,
    compared, noop_hit, noop_miss, noop_false, block_hit, block_miss, block_false, uncertainty_sum, surprise_sum
FROM task_jepa_stats WHERE task_id = $1`, taskID).Scan(
		&c.Observed, &c.Advised, &c.PrunedNoop, &c.PrunedBlock, &c.Surprises, &c.Suppressed,
		&k.Compared, &k.NoopHit, &k.NoopMiss, &k.NoopFalse, &k.BlockHit, &k.BlockMiss, &k.BlockFalse, &k.UncertaintySum, &k.SurpriseSum)
	if errors.Is(err, sql.ErrNoRows) {
		return c, k, nil
	}
	return c, k, err
}

// RecordJepaSurprise writes one signal to the ledger of its task and returns
// the id of the row. ok is false, without an error, when the ledger already
// holds MaxJepaSurprises rows for the task or the task no longer exists. An
// asset that no longer exists is recorded as none. The count and the insert
// are one statement, which is exact for one writer at a time: the engine
// sends its signals from a single goroutine.
func (d *DB) RecordJepaSurprise(ctx context.Context, s jepa.Signal) (id int64, ok bool, err error) {
	err = d.QueryRowContext(ctx, `INSERT INTO task_jepa_surprises(task_id, asset_id, actor, endpoint, exchange_id, code, surprise, uncertainty)
SELECT $1::bigint, (SELECT id FROM assets WHERE id = $2::bigint), $3::text, $4::text, $5::text, $6::text, $7::real, $8::real
WHERE EXISTS (SELECT 1 FROM tasks WHERE id = $1::bigint)
  AND (SELECT count(*) FROM task_jepa_surprises WHERE task_id = $1::bigint) < $9::int
RETURNING id`, s.Task, s.Asset, s.Actor, s.Endpoint, s.Exchange, s.Code, s.Surprise, s.Uncertainty, MaxJepaSurprises).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, err == nil, err
}

// SetJepaSurpriseNode records the hint node written for a surprise.
func (d *DB) SetJepaSurpriseNode(ctx context.Context, id, nodeID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE task_jepa_surprises SET node_id = $2 WHERE id = $1`, id, nodeID)
	return err
}

// JepaSurprises returns the ledger of a task, newest first.
func (d *DB) JepaSurprises(ctx context.Context, taskID int64, limit int) ([]JepaSurprise, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, created_at, asset_id, actor, endpoint, exchange_id, code, surprise, uncertainty, node_id
FROM task_jepa_surprises WHERE task_id = $1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JepaSurprise{}
	for rows.Next() {
		var s JepaSurprise
		var asset, node sql.NullInt64
		if err := rows.Scan(&s.ID, &s.CreatedAt, &asset, &s.Actor, &s.Endpoint, &s.ExchangeID, &s.Code, &s.Surprise, &s.Uncertainty, &node); err != nil {
			return nil, err
		}
		if asset.Valid {
			s.AssetID = &asset.Int64
		}
		if node.Valid {
			s.NodeID = &node.Int64
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// TaskAssetForHost returns the asset the declared scope of a task holds for
// a host: the service on that port when there is one, otherwise the host
// itself. 0 means that the task has no in-scope asset for the host. The match
// goes through the same scope predicate as coverage, so an asset a task
// merely recorded outside its declared scope is never returned.
func (s *AssetStore) TaskAssetForHost(ctx context.Context, taskID int64, host string, port int) (int64, error) {
	host = canonicalAssetIP(DomainKey(host))
	if taskID <= 0 || host == "" {
		return 0, nil
	}
	var id int64
	// $2 is the exploration id of the CTE's tested part, which is not read here.
	err := s.db.QueryRowContext(ctx, `WITH `+covTargetCTE+`
SELECT a.id FROM target t JOIN assets a ON a.id = t.id
WHERE a.type IN ('service', 'subdomain', 'root_domain', 'ip') AND (a.domain = $3 OR a.ip = $3)
ORDER BY COALESCE(a.type = 'service' AND a.port = $4, false) DESC,
         array_position(ARRAY['subdomain', 'root_domain', 'ip', 'service'], a.type), a.id
LIMIT 1`, taskID, int64(0), host, port).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return id, err
}
