package db

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
)

const (
	traceSearchProbeLimitEnv     = "ARTEX_TRACE_SEARCH_PROBE_LIMIT"
	traceSearchProbeLimitMax     = 8192
	traceSearchProbeLimitDefault = 2048
	traceSearchProbeBatches      = 2
)

var traceSearchProbeWarnOnce sync.Once

// traceSearchProbeLimit returns the configured detail-search probe size.
// Zero disables the bounded probe path and preserves the original query.
func traceSearchProbeLimit() int {
	raw := strings.TrimSpace(os.Getenv(traceSearchProbeLimitEnv))
	if raw == "" {
		return traceSearchProbeLimitDefault
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > traceSearchProbeLimitMax {
		traceSearchProbeWarnOnce.Do(func() {
			slog.Warn("[trace-search] invalid probe limit; probe disabled", "env", traceSearchProbeLimitEnv, "max", traceSearchProbeLimitMax)
		})
		return 0
	}
	return n
}

// A scope uses the same eligibility rules for every probe and the exact
// fallback. Inherited searches must filter terminal intents before LIMIT.
type traceScope struct {
	expID, excludeNodeID int64
	inherited            bool
}

func (s traceScope) search(ctx context.Context, db contextQuerier, keyword string, limit int, detail bool, probeLimit int) ([]Activity, error) {
	if limit <= 0 {
		limit = 100
	}
	args := []any{s.expID, likeContains(keyword)}
	from := " FROM activity a"
	if s.inherited {
		from += " JOIN exploration_nodes n ON n.id=a.node_id AND n.exploration_id=a.exploration_id"
	}
	from += " WHERE a.exploration_id=$1 AND a.node_id IS NOT NULL AND a.kind NOT IN ('thinking','usage')"
	if s.inherited {
		from += " AND n.kind='intent' AND n.state IN ('done','blocked','exhausted','stopped')"
	} else if s.excludeNodeID > 0 {
		args = append(args, s.excludeNodeID)
		from += " AND a.node_id <> $3"
	}

	var hits []Activity
	if detail && limit <= probeLimit {
		hits = make([]Activity, 0, limit)
		page := from
		pageArgs := args
		for range traceSearchProbeBatches {
			matches, next, err := traceProbePage(ctx, db, page, pageArgs, probeLimit, limit-len(hits))
			if err != nil {
				return nil, err
			}
			hits = append(hits, matches...)
			if len(hits) == limit || next == nil {
				return hits, nil
			}
			page = from + fmt.Sprintf(" AND a.id >= $%d", len(args)+1)
			pageArgs = append(args, *next)
		}
		// On this snapshot the probes have already checked every eligible
		// row before the sentinel. Search only the remaining suffix.
		from, args = page, pageArgs
	}
	query := `SELECT a.id,a.node_id,COALESCE(a.worker,''),COALESCE(a.kind,''),COALESCE(a.tool,''),a.is_error,COALESCE(a.summary,'')` +
		from + " AND " + traceSearchWhere("a.", detail, "$2") + fmt.Sprintf(" ORDER BY a.id LIMIT $%d", len(args)+1)
	rows, err := db.QueryContext(ctx, query, append(args, limit-len(hits))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if len(hits) == 0 {
		return scanTrace(rows)
	}
	tail, err := scanTrace(rows)
	if err != nil {
		return nil, err
	}
	return append(hits, tail...), nil
}

// LIMIT bounds the page without forcing PostgreSQL to materialize and re-sort
// an ordered index scan. The unchecked last row starts the next page.
func traceProbePage(ctx context.Context, db contextQuerier, from string, args []any, size, limit int) ([]Activity, *int64, error) {
	query := fmt.Sprintf(`WITH page AS (
    SELECT a.id,a.node_id,a.worker,a.kind,a.tool,a.is_error,a.summary,a.detail %[1]s
    ORDER BY a.id LIMIT ($%[2]d::bigint + 1)
), numbered AS (
    SELECT page.*, row_number() OVER (ORDER BY id) > $%[2]d::bigint AS sentinel FROM page
)
SELECT id,node_id,COALESCE(worker,''),COALESCE(kind,''),COALESCE(tool,''),is_error,
       CASE WHEN sentinel THEN '' ELSE COALESCE(summary,'') END, sentinel
FROM numbered
WHERE CASE WHEN sentinel THEN true ELSE summary ILIKE $2 OR detail ILIKE $2 END
ORDER BY id LIMIT $%[3]d`, from, len(args)+1, len(args)+2)
	rows, err := db.QueryContext(ctx, query, append(args, size, limit)...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var hits []Activity
	var next *int64
	for rows.Next() {
		var a Activity
		var sentinel bool
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.IsError, &a.Summary, &sentinel); err != nil {
			return nil, nil, err
		}
		if sentinel {
			next = &a.ID
		} else {
			hits = append(hits, a)
		}
	}
	return hits, next, rows.Err()
}
