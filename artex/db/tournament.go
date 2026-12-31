package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"
)

// A tournament puts two or three workers on one stuck objective, each with an angle of
// its own. Its branches are ordinary open intents of the task, tied together by keys of
// their payload:
//
//	branch_group_id           id of the objective: a stalled intent or a capability
//	branch                    "A", "B" or "C"
//	branch_winner_id          on every member once the group is decided
//	branch_halt               on a loser that still ran at the decision, until its run ended
//	branch_reported_findings  finding node ids for which BranchReported added a proof-attribution edge
//
// The objective gets the key tournament, which stays when the branches are deleted.
const (
	OriginTournament = "tournament"
	MinBranches      = 2
	MaxBranches      = 3
)

// StalledObjective returns the newest finished intent of the planner when it brought no
// result and no tournament was held on it or on one with the same summary, else nil.
// Intents that say nothing about their approach are left out as in StalledIntents.
func (s *ExplorationStore) StalledObjective(ctx context.Context) (*Node, error) {
	var id int64
	var open bool
	err := s.db.QueryRowContext(ctx, endedIntents+`SELECT n.id, NOT s.gain AND NOT EXISTS (
  SELECT 1 FROM exploration_nodes b WHERE b.exploration_id=$1 AND b.kind='intent' AND b.payload ? 'tournament'
    AND b.payload->>'summary'=n.payload->>'summary')
FROM scored s JOIN exploration_nodes n ON n.id=s.id WHERE n.origin='planner' AND (s.gain OR NOT s.cut)
ORDER BY s.ended_at DESC NULLS LAST, s.id DESC LIMIT 1`,
		s.expID, 0, IntentBlockedLLMQuota, FactSubtypeAutoCheckpoint).Scan(&id, &open)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !open {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.TournamentObjective(ctx, id)
}

// TournamentObjective reads node id with the assets it is anchored to.
func (s *ExplorationStore) TournamentObjective(ctx context.Context, id int64) (*Node, error) {
	n, err := s.GetNodeContext(ctx, id)
	if err != nil || n == nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var asset int64
		if err := rows.Scan(&asset); err != nil {
			return nil, err
		}
		n.Anchors = append(n.Anchors, asset)
	}
	return n, rows.Err()
}

// UntriedCapabilities returns the capabilities up to node upTo that nobody works with: it
// had no tournament, no intent was derived from it or from its proof after it was
// recorded, none consumes it, and the intent that brought it has ended. As in endedIntents
// the edges are looked up by node id alone.
func (s *ExplorationStore) UntriedCapabilities(ctx context.Context, upTo int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.id FROM exploration_nodes c
WHERE c.exploration_id=$1 AND c.kind='fact' AND c.state='confirmed' AND c.id<=$2 AND c.payload->>'subtype'=$3
  AND NOT c.payload ? 'tournament' AND NOT EXISTS (
    SELECT 1 FROM exploration_edges e JOIN exploration_nodes i ON i.id=e.src_id
    WHERE e.dst_id=c.id AND e.rel='yields' AND i.kind='intent' AND i.state='running')
  AND NOT EXISTS (
    SELECT 1 FROM exploration_nodes i
    WHERE i.exploration_id=$1 AND i.kind='intent' AND i.id>c.id AND (
      i.payload->'consumes' @> to_jsonb(c.id) OR i.payload->'consumes' @> to_jsonb(c.id::text)
      OR EXISTS (
        SELECT 1 FROM exploration_edges e
        WHERE e.dst_id=i.id AND e.rel='derived_from'
          AND (e.src_id=c.id OR c.payload->'proving_ids' @> to_jsonb(e.src_id)))))
ORDER BY c.id DESC`, s.expID, upTo, FactSubtypeCapability)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// OpenTournament creates n branches on objective and returns their ids, or none when the
// objective changed since it was read, had a tournament before, or another one of the
// task is undecided. The lock on the exploration makes this hold for two planning rounds
// or processes at the same time.
func (s *ExplorationStore) OpenTournament(ctx context.Context, objective *Node, summary string, assets []int64, n int) ([]int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT id FROM explorations WHERE id=$1 FOR NO KEY UPDATE`, s.expID); err != nil {
		return nil, err
	}
	var free bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM exploration_nodes WHERE id=$2 AND exploration_id=$1 AND state=$3 AND NOT payload ? 'tournament'
) AND NOT EXISTS (
  SELECT 1 FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='`+OriginTournament+`'
    AND NOT payload ? 'branch_winner_id' AND (state IN ('open','running','paused') OR state='blocked' AND blocked_reason=$4)
)`, s.expID, objective.ID, objective.State, IntentBlockedLLMQuota).Scan(&free); err != nil || !free {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=payload||'{"tournament":true}' WHERE id=$1`, objective.ID); err != nil {
		return nil, err
	}
	ids := make([]int64, n)
	for i := range ids {
		payload := map[string]any{"summary": summary, "branch_group_id": objective.ID, "branch": string(rune('A' + i))}
		if len(assets) > 0 {
			payload["asset_ids"] = assets
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1,'intent',$2,$3,'open',$4) RETURNING id`,
			s.expID, string(raw), min(max(objective.Priority, 5), 8), OriginTournament).Scan(&ids[i]); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id)
SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING`, ids[i], assets); err != nil {
			return nil, err
		}
		// A branch starts from what the objective started from, or from the capability.
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
SELECT $1, src_id, 'derived_from', $3::bigint FROM exploration_edges WHERE exploration_id=$1 AND dst_id=$2 AND rel='derived_from' AND $4
UNION SELECT $1, $2::bigint, 'derived_from', $3::bigint WHERE NOT $4`, s.expID, objective.ID, ids[i], objective.Kind == KindIntent); err != nil {
			return nil, err
		}
	}
	return ids, tx.Commit()
}

// BranchReported notes that the branch intentID reported a registered finding again and
// brought a proof for it. It returns whether that is a result of the branch: not when the
// finding was proven before the branch was created or belongs to the branch that won, nor
// for any other intent. answered are the remarks on earlier reports that this proof leaves
// behind. A finding that carries one was not proven yet. The remarks can still be read in
// the counterevidence, but no longer count.
func (s *ExplorationStore) BranchReported(ctx context.Context, intentID, findingID int64, answered ...string) (bool, error) {
	var remarks []string
	for _, r := range answered {
		if r != "" {
			remarks = append(remarks, r)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	// Serialize with CancelIntent on the same exploration before taking any row
	// locks so a concurrent cancellation cannot delete the finding after this
	// call commits its yields edge and branch_reported_findings marker.
	if err := lockExplorationGraphMutation(ctx, tx, s.expID); err != nil {
		return false, err
	}
	var nodeID int64
	err = tx.QueryRowContext(ctx, `SELECT f.node_id FROM exploration_nodes i
JOIN findings f ON f.id=$3 JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=$1
WHERE i.id=$2 AND i.exploration_id=$1 AND i.kind='intent' AND i.origin='`+OriginTournament+`' AND (
    EXISTS (SELECT 1 FROM unnest($4::text[]) r WHERE strpos(f.counterevidence, r)>0)
    OR NOT EXISTS (SELECT 1 FROM finding_traffic_bindings b
      WHERE b.finding_id=f.id AND b.role IN ('proof','verification') AND b.created_at<i.created_at))
  AND NOT EXISTS (SELECT 1 FROM exploration_edges w
    WHERE w.src_id=(i.payload->>'branch_winner_id')::bigint AND w.src_id<>i.id AND w.dst_id=f.node_id AND w.rel='yields')
FOR NO KEY UPDATE OF i`, s.expID, intentID, findingID, remarks).Scan(&nodeID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, 'yields', $3)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, intentID, nodeID)
	if err != nil {
		return false, err
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if inserted > 0 {
		// Distinguish proof-attribution edges added by BranchReported from creation
		// edges so CancelIntent preserves pre-existing findings regardless of ID order.
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload = jsonb_set(
  payload,
  '{branch_reported_findings}',
  CASE
    WHEN jsonb_typeof(payload->'branch_reported_findings')='array' THEN
      CASE WHEN payload->'branch_reported_findings' @> jsonb_build_array($3::bigint)
        THEN payload->'branch_reported_findings'
        ELSE payload->'branch_reported_findings' || jsonb_build_array($3::bigint)
      END
    ELSE jsonb_build_array($3::bigint)
  END
) WHERE id=$2 AND exploration_id=$1`, s.expID, intentID, nodeID); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_edges SET created_at=now()
WHERE exploration_id=$1 AND src_id=$2 AND rel='yields' AND dst_id=$3`, s.expID, intentID, nodeID); err != nil {
			return false, err
		}
	}
	for _, r := range remarks {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET counterevidence=replace(counterevidence,$2,$3)
WHERE id=$1 AND strpos(counterevidence,$2)>0`, findingID, r, "Before the last proof, "+lowercaseFirst(r)); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// TournamentResult is the decision on one group.
type TournamentResult struct {
	Objective, Winner int64
	Branch            string
	Stopped           int // branches that the decision stopped, those still running included
}

// SettleTournaments decides the open groups in which a branch has shown its objective,
// and finishes what earlier decisions left. A branch wins when it yielded
//
//   - a finding that stands, with traffic bound as proof or verification and without one
//     of the remarks (the checks of report_finding write them) in its counterevidence.
//     An older finding is yielded only as BranchReported says. Or
//   - a new node that proves a goal which is met.
//
// The first proof wins. When several branches reported the same finding, the last report
// does: a group without a decision lacked the proof until then. The other branches of the
// group are stopped, also a blocked one, which would else be reopened with the others; one
// that runs is marked instead, and its id is returned until its run has ended, so that the
// caller can cancel it. The rows are locked first, so of two callers the second one sees
// the decision of the first. The wait for them is shorter than the one after which
// PostgreSQL ends one side of a deadlock, so this side gives up and not the other writer.
func (s *ExplorationStore) SettleTournaments(ctx context.Context, remarks []string) (decided []TournamentResult, halted []int64, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
		return nil, nil, err
	}
	const branch = `i.exploration_id=$1 AND i.kind='intent' AND i.origin='` + OriginTournament + `'`
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM exploration_nodes i
WHERE `+branch+` AND (NOT i.payload ? 'branch_winner_id' OR i.payload ? 'branch_halt')
ORDER BY i.id FOR NO KEY UPDATE) p`, s.expID).Scan(&pending); err != nil || pending == 0 {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, `WITH won AS (
  SELECT DISTINCT ON (i.payload->>'branch_group_id') i.payload->>'branch_group_id' AS objective, i.id, i.payload->>'branch' AS branch
  FROM exploration_nodes i
  JOIN exploration_edges y ON y.exploration_id=$1 AND y.src_id=i.id AND y.rel='yields'
  JOIN exploration_nodes n ON n.id=y.dst_id AND n.state='confirmed'
  WHERE `+branch+` AND NOT i.payload ? 'branch_winner_id' AND (
    n.id>i.id AND EXISTS (
      SELECT 1 FROM exploration_edges p JOIN exploration_nodes g ON g.id=p.dst_id
      WHERE p.exploration_id=$1 AND p.src_id=n.id AND p.rel='proves' AND g.kind='goal' AND g.state='met')
    OR n.kind='finding' AND `+intentGain+` AND EXISTS (
      SELECT 1 FROM tasks t JOIN findings f ON f.task_id=t.id
      WHERE t.exploration_id=$1 AND f.node_id=n.id
        AND EXISTS (SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id AND b.role IN ('proof','verification'))
        AND NOT EXISTS (SELECT 1 FROM unnest($2::text[]) r WHERE strpos(f.counterevidence, r)>0)))
  ORDER BY i.payload->>'branch_group_id', n.id, y.created_at DESC, i.id
)
UPDATE exploration_nodes i SET
  payload = i.payload || jsonb_build_object('branch_winner_id', won.id)
    || CASE WHEN i.id<>won.id AND i.state='running' THEN '{"branch_halt":true}'::jsonb ELSE '{}'::jsonb END,
  state = CASE WHEN i.id<>won.id AND i.state IN ('open','paused','blocked') THEN 'stopped' ELSE i.state END,
  completed_at = CASE WHEN i.id<>won.id AND i.state IN ('open','paused','blocked') THEN now() ELSE i.completed_at END,
  blocked_reason = CASE WHEN i.id<>won.id AND i.state IN ('open','paused','blocked') THEN NULL ELSE i.blocked_reason END,
  content_version = i.content_version+1
FROM won WHERE `+branch+` AND i.payload->>'branch_group_id'=won.objective
RETURNING won.objective::bigint, won.id, won.branch, i.payload ? 'branch_halt' OR i.state='stopped' AND i.completed_at=now()`, s.expID, remarks)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r TournamentResult
		var stopped bool
		if err := rows.Scan(&r.Objective, &r.Winner, &r.Branch, &stopped); err != nil {
			return nil, nil, err
		}
		at := len(decided)
		for i, d := range decided {
			if d.Objective == r.Objective {
				at = i
			}
		}
		if at == len(decided) {
			decided = append(decided, r)
		}
		if stopped {
			decided[at].Stopped++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	// The run of a marked branch ended. After a restart, a pause or a failure it is open,
	// paused or blocked and must not go on. Without the mark an operator can run it again.
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes i SET
  payload = i.payload-'branch_halt',
  state = CASE WHEN i.state IN ('open','paused','blocked') THEN 'stopped' ELSE i.state END,
  completed_at = CASE WHEN i.state IN ('open','paused','blocked') THEN now() ELSE i.completed_at END,
  blocked_reason = CASE WHEN i.state IN ('open','paused','blocked') THEN NULL ELSE i.blocked_reason END,
  content_version = i.content_version+1
WHERE `+branch+` AND i.payload ? 'branch_halt' AND i.state<>'running'`, s.expID); err != nil {
		return nil, nil, err
	}
	halts, err := tx.QueryContext(ctx, `SELECT i.id FROM exploration_nodes i WHERE `+branch+` AND i.payload ? 'branch_halt' ORDER BY i.id`, s.expID)
	if err != nil {
		return nil, nil, err
	}
	defer halts.Close()
	for halts.Next() {
		var id int64
		if err := halts.Scan(&id); err != nil {
			return nil, nil, err
		}
		halted = append(halted, id)
	}
	if err := halts.Err(); err != nil {
		return nil, nil, err
	}
	return decided, halted, tx.Commit()
}

// lowercaseFirst lowercases the first Unicode code point in a string.
func lowercaseFirst(s string) string {
	if s == "" {
		return s
	}

	first, size := utf8.DecodeRuneInString(s)
	return strings.ToLower(string(first)) + s[size:]
}
