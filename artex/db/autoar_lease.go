package db

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// A check that ended before it got the reservation of a host is no result. It goes back to
// the queue and runs again when the host is free. Its payload says so: lease_hosts are the
// hosts it waits for, and lease_tries counts how often it was put back.

// LeaseTries is how often a check is put back at most.
const LeaseTries = 3

const leaseTriesSQL = `CASE WHEN jsonb_typeof(payload->'lease_tries')='number' THEN (payload->>'lease_tries')::numeric::int ELSE 0 END`

// What stands in the payload of a blocked fact that is no blocker any more.
const (
	leaseAgain = "The check goes back to the queue and goes on when the host is free."
	leaseGot   = "The check got the host after that."
)

// PutBackForLease opens the running check id again, whose claim is token, because it was
// refused hosts and did not get them since. Its blocked facts that need nothing else are
// closed. It returns how often the check was put back with this time, 0 when it was so
// LeaseTries times already or the claim is lost.
func (s *ExplorationStore) PutBackForLease(ctx context.Context, id int64, token string, hosts []string) (int, error) {
	return s.putBackForLease(ctx, id, hosts, `state='running' AND unclaim_token=$4`, token)
}

func (s *ExplorationStore) putBackForLease(ctx context.Context, id int64, hosts []string, when string, args ...any) (try int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	names, _ := json.Marshal(append([]string{}, hosts...))
	err = tx.QueryRowContext(ctx, `UPDATE exploration_nodes
SET state='open', blocked_reason=NULL, completed_at=NULL, unclaim_token=NULL, content_version=content_version+1,
  payload=payload||jsonb_build_object('lease_hosts', $3::jsonb, 'lease_tries', `+leaseTriesSQL+`+1)
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND `+leaseTriesSQL+fmt.Sprintf(`<%d AND `, LeaseTries)+when+`
RETURNING (payload->>'lease_tries')::int`, append([]any{id, s.expID, string(names)}, args...)...).Scan(&try)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := s.closeLeaseFacts(ctx, tx, id, leaseAgain); err != nil {
		return 0, err
	}
	return try, tx.Commit()
}

// closeLeaseFacts takes the blocked facts of a check that need nothing but the reservation
// out of the blockers. They stay stored, with why.
func (s *ExplorationStore) closeLeaseFacts(ctx context.Context, tx *sql.Tx, intentID int64, why string) error {
	facts, err := queryListContext(ctx, tx, func(rows *sql.Rows) (b Blocker, err error) {
		err = rows.Scan(&b.ID, &b.Text, &b.Needs)
		return b, err
	}, `SELECT f.id, COALESCE(f.payload->>'summary',''), COALESCE(f.payload->>'revisit_condition','')
FROM exploration_edges e JOIN exploration_nodes f ON f.id=e.dst_id AND f.exploration_id=e.exploration_id
WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel='yields' AND f.kind='fact' AND f.state='confirmed' AND f.payload->>'outcome'='blocked'`, s.expID, intentID)
	if err != nil {
		return err
	}
	for _, f := range facts {
		if !OnlyLease(f.need()) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
SET state='dismissed', content_version=content_version+1, payload=payload||jsonb_build_object('dismissed_because', $1::text)
WHERE id=$2 AND exploration_id=$3`, why, f.ID, s.expID); err != nil {
			return err
		}
	}
	return nil
}

// LeaseWaitOver is called when a check has ended for good. It waits for no host any more,
// and when it got those it was refused, its blocked facts about that are closed.
func (s *ExplorationStore) LeaseWaitOver(ctx context.Context, id int64, got bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=payload-'lease_hosts'
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state NOT IN ('open','running') AND payload ? 'lease_hosts'`, id, s.expID); err != nil {
		return err
	}
	if got {
		if err := s.closeLeaseFacts(ctx, tx, id, leaseGot); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PutBackFinishedForLease does the same as PutBackForLease for the checks that have
// finished with a blocked fact that needs only the reservation, and that no person has
// answered. hosts says which hosts a check was about; need is what its fact says.
func (s *ExplorationStore) PutBackFinishedForLease(ctx context.Context, hosts func(intent *Node, need string) []string) ([]int64, error) {
	type found struct {
		intent int64
		fact   Blocker
	}
	facts, err := queryListContext(ctx, s.db, func(rows *sql.Rows) (f found, err error) {
		err = rows.Scan(&f.intent, &f.fact.ID, &f.fact.Text, &f.fact.Needs)
		return f, err
	}, `SELECT i.id, f.id, COALESCE(f.payload->>'summary',''), COALESCE(f.payload->>'revisit_condition','')
FROM exploration_nodes f
JOIN exploration_edges e ON e.exploration_id=f.exploration_id AND e.rel='yields' AND e.dst_id=f.id
JOIN exploration_nodes i ON i.id=e.src_id AND i.exploration_id=e.exploration_id AND i.kind='intent' AND i.state IN ('done','exhausted')
WHERE f.exploration_id=$1 AND f.kind='fact' AND f.state='confirmed' AND f.payload->>'outcome'='blocked'
  AND NOT EXISTS (SELECT 1 FROM exploration_nodes h WHERE h.exploration_id=f.exploration_id AND h.kind='hint'
    AND (h.payload->>'blocker'=f.id::text OR h.payload->'also' @> to_jsonb(f.id) OR h.payload->>'blocker'=i.id::text AND h.payload->>'not_needed'='true'))
  AND NOT EXISTS (SELECT 1 FROM activity a WHERE a.exploration_id=f.exploration_id AND a.node_id=i.id AND a.worker='user' AND a.created_at>f.created_at)
ORDER BY i.id, f.id`, s.expID)
	if err != nil {
		return nil, err
	}
	var again []int64
	for _, f := range facts {
		if !OnlyLease(f.fact.need()) || len(again) > 0 && again[len(again)-1] == f.intent {
			continue
		}
		intent, err := s.GetNodeContext(ctx, f.intent)
		if err != nil {
			return again, err
		}
		if intent == nil {
			continue
		}
		try, err := s.putBackForLease(ctx, f.intent, hosts(intent, cmp.Or(f.fact.Needs, f.fact.Text)), `state IN ('done','exhausted')`)
		if err != nil {
			return again, err
		}
		if try > 0 {
			again = append(again, f.intent)
		}
	}
	return again, nil
}
