package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

const constraintStampTimeout = 5 * time.Second

// ConstraintPolicySnapshot captures the committed deny-constraint revision of an
// exploration at the moment a request starts. Valid is false if a deny-affecting
// constraint write was in flight or its visibility order could not be proven.
type ConstraintPolicySnapshot struct {
	ExplorationID int64
	Revision      uint64
	StartedAt     time.Time
	Valid         bool
}

type expConstraintState struct {
	rev       uint64
	inFlight  int
	uncertain bool
}

// constraintRevisionState tracks per-exploration committed deny-constraint
// visibility in memory so outbound requests can be ordered against committed
// constraint writes without trusting transaction-start timestamps or
// capture-time clocks. The zero value is ready for use.
type constraintRevisionState struct {
	mu    sync.Mutex
	byExp map[int64]*expConstraintState
}

func (c *constraintRevisionState) beginWrite(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byExp == nil {
		c.byExp = map[int64]*expConstraintState{}
	}
	st := c.byExp[expID]
	if st == nil {
		st = &expConstraintState{}
		c.byExp[expID] = st
	}
	st.inFlight++
}

func (c *constraintRevisionState) finishWrite(expID int64, committed bool, stampErr error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byExp == nil {
		c.byExp = map[int64]*expConstraintState{}
	}
	st := c.byExp[expID]
	if st == nil {
		st = &expConstraintState{}
		c.byExp[expID] = st
	}
	if st.inFlight > 0 {
		st.inFlight--
	}
	if committed {
		st.rev++
	}
	if stampErr != nil {
		st.uncertain = true
	}
}

func (c *constraintRevisionState) state(expID int64) (rev uint64, inFlight int, uncertain bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.byExp[expID]
	if st == nil {
		return 0, 0, false
	}
	return st.rev, st.inFlight, st.uncertain
}

// ConstraintStartSnapshot captures the committed deny-constraint policy state
// of this exploration when a request is about to start.
func (s *ExplorationStore) ConstraintStartSnapshot() ConstraintPolicySnapshot {
	if s == nil || s.db == nil {
		return ConstraintPolicySnapshot{}
	}
	rev, inFlight, uncertain := s.db.constraints.state(s.expID)
	if inFlight > 0 || uncertain {
		return ConstraintPolicySnapshot{ExplorationID: s.expID, Valid: false}
	}
	return ConstraintPolicySnapshot{
		ExplorationID: s.expID,
		Revision:      rev,
		StartedAt:     time.Now(),
		Valid:         true,
	}
}

// CheckDenyConstraintsForStart reports whether clean-room replay can prove that
// every current deny constraint of this exploration was already committed and
// visible before the original request started. Whenever ordering cannot be
// established, it fails closed so the clean-room LLM session handles the finding.
func (s *ExplorationStore) CheckDenyConstraintsForStart(ctx context.Context, start ConstraintPolicySnapshot, hasStart bool) error {
	if s == nil || s.db == nil {
		return errors.New("exploration store unavailable")
	}
	revBefore, inFlightBefore, uncertainBefore := s.db.constraints.state(s.expID)
	if inFlightBefore > 0 {
		return errors.New("a prohibition change is in progress")
	}
	var (
		pgNow      time.Time
		denyCount  int64
		maxUpdated sql.NullTime
	)
	if err := s.db.QueryRowContext(ctx, `
SELECT clock_timestamp(), COUNT(*), MAX(updated_at)
FROM task_constraints
WHERE exploration_id=$1 AND kind='deny'`, s.expID).Scan(&pgNow, &denyCount, &maxUpdated); err != nil {
		return err
	}
	afterQuery := time.Now()
	revAfter, inFlightAfter, uncertainAfter := s.db.constraints.state(s.expID)
	if inFlightAfter > 0 || revBefore != revAfter {
		return errors.New("a prohibition changed during verification")
	}
	if denyCount == 0 {
		return nil
	}
	if uncertainBefore || uncertainAfter {
		return errors.New("prohibition ordering could not be established")
	}
	if !hasStart || !start.Valid || start.ExplorationID != s.expID || start.StartedAt.IsZero() {
		return errors.New("prohibition policy at request start could not be established")
	}
	if revAfter != start.Revision {
		return errors.New("a prohibition changed after the request started")
	}
	elapsed := afterQuery.Sub(start.StartedAt)
	if !maxUpdated.Valid || elapsed < 0 || pgNow.Sub(maxUpdated.Time) <= elapsed {
		return errors.New("a prohibition is newer than the request start")
	}
	return nil
}

// Constraint is one operator-authored operation constraint for a task: kind=allow
// (permitted operations) or kind=deny (forbidden operations), free-text. Stored in
// task_constraints, keyed by exploration_id (cascades with the exploration).
type Constraint struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"` // allow | deny
	Text      string    `json:"text"`
	Origin    string    `json:"origin,omitempty"` // goals | human | system
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"-"` // of the last change of its kind or its text
}

// ListConstraints returns this exploration's constraints, allow before deny, oldest
// first within each group (stable render order for the prompt block + UI).
func (s *ExplorationStore) ListConstraints() ([]Constraint, error) {
	rows, err := s.db.Query(`
SELECT id, kind, text, COALESCE(origin,''), created_at, updated_at
FROM task_constraints WHERE exploration_id=$1
ORDER BY (kind='deny'), id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Constraint
	for rows.Next() {
		var c Constraint
		if err := rows.Scan(&c.ID, &c.Kind, &c.Text, &c.Origin, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddConstraint inserts one constraint (kind must be allow|deny) and returns its id.
func (s *ExplorationStore) AddConstraint(kind, text, origin string) (int64, error) {
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("kind must be allow or deny")
	}
	if origin == "" {
		origin = "system"
	}
	if kind == "deny" {
		s.db.constraints.beginWrite(s.expID)
	}
	var id int64
	err := s.db.QueryRow(`
INSERT INTO task_constraints(exploration_id, kind, text, origin, created_at, updated_at)
VALUES ($1, $2, $3, $4, clock_timestamp(), clock_timestamp()) RETURNING id`, s.expID, kind, text, origin).Scan(&id)
	if err != nil {
		if kind == "deny" {
			// Advance the revision on ambiguous DB error so earlier requests fail closed.
			s.db.constraints.finishWrite(s.expID, true, nil)
		}
		return 0, err
	}
	if kind == "deny" {
		// Stamp updated_at after the insert has committed and become visible.
		stampCtx, cancel := context.WithTimeout(context.Background(), constraintStampTimeout)
		_, stampErr := s.db.ExecContext(stampCtx, `
UPDATE task_constraints SET updated_at=GREATEST(updated_at, clock_timestamp())
WHERE id=$1 AND exploration_id=$2`, id, s.expID)
		cancel()
		s.db.constraints.finishWrite(s.expID, true, stampErr)
	}
	return id, nil
}

// UpdateConstraint rewrites a constraint's kind + text; scoped to this exploration.
// Returns an error if no such constraint exists.
func (s *ExplorationStore) UpdateConstraint(id int64, kind, text string) error {
	if kind != "allow" && kind != "deny" {
		return fmt.Errorf("kind must be allow or deny")
	}
	if kind == "deny" {
		s.db.constraints.beginWrite(s.expID)
	}
	res, err := s.db.Exec(`
UPDATE task_constraints SET kind=$1, text=$2, updated_at=clock_timestamp()
WHERE id=$3 AND exploration_id=$4`, kind, text, id, s.expID)
	if err != nil {
		if kind == "deny" {
			s.db.constraints.finishWrite(s.expID, true, nil)
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if kind == "deny" {
			s.db.constraints.finishWrite(s.expID, false, nil)
		}
		return fmt.Errorf("constraint does not exist")
	}
	if kind == "deny" {
		// Stamp updated_at after the update has committed and become visible so
		// requests started between write and commit cannot outdate the change.
		stampCtx, cancel := context.WithTimeout(context.Background(), constraintStampTimeout)
		_, stampErr := s.db.ExecContext(stampCtx, `
UPDATE task_constraints SET updated_at=GREATEST(updated_at, clock_timestamp())
WHERE id=$1 AND exploration_id=$2`, id, s.expID)
		cancel()
		s.db.constraints.finishWrite(s.expID, true, stampErr)
	}
	return nil
}

// DeleteConstraint removes a constraint; scoped to this exploration. Returns an
// error if no such constraint exists.
func (s *ExplorationStore) DeleteConstraint(id int64) error {
	res, err := s.db.Exec(`DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("constraint does not exist")
	}
	return nil
}
