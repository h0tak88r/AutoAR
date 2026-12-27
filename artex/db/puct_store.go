package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"time"
)

// What a finished intent gained is kept in its payload under puctKeyName: it needs no
// column, follows the intent into an archive, and goes with it.

const (
	puctKeyName     = "puct"
	puctOutcomes    = 1000 // finished intents read
	puctRunning     = 200  // running intents read
	defaultFrontier = 10   // cells BuildFrontierSummary shows by default

	puctReadTime = 5 * time.Second // for the outcomes that rank a summary of cells
)

// FindingImpactRemark starts a remark of the impact check in the counterevidence of a
// finding: its cited traffic does not show the claim.
const FindingImpactRemark = "Impact check: "

// IntentRecord is what a finished intent gained, and where.
type IntentRecord struct {
	PuctPath
	Reward float64 `json:"reward"`
	Reason string  `json:"reason"`
}

const (
	reasonProved     = "finding_proved"
	reasonFinding    = "finding"
	reasonCapability = "capability"
	reasonRoute      = "route_or_auth_gap"
	reasonNegative   = "clean_negative"
	reasonDeadEnd    = "dead_end"
	reasonNothing    = "no_result"
)

// IntentEvidence is what the graph holds from an intent.
type IntentEvidence struct {
	ProvedFinding  bool // a standing finding that is verified, or whose proof is bound and not doubted
	Finding        bool // any other standing finding
	Capability     bool // a verified capability that is held and that the intent found
	AuthGapOrRoute bool // a new endpoint or service, or an access control flaw in the coverage ledger
	VerifiedFact   bool // any other verified fact
	Negative       bool // a confirmed negative fact
}

// IntentReward returns the reward of an intent that ends in state, and the reason for it:
// the best thing it left counts. The reason is empty when the end says nothing about the
// work: a run that broke on an error (state blocked) before it recorded anything.
func IntentReward(state string, ev IntentEvidence) (float64, string) {
	switch {
	case ev.ProvedFinding:
		return 1, reasonProved
	case ev.Capability:
		return 0.5, reasonCapability
	case ev.Finding:
		return 0.5, reasonFinding
	case ev.AuthGapOrRoute, ev.VerifiedFact:
		return 0.25, reasonRoute
	case state == "blocked" && !ev.Negative:
		return 0, ""
	case state == "exhausted", state == "blocked":
		return puctMinReward, reasonDeadEnd
	case ev.Negative:
		return -0.15, reasonNegative
	}
	return 0, reasonNothing
}

// standingFinding is the condition on a node n and its row f of findings for a finding
// that was not dismissed, neither by a person nor by its verification.
const standingFinding = `n.kind='finding' AND ` + intentGain + ` AND COALESCE(f.verification_status,'')<>'` + VerificationFalsePositive + `'`

// RecordIntentOutcome stores what the running intent gained, just before its claim is
// settled to state, and returns the record. It writes only while token is the current
// claim of the intent; without a claim, or when the end says nothing, the record is empty.
// A finding reported without its intent is not seen here: nothing links the two.
func (s *ExplorationStore) RecordIntentOutcome(ctx context.Context, intentID int64, token, state string, path PuctPath) (IntentRecord, error) {
	var ev IntentEvidence
	// SetTaskAssetSource moves source_node_id to the last intent that names an asset, but
	// keeps created_at: an older link is not a discovery of this intent. In the same way an
	// older capability only got one more proof; that counts as a verified fact.
	err := s.db.QueryRowContext(ctx, `WITH me AS (
  SELECT i.id, i.created_at, t.id AS task_id FROM exploration_nodes i LEFT JOIN tasks t ON t.exploration_id=i.exploration_id
  WHERE i.exploration_id=$1 AND i.id=$2 AND i.kind='intent'
), own AS (
  SELECT n.kind, n.payload, n.created_at, (`+intentGain+`) AS gain, (`+standingFinding+`) AS standing,
    n.state='confirmed' AND n.payload->>'outcome'='negative' AS negative,
    f.verification_status='`+VerificationVerified+`' OR (f.counterevidence NOT LIKE '%`+FindingImpactRemark+`%' AND EXISTS (
      SELECT 1 FROM finding_traffic_bindings b WHERE b.finding_id=f.id AND b.role IN ('proof','verification'))) AS proved
  FROM exploration_edges e
  JOIN exploration_nodes n ON n.id=e.dst_id AND n.exploration_id=e.exploration_id
  LEFT JOIN findings f ON n.kind='finding' AND f.node_id=n.id AND f.task_id=(SELECT task_id FROM me)
  WHERE e.exploration_id=$1 AND e.src_id=$2 AND e.rel='yields'
)
SELECT
  EXISTS (SELECT 1 FROM own WHERE standing AND proved),
  EXISTS (SELECT 1 FROM own WHERE standing),
  EXISTS (SELECT 1 FROM own WHERE kind='fact' AND gain AND payload->>'subtype'='`+FactSubtypeCapability+`'
    AND payload->>'verified'='true' AND COALESCE(payload->>'status','') IN ('','held') AND created_at>=me.created_at),
  EXISTS (SELECT 1 FROM task_asset_links l JOIN assets a ON a.id=l.asset_id
    WHERE l.source_node_id=me.id AND l.task_id=me.task_id AND l.source='agent' AND l.created_at>=me.created_at
      AND a.type IN ('endpoint','service'))
  OR EXISTS (SELECT 1 FROM coverage_ledger_history h
    WHERE h.task_id=me.task_id AND h.intent_id=me.id AND h.outcome='`+OutcomeReported+`'
      AND h.risk_area IN ('authn_authz','authn_bypass','idor_bola','privilege_escalation')),
  EXISTS (SELECT 1 FROM own WHERE kind='fact' AND gain),
  EXISTS (SELECT 1 FROM own WHERE kind='fact' AND negative)
FROM me`, s.expID, intentID).Scan(&ev.ProvedFinding, &ev.Finding, &ev.Capability, &ev.AuthGapOrRoute, &ev.VerifiedFact, &ev.Negative)
	if errors.Is(err, sql.ErrNoRows) {
		return IntentRecord{}, nil
	}
	if err != nil {
		return IntentRecord{}, err
	}
	rec := IntentRecord{PuctPath: path}
	if rec.Reward, rec.Reason = IntentReward(state, ev); rec.Reason == "" {
		return IntentRecord{}, nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return IntentRecord{}, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE exploration_nodes SET payload=jsonb_set(payload,'{`+puctKeyName+`}',$4::jsonb)
WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND unclaim_token=$3`, intentID, s.expID, token, string(raw))
	if err != nil {
		return IntentRecord{}, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return IntentRecord{}, err
	}
	return rec, nil
}

// PuctOutcomes returns the recorded outcomes of the finished intents, newest first, and how
// many there are: of a long task it reads the newest ones only. What happened to their
// findings since then counts: one that was verified is worth the full
// reward, and one that was dismissed is worth nothing. The findings are read once: without
// MATERIALIZED, PostgreSQL reads them for each intent of a task its statistics do not know yet.
func (s *ExplorationStore) PuctOutcomes(ctx context.Context) (outcomes []PuctOutcome, total int, err error) {
	outcomes, err = queryListContext(ctx, s.db, func(rows *sql.Rows) (PuctOutcome, error) {
		var raw []byte
		var standing, verified bool
		if err := rows.Scan(&raw, &standing, &verified, &total); err != nil {
			return PuctOutcome{}, err
		}
		var rec IntentRecord
		_ = json.Unmarshal(raw, &rec) // an imported record can be malformed: it counts as a run without a place
		switch {
		case verified:
			rec.Reward = 1
		case !standing && (rec.Reason == reasonProved || rec.Reason == reasonFinding):
			rec.Reward = 0
		}
		return PuctOutcome{rec.PuctPath, rec.Reward}, nil
	}, `WITH found AS MATERIALIZED (
  SELECT e.src_id, COALESCE(bool_or(f.verification_status='`+VerificationVerified+`'),false) AS verified
  FROM exploration_nodes n
  JOIN exploration_edges e ON e.dst_id=n.id AND e.exploration_id=n.exploration_id AND e.rel='yields'
  LEFT JOIN findings f ON f.node_id=n.id AND f.task_id=(SELECT id FROM tasks WHERE exploration_id=$1)
  WHERE n.exploration_id=$1 AND `+standingFinding+`
  GROUP BY e.src_id
)
SELECT i.payload->'`+puctKeyName+`', found.src_id IS NOT NULL, COALESCE(found.verified,false), i.total
FROM (
  SELECT id, payload, completed_at, count(*) OVER () AS total FROM exploration_nodes
  WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','exhausted','blocked') AND payload ? '`+puctKeyName+`'
  ORDER BY completed_at DESC NULLS LAST, id DESC LIMIT $2
) i LEFT JOIN found ON found.src_id=i.id
ORDER BY i.completed_at DESC NULLS LAST, i.id DESC`, s.expID, puctOutcomes)
	return outcomes, total, err
}

// RunningIntents returns the intents that workers hold now.
func (s *ExplorationStore) RunningIntents(ctx context.Context) ([]*Node, error) {
	return queryListContext(ctx, s.db, func(rows *sql.Rows) (*Node, error) { return scanNode(rows) },
		`SELECT `+nodeCols+` FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state='running' ORDER BY id LIMIT $2`, s.expID, puctRunning)
}

// ClaimRankedIntent is ClaimNextReadyIntent for the intents ids in their order: it claims
// the first one that is still open, ready and not held by another transaction.
func (s *ExplorationStore) ClaimRankedIntent(owner string, ids []int64) (*Node, string, error) {
	token, err := newUnclaimToken()
	if err != nil {
		return nil, "", err
	}
	n, err := scanNode(s.db.QueryRow(`UPDATE exploration_nodes SET state='running', owner=$2, unclaim_token=$3, last_heartbeat_at=now()
WHERE id=(SELECT id`+readyIntentsSQL+` AND id=ANY($4::bigint[])
 ORDER BY array_position($4::bigint[],id) LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED)
RETURNING `+nodeCols, s.expID, owner, token, ids))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return n, token, nil
}

// withoutIntentRecord removes the record from the payload of an intent that is read as a
// node. The record is bookkeeping: every prompt, tool result and view that shows an intent
// shows the payload of its node.
func withoutIntentRecord(payload []byte) json.RawMessage {
	if !bytes.Contains(payload, []byte(`"`+puctKeyName+`"`)) {
		return payload
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload, &fields) != nil {
		return payload
	}
	delete(fields, puctKeyName)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false) // the text is shown as it was written
	if enc.Encode(fields) != nil {
		return payload
	}
	return bytes.TrimSpace(out.Bytes())
}

// SetPuctSignals registers the source of the signals that rank the coverage cells of a
// task. Passing nil clears it.
func (d *DB) SetPuctSignals(fn func(taskID int64) []PuctSignal) {
	if fn == nil {
		d.puctSignals.Store(nil)
		return
	}
	d.puctSignals.Store(&fn)
}

// rankFrontier sets the rank of the open cells that a summary of topN cells shows first.
// A caller that takes the whole frontier has nothing to choose and keeps the plain order.
func (s *AssetStore) rankFrontier(taskID int64, cells []FrontierCell, topN int) {
	if !PuctSchedulerEnabled() || len(cells) < 2 || topN >= MaxFrontierCellsPerTask {
		return
	}
	var signals []PuctSignal
	if fn := s.db.puctSignals.Load(); fn != nil {
		signals = (*fn)(taskID)
	}
	var expID int64
	err := s.db.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	var outcomes []PuctOutcome
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), puctReadTime)
		defer cancel()
		outcomes, _, err = s.db.Exploration(expID).PuctOutcomes(ctx)
	}
	if err != nil {
		slog.Warn("[puct] coverage cells keep their plain order", "task", taskID, "err", err)
		return
	}
	rankFrontierCells(cells, PuctState{Outcomes: outcomes, Signals: signals}, topN)
}

// rankFrontierCells ranks the open cells within the groups that BuildFrontierSummary keeps
// apart whatever is known about them: cells for a device, late cells, running cells. Between
// equals their risk area decides, then the order of cells, as in the plain order.
func rankFrontierCells(cells []FrontierCell, state PuctState, topN int) {
	if topN <= 0 {
		topN = defaultFrontier
	}
	type group struct {
		device, late bool
		state        string
	}
	groups := map[group][]int{}
	for i, c := range cells {
		if c.State == FrontierStateUntested || c.State == FrontierStateRunning {
			g := group{c.RequiresDevice, c.Late, c.State}
			groups[g] = append(groups[g], i)
		}
	}
	for _, open := range groups {
		items := make([]PuctItem, len(open))
		for k, i := range open {
			c := cells[i]
			it := PuctItem{Priority: 9 - 2*frontierRiskPriority(c.RiskArea), Visits: c.StagnationCount}
			it.Path.Host, it.Path.Route = PuctSurface(c.Surface)
			it.Path.Leaf = PuctLeaf(c.RiskArea, c.Vector, c.Actor)
			items[k] = it
		}
		for rank, k := range PuctOrder(items, state, topN) {
			cells[open[k]].Rank = rank + 1
		}
	}
}
