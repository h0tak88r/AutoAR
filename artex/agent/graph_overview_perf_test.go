package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// overviewQuerySnapshot is a lock-free copy of SQL query counts executed
// against the fake ExplorationStore during graph_overview / compaction runs.
type overviewQuerySnapshot struct {
	Total            int
	Edges            int
	EdgeLimits       []int64
	Nodes            int
	CoveredMembers   int
	ActiveDigests    int
	DigestMembers    int
	Frontier         int
	ListByKind       int
	ListByKindPage   int
	NodesPage        int // each NodesPage call runs COUNT(*) + SELECT
	FactsBySubtype   int
	CountIntents     int // CountFinishedIntents + CountOpenIntents
	CountReady       int
	RejectedFindings int
	Stats            int
	Other            int
}

type overviewQueryCounts struct {
	mu sync.Mutex
	overviewQuerySnapshot
}

func (q *overviewQueryCounts) reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.overviewQuerySnapshot = overviewQuerySnapshot{}
}

func (q *overviewQueryCounts) snapshot() overviewQuerySnapshot {
	q.mu.Lock()
	defer q.mu.Unlock()
	snap := q.overviewQuerySnapshot
	snap.EdgeLimits = slices.Clone(q.EdgeLimits)
	return snap
}

type fakeExplorationData struct {
	id          int64
	description string
	goal        string
	roundNo     int64
	nodes       []*db.Node // ordered by ID ASC
	edges       []db.Edge
	coldStamps  map[int64]*int64
	sources     []db.TaskSource
}

type overviewPerfDB struct {
	exps   map[int64]*fakeExplorationData
	counts overviewQueryCounts

	// Optional fault injection for error-degradation tests.
	failNodes          bool
	failEdges          bool
	failCoveredMembers bool
}

func newOverviewPerfDB(exps ...*fakeExplorationData) (*overviewPerfDB, *db.DB) {
	m := make(map[int64]*fakeExplorationData, len(exps))
	for _, e := range exps {
		m[e.id] = e
	}
	state := &overviewPerfDB{exps: m}
	raw := sql.OpenDB(overviewPerfConnector{state: state})
	raw.SetMaxOpenConns(4)
	return state, &db.DB{DB: raw}
}

type overviewPerfConnector struct{ state *overviewPerfDB }

func (c overviewPerfConnector) Connect(context.Context) (driver.Conn, error) {
	return &overviewPerfConn{state: c.state}, nil
}
func (c overviewPerfConnector) Driver() driver.Driver { return overviewPerfDriver{} }

type overviewPerfDriver struct{}

func (overviewPerfDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use overviewPerfConnector")
}

type overviewPerfConn struct{ state *overviewPerfDB }

func (c *overviewPerfConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *overviewPerfConn) Close() error              { return nil }
func (c *overviewPerfConn) Begin() (driver.Tx, error) { return overviewPerfTx{}, nil }
func (c *overviewPerfConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return overviewPerfTx{}, nil
}

type overviewPerfTx struct{}

func (overviewPerfTx) Commit() error   { return nil }
func (overviewPerfTx) Rollback() error { return nil }

type overviewPerfRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *overviewPerfRows) Columns() []string { return r.cols }
func (r *overviewPerfRows) Close() error      { return nil }
func (r *overviewPerfRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func perfNodeRow(n *db.Node) []driver.Value {
	ts := n.CreatedAt
	if ts.IsZero() {
		ts = time.Unix(1700000000, 0).UTC()
	}
	return []driver.Value{
		n.ID, n.Kind, []byte(n.Payload), int64(n.Priority), n.State,
		n.Origin, n.Owner, n.BlockedReason, n.DeleteReason, ts,
	}
}

func (c *overviewPerfConn) expFor(args []driver.NamedValue) *fakeExplorationData {
	if len(args) == 0 {
		return nil
	}
	id, _ := args[0].Value.(int64)
	return c.state.exps[id]
}

func (c *overviewPerfConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.Join(strings.Fields(query), " ")
	c.state.counts.mu.Lock()
	c.state.counts.Total++
	c.state.counts.Other++
	c.state.counts.mu.Unlock()
	if strings.HasPrefix(q, "UPDATE exploration_nodes SET cold_since_round=") {
		if strings.Contains(q, "cold_since_round=NULL") {
			nid := args[0].Value.(int64)
			expID := args[1].Value.(int64)
			if exp := c.state.exps[expID]; exp != nil {
				if exp.coldStamps == nil {
					exp.coldStamps = map[int64]*int64{}
				}
				exp.coldStamps[nid] = nil
			}
		} else {
			round := args[0].Value.(int64)
			nid := args[1].Value.(int64)
			expID := args[2].Value.(int64)
			if exp := c.state.exps[expID]; exp != nil {
				if exp.coldStamps == nil {
					exp.coldStamps = map[int64]*int64{}
				}
				r := round
				exp.coldStamps[nid] = &r
			}
		}
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(0), nil
}

func (c *overviewPerfConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")
	exp := c.expFor(args)

	c.state.counts.mu.Lock()
	c.state.counts.Total++
	c.state.counts.mu.Unlock()

	nodeColNames := make([]string, 10)

	switch {
	// Root()
	case strings.HasPrefix(q, "SELECT description, goal FROM explorations WHERE id=$1"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		if exp == nil {
			return &overviewPerfRows{cols: []string{"description", "goal"}}, nil
		}
		return &overviewPerfRows{
			cols: []string{"description", "goal"},
			rows: [][]driver.Value{{exp.description, exp.goal}},
		}, nil

	// BumpRound()
	case strings.HasPrefix(q, "UPDATE explorations SET round_no = round_no + 1"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		exp.roundNo++
		return &overviewPerfRows{cols: []string{"round_no"}, rows: [][]driver.Value{{exp.roundNo}}}, nil

	// ColdStamps()
	case strings.Contains(q, "SELECT id, cold_since_round FROM exploration_nodes"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		var rows [][]driver.Value
		for _, n := range exp.nodes {
			if n.Kind != db.KindIntent && n.Kind != db.KindFact {
				continue
			}
			var v any
			if exp.coldStamps != nil && exp.coldStamps[n.ID] != nil {
				v = *exp.coldStamps[n.ID]
			}
			rows = append(rows, []driver.Value{n.ID, v})
		}
		return &overviewPerfRows{cols: []string{"id", "cold_since_round"}, rows: rows}, nil

	// PlanningGoalsContext
	case strings.Contains(q, "AND kind='goal' ORDER BY (state='open') DESC,id DESC LIMIT $2"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		limit := int(args[1].Value.(int64))
		var goals []*db.Node
		for _, n := range exp.nodes {
			if n.Kind == db.KindGoal {
				goals = append(goals, n)
			}
		}
		sort.Slice(goals, func(i, j int) bool {
			oi, oj := goals[i].State == "open", goals[j].State == "open"
			if oi != oj {
				return oi
			}
			return goals[i].ID > goals[j].ID
		})
		if len(goals) > limit {
			goals = goals[:limit]
		}
		rows := make([][]driver.Value, 0, len(goals))
		for _, n := range goals {
			rows = append(rows, perfNodeRow(n))
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// PlanningGoalCounts
	case strings.HasPrefix(q, "SELECT count(*),count(*) FILTER(WHERE state='open') FROM exploration_nodes"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		var total, open int64
		for _, n := range exp.nodes {
			if n.Kind == db.KindGoal {
				total++
				if n.State == "open" {
					open++
				}
			}
		}
		return &overviewPerfRows{cols: []string{"total", "open"}, rows: [][]driver.Value{{total, open}}}, nil

	// PlanningContinuations COUNT / SELECT
	case strings.Contains(q, "payload->>'checkpoint'") && strings.Contains(q, "payload->>'revisit_condition'"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		if strings.HasPrefix(q, "SELECT count(*)") {
			return &overviewPerfRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(0)}}}, nil
		}
		return &overviewPerfRows{cols: nodeColNames}, nil

	// CountReadyIntents
	case strings.HasPrefix(q, "SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open' AND"):
		c.state.counts.mu.Lock()
		c.state.counts.CountReady++
		c.state.counts.mu.Unlock()
		var n int64
		for _, node := range exp.nodes {
			if node.Kind == db.KindIntent && node.State == "open" {
				n++
			}
		}
		return &overviewPerfRows{cols: []string{"count"}, rows: [][]driver.Value{{n}}}, nil

	// CoveredMembers
	case strings.Contains(q, "FROM exploration_edges e JOIN exploration_nodes d"):
		c.state.counts.mu.Lock()
		c.state.counts.CoveredMembers++
		c.state.counts.mu.Unlock()
		if c.state.failCoveredMembers {
			return nil, errors.New("injected covered_members failure")
		}
		activeDigest := map[int64]bool{}
		for _, n := range exp.nodes {
			if n.Kind == db.KindDigest && n.State == db.StateDigestActive {
				activeDigest[n.ID] = true
			}
		}
		type pair struct{ member, digest int64 }
		var pairs []pair
		for _, e := range exp.edges {
			if e.Rel == db.RelCovers && activeDigest[e.From] {
				pairs = append(pairs, pair{member: e.To, digest: e.From})
			}
		}
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].digest < pairs[j].digest })
		rows := make([][]driver.Value, 0, len(pairs))
		for _, p := range pairs {
			rows = append(rows, []driver.Value{p.member, p.digest})
		}
		return &overviewPerfRows{cols: []string{"dst_id", "src_id"}, rows: rows}, nil

	// DigestMembers
	case strings.HasPrefix(q, "SELECT dst_id FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3"):
		c.state.counts.mu.Lock()
		c.state.counts.DigestMembers++
		c.state.counts.mu.Unlock()
		digestID := args[1].Value.(int64)
		rel := args[2].Value.(string)
		var rows [][]driver.Value
		for _, e := range exp.edges {
			if e.From == digestID && e.Rel == rel {
				rows = append(rows, []driver.Value{e.To})
			}
		}
		return &overviewPerfRows{cols: []string{"dst_id"}, rows: rows}, nil

	// Edges(limit)
	case strings.HasPrefix(q, "SELECT src_id, rel, dst_id FROM exploration_edges WHERE exploration_id=$1 LIMIT $2"):
		limit := args[1].Value.(int64)
		c.state.counts.mu.Lock()
		c.state.counts.Edges++
		c.state.counts.EdgeLimits = append(c.state.counts.EdgeLimits, limit)
		c.state.counts.mu.Unlock()
		if c.state.failEdges {
			return nil, errors.New("injected edges failure")
		}
		n := len(exp.edges)
		if int64(n) > limit {
			n = int(limit)
		}
		rows := make([][]driver.Value, n)
		for i := range n {
			e := exp.edges[i]
			rows[i] = []driver.Value{e.From, e.Rel, e.To}
		}
		return &overviewPerfRows{cols: []string{"src_id", "rel", "dst_id"}, rows: rows}, nil

	// ActiveDigests
	case strings.Contains(q, "WHERE exploration_id=$1 AND kind=$2 AND state=$3 ORDER BY id"):
		c.state.counts.mu.Lock()
		c.state.counts.ActiveDigests++
		c.state.counts.mu.Unlock()
		kind := args[1].Value.(string)
		state := args[2].Value.(string)
		var rows [][]driver.Value
		for _, n := range exp.nodes {
			if n.Kind == kind && n.State == state {
				rows = append(rows, perfNodeRow(n))
			}
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// Nodes(limit)
	case strings.Contains(q, "FROM exploration_nodes WHERE exploration_id=$1 ORDER BY id LIMIT $2"),
		strings.Contains(q, "FROM exploration_nodes WHERE exploration_id=$1 AND id>$2 ORDER BY id LIMIT $3"):
		c.state.counts.mu.Lock()
		c.state.counts.Nodes++
		c.state.counts.mu.Unlock()
		if c.state.failNodes {
			return nil, errors.New("injected nodes failure")
		}
		nodes := exp.nodes
		if len(args) == 3 {
			after := args[1].Value.(int64)
			nodes = nodes[sort.Search(len(nodes), func(i int) bool { return nodes[i].ID > after }):]
		}
		limit := int(args[len(args)-1].Value.(int64))
		n := min(len(nodes), limit)
		rows := make([][]driver.Value, n)
		for i := range n {
			rows[i] = perfNodeRow(nodes[i])
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// Frontier(limit)
	case strings.Contains(q, "AND kind='intent' AND state='open' ORDER BY priority DESC, id ASC LIMIT $2"):
		c.state.counts.mu.Lock()
		c.state.counts.Frontier++
		c.state.counts.mu.Unlock()
		limit := int(args[1].Value.(int64))
		var open []*db.Node
		for _, n := range exp.nodes {
			if n.Kind == db.KindIntent && n.State == "open" {
				open = append(open, n)
			}
		}
		sort.Slice(open, func(i, j int) bool {
			if open[i].Priority != open[j].Priority {
				return open[i].Priority > open[j].Priority
			}
			return open[i].ID < open[j].ID
		})
		if len(open) > limit {
			open = open[:limit]
		}
		rows := make([][]driver.Value, len(open))
		for i, n := range open {
			rows[i] = perfNodeRow(n)
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// ListByKind(kind, limit)
	case strings.Contains(q, "WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3"):
		c.state.counts.mu.Lock()
		c.state.counts.ListByKind++
		c.state.counts.mu.Unlock()
		kind := args[1].Value.(string)
		limit := int(args[2].Value.(int64))
		var rows [][]driver.Value
		for i := len(exp.nodes) - 1; i >= 0 && len(rows) < limit; i-- {
			if exp.nodes[i].Kind == kind {
				rows = append(rows, perfNodeRow(exp.nodes[i]))
			}
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// ListByKindPage(kind, before, limit)
	case strings.Contains(q, "WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3) ORDER BY id DESC LIMIT $4"):
		c.state.counts.mu.Lock()
		c.state.counts.ListByKindPage++
		c.state.counts.mu.Unlock()
		kind := args[1].Value.(string)
		before := args[2].Value.(int64)
		limit := int(args[3].Value.(int64))
		var rows [][]driver.Value
		for i := len(exp.nodes) - 1; i >= 0 && len(rows) < limit; i-- {
			n := exp.nodes[i]
			if n.Kind == kind && (before <= 0 || n.ID < before) {
				rows = append(rows, perfNodeRow(n))
			}
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// FactsBySubtype(subtype)
	case strings.Contains(q, "WHERE exploration_id=$1 AND kind='fact' AND payload->>'subtype'=$2 ORDER BY id DESC"):
		c.state.counts.mu.Lock()
		c.state.counts.FactsBySubtype++
		c.state.counts.mu.Unlock()
		subtype := args[1].Value.(string)
		var rows [][]driver.Value
		for i := len(exp.nodes) - 1; i >= 0; i-- {
			n := exp.nodes[i]
			if n.Kind != db.KindFact {
				continue
			}
			var p struct {
				Subtype string `json:"subtype"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.Subtype == subtype {
				rows = append(rows, perfNodeRow(n))
			}
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// CountFinishedIntents
	case strings.Contains(q, "SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN ('done','blocked','exhausted')"):
		c.state.counts.mu.Lock()
		c.state.counts.CountIntents++
		c.state.counts.mu.Unlock()
		var n int64
		for _, node := range exp.nodes {
			if node.Kind == db.KindIntent && (node.State == "done" || node.State == "blocked" || node.State == "exhausted") {
				n++
			}
		}
		return &overviewPerfRows{cols: []string{"count"}, rows: [][]driver.Value{{n}}}, nil

	// CountOpenIntents
	case strings.Contains(q, "SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'"):
		c.state.counts.mu.Lock()
		c.state.counts.CountIntents++
		c.state.counts.mu.Unlock()
		var n int64
		for _, node := range exp.nodes {
			if node.Kind == db.KindIntent && node.State == "open" {
				n++
			}
		}
		return &overviewPerfRows{cols: []string{"count"}, rows: [][]driver.Value{{n}}}, nil

	// NodesPage COUNT(*) or SELECT (kind IN (...) AND state IN (...))
	case strings.Contains(q, "kind IN (") && strings.Contains(q, "state IN ("):
		c.state.counts.mu.Lock()
		c.state.counts.NodesPage++
		c.state.counts.mu.Unlock()
		kindSet := map[string]bool{}
		stateSet := map[string]bool{}
		isCount := strings.HasPrefix(q, "SELECT COUNT(*)")
		limit := 200
		offset := 0
		endIdx := len(args)
		if !isCount {
			limit = int(args[len(args)-2].Value.(int64))
			offset = int(args[len(args)-1].Value.(int64))
			endIdx -= 2
		}
		kindClause := q[strings.Index(q, "kind IN ("):]
		kindClause = kindClause[:strings.Index(kindClause, ")")+1]
		nKinds := strings.Count(kindClause, "$")
		for i := 1; i <= nKinds && i < endIdx; i++ {
			kindSet[args[i].Value.(string)] = true
		}
		for i := 1 + nKinds; i < endIdx; i++ {
			stateSet[args[i].Value.(string)] = true
		}
		var matched []*db.Node
		for i := len(exp.nodes) - 1; i >= 0; i-- {
			n := exp.nodes[i]
			if kindSet[n.Kind] && stateSet[n.State] {
				matched = append(matched, n)
			}
		}
		if isCount {
			return &overviewPerfRows{cols: []string{"count"}, rows: [][]driver.Value{{int64(len(matched))}}}, nil
		}
		if offset > len(matched) {
			matched = nil
		} else {
			matched = matched[offset:]
		}
		if len(matched) > limit {
			matched = matched[:limit]
		}
		rows := make([][]driver.Value, len(matched))
		for i, n := range matched {
			rows[i] = perfNodeRow(n)
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// RejectedFindings
	case strings.Contains(q, "WITH scope AS") && strings.Contains(q, "n.payload->>'status'=$3"):
		c.state.counts.mu.Lock()
		c.state.counts.RejectedFindings++
		c.state.counts.mu.Unlock()
		kind := args[1].Value.(string)
		status := args[2].Value.(string)
		var rows [][]driver.Value
		checkExp := func(e *fakeExplorationData) {
			if e == nil {
				return
			}
			for _, n := range e.nodes {
				if n.Kind != kind {
					continue
				}
				var p struct {
					Status string `json:"status"`
				}
				if json.Unmarshal(n.Payload, &p) == nil && p.Status == status {
					rows = append(rows, []driver.Value{n.ID})
				}
			}
		}
		checkExp(exp)
		for _, src := range exp.sources {
			checkExp(c.state.exps[src.ExplorationID])
		}
		return &overviewPerfRows{cols: []string{"id"}, rows: rows}, nil

	// RecordedFactsBefore
	case strings.Contains(q, "payload->>'provenance' IN ('recorded_activity','operator_input')"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		before := args[1].Value.(int64)
		limit := int(args[3].Value.(int64))
		var rows [][]driver.Value
		for i := len(exp.nodes) - 1; i >= 0 && len(rows) < limit; i-- {
			n := exp.nodes[i]
			if n.Kind != db.KindFact || n.ID >= before {
				continue
			}
			var p map[string]any
			if json.Unmarshal(n.Payload, &p) != nil {
				continue
			}
			prov, _ := p["provenance"].(string)
			if prov != factProvenanceRecorded && prov != factProvenanceOperator {
				continue
			}
			sub, _ := p["subtype"].(string)
			if sub != "" && sub != db.FactSubtypeProjectInvariant {
				continue
			}
			rows = append(rows, perfNodeRow(n))
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// FactsBySummaryBefore: the graphs here have no exports of a directory or a cloud
	case strings.Contains(q, "payload->>'summary' ~ $3"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		return &overviewPerfRows{cols: nodeColNames}, nil

	// NodesByIDs
	case strings.Contains(q, "WHERE exploration_id=$1 AND id IN ("):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		want := map[int64]bool{}
		for i := 1; i < len(args); i++ {
			want[args[i].Value.(int64)] = true
		}
		var rows [][]driver.Value
		for _, n := range exp.nodes {
			if want[n.ID] {
				rows = append(rows, perfNodeRow(n))
			}
		}
		return &overviewPerfRows{cols: nodeColNames, rows: rows}, nil

	// DirectSourceStores
	case strings.Contains(q, "FROM tasks owner JOIN task_relations relation"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		var rows [][]driver.Value
		for _, s := range exp.sources {
			rows = append(rows, []driver.Value{s.TaskID, s.ExplorationID, s.Description, s.Goal, s.Status})
		}
		return &overviewPerfRows{cols: []string{"id", "exploration_id", "description", "goal", "status"}, rows: rows}, nil

	// Stats()
	case strings.HasPrefix(q, "SELECT kind, count(*) FROM exploration_nodes WHERE exploration_id=$1 GROUP BY kind"):
		c.state.counts.mu.Lock()
		c.state.counts.Stats++
		c.state.counts.mu.Unlock()
		counts := map[string]int64{}
		for _, n := range exp.nodes {
			counts[n.Kind]++
		}
		var rows [][]driver.Value
		for k, v := range counts {
			rows = append(rows, []driver.Value{k, v})
		}
		return &overviewPerfRows{cols: []string{"kind", "count"}, rows: rows}, nil

	// LatestWorkerOutput / ActivityPageForTerminalIntent
	case strings.Contains(q, "FROM activity"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		if strings.Contains(q, "FROM activity a") {
			return &overviewPerfRows{cols: make([]string, 13)}, nil
		}
		return &overviewPerfRows{cols: make([]string, 15)}, nil

	// HasRunnableOrRunningIntentContext
	case strings.HasPrefix(q, "SELECT EXISTS(SELECT 1 FROM exploration_nodes"):
		c.state.counts.mu.Lock()
		c.state.counts.Other++
		c.state.counts.mu.Unlock()
		exists := false
		for _, n := range exp.nodes {
			if n.Kind == db.KindIntent && (n.State == "open" || n.State == "running") {
				exists = true
				break
			}
		}
		return &overviewPerfRows{cols: []string{"exists"}, rows: [][]driver.Value{{exists}}}, nil

	default:
		return nil, fmt.Errorf("unexpected SQL query in overviewPerfDB: %s", q)
	}
}

func perfMustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// buildRealisticExploration constructs a deterministic exploration graph with
// goals, hints, intents (open/running/paused/done/blocked/exhausted), findings
// (confirmed + false_positive + duplicate), facts (ordinary verified/unverified/
// inferred, capability held/rejected-held/required/closed, gate_constant,
// open/closed hypotheses, dreamer relation), active digests (with >15 overflow
// when numDigests > 15), and §6 hot-on-render revival of a covered cold fact.
func buildRealisticExploration(expID int64, numIntents, numFacts, numFindings, numDigests int) (*fakeExplorationData, int64) {
	exp := &fakeExplorationData{
		id:          expID,
		description: fmt.Sprintf("Assess target environment #%d", expID),
		goal:        "Identify exploitable auth bypass and privilege escalation chains",
		roundNo:     50,
		coldStamps:  map[int64]*int64{},
	}
	var nextID int64 = expID * 100000
	addNode := func(kind string, payload any, priority int, state, origin string) int64 {
		nextID++
		n := &db.Node{
			ID:       nextID,
			Kind:     kind,
			Payload:  perfMustJSON(payload),
			Priority: priority,
			State:    state,
			Origin:   origin,
		}
		exp.nodes = append(exp.nodes, n)
		return n.ID
	}
	link := func(from int64, rel string, to int64) {
		exp.edges = append(exp.edges, db.Edge{From: from, Rel: rel, To: to})
	}

	originID := addNode(db.KindFact, map[string]any{"summary": "Scope root https://app.example.test"}, 0, "origin", "system")

	g1 := addNode(db.KindGoal, map[string]any{"text": "Verify admin API authorization boundaries"}, 0, "open", "planner")
	g2 := addNode(db.KindGoal, map[string]any{"text": "Confirm TLS and security headers"}, 0, "met", "planner")
	link(originID, db.RelSpawns, g1)
	link(originID, db.RelSpawns, g2)

	addNode(db.KindHint, map[string]any{"text": "Focus on /api/v2 tenant isolation"}, 0, "open", operatorHintOrigin)
	addNode(db.KindHint, map[string]any{"text": "Staging host mirrors prod auth middleware"}, 0, "open", "orchestrator")
	addNode(db.KindHint, map[string]any{"text": "Target rate-limits /login after 5 attempts"}, 0, "open", "worker-1")

	intentIDs := make([]int64, 0, numIntents)
	coldCandidateIntents := make([]int64, 0, numIntents)
	for i := range numIntents {
		state := "done"
		prio := 50 + (i % 40)
		switch {
		case i >= numIntents-8:
			state = "open"
		case i >= numIntents-11:
			state = "running"
		case i >= numIntents-13:
			state = "paused"
		case i%17 == 0:
			state = "blocked"
		case i%19 == 0:
			state = "exhausted"
		}
		id := addNode(db.KindIntent, map[string]any{
			"summary":   fmt.Sprintf("Probe endpoint /api/v1/resource-%d for authorization flaws", i),
			"asset_ids": []int64{int64(100 + i%20)},
		}, prio, state, "planner")
		intentIDs = append(intentIDs, id)
		if i == 0 {
			link(originID, db.RelDerivedFrom, id)
		} else {
			parent := intentIDs[i-1]
			if i%5 == 0 {
				parent = originID
			}
			link(parent, db.RelDerivedFrom, id)
		}
		if state == "done" || state == "blocked" || state == "exhausted" {
			coldCandidateIntents = append(coldCandidateIntents, id)
			r := int64(10)
			exp.coldStamps[id] = &r
		}
	}

	var confirmedFindingID, fpFindingID int64
	for i := range numFindings {
		status := "confirmed"
		if i == 0 {
			status = db.FindingFalsePositive
		} else if i == 1 {
			status = "duplicate"
		}
		fid := addNode(db.KindFinding, map[string]any{
			"summary":   fmt.Sprintf("IDOR on /api/v1/orders/%d", i),
			"vulnclass": "idor",
			"severity":  "high",
			"status":    status,
		}, 0, "confirmed", "worker-1")
		if len(intentIDs) > 0 {
			link(intentIDs[i%len(intentIDs)], db.RelYields, fid)
		}
		if status == "confirmed" && confirmedFindingID == 0 {
			confirmedFindingID = fid
		}
		if status == db.FindingFalsePositive && fpFindingID == 0 {
			fpFindingID = fid
		}
	}

	if confirmedFindingID > 0 {
		addNode(db.KindFact, map[string]any{
			"subtype":     db.FactSubtypeCapability,
			"status":      "held",
			"holder":      "member_user",
			"verb":        "read_order",
			"object":      "/api/v1/orders/*",
			"verified":    true,
			"proving_ids": []int64{confirmedFindingID},
		}, 0, "confirmed", "worker-1")
	}
	if fpFindingID > 0 {
		addNode(db.KindFact, map[string]any{
			"subtype":     db.FactSubtypeCapability,
			"status":      "held",
			"holder":      "anon",
			"verb":        "bypass_waf",
			"object":      "/admin",
			"verified":    true,
			"proving_ids": []int64{fpFindingID},
		}, 0, "confirmed", "worker-1")
	}
	addNode(db.KindFact, map[string]any{
		"subtype":      db.FactSubtypeCapability,
		"status":       "required",
		"holder":       "admin_session",
		"verb":         "export_audit_log",
		"object":       "/api/v2/admin/audit",
		"precondition": "role=admin",
		"verified":     false,
	}, 0, "confirmed", "planner")
	addNode(db.KindFact, map[string]any{
		"subtype":      db.FactSubtypeCapability,
		"status":       "closed",
		"holder":       "anon",
		"verb":         "upload_shell",
		"object":       "/static",
		"close_reason": "read-only CDN bucket",
		"verified":     false,
	}, 0, "confirmed", "worker-2")
	addNode(db.KindFact, map[string]any{
		"subtype":      db.FactSubtypeGateConstant,
		"host":         "app.example.test",
		"path":         "/api/v1/internal",
		"status":       403,
		"length":       128,
		"body_hash":    "deadbeef",
		"sample_count": 6,
		"summary":      "Uniform 403 from edge proxy on /api/v1/internal",
	}, 0, "confirmed", "system")
	addNode(db.KindFact, map[string]any{
		"subtype":    db.FactSubtypeHypothesis,
		"status":     "open",
		"hypothesis": "JWT kid header accepts relative path traversal",
		"direction":  "jwt_kid_lfi",
	}, 0, "confirmed", "planner")
	addNode(db.KindFact, map[string]any{
		"subtype":      db.FactSubtypeHypothesis,
		"status":       "closed",
		"hypothesis":   "GraphQL introspection leaks mutations",
		"direction":    "graphql_introspection",
		"close_reason": "introspection disabled in production schema",
	}, 0, "confirmed", "worker-2")

	coldCandidateFacts := make([]int64, 0, numFacts)
	for i := range numFacts {
		prov := factProvenanceRecorded
		conf := "observed"
		origin := "worker-1"
		if i%4 == 0 {
			prov = ""
		} else if i%5 == 0 {
			conf = "inferred"
		}
		if i == 3 {
			origin = "dreamer"
		}
		fid := addNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("Endpoint /api/v1/item/%d returned status 200 with tenant_id header", i),
			"provenance": prov,
			"confidence": conf,
			"source":     "http_probe",
		}, 0, "confirmed", origin)
		if len(intentIDs) > 0 {
			ownerIntent := intentIDs[i%len(intentIDs)]
			if origin == "dreamer" && len(coldCandidateFacts) > 0 {
				link(coldCandidateFacts[0], db.RelDerivedFrom, fid)
			} else {
				link(ownerIntent, db.RelYields, fid)
			}
			if i > 0 && i%3 == 0 {
				link(coldCandidateFacts[len(coldCandidateFacts)-1], db.RelDerivedFrom, ownerIntent)
			}
		}
		coldCandidateFacts = append(coldCandidateFacts, fid)
		r := int64(10)
		exp.coldStamps[fid] = &r
	}

	var revivedFactID int64
	if numDigests > 0 && len(coldCandidateFacts) >= numDigests*4 {
		// Cover the newest few facts in digest #0 so reviving one of them
		// visibly re-exposes it inside recent_facts (§6 hot-on-render check).
		for d := range numDigests {
			did := addNode(db.KindDigest, map[string]any{
				"body":       fmt.Sprintf("Consolidated exploration digest #%d covering cold endpoints", d),
				"generation": 1,
				"signature":  fmt.Sprintf("sig-%d", d),
			}, 0, db.StateDigestActive, "compactor")
			if d == 0 {
				tail := len(coldCandidateFacts) - 4
				for k := range 4 {
					fid := coldCandidateFacts[tail+k]
					link(did, db.RelCovers, fid)
					if k == 3 {
						revivedFactID = fid
					}
				}
			} else {
				base := (d - 1) * 4
				for k := range 4 {
					link(did, db.RelCovers, coldCandidateFacts[base+k])
				}
			}
			if d < len(coldCandidateIntents) {
				link(did, db.RelCovers, coldCandidateIntents[d])
			}
		}
		if revivedFactID > 0 {
			liveRevive := addNode(db.KindIntent, map[string]any{
				"summary": "Re-investigate revived cold fact for cross-tenant token reuse",
			}, 99, "open", "planner")
			link(revivedFactID, db.RelDerivedFrom, liveRevive)
		}
	}

	return exp, revivedFactID
}

// legacyGraphOverviewDataFor reproduces the pre-optimization graphOverviewDataFor
// query & rendering logic verbatim for bit-for-bit JSON equivalence testing.
func legacyGraphOverviewDataFor(t *ToolSet, ctx context.Context, planning bool) map[string]any {
	out := t.overviewTaskFields(ctx)
	if ready, err := t.ts.CountReadyIntents(); err == nil {
		out["frontier_ready"] = ready
	}
	if planning {
		t.planningFocusOverview(ctx, out)
	}
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns:
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields:
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	covered, _ := t.ts.CoveredMembers()
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, frErr := t.ts.Frontier(openIntentsCap)
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, allErr := t.ts.ListByKind(db.KindIntent, 300)
	var runningFallback, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			runningFallback = append(runningFallback, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue
			}
			recentDone = append(recentDone, n)
		}
	}
	running, runningTotal, runningErr := t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"running"}}, 1, 200)
	if runningErr != nil {
		running = runningFallback
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	paused, pausedTotal, pausedErr := t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"paused"}}, 1, 100)
	if pausedErr != nil {
		out["paused_intents_error"] = "Paused work could not be read; do not infer that the queue is empty."
	} else {
		out["paused_intents"] = compactIntents(paused, parentsOf, yieldsOf)
		out["paused_intents_total"] = pausedTotal
		out["paused_work_instruction"] = "Human-paused work must not be duplicated or silently resumed. If remaining work depends on it, report_planning_wait using its ID. A pause is not completion."
	}
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	fo, foErr := t.ts.CountOpenIntents()
	if foErr == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	vulnNodes, vulnTruncated, vulnErr := t.ts.ListByKindPage(db.KindFinding, 0, 1000)
	factNodes, factTruncated, factErr := t.ts.ListByKindPage(db.KindFact, 0, 1000)
	out["findings_total"] = countActionableFindings(vulnNodes)
	out["facts"] = len(factNodes)
	factNodes = t.provenOnly(factNodes)
	var olderRecorded []*db.Node
	if factTruncated {
		olderRecorded = t.olderRecordedFacts(factNodes)
	}
	if planning {
		openAll, openTotal, openErr := t.ts.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}, States: []string{"open"}}, 1, 200)
		activeIntents := make([]*db.Node, 0, len(openAll)+len(running)+len(paused))
		seenActive := make(map[int64]bool, len(openAll)+len(running)+len(paused))
		addActive := func(nodes []*db.Node) {
			for _, in := range nodes {
				if in != nil && !seenActive[in.ID] {
					seenActive[in.ID] = true
					activeIntents = append(activeIntents, in)
				}
			}
		}
		if openErr == nil {
			addActive(openAll)
		} else {
			addActive(fr)
		}
		addActive(running)
		if pausedErr == nil {
			addActive(paused)
		}
		overviewIncomplete := frErr != nil || allErr != nil || foErr != nil ||
			openErr != nil || runningErr != nil || pausedErr != nil ||
			vulnErr != nil || factErr != nil ||
			vulnTruncated || factTruncated ||
			len(openAll) < openTotal || len(running) < runningTotal || len(paused) < pausedTotal ||
			(foErr == nil && fo > len(openAll))
		credsMeta, _ := out["task_credentials"].([]map[string]any)
		chainFacts := factNodes
		history := chainHistory{intents: all, yieldsOf: yieldsOf}
		if factTruncated {
			chainFacts = t.withClosingFacts(slices.Concat(t.withOlderCapabilities(factNodes), olderRecorded), history)
		}
		chains, allChains := selectUnlockedChains(chainFacts, vulnNodes, activeIntents, credsMeta, history, func(room int) []UnlockedChain {
			return variantSweeps(chainFacts, vulnNodes, activeIntents, history, room,
				func() []sweepRoute { return collectSweepRoutes(t.as, t.taskID) })
		})
		if len(chains) > 0 {
			out["unlocked_chains"] = chains
		}
		if state := t.attackState(ctx, nil).overview(); state != nil {
			out["attack_state"] = state
		}
		stale := detectInfoGainStagnationWithOptions(recentDone, factNodes, vulnNodes, stagnationOverviewContext{
			UnlockedChains: allChains,
			ActiveIntents:  activeIntents,
			ViewIncomplete: overviewIncomplete,
		})
		if len(stale) > 0 {
			out["stagnation_warning"] = map[string]any{
				"directions":  stale,
				"instruction": stagnationWarningInstruction(stale),
			}
		}
		activeIncomplete := openErr != nil || runningErr != nil || pausedErr != nil ||
			len(openAll) < openTotal || len(running) < runningTotal || len(paused) < pausedTotal ||
			(foErr == nil && fo > len(openAll))
		if reassess := t.buildHypothesisReassessment(
			activeIntents, factNodes, vulnNodes,
			factTruncated, vulnTruncated,
			factErr, vulnErr,
			activeIncomplete,
			parentsOf, yieldsOf,
		); reassess != nil {
			out["hypothesis_reassessment"] = reassess
		}
	}
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if st, ok := fp["status"].(string); ok && strings.TrimSpace(st) != "" {
			m["status"] = st
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	eligible := make([]*db.Node, 0, len(factNodes))
	unverified := 0
	for _, n := range slices.Concat(factNodes, olderRecorded) {
		if _, isHyp := isHypothesisNode(n); isHyp {
			continue
		}
		if _, isCap := isCapabilityNode(n); isCap {
			continue
		}
		if _, isGate := isGateConstantNode(n); isGate {
			continue
		}
		if hidden(n.ID) {
			continue
		}
		eligible = append(eligible, n)
		if !authenticatedFact(n) {
			unverified++
		}
	}
	if left := unverified - recentUnverifiedFactsCap; left > 0 {
		out["recent_facts_unverified_left_out"] = left
	}
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range authSelect(eligible, authenticatedFact, recentFactsCap, recentUnverifiedFactsCap) {
		m := compactFact(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	if exposure := sourceExposures.overview(t.taskID); exposure != nil {
		out["source_exposure"] = exposure
	}
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds
		if len(more) > 0 {
			out["cold_digests_more"] = more
		}
	}
	heldCap, reqCap, closedCap := t.capabilityOverview()
	putLedger(out, "capabilities_held", heldCap)
	putLedger(out, "capabilities_required", reqCap)
	putLedger(out, "capabilities_closed", closedCap)
	putLedger(out, "gate_constants", t.gateConstantOverview())
	openHyp, closedHyp := t.hypothesisOverview()
	putLedger(out, "open_hypotheses", openHyp)
	putLedger(out, "closed_hypotheses", closedHyp)
	out["related_tasks"] = legacyRelatedTaskOverviews(t)
	if planning && t.worker == "planner" && t.ts != nil {
		waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if active, err := t.ts.HasRunnableOrRunningIntentContext(waitCtx); err != nil {
			out["wait_candidates_error"] = "Wait prerequisites could not be read; do not infer that none exist."
		} else if !active {
			if candidates, more, err := t.ts.PlanningWaitCandidates(waitCtx, time.Now(), 5); err != nil {
				out["wait_candidates_error"] = "Wait prerequisites could not be read; do not infer that none exist."
			} else {
				out["wait_candidates"] = candidates
				out["wait_candidates_has_more"] = more
			}
		}
	}
	return out
}

func legacyRelatedTaskOverviews(t *ToolSet) []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	keepFact := t.newProofKeeper()
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()
		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}
		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary
		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary
		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue
			}
			if !keepFact(fact) {
				continue
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts
		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0]
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func assertJSONEqual(t *testing.T, label string, want, got any) {
	t.Helper()
	wb, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("%s: marshal want: %v", label, err)
	}
	gb, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s: marshal got: %v", label, err)
	}
	if string(wb) == string(gb) {
		return
	}
	var wm, gm map[string]any
	if json.Unmarshal(wb, &wm) == nil && json.Unmarshal(gb, &gm) == nil {
		for k, wv := range wm {
			if gv, ok := gm[k]; !ok {
				t.Errorf("%s: missing key %q (want %s)", label, k, perfMustJSON(wv))
			} else if !reflect.DeepEqual(wv, gv) {
				t.Errorf("%s: key %q mismatch:\n  want: %s\n  got:  %s", label, k, perfMustJSON(wv), perfMustJSON(gv))
			}
		}
		for k, gv := range gm {
			if _, ok := wm[k]; !ok {
				t.Errorf("%s: unexpected extra key %q = %s", label, k, perfMustJSON(gv))
			}
		}
	}
	t.Fatalf("%s: JSON output differs from reference implementation", label)
}

func TestGraphOverviewPerfQueryCountsAndExactParityWithDigests(t *testing.T) {
	exp, revivedFactID := buildRealisticExploration(1, 250, 1200, 15, 20)
	pdb, d := newOverviewPerfDB(exp)
	defer d.Close()
	tools := NewToolSet(d.Exploration(1), "planner")
	ctx := context.Background()

	for _, planning := range []bool{true, false} {
		label := fmt.Sprintf("with_digests_planning=%v", planning)
		pdb.counts.reset()
		want := legacyGraphOverviewDataFor(tools, ctx, planning)
		before := pdb.counts.snapshot()

		pdb.counts.reset()
		got := tools.graphOverviewDataFor(ctx, planning)
		after := pdb.counts.snapshot()

		assertJSONEqual(t, label, want, got)

		// Verify §6 hot-on-render revival actually surfaced the revived covered fact.
		recentFacts, _ := got["recent_facts"].([]map[string]any)
		foundRevived := false
		for _, rf := range recentFacts {
			if id, _ := rf["id"].(int64); id == revivedFactID {
				foundRevived = true
				break
			}
		}
		if !foundRevived {
			t.Fatalf("%s: revived covered fact #%d did not reappear in recent_facts", label, revivedFactID)
		}

		// Verify false_positive-backed held capability was stripped while confirmed held capability survived.
		held, _ := got["capabilities_held"].([]map[string]any)
		if len(held) != 1 || held[0]["verb"] != "read_order" {
			t.Fatalf("%s: unexpected capabilities_held = %#v", label, held)
		}

		// Verify query count reductions.
		if before.Edges != 2 || after.Edges != 1 {
			t.Fatalf("%s: Edges query count before=%d after=%d, want before=2 after=1", label, before.Edges, after.Edges)
		}
		if after.ActiveDigests != 0 {
			t.Fatalf("%s: ActiveDigests=%d, want 0 (reused from full node load)", label, after.ActiveDigests)
		}
		if after.DigestMembers != 0 {
			t.Fatalf("%s: DigestMembers=%d, want 0 (eliminated N+1 queries; before=%d)", label, after.DigestMembers, before.DigestMembers)
		}
		if after.Frontier != 0 || after.ListByKindPage != 0 || after.CountIntents != 0 || after.FactsBySubtype != 0 {
			t.Fatalf("%s: redundant node/subtype queries remained: %+v", label, after)
		}
		if after.RejectedFindings != 1 {
			t.Fatalf("%s: RejectedFindings=%d, want 1 (before=%d)", label, after.RejectedFindings, before.RejectedFindings)
		}
		if after.Total >= before.Total/2 {
			t.Fatalf("%s: expected >50%% total SQL reduction, got before=%d after=%d", label, before.Total, after.Total)
		}
		t.Logf("%s: SQL queries before=%d after=%d (Edges %d->%d, DigestMembers %d->%d, FactsBySubtype %d->%d)",
			label, before.Total, after.Total, before.Edges, after.Edges,
			before.DigestMembers, after.DigestMembers, before.FactsBySubtype, after.FactsBySubtype)
	}
}

func TestGraphOverviewPerfQueryCountsAndExactParityWithoutDigests(t *testing.T) {
	exp, _ := buildRealisticExploration(2, 120, 400, 10, 0)
	pdb, d := newOverviewPerfDB(exp)
	defer d.Close()
	tools := NewToolSet(d.Exploration(2), "planner")
	ctx := context.Background()

	for _, planning := range []bool{true, false} {
		label := fmt.Sprintf("no_digests_planning=%v", planning)
		pdb.counts.reset()
		want := legacyGraphOverviewDataFor(tools, ctx, planning)
		before := pdb.counts.snapshot()

		pdb.counts.reset()
		got := tools.graphOverviewDataFor(ctx, planning)
		after := pdb.counts.snapshot()

		assertJSONEqual(t, label, want, got)

		if before.Edges != 2 || after.Edges != 1 {
			t.Fatalf("%s: Edges query count before=%d after=%d, want before=2 after=1", label, before.Edges, after.Edges)
		}
		if len(after.EdgeLimits) != 1 || after.EdgeLimits[0] != overviewEdgesCap {
			t.Fatalf("%s: expected single Edges(%d) query, got limits=%v", label, overviewEdgesCap, after.EdgeLimits)
		}
		if before.Nodes != 1 || after.Nodes != 0 {
			t.Fatalf("%s: full Nodes scan before=%d after=%d, want before=1 after=0", label, before.Nodes, after.Nodes)
		}
		if after.FactsBySubtype != 0 {
			t.Fatalf("%s: FactsBySubtype=%d, want 0 (before=%d)", label, after.FactsBySubtype, before.FactsBySubtype)
		}
		if after.Frontier != 0 || after.CountIntents != 0 {
			t.Fatalf("%s: expected 0 Frontier/CountIntents for <300 intents, got %+v", label, after)
		}
		if after.RejectedFindings != 1 {
			t.Fatalf("%s: RejectedFindings=%d, want 1 (before=%d)", label, after.RejectedFindings, before.RejectedFindings)
		}
	}
}

func TestGraphOverviewPerfLargeNoDigestsAndOver5000EdgesParity(t *testing.T) {
	t.Run("no_digests_over_300_intents_over_1000_facts", func(t *testing.T) {
		exp, _ := buildRealisticExploration(3, 340, 1100, 12, 0)
		pdb, d := newOverviewPerfDB(exp)
		defer d.Close()
		tools := NewToolSet(d.Exploration(3), "planner")
		ctx := context.Background()

		want := legacyGraphOverviewDataFor(tools, ctx, true)
		pdb.counts.reset()
		got := tools.graphOverviewDataFor(ctx, true)
		after := pdb.counts.snapshot()

		assertJSONEqual(t, "no_digests_large_fallback", want, got)
		if after.Edges != 1 || after.Nodes != 0 {
			t.Fatalf("expected Edges=1 Nodes=0 without digests, got %+v", after)
		}
	})

	t.Run("with_digests_over_5000_edges_preserves_cap_and_full_hot_revival", func(t *testing.T) {
		exp, revivedFactID := buildRealisticExploration(4, 220, 900, 10, 12)
		// Add extra edges so total edges exceed overviewEdgesCap (5000), while the
		// live revival edge sits near the end of exp.edges (past index 5000).
		liveReviveEdge := exp.edges[len(exp.edges)-1]
		exp.edges = exp.edges[:len(exp.edges)-1]
		for i := 0; len(exp.edges) < 5400; i++ {
			src := exp.nodes[10+(i%200)].ID
			dst := exp.nodes[220+(i%500)].ID
			exp.edges = append(exp.edges, db.Edge{From: src, Rel: db.RelDerivedFrom, To: dst})
		}
		exp.edges = append(exp.edges, liveReviveEdge)

		pdb, d := newOverviewPerfDB(exp)
		defer d.Close()
		tools := NewToolSet(d.Exploration(4), "planner")
		ctx := context.Background()

		want := legacyGraphOverviewDataFor(tools, ctx, true)
		pdb.counts.reset()
		got := tools.graphOverviewDataFor(ctx, true)
		after := pdb.counts.snapshot()

		assertJSONEqual(t, "over_5000_edges_with_digests", want, got)
		if after.Edges != 1 {
			t.Fatalf("Edges=%d, want 1", after.Edges)
		}
		recentFacts, _ := got["recent_facts"].([]map[string]any)
		foundRevived := false
		for _, rf := range recentFacts {
			if id, _ := rf["id"].(int64); id == revivedFactID {
				foundRevived = true
				break
			}
		}
		if !foundRevived {
			t.Fatalf("revived fact #%d via edge past 5000 was not kept visible", revivedFactID)
		}
	})
}

func TestGraphOverviewPerfRelatedTasksDeduplication(t *testing.T) {
	srcWithDigests, _ := buildRealisticExploration(10, 120, 350, 8, 8)
	srcNoDigests, _ := buildRealisticExploration(11, 80, 120, 4, 0)
	mainExp, _ := buildRealisticExploration(1, 160, 500, 10, 10)
	mainExp.sources = []db.TaskSource{
		{TaskID: 10, ExplorationID: 10, Description: srcWithDigests.description, Goal: srcWithDigests.goal, Status: "done"},
		{TaskID: 11, ExplorationID: 11, Description: srcNoDigests.description, Goal: srcNoDigests.goal, Status: "done"},
	}

	pdb, d := newOverviewPerfDB(mainExp, srcWithDigests, srcNoDigests)
	defer d.Close()
	tools := NewToolSet(d.Exploration(1), "planner")
	ctx := context.Background()

	pdb.counts.reset()
	want := legacyGraphOverviewDataFor(tools, ctx, true)
	before := pdb.counts.snapshot()

	pdb.counts.reset()
	got := tools.graphOverviewDataFor(ctx, true)
	after := pdb.counts.snapshot()

	assertJSONEqual(t, "with_related_tasks", want, got)

	// 1 main + 2 source tasks => exactly 3 Edges queries total (before: 5 — main×2, srcWithDigests×2, srcNoDigests×1).
	if after.Edges != 3 {
		t.Fatalf("Edges=%d, want 3 (1 per task; before=%d)", after.Edges, before.Edges)
	}
	if after.DigestMembers != 0 {
		t.Fatalf("DigestMembers=%d, want 0 (before=%d)", after.DigestMembers, before.DigestMembers)
	}
	// Source without digests had <300 intents so recentTerminalIntentsFromFirstPage must not call ListByKindPage.
	if after.ListByKindPage != 0 {
		t.Fatalf("ListByKindPage=%d, want 0 (before=%d)", after.ListByKindPage, before.ListByKindPage)
	}
}

func TestGraphOverviewPerfErrorDegradationParity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*overviewPerfDB)
	}{
		{"nodes_error", func(p *overviewPerfDB) { p.failNodes = true }},
		{"edges_error", func(p *overviewPerfDB) { p.failEdges = true }},
		{"covered_members_error", func(p *overviewPerfDB) { p.failCoveredMembers = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, _ := buildRealisticExploration(5, 60, 120, 4, 4)
			pdb, d := newOverviewPerfDB(exp)
			defer d.Close()
			tc.setup(pdb)
			tools := NewToolSet(d.Exploration(5), "planner")
			ctx := context.Background()

			want := legacyGraphOverviewDataFor(tools, ctx, true)
			got := tools.graphOverviewDataFor(ctx, true)
			assertJSONEqual(t, tc.name, want, got)
		})
	}
}

func TestCompactorMaintainQueryDeduplication(t *testing.T) {
	exp, _ := buildRealisticExploration(6, 150, 600, 8, 12)
	pdb, d := newOverviewPerfDB(exp)
	defer d.Close()
	ts := d.Exploration(6)
	comp := NewCompactor(nil, "")

	pdb.counts.reset()
	round, uncompressed, activeDigests, err := comp.maintain(ts)
	if err != nil {
		t.Fatalf("maintain error: %v", err)
	}
	counts := pdb.counts.snapshot()

	if round != 51 {
		t.Fatalf("round=%d, want 51", round)
	}
	if activeDigests != 12 {
		t.Fatalf("activeDigests=%d, want 12", activeDigests)
	}
	if uncompressed <= 0 {
		t.Fatalf("uncompressed=%d, want >0", uncompressed)
	}
	if counts.Nodes != 1 || counts.Edges != 1 {
		t.Fatalf("expected Nodes=1 Edges=1, got %+v", counts)
	}
	if counts.CoveredMembers != 0 || counts.ActiveDigests != 0 {
		t.Fatalf("maintain must reuse graph coverage & digests instead of querying DB again, got %+v", counts)
	}
}

func TestBuildColdGraphMatchesNewColdGraphAndFiltersDreamer(t *testing.T) {
	exp, _ := buildRealisticExploration(7, 80, 200, 5, 6)
	// Build via legacy cgNode/cgEdge translation and compare to buildColdGraph.
	cgNodes := make([]cgNode, 0, len(exp.nodes))
	byID := make(map[int64]*db.Node, len(exp.nodes))
	for _, n := range exp.nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(exp.edges))
	for _, e := range exp.edges {
		if to := byID[e.To]; e.Rel == db.RelDerivedFrom && to != nil && to.Kind == db.KindFact && to.Origin == "dreamer" {
			continue
		}
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	want := newColdGraph(cgNodes, cgEdges)
	got := buildColdGraph(exp.nodes, exp.edges)

	if !reflect.DeepEqual(want.nodes, got.nodes) {
		t.Fatal("nodes map mismatch")
	}
	if !reflect.DeepEqual(want.covers, got.covers) {
		t.Fatal("covers map mismatch")
	}
	if !reflect.DeepEqual(want.children, got.children) {
		t.Fatal("children map mismatch")
	}
	if !reflect.DeepEqual(want.parents, got.parents) {
		t.Fatal("parents map mismatch")
	}
	if !reflect.DeepEqual(want.hotSet(), got.hotSet()) {
		t.Fatal("hotSet mismatch")
	}
	if got.activeDigestCount() != 6 {
		t.Fatalf("activeDigestCount=%d, want 6", got.activeDigestCount())
	}
	if len(got.coveredSet()) == 0 {
		t.Fatal("expected non-empty coveredSet")
	}
}

func BenchmarkGraphOverview_WithDigests_Large(b *testing.B) {
	exp, _ := buildRealisticExploration(1, 350, 1600, 20, 20)
	_, d := newOverviewPerfDB(exp)
	defer d.Close()
	tools := NewToolSet(d.Exploration(1), "planner")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ov := tools.graphOverviewDataFor(ctx, true)
		if ov == nil {
			b.Fatal("nil overview")
		}
	}
}

func BenchmarkGraphOverview_NoDigests_Medium(b *testing.B) {
	exp, _ := buildRealisticExploration(2, 150, 800, 15, 0)
	_, d := newOverviewPerfDB(exp)
	defer d.Close()
	tools := NewToolSet(d.Exploration(2), "planner")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ov := tools.graphOverviewDataFor(ctx, true)
		if ov == nil {
			b.Fatal("nil overview")
		}
	}
}

func BenchmarkGraphOverview_WorkerRender_Large(b *testing.B) {
	exp, _ := buildRealisticExploration(3, 350, 1600, 20, 20)
	_, d := newOverviewPerfDB(exp)
	defer d.Close()
	tools := NewToolSet(d.Exploration(3), "work#1")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ov := tools.graphOverviewDataFor(ctx, false)
		if ov == nil {
			b.Fatal("nil overview")
		}
	}
}

func BenchmarkGraphOverview_WithRelatedTasks(b *testing.B) {
	src1, _ := buildRealisticExploration(10, 120, 350, 8, 8)
	src2, _ := buildRealisticExploration(11, 120, 350, 8, 8)
	mainExp, _ := buildRealisticExploration(1, 200, 700, 12, 12)
	mainExp.sources = []db.TaskSource{
		{TaskID: 10, ExplorationID: 10, Description: src1.description, Goal: src1.goal, Status: "done"},
		{TaskID: 11, ExplorationID: 11, Description: src2.description, Goal: src2.goal, Status: "done"},
	}
	_, d := newOverviewPerfDB(mainExp, src1, src2)
	defer d.Close()
	tools := NewToolSet(d.Exploration(1), "planner")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ov := tools.graphOverviewDataFor(ctx, true)
		if ov == nil {
			b.Fatal("nil overview")
		}
	}
}

func BenchmarkCompactorMaintain_Large(b *testing.B) {
	exp, _ := buildRealisticExploration(1, 350, 1600, 20, 20)
	_, d := newOverviewPerfDB(exp)
	defer d.Close()
	ts := d.Exploration(1)
	comp := NewCompactor(nil, "")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, _, err := comp.maintain(ts); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkColdGraphBuildAndHotSet_Large(b *testing.B) {
	exp, _ := buildRealisticExploration(1, 350, 1600, 20, 20)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		cg := buildColdGraph(exp.nodes, exp.edges)
		if hot := cg.hotSet(); len(hot) == 0 {
			b.Fatal("expected live hot nodes")
		}
	}
}
