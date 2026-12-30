package db

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LaterProof is a verified fact that adds to a finding recorded before it: another variant
// of the bug, a write, or more impact. AutoAR adds it to its report of the finding.
type LaterProof struct {
	ID             int64    `json:"id"` // of the fact
	TaskID         int64    `json:"task_id"`
	FindingID      int64    `json:"finding_id"`
	FindingCreated string   `json:"finding_created"`
	Summary        string   `json:"summary"`
	Detail         string   `json:"detail"`
	Evidence       string   `json:"evidence"`
	Traffic        []string `json:"traffic"` // the recorded requests it names
	At             int64    `json:"at"`      // seconds since 1970
}

const proofNumbers = `#?\d+(?:\s*(?:,|/|and|&)\s*#?\d+)*`

var (
	proofNames = regexp.MustCompile(`(?i)\bfindings?\s+(?:nodes?\s+)?(` + proofNumbers + `)`)
	proofAdds  = regexp.MustCompile(`(?i)\bvariants?\b|\badditions?\b|\badd(?:ed|s)?\s+(?:to\s+(?:it|that|this|the\s+report)|impact)|\b(?:more|higher|added|further|wider|larger)\s+(?:impact|reach)|\breach\b|` +
		// what a hunt answers when AutoAR asks for a proof that a report misses
		`\banswers?\s+(?:to\s+)?(?:(?:the|(?:operator|autoar)(?:['’]s)?)\s+){0,2}(?:hints?|questions?)\b|` +
		`\balso\s+(?:reproduces|works|affects|applies|lets|allows|returns|changes|overwrites|writes|deletes|reads)\b`)
	// A fact about the hunt's own records, or the summary of a check, adds nothing.
	proofTalk    = regexp.MustCompile(`(?i)^\W*(?:(?:[\w-]+\s+){0,2}(?:re-?)?(?:review|reconciliation|attribution|correction)\b|intents?\s+\d)`)
	proofParts   = regexp.MustCompile(`[.;]\s+`)
	proofDigits  = regexp.MustCompile(`\d+`)
	proofTraffic = regexp.MustCompile(`\b1\d{9}-\d{1,9}\b`)
)

// proofOf returns the numbers of the findings that the summary of a fact adds to. The agents
// call a finding by the number of its node. An edge of the graph says less: it stands for
// everything a step looked at.
func proofOf(summary string) []int64 {
	if proofTalk.MatchString(summary) {
		return nil
	}
	var out []int64
	for _, part := range proofParts.Split(summary, -1) {
		if !proofAdds.MatchString(part) {
			continue
		}
		for _, m := range proofNames.FindAllStringSubmatch(part, -1) {
			for _, d := range proofDigits.FindAllString(m[1], -1) {
				if n, err := strconv.ParseInt(d, 10, 64); err == nil && !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

// LaterProofs returns those among the next limit facts after the one with id after, and the
// id to continue from. more is set when limit was reached. A finding that was dismissed gets
// none.
func (d *DB) LaterProofs(ctx context.Context, after int64, limit int) (out []LaterProof, next int64, more bool, err error) {
	var last int64
	if err := d.QueryRowContext(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM exploration_nodes_id_seq`).Scan(&last); err != nil {
		return nil, 0, false, err
	}
	if after > last || after < 0 { // of another database, as in CoverageUpdates
		after = 0
	}
	rows, err := d.QueryContext(ctx, `
SELECT n.id, t.id, n.created_at, COALESCE(n.payload->>'summary',''), left(COALESCE(n.payload->>'detail',''),4000), left(COALESCE(n.payload->>'evidence',''),1000)
FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE n.id>$1 AND n.kind='fact' AND n.state='confirmed' AND n.payload->>'outcome'='verified' AND n.payload->>'summary' ~* '\mfindings?\M' AND n.created_at<now()-interval '5 seconds'
ORDER BY n.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	out, next = []LaterProof{}, after
	var facts []LaterProof
	var of [][]int64 // the nodes each of them names
	var all, hunts []int64
	n := 0
	for rows.Next() {
		var p LaterProof
		var at time.Time
		if err := rows.Scan(&p.ID, &p.TaskID, &at, &p.Summary, &p.Detail, &p.Evidence); err != nil {
			return nil, 0, false, err
		}
		n, next, p.At = n+1, p.ID, at.Unix()
		nodes := slices.DeleteFunc(proofOf(p.Summary), func(node int64) bool { return node >= p.ID })
		if len(nodes) == 0 {
			continue
		}
		p.Traffic = []string{}
		for _, id := range proofTraffic.FindAllString(strings.Join([]string{p.Summary, p.Detail, p.Evidence}, "\n"), -1) {
			if !slices.Contains(p.Traffic, id) {
				p.Traffic = append(p.Traffic, id)
			}
		}
		of, all = append(of, nodes), append(all, nodes...)
		facts, hunts = append(facts, p), append(hunts, slices.Repeat([]int64{p.TaskID}, len(nodes))...)
	}
	if err := rows.Err(); err != nil || len(all) == 0 {
		return out, next, n == limit, err
	}
	// A number in a text can be the node of another hunt: only a finding of the same hunt counts,
	// or of one it was given as a source.
	found, err := d.QueryContext(ctx, `SELECT DISTINCT named.task, f.node_id, f.id, f.created_at FROM unnest($1::bigint[], $2::bigint[]) named(node, task) JOIN findings f ON f.node_id=named.node
WHERE (f.task_id=named.task OR EXISTS (SELECT 1 FROM task_relations r WHERE r.task_id=named.task AND r.source_task_id=f.task_id))
AND f.status NOT IN ('false_positive','duplicate','ignored','fixed','risk_accepted') AND (f.status='confirmed' OR f.verification_status<>'false_positive')`, all, hunts)
	if err != nil {
		return nil, 0, false, err
	}
	defer found.Close()
	type finding struct {
		id int64
		at time.Time
	}
	type named struct{ task, node int64 }
	at := map[named]finding{}
	for found.Next() {
		var by named
		var f finding
		if err := found.Scan(&by.task, &by.node, &f.id, &f.at); err != nil {
			return nil, 0, false, err
		}
		at[by] = f
	}
	for i, p := range facts {
		for _, node := range of[i] {
			if f, ok := at[named{p.TaskID, node}]; ok {
				p.FindingID, p.FindingCreated = f.id, f.at.UTC().Format(time.RFC3339)
				out = append(out, p)
			}
		}
	}
	return out, next, n == limit, found.Err()
}
