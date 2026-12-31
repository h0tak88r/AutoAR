package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// goalReopenTestDB is notifyTestDB plus cleanup of the notification events
// the test creates: RecordFinding and finding status changes each write one,
// nothing else removes them, and left pending they fill the 100-event batch
// TestFanOutRoutesEventsByFilter fans out later in the package run, starving
// its own events out of the batch.
func goalReopenTestDB(t *testing.T) *DB {
	t.Helper()
	d := notifyTestDB(t)
	var maxID int64
	if err := d.QueryRow(`SELECT COALESCE(max(id),0) FROM notification_events`).Scan(&maxID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE id > $1`, maxID)
	})
	return d
}

func TestFindingStatusReopensProvedGoals(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()

	newTaskWithProvedGoal := func(t *testing.T, label string) (taskID int64, es *ExplorationStore, findingID, findingNodeID, goalID int64) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("reopen-"+label, "goal "+label, TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		es = d.Exploration(task.ExplorationID)
		goalID, err = es.AddNode(KindGoal, map[string]any{"text": "prove " + label}, 0, "open", "goals", nil)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        task.ID,
			ExplorationID: task.ExplorationID,
			VulnClass:     "sqli",
			Name:          "finding " + label,
			Severity:      "high",
			Summary:       "summary " + label,
			Worker:        "worker-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, rec.FindingID)
		})
		if err := es.Link(rec.NodeID, RelProves, goalID); err != nil {
			t.Fatal(err)
		}
		if err := es.SetNodeState(goalID, "met"); err != nil {
			t.Fatal(err)
		}
		return task.ID, es, rec.FindingID, rec.NodeID, goalID
	}

	addProvingFinding := func(t *testing.T, taskID int64, es *ExplorationStore, goalID int64, label string) (findingID, nodeID int64) {
		t.Helper()
		rec, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        taskID,
			ExplorationID: es.ID(),
			VulnClass:     "sqli",
			Name:          "finding " + label,
			Severity:      "high",
			Summary:       "summary " + label,
			Worker:        "worker-2",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, rec.FindingID)
		})
		if err := es.Link(rec.NodeID, RelProves, goalID); err != nil {
			t.Fatal(err)
		}
		return rec.FindingID, rec.NodeID
	}

	assertGoalState := func(t *testing.T, es *ExplorationStore, goalID int64, want string) {
		t.Helper()
		n, err := es.GetNode(goalID)
		if err != nil || n == nil {
			t.Fatalf("GetNode(%d): %v", goalID, err)
		}
		if n.State != want {
			t.Fatalf("goal %d state = %q, want %q", goalID, n.State, want)
		}
	}

	assertProvesEdgeKept := func(t *testing.T, fromID, toID int64) {
		t.Helper()
		var cnt int
		if err := d.QueryRow(`SELECT COUNT(*) FROM exploration_edges WHERE src_id=$1 AND dst_id=$2 AND rel=$3`, fromID, toID, RelProves).Scan(&cnt); err != nil {
			t.Fatal(err)
		}
		if cnt != 1 {
			t.Fatalf("proves edge (%d -> %d) count = %d, want 1 (must be preserved for history)", fromID, toID, cnt)
		}
	}

	goalContentVersion := func(t *testing.T, goalID int64) int {
		t.Helper()
		var v int
		if err := d.QueryRow(`SELECT content_version FROM exploration_nodes WHERE id=$1`, goalID).Scan(&v); err != nil {
			t.Fatalf("SELECT content_version(%d): %v", goalID, err)
		}
		return v
	}

	t.Run("single_status_path_reopens_for_fp_duplicate_ignored", func(t *testing.T) {
		for _, status := range []string{FindingFalsePositive, FindingDuplicate, FindingIgnored} {
			t.Run(status, func(t *testing.T) {
				_, es, fid, fnid, gid := newTaskWithProvedGoal(t, "single-"+status)
				vBefore := goalContentVersion(t, gid)
				_, found, _, err := d.SetFindingStatusWithNotify(ctx, fid, status)
				if err != nil || !found {
					t.Fatalf("SetFindingStatusWithNotify(%s): found=%v err=%v", status, found, err)
				}
				assertGoalState(t, es, gid, "open")
				if vAfter := goalContentVersion(t, gid); vAfter != vBefore+1 {
					t.Fatalf("goal %d content_version = %d, want %d (bumped on reopen)", gid, vAfter, vBefore+1)
				}
				assertProvesEdgeKept(t, fnid, gid)
			})
		}
	})

	t.Run("bulk_status_path_reopens_all_proved_goals", func(t *testing.T) {
		_, es1, fid1, fnid1, gid1 := newTaskWithProvedGoal(t, "bulk-1")
		_, es2, fid2, fnid2, gid2 := newTaskWithProvedGoal(t, "bulk-2")
		res, err := d.SetFindingStatusesWithNotify(ctx, []int64{fid1, fid2}, FindingFalsePositive)
		if err != nil || len(res) != 2 {
			t.Fatalf("SetFindingStatusesWithNotify: res=%+v err=%v", res, err)
		}
		assertGoalState(t, es1, gid1, "open")
		assertGoalState(t, es2, gid2, "open")
		assertProvesEdgeKept(t, fnid1, gid1)
		assertProvesEdgeKept(t, fnid2, gid2)
	})

	t.Run("retest_path_uses_same_tx_semantics", func(t *testing.T) {
		_, es, fid, fnid, gid := newTaskWithProvedGoal(t, "retest")
		// Retest concluding "fixed" calls SetFindingStatusTx(FindingFixed): goal stays met.
		rt, conv, _, err := d.CreateFindingRetest(ctx, fid, "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='retest' AND source_id=$1)`, rt.ID)
			_ = d.DeleteConversation(conv.ID)
		})
		if _, err := d.StartFindingRetest(ctx, rt.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, conv.ID, "fixed", "patched", "verified 403", "benign control request returned 200"); err != nil {
			t.Fatal(err)
		}
		if err := d.FinishFindingRetest(rt.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		assertGoalState(t, es, gid, "met")

		// In-transaction rollback check: SetFindingStatusTx(FindingFalsePositive) reopens inside
		// the same tx, and rolling back the tx leaves the goal met.
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, found, changed, _, err := SetFindingStatusTx(ctx, tx, fid, FindingFalsePositive); err != nil || !found || !changed {
			tx.Rollback()
			t.Fatalf("SetFindingStatusTx: found=%v changed=%v err=%v", found, changed, err)
		}
		var stateInTx string
		if err := tx.QueryRowContext(ctx, `SELECT state FROM exploration_nodes WHERE id=$1`, gid).Scan(&stateInTx); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if stateInTx != "open" {
			tx.Rollback()
			t.Fatalf("goal state inside tx = %q, want open", stateInTx)
		}
		_ = tx.Rollback()
		assertGoalState(t, es, gid, "met")
		assertProvesEdgeKept(t, fnid, gid)
	})

	t.Run("finding_that_never_proved_a_goal_does_not_touch_other_goals", func(t *testing.T) {
		taskID, es, _, fnid1, gid1 := newTaskWithProvedGoal(t, "unlinked")
		rec2, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        taskID,
			ExplorationID: es.ID(),
			VulnClass:     "xss",
			Name:          "unlinked finding",
			Severity:      "medium",
			Summary:       "never proved any goal",
			Worker:        "worker-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, rec2.FindingID)
		})
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, rec2.FindingID, FindingFalsePositive); err != nil || !found {
			t.Fatalf("SetFindingStatusWithNotify(unlinked): found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid1, "met")
		assertProvesEdgeKept(t, fnid1, gid1)
	})

	t.Run("risk_accepted_keeps_proved_goal_met", func(t *testing.T) {
		_, es, fid, fnid, gid := newTaskWithProvedGoal(t, "risk-accepted")
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingRiskAccepted); err != nil || !found {
			t.Fatalf("SetFindingStatusWithNotify(risk_accepted): found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
		assertProvesEdgeKept(t, fnid, gid)
	})

	// bindRole attaches one traffic binding with the given role directly, the
	// way a historical proves edge would have been recorded.
	bindRole := func(t *testing.T, findingID int64, role string) {
		t.Helper()
		snapshotID := fmt.Sprintf("reopen-%d-%s", findingID, role)
		if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots
			(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
			VALUES ($1,$1,0,'https://target.example/admin','GET',200,'','','','',0,0)`, snapshotID); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position)
			VALUES ($1,$2,$3,0)`, findingID, snapshotID, role); err != nil {
			t.Fatal(err)
		}
	}

	// linkAsset makes target.example the finding's linked asset, so a
	// proof-bearing binding on that host is eligible the way prove_goal's
	// fresh verification requires.
	linkAsset := func(t *testing.T, taskID, findingID int64) {
		t.Helper()
		assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
			URL:    "https://target.example/login",
			TaskID: taskID,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
		if _, err := d.Exec(`UPDATE findings SET asset_ids=jsonb_build_array($1::bigint) WHERE id=$2`, assetID, findingID); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("stays_met_when_another_valid_finding_proves_goal", func(t *testing.T) {
		taskID, es, fidA, fnidA, gid := newTaskWithProvedGoal(t, "multi-finding-A")
		recB, err := es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        taskID,
			ExplorationID: es.ID(),
			VulnClass:     "sqli",
			Name:          "finding B",
			Severity:      "high",
			Summary:       "independent confirmed finding",
			Worker:        "worker-2",
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, recB.FindingID)
		})
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, recB.FindingID, FindingConfirmed); err != nil || !found {
			t.Fatalf("confirm finding B: found=%v err=%v", found, err)
		}
		if err := es.Link(recB.NodeID, RelProves, gid); err != nil {
			t.Fatal(err)
		}
		// B is eligible proof, not just a historical edge: it carries a
		// proof-bearing binding on its linked asset's host, as prove_goal
		// requires today.
		linkAsset(t, taskID, recB.FindingID)
		bindRole(t, recB.FindingID, "proof")

		// Invalidating A while confirmed B still proves the goal must keep the goal met.
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
		assertProvesEdgeKept(t, fnidA, gid)
		assertProvesEdgeKept(t, recB.NodeID, gid)

		// Once B is also invalidated, no valid proof remains and the goal reopens.
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, recB.FindingID, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding B: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "open")
		assertProvesEdgeKept(t, fnidA, gid)
		assertProvesEdgeKept(t, recB.NodeID, gid)
	})

	// A historical proves edge from a finding whose only bound traffic is a
	// baseline control (or an unknown role, or nothing bound at all) is not
	// eligible evidence under the proof-role rule. When the independent
	// qualifying proof is invalidated, the goal must reopen instead of
	// staying met solely on that old edge.
	t.Run("reopens_when_remaining_finding_has_no_proof_bearing_binding", func(t *testing.T) {
		for _, role := range []string{"baseline", "unknown-role", ""} {
			label := role
			if label == "" {
				label = "unbound"
			}
			t.Run(label, func(t *testing.T) {
				taskID, es, fidA, fnidA, gid := newTaskWithProvedGoal(t, "baseline-remains-"+label)
				bindRole(t, fidA, "proof")
				recB, err := es.RecordFinding(ctx, RecordFindingInput{
					TaskID:        taskID,
					ExplorationID: es.ID(),
					VulnClass:     "sqli",
					Name:          "historical finding B",
					Severity:      "high",
					Summary:       "proved the goal under the old rule",
					Worker:        "worker-2",
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, recB.FindingID)
				})
				if _, found, _, err := d.SetFindingStatusWithNotify(ctx, recB.FindingID, FindingConfirmed); err != nil || !found {
					t.Fatalf("confirm finding B: found=%v err=%v", found, err)
				}
				if err := es.Link(recB.NodeID, RelProves, gid); err != nil {
					t.Fatal(err)
				}
				if role != "" {
					bindRole(t, recB.FindingID, role)
				}

				if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
					t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
				}
				assertGoalState(t, es, gid, "open")
				assertProvesEdgeKept(t, fnidA, gid)
				assertProvesEdgeKept(t, recB.NodeID, gid)
			})
		}
	})

	insertActivity := func(t *testing.T, es *ExplorationStore, worker, kind, detail string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO activity(exploration_id, worker, kind, summary, detail, metadata)
			VALUES ($1,$2,$3,'',$4,'{}') RETURNING id`, es.ID(), worker, kind, detail).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("stays_met_when_observed_tool_output_fact_proves_goal", func(t *testing.T) {
		_, es, fidA, fnidA, gid := newTaskWithProvedGoal(t, "finding-and-fact")
		actID := insertActivity(t, es, "worker-1", "tool_result", "uid=0(root) gid=0(root) groups=0(root)")
		factID, err := es.AddNode(KindFact, map[string]any{
			"summary":                "admin shell confirmed",
			"confidence":             "observed",
			"source":                 "tool_output",
			"provenance":             "recorded_activity",
			"provenance_activity_id": actID,
			"evidence":               "uid=0(root) gid=0(root) groups=0(root)",
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(factID, RelProves, gid); err != nil {
			t.Fatal(err)
		}

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
		assertProvesEdgeKept(t, fnidA, gid)
		assertProvesEdgeKept(t, factID, gid)
	})

	// The fallback fact check must normalize quoted lines the way the Go
	// record_fact and prove_goal paths do (strings.TrimSpace, Unicode
	// whitespace), or a fact fresh verification accepts fails to keep the
	// goal met when another proof is withdrawn.
	t.Run("stays_met_when_fact_evidence_line_has_unicode_padding", func(t *testing.T) {
		_, es, fidA, _, gid := newTaskWithProvedGoal(t, "fact-unicode-pad")
		actID := insertActivity(t, es, "worker-1", "tool_result",
			"header line from the tool\nuid=0(root) gid=0(root) groups=0(root)\nshortv\nfooter line from the tool")
		factID, err := es.AddNode(KindFact, map[string]any{
			"summary":                "admin shell confirmed",
			"confidence":             "observed",
			"source":                 "tool_output",
			"provenance":             "recorded_activity",
			"provenance_activity_id": actID,
			"evidence": "header line from the tool\n" +
				"\u2003uid=0(root) gid=0(root) groups=0(root)\u00a0\n" +
				"\u3000shortv\u2003\n" +
				"footer line from the tool",
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(factID, RelProves, gid); err != nil {
			t.Fatal(err)
		}
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
	})

	// The letter v is not whitespace: a short quoted line ending in v
	// must not match a detail line without it.
	t.Run("reopens_when_fact_short_line_only_matches_after_v_trim", func(t *testing.T) {
		_, es, fidA, _, gid := newTaskWithProvedGoal(t, "fact-v-trim")
		actID := insertActivity(t, es, "worker-1", "tool_result",
			"uid=0(root) gid=0(root) groups=0(root)\nabcd")
		factID, err := es.AddNode(KindFact, map[string]any{
			"summary":                "admin shell confirmed",
			"confidence":             "observed",
			"source":                 "tool_output",
			"provenance":             "recorded_activity",
			"provenance_activity_id": actID,
			"evidence":               "uid=0(root) gid=0(root) groups=0(root)\nabcdv",
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(factID, RelProves, gid); err != nil {
			t.Fatal(err)
		}
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "open")
	})

	t.Run("stays_met_when_operator_input_fact_proves_goal", func(t *testing.T) {
		_, es, fidA, _, gid := newTaskWithProvedGoal(t, "finding-and-operator-fact")
		actID := insertActivity(t, es, "user", "user", "Confirmed: the admin account is ours to use")
		factID, err := es.AddNode(KindFact, map[string]any{
			"summary":                "admin account is ours",
			"confidence":             "observed",
			"source":                 "operator_input",
			"provenance":             "operator_input",
			"provenance_activity_id": actID,
			"evidence":               "Confirmed: the admin account is ours to use",
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(factID, RelProves, gid); err != nil {
			t.Fatal(err)
		}
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
	})

	// Operator text normalization must collapse the same Unicode
	// whitespace Go's strings.Fields does, including a nonbreaking
	// space, not the locale-dependent PostgreSQL whitespace class.
	t.Run("stays_met_when_operator_fact_uses_unicode_whitespace", func(t *testing.T) {
		_, es, fidA, _, gid := newTaskWithProvedGoal(t, "finding-and-operator-nbsp-fact")
		evidence := "Confirmed: the admin\u00a0account is ours to use"
		actID := insertActivity(t, es, "user", "user", evidence)
		factID, err := es.AddNode(KindFact, map[string]any{
			"summary":                "admin account\u2003is ours",
			"confidence":             "observed",
			"source":                 "operator_input",
			"provenance":             "operator_input",
			"provenance_activity_id": actID,
			"evidence":               evidence,
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(factID, RelProves, gid); err != nil {
			t.Fatal(err)
		}
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoalState(t, es, gid, "met")
	})

	// The fallback fact check must apply the same provenance bar as a
	// fresh prove_goal: stored labels alone never keep a goal met. A fact
	// the Agent would refuse today (legacy or missing provenance, no
	// matching recorded activity, evidence text the activity does not
	// contain, an operator summary the quote does not support) cannot
	// substitute for a withdrawn qualifying finding.
	t.Run("reopens_when_remaining_fact_fails_prove_goal_gate", func(t *testing.T) {
		cases := []struct {
			name     string
			payload  map[string]any
			activity *[3]string // worker, kind, detail; provenance_activity_id is filled in
		}{
			{"inferred_fact", map[string]any{"summary": "guess", "confidence": "inferred", "source": "tool_output"}, nil},
			{"target_response_fact", map[string]any{"summary": "banner", "confidence": "observed", "source": "target_response"}, nil},
			{"unverified_fact", map[string]any{"summary": "paraphrase", "confidence": "observed", "source": "tool_output", "provenance": "unverified"}, nil},
			{"legacy_provenance_fact", map[string]any{"summary": "admin shell", "confidence": "observed", "source": "tool_output", "provenance": "activity_verified"}, nil},
			{"recorded_without_activity", map[string]any{"summary": "admin shell", "confidence": "observed", "source": "tool_output", "provenance": "recorded_activity", "evidence": "uid=0(root) gid=0(root)"}, nil},
			{"recorded_evidence_not_in_result", map[string]any{"summary": "admin shell", "confidence": "observed", "source": "tool_output", "provenance": "recorded_activity", "evidence": "uid=0(root) gid=0(root)"},
				&[3]string{"worker-1", "tool_result", "connection refused by the target host"}},
			{"recorded_wrong_activity_kind", map[string]any{"summary": "admin shell", "confidence": "observed", "source": "tool_output", "provenance": "recorded_activity", "evidence": "uid=0(root) gid=0(root)"},
				&[3]string{"planner", "text", "uid=0(root) gid=0(root)"}},
			{"operator_summary_not_in_evidence", map[string]any{"summary": "admin access granted", "confidence": "observed", "source": "operator_input", "provenance": "operator_input", "evidence": "please check the login page"},
				&[3]string{"user", "user", "please check the login page"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, es, fidA, fnidA, gid := newTaskWithProvedGoal(t, "invalid-fact-"+tc.name)
				payload := map[string]any{}
				for k, v := range tc.payload {
					payload[k] = v
				}
				if tc.activity != nil {
					payload["provenance_activity_id"] = insertActivity(t, es, tc.activity[0], tc.activity[1], tc.activity[2])
				}
				factID, err := es.AddNode(KindFact, payload, 0, "confirmed", "worker-1", nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := es.Link(factID, RelProves, gid); err != nil {
					t.Fatal(err)
				}
				if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
					t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
				}
				assertGoalState(t, es, gid, "open")
				assertProvesEdgeKept(t, fnidA, gid)
				assertProvesEdgeKept(t, factID, gid)
			})
		}
	})

	t.Run("single_delete_reopens_goal_with_only_proof", func(t *testing.T) {
		_, es, fid, _, gid := newTaskWithProvedGoal(t, "single-delete")
		if n, err := d.DeleteFinding(fid); err != nil || n != 1 {
			t.Fatalf("DeleteFinding: n=%d err=%v", n, err)
		}
		assertGoalState(t, es, gid, "open")
	})

	t.Run("delete_keeps_goal_met_when_valid_proof_remains", func(t *testing.T) {
		taskID, es, fidA, _, gid := newTaskWithProvedGoal(t, "delete-kept-proof")
		fidB, _ := addProvingFinding(t, taskID, es, gid, "delete-kept-proof-B")
		linkAsset(t, taskID, fidB)
		bindRole(t, fidB, "proof")
		if n, err := d.DeleteFinding(fidA); err != nil || n != 1 {
			t.Fatalf("DeleteFinding: n=%d err=%v", n, err)
		}
		assertGoalState(t, es, gid, "met")
		if finding, err := d.GetFinding(fidB); err != nil || finding == nil {
			t.Fatalf("kept proof finding: finding=%+v err=%v", finding, err)
		}
	})
}

// A goal closed through a capability records only the capability's proves
// edge; the validated finding sits in the capability's proving_ids.
// Withdrawing that finding's proof (role correction or triage) must still
// reopen the goal when no eligible alternative remains, and a historical
// fallback finding counts only when its proof-bearing traffic matches its
// linked asset host, the same bar fresh verification applies.
func TestGoalReopenCapabilityAndHostFallback(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()

	type fixture struct {
		taskID int64
		es     *ExplorationStore
		goalID int64
		host   string
	}
	newFixture := func(t *testing.T, label string) fixture {
		t.Helper()
		task, err := d.CreateTaskWithOptions("reopen-cap-"+label, "goal "+label, TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		es := d.Exploration(task.ExplorationID)
		goalID, err := es.AddNode(KindGoal, map[string]any{"text": "prove " + label}, 0, "open", "goals", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fixture{taskID: task.ID, es: es, goalID: goalID, host: "target." + label + ".example.test"}
	}
	// addFinding records a confirmed finding linked to an asset on the
	// fixture host.
	addFinding := func(t *testing.T, fx fixture, name string) (findingID, nodeID int64) {
		t.Helper()
		assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
			URL:    "https://" + fx.host + "/login",
			TaskID: fx.taskID,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
		rec, err := fx.es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        fx.taskID,
			ExplorationID: fx.es.ID(),
			VulnClass:     "sqli",
			Name:          name,
			Severity:      "high",
			Summary:       "summary " + name,
			Worker:        "worker-1",
			AssetIDs:      []int64{assetID},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, rec.FindingID)
		})
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, rec.FindingID, FindingConfirmed); err != nil || !found {
			t.Fatalf("confirm %s: found=%v err=%v", name, found, err)
		}
		return rec.FindingID, rec.NodeID
	}
	bindSeq := 0
	bind := func(t *testing.T, findingID int64, role, rawURL string) int64 {
		t.Helper()
		bindSeq++
		snapshotID := fmt.Sprintf("reopen-cap-%d-%d", findingID, bindSeq)
		if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots
			(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
			VALUES ($1,$1,0,$2,'GET',200,'','','','',0,0)`, snapshotID, rawURL); err != nil {
			t.Fatal(err)
		}
		var bindingID int64
		if err := d.QueryRow(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position)
			VALUES ($1,$2,$3,$4) RETURNING id`, findingID, snapshotID, role, bindSeq).Scan(&bindingID); err != nil {
			t.Fatal(err)
		}
		return bindingID
	}
	assertGoal := func(t *testing.T, fx fixture, want string) {
		t.Helper()
		n, err := fx.es.GetNode(fx.goalID)
		if err != nil || n == nil {
			t.Fatalf("GetNode(%d): %v", fx.goalID, err)
		}
		if n.State != want {
			t.Fatalf("goal %d state = %q, want %q", fx.goalID, n.State, want)
		}
	}
	correctToBaseline := func(t *testing.T, findingID, bindingID int64) {
		t.Helper()
		traffic, err := d.GetFindingTraffic(ctx, findingID)
		if err != nil {
			t.Fatal(err)
		}
		baseline := "baseline"
		if err := d.EditFindingTraffic(ctx, findingID, bindingID, traffic.Version, &baseline, nil, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	// proveViaCapability records the goal the way prove_goal does for a
	// capability: only the capability node gets the proves edge.
	proveViaCapability := func(t *testing.T, fx fixture, provingIDs []int64) int64 {
		t.Helper()
		capID, err := fx.es.AddNode(KindFact, map[string]any{
			"subtype":     FactSubtypeCapability,
			"status":      "held",
			"holder":      "attacker",
			"verb":        "read",
			"object":      "admin data on " + fx.host,
			"confidence":  "observed",
			"verified":    true,
			"proving_ids": provingIDs,
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := fx.es.Link(capID, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}
		return capID
	}

	t.Run("capability_goal_reopens_when_sole_finding_proof_corrected_to_baseline", func(t *testing.T) {
		fx := newFixture(t, "cap-edit")
		fid, fnid := addFinding(t, fx, "capability finding")
		bindingID := bind(t, fid, "proof", "https://"+fx.host+"/admin")
		proveViaCapability(t, fx, []int64{fnid})

		correctToBaseline(t, fid, bindingID)
		assertGoal(t, fx, "open")
	})

	t.Run("capability_goal_reopens_when_sole_finding_triaged_invalid", func(t *testing.T) {
		fx := newFixture(t, "cap-triage")
		fid, fnid := addFinding(t, fx, "capability finding")
		bind(t, fid, "proof", "https://"+fx.host+"/admin")
		proveViaCapability(t, fx, []int64{fnid})

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("capability_goal_reopens_when_sole_finding_deleted", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			legacyInvalid bool
		}{{"confirmed", false}, {"legacy-invalid", true}} {
			t.Run(tc.name, func(t *testing.T) {
				fx := newFixture(t, "cap-delete-"+tc.name)
				fid, fnid := addFinding(t, fx, "capability finding")
				bind(t, fid, "proof", "https://"+fx.host+"/admin")
				proveViaCapability(t, fx, []int64{fnid})
				if tc.legacyInvalid {
					// Simulate triage before capability-aware revalidation.
					if _, err := d.Exec(`UPDATE findings SET status=$1 WHERE id=$2`, FindingFalsePositive, fid); err != nil {
						t.Fatal(err)
					}
				}
				if n, err := d.DeleteFinding(fid); err != nil || n != 1 {
					t.Fatalf("DeleteFinding: n=%d err=%v", n, err)
				}
				assertGoal(t, fx, "open")
			})
		}
	})

	t.Run("capability_goal_stays_met_on_second_eligible_proving_finding", func(t *testing.T) {
		fx := newFixture(t, "cap-alt")
		fidA, fnidA := addFinding(t, fx, "finding A")
		bindingA := bind(t, fidA, "proof", "https://"+fx.host+"/admin")
		fidB, fnidB := addFinding(t, fx, "finding B")
		bind(t, fidB, "proof", "https://"+fx.host+"/admin2")
		proveViaCapability(t, fx, []int64{fnidA, fnidB})

		correctToBaseline(t, fidA, bindingA)
		assertGoal(t, fx, "met")
	})

	// Capability support is not exempt from the fact provenance bar: a
	// label-only fact in proving_ids (never accepted by prove_goal) cannot
	// keep the goal met once the qualifying finding is withdrawn.
	t.Run("capability_goal_reopens_when_only_label_only_fact_remains", func(t *testing.T) {
		fx := newFixture(t, "cap-label-fact")
		fid, fnid := addFinding(t, fx, "capability finding")
		bindingID := bind(t, fid, "proof", "https://"+fx.host+"/admin")
		factID, err := fx.es.AddNode(KindFact, map[string]any{
			"summary":    "admin shell confirmed",
			"confidence": "observed",
			"source":     "tool_output",
			"provenance": "recorded_activity",
			"evidence":   "uid=0(root) gid=0(root)",
		}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		proveViaCapability(t, fx, []int64{fnid, factID})

		correctToBaseline(t, fid, bindingID)
		assertGoal(t, fx, "open")
	})

	// A surviving proof whose URL carries the trailing DNS dot before an
	// explicit port is the same host fresh verification accepts, so
	// withdrawing the other proof must not reopen the goal.
	t.Run("triage_fallback_trailing_dot_host_with_port_holds_goal", func(t *testing.T) {
		fx := newFixture(t, "trailing-dot")
		fidA, fnidA := addFinding(t, fx, "qualifying finding")
		bind(t, fidA, "proof", "https://"+fx.host+"/admin")
		if err := fx.es.Link(fnidA, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}
		fidB, fnidB := addFinding(t, fx, "surviving finding")
		bind(t, fidB, "proof", "https://"+fx.host+".:8443/admin")
		if err := fx.es.Link(fnidB, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "met")
	})

	t.Run("triage_fallback_other_host_proof_does_not_hold_goal", func(t *testing.T) {
		fx := newFixture(t, "other-host")
		fidA, fnidA := addFinding(t, fx, "qualifying finding")
		bind(t, fidA, "proof", "https://"+fx.host+"/admin")
		if err := fx.es.Link(fnidA, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}
		// Historical fallback: the host-matching exchange is baseline and
		// the only proof-bearing exchange is for a different host, so
		// fresh verification would refuse this finding.
		fidB, fnidB := addFinding(t, fx, "historical finding")
		bind(t, fidB, "baseline", "https://"+fx.host+"/login")
		bind(t, fidB, "proof", "https://other.example.test/admin")
		if err := fx.es.Link(fnidB, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("edit_withdraws_only_host_matching_proof_reopens_despite_other_host_proof", func(t *testing.T) {
		fx := newFixture(t, "edit-host")
		fid, fnid := addFinding(t, fx, "mixed host finding")
		matching := bind(t, fid, "proof", "https://"+fx.host+"/admin")
		bind(t, fid, "proof", "https://other.example.test/admin")
		if err := fx.es.Link(fnid, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}

		correctToBaseline(t, fid, matching)
		assertGoal(t, fx, "open")
	})

	// Capability recording can store inherited (other-task) finding ids in
	// proving_ids, but Agent proof requires a task-local proving node, so
	// an inherited id never qualified in this task and triaging it must
	// not reopen this task's goal. The local legacy proof in the same
	// capability still reconciles: withdrawing it reopens the goal.
	t.Run("inherited_proving_id_triage_does_not_reopen_goal", func(t *testing.T) {
		fx := newFixture(t, "inherited")
		localFID, localFNID := addFinding(t, fx, "legacy local finding")
		bind(t, localFID, "baseline", "https://"+fx.host+"/login")
		other := newFixture(t, "inherited-other")
		otherFID, otherFNID := addFinding(t, other, "inherited finding")
		bind(t, otherFID, "proof", "https://"+other.host+"/admin")
		proveViaCapability(t, fx, []int64{localFNID, otherFNID})

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, otherFID, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate inherited finding: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "met")

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, localFID, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate local finding: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "open")
	})

	// A bound snapshot is the copied evidence record: capture retention
	// and deletion preserve it on purpose, so it stays authoritative for
	// keeping a goal met even when its source exchange is no longer in
	// the live capture. Fresh prove_goal still requires the live
	// exchange, which stops unbound references from entering as proof.
	t.Run("bound_snapshot_holds_goal_without_live_capture", func(t *testing.T) {
		fx := newFixture(t, "snapshot-only")
		fidA, fnidA := addFinding(t, fx, "withdrawn finding")
		bind(t, fidA, "proof", "https://"+fx.host+"/admin")
		if err := fx.es.Link(fnidA, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}
		fidB, fnidB := addFinding(t, fx, "snapshot finding")
		bind(t, fidB, "proof", "https://"+fx.host+"/admin2")
		if err := fx.es.Link(fnidB, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidA, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate finding A: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "met")
	})

	t.Run("edit_keeps_goal_met_when_second_host_matching_proof_remains", func(t *testing.T) {
		fx := newFixture(t, "edit-keep")
		fid, fnid := addFinding(t, fx, "two proofs finding")
		first := bind(t, fid, "proof", "https://"+fx.host+"/admin")
		bind(t, fid, "verification", "https://"+fx.host+"/admin2")
		if err := fx.es.Link(fnid, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}

		correctToBaseline(t, fid, first)
		assertGoal(t, fx, "met")
	})
}

// Task completion must be fenced on the goals still being settled at write
// time: a goal reopened after the planner read every goal as settled (for
// example by correcting its sole proof binding to baseline) must stop the
// engine from persisting the task as done.
func TestCompleteTaskIfGoalsSettled(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("completion-fence", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	goalID, err := es.AddNode(KindGoal, map[string]any{"text": "prove it"}, 0, "met", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	taskStatus := func(t *testing.T) string {
		t.Helper()
		got, err := d.GetTask(task.ID)
		if err != nil || got == nil {
			t.Fatalf("GetTask: %v", err)
		}
		return got.Status
	}

	// A reopen transaction that has not committed yet must block the
	// completion write, and once it commits the completion must refuse.
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='open' WHERE id=$1`, goalID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		won, err := d.CompleteTaskIfGoalsSettled(ctx, task.ID)
		if err == nil && won {
			err = fmt.Errorf("completion won despite the reopened goal")
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("completion returned before the reopen transaction settled: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := taskStatus(t); st == "done" {
		t.Fatalf("task status = %q after refused completion, want not done", st)
	}

	// With the goal open, completion refuses outright.
	if won, err := d.CompleteTaskIfGoalsSettled(ctx, task.ID); err != nil || won {
		t.Fatalf("open goal: won=%v err=%v, want refused", won, err)
	}

	// Settled again, completion persists done.
	if err := es.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if won, err := d.CompleteTaskIfGoalsSettled(ctx, task.ID); err != nil || !won {
		t.Fatalf("settled goal: won=%v err=%v, want completed", won, err)
	}
	if st := taskStatus(t); st != "done" {
		t.Fatalf("task status = %q, want done", st)
	}
}

// The prove_goal write and evidence edits (which can reopen the goal) must
// serialize on the same evidence lock, so a reopen can never evaluate its
// alternative-proof check against a snapshot that misses a proof edge
// another transaction is in the middle of committing.
func TestLinkAndMarkGoalMetSerializesWithEvidenceEdits(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("prove-serialize", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	goalID, err := es.AddNode(KindGoal, map[string]any{"text": "prove it"}, 0, "open", "goals", nil)
	if err != nil {
		t.Fatal(err)
	}
	factID, err := es.AddNode(KindFact, map[string]any{
		"summary":    "observed",
		"confidence": "observed",
		"source":     "tool_output",
		"provenance": "activity_verified",
	}, 0, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		t.Fatal(err)
	}
	type result struct {
		marked bool
		err    error
	}
	done := make(chan result, 1)
	go func() {
		marked, err := es.LinkAndMarkGoalMet(ctx, factID, goalID, nil)
		done <- result{marked, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("LinkAndMarkGoalMet returned while the evidence lock was held: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || !r.marked {
			t.Fatalf("after lock release: marked=%v err=%v", r.marked, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("LinkAndMarkGoalMet did not finish after the evidence lock was released")
	}
	n, err := es.GetNode(goalID)
	if err != nil || n == nil || n.State != "met" {
		t.Fatalf("goal after prove: %+v err=%v", n, err)
	}
}

// A goal inserted while task completion holds the task row must wait for
// that transaction: otherwise the insert can commit after the completion
// scan and the task persists as done with the new goal open.
func TestAddGoalSerializesWithTaskCompletion(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("goal-insert-fence", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := es.AddGoal(map[string]any{"text": "late goal"}, "human")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("AddGoal returned while the task row was locked for completion: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("AddGoal after lock release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("AddGoal did not finish after the task lock was released")
	}
}

// Deadline and budget settlement keep the resource stop and its end
// reason, but the successful done classification is conditioned on the
// goal state at write time: a goal reopened after the final planner
// judged completion settles as timeout, never done. First terminal
// writer still wins.
func TestSettleTaskTerminalConditionsDoneOnGoalState(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()

	newTask := func(t *testing.T, label, goalState string) (int64, *ExplorationStore) {
		t.Helper()
		task, err := d.CreateTaskWithOptions("settle-"+label, "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		es := d.Exploration(task.ExplorationID)
		if _, err := es.AddNode(KindGoal, map[string]any{"text": "prove " + label}, 0, goalState, "goals", nil); err != nil {
			t.Fatal(err)
		}
		if err := d.SetStatus(task.ID, "running"); err != nil {
			t.Fatal(err)
		}
		return task.ID, es
	}
	statusAndReason := func(t *testing.T, taskID int64) (string, string) {
		t.Helper()
		var status, reason string
		if err := d.QueryRow(`SELECT status, COALESCE(end_reason,'') FROM tasks WHERE id=$1`, taskID).Scan(&status, &reason); err != nil {
			t.Fatal(err)
		}
		return status, reason
	}

	t.Run("met_with_open_goal_settles_timeout_with_budget_reason", func(t *testing.T) {
		taskID, _ := newTask(t, "open-goal", "open")
		status, won, err := d.SettleTaskTerminal(ctx, taskID, true, EndReasonBudget)
		if err != nil || !won || status != "timeout" {
			t.Fatalf("settle: status=%q won=%v err=%v, want timeout won", status, won, err)
		}
		if st, reason := statusAndReason(t, taskID); st != "timeout" || reason != EndReasonBudget {
			t.Fatalf("persisted status=%q reason=%q, want timeout/%q", st, reason, EndReasonBudget)
		}
	})

	t.Run("met_with_settled_goals_settles_done", func(t *testing.T) {
		taskID, _ := newTask(t, "settled", "met")
		status, won, err := d.SettleTaskTerminal(ctx, taskID, true, "")
		if err != nil || !won || status != "done" {
			t.Fatalf("settle: status=%q won=%v err=%v, want done won", status, won, err)
		}
	})

	t.Run("not_met_settles_timeout", func(t *testing.T) {
		taskID, _ := newTask(t, "not-met", "met")
		status, won, err := d.SettleTaskTerminal(ctx, taskID, false, "")
		if err != nil || !won || status != "timeout" {
			t.Fatalf("settle: status=%q won=%v err=%v, want timeout won", status, won, err)
		}
	})

	t.Run("already_terminal_keeps_first_writer", func(t *testing.T) {
		taskID, _ := newTask(t, "already-done", "open")
		if err := d.SetStatus(taskID, "done"); err != nil {
			t.Fatal(err)
		}
		status, won, err := d.SettleTaskTerminal(ctx, taskID, true, EndReasonBudget)
		if err != nil || won || status != "done" {
			t.Fatalf("settle: status=%q won=%v err=%v, want done not won", status, won, err)
		}
		if st, reason := statusAndReason(t, taskID); st != "done" || reason != "" {
			t.Fatalf("persisted status=%q reason=%q, want done with no reason", st, reason)
		}
	})
}
