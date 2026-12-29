package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func TestProofSelectionTierAndExplicitRoles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role     string
		tier     int
		explicit bool
		bearing  bool
	}{
		{"proof", 2, true, true},
		{"PROOF", 2, true, true},
		{"verification", 2, true, true},
		{"supporting", 1, false, true},
		{"baseline", 0, false, false},
		{"", 0, false, false},
		{"other", 0, false, false},
	} {
		if got := proofSelectionTier(tc.role); got != tc.tier {
			t.Errorf("proofSelectionTier(%q) = %d, want %d", tc.role, got, tc.tier)
		}
		if got := explicitProofTrafficRole(tc.role); got != tc.explicit {
			t.Errorf("explicitProofTrafficRole(%q) = %v, want %v", tc.role, got, tc.explicit)
		}
		if got := proofBearingTrafficRole(tc.role); got != tc.bearing {
			t.Errorf("proofBearingTrafficRole(%q) = %v, want %v", tc.role, got, tc.bearing)
		}
	}
}

func TestDBDecoyTrafficCheckerConcurrent(t *testing.T) {
	t.Parallel()
	d := &DB{}
	if d.decoyTrafficChecker() != nil {
		t.Fatal("initial checker should be nil")
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
					return map[string]string{"d1": "suspected"}, nil
				})
			} else {
				d.SetDecoyTrafficChecker(nil)
			}
		}(i)
		go func() {
			defer wg.Done()
			if fn := d.decoyTrafficChecker(); fn != nil {
				_, _ = fn(context.Background(), 1, []string{"d1"})
			}
		}()
	}
	wg.Wait()
}

func TestDecoyGoalRevalidationAndExplicitProofSelection(t *testing.T) {
	d := goalReopenTestDB(t)
	ctx := context.Background()

	type fixture struct {
		taskID  int64
		es      *ExplorationStore
		assetID int64
		goalID  int64
		host    string
	}
	newFixture := func(t *testing.T, label string) fixture {
		t.Helper()
		host := label + ".decoy-reval.example.test"
		task, err := d.CreateTaskWithOptions("decoy-reval-"+label, "goal "+label, TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.DeleteFindingsByTask(task.ID)
			_ = d.DeleteTask(task.ID)
		})
		assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
			URL:    "https://" + host + "/",
			TaskID: task.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
		es := d.Exploration(task.ExplorationID)
		goalID, err := es.AddNode(KindGoal, map[string]any{"text": "prove " + label}, 0, "open", "goals", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fixture{taskID: task.ID, es: es, assetID: assetID, goalID: goalID, host: host}
	}
	addFinding := func(t *testing.T, fx fixture, name string) (int64, int64) {
		t.Helper()
		rec, err := fx.es.RecordFinding(ctx, RecordFindingInput{
			TaskID:        fx.taskID,
			ExplorationID: fx.es.ID(),
			VulnClass:     "information_disclosure",
			Name:          name,
			Severity:      "high",
			Summary:       "summary " + name,
			Worker:        "worker-1",
			AssetIDs:      []int64{fx.assetID},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = d.Exec(`DELETE FROM rsi_lessons WHERE id IN (SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='finding' AND source_id=$1)`, rec.FindingID)
		})
		return rec.FindingID, rec.NodeID
	}
	bindSeq := 0
	bind := func(t *testing.T, findingID int64, role, rawURL, sourceID string) int64 {
		t.Helper()
		bindSeq++
		snapshotID := fmt.Sprintf("decoy-reval-%d-%d", findingID, bindSeq)
		if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots
			(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
			VALUES ($1,$2,0,$3,'GET',200,'','','','',0,0)`, snapshotID, sourceID, rawURL); err != nil {
			t.Fatal(err)
		}
		var bindingID int64
		if err := d.QueryRow(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position)
			VALUES ($1,$2,$3,$4) RETURNING id`, findingID, snapshotID, role, bindSeq).Scan(&bindingID); err != nil {
			t.Fatal(err)
		}
		return bindingID
	}
	prove := func(t *testing.T, fx fixture, nodeID int64) {
		t.Helper()
		if err := fx.es.Link(nodeID, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}
		if err := fx.es.SetNodeState(fx.goalID, "met"); err != nil {
			t.Fatal(err)
		}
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

	t.Run("filtered_explicit_proof_does_not_fall_back_to_supporting", func(t *testing.T) {
		fx := newFixture(t, "explicit-no-fallback")
		fid, fnid := addFinding(t, fx, "foreign proof + matching supporting")
		bind(t, fid, "proof", "https://other.example.test/.env", "tx-foreign-proof")
		bind(t, fid, "supporting", "https://"+fx.host+"/ok", "tx-clean-supporting")

		check, err := fx.es.VerifyFindingProofForNode(ctx, fnid, func(_ context.Context, _ string) (bool, error) {
			return true, nil
		})
		if err != nil {
			t.Fatalf("VerifyFindingProofForNode: %v", err)
		}
		if check.Proven {
			t.Fatalf("expected filtered explicit proof to refuse closure instead of falling back to supporting: %+v", check)
		}
	})

	t.Run("removing_clean_proof_reopens_goal_when_only_decoy_remains", func(t *testing.T) {
		fx := newFixture(t, "remove-clean")
		fid, fnid := addFinding(t, fx, "decoy + clean")
		bind(t, fid, "proof", "https://"+fx.host+"/.env", "tx-decoy")
		cleanBind := bind(t, fid, "proof", "https://"+fx.host+"/app", "tx-clean")
		prove(t, fx, fnid)

		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, ids []string) (map[string]string, error) {
			return map[string]string{"tx-decoy": "suspected_decoy_trap"}, nil
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		ft, err := d.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.EditFindingTraffic(ctx, fid, cleanBind, ft.Version, nil, nil, true, nil); err != nil {
			t.Fatalf("EditFindingTraffic(remove): %v", err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("demoting_clean_proof_to_supporting_reopens_goal_when_decoy_proof_remains", func(t *testing.T) {
		fx := newFixture(t, "demote-clean")
		fid, fnid := addFinding(t, fx, "decoy + clean")
		bind(t, fid, "proof", "https://"+fx.host+"/.env", "tx-decoy")
		cleanBind := bind(t, fid, "proof", "https://"+fx.host+"/app", "tx-clean")
		prove(t, fx, fnid)

		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return map[string]string{"tx-decoy": "suspected_decoy_trap"}, nil
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		ft, err := d.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		supporting := "supporting"
		if err := d.EditFindingTraffic(ctx, fid, cleanBind, ft.Version, &supporting, nil, false, nil); err != nil {
			t.Fatalf("EditFindingTraffic(supporting): %v", err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("promoting_decoy_supporting_to_proof_reopens_goal", func(t *testing.T) {
		fx := newFixture(t, "promote-decoy")
		fid, fnid := addFinding(t, fx, "decoy + clean supporting")
		decoyBind := bind(t, fid, "supporting", "https://"+fx.host+"/.env", "tx-decoy")
		bind(t, fid, "supporting", "https://"+fx.host+"/app", "tx-clean")
		prove(t, fx, fnid)

		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return map[string]string{"tx-decoy": "suspected_decoy_trap"}, nil
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		ft, err := d.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		proof := "proof"
		if err := d.EditFindingTraffic(ctx, fid, decoyBind, ft.Version, &proof, nil, false, nil); err != nil {
			t.Fatalf("EditFindingTraffic(proof): %v", err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("invalidating_clean_finding_reopens_goal_when_only_decoy_finding_remains", func(t *testing.T) {
		fx := newFixture(t, "triage-decoy-fallback")
		fidClean, fnidClean := addFinding(t, fx, "clean finding")
		bind(t, fidClean, "proof", "https://"+fx.host+"/app", "tx-clean")
		fidDecoy, fnidDecoy := addFinding(t, fx, "decoy finding")
		bind(t, fidDecoy, "proof", "https://"+fx.host+"/.env", "tx-decoy")
		prove(t, fx, fnidClean)
		if err := fx.es.Link(fnidDecoy, RelProves, fx.goalID); err != nil {
			t.Fatal(err)
		}

		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return map[string]string{"tx-decoy": "suspected_decoy_trap"}, nil
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fidClean, FindingFalsePositive); err != nil || !found {
			t.Fatalf("invalidate clean finding: found=%v err=%v", found, err)
		}
		assertGoal(t, fx, "open")
	})

	t.Run("checker_error_fails_closed_while_pruned_snapshot_stays_authoritative", func(t *testing.T) {
		fx := newFixture(t, "checker-errors")
		fid, fnid := addFinding(t, fx, "two proofs")
		bind(t, fid, "proof", "https://"+fx.host+"/old", "tx-pruned")
		removeBind := bind(t, fid, "proof", "https://"+fx.host+"/new", "tx-new")
		prove(t, fx, fnid)

		// Transient checker error aborts the edit transaction instead of leaving
		// the goal silently met without verification.
		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return nil, errors.New("scan interrupted")
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		ft, err := d.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.EditFindingTraffic(ctx, fid, removeBind, ft.Version, nil, nil, true, nil); err == nil {
			t.Fatal("expected EditFindingTraffic to fail closed when decoy checker errors")
		}

		// Retention-pruned snapshot stays authoritative.
		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return nil, fmt.Errorf("tx-pruned: %w", ErrTrafficExchangeNotFound)
		})
		ft, err = d.GetFindingTraffic(ctx, fid)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.EditFindingTraffic(ctx, fid, removeBind, ft.Version, nil, nil, true, nil); err != nil {
			t.Fatalf("EditFindingTraffic with retention-pruned snapshot: %v", err)
		}
		assertGoal(t, fx, "met")
	})

	t.Run("appending_explicit_proof_displacing_supporting_reopens_goal", func(t *testing.T) {
		appendBinding := func(t *testing.T, findingID int64, role, rawURL, sourceID string) {
			t.Helper()
			snap := TrafficEvidenceSnapshot{
				SourceTrafficID: sourceID,
				URL:             rawURL,
				Method:          "GET",
				Status:          200,
				ContentType:     "text/html",
			}.Normalize()
			snap.ID = TrafficSnapshotID(snap)
			err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
				return d.AddFindingTrafficTx(ctx, tx, findingID, []PreparedTrafficEvidence{{
					Ref:      TrafficRef{TrafficID: sourceID, Role: role},
					Snapshot: snap,
				}})
			})
			if err != nil {
				t.Fatalf("AddFindingTrafficTx(%s): %v", sourceID, err)
			}
		}

		// Case 1: clean supporting proof displaced by wrong-host explicit proof reopens goal.
		fx1 := newFixture(t, "append-foreign-proof")
		fid1, fnid1 := addFinding(t, fx1, "supporting only")
		bind(t, fid1, "supporting", "https://"+fx1.host+"/ok", "tx-sup-1")
		prove(t, fx1, fnid1)

		appendBinding(t, fid1, "proof", "https://other.example.test/.env", "tx-foreign-1")
		assertGoal(t, fx1, "open")

		// Case 2: goal stays met when a second eligible finding also proves it.
		fx2 := newFixture(t, "append-keeps-alt")
		fid2a, fnid2a := addFinding(t, fx2, "supporting finding")
		bind(t, fid2a, "supporting", "https://"+fx2.host+"/ok", "tx-sup-2a")
		fid2b, fnid2b := addFinding(t, fx2, "clean alt finding")
		bind(t, fid2b, "proof", "https://"+fx2.host+"/alt", "tx-clean-2b")
		prove(t, fx2, fnid2a)
		if err := fx2.es.Link(fnid2b, RelProves, fx2.goalID); err != nil {
			t.Fatal(err)
		}

		appendBinding(t, fid2a, "proof", "https://other.example.test/.env", "tx-foreign-2")
		assertGoal(t, fx2, "met")

		// Case 3: clean supporting proof displaced by decoy explicit proof reopens goal.
		fx3 := newFixture(t, "append-decoy-proof")
		fid3, fnid3 := addFinding(t, fx3, "supporting only decoy")
		bind(t, fid3, "supporting", "https://"+fx3.host+"/ok", "tx-sup-3")
		prove(t, fx3, fnid3)

		d.SetDecoyTrafficChecker(func(_ context.Context, _ int64, _ []string) (map[string]string, error) {
			return map[string]string{"tx-decoy-3": "suspected_decoy_trap"}, nil
		})
		t.Cleanup(func() { d.SetDecoyTrafficChecker(nil) })

		appendBinding(t, fid3, "proof", "https://"+fx3.host+"/.env", "tx-decoy-3")
		assertGoal(t, fx3, "open")
	})
}
