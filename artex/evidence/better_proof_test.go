package evidence

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type storedProof struct {
	Evidence, Status, Verification, POC, By string
	Version                                 int64
}

func readProof(t *testing.T, s *Store, findingID int64) (p storedProof) {
	t.Helper()
	if err := s.DB.QueryRow(`SELECT f.evidence,f.status,f.verification_status,f.evidence_version,COALESCE(n.payload->'evidence'->>'poc',''),COALESCE(n.payload->'evidence'->>'by','')
		FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, findingID).
		Scan(&p.Evidence, &p.Status, &p.Verification, &p.Version, &p.POC, &p.By); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBindBetterForTaskUpdatesTheCanonicalProof(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	in.Evidence, in.Summary = "first proof", "seen on https://fixture.local/login"
	r, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"proof", "control", "more"} {
		seedExchange(t, s, in.TaskID, id, []byte("body "+id), false)
	}
	if n, err := s.DB.SetFindingReportVersionByNodeID(ctx, r.NodeID, "# report", nil); err != nil || n != 1 {
		t.Fatal(n, err)
	}

	list, better, err := s.BindBetterForTask(ctx, in.TaskID, r.FindingID, []db.TrafficRef{{TrafficID: "proof", Role: "proof"}}, "second proof")
	if err != nil || list == nil || len(list.Bindings) != 1 || !slices.Equal(better, []string{db.BetterProofTraffic}) {
		t.Fatalf("list=%v better=%v err=%v", list, better, err)
	}
	p := readProof(t, s, r.FindingID)
	if !strings.HasPrefix(p.Evidence, "first proof\n\n### Better proof from a later report (") || !strings.HasSuffix(p.Evidence, "(traffic proof)\n\nsecond proof") {
		t.Fatalf("evidence: %q", p.Evidence)
	}
	if p.POC != p.Evidence || p.By != "test" || p.Status != db.FindingPending || p.Verification != db.VerificationUnverified || p.Version != 1 {
		t.Fatalf("stored: %+v", p)
	}
	if f, err := s.DB.GetFinding(r.FindingID); err != nil || f.EvidenceVersion == f.ReportEvidenceVersion {
		t.Fatalf("the report does not show as written on older evidence: %+v %v", f, err)
	}

	// The same report again adds nothing; the missing control does, once.
	if list, better, err = s.BindBetterForTask(ctx, in.TaskID, r.FindingID, []db.TrafficRef{{TrafficID: "proof", Role: "proof"}}, "second proof"); err != nil || list == nil || better != nil {
		t.Fatalf("again: %v %v %v", list, better, err)
	}
	if again := readProof(t, s, r.FindingID); again != p {
		t.Fatalf("a repeated report changed the finding: %+v", again)
	}
	if list, better, err = s.BindBetterForTask(ctx, in.TaskID, r.FindingID, []db.TrafficRef{{TrafficID: "control", Role: "baseline"}}, ""); err != nil || list == nil || !slices.Equal(better, []string{db.BetterControlTraffic}) {
		t.Fatalf("control: %v %v %v", list, better, err)
	}
	if after := readProof(t, s, r.FindingID); !strings.HasPrefix(after.Evidence, p.Evidence) || !strings.Contains(after.Evidence, "- baseline: POST https://fixture.local/control") || after.Version != 2 {
		t.Fatalf("control stored: %+v", after)
	}
	// One more proof is bound as before, without touching the text.
	before := readProof(t, s, r.FindingID)
	if list, better, err = s.BindBetterForTask(ctx, in.TaskID, r.FindingID, []db.TrafficRef{{TrafficID: "more", Role: "proof"}}, "third"); err != nil || list == nil || better != nil {
		t.Fatalf("one more proof: %v %v %v", list, better, err)
	}
	if after := readProof(t, s, r.FindingID); after.Evidence != before.Evidence || after.Version != 3 {
		t.Fatalf("one more proof stored: %+v", after)
	}
}

func TestBindBetterForTaskRefusals(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	in.Evidence, in.Summary = "first proof", "seen on https://fixture.local/login"
	refs := []db.TrafficRef{{TrafficID: "proof", Role: "proof"}}
	seedExchange(t, s, in.TaskID, "proof", []byte("body"), false)
	record := func(in db.RecordFindingInput) int64 {
		t.Helper()
		r, err := s.Record(ctx, in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r.FindingID
	}
	// A closed finding gets the traffic, as any duplicate, and keeps its text.
	for _, status := range []string{db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored, db.FindingFixed, db.FindingResolved} {
		id := record(in)
		if _, err := s.DB.Exec(`UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
			t.Fatal(err)
		}
		if list, better, err := s.BindBetterForTask(ctx, in.TaskID, id, refs, "second"); err != nil || list == nil || better != nil {
			t.Errorf("%s: list=%v better=%v err=%v", status, list, better, err)
		}
		if p := readProof(t, s, id); p.Evidence != "first proof" || p.Status != status || p.Version != 1 {
			t.Errorf("%s: %+v", status, p)
		}
	}
	// A finding that names no host cannot tell whether the exchange is about it.
	bare := in
	bare.Summary = "no address"
	id := record(bare)
	if list, better, err := s.BindBetterForTask(ctx, in.TaskID, id, refs, "second"); err != nil || list == nil || better != nil {
		t.Errorf("no host: %v %v %v", list, better, err)
	}
	// Another task, an exchange of nobody and a missing finding write nothing.
	id = record(in)
	for name, call := range map[string]func() (*db.FindingTraffic, []string, error){
		"another task": func() (*db.FindingTraffic, []string, error) {
			return s.BindBetterForTask(ctx, in.TaskID+1000000, id, refs, "second")
		},
		"no task": func() (*db.FindingTraffic, []string, error) { return s.BindBetterForTask(ctx, 0, id, refs, "second") },
		"no exchange": func() (*db.FindingTraffic, []string, error) {
			return s.BindBetterForTask(ctx, in.TaskID, id, []db.TrafficRef{{TrafficID: "absent", Role: "proof"}}, "second")
		},
		"no finding": func() (*db.FindingTraffic, []string, error) {
			return s.BindBetterForTask(ctx, in.TaskID, 1<<40, refs, "second")
		},
	} {
		if list, better, err := call(); err == nil || list != nil || better != nil {
			t.Errorf("%s: list=%v better=%v err=%v", name, list, better, err)
		}
	}
	if p := readProof(t, s, id); p.Evidence != "first proof" || p.Version != 0 {
		t.Errorf("a refused call wrote: %+v", p)
	}
}

// The hosts of a finding also come from its assets.
func TestBindBetterForTaskKnowsTheAssetsOfTheFinding(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	in.Summary = "no address"
	seedExchange(t, s, in.TaskID, "proof", []byte("body"), false)
	for name, asset := range map[string]string{
		"domain":        `INSERT INTO assets(type,domain) VALUES('subdomain','Fixture.local') RETURNING id`,
		"bound domain":  `INSERT INTO assets(type,ip,bound_domains) VALUES('ip','192.0.2.77','{other.local,fixture.local.}') RETURNING id`,
		"root domain":   `INSERT INTO assets(type,domain) VALUES('root_domain','local') RETURNING id`,
		"service url":   `INSERT INTO assets(type,url,service_type,port) VALUES('service','https://fixture.local:8443/x','http',8443) RETURNING id`,
		"another asset": `INSERT INTO assets(type,domain) VALUES('subdomain','elsewhere.local') RETURNING id`,
	} {
		t.Run(name, func(t *testing.T) {
			var id int64
			if err := s.DB.QueryRow(asset).Scan(&id); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = s.DB.Exec(`DELETE FROM assets WHERE id=$1`, id) })
			r, err := s.Record(ctx, in, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal([]int64{id})
			if _, err := s.DB.Exec(`UPDATE findings SET asset_ids=$2 WHERE id=$1`, r.FindingID, string(raw)); err != nil {
				t.Fatal(err)
			}
			_, better, err := s.BindBetterForTask(ctx, in.TaskID, r.FindingID, []db.TrafficRef{{TrafficID: "proof", Role: "proof"}}, "second")
			if err != nil || (len(better) == 1) != (name != "another asset") {
				t.Fatalf("better=%v err=%v", better, err)
			}
		})
	}
}
