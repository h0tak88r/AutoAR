package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestQuickHitNames(t *testing.T) {
	name := quickHitTarget(&db.Finding{ID: 12, Host: "Mail.acme.example"})
	h := &db.QuickHunt{Target: name, Kind: db.QuickHit}
	if name != "mail.acme.example (finding 12)" || quickHitFinding(name) != 12 || quickAddress(h) != "mail.acme.example" {
		t.Errorf("%q: finding %d, address %q", name, quickHitFinding(name), quickAddress(h))
	}
	if quickHitFinding("app.example.com/finding") != 0 || quickAddress(&db.QuickHunt{Target: "app.example.com/a", Kind: db.QuickScope}) != "app.example.com/a" {
		t.Error("an address is taken for a hit")
	}
}

// A hit gets its run when somebody switched that on and the AI did not rule it out.
func TestQuickRunsOnHits(t *testing.T) {
	quickTest(t)
	newFakeEngine(t)
	onUnlimitedPlan(t)
	hitAnswers(t)
	look := func(key, severity, answer string) *db.Finding {
		t.Helper()
		f := hitFinding(t, key, severity, "nuclei", "https://app.gamma.example/"+key, nil)
		hitAI(t, func(string) string { return answer })
		queueHitReports("scan-1", []*db.Finding{f})
		nextWriteup(t, f.ID, db.WriteupHit)
		return f
	}
	queued := func() []*db.QuickHunt {
		t.Helper()
		list, err := db.QuickHuntsDue(db.QuickQueued, time.Now(), 50)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	look("off", "critical", hitWritten)
	if list := queued(); len(list) != 0 {
		t.Fatalf("switched off: %+v", list[0])
	}
	if code, out, raw := huntReq(t, "member", "PUT", "/api/hunt/engine/quick/settings", map[string]any{"hits": true}); code != 200 || out["hits"] != true || out["by"] != "u-member" {
		t.Fatalf("%d %s", code, raw)
	}
	look("no", "critical", `{"shown":false,"why_not":"It is a login page."}`)
	look("medium", "medium", hitWritten)
	if list := queued(); len(list) != 0 {
		t.Fatalf("ruled out or not severe: %+v", list[0])
	}
	f := look("yes", "high", hitWritten)
	list := queued()
	if len(list) != 1 || list[0].Target != quickHitTarget(f) || list[0].Kind != db.QuickHit || list[0].Platform != "ywh" || list[0].Handle != "gamma" {
		t.Fatalf("queued: %+v", list)
	}
	in, herr := quickHitInput(list[0])
	if herr != nil || fmt.Sprint(in.Targets) != "[app.gamma.example]" || in.TimeoutMinutes != quickHitMinutes || !strings.Contains(in.Goal, "https://app.gamma.example/yes") || !strings.Contains(in.Instructions, "control") {
		t.Errorf("%v %+v", herr, in)
	}
	if _, herr := planHunt(in); herr != nil {
		t.Errorf("the run cannot start: %s", herr.Message)
	}
	// A template that matches everywhere gets a few.
	for i := range quickHitsMost + 2 {
		look(fmt.Sprint("more", i), "high", hitWritten)
	}
	if list := queued(); len(list) != quickHitsMost {
		t.Errorf("%d runs for one template", len(list))
	}

	// What came of it stands below the finding.
	h := list[0]
	h.TaskID, h.State, h.Findings = 7, db.QuickDone, db.QuickFindings{High: 1}
	quickTellFinding(h)
	h.Findings = db.QuickFindings{}
	quickTellFinding(h)
	said, err := db.ListFindingComments(f.ID)
	if err != nil || len(said) != 2 || said[0].Body != "AutoAi run 7 tested this hit live. It recorded findings: 1 high." || said[1].Body != "AutoAi run 7 tested this hit live. It recorded no finding." {
		t.Errorf("%v %+v", err, said)
	}
}
