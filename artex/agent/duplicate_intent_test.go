package agent

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func testIntentNode(id int64, state, summary string, assets []int64) *db.Node {
	payload := map[string]any{"summary": summary}
	if len(assets) > 0 {
		payload["asset_ids"] = assets
	}
	raw, _ := json.Marshal(payload)
	return &db.Node{ID: id, Kind: db.KindIntent, State: state, Payload: raw}
}

func TestFindDuplicateIntent(t *testing.T) {
	t.Parallel()
	running := testIntentNode(126, "running", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	other := testIntentNode(140, "open", "Enumerate subdomains of example.com", []int64{7})
	done := testIntentNode(150, "done", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	existing := []*db.Node{running, other, done}

	// Same direction (digits collapse in the fingerprint) on the same asset.
	dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99478 PoC on host 10.0.0.5", []int64{7}, nil, existing, nil)
	if dup == nil || dup.ID != 126 {
		t.Fatalf("expected duplicate of intent #126, got %+v", dup)
	}

	// Different direction on the same asset is fine.
	if dup := findDuplicateIntent("Fuzz the login form for SQL injection", []int64{7}, nil, existing, nil); dup != nil {
		t.Fatalf("different direction refused as duplicate of #%d", dup.ID)
	}

	// Same fingerprint but a different asset is a different target
	// (normalizeDirection collapses the host digits): allowed.
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.6", []int64{9}, nil, existing, nil); dup != nil {
		t.Fatalf("different asset refused as duplicate of #%d", dup.ID)
	}

	// A finished intent does not block re-dispatch.
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7}, nil, []*db.Node{done}, nil); dup != nil {
		t.Fatalf("finished intent refused as duplicate of #%d", dup.ID)
	}

	// Paused work is resumable, so it still counts as in-flight.
	paused := testIntentNode(160, "paused", "Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7})
	if dup := findDuplicateIntent("Exploit kernel LPE CVE-2026-99477 PoC on host 10.0.0.5", []int64{7}, nil, []*db.Node{paused}, nil); dup == nil || dup.ID != 160 {
		t.Fatalf("paused intent not treated as duplicate, got %+v", dup)
	}

	// Same direction derived from the same parent fact, with no assets on
	// either side, is the same line of work.
	parentsOf := map[int64][]int64{170: {42}}
	noAsset := testIntentNode(170, "open", "Test the upload chain for RCE", nil)
	if dup := findDuplicateIntent("Test the upload chain for RCE", nil, []int64{42}, []*db.Node{noAsset}, parentsOf); dup == nil || dup.ID != 170 {
		t.Fatalf("shared parent lineage not treated as duplicate, got %+v", dup)
	}

	// Same fingerprint with no assets on either side and no shared lineage
	// is the same direction restated.
	if dup := findDuplicateIntent("Test the upload chain for RCE", nil, nil, []*db.Node{noAsset}, nil); dup == nil || dup.ID != 170 {
		t.Fatalf("asset-less restatement not treated as duplicate, got %+v", dup)
	}

	// Same fingerprint but only the new side binds an asset: no overlap to
	// prove it is the same target, so do not refuse.
	if dup := findDuplicateIntent("Test the upload chain for RCE", []int64{7}, nil, []*db.Node{noAsset}, nil); dup != nil {
		t.Fatalf("one-sided asset refused as duplicate of #%d", dup.ID)
	}

	if dup := findDuplicateIntent("", []int64{7}, nil, existing, nil); dup != nil {
		t.Fatalf("empty summary matched #%d", dup.ID)
	}
}

// TestAddIntentRejectsDuplicateInFlight exercises the server-side refusal
// end to end through the add_intent tool (Postgres-backed; skipped when
// no database is available).
func TestAddIntentRejectsDuplicateInFlight(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("duplicate intent", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	assets := d.Assets()
	first, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "dup-one.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	second, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "dup-two.example", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer assets.DeleteByIDs([]int64{first, second})

	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	created := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99477 PoC","asset_ids":[%d]}`, first))
	if created.IsError {
		t.Fatal(created.Flatten())
	}
	createdID, err := strconv.ParseInt(strings.TrimPrefix(created.Flatten(), "intent created: "), 10, 64)
	if err != nil {
		t.Fatal(created.Flatten(), err)
	}

	dup := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99478 PoC","asset_ids":[%d]}`, first))
	if !dup.IsError || !strings.Contains(dup.Flatten(), "duplicates in-flight intent") ||
		!strings.Contains(dup.Flatten(), strconv.FormatInt(createdID, 10)) {
		t.Fatalf("near-identical add_intent was not refused as a duplicate: %s", dup.Flatten())
	}

	other := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Fuzz the login form for SQL injection","asset_ids":[%d]}`, first))
	if other.IsError {
		t.Fatalf("different direction refused: %s", other.Flatten())
	}

	otherAsset := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"Exploit kernel LPE CVE-2026-99477 PoC","asset_ids":[%d]}`, second))
	if otherAsset.IsError {
		t.Fatalf("same direction on a different asset refused: %s", otherAsset.Flatten())
	}
}
