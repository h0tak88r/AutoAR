package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A payload with a NUL made PostgreSQL refuse the approval row, and the gate
// then blocked the call as unavailable instead of asking for its target.
func TestTargetGateAsksForPayloadWithNUL(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope := taskScope(t, d, ic, 0)
	ctx := WithTaskContext(context.Background(), scope.TaskID, "work#1", nil)
	ask := func(tool string, args map[string]string) (TargetRequest, *db.InterceptDetail) {
		t.Helper()
		input, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		reqs, blocked := ic.CheckTargets(ctx, scope, tool, input)
		if blocked.Code != "" || len(reqs) != 1 {
			t.Fatalf("check of %s: requests=%+v result=%+v, want one request", input, reqs, blocked)
		}
		got := ic.RequestTargets(ctx, scope, tool, input, reqs, nil)
		if got.Code != TargetApprovalPending || got.PendingID == 0 {
			t.Fatalf("request for %s = %+v, want %s", input, got, TargetApprovalPending)
		}
		row, err := d.GetInterceptDetail(got.PendingID)
		if err != nil || row == nil || row.Audit == nil || len(row.Audit.Targets) != 1 {
			t.Fatalf("row %d = %+v, %v", got.PendingID, row, err)
		}
		return reqs[0], row
	}

	_, row := ask("Bash", map[string]string{"command": "printf 'a\x00b' | curl -d @- 'http://app.example.com/get?file=passwd\x00.png&raw=\\u0000&url=/x/..\\backups'"})
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(row.ToolInput, &in); err != nil {
		t.Fatal(err)
	}
	if want := `printf 'ab' | curl -d @- 'http://app.example.com/get?file=passwd.png&raw=\u0000&url=/x/..\backups'`; in.Command != want {
		t.Fatalf("the approver sees %q, want %q", in.Command, want)
	}

	// A host with a NUL is shown as such, and approving it pins nothing: not
	// the name it would be without the NUL, which resolves.
	res.set("evil.example.com", "203.0.113.7")
	req, row := ask("WebFetch", map[string]string{"url": "http://evil%00.example.com/"})
	if req.Host != "evil\x00.example.com" {
		t.Fatalf("precondition: host = %q", req.Host)
	}
	if host := row.Audit.Targets[0].Host; host != "evil\ufffd.example.com" || !strings.Contains(row.Reason, host) {
		t.Fatalf("the approver sees host %q, reason %q", host, row.Reason)
	}
	if err := ic.Decide(row.ID, true, "ARTEX", "198.51.100.9"); !errors.Is(err, db.ErrTargetPinEmpty) {
		t.Fatalf("approval of a host with a NUL: %v, want %v", err, db.ErrTargetPinEmpty)
	}
	if got := pins(t, d, scope); len(got) != 0 || res.lookups("evil.example.com") != 0 {
		t.Fatalf("pins = %+v, lookups of the name without the NUL = %d; want none", got, res.lookups("evil.example.com"))
	}
}

// The digest covers the stored list: a NUL in a note must not make them differ.
func TestSetExemptionsDropsNULFromNote(t *testing.T) {
	d := targetTestDB(t)
	storedExemptions(t, d)
	ic := New(d)
	list, digest, err := ic.SetExemptions([]db.TargetExemption{{Host: "mirror.example.org", Port: 443, Note: "a\x00b C:\\backups"}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Note != "ab C:\\backups" {
		t.Fatalf("stored = %+v", list)
	}
	if got, stored, err := ic.Exemptions(); err != nil || stored != digest || len(got) != 1 || got[0] != list[0] {
		t.Fatalf("read back %+v digest %q, %v; want %+v digest %q", got, stored, err, list, digest)
	}
}
