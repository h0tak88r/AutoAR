package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A change that the target took, quoted word for word, is worth a person's look at level 2 too.
// The finding stays unverified, and a read, a refusal or a wrong quote says nothing.
func TestLowProofSaysWhenItShowsAChange(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	task := findingTaskID(t, s, f.FindingID)
	refs := ""
	for _, x := range [][4]string{ // id, method, path and status, body
		{"read", "GET", "/api/users/7 200", ""},
		{"search", "POST", "/api/users/search 200", `{"name":"x"}`},
		{"query", "POST", "/graphql 200", `{"query":"query Users { users { id } }"}`},
		{"mutation", "POST", "/graphql 200", `{"query":"mutation Rename { rename(id: 7) { id } }"}`},
		{"refused", "PUT", "/api/users/7 403", `{"name":"x"}`},
		{"deleted", "DELETE", "/api/users/7 200", ""},
	} {
		seedServerEvidenceFlow(t, s, task, x[0], []byte(verificationBody))
		path, status, _ := strings.Cut(x[2], " ")
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE exchanges SET method=?, url=?, status=?, req_len=? WHERE id=?`, []any{x[1], "http://evidence.local" + path, status, len(x[3]), x[0]}},
			{`UPDATE exchange_bodies SET req_head=?, resp_head=?, req_body=? WHERE id=?`, []any{x[1] + " " + path + " HTTP/1.1", "HTTP/1.1 " + status + " X", []byte(x[3]), x[0]}},
		} {
			if _, err := s.m.traffic.DB().Exec(q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		refs += fmt.Sprintf(`,{"traffic_id":%q,"role":"proof"}`, x[0])
	}
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[`+refs[1:]+`]}`); w.Code != 200 {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	tr, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]db.FindingTrafficBinding{}
	for _, b := range tr.Bindings {
		proof[b.Snapshot.SourceTrafficID] = b
	}
	const quote = "user admin: x7"
	for _, c := range []struct {
		id, quote string
		poe       int
		shown     bool
	}{
		{"a", quote, 2, true}, {"mutation", quote, 2, true}, {"deleted", quote, 2, true},
		{"a", quote, 1, false}, {"a", "user admin: x9", 2, false}, {"a", "x7", 2, false}, {"a", "", 2, false},
		{"read", quote, 2, false}, {"search", quote, 2, false}, {"query", quote, 2, false}, {"refused", quote, 2, false},
	} {
		b, ok := proof[c.id]
		if !ok {
			t.Fatalf("%s is not bound: %+v", c.id, tr.Bindings)
		}
		want := fmt.Sprintf("POE L%d below L3", c.poe)
		if c.shown {
			want = db.WriteShown
		}
		if got := s.lowProof(c.poe, []string{c.quote}, []db.FindingTrafficBinding{b}); got != want {
			t.Errorf("%s with %q at level %d: %q, want %q", c.id, c.quote, c.poe, got, want)
		}
	}
	msg, _ := updateReport(t, s, f.NodeID, `,"poe_level":2,"evidence_quotes":["`+quote+`"]`)
	if status, _, note, _ := storedVerification(t, s, f.FindingID); status != db.VerificationUnverified || note != db.WriteShown {
		t.Errorf("stored as %s %q: %s", status, note, msg)
	}
}
