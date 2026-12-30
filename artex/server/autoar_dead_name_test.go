package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

type failingNames struct{}

func (failingNames) Name() string { return "failing" }

func (failingNames) LookupIPs(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("server misbehaving")
}

// A click on Allow for a name that has no address is answered in plain words, and no request is
// left that nobody can close.
func TestAllowSaysWhatBecameOfADeadName(t *testing.T) {
	g := newGateServer(t)
	g.m.interceptor.SetResolver(failingNames{})
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	for _, c := range []struct {
		host, says, status string
		code               int
	}{
		{"x", "This request is closed now, and the hunt goes on without it.", "denied", 409},
		{"app.example.com", "The request stays open: Allow tries again, Deny closes it.", "pending", 422},
	} {
		id, created, err := g.m.pg.FindOrCreateTargetRequest(db.TargetRequest{
			Scope: taskRef(t, task), Host: c.host, Port: 443, AgentName: "worker", ToolName: "RawHTTP", Reason: "not approved",
			Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Kind: "domain", Host: c.host, Port: 443, Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("request for %s: created %v, %v", c.host, created, err)
		}
		path := fmt.Sprintf("/api/intercept/pending/%d/decide", id)
		code, body := g.do(t, "POST", path, `{"decision":"allowed"}`)
		if says, _ := body["error"].(string); code != c.code || !strings.HasPrefix(says, "Nothing was opened: ") || !strings.HasSuffix(says, c.says) {
			t.Errorf("Allow for %s: %d %v", c.host, code, body)
		}
		if row, err := g.m.pg.GetInterceptPending(id); err != nil || row == nil || row.Status != c.status {
			t.Errorf("%s after Allow: %+v, %v, want %s", c.host, row, err, c.status)
		}
		if c.status == "pending" {
			if code, body := g.do(t, "POST", path, `{"decision":"denied"}`); code != 200 {
				t.Errorf("Deny for %s: %d %v", c.host, code, body)
			}
		}
	}
	if left, err := g.m.pg.ListTargetPins(taskRef(t, task)); err != nil || len(left) != 0 {
		t.Errorf("pins %+v, %v", left, err)
	}
}
