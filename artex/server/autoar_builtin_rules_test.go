package server

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
)

// A hunt reaches the government and education hosts that its own allow rules name, and no
// other: not one that its scope rows or a person's approval would let in. A retest works like
// the hunt that found the bug; another chat has no such host.
func TestAHuntReachesTheGovernmentHostsItsScopeNames(t *testing.T) {
	g := newGateServer(t)
	pg := g.m.pg
	hunt, retest := g.retestOf(t)
	as := pg.Assets()
	for _, r := range []struct {
		action, kind, pattern string
		enabled               bool
	}{
		{"allow", "domain_suffix", "agency.gov", true},
		{"allow", "exact_domain", "www.college.edu", true},
		{"allow", "domain_suffix", "gov", true},
		{"allow", "domain_suffix", "off.gov", false},
		{"block", "domain_suffix", "secret.agency.gov", true},
		{"block", "fuzzy_domain", ".edu.cn", true}, // the text of a built-in rule
		{"allow", "domain_suffix", "school.edu.cn", true},
		{"allow", "fuzzy_domain", ".state.gov", true}, // as AutoAR sends "api-*.state.gov" and a host of it
		{"allow", "exact_domain", "api-1.state.gov", true},
	} {
		if _, err := as.CreateTaskInterceptRule(hunt, r.action, r.kind, r.pattern, "", r.enabled); err != nil {
			t.Fatal(err)
		}
	}
	hosts := map[string]bool{"agency.gov": true, "api.agency.gov": true, "www.college.edu": true,
		"college.edu": false, "other.gov": false, "myagency.gov": false, "off.gov": false, "secret.agency.gov": false,
		"agency.gov.evil.example": false, "school.edu.cn": false,
		"api-1.state.gov": true, "api-2.state.gov": false, "x.api-1.state.gov": false}
	chat, err := pg.CreateConversation("chat", "assistant", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(chat.ID) })
	for host := range hosts { // every other way in is open
		if _, err := as.AddOperatorScope(hunt, "root_domain", host, "a person"); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`INSERT INTO target_pins(task_id, conversation_id, host, port, pinned_ips, decided_by)
			SELECT task, conversation, $4, 0, '{203.0.113.7}', 'alice' FROM (VALUES ($1::bigint, NULL::bigint), (NULL, $2::bigint), (NULL, $3::bigint)) AS who(task, conversation)`,
			hunt, retest.ID, chat.ID, host); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM target_pins WHERE conversation_id IN ($1,$2)`, retest.ID, chat.ID) })

	id := strconv.FormatInt(hunt, 10)
	guard := func(o scopeguard.Owner) func(string) bool {
		return func(host string) bool {
			p, err := g.s.scopeOf(o, nil)
			if err != nil {
				t.Fatal(err)
			}
			return p.CheckName(t.Context(), host, 443) == nil
		}
	}
	gate := func(scope intercept.TargetScope) func(string) bool {
		scope.Enabled, scope.Interceptor = func() bool { return true }, g.m.interceptor
		return func(host string) bool {
			err := intercept.LookupAllowed(intercept.WithTargetScope(t.Context(), scope), host)
			if err != nil && !strings.Contains(err.Error(), "an asset rule blocks it") {
				t.Errorf("%s is refused for something else: %v", host, err)
			}
			return err == nil
		}
	}
	info := taskSandboxRunInfo(pg, t.TempDir(), id)
	places := map[string]func(host string) bool{
		"scope guard":         guard(scopeguard.Owner{TaskID: hunt}),
		"scope guard, retest": guard(scopeguard.Owner{ConversationID: retest.ID}),
		"scope guard, chat":   guard(scopeguard.Owner{ConversationID: chat.ID}),
		"target gate":         gate(intercept.TargetScope{TaskID: id}),
		"target gate, retest": gate(intercept.TargetScope{ConversationID: retest.ID}),
		"target gate, chat":   gate(intercept.TargetScope{ConversationID: chat.ID}),
		"network_access": func(host string) bool {
			rules, err := info.NetworkAccessRules(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			_, _, hit := db.MatchAssetInterceptRules(rules, []string{host}, nil, nil)
			return !hit
		},
		"sandbox": func(host string) bool {
			p, err := sandbox.NewEgressPolicy(id, info.ScopeDomains, nil, nil)
			if err == nil {
				err = p.SetDeny(info.DenyRules)
			}
			if err != nil {
				t.Fatal(err)
			}
			return p.CheckName(t.Context(), host, 443) == nil
		},
		"health probe": func(host string) bool {
			blocked, err := g.s.probeTargetBlocked(t.Context(), id, host, 443, "203.0.113.7", 443, "https")
			if err != nil {
				t.Fatal(err)
			}
			return !blocked
		},
	}
	for name, allowed := range places {
		for host, want := range hosts {
			want = want && !strings.HasSuffix(name, "chat")
			if got := allowed(host); got != want {
				t.Errorf("%s: %s allowed=%v, want %v", name, host, got, want)
			}
		}
	}

	// A probe goes to the host and to where it is sent instead.
	if blocked, err := g.s.probeTargetBlocked(t.Context(), id, "agency.gov", 443, "other.gov", 443, "https"); err != nil || !blocked {
		t.Errorf("a probe of agency.gov reaches other.gov: %v", err)
	}
}

// A government host of a pattern is put to the operator, as any other, when an allow rule names
// it. Approved, it is open alone.
func TestGovernmentHostOfAPatternIsPutToTheOperator(t *testing.T) {
	g := newGateServer(t)
	g.m.interceptor.SetResolver(&countingResolver{}) // no answer is no proof that a name is gone
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"ask","goal":"`+gateTestGoal+`","target_gate":true,"turbo":false,"scope":[{"kind":"subdomain","value":"agency.gov","reason":"program"}],
		"intercept_rules":[{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"agency.gov"},{"enabled":true,"action":"allow","kind":"fuzzy_domain","pattern":".agency.gov"},
		{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"api-1.agency.gov"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	owner := scopeguard.Owner{TaskID: n}
	open := func() (out []string) {
		p, err := g.s.scopeOf(owner, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"agency.gov", "api-1.agency.gov", "x.api-1.agency.gov", "api-2.agency.gov", "www.agency.gov"} {
			if p.CheckName(t.Context(), host, 443) == nil {
				out = append(out, host)
			}
		}
		return out
	}
	if got := strings.Join(open(), " "); got != "agency.gov" {
		t.Errorf("open before the approval: %s", got)
	}
	asks := &scopeAsks{}
	for _, host := range []string{"api-1.agency.gov", "api-2.agency.gov"} {
		g.s.askForHost(asks, owner, scopeguard.Refusal{Host: host, Port: 443})
		if _, asked := asks.open.Load(askKey(owner, host)); asked != (host == "api-1.agency.gov") {
			t.Errorf("%s: asked=%v", host, asked)
		}
	}
	if _, err := g.m.pg.Assets().AddOperatorScope(n, "subdomain", "api-1.agency.gov", "a person"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(open(), " "); got != "agency.gov api-1.agency.gov" {
		t.Errorf("open after the approval: %s", got)
	}
}
