package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
)

func TestBuildScopePolicy(t *testing.T) {
	rule := func(action, kind, pattern string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Action: action, Kind: kind, Pattern: pattern}
	}
	info := agent.SandboxRunInfo{
		ScopeDomains: []string{"shop.example.com", "wild.example.org", "example.net"},
		ScopeCIDRs:   []string{"198.51.100.0/24", "10.1.0.0/16", "169.254.0.0/16"},
		DenyRules: []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "admin.wild.example.org"},
			{Kind: "fuzzy_domain", Pattern: "internal"}, {Kind: "exact_ip", Pattern: "198.51.100.7"}},
	}
	rules := taskRules{
		allow: []db.AssetInterceptRule{rule("allow", "exact_domain", "shop.example.com"),
			rule("allow", "domain_suffix", "wild.example.org"),
			// Part of a wildcard such as api-*.example.edu: nobody approved it.
			rule("allow", "domain_suffix", "example.edu")},
		block: []db.AssetInterceptRule{rule("block", "fuzzy_url", "://wild.example.org"), rule("block", "fuzzy_url", ".example.net"),
			rule("block", "fuzzy_url", "shop.example.com/legal"), rule("block", "fuzzy_ip", "198.51.100.9")},
	}
	pins := []*db.TargetPin{
		{Host: "extra.example.info", Port: 443, Status: db.TargetPinActive, DecidedBy: "alice"},
		{Host: "model.example.info", Status: db.TargetPinActive, DecidedBy: db.DecidedByTurbo},
		{Host: "old.example.info", Status: db.TargetPinRevoked, DecidedBy: "alice"},
		{Host: "admin.wild.example.org", Status: db.TargetPinActive, DecidedBy: "alice"},
	}
	p, err := buildScopePolicy("7", info, rules, pins, []string{"oast.pro"}, scopeguard.Never(netip.MustParseAddr("10.1.2.3")))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port int
		want bool
	}{
		{"shop.example.com", 443, true},
		{"www.shop.example.com", 443, false}, // the program lists one host
		{"example.com", 443, false},
		{"api.wild.example.org", 443, true},
		{"a.b.wild.example.org", 8443, true},
		{"wild.example.org", 443, false}, // *.x does not cover x
		{"wild.example.org", 8443, false},
		{"admin.wild.example.org", 443, false},
		{"internal.wild.example.org", 443, false},
		{"notwild.example.org", 443, false},
		{"wild.example.org.example.info", 443, false},
		{"example.net", 443, true},
		{"www.example.net", 443, false}, // excluded below a listed host
		{"api-1.example.edu", 443, false},
		{"abc.oast.pro", 443, true},
		{"extra.example.info", 443, true},
		{"extra.example.info", 22, false},
		{"model.example.info", 443, false},
		{"old.example.info", 443, false},
		{"198.51.100.5", 443, true},
		{"198.51.100.7", 443, false},
		{"198.51.100.9", 443, false},
		{"203.0.113.5", 443, false},
		{"10.1.0.9", 80, true},
		{"10.1.2.3", 80, false},        // this container
		{"169.254.169.254", 80, false}, // cloud metadata, whatever the scope says
		{"127.0.0.1", 80, false},
	} {
		if err := p.CheckName(context.Background(), c.host, c.port); (err == nil) != c.want {
			t.Errorf("%s:%d: %v, want allowed=%v", c.host, c.port, err, c.want)
		}
	}
	for _, u := range []string{"https://shop.example.com/legal/a", "https://shop.example.com:443/legal", "http://shop.example.com:80/legal/a?x=1",
		"https://shop.example.com//legal/a", "https://shop.example.com/x/../legal/a", "https://shop.example.com/%6Cegal/a"} {
		if _, hit := p.BlockedURL(u); !hit {
			t.Errorf("the excluded address %s was let through", u)
		}
	}
	for _, u := range []string{"https://shop.example.com/", "https://shop.example.com/a/legal", "https://shop.example.com/a?next=/legal"} {
		if _, hit := p.BlockedURL(u); hit {
			t.Errorf("%s was blocked", u)
		}
	}
	if err := p.CheckURL(t.Context(), "https://shop.example.com/legal/a"); err == nil || !strings.Contains(err.Error(), "/legal/a is out of scope") {
		t.Errorf("CheckURL of an excluded address: %v", err)
	}
	// The payload of an open-redirect test names an excluded host; the request does not go there.
	if _, hit := p.BlockedURL("https://shop.example.com/go?u=https://www.example.net/"); hit {
		t.Error("an excluded host in a query string blocked the request")
	}
}

func TestNoHuntWithoutScopeGuard(t *testing.T) {
	t.Setenv(envScopeGuard, "")
	g, problem := StartScopeGuard("off", ExecPrivilege{}, "127.0.0.1:8788", ":8787")
	if g != nil || !strings.Contains(problem, "No run starts without it") {
		t.Fatalf("guard %v, problem %q", g, problem)
	}
	s := &Server{sandboxMode: "off"}
	WithScopeGuard(g, problem)(s)
	if err := s.checkSandboxReady(context.Background()); err == nil || !strings.Contains(err.Error(), "scope guard") {
		t.Errorf("creating a hunt: %v", err)
	}
	e := &Engine{guardProblem: func() string { return problem }, sandboxMode: "off"}
	e.Run(context.Background(), &Task{ID: "1"})
	if !e.IsPaused("1") || e.Started("1") {
		t.Error("a stored hunt was started")
	}

	t.Setenv(envScopeGuard, "off")
	if g, problem := StartScopeGuard("off", ExecPrivilege{}, "127.0.0.1:8788"); g != nil || problem != "" {
		t.Errorf("turned off: guard %v, problem %q", g, problem)
	}
	t.Setenv(envScopeGuard, "")
	if g, problem := StartScopeGuard(sandbox.ModeRequired, ExecPrivilege{}, "127.0.0.1:8788"); g != nil || problem != "" {
		t.Errorf("one container per hunt: guard %v, problem %q", g, problem)
	}
}

func TestGuardClosesTheCallbackListener(t *testing.T) {
	t.Setenv(oob.EnvHTTPAddr, " 127.0.0.1:8790")
	if got := enginePorts([]string{":8787", ""}); !slices.Equal(got, []uint16{8787, 8790}) {
		t.Errorf("closed to commands: %v, want 8787 and 8790", got)
	}
	t.Setenv(oob.EnvHTTPAddr, "")
	if got := enginePorts([]string{":8787", ""}); !slices.Equal(got, []uint16{8787}) {
		t.Errorf("without a listener: %v, want 8787", got)
	}
}

func TestExecDropKeepsFileGroup(t *testing.T) {
	_, args, err := execDropCommand(ExecPrivilege{Enabled: true, UID: 10001, GID: 10001, NetGID: 20003}, "npx", []string{"x"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); got != execDropArg+" 10001 20003,10001 -- npx x" {
		t.Errorf("got %q", got)
	}
}

func TestRefusalNote(t *testing.T) {
	if n := refusalNote(nil); n != "" {
		t.Errorf("nothing was refused: %q", n)
	}
	n := refusalNote([]scopeguard.Refusal{{Host: "outside.test", Port: 80, Reason: "r"}, {Host: "outside.test", Port: 443, Reason: "r"}})
	if strings.Count(n, "outside.test") != 1 || !strings.Contains(n, "out of scope") || !strings.Contains(n, "Do not try these hosts again") {
		t.Errorf("got %q", n)
	}
}

// A hunt that was paused, or a database that did not answer, says nothing about the
// host. An agent told that it is out of scope for good would give up a target.
func TestRefusalNoteOfAnUncheckedHost(t *testing.T) {
	n := refusalNote([]scopeguard.Refusal{{Host: "shop.test", Reason: "this hunt is paused", Unchecked: true}})
	if !strings.Contains(n, "shop.test: this hunt is paused") || strings.Contains(n, "out of scope") || strings.Contains(n, "final") {
		t.Errorf("got %q", n)
	}
	n = refusalNote([]scopeguard.Refusal{{Host: "shop.test", Reason: "p", Unchecked: true}, {Host: "outside.test", Reason: "r"}})
	if !strings.Contains(n, "outside.test is out of scope: r") || strings.Contains(n, "shop.test is out") {
		t.Errorf("got %q", n)
	}
}

// A dead host is no refusal: it stays a target, and the 502 is not its answer.
func TestRefusalNoteOfAHostThatIsDown(t *testing.T) {
	n := refusalNote([]scopeguard.Refusal{{Host: "legacy.test", Port: 8443, Reason: "connection refused", Unreached: true}, {Host: "outside.test", Port: 443, Reason: "r"}})
	if !strings.Contains(n, "neither an answer of the host nor a fault of the proxy.\n- legacy.test:8443: connection refused") ||
		strings.Contains(n, "legacy.test is out of scope") || !strings.Contains(n, "outside.test is out of scope: r") {
		t.Errorf("got %q", n)
	}
	// Another worker of the hunt asked for the dead host; a refusal concerns them all.
	both := []scopeguard.Refusal{{Host: "legacy.test", Port: 8443, Unreached: true}, {Host: "outside.test"}}
	if rs := refusalsFor(slices.Clone(both), `{"command":"curl https://shop.test/"}200`); len(rs) != 1 || rs[0].Host != "outside.test" {
		t.Errorf("for a command to another host: %+v", rs)
	}
	if rs := refusalsFor(slices.Clone(both), `{"command":"bash scan.sh"}legacy.test:8443 502`); len(rs) != 2 {
		t.Errorf("for a script that names it in its output: %+v", rs)
	}
}

// A chat agent has the same tools as a hunt's: without the guard it must not run either.
func TestNoChatWithoutScopeGuard(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"chat","goal":"`+gateTestGoal+`"}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	g.s.chatAgent = agent.NewChatAgent(newScopeProbeProvider(), "test-model", g.m.dir, nil, 10000)
	c, err := g.m.pg.CreateConversation("chat", "scope", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(c.ID) })

	g.s.scopeGuardProblem = "the scope guard could not be set up: no nft"
	if g.s.resolveChatAgent(c) != nil {
		t.Error("a chat got an agent")
	}
	if why := g.s.chatUnavailableReason(); !strings.Contains(why, "scope guard") {
		t.Errorf("reason = %q", why)
	}
	task, ok := g.m.Task(id)
	if !ok {
		t.Fatal("no task")
	}
	if _, _, err := g.s.startTaskChat(task, taskChatTurn{Message: "hello"}); err == nil || !strings.Contains(err.Error(), "scope guard") {
		t.Errorf("a message to the hunt's agent: %v", err)
	}
	g.s.scopeGuardProblem = ""
	if g.s.resolveChatAgent(c) == nil {
		t.Error("a chat got no agent although the guard is up")
	}
}

func TestEndedHuntReachesNothing(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"end","goal":"`+gateTestGoal+`","target_gate":true,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	owner := scopeguard.Owner{TaskID: n}
	p, err := g.s.scopePolicy(owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckName(t.Context(), "shop.acme.test", 443); err != nil {
		t.Errorf("the scope of a running hunt: %v", err)
	}
	if err := p.CheckName(t.Context(), "other.test", 443); err == nil {
		t.Error("a host outside the scope was let through")
	}
	g.s.engine.paused.Store(id, true)
	if _, err := g.s.scopePolicy(owner, nil); err == nil || !strings.Contains(err.Error(), "paused") {
		t.Errorf("a paused hunt: %v", err)
	}
	g.s.engine.paused.Delete(id)
	if err := g.m.SetTaskStatus(id, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.scopePolicy(owner, nil); err == nil || !strings.Contains(err.Error(), "ended") {
		t.Errorf("a finished hunt: %v", err)
	}
}

// A retest works in the scope of the hunt that found the bug, the hosts a person
// approved there included, also when that hunt has ended. A deleted hunt gives none.
func TestRetestHasTheScopeOfItsHunt(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"retest","goal":"`+gateTestGoal+`","target_gate":true,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	pg := g.m.pg
	if p, ok, err := pg.ResolveTargetRequest(openTargetRow(t, pg, db.TargetScopeRef{TaskID: n}, "pay.acme.test", "203.0.113.7"), true, "ARTEX", "192.0.2.1"); err != nil || !ok || p == nil {
		t.Fatalf("approve: %+v %v %v", p, ok, err)
	}
	fid, err := pg.AddFinding(n, 0, "idor", "another account's order", "high", "", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, conv, _, err := pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(conv.ID); _, _ = pg.DeleteFinding(fid) })
	if err := g.m.SetTaskStatus(id, "done"); err != nil {
		t.Fatal(err)
	}
	reach := func(want map[string]bool) {
		t.Helper()
		p, err := g.s.scopePolicy(scopeguard.Owner{ConversationID: conv.ID}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for host, ok := range want {
			if err := p.CheckName(t.Context(), host, 443); (err == nil) != ok {
				t.Errorf("%s: %v, want allowed=%v", host, err, ok)
			}
		}
	}
	reach(map[string]bool{"shop.acme.test": true, "pay.acme.test": true, "other.test": false})
	// Its requests are recorded for the hunt, so that it may delete what that one made.
	for o, want := range map[scopeguard.Owner]int64{{TaskID: n}: n, {ConversationID: conv.ID}: n, {ConversationID: conv.ID + 1000}: 0} {
		if got := g.s.huntOf(o); got != want {
			t.Errorf("the hunt of %s = %d, want %d", o.ID(), got, want)
		}
	}
	if err := pg.DeleteTask(n); err != nil {
		t.Fatal(err)
	}
	reach(map[string]bool{"shop.acme.test": false, "pay.acme.test": false})
}

// A chat reaches behind the guard only what a person approved, and the page that makes it
// has no switch for the target gate. So it asks without one; a retest follows its hunt.
func TestChatBehindTheGuardAsksForItsHosts(t *testing.T) {
	g := newGateServer(t)
	_, retest := g.retestOf(t)
	retest.TargetGate = false
	chat, err := g.m.pg.CreateConversationGated("pentest", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(chat.ID) })
	if g.s.chatAsks(chat) {
		t.Error("a chat asks although nothing holds it back")
	}
	agent.SetNetworkGuard(&agent.NetworkGuard{})
	defer agent.SetNetworkGuard(nil)
	if !g.s.chatAsks(chat) || g.s.chatAsks(retest) {
		t.Errorf("behind the guard: chat %v, retest %v, want true and false", g.s.chatAsks(chat), g.s.chatAsks(retest))
	}
}

// The original opens a proxy without a password for the browser of a hunt. It would lead
// past the guard: every run reaches this address.
func TestNoOpenBrowserProxyBehindTheGuard(t *testing.T) {
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close(); agent.SetNetworkGuard(nil) })
	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	for _, guarded := range []bool{false, true} {
		if guarded {
			agent.SetNetworkGuard(&agent.NetworkGuard{})
		}
		bp, err := s.browserProxyForTask("42")
		if err != nil || (bp == nil) != guarded {
			t.Errorf("guard %t: proxy %v, %v", guarded, bp, err)
		}
		if bp != nil {
			_ = bp.Close()
		}
	}
}

// What Turbo approved for an agent opens nothing behind the guard, and neither does an
// allow rule: only what a person put into the scope does.
func TestTurboScopeOpensNothingBehindTheGuard(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"turbo","goal":"`+gateTestGoal+`","target_gate":true,"turbo":true,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"shop.acme.test", "pay.acme.test"} { // the program lists these two hosts, not what is below them
		if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", `{"enabled":true,"action":"allow","kind":"exact_domain","pattern":"`+host+`"}`); code >= 300 {
			t.Fatalf("rule: %d %v", code, out)
		}
	}
	if ts, err := g.m.pg.Assets().AddAgentScope(n, "subdomain", "www.shop.acme.test", "seen", "agent"); err != nil || !ts.ApprovedByOperator || ts.Source != db.DecidedByTurbo {
		t.Fatalf("Turbo did not approve it: %+v %v", ts, err)
	}
	p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: n}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, ok := range map[string]bool{"shop.acme.test": true, "www.shop.acme.test": false, "pay.acme.test": false} {
		if err := p.CheckName(t.Context(), host, 443); (err == nil) != ok {
			t.Errorf("%s: %v, want allowed=%v", host, err, ok)
		}
	}
	// Without the guard, in a sandbox of its own, they open their hosts as in the original.
	info, err := taskSandboxRunInfoChecked(g.m.pg, g.m.dir, id)
	if err != nil || !slices.Contains(info.ScopeDomains, "www.shop.acme.test") || !slices.Contains(info.ScopeDomains, "=pay.acme.test") {
		t.Errorf("the sandbox gets %v (%v)", info.ScopeDomains, err)
	}
}

// A request of RawHTTP or RaceHTTP passes the recording proxy by, so it is checked like
// one of the proxy's before it goes out.
func TestCheckRaw(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"raw","goal":"`+gateTestGoal+`","target_gate":true,"turbo":false,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}],`+
		`"identity":{"headers":[{"name":"X-Bug-Bounty","value":"hunter-7"}],"per_second":4}}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", `{"enabled":true,"action":"block","kind":"fuzzy_url","pattern":"shop.acme.test/legal"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	owner := scopeguard.Owner{TaskID: n}
	p, err := g.s.scopePolicy(owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	intercept.SetIdentify(g.s.identify)
	t.Cleanup(func() { intercept.SetIdentify(nil) })
	for _, c := range []struct {
		url, host string
		total     int
		refused   string // part of the reason, "" = sent
	}{
		{"https://shop.acme.test/a", "shop.acme.test", 1, ""},
		{"https://shop.acme.test/a", "admin.internal", 4, ""}, // a virtual host of the same server
		{"https://other.example/a", "other.example", 1, "other.example"},
		{"https://shop.acme.test/legal/terms", "shop.acme.test", 1, "/legal/terms"},
		{"https://shop.acme.test/a", "check.invalid", 1, ""}, // what the refusal below names
		{"https://shop.acme.test/a", "www.example.org", 1, "such as check.invalid"},
		{"https://shop.acme.test/a", "shop.acme.test", 5, "4 requests a second"},
	} {
		h := http.Header{"Host": {c.host}}
		err := g.s.checkRaw(t.Context(), owner, p, "GET", c.url, h, nil, c.total)
		if c.refused == "" && (err != nil || h.Get("X-Bug-Bounty") != "hunter-7") {
			t.Errorf("%+v: %v, headers %v", c, err, h)
		}
		if c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// What a rewrite rule or a hook makes of a WebFetch is held to the hunt it runs for.
func TestRewrittenWebFetchStaysInScope(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"rewritten","goal":"`+gateTestGoal+`","scope":[{"kind":"ip","value":"203.0.113.7","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", `{"enabled":true,"action":"block","kind":"fuzzy_url","pattern":"203.0.113.7/legal"}`); code >= 300 {
		t.Fatalf("rule: %d %v", code, out)
	}
	check := g.s.checkRewritten(nil)
	for _, c := range []struct{ owner, url, refused string }{
		{"task-" + id, "http://203.0.113.7/a", ""},
		{id + ".signature", "http://203.0.113.7/a", ""}, // as in the signed mark of a task
		{"task-" + id, "http://203.0.113.7/legal/terms", "/legal/terms"},
		{"task-" + id, "http://203.0.113.8/a", "203.0.113.8"},
		{"task-999999999", "http://203.0.113.7/a", "no longer exists"},
		{"chat-0", "http://203.0.113.7/a", "no hunt or chat"},
	} {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		err = check(t.Context(), c.owner, "GET", u, http.Header{}, nil)
		if (err == nil) != (c.refused == "") || err != nil && !strings.Contains(err.Error(), c.refused) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// With example.com.br in scope too, AutoAR ends the rules for example.com with what
// follows the host. They are still about the host: also without a request to look at.
func TestScopePolicyHostRulesWithAnEnd(t *testing.T) {
	rule := func(action, kind, pattern string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Action: action, Kind: kind, Pattern: pattern}
	}
	p, err := buildScopePolicy("7", agent.SandboxRunInfo{ScopeDomains: []string{"example.com", "example.com.br"}},
		taskRules{allow: []db.AssetInterceptRule{rule("allow", "domain_suffix", "example.com"), rule("allow", "exact_domain", "example.com.br")},
			block: []db.AssetInterceptRule{rule("block", "fuzzy_url", "://example.com/"), rule("block", "fuzzy_url", "://example.com:"),
				rule("block", "fuzzy_url", "://api-")}}, nil, nil, nil) // the program excludes api-*.example.com
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"example.com": false, "www.example.com": true, "example.com.br": true,
		"api-9.example.com": false, "www.api-9.example.com": true} {
		for _, port := range []int{0, 22, 443} {
			if err := p.CheckName(t.Context(), host, port); (err == nil) != want {
				t.Errorf("%s:%d: %v, want allowed=%v", host, port, err, want)
			}
		}
	}
	if p.BlockedURL != nil {
		if _, hit := p.BlockedURL("https://www.example.com/go?u=https://example.com/"); hit {
			t.Error("an excluded host in a query string blocked the request")
		}
	}
}

// Ghidra answers everybody who reaches it, and holds the files of every hunt. A network
// in scope does not open it, also when it started after the guard.
func TestNoScopeOpensTheHelpers(t *testing.T) {
	g := newGateServer(t)
	never := scopeguard.Never(g.s.ownAddrs()...)
	t.Setenv("ARTEX_GHIDRA_URL", "http://192.0.2.9:9090")
	t.Setenv("ARTEX_JEPA_URL", "http://192.0.2.10:8790")
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"lab","goal":"`+gateTestGoal+`","scope":[{"kind":"cidr","value":"192.0.2.0/24","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	p, err := g.s.scopePolicy(scopeguard.Owner{TaskID: n}, never)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{"192.0.2.8": true, "192.0.2.9": false, "192.0.2.10": false} {
		if err := p.CheckName(t.Context(), host, 9090); (err == nil) != want {
			t.Errorf("%s: %v, want allowed=%v", host, err, want)
		}
	}
}

// Of the hosts the guard refuses, one that an allow rule covers is put to the
// operator, once and without a call that waits; approved, it is in scope.
func TestRefusedHostOfAPatternIsPutToTheOperator(t *testing.T) {
	g := newGateServer(t)
	_, made := g.do(t, "POST", "/api/tasks", `{"description":"ask","goal":"`+gateTestGoal+`","target_gate":true,"turbo":false,"scope":[{"kind":"subdomain","value":"shop.acme.test","reason":"program"}]}`)
	id, _ := made["id"].(string)
	g.cleanupTask(t, id)
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{`{"enabled":true,"action":"allow","kind":"domain_suffix","pattern":"pattern.test"}`, `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"no.pattern.test"}`} {
		if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", r); code >= 300 {
			t.Fatalf("rule %s: %d %v", r, code, out)
		}
	}
	owner, asks := scopeguard.Owner{TaskID: n}, &scopeAsks{}
	var refused []scopeguard.Refusal
	for _, r := range []scopeguard.Refusal{
		{Host: "api-1.pattern.test", Port: 443}, {Host: "api-1.pattern.test", Port: 443},
		{Host: "no.pattern.test", Port: 443}, {Host: "attacker.test", Port: 80}, {Host: "203.0.113.9", Port: 80},
		{Host: "api-2.pattern.test", Port: 443, Background: true},
	} {
		refused = append(refused, r)
		g.s.askForHost(asks, owner, r)
	}
	pending, err := g.m.pg.ListPendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range pending {
		if p.TaskID != nil && *p.TaskID == id {
			found++
			if !strings.Contains(p.Reason, "api-1.pattern.test") {
				t.Errorf("asked about %q", p.Reason)
			}
		}
	}
	if found != 1 {
		t.Errorf("%d requests, want 1", found)
	}
	note := asks.note(owner, refused)
	final, open, _ := strings.Cut(note, "[Scope guard] Nothing was sent to ")
	if strings.Contains(final, "api-1.") || !strings.Contains(final, "attacker.test") || !strings.HasPrefix(open, "api-1.pattern.test") {
		t.Errorf("note: %s", note)
	}
}

// A retest asks like its hunt, in its own chat, where the finding page points to. It
// waits for the answer and asks for a host only once.
func TestRefusedHostOfARetestIsPutToTheOperator(t *testing.T) {
	g := newGateServer(t)
	hunt, conv := g.retestOf(t)
	pg, id := g.m.pg, strconv.FormatInt(hunt, 10)
	for _, r := range []string{`{"enabled":true,"action":"allow","kind":"domain_suffix","pattern":"pattern.test"}`, `{"enabled":true,"action":"block","kind":"exact_domain","pattern":"no.pattern.test"}`} {
		if code, out := g.do(t, "POST", "/api/tasks/"+id+"/intercept-rules", r); code >= 300 {
			t.Fatalf("rule %s: %d %v", r, code, out)
		}
	}
	r, err := pg.FindingRetestForConversation(t.Context(), conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	owner, asks := scopeguard.Owner{ConversationID: conv.ID}, &scopeAsks{}
	refuse := func(host string) []scopeguard.Refusal {
		out := scopeguard.Refusal{Host: host, Port: 443, Reason: "no scope row covers it"}
		g.s.askForHost(asks, owner, out)
		return []scopeguard.Refusal{out}
	}
	asked := func() (out []int64) {
		t.Helper()
		pending, err := pg.ListPendingIntercepts()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pending {
			if p.ConversationID != nil && *p.ConversationID == conv.ID {
				out = append(out, p.ID)
			}
		}
		return out
	}
	refuse("api-0.pattern.test")
	if n := len(asked()); n != 0 {
		t.Fatalf("%d requests of a retest that does not run", n)
	}
	if _, err := pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"no.pattern.test", "attacker.test"} {
		if note := g.s.refusals(t.Context(), asks, nil, owner, refuse(host)); !strings.Contains(note, host+" is out of scope") || len(asked()) != 0 {
			t.Errorf("%s: %d requests, %s", host, len(asked()), note)
		}
	}
	for i, c := range []struct {
		approve    bool
		note, then string
	}{
		{true, "Run the command again", ""},
		{false, "is out of scope", "is out of scope"},
	} {
		host := "api-" + strconv.Itoa(i+1) + ".pattern.test"
		rs := refuse(host)
		open := asked()
		if len(open) != 1 {
			t.Fatalf("%s: %d requests, want 1", host, len(open))
		}
		if page := retestRequest(g.s.listFindingRetests, "GET", r.FindingID, "").Body.String(); !strings.Contains(page, `"waits_for":["`+host+`:443"]`) {
			t.Errorf("the finding page: %s", page)
		}
		note := make(chan string, 1)
		go func() { note <- g.s.refusals(t.Context(), asks, nil, owner, rs) }()
		select {
		case n := <-note:
			t.Fatalf("%s: did not wait for the operator: %s", host, n)
		case <-time.After(100 * time.Millisecond):
		}
		if _, _, err := pg.ResolveTargetRequest(open[0], c.approve, "ARTEX", "192.0.2.1"); err != nil {
			// The name of a test does not resolve, so the approval has no address to pin.
			if _, err = pg.ResolveInterceptBy(open[0], "allowed", "allow", "", "human", "ARTEX", ""); err != nil {
				t.Fatal(err)
			}
		}
		if n := <-note; !strings.Contains(n, host) || !strings.Contains(n, c.note) {
			t.Errorf("%s: %s", host, n)
		}
		if c.then != "" {
			if n := g.s.refusals(t.Context(), asks, nil, owner, rs); !strings.Contains(n, c.then) || len(asked()) != 0 {
				t.Errorf("%s once more: %s", host, n)
			}
		}
	}

	// Stopped while it waits, and nothing stays open after its end.
	rs := refuse("api-3.pattern.test")
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if n := g.s.refusals(ctx, asks, nil, owner, rs); !strings.Contains(n, "has not decided") {
		t.Errorf("a stopped retest: %s", n)
	}
	start := time.Now()
	if n := g.s.refusals(t.Context(), asks, nil, owner, rs); !strings.Contains(n, "has not decided") || time.Since(start) > time.Second {
		t.Errorf("waited again for %v: %s", time.Since(start), n)
	}
	g.s.finishRetest(r.ID, "stopped", "")
	if err := pg.CloseRetestRequests(conv.ID); err != nil {
		t.Fatal(err)
	}
	refuse("api-4.pattern.test")
	if n := len(asked()); n != 0 {
		t.Errorf("%d requests after the end of the retest", n)
	}
}

// A chat without a hunt asks a person for the hosts the guard would refuse, whatever
// the exemption list says, and for none that it lets through.
func TestChatAsksForWhatTheGuardRefuses(t *testing.T) {
	t.Setenv(envScopeAllowHosts, "tools.acme.test,oast.acme.test")
	g := newGateServer(t)
	g.s.scopeGuard = &scopeguard.Guard{}
	g.s.startScopeGuard()
	t.Cleanup(func() { g.s.scopeGuard = nil; g.s.startScopeGuard() })
	pg := g.m.pg
	list, raw, err := pg.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetSetting(db.SettingTargetExemptHosts, raw) })
	with, _ := json.Marshal(append(list, db.TargetExemption{Host: "packages.acme.test", Port: 443}))
	if err := pg.SetSetting(db.SettingTargetExemptHosts, string(with)); err != nil {
		t.Fatal(err)
	}
	chat, err := pg.CreateConversationGated("chat", "no hunt", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteConversation(chat.ID) })
	if p, ok, err := pg.ResolveTargetRequest(openTargetRow(t, pg, db.TargetScopeRef{ConversationID: chat.ID}, "pay.acme.test", "203.0.113.7"), true, "ARTEX", "192.0.2.1"); err != nil || !ok || p == nil {
		t.Fatalf("approve: %+v %v %v", p, ok, err)
	}
	scope := intercept.TargetScope{ConversationID: chat.ID, Enabled: func() bool { return true }, WaitBound: time.Minute, Interceptor: g.m.interceptor}
	for command, want := range map[string]string{
		"curl https://tools.acme.test/x":                       "",
		"curl https://abc.oast.acme.test/x":                    "",
		"curl https://pay.acme.test/x":                         "",
		"curl http://127.0.0.1:8000/x":                         "",
		"curl http://localhost:8000/x":                         "",
		"curl https://packages.acme.test/x":                    "packages.acme.test",
		"curl https://example.com/x":                           "example.com",
		"curl https://tools.acme.test/ https://b.example.com/": "b.example.com",
	} {
		input, _ := json.Marshal(map[string]string{"command": command})
		reqs, res := g.m.interceptor.CheckTargets(t.Context(), scope, "Bash", input)
		got := ""
		for _, r := range reqs {
			got += r.Host
		}
		if res.Code != "" || got != want {
			t.Errorf("%s: asks for %q %+v, want %q", command, got, res, want)
		}
	}
}

// A hunt types and runs what it likes in the open page of its own browser: the guard
// decides where that connects, and no person is asked. A browser that an admin entered
// under the same name runs elsewhere, and its calls are read as before.
func TestHuntWritesHostsIntoItsBrowserUnasked(t *testing.T) {
	g := newGateServer(t)
	g.s.scopeGuard = &scopeguard.Guard{}
	g.s.startScopeGuard()
	t.Cleanup(func() { g.s.scopeGuard = nil; g.s.startScopeGuard() })
	if _, err := g.m.pg.Exec(`BEGIN; DELETE FROM mcp_servers WHERE name='browser'; INSERT INTO mcp_servers(name,transport,command,args,enabled)
VALUES('browser','stdio','npx','["@playwright/mcp"]',true); COMMIT`); err != nil {
		t.Fatal(err)
	}
	scope := intercept.TargetScope{TaskID: g.newTask(t, db.TaskCreateOptions{}).ID, Enabled: func() bool { return true }, WaitBound: time.Minute, Interceptor: g.m.interceptor}
	asks := func(tool, params string) int {
		t.Helper()
		reqs, res := g.m.interceptor.CheckTargets(t.Context(), scope, "ExecuteExtraTool", []byte(`{"tool_name":"mcp__browser__browser_`+tool+`","params":`+params+`}`))
		if res.Code != "" {
			t.Fatalf("%s: %+v", tool, res)
		}
		return len(reqs)
	}
	const typed = `{"target":"e5","text":"https://made-up.invalid/"}`
	if n := asks("type", typed); n != 0 {
		t.Errorf("typing an address asks a person %d times", n)
	}
	if n := asks("navigate", `{"url":"https://made-up.invalid/"}`); n != 1 {
		t.Errorf("opening it asks %d times, want 1", n)
	}
	if _, err := g.m.pg.Exec(`UPDATE mcp_servers SET transport='http', url='https://browser.example.com/mcp' WHERE name='browser'`); err != nil {
		t.Fatal(err)
	}
	if n := asks("type", typed); n != 1 {
		t.Errorf("a browser elsewhere asks %d times, want 1", n)
	}
}

// A scope row that opens one port of a host opens no other one, and what names no port, such
// as a DNS lookup, passes.
func TestScopePolicyOfOnePort(t *testing.T) {
	p, err := buildScopePolicy("7", agent.SandboxRunInfo{ScopeDomains: []string{"example.com:8443", "alone.example.org:8443", "=one.example.net:81"},
		ScopeCIDRs: []string{"198.51.100.7/32:8080", "10.1.0.0/16:443"}},
		taskRules{allow: []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "alone.example.org"}}},
		[]*db.TargetPin{{Host: "example.com", Port: 9000, Status: db.TargetPinActive, DecidedBy: "alice"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		port int
		want bool
	}{
		{"example.com", 8443, true}, {"example.com", 443, false}, {"example.com", 9000, true}, {"example.com", sandbox.AnyPort, true},
		{"www.example.com", 8443, true}, {"www.example.com", 9000, false},
		{"alone.example.org", 8443, true}, {"www.alone.example.org", 8443, false},
		{"one.example.net", 81, true}, {"one.example.net", 80, false}, {"www.one.example.net", sandbox.AnyPort, false},
		{"198.51.100.7", 8080, true}, {"198.51.100.7", 22, false}, {"198.51.100.7", sandbox.AnyPort, true},
		{"other.example.edu", sandbox.AnyPort, false},
	} {
		if err := p.CheckName(t.Context(), tc.host, tc.port); (err == nil) != tc.want {
			t.Errorf("%s:%d: %v, want allowed=%v", tc.host, tc.port, err, tc.want)
		}
	}
	if a := netip.MustParseAddr("10.1.2.3"); !p.AddrAllowed(a, 443) || p.AddrAllowed(a, 22) || !p.AddrAllowed(a, sandbox.AnyPort) {
		t.Error("a private address is not held to its port")
	}
	if below, alone := p.PortHosts(); !slices.Equal(below, []string{"example.com"}) || !slices.Equal(alone, []string{"alone.example.org", "one.example.net"}) {
		t.Errorf("hosts with a port: %q and %q", below, alone)
	}
}
