package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStateTwinSuggestedProbeAllCandidateKinds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	const (
		aliceJWT       = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSJ9.aliceSigSecret123456"
		bobJWT         = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2IifQ.bobSigSecret987654"
		aliceCookie    = "ALICE_VAULT_SECRET_COOKIE_111111"
		bobCookie      = "BOB_VAULT_SECRET_COOKIE_222222"
		foreignCookie  = "FOREIGN_VAULT_SECRET_COOKIE_333333"
		secretPassword = "SuperSecretPassword!99"
	)

	// Host 1 (single.test): single actor, 0 jars -> workflow_step_skip uses RawHTTP;
	// race_window_candidate uses RaceHTTP (Concurrency=8); mass_assignment_candidate uses RawHTTP (CandidateFields);
	// passive GET-only lifecycle gets SuggestedProbe == nil.
	singleAuth := http.Header{"Authorization": {"Bearer " + aliceJWT}, "Content-Type": {"application/json"}}
	createOrd := seedStateExchange(t, tr, "1", "POST", "https://api.single.test/v1/orders",
		singleAuth, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	jumpOrd := seedStateExchange(t, tr, "1", "PATCH", "https://api.single.test/v1/orders/ord_1",
		singleAuth, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))

	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/wallets/wal_1",
		singleAuth, nil, 200, nil, []byte(`{"wallet_id":"wal_1","balance":100}`))
	withdrawEx := seedStateExchange(t, tr, "1", "POST", "https://api.single.test/v1/wallets/wal_1/withdraw",
		singleAuth, []byte(`{"amount":25}`),
		200, nil, []byte(`{"wallet_id":"wal_1","balance":75}`))

	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/users/7",
		singleAuth, nil, 200, nil,
		[]byte(`{"id":7,"name":"alice","role":"member","is_admin":false,"credits":5,"password_hash":"`+secretPassword+`"}`))
	patchUserEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.single.test/v1/users/7",
		singleAuth, []byte(`{"name":"alice2"}`),
		200, nil, []byte(`{"id":7,"name":"alice2","role":"member","is_admin":false,"credits":5}`))

	// Passive read-only GET lifecycle on /v1/tickets -> no SuggestedProbe.
	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/tickets/tkt_1",
		singleAuth, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"draft"}`))
	seedStateExchange(t, tr, "1", "GET", "https://api.single.test/v1/tickets/tkt_1",
		singleAuth, nil, 200, nil, []byte(`{"ticket_id":"tkt_1","status":"completed"}`))

	// Host 2 (multi.test): two actors + two live SessionVault jars (+ one out-of-scope jar).
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "alice_jar", Jar: "normal", Sites: []string{"api.multi.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: aliceCookie, Domain: "api.multi.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_jar", Jar: "incognito", Sites: []string{"*.multi.test"},
		Tokens: []SessionToken{{Host: "api.multi.test", Name: "Authorization", Value: "Bearer " + bobCookie}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "foreign_jar", Jar: "normal", Sites: []string{"other.invalid"},
		Cookies: []SessionCookie{{Name: "sid", Value: foreignCookie, Domain: "other.invalid", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	multiAlice := http.Header{"Authorization": {"Bearer " + aliceJWT}, "Content-Type": {"application/json"}}
	multiBob := http.Header{"Authorization": {"Bearer " + bobJWT}, "Content-Type": {"application/json"}}
	multiCreate := seedStateExchange(t, tr, "1", "POST", "https://api.multi.test/v1/orders",
		multiAlice, []byte(`{"item":"desk"}`),
		201, nil, []byte(`{"order_id":"ord_9","status":"draft"}`))
	multiBobMut := seedStateExchange(t, tr, "1", "PATCH", "https://api.multi.test/v1/orders/ord_9",
		multiBob, []byte(`{"status":"approved"}`),
		200, nil, []byte(`{"order_id":"ord_9","status":"approved"}`))

	singleRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "single.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("single StateTwin: %v", err)
	}
	multiRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "multi.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("multi StateTwin: %v", err)
	}

	// Secret/PII exclusion across both reports.
	for name, rep := range map[string]StateTwinReport{"single": singleRep, "multi": multiRep} {
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		s := string(raw)
		for _, forbidden := range []string{aliceJWT, bobJWT, aliceCookie, bobCookie, foreignCookie, secretPassword, "foreign_jar"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("%s report leaked forbidden secret/jar %q: %s", name, forbidden, s)
			}
		}
	}

	var sawSingleSkip, sawRace, sawMassAssign, sawPassiveNil bool
	for _, c := range singleRep.Candidates {
		switch {
		case c.Kind == "workflow_step_skip" && c.Subtype == "direct_terminal_jump" && c.SampleID == jumpOrd:
			sawSingleSkip = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("workflow_step_skip missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RawHTTP" || p.ExchangeID != jumpOrd || p.Route != "PATCH /v1/orders/{id}" || p.Objective == "" {
				t.Errorf("single-actor workflow_step_skip SuggestedProbe = %+v", p)
			}
			if !slices.Equal(p.RelatedIDs, []string{createOrd}) {
				t.Errorf("workflow_step_skip RelatedIDs = %v, want [%s]", p.RelatedIDs, createOrd)
			}
			if len(p.SessionJars) != 0 || p.Concurrency != 0 || len(p.CandidateFields) != 0 {
				t.Errorf("unexpected extra fields on single workflow_step_skip probe: %+v", p)
			}

		case c.Kind == "workflow_step_skip" && c.Subtype == "multi_step_lifecycle" && c.RoutePattern == "/v1/tickets":
			sawPassiveNil = true
			if c.SuggestedProbe != nil {
				t.Errorf("read-only GET lifecycle must not emit SuggestedProbe: %+v", c.SuggestedProbe)
			}

		case c.Kind == "race_window_candidate" && c.SampleID == withdrawEx:
			sawRace = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("race_window_candidate missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RaceHTTP" || p.ExchangeID != withdrawEx || p.Concurrency != stDefaultRaceConcurrency || p.Route != "POST /v1/wallets/{id}/withdraw" || p.Objective == "" {
				t.Errorf("race_window_candidate SuggestedProbe = %+v", p)
			}

		case c.Kind == "mass_assignment_candidate" && c.SampleID == patchUserEx:
			sawMassAssign = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("mass_assignment_candidate missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "RawHTTP" || p.ExchangeID != patchUserEx || p.Route != "PATCH /v1/users/{id}" || p.Objective == "" {
				t.Errorf("mass_assignment_candidate SuggestedProbe = %+v", p)
			}
			wantFields := []string{"credits", "is_admin", "role"}
			if !slices.Equal(p.CandidateFields, wantFields) {
				t.Errorf("mass_assignment_candidate CandidateFields = %v, want %v", p.CandidateFields, wantFields)
			}
		}
	}
	if !sawSingleSkip || !sawRace || !sawMassAssign || !sawPassiveNil {
		t.Fatalf("missing single.test assertions: skip=%v race=%v mass=%v passiveNil=%v cands=%+v",
			sawSingleSkip, sawRace, sawMassAssign, sawPassiveNil, singleRep.Candidates)
	}

	var sawCrossActor, sawMultiSkip bool
	for _, c := range multiRep.Candidates {
		switch {
		case c.Kind == "cross_actor_state_mutation" && c.Subtype == "cross_actor_2xx_overlap" && c.SampleID == multiBobMut:
			sawCrossActor = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("cross_actor_state_mutation missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "AuthMatrix" || p.ExchangeID != multiBobMut || p.Route != "PATCH /v1/orders/{id}" || p.Objective == "" {
				t.Errorf("cross_actor SuggestedProbe = %+v", p)
			}
			if !slices.Equal(p.RelatedIDs, []string{multiCreate}) {
				t.Errorf("cross_actor RelatedIDs = %v, want [%s]", p.RelatedIDs, multiCreate)
			}
			if !slices.Equal(p.SessionJars, []string{"alice_jar", "bob_jar"}) {
				t.Errorf("cross_actor SessionJars = %v, want [alice_jar bob_jar]", p.SessionJars)
			}

		case c.Kind == "workflow_step_skip" && c.Subtype == "direct_terminal_jump" && c.SampleID == multiBobMut:
			sawMultiSkip = true
			p := c.SuggestedProbe
			if p == nil {
				t.Fatalf("multi-actor workflow_step_skip missing SuggestedProbe: %+v", c)
			}
			if p.Tool != "AuthMatrix" || p.ExchangeID != multiBobMut || !slices.Equal(p.SessionJars, []string{"alice_jar", "bob_jar"}) {
				t.Errorf("multi-actor workflow_step_skip SuggestedProbe = %+v", p)
			}
		}
	}
	if !sawCrossActor || !sawMultiSkip {
		t.Fatalf("missing multi.test assertions: crossActor=%v multiSkip=%v cands=%+v",
			sawCrossActor, sawMultiSkip, multiRep.Candidates)
	}
}

func TestStateTwinPassiveSignalSurfacingAllKinds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	const (
		aliceSecret = "ALICE_PASSIVE_SECRET_TOKEN_1234"
		bobSecret   = "BOB_PASSIVE_SECRET_TOKEN_5678"
		jarSecret   = "VAULT_PASSIVE_COOKIE_SECRET_9999"
	)
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_session", Jar: "incognito", Sites: []string{"api.auto.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: jarSecret, Domain: "api.auto.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	alice := http.Header{"Authorization": {"Bearer " + aliceSecret}, "Content-Type": {"application/json"}}
	bob := http.Header{"Authorization": {"Bearer " + bobSecret}, "Content-Type": {"application/json"}}

	// 1. Workflow direct terminal jump + cross-actor 2xx overlap on ord_10.
	seedStateExchange(t, tr, "5", "POST", "https://api.auto.test/v1/orders",
		alice, []byte(`{"item":"book"}`),
		201, nil, []byte(`{"order_id":"ord_10","status":"draft"}`))
	jumpMutEx := seedStateExchange(t, tr, "5", "PATCH", "https://api.auto.test/v1/orders/ord_10",
		bob, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_10","status":"shipped"}`))

	// 2. Race window candidate on wal_5.
	seedStateExchange(t, tr, "5", "GET", "https://api.auto.test/v1/wallets/wal_5",
		alice, nil, 200, nil, []byte(`{"wallet_id":"wal_5","balance":500}`))
	raceEx := seedStateExchange(t, tr, "5", "POST", "https://api.auto.test/v1/wallets/wal_5/withdraw",
		alice, []byte(`{"amount":50}`),
		200, nil, []byte(`{"wallet_id":"wal_5","balance":450}`))

	// 3. Mass assignment candidate on users/99.
	seedStateExchange(t, tr, "5", "GET", "https://api.auto.test/v1/users/99",
		alice, nil, 200, nil, []byte(`{"id":99,"name":"alice","role":"member","is_admin":false,"verified":false}`))
	massEx := seedStateExchange(t, tr, "5", "PATCH", "https://api.auto.test/v1/users/99",
		alice, []byte(`{"name":"alice_updated"}`),
		200, nil, []byte(`{"id":99,"name":"alice_updated","role":"member","is_admin":false,"verified":false}`))

	rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{
		Host:              "auto.test",
		IncludeSubdomains: true,
		Limit:             50,
	}, []int64{5})
	if err != nil {
		t.Fatalf("SignalsForTasks: %v", err)
	}

	raw, _ := json.Marshal(rep)
	for _, secret := range []string{aliceSecret, bobSecret, jarSecret} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("Signals leaked secret %q: %s", secret, string(raw))
		}
	}

	byKind := map[string]PassiveSignal{}
	for _, sig := range rep.Signals {
		if sig.Context != "state_twin" {
			continue
		}
		if sig.Severity != "high" && sig.Severity != "medium" {
			t.Errorf("state_twin passive signal emitted non-high/medium severity: %+v", sig)
		}
		if sig.Host != "api.auto.test" {
			t.Errorf("state_twin passive signal host = %q, want api.auto.test", sig.Host)
		}
		if _, exists := byKind[sig.Kind]; !exists {
			byKind[sig.Kind] = sig
		}
	}

	// Verify all 4 STATEFUL_*_CANDIDATE kinds surfaced automatically.
	if s, ok := byKind["STATEFUL_WORKFLOW_SKIP_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_WORKFLOW_SKIP_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != jumpMutEx || s.Method != "PATCH" || s.Template != "/v1/orders/{id}" {
			t.Errorf("unexpected workflow skip signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=AuthMatrix", "sample_id=" + jumpMutEx, "transition=status=draft->status=shipped", "session_jars=bob_session"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("workflow skip detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_RACE_WINDOW_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_RACE_WINDOW_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != raceEx || s.Method != "POST" || s.Template != "/v1/wallets/{id}/withdraw" || s.Severity != "high" {
			t.Errorf("unexpected race signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=RaceHTTP", "sample_id=" + raceEx, "balance: 500 -> 450 (-50)"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("race detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_MASS_ASSIGNMENT_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_MASS_ASSIGNMENT_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != massEx || s.Method != "PATCH" || s.Template != "/v1/users/{id}" || s.Severity != "high" {
			t.Errorf("unexpected mass assignment signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=RawHTTP", "sample_id=" + massEx, "fields=is_admin,role,verified"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("mass assignment detail %q missing %q", s.Detail, want)
			}
		}
	}

	if s, ok := byKind["STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE"]; !ok {
		t.Errorf("missing STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE in %+v", rep.Signals)
	} else {
		if s.SampleID != jumpMutEx || s.Severity != "high" {
			t.Errorf("unexpected cross actor signal: %+v", s)
		}
		for _, want := range []string{"recommended_tool=AuthMatrix", "sample_id=" + jumpMutEx, "session_jars=bob_session"} {
			if !strings.Contains(s.Detail, want) {
				t.Errorf("cross actor detail %q missing %q", s.Detail, want)
			}
		}
	}
}

func TestStateTwinPassiveSignalsScopingIsolationAndCacheInvalidation(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer task11-actor-token"}, "Content-Type": {"application/json"}}
	bob := http.Header{"Authorization": {"Bearer task22-actor-token"}, "Content-Type": {"application/json"}}

	// Task 11 creates ord_1 on api.scope.test (port 443).
	seedStateExchange(t, tr, "11", "POST", "https://api.scope.test/v1/orders",
		alice, []byte(`{"item":"a"}`), 201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	// Task 22 mutates ord_1 on api.scope.test AND runs a wallet withdraw on api.scope.test:8443.
	task22PatchEx := seedStateExchange(t, tr, "22", "PATCH", "https://api.scope.test/v1/orders/ord_1",
		bob, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))
	seedStateExchange(t, tr, "22", "POST", "https://api.scope.test:8443/v1/wallets/wal_8443/withdraw",
		bob, []byte(`{"amount":10}`), 200, nil, []byte(`{"wallet_id":"wal_8443","balance":90}`))

	// 1. Task 11 must NOT see Task 22's jump or cross-actor mutation (zero cross-task bleed!).
	rep11, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep11.Signals {
		if s.SampleID == task22PatchEx ||
			strings.Contains(s.Detail, "shipped") ||
			s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" ||
			s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" {
			t.Fatalf("task 11 saw task 22 state_twin signal: %+v", s)
		}
	}

	// 2. IncludeSubdomains=false on scope.test must NOT include api.scope.test.
	repExact, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "scope.test", IncludeSubdomains: false, Limit: 50}, []int64{22})
	if err != nil {
		t.Fatal(err)
	}
	if repExact.Scanned != 0 || len(repExact.Signals) != 0 {
		t.Fatalf("exact scope.test unexpectedly matched subdomain: %+v", repExact)
	}

	// 3. Port 8443 filter sees ONLY port 8443 wallet withdraw, not port 443 orders.
	repPort, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test:8443", Limit: 50}, []int64{22})
	if err != nil {
		t.Fatal(err)
	}
	var saw8443Race bool
	for _, s := range repPort.Signals {
		if s.Context != "state_twin" {
			continue
		}
		if s.Host != "api.scope.test:8443" {
			t.Errorf("port-scoped signal host = %q, want api.scope.test:8443", s.Host)
		}
		if strings.Contains(s.Template, "/orders") {
			t.Errorf("port 8443 scan leaked port 443 /orders signal: %+v", s)
		}
		if s.Kind == "STATEFUL_RACE_WINDOW_CANDIDATE" {
			saw8443Race = true
		}
	}
	if !saw8443Race {
		t.Fatalf("expected port 8443 race signal, got %+v", repPort.Signals)
	}

	// 4. Cache invalidation when new traffic arrives AND when a live SessionVault jar is added.
	// Prime cache for Task 11 on api.scope.test (currently 0 workflow skip / cross-actor signals).
	rep11Warm, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep11Warm.Signals {
		if s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" || s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" {
			t.Fatalf("unexpected cached state_twin signal before mutation: %+v", s)
		}
	}

	// Record a new mutation for Task 11 -> cache MUST invalidate and surface the workflow skip.
	seedStateExchange(t, tr, "11", "PATCH", "https://api.scope.test/v1/orders/ord_1",
		alice, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))
	rep11AfterTraffic, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	var sawSkipAfterTraffic, sawJarBeforeUpsert bool
	for _, s := range rep11AfterTraffic.Signals {
		if s.Context == "state_twin" && s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" {
			sawSkipAfterTraffic = true
		}
		if s.Context == "state_twin" && strings.Contains(s.Detail, "live_scope_jar") {
			sawJarBeforeUpsert = true
		}
	}
	if !sawSkipAfterTraffic || sawJarBeforeUpsert {
		t.Fatalf("after new traffic: skip=%v jarBefore=%v signals=%+v", sawSkipAfterTraffic, sawJarBeforeUpsert, rep11AfterTraffic.Signals)
	}

	// Upsert a host-matched SessionVault jar -> cache MUST invalidate via SessionVault.Generation()!
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "live_scope_jar", Jar: "incognito", Sites: []string{"api.scope.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "LIVE_SCOPE_SECRET_987654", Domain: "api.scope.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	rep11AfterJar, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.scope.test", Limit: 50}, []int64{11})
	if err != nil {
		t.Fatal(err)
	}
	var sawCrossAfterJar bool
	for _, s := range rep11AfterJar.Signals {
		if s.Context == "state_twin" && s.Kind == "STATEFUL_CROSS_ACTOR_MUTATION_CANDIDATE" && strings.Contains(s.Detail, "session_jars=live_scope_jar") {
			sawCrossAfterJar = true
		}
	}
	if !sawCrossAfterJar {
		t.Fatalf("SessionVault upsert did not invalidate Signals cache or surface live_scope_jar: %+v", rep11AfterJar.Signals)
	}
}

func TestStateTwinPassiveSignalsBoundedDeterministicAndZeroFalsePositives(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	alice := http.Header{"Authorization": {"Bearer alice-cap-passive"}, "Content-Type": {"application/json"}}

	// 1. Seed 14 distinct high/medium state-twin routes -> state_twin passive signals capped at stMaxPassiveSignals (8).
	for i := 1; i <= 14; i++ {
		base := fmt.Sprintf("https://api.capped.test/v1/wallets%02d/wal_%02d", i, i)
		seedStateExchange(t, tr, "1", "GET", base, alice, nil, 200, nil,
			[]byte(fmt.Sprintf(`{"wallet_id":"wal_%02d","balance":100}`, i)))
		seedStateExchange(t, tr, "1", "POST", base+"/withdraw", alice, []byte(`{"amount":10}`), 200, nil,
			[]byte(fmt.Sprintf(`{"wallet_id":"wal_%02d","balance":90}`, i)))
	}

	var baseline []byte
	for run := range 5 {
		tr.clearSignalCache()
		rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.capped.test", Limit: 50}, []int64{1})
		if err != nil {
			t.Fatal(err)
		}
		var stSigs []PassiveSignal
		for _, s := range rep.Signals {
			if s.Context == "state_twin" {
				stSigs = append(stSigs, s)
			}
		}
		if len(stSigs) != stMaxPassiveSignals {
			t.Fatalf("run %d: got %d state_twin signals, want exact cap %d", run, len(stSigs), stMaxPassiveSignals)
		}
		raw, _ := json.Marshal(stSigs)
		if run == 0 {
			baseline = raw
		} else if !bytes.Equal(baseline, raw) {
			t.Fatalf("run %d non-deterministic state_twin passive signals:\nwant=%s\ngot=%s", run, baseline, raw)
		}
	}

	// 2. Normal read-only HTML/JSON pages and benign POST /api/login must produce ZERO state_twin false positives.
	for i := range 5 {
		seedStateExchange(t, tr, "1", "GET", fmt.Sprintf("https://clean.site.test/page/%d", i),
			nil, nil, 200, http.Header{"Content-Type": {"text/html"}},
			[]byte(`<html><body><h1>Hello World</h1></body></html>`))
	}
	seedStateExchange(t, tr, "1", "GET", "https://clean.site.test/api/catalog",
		nil, nil, 200, http.Header{"Content-Type": {"application/json"}},
		[]byte(`{"items":[{"sku":"abc","title":"Mug"}]}`))
	seedStateExchange(t, tr, "1", "POST", "https://clean.site.test/api/login",
		http.Header{"Content-Type": {"application/json"}}, []byte(`{"username":"alice"}`),
		200, http.Header{"Content-Type": {"application/json"}}, []byte(`{"ok":true}`))

	cleanRep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "clean.site.test", Limit: 50}, []int64{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range cleanRep.Signals {
		if s.Context == "state_twin" {
			t.Fatalf("benign traffic produced false-positive state_twin signal: %+v", s)
		}
	}
}

func dumpLeadStateStrings(st *leadState) (string, int) {
	var dump strings.Builder
	maxLen := 0
	seen := map[uintptr]bool{}
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] || v.Type() == reflect.TypeFor[*leadStore]() {
				return
			}
			seen[v.Pointer()] = true
			walk(v.Elem())
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := range v.NumField() {
				walk(v.Field(i))
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		case reflect.Map:
			for _, k := range v.MapKeys() {
				walk(k)
				walk(v.MapIndex(k))
			}
		case reflect.String:
			s := v.String()
			if len(s) > maxLen {
				maxLen = len(s)
			}
			dump.WriteString(s)
			dump.WriteByte('\n')
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	walk(reflect.ValueOf(st))
	return dump.String(), maxLen
}

func TestStateTwinParsedRowBoundsKeysCountsSizeAndExcludesVaultSecrets(t *testing.T) {
	t.Parallel()

	// 1. Direct approxSize() accounting must include actual string byte lengths
	// across reqKeys, respKeys, reqState, and respItems.
	hugeReqKey := strings.Repeat("a", 100000)
	hugeRespKey := strings.Repeat("b", 100000)
	synthetic := &stParsedRow{
		reqKeys:  []string{hugeReqKey},
		respKeys: []string{hugeRespKey},
		reqState: map[string]string{"status": strings.Repeat("c", 1000)},
		respItems: []stExtractedItem{{
			objectID: "h_1",
			state:    map[string]string{"role": strings.Repeat("d", 1000)},
		}},
	}
	if got := synthetic.approxSize(); got < 202000 {
		t.Fatalf("stParsedRow.approxSize() = %d, want >= 202000 to reflect retained string bytes", got)
	}

	// 2. Live TaskLeads pipeline must reject huge (100 KB) property names and
	// registered SessionVault disposable cookie values used as JSON property names.
	tr, _ := openTraffic(t)
	const (
		disposableCookie = "DISPOSABLE_COOKIE_KEY_987654321"
		privNameCookie   = "role"
	)
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "disp_jar", Jar: "normal", Sites: []string{"api.keys.test"},
		Cookies: []SessionCookie{
			{Name: "sid", Value: disposableCookie, HTTPOnly: true, Domain: "api.keys.test", Path: "/", HostOnly: true},
			{Name: "short_sid", Value: privNameCookie, HTTPOnly: true, Domain: "api.keys.test", Path: "/", HostOnly: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	hugeProp := strings.Repeat("k", 100000)
	auth := http.Header{"Authorization": {"Bearer alice-keys-token"}, "Content-Type": {"application/json"}}
	reqBody := []byte(fmt.Sprintf(`{"name":"alice",%q:"1",%q:"2",%q:"3"}`, hugeProp, disposableCookie, privNameCookie))
	respBody := []byte(fmt.Sprintf(`{"id":7,"name":"alice","is_admin":false,%q:"1",%q:"2",%q:"member"}`, hugeProp, disposableCookie, privNameCookie))
	seedStateExchange(t, tr, "7", "PATCH", "https://api.keys.test/v1/users/7", auth, reqBody, 200, nil, respBody)

	sigs, unfinished, err := tr.TaskLeads(context.Background(), 7, []SignalTarget{{Host: "api.keys.test"}}, 50)
	if err != nil || unfinished != 0 {
		t.Fatalf("TaskLeads: unfinished=%d err=%v", unfinished, err)
	}
	var sawMassAssign bool
	for _, s := range sigs {
		if s.Context == "state_twin" && s.Kind == "STATEFUL_MASS_ASSIGNMENT_CANDIDATE" {
			sawMassAssign = true
			if !strings.Contains(s.Detail, "is_admin") {
				t.Errorf("expected is_admin in mass assignment detail, got %q", s.Detail)
			}
			if strings.Contains(s.Detail, privNameCookie) || strings.Contains(s.Detail, disposableCookie) {
				t.Errorf("vault secret leaked into signal detail: %q", s.Detail)
			}
		}
	}
	if !sawMassAssign {
		t.Fatalf("expected STATEFUL_MASS_ASSIGNMENT_CANDIDATE for is_admin, got %+v", sigs)
	}

	st := tr.leads.states[7]
	if st == nil {
		t.Fatal("missing leadState for task 7")
	}
	checkSize(t, st)
	dumped, maxStrLen := dumpLeadStateStrings(st)
	if maxStrLen >= 1000 {
		t.Fatalf("leadState retained oversized string of %d bytes (expected 100 KB property name dropped)", maxStrLen)
	}
	if strings.Contains(dumped, disposableCookie) {
		t.Fatalf("leadState retained disposable SessionVault cookie key %q", disposableCookie)
	}
	if strings.Contains(dumped, hugeProp[:64]) {
		t.Fatalf("leadState retained prefix of 100 KB property name")
	}
	// Verify stateTwin parsed row did not retain privNameCookie ("role") either.
	st.mu.Lock()
	for _, w := range st.hosts {
		for _, r := range w.refs {
			if r.row == nil || r.row.stateTwin == nil {
				continue
			}
			if slices.Contains(r.row.stateTwin.reqKeys, privNameCookie) || slices.Contains(r.row.stateTwin.respKeys, privNameCookie) {
				t.Errorf("stParsedRow retained vault-matched key %q: reqKeys=%v respKeys=%v",
					privNameCookie, r.row.stateTwin.reqKeys, r.row.stateTwin.respKeys)
			}
			if _, ok := r.row.stateTwin.reqState[privNameCookie]; ok {
				t.Errorf("stParsedRow.reqState retained vault-matched key %q", privNameCookie)
			}
			for _, it := range r.row.stateTwin.respItems {
				if _, ok := it.state[privNameCookie]; ok {
					t.Errorf("stParsedRow.respItems retained vault-matched key %q", privNameCookie)
				}
			}
		}
	}
	st.mu.Unlock()
}

func TestStateTwinTaskLeadsReparsesOnSessionVaultChange(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	auth := http.Header{"Authorization": {"Bearer alice-vault-sync"}, "Content-Type": {"application/json"}}
	seedStateExchange(t, tr, "7", "POST", "https://api.vaultsync.test/v1/orders",
		auth, []byte(`{"item":"laptop"}`),
		201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	seedStateExchange(t, tr, "7", "PATCH", "https://api.vaultsync.test/v1/orders/ord_1",
		auth, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))

	filterStateTwin := func(sigs []PassiveSignal) []PassiveSignal {
		var out []PassiveSignal
		for _, s := range sigs {
			if s.Context == "state_twin" {
				out = append(out, s)
			}
		}
		return out
	}

	// 1. Warm TaskLeads before vault update -> workflow skip candidate is surfaced.
	warmLeads, unfinished, err := tr.TaskLeads(context.Background(), 7, []SignalTarget{{Host: "api.vaultsync.test"}}, 50)
	if err != nil || unfinished != 0 {
		t.Fatalf("warm TaskLeads: unfinished=%d err=%v", unfinished, err)
	}
	var sawWarmSkip bool
	for _, s := range filterStateTwin(warmLeads) {
		if s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" {
			sawWarmSkip = true
		}
	}
	if !sawWarmSkip {
		t.Fatalf("expected warm TaskLeads to surface STATEFUL_WORKFLOW_SKIP_CANDIDATE, got %+v", warmLeads)
	}

	// 2. Register an HTTP-only cookie whose disposable value equals "shipped".
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "shipped_jar", Jar: "normal", Sites: []string{"other.invalid"},
		Cookies: []SessionCookie{{Name: "sid", Value: "shipped", HTTPOnly: true, Domain: "other.invalid", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	// 3. TaskLeads must invalidate and reparse vault-dependent stateTwin rows so
	// it agrees with a fresh SignalsForTasks scan under the updated vault.
	afterLeads, unfinished, err := tr.TaskLeads(context.Background(), 7, []SignalTarget{{Host: "api.vaultsync.test"}}, 50)
	if err != nil || unfinished != 0 {
		t.Fatalf("after-vault TaskLeads: unfinished=%d err=%v", unfinished, err)
	}
	freshRep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.vaultsync.test", Limit: 50}, []int64{7})
	if err != nil {
		t.Fatalf("SignalsForTasks: %v", err)
	}

	leadST := filterStateTwin(afterLeads)
	freshST := filterStateTwin(freshRep.Signals)
	for _, s := range freshST {
		if s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" {
			t.Fatalf("expected fresh SignalsForTasks to emit 0 STATEFUL_WORKFLOW_SKIP_CANDIDATE after redacting 'shipped', got %+v", freshST)
		}
	}
	for _, s := range leadST {
		if s.Kind == "STATEFUL_WORKFLOW_SKIP_CANDIDATE" {
			t.Fatalf("TaskLeads kept stale STATEFUL_WORKFLOW_SKIP_CANDIDATE after SessionVault update: %+v", leadST)
		}
	}
	if !slices.Equal(leadST, freshST) {
		t.Fatalf("TaskLeads disagreed with fresh SignalsForTasks after SessionVault update:\nTaskLeads=%+v\nSignals=%+v", leadST, freshST)
	}
	checkSize(t, tr.leads.states[7])
}

func TestStateTwinSuggestedProbeScopesActorsToCandidateOrigin(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	alice := http.Header{"Authorization": {"Bearer alice-origin-only"}, "Content-Type": {"application/json"}}
	bob := http.Header{"Authorization": {"Bearer bob-other-origin"}, "Content-Type": {"application/json"}}

	// Origin A has ONLY actor alice (direct terminal jump).
	seedStateExchange(t, tr, "1", "POST", "https://a.example.test/v1/orders",
		alice, []byte(`{"item":"chair"}`),
		201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	jumpEx := seedStateExchange(t, tr, "1", "PATCH", "https://a.example.test/v1/orders/ord_1",
		alice, []byte(`{"status":"shipped"}`),
		200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))

	// Origin B has ONLY actor bob (different origin under same parent domain).
	seedStateExchange(t, tr, "1", "GET", "https://b.example.test/v1/profile",
		bob, nil, 200, nil, []byte(`{"id":2,"status":"active"}`))

	for _, host := range []string{"a.example.test", "example.test"} {
		rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: host, TaskIDs: []int64{1}})
		if err != nil {
			t.Fatalf("StateTwin(%s): %v", host, err)
		}
		var sawJump bool
		for _, c := range rep.Candidates {
			if c.Kind == "workflow_step_skip" && c.SampleID == jumpEx {
				sawJump = true
				if c.RecommendedTool != "RawHTTP" {
					t.Errorf("host=%s: RecommendedTool = %q, want RawHTTP (only 1 actor on a.example.test)", host, c.RecommendedTool)
				}
				if c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "RawHTTP" {
					t.Errorf("host=%s: SuggestedProbe = %+v, want Tool=RawHTTP", host, c.SuggestedProbe)
				}
			}
			if c.Kind == "cross_actor_state_mutation" && c.SampleID == jumpEx {
				t.Errorf("host=%s: unexpected cross-origin cross_actor_state_mutation candidate: %+v", host, c)
			}
		}
		if !sawJump {
			t.Fatalf("host=%s: missing workflow_step_skip candidate for %s in %+v", host, jumpEx, rep.Candidates)
		}
	}
}

func TestStateTwinSuggestedProbeKeeps4xxWorkflowSampleOnRawHTTP(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "alice_jar", Jar: "normal", Sites: []string{"api.refused.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "ALICE_REFUSED_COOKIE_11111", Domain: "api.refused.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "bob_jar", Jar: "incognito", Sites: []string{"api.refused.test"},
		Cookies: []SessionCookie{{Name: "sid", Value: "BOB_REFUSED_COOKIE_22222", Domain: "api.refused.test", Path: "/", HostOnly: true}},
	}); err != nil {
		t.Fatal(err)
	}

	alice := http.Header{"Authorization": {"Bearer alice-refused-token"}, "Content-Type": {"application/json"}}
	// 1. Only a 403 Forbidden sample on /orders/{id}/approve -> must stay on RawHTTP
	//    (AuthMatrix skips mutating 4xx samples as owner_was_refused).
	refusedApprove := seedStateExchange(t, tr, "1", "POST", "https://api.refused.test/v1/orders/101/approve",
		alice, []byte(`{}`), 403, nil, []byte(`{"error":"forbidden"}`))

	// 2. A 403 followed by a 200 on /orders/{id}/confirm -> prefers the 200 sample
	//    and can recommend AuthMatrix with the two live session jars.
	seedStateExchange(t, tr, "1", "POST", "https://api.refused.test/v1/orders/101/confirm",
		alice, []byte(`{}`), 403, nil, []byte(`{"error":"forbidden"}`))
	acceptedConfirm := seedStateExchange(t, tr, "1", "POST", "https://api.refused.test/v1/orders/101/confirm",
		alice, []byte(`{}`), 200, nil, []byte(`{"order_id":"101","status":"confirmed"}`))

	rep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.refused.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("StateTwin: %v", err)
	}

	var sawApprove, sawConfirm bool
	for _, c := range rep.Candidates {
		if c.Kind != "workflow_step_skip" || c.Subtype != "step_endpoint_exposed" {
			continue
		}
		switch c.Route {
		case "POST /v1/orders/{id}/approve":
			sawApprove = true
			if c.SampleID != refusedApprove || c.RecommendedTool != "RawHTTP" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "RawHTTP" {
				t.Errorf("403 step_endpoint_exposed must stay on RawHTTP: %+v probe=%+v", c, c.SuggestedProbe)
			}
		case "POST /v1/orders/{id}/confirm":
			sawConfirm = true
			if c.SampleID != acceptedConfirm || c.RecommendedTool != "AuthMatrix" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "AuthMatrix" {
				t.Errorf("200 step_endpoint_exposed should prefer accepted sample and use AuthMatrix: %+v probe=%+v", c, c.SuggestedProbe)
			}
		}
	}
	if !sawApprove || !sawConfirm {
		t.Fatalf("missing step_endpoint_exposed assertions: approve=%v confirm=%v cands=%+v", sawApprove, sawConfirm, rep.Candidates)
	}
}

func TestStateTwinTaskLeadsReparsesOnPinCredentials(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	auth := http.Header{"Authorization": {"Bearer alice-pin-token"}, "Content-Type": {"application/json"}}
	seedStateExchange(t, tr, "7", "POST", "https://api.pin.test/v1/privateroute/101/approve",
		auth, []byte(`{}`), 200, nil, []byte(`{"id":101,"status":"approved"}`))

	filterStateTwin := func(sigs []PassiveSignal) []PassiveSignal {
		var out []PassiveSignal
		for _, s := range sigs {
			if s.Context == "state_twin" {
				out = append(out, s)
			}
		}
		return out
	}

	// 1. Warm TaskLeads before pinning -> path segment "privateroute" appears in Template/Key.
	warmLeads, unfinished, err := tr.TaskLeads(context.Background(), 7, []SignalTarget{{Host: "api.pin.test"}}, 50)
	if err != nil || unfinished != 0 {
		t.Fatalf("warm TaskLeads: unfinished=%d err=%v", unfinished, err)
	}
	warmST := filterStateTwin(warmLeads)
	if len(warmST) == 0 {
		t.Fatalf("expected warm state_twin signals, got %+v", warmLeads)
	}
	var sawBefore bool
	for _, s := range warmST {
		if strings.Contains(s.Template, "privateroute") || strings.Contains(s.Key, "privateroute") {
			sawBefore = true
		}
	}
	if !sawBefore {
		t.Fatalf("expected unredacted 'privateroute' before PinSessionCredentials, got %+v", warmST)
	}

	// 2. Pin a disposable credential whose value equals "privateroute" via PinSessionCredentials.
	genBefore := tr.Sessions().Generation()
	release := tr.PinSessionCredentials([]HARHeader{{Name: "Cookie", Value: "sid=privateroute"}})
	defer release()
	if tr.Sessions().Generation() <= genBefore {
		t.Fatalf("PinSessionCredentials did not advance SessionVault.Generation() (before=%d after=%d)", genBefore, tr.Sessions().Generation())
	}

	// 3. TaskLeads must invalidate cached stateTwin rows and redact "privateroute"
	// from Key/Template/Detail, agreeing identically with fresh SignalsForTasks & StateTwin.
	afterLeads, unfinished, err := tr.TaskLeads(context.Background(), 7, []SignalTarget{{Host: "api.pin.test"}}, 50)
	if err != nil || unfinished != 0 {
		t.Fatalf("after-pin TaskLeads: unfinished=%d err=%v", unfinished, err)
	}
	freshRep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: "api.pin.test", Limit: 50}, []int64{7})
	if err != nil {
		t.Fatalf("SignalsForTasks: %v", err)
	}
	afterST := filterStateTwin(afterLeads)
	freshST := filterStateTwin(freshRep.Signals)
	if len(afterST) == 0 {
		t.Fatalf("expected redacted state_twin signals after PinSessionCredentials, got %+v", afterLeads)
	}
	for _, s := range afterST {
		if strings.Contains(s.Key, "privateroute") || strings.Contains(s.Template, "privateroute") || strings.Contains(s.Detail, "privateroute") {
			t.Fatalf("TaskLeads retained pinned credential 'privateroute': %+v", s)
		}
		if !strings.Contains(s.Template, "{redacted}") {
			t.Errorf("expected redacted path segment in Template, got %+v", s)
		}
	}
	if !slices.Equal(afterST, freshST) {
		t.Fatalf("TaskLeads disagreed with fresh SignalsForTasks after PinSessionCredentials:\nTaskLeads=%+v\nSignals=%+v", afterST, freshST)
	}
	stRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.pin.test", TaskIDs: []int64{7}})
	if err != nil {
		t.Fatalf("StateTwin: %v", err)
	}
	rawST, _ := json.Marshal(stRep)
	if strings.Contains(string(rawST), "privateroute") {
		t.Fatalf("StateTwin leaked pinned credential: %s", string(rawST))
	}
	checkSize(t, tr.leads.states[7])
}

func TestStateTwinSuggestedProbeFiltersSessionJarsBySampleURL(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	alice := http.Header{"Authorization": {"Bearer alice-jarurl-token"}, "Content-Type": {"application/json"}}

	// Host 1 (api.pathmismatch.test): 1 actor + unusable jars (cookie Path=/admin,
	// expired cookie, and token bound to a different subdomain).
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "admin_path_jar", Jar: "normal", Sites: []string{"api.pathmismatch.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: "ADMIN_PATH_COOKIE_111111", Domain: "api.pathmismatch.test", Path: "/admin", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "expired_jar", Jar: "incognito", Sites: []string{"api.pathmismatch.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: "EXPIRED_COOKIE_222222", Domain: "api.pathmismatch.test", Path: "/", HostOnly: true,
			Expires: float64(time.Now().Add(-time.Hour).Unix()),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "other_sub_token_jar", Jar: "normal", Sites: []string{"*.pathmismatch.test"},
		Tokens: []SessionToken{{
			Host: "other.pathmismatch.test", Name: "Authorization", Value: "Bearer OTHER_SUB_TOKEN_333333",
		}},
	}); err != nil {
		t.Fatal(err)
	}

	mismatchApprove := seedStateExchange(t, tr, "1", "POST", "https://api.pathmismatch.test/v1/orders/101/approve",
		alice, []byte(`{}`), 200, nil, []byte(`{"order_id":"101","status":"approved"}`))

	mismatchRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.pathmismatch.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("mismatch StateTwin: %v", err)
	}
	var sawMismatchApprove bool
	for _, c := range mismatchRep.Candidates {
		if c.Kind == "cross_actor_state_mutation" && c.Subtype == "live_session_untested" {
			t.Errorf("unusable jars must not emit live_session_untested: %+v", c)
		}
		if c.Kind == "workflow_step_skip" && c.SampleID == mismatchApprove {
			sawMismatchApprove = true
			if c.RecommendedTool != "RawHTTP" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "RawHTTP" {
				t.Errorf("unusable /admin & expired jars must keep RawHTTP: %+v probe=%+v", c, c.SuggestedProbe)
			}
			if len(c.SuggestedProbe.SessionJars) != 0 {
				t.Errorf("unusable jars must not appear in SuggestedProbe.SessionJars: %+v", c.SuggestedProbe.SessionJars)
			}
		}
	}
	if !sawMismatchApprove {
		t.Fatalf("missing mismatch approve candidate in %+v", mismatchRep.Candidates)
	}

	// Host 2 (api.pathmatch.test): same 1 actor + usable jar with cookie Path=/.
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "root_path_jar", Jar: "normal", Sites: []string{"api.pathmatch.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: "ROOT_PATH_COOKIE_444444", Domain: "api.pathmatch.test", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	matchApprove := seedStateExchange(t, tr, "1", "POST", "https://api.pathmatch.test/v1/orders/101/approve",
		alice, []byte(`{}`), 200, nil, []byte(`{"order_id":"101","status":"approved"}`))

	matchRep, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.pathmatch.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("match StateTwin: %v", err)
	}
	var sawMatchApprove bool
	for _, c := range matchRep.Candidates {
		if c.Kind == "workflow_step_skip" && c.SampleID == matchApprove {
			sawMatchApprove = true
			if c.RecommendedTool != "AuthMatrix" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "AuthMatrix" {
				t.Errorf("matching Path=/ jar should select AuthMatrix: %+v probe=%+v", c, c.SuggestedProbe)
			}
			if !slices.Equal(c.SuggestedProbe.SessionJars, []string{"root_path_jar"}) {
				t.Errorf("SuggestedProbe.SessionJars = %v, want [root_path_jar]", c.SuggestedProbe.SessionJars)
			}
		}
	}
	if !sawMatchApprove {
		t.Fatalf("missing match approve candidate in %+v", matchRep.Candidates)
	}
}

func TestStateTwinSuggestedProbeKeepsAnonymousWorkflowSampleOnRawHTTP(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)

	alice := http.Header{"Authorization": {"Bearer alice-anonwf-token"}, "Content-Type": {"application/json"}}
	noAuth := http.Header{"Content-Type": {"application/json"}}

	// Case 1: Authenticated creator + anonymous mutating sample + usable session jar.
	// AuthMatrix skips anonymous samples with no_owner_credentials -> must stay RawHTTP.
	if _, err := tr.Sessions().Upsert(SessionUpsert{
		Label: "anonwf_jar", Jar: "normal", Sites: []string{"api.anonwf.test"},
		Cookies: []SessionCookie{{
			Name: "sid", Value: "ANONWF_COOKIE_111111", Domain: "api.anonwf.test", Path: "/", HostOnly: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	seedStateExchange(t, tr, "1", "POST", "https://api.anonwf.test/v1/orders",
		alice, []byte(`{"item":"desk"}`), 201, nil, []byte(`{"order_id":"ord_1","status":"draft"}`))
	anonMutEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.anonwf.test/v1/orders/ord_1",
		noAuth, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_1","status":"shipped"}`))

	rep1, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.anonwf.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("anonwf StateTwin: %v", err)
	}
	var sawAnonSample bool
	for _, c := range rep1.Candidates {
		if c.Kind == "workflow_step_skip" && c.SampleID == anonMutEx {
			sawAnonSample = true
			if c.RecommendedTool != "RawHTTP" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "RawHTTP" {
				t.Errorf("anonymous workflow sample must stay on RawHTTP: %+v probe=%+v", c, c.SuggestedProbe)
			}
		}
	}
	if !sawAnonSample {
		t.Fatalf("missing anonymous workflow sample candidate in %+v", rep1.Candidates)
	}

	// Case 2: Anonymous creator + single authenticated mutator + 0 jars -> c.Actors has
	// ["anon", "hdr:..."] (only 1 non-anon actor) -> must stay RawHTTP.
	seedStateExchange(t, tr, "1", "POST", "https://api.anonwf2.test/v1/orders",
		noAuth, []byte(`{"item":"lamp"}`), 201, nil, []byte(`{"order_id":"ord_2","status":"draft"}`))
	authMutEx := seedStateExchange(t, tr, "1", "PATCH", "https://api.anonwf2.test/v1/orders/ord_2",
		alice, []byte(`{"status":"shipped"}`), 200, nil, []byte(`{"order_id":"ord_2","status":"shipped"}`))

	rep2, err := tr.StateTwin(context.Background(), StateTwinOptions{Host: "api.anonwf2.test", TaskIDs: []int64{1}})
	if err != nil {
		t.Fatalf("anonwf2 StateTwin: %v", err)
	}
	var sawMultiStep bool
	for _, c := range rep2.Candidates {
		if c.Kind == "workflow_step_skip" && c.SampleID == authMutEx {
			sawMultiStep = true
			if c.RecommendedTool != "RawHTTP" || c.SuggestedProbe == nil || c.SuggestedProbe.Tool != "RawHTTP" {
				t.Errorf("c.Actors with anon + 1 auth actor must stay on RawHTTP: %+v probe=%+v", c, c.SuggestedProbe)
			}
		}
	}
	if !sawMultiStep {
		t.Fatalf("missing authMutEx workflow candidate in %+v", rep2.Candidates)
	}
}
