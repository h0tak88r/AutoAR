package oob

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestConfigFromEnvDisabledByDefaultAndExplicitOptIn(t *testing.T) {
	t.Setenv(EnvMode, "")
	t.Setenv(EnvHTTPAddr, "")
	t.Setenv(EnvPublicBaseURL, "")
	if _, enabled, err := ConfigFromEnv(); err != nil || enabled {
		t.Fatalf("default ConfigFromEnv = enabled=%v err=%v, want disabled", enabled, err)
	}
	t.Setenv(EnvHTTPAddr, "127.0.0.1:0")
	t.Setenv(EnvPublicBaseURL, "https://oob.example.test/")
	if cfg, enabled, err := ConfigFromEnv(); err != nil || !enabled || cfg.PublicBaseURL != "https://oob.example.test" {
		t.Fatalf("configured ConfigFromEnv = %+v enabled=%v err=%v", cfg, enabled, err)
	}
	t.Setenv(EnvMode, "off")
	if _, enabled, err := ConfigFromEnv(); err != nil || enabled {
		t.Fatalf("mode=off must stay disabled: enabled=%v err=%v", enabled, err)
	}
	t.Setenv(EnvMode, "on")
	t.Setenv(EnvPublicBaseURL, "ftp://oob.example.test")
	if _, _, err := ConfigFromEnv(); err == nil {
		t.Fatal("non-http public base URL must be rejected")
	}
	for _, base := range []string{"https://oob.example.test/?x=1", "https://oob.example.test/#frag"} {
		t.Setenv(EnvPublicBaseURL, base)
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatalf("base URL with query/fragment accepted: %q", base)
		}
		if _, err := NewStore(base); err == nil {
			t.Fatalf("store accepted base URL with query/fragment: %q", base)
		}
	}
}

func TestStoreAllocatesIsolatedTokensCorrelatesOriginAndRedactsCallbacks(t *testing.T) {
	st, err := NewStoreWithSecret("https://cb.example.test", []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	p1, err := st.Allocate("101", 7, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.Allocate("202", 8, "xxe")
	if err != nil {
		t.Fatal(err)
	}
	if !isCallbackToken(p1.Token) || !isCallbackToken(p2.Token) || p1.Token == p2.Token {
		t.Fatalf("tokens = %q / %q", p1.Token, p2.Token)
	}
	if p1.CallbackURL != "https://cb.example.test/oob/"+p1.Token {
		t.Fatalf("callback URL = %q", p1.CallbackURL)
	}

	// Task 101's token in URL/header/body binds that task's emitting exchange.
	hdrs := http.Header{"X-Probe": []string{"prefix-" + p1.Token + "-suffix"}}
	if changed := st.IndexOutgoing("101", "ex-101", "POST", "https://app.example.test/search?q=1", "app.example.test:443", "/search", hdrs, []byte("body="+p1.Token)); !changed {
		t.Fatal("task 101 outgoing token did not bind an origin exchange")
	}
	// Another task carrying task 101's token must never bind or borrow it.
	if changed := st.IndexOutgoing("202", "ex-202", "POST", "https://app.example.test/x", "app.example.test:443", "/x", nil, []byte(p1.Token)); changed {
		t.Fatal("task 202 request cross-bound task 101 token")
	}
	if changed := st.IndexOutgoing("101", "ex-101", "GET", "https://app.example.test/again", "app.example.test:443", "/again", nil, nil); changed {
		t.Fatal("re-indexing without the token should not change the origin")
	}

	ev, ok := st.RecordCallback(p1.Token, "get", "/oob/"+p1.Token+"/callback/secret-value-123456?api_key=TOPSECRET&x=1", "203.0.113.9:5555")
	if !ok {
		t.Fatal("valid callback token was rejected")
	}
	if ev.TaskID != "101" || ev.OriginExchangeID != "ex-101" || ev.CallbackMethod != "GET" {
		t.Fatalf("interaction = %+v", ev)
	}
	for _, leaked := range []string{p1.Token, "TOPSECRET", "secret-value-123456", "203.0.113.9"} {
		if strings.Contains(ev.CallbackPath+ev.RemoteIP, leaked) {
			t.Fatalf("callback leaked %q: %+v", leaked, ev)
		}
	}
	if _, ok := st.RecordCallback("oob_00000000000000000000000000000000", "GET", "/x", "203.0.113.9"); ok {
		t.Fatal("unknown token was accepted")
	}
	if got := st.Interactions("202"); len(got) != 0 {
		t.Fatalf("task 202 saw task 101 callback: %+v", got)
	}
	if got := st.Interactions("101"); len(got) != 1 || got[0].ID != ev.ID {
		t.Fatalf("task 101 interactions = %+v", got)
	}
	sigs := st.OriginSignals([]int64{101})
	if len(sigs) != 1 || sigs[0].OriginExchangeID != "ex-101" || sigs[0].Count != 1 {
		t.Fatalf("task 101 origin signals = %+v", sigs)
	}
	if got := st.OriginSignals([]int64{202}); len(got) != 0 {
		t.Fatalf("task 202 origin signals = %+v", got)
	}
}

func TestListenerAcceptsOnlyValidTokensAndStaysOffByDefault(t *testing.T) {
	t.Setenv(EnvMode, "")
	t.Setenv(EnvHTTPAddr, "")
	t.Setenv(EnvPublicBaseURL, "")
	st, err := NewStore("http://public.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if l, _, enabled, err := StartFromEnv(st); err != nil || enabled || l != nil {
		t.Fatalf("StartFromEnv default = (%v enabled=%v err=%v), want disabled", l, enabled, err)
	}
	l, err := Start(st, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p, err := st.Allocate("303", 9, "rce")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + l.Addr()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", base+"/oob/"+p.Token+"/hit?secret=SHOULD_NOT_LEAK", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("valid callback status = %d", resp.StatusCode)
	}
	evs := st.Interactions("303")
	if len(evs) != 1 || evs[0].ProbeLabel != "rce" || strings.Contains(evs[0].CallbackPath, "SHOULD_NOT_LEAK") {
		t.Fatalf("listener interactions = %+v", evs)
	}
	bad, err := http.Get(base + "/oob/oob_00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token status = %d, want 404", bad.StatusCode)
	}
}

func TestOOBReusedTokenMarksOriginAmbiguous(t *testing.T) {
	st, err := NewStoreWithSecret("https://cb.example.test", []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Allocate("404", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	if !st.IndexOutgoing("404", "ex-1", "POST", "https://app.example.test/a", "app.example.test:443", "/a", nil, []byte(p.Token)) {
		t.Fatal("first exchange did not bind")
	}
	if st.probes[p.Token].probe.OriginAmbiguous {
		t.Fatalf("single emitting exchange marked ambiguous: %+v", st.probes[p.Token].probe)
	}
	if !st.IndexOutgoing("404", "ex-2", "POST", "https://app.example.test/b", "app.example.test:443", "/b", nil, []byte(p.Token)) {
		t.Fatal("second carrying exchange did not mark ambiguity")
	}
	if !st.probes[p.Token].probe.OriginAmbiguous {
		t.Fatal("store probe not marked ambiguous")
	}
	ev, ok := st.RecordCallback(p.Token, "GET", "/oob/"+p.Token, "203.0.113.9:1234")
	if !ok || !ev.OriginAmbiguous {
		t.Fatalf("callback did not preserve ambiguity: %+v ok=%v", ev, ok)
	}
	sigs := st.OriginSignals([]int64{404})
	if len(sigs) != 1 || !sigs[0].OriginAmbiguous {
		t.Fatalf("origin signal missing ambiguity: %+v", sigs)
	}
}

func TestOOBCallbackMetadataIsBounded(t *testing.T) {
	st, err := NewStore("https://cb.example.test")
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.Allocate("405", 1, "xxe")
	if err != nil {
		t.Fatal(err)
	}
	longPath := "/" + strings.Repeat("a/", 10000) + p.Token
	ev, ok := st.RecordCallback(p.Token, strings.Repeat("X", 100), longPath, "203.0.113.9:1234")
	if !ok {
		t.Fatal("callback rejected")
	}
	if len(ev.CallbackPath) > maxCallbackPathBytes {
		t.Fatalf("callback path retained %d bytes, limit %d", len(ev.CallbackPath), maxCallbackPathBytes)
	}
	if len(ev.CallbackMethod) > maxCallbackMethodBytes {
		t.Fatalf("callback method retained %d bytes, limit %d", len(ev.CallbackMethod), maxCallbackMethodBytes)
	}
	evs := st.Interactions("405")
	if len(evs) != 1 || len(evs[0].CallbackPath) > maxCallbackPathBytes || len(evs[0].CallbackMethod) > maxCallbackMethodBytes {
		t.Fatalf("stored interaction not bounded: %+v", evs)
	}
}

func TestListenerAddrAndAnonymizedIP(t *testing.T) {
	st, err := NewStore("http://public.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Allocate("task-a", 0, ""); err != nil {
		t.Fatalf("non-numeric valid task id refused: %v", err)
	}
	if got := AnonymizeRemoteIP("task-a", "198.51.100.12:1234"); got == "" || strings.Contains(got, "198.51.100.12") {
		t.Fatalf("AnonymizeRemoteIP leaked raw address: %q", got)
	}
}

// Probes of a deleted task must not count against the limit of the others.
func TestReleaseTaskFreesItsProbes(t *testing.T) {
	st, err := NewStoreWithSecret("https://cb.example.test", []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	gone, err := st.Allocate("101", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	kept, err := st.Allocate("202", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []Probe{gone, kept} {
		if _, ok := st.RecordCallback(p.Token, "GET", "/oob/"+p.Token, "203.0.113.5:1"); !ok {
			t.Fatalf("callback for task %s refused", p.TaskID)
		}
	}
	gen := st.Generation()
	st.ReleaseTask("101")
	if st.ValidToken(gone.Token) || len(st.Interactions("101")) != 0 {
		t.Fatal("the released task still has probes or callbacks")
	}
	if !st.ValidToken(kept.Token) || len(st.Interactions("202")) != 1 {
		t.Fatal("releasing one task changed another one")
	}
	if st.Generation() == gen {
		t.Fatal("cached signals would keep the callbacks of the released task")
	}
	if got := len(st.probes); got != 1 {
		t.Fatalf("store holds %d probes, want 1", got)
	}

	gen = st.Generation()
	st.ReleaseTask("303") // never had a probe
	if st.Generation() != gen {
		t.Fatal("releasing a task without probes changed the generation")
	}
	var none *Store
	none.ReleaseTask("101") // the listener is off
}

// A full store refuses a new probe and never drops one of another task, which may
// still be waiting for its callback. Releasing a task makes room again.
func TestFullStoreKeepsProbesOfOtherTasks(t *testing.T) {
	st, err := NewStoreWithSecret("https://cb.example.test", []byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	var probes []Probe
	for i := range maxProbes {
		p, err := st.Allocate(strconv.Itoa(1+i/maxTaskProbes), 1, "ssrf")
		if err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
		probes = append(probes, p)
	}
	if _, err := st.Allocate("900", 1, "ssrf"); err == nil {
		t.Fatal("a full store accepted a probe")
	}
	for i, p := range probes {
		if !st.ValidToken(p.Token) {
			t.Fatalf("probe %d of task %s was dropped", i, p.TaskID)
		}
	}
	st.ReleaseTask("1")
	if _, err := st.Allocate("900", 1, "ssrf"); err != nil {
		t.Fatalf("no room after a task was released: %v", err)
	}
	for _, p := range probes[maxTaskProbes:] {
		if !st.ValidToken(p.Token) {
			t.Fatalf("releasing task 1 dropped a probe of task %s", p.TaskID)
		}
	}
}
