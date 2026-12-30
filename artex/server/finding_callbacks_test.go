package server

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/oob"
	"github.com/Autumn-27/artex/traffic"
)

var _ agent.FindingCallbackReader = scopedFindingRecorder{}

func callbackExchange(id, rawURL, body string, headers ...string) traffic.AccessExchange {
	x := traffic.AccessExchange{ID: id, Method: "GET", URL: rawURL, Body: []byte(body)}
	for i := 0; i+1 < len(headers); i += 2 {
		x.Headers = append(x.Headers, traffic.HARHeader{Name: headers[i], Value: headers[i+1]})
	}
	return x
}

func TestFindingCallbacksOfTheListener(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStore("https://callback.test/base")
	if err != nil {
		t.Fatal(err)
	}
	rec := scopedFindingRecorder{Store: evidence.New(nil, nil, filepath.Join(t.TempDir(), "evidence")), oob: store}
	const target = "https://app.test/fetch"
	send := func(token string, ids ...string) {
		for _, id := range ids {
			store.IndexOutgoing("42", id, "GET", target+"?u="+token, "app.test", "/fetch", http.Header{}, nil)
		}
	}
	probe := func() string {
		p, err := store.Allocate("42", 1, "ssrf")
		if err != nil {
			t.Fatal(err)
		}
		return p.Token
	}
	tied, silent, shared, early := probe(), probe(), probe(), probe()
	store.RecordCallback(early, "GET", "/oob/"+early, "10.0.0.9:1")
	send(tied, "x-tied")
	send(silent, "x-silent")
	send(shared, "x-one", "x-two")
	send(early, "x-early")
	for _, token := range []string{tied, tied, shared} {
		if _, ok := store.RecordCallback(token, "GET", "/oob/"+token, "10.0.0.9:1"); !ok {
			t.Fatal("the callback was not taken")
		}
	}
	count := func(taskID int64, x traffic.AccessExchange) int {
		t.Helper()
		n, err := rec.FindingCallbacks(context.Background(), taskID, x)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for id, want := range map[string]int{"x-tied": 2, "x-silent": 0, "x-one": 0, "x-two": 0, "x-early": 1, "x-unknown": 0} {
		if got := count(42, callbackExchange(id, target, "")); got != want {
			t.Errorf("%s: %d callbacks, want %d", id, got, want)
		}
	}
	if got := count(43, callbackExchange("x-tied", target, "")); got != 0 {
		t.Errorf("another task: %d callbacks", got)
	}
	if got := count(42, callbackExchange("x-tied", "https://callback.test/base/oob/"+tied, "")); got != 0 {
		t.Errorf("a request to the listener itself: %d callbacks", got)
	}
	// DNS-only store: a direct HTTP request to the OOB DNS zone is also excluded.
	dnsStore, err := oob.NewStoreWithOptions(oob.StoreOptions{DNSDomain: "oob.callback.test"})
	if err != nil {
		t.Fatal(err)
	}
	dnsProbe, err := dnsStore.Allocate("42", 1, "ssrf")
	if err != nil {
		t.Fatal(err)
	}
	dnsStore.IndexOutgoing("42", "x-dns", "GET", target+"?u="+dnsProbe.CallbackDomain, "app.test", "/fetch", http.Header{}, nil)
	if _, ok := dnsStore.RecordDNSCallback(oob.DNSToken(dnsProbe.Token), "A", dnsProbe.CallbackDomain, "10.0.0.9:5353"); !ok {
		t.Fatal("DNS callback was not taken")
	}
	dnsRec := scopedFindingRecorder{Store: rec.Store, oob: dnsStore}
	if got, err := dnsRec.FindingCallbacks(context.Background(), 42, callbackExchange("x-dns", target, "")); err != nil || got != 1 {
		t.Errorf("target exchange with DNS callback: %d, %v, want 1", got, err)
	}
	if got, err := dnsRec.FindingCallbacks(context.Background(), 42, callbackExchange("x-dns", "https://"+dnsProbe.CallbackDomain+"/", "")); err != nil || got != 0 {
		t.Errorf("direct request to OOB DNS domain: %d, %v, want 0", got, err)
	}
	if _, err := rec.FindingCallbacks(context.Background(), 0, callbackExchange("x-tied", target, "")); err == nil {
		t.Error("no task is not an error")
	}
	rec.oob = nil
	if got := count(42, callbackExchange("x-tied", target, "")); got != 0 {
		t.Errorf("without a listener: %d callbacks", got)
	}
}

func TestFindingCallbacksOfDNSLogPG(t *testing.T) {
	d := openToolsPG(t)
	task, err := d.CreateTask("callbacks", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateTask("callbacks of another", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID); _ = d.DeleteTask(other.ID) })
	fact := func(explorationID int64, kind, origin, state, domain string, interactions any) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"domain": domain, "interactions": interactions})
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,$2,$3,0,$4,$5)`, explorationID, kind, payload, state, origin); err != nil {
			t.Fatal(err)
		}
	}
	two := []map[string]string{{"type": "dns"}, {"type": "http"}}
	fact(task.ExplorationID, "fact", "dnslog", "confirmed", "Abc123.log.test", two)
	fact(task.ExplorationID, "fact", "dnslog", "dismissed", "gone.log.test", two)
	fact(task.ExplorationID, "fact", "dnslog", "confirmed", "odd.log.test", "none")
	fact(task.ExplorationID, "fact", "dnslog", "confirmed", "", two)
	fact(task.ExplorationID, "fact", "agent", "confirmed", "said.log.test", two)
	fact(other.ExplorationID, "fact", "dnslog", "confirmed", "other.log.test", two)

	rec := scopedFindingRecorder{Store: evidence.New(d, nil, filepath.Join(t.TempDir(), "evidence"))}
	for name, tc := range map[string]struct {
		x    traffic.AccessExchange
		want int
	}{
		"query":              {callbackExchange("x", "https://app.test/f?u=http%3A%2F%2Fa.abc123.log.test%2F", ""), 2},
		"in capitals":        {callbackExchange("x", "https://app.test/f?u=//ABC123.LOG.TEST", ""), 2},
		"body":               {callbackExchange("x", "https://app.test/f", `<a href="http://abc123.log.test"/>`), 2},
		"header":             {callbackExchange("x", "https://app.test/f", "", "Referer", "http://abc123.log.test/"), 2},
		"not in the request": {callbackExchange("x", "https://app.test/f?u=1", ""), 0},
		"dismissed":          {callbackExchange("x", "https://app.test/f?u=gone.log.test", ""), 0},
		"no list":            {callbackExchange("x", "https://app.test/f?u=odd.log.test", ""), 0},
		"written by a model": {callbackExchange("x", "https://app.test/f?u=said.log.test", ""), 0},
		"of another task":    {callbackExchange("x", "https://app.test/f?u=other.log.test", ""), 0},
		"asked directly":     {callbackExchange("x", "https://abc123.log.test/?u=abc123.log.test", ""), 0},
		"asked below it":     {callbackExchange("x", "https://a.abc123.log.test/?u=abc123.log.test", ""), 0},
	} {
		got, err := rec.FindingCallbacks(context.Background(), task.ID, tc.x)
		if err != nil || got != tc.want {
			t.Errorf("%s: %d callbacks, %v, want %d", name, got, err, tc.want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := rec.FindingCallbacks(ctx, task.ID, callbackExchange("x", "https://app.test/", "")); err == nil {
		t.Error("a failed read says that there is no callback of task " + strconv.FormatInt(task.ID, 10))
	}
}

func TestTaskFindingRecorderKnowsTheListener(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStore("https://callback.test")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{}}
	if r := s.taskFindingRecorder().(scopedFindingRecorder); r.oob != nil {
		t.Error("a listener that is off")
	}
	s.m.oob = &oobLink{store: store}
	if r := s.taskFindingRecorder().(scopedFindingRecorder); r.oob != store {
		t.Error("the listener is not asked")
	}
}
