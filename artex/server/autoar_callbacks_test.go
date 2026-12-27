package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeAutoAR answers as internal/api/hunt_callbacks.go of AutoAR does.
type fakeAutoAR struct {
	*httptest.Server
	mu     sync.Mutex
	refuse string // why there is no address
	asked  int
	owner  map[string]string
	hits   map[string][]callbackHit
	told   map[string]int
}

func newFakeAutoAR(t *testing.T) *fakeAutoAR {
	f := &fakeAutoAR{owner: map[string]string{}, hits: map[string][]callbackHit{}, told: map[string]int{}}
	answer := func(w http.ResponseWriter, status int, v map[string]any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	view := func(id string) map[string]any {
		u := "https://autoar.example.com/c/" + id
		return map[string]any{"id": id, "note": "POST /import, url", "url": u, "script": u + ".js", "created_at": 1, "expires_at": 4102444800, "more": false, "hits": f.hits[id]}
	}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.asked++
		if r.Header.Get("Authorization") != "Bearer "+engineTokenVector {
			answer(w, 401, map[string]any{"error": "engine token required"})
			return
		}
		id := strings.TrimPrefix(r.URL.Path, callbacksPath+"/")
		switch {
		case r.Method == "POST" && r.URL.Path == callbacksPath && f.refuse != "":
			answer(w, 409, map[string]any{"error": f.refuse})
		case r.Method == "POST" && r.URL.Path == callbacksPath:
			var in struct{ Owner, Note string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			id = strings.Repeat(string(rune('a'+len(f.owner))), callbackIDLen)
			f.owner[id] = in.Owner
			answer(w, 201, view(id))
		case r.Method == "GET" && r.URL.Path == callbacksPath: // those with news, once
			list := []map[string]any{}
			for id, owner := range f.owner {
				if owner == r.URL.Query().Get("owner") && len(f.hits[id]) > f.told[id] {
					f.told[id] = len(f.hits[id])
					list = append(list, view(id))
				}
			}
			answer(w, 200, map[string]any{"callbacks": list})
		case r.Method == "GET" && f.owner[id] != "" && f.owner[id] == r.URL.Query().Get("owner"):
			answer(w, 200, view(id))
		default:
			answer(w, 404, map[string]any{"error": "there is no such address of this hunt or chat."})
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAutoAR) hit(id string, hits ...callbackHit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[id] = append(f.hits[id], hits...)
}

// callbackServer is a server of AutoAR mode whose DNSLog is off.
func callbackServer(t *testing.T) (*Server, *db.RecordedFinding, *fakeAutoAR) {
	t.Helper()
	s, f, _ := trafficEvidenceServer(t)
	for _, key := range []string{settingDNSLog, callbackHostSetting} {
		old, ok, err := s.m.pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if ok {
				_ = s.m.pg.SetSetting(key, old)
			} else {
				_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
			}
		})
		_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
	}
	fake := newFakeAutoAR(t)
	s.autoar = testAutoARMode(fake.URL)
	return s, f, fake
}

// callDNSLog calls the tool as a run does and reads its answer.
func callDNSLog(t *testing.T, s *Server, ri agent.RunInfo, args map[string]string) (map[string]any, string, bool) {
	t.Helper()
	in, _ := json.Marshal(args)
	res, err := s.dnslogTool().Call(agent.WithRunInfo(context.Background(), ri), in, &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	return out, res.Flatten(), res.IsError
}

func newCallback(t *testing.T, s *Server, ri agent.RunInfo) string {
	t.Helper()
	out, text, bad := callDNSLog(t, s, ri, map[string]string{"action": "create", "target": "https://shop.acme.test/import", "param": "url", "payload_class": "ssrf"})
	id, _ := out["id"].(string)
	if bad || len(id) != callbackIDLen || out["url"] != "https://autoar.example.com/c/"+id || out["domain"] != "autoar.example.com/c/"+id ||
		out["script"] != `<script src="https://autoar.example.com/c/`+id+`.js"></script>` || out["target"] != "https://shop.acme.test/import" || out["param"] != "url" {
		t.Fatalf("create: %s", text)
	}
	return id
}

func TestCallbackTool(t *testing.T) {
	s, f, fake := callbackServer(t)
	task := *mustFinding(t, s, f.FindingID).TaskID
	hunt := agent.RunInfo{TaskID: task}
	id := newCallback(t, s, hunt)

	// The same hunt after a restart of the engine.
	again, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	again.LoadExisting()
	if a, b := s.m.ResolveTask(strconv.FormatInt(task, 10)), again.ResolveTask(strconv.FormatInt(task, 10)); b == nil || fake.owner[id] != fmt.Sprintf("task:%d@%d", task, b.CreatedAt) || a.CreatedAt != b.CreatedAt {
		t.Fatalf("the owner %q changes with a restart: %+v", fake.owner[id], b)
	}

	poll := map[string]string{"action": "poll", "id": id}
	if out, text, bad := callDNSLog(t, s, hunt, poll); bad || out["observed"] != 0.0 {
		t.Fatalf("poll: %s", text)
	}
	fake.hit(id, callbackHit{At: 1797918287, Kind: "page", Source: "203.0.113.8", Page: "https://admin.acme.test/comments", UserAgent: "Chrome"},
		callbackHit{At: 1797918200, Kind: "request", Source: "203.0.113.7", Method: "POST", Path: "/c/" + id + "/x", Headers: []string{"Accept: */*"}, Body: "a=1"},
		callbackHit{At: 1797918100, Kind: "script", Source: "172.20.0.4", Own: true})
	out, text, bad := callDNSLog(t, s, hunt, poll)
	events, _ := out["interactions"].([]any)
	if bad || out["observed"] != 3.0 || len(events) != 3 {
		t.Fatalf("poll: %s", text)
	}
	for i, want := range []string{"The script ran on https://admin.acme.test/comments\nUser-Agent: Chrome", "POST /c/" + id + "/x\nAccept: */*\n\na=1",
		"Sent by this run itself, not by the target\nThe script was loaded"} {
		if e, _ := events[i].(map[string]any); e["raw-request"] != want || e["protocol"] != "http" || e["remote-address"] == "" {
			t.Errorf("event %d: %v", i, events[i])
		}
	}

	// Nobody else reads it: another hunt, a chat, a run without either.
	conv, err := s.m.pg.CreateConversation("pentest", "callback test", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(conv.ID) })
	other, err := s.m.CreateTask("another hunt", "none", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(otherID) })
	chat := agent.RunInfo{SessionID: fmt.Sprintf("conv-%d", conv.ID)}
	for _, ri := range []agent.RunInfo{{TaskID: otherID}, chat, {}, {SessionID: "trigger-1"}} {
		if _, text, bad := callDNSLog(t, s, ri, poll); !bad || strings.Contains(text, "203.0.113") {
			t.Errorf("%+v reads the address of another hunt: %s", ri, text)
		}
	}
	if id := newCallback(t, s, chat); fake.owner[id] != fmt.Sprintf("chat:conv-%d@%d", conv.ID, conv.CreatedAt.Unix()) {
		t.Errorf("the owner of a chat's address: %q", fake.owner[id])
	}
	if _, text, bad := callDNSLog(t, s, hunt, map[string]string{"action": "close", "id": id}); bad {
		t.Errorf("close: %s", text)
	}
	for _, action := range []string{"poll", "close"} {
		if _, text, bad := callDNSLog(t, s, hunt, map[string]string{"action": action}); !bad || !strings.Contains(text, "DNSLog allocation is unavailable or expired") {
			t.Errorf("%s without an id: %s", action, text)
		}
	}

	// AutoAR says why it has no address. The sentence reaches the agent.
	fake.refuse = "AutoAR's address localhost:8000 cannot be reached from the internet."
	if _, text, bad := callDNSLog(t, s, hunt, map[string]string{"action": "create"}); !bad || !strings.Contains(text, "localhost:8000 cannot be reached from the internet; do not use a public service") {
		t.Errorf("refused: %s", text)
	}
	fake.Close()
	if _, text, bad := callDNSLog(t, s, hunt, poll); !bad || !strings.Contains(text, "AutoAR does not answer right now") {
		t.Errorf("AutoAR is down: %s", text)
	}
}

// A hit that arrives after the check is over becomes a fact of the hunt, once, as one
// of a DNSLog server does. The hunt's own requests are none.
func TestLateCallbackBecomesAFact(t *testing.T) {
	s, f, fake := callbackServer(t)
	id := *mustFinding(t, s, f.FindingID).TaskID
	task := s.m.ResolveTask(strconv.FormatInt(id, 10))
	if err := s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if s.engine == nil {
		s.engine = NewEngine(s.m)
	}
	cb := newCallback(t, s, agent.RunInfo{TaskID: id})
	facts := func() (n int) {
		t.Helper()
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload::text LIKE '%'||$2||'%'`, task.ExpID, cb).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	fake.hit(cb, callbackHit{At: 1797918100, Kind: "request", Source: "172.20.0.4", Method: "GET", Path: "/c/" + cb, Own: true})
	s.pollCallbacks(t.Context())
	if n := facts(); n != 0 {
		t.Fatalf("%d facts of the hunt's own request", n)
	}
	fake.hit(cb, callbackHit{At: 1797918200, Kind: "request", Source: "203.0.113.7", Method: "GET", Path: "/c/" + cb})
	for range 2 {
		s.pollCallbacks(t.Context())
	}
	if n := facts(); n != 1 {
		t.Fatalf("%d facts of one hit", n)
	}
}

func mustFinding(t *testing.T, s *Server, id int64) *db.DBFinding {
	t.Helper()
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("finding %d: %v", id, err)
	}
	return f
}

// A DNSLog server the operator configured stays in charge; only the addresses AutoAR
// gave out before are still asked there.
func TestCallbackToolLeavesDNSLogAlone(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	s, f, fake := callbackServer(t)
	hunt := agent.RunInfo{TaskID: *mustFinding(t, s, f.FindingID).TaskID}
	id := newCallback(t, s, hunt)
	registered := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		registered++
		fmt.Fprint(w, `{"message":"registration successful"}`)
	}))
	defer provider.Close()
	if err := s.m.pg.SetSetting(settingDNSLog, `{"enabled":true,"server":"`+provider.URL+`","domain":"callbacks.example"}`); err != nil {
		t.Fatal(err)
	}
	asked := fake.asked
	if out, text, bad := callDNSLog(t, s, hunt, map[string]string{"action": "create"}); bad || !strings.HasSuffix(fmt.Sprint(out["domain"]), ".callbacks.example") || registered != 1 || fake.asked != asked {
		t.Fatalf("create with a DNSLog server: %s", text)
	}
	if out, text, bad := callDNSLog(t, s, hunt, map[string]string{"action": "poll", "id": id}); bad || out["observed"] != 0.0 {
		t.Fatalf("the address from before: %s", text)
	}
}

const (
	engineTokenVector = "ahe_431008022ab65083e1c7ebedb2706b927c18b96c919823705ac72d4d16a1e97a"
	ownHitVector      = "d77259a00e748956cfba1b10f59ac5130defb2cecf63e41a24a6e0ab2d155ade"
)

// AutoAR checks the same bytes (internal/huntengine/huntengine_test.go): a change here
// needs the same change there.
func TestCallbackVectors(t *testing.T) {
	a := testAutoARMode("http://autoar-api:8000")
	host := "autoar.example.com"
	id := "abcdefghijklmnopqrstuvwx"
	mark := func(rawURL string) string {
		r := httptest.NewRequest("GET", rawURL, nil)
		a.markOwnHit(r)
		return r.Header.Get(ownHitHeader)
	}
	if got := mark("https://autoar.example.com/c/" + id + ".js"); got != "" {
		t.Fatalf("marked before the host is known: %s", got)
	}
	a.callbackHost.Store(&host)
	for _, u := range []string{"/c/" + id, "/c/" + id + ".js", "/c/" + strings.ToUpper(id) + ".gif?o=x"} {
		if got := mark("https://AUTOAR.example.com:443" + u); got != ownHitVector {
			t.Errorf("%s: mark %q", u, got)
		}
	}
	for _, u := range []string{"https://cdn.example.com/c/" + id, "https://autoar.example.com/ui/", "https://autoar.example.com/x/c/" + id} {
		if got := mark(u); got != "" {
			t.Errorf("%s got the mark", u)
		}
	}
	if got := "ahe_" + a.mac("autoar-hunt/engine-token/v1"); got != engineTokenVector {
		t.Errorf("token %s", got)
	}
	var off *autoarMode
	off.markOwnHit(httptest.NewRequest("GET", "/c/"+id, nil)) // outside AutoAR mode
}

func TestCallbackHostOutlivesARestart(t *testing.T) {
	s, f, _ := callbackServer(t)
	task := *mustFinding(t, s, f.FindingID).TaskID
	newCallback(t, s, agent.RunInfo{TaskID: task})
	next := testAutoARMode("http://autoar-api:8000")
	t.Cleanup(func() { next.origin = nil; intercept.SetCallbackHost(nil); agent.FitCalls(false) })
	next.start(&Server{m: s.m, autoar: next})
	if host := next.callbackHost.Load(); host == nil || *host != "autoar.example.com" {
		t.Fatalf("host %v", host)
	}
	// The browser may type such an address into a form (intercept/watched.go).
	scope := intercept.TargetScope{TaskID: strconv.FormatInt(task, 10), Enabled: func() bool { return true }}
	for text, want := range map[string]int{"https://autoar.example.com/c/abcdefghijklmnopqrstuvwx.js": 0, "https://autoar.example.com/": 1} {
		in, _ := json.Marshal(map[string]string{"text": text})
		if asks, res := s.m.interceptor.CheckTargets(t.Context(), scope, "mcp__playwright__browser_type", in); len(asks) != want || res.Code != "" {
			t.Errorf("%s: %+v %+v", text, asks, res)
		}
	}
}
