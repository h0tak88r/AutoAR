package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// call is a request beside the others: x.do may not run twice at once.
func (x *linkTest) call(bearer, method, path string, in any) (int, map[string]any) {
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	x.r.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

type driveAnswer struct {
	code int
	out  map[string]any
}

// work sends a step of an agent, as the engine does.
func (x *linkTest) work(task int, account string, step map[string]any) <-chan driveAnswer {
	x.t.Helper()
	cfg, err := huntengine.Load()
	if err != nil {
		x.t.Fatal(err)
	}
	done := make(chan driveAnswer, 1)
	go func() {
		code, out := x.call(cfg.EngineToken(), "POST", huntengine.BrowserDrivePath, map[string]any{"task": task, "created": 1_800_000_000 + task, "account": account, "step": step})
		done <- driveAnswer{code, out}
	}()
	return done
}

// poll is the extension asking for a step.
func (x *linkTest) poll(token string) map[string]any {
	x.t.Helper()
	code, out := x.call(token, "POST", "/api/browser-link/drive", map[string]any{})
	if code != http.StatusOK {
		x.t.Fatalf("poll: %d %v", code, out)
	}
	step, _ := out["step"].(map[string]any)
	return step
}

func (x *linkTest) stepDone(token string, step map[string]any, more map[string]any) {
	x.t.Helper()
	in := map[string]any{"id": step["id"]}
	for k, v := range more {
		in[k] = v
	}
	if code, out := x.call(token, "POST", "/api/browser-link/drive/done", in); code != http.StatusOK {
		x.t.Fatalf("done: %d %v", code, out)
	}
}

func (x *linkTest) refused(what string, a driveAnswer, want string) {
	x.t.Helper()
	if a.code != http.StatusConflict || !strings.Contains(fmt.Sprint(a.out["error"]), want) {
		x.t.Errorf("%s: %d %v, want %q", what, a.code, a.out, want)
	}
}

func shorter(t *testing.T, d *time.Duration, to time.Duration) {
	was := *d
	*d = to
	t.Cleanup(func() { *d = was })
}

// The whole way: the switch, a step and its page, a page outside the scope, and the end.
func TestBrowserDrive(t *testing.T) {
	shorter(t, &browserDrivePoll, 30*time.Millisecond)
	x := newLinkTest(t)
	token := x.link(12, "attacker")
	lent := func() any { return x.links(12)[0].(map[string]any)["lent"] }
	open := map[string]any{"work": 7, "do": "goto", "url": "https://app.example.com/orders?a=1&b=2"}
	x.refused("before the switch is on", <-x.work(12, "", open), "No browser is lent to this hunt right now")
	if lent() != false || len(x.e.hints) != 0 {
		t.Errorf("not lent: %v %v", lent(), x.e.hints)
	}

	for range 3 {
		if step := x.poll(token); step != nil {
			t.Fatalf("a step from nowhere: %v", step)
		}
	}
	if len(x.e.hints) != 1 || x.e.hints[0]["lent"] != true || x.e.hints[0]["account"] != "attacker" || lent() != true {
		t.Errorf("the hunt is told %v, lent %v", x.e.hints, lent())
	}
	isLent := func(task int) any { return (<-x.work(task, "", map[string]any{"work": 7, "do": "lent"})).out["lent"] }
	if isLent(12) != true || isLent(13) != false {
		t.Errorf("the engine hears: hunt 12 %v, hunt 13 %v", isLent(12), isLent(13))
	}
	x.refused("another hunt", <-x.work(13, "", open), "No browser is lent")
	x.refused("a page nobody has seen", <-x.work(12, "", map[string]any{"work": 7, "do": "click", "ref": 0}), "You have not seen a page")

	browserDrivePoll = 5 * time.Second
	a := x.work(12, "ATTACKER ", open)
	step := x.poll(token)
	if step["do"] != "goto" || step["url"] != open["url"] || huntJSONInt(step["work"]) != 7 || step["on"] != nil {
		t.Fatalf("the extension gets %v", step)
	}
	page := map[string]any{"url": "https://app.example.com/orders", "text": "Orders <b> & more", "checks": []any{}}
	x.stepDone(token, step, map[string]any{"host": "App.Example.com", "page": page, "dialogs": []any{map[string]any{"type": "alert"}}})
	if got := <-a; got.code != http.StatusOK || got.out["host"] != "App.Example.com" || got.out["page"].(map[string]any)["text"] != page["text"] || got.out["dialogs"] == nil {
		t.Fatalf("the agent gets %v", got)
	}

	// What acts on a page goes to the host the agent has seen, each work on its own.
	a = x.work(12, "", map[string]any{"work": 7, "do": "click", "ref": 0, "on": "evil.example.net"})
	if step = x.poll(token); step["on"] != "app.example.com" || step["ref"] != 0.0 {
		t.Errorf("a click: %v", step)
	}
	x.refused("the page of another work", <-x.work(12, "", map[string]any{"work": 8, "do": "key", "key": "Enter"}), "You have not seen a page")
	x.stepDone(token, step, map[string]any{"host": "www.example.net", "page": map[string]any{"text": "SECRET"}, "screenshot": "SECRET"})
	if got := <-a; got.code != http.StatusOK || !strings.Contains(fmt.Sprint(got.out["error"]), "outside the scope") || got.out["page"] != nil || strings.Contains(fmt.Sprint(got.out), "SECRET") || got.out["host"] != "" {
		t.Errorf("a page outside the scope: %v", got)
	}
	x.refused("after that", <-x.work(12, "", map[string]any{"work": 7, "do": "screenshot"}), "You have not seen a page")
	a = x.work(12, "", map[string]any{"work": 7, "do": "read"})
	step = x.poll(token)
	x.stepDone(token, step, map[string]any{"error": "You have no tab open in this browser. Open a page with goto."})
	if got := <-a; got.out["error"] != "You have no tab open in this browser. Open a page with goto." {
		t.Errorf("the extension's own words: %v", got)
	}

	// The tabs to go to: none that the hunt has no business with, whatever the extension says.
	a = x.work(12, "", map[string]any{"work": 7, "do": "tabs"})
	step = x.poll(token)
	x.stepDone(token, step, map[string]any{"outside": 1, "tabs": []any{
		map[string]any{"tab": 5, "url": "https://app.example.com/orders", "title": "Orders", "yours": true, "here": true},
		map[string]any{"tab": 6, "url": "https://bank.example.net/", "title": "SECRET"},
		map[string]any{"tab": 7, "url": "file:///SECRET", "title": "SECRET"},
		map[string]any{"tab": 8, "url": "https://app.example.org@evil.example.net/", "title": "SECRET"},
	}})
	if got := <-a; got.out["error"] != nil || len(got.out["tabs"].([]any)) != 1 || got.out["outside"] != 1.0 || strings.Contains(fmt.Sprint(got.out), "SECRET") {
		t.Errorf("the tabs: %v", got)
	}
	a = x.work(12, "", map[string]any{"work": 7, "do": "switch", "tab": 5})
	if step = x.poll(token); step["tab"] != 5.0 || step["on"] != nil {
		t.Errorf("a switch: %v", step)
	}
	x.stepDone(token, step, map[string]any{"host": "app.example.com", "page": page, "shown": "AutoAR: Hunt of 12"})
	if got := <-a; got.out["shown"] != "AutoAR: Hunt of 12" {
		t.Errorf("where the tab is: %v", got)
	}
	a = x.work(12, "", map[string]any{"work": 7, "do": "tabs"})
	step = x.poll(token)
	x.stepDone(token, step, nil)
	<-a
	a = x.work(12, "", map[string]any{"work": 7, "do": "show"})
	if step = x.poll(token); step["on"] != "app.example.com" {
		t.Errorf("after the list it is where it was: %v", step)
	}
	x.stepDone(token, step, map[string]any{"host": "app.example.com", "page": page})
	<-a
	a = x.work(12, "", map[string]any{"work": 7, "do": "close"})
	step = x.poll(token)
	x.stepDone(token, step, nil)
	if got := <-a; got.code != http.StatusOK || got.out["error"] != nil {
		t.Errorf("a closed tab is no error: %v", got)
	}
	x.refused("after the end of the tab", <-x.work(12, "", map[string]any{"work": 7, "do": "screenshot"}), "You have not seen a page")

	// The switch goes off while a step is on its way, and another one waits.
	a = x.work(12, "", open)
	step = x.poll(token)
	b := x.work(12, "", open)
	for len(x.queue()) == 0 {
		time.Sleep(time.Millisecond)
	}
	if code, _ := x.call(token, "DELETE", "/api/browser-link/drive", nil); code != http.StatusNoContent {
		t.Errorf("the switch: %d", code)
	}
	for _, c := range []<-chan driveAnswer{a, b} {
		if got := <-c; got.out["error"] != browserDriveTaken {
			t.Errorf("taken back: %v", got)
		}
	}
	x.stepDone(token, step, map[string]any{"host": "app.example.com", "page": page}) // too late
	if lent() != false {
		t.Error("it is still lent")
	}
	x.refused("after the switch", <-x.work(12, "", open), "No browser is lent")
	if did := strings.Join(x.audited(""), "\n"); strings.Count(did, "lent") != 1 || strings.Count(did, "took back") != 1 {
		t.Errorf("the activity log: %s", did)
	}
}

// queue are the steps that wait for the first link of hunt 12.
func (x *linkTest) queue() []*browserStepAsk {
	id := x.links(12)[0].(map[string]any)["id"].(string)
	var out []*browserStepAsk
	browserDriveOf(id, func(d *browserDrive) { out = append(out, d.queue...) })
	return out
}

// Two lent browsers are two accounts: an agent names the one it means.
func TestBrowserDriveOfTwoAccounts(t *testing.T) {
	shorter(t, &browserDrivePoll, 10*time.Millisecond)
	x := newLinkTest(t)
	attacker, victim := x.link(12, "attacker"), x.link(12, "victim")
	x.link(12, "not lent")
	x.poll(attacker)
	x.poll(victim)
	open := map[string]any{"work": 7, "do": "goto", "url": "https://app.example.com/"}
	x.refused("no account", <-x.work(12, "", open), "Name the account: ")
	x.refused("not a lent one", <-x.work(12, "not lent", open), "There is: ")
	browserDrivePoll = 5 * time.Second
	a := x.work(12, "victim", open)
	step := x.poll(victim)
	x.stepDone(attacker, step, map[string]any{"host": "app.example.com", "page": map[string]any{"text": "of another browser"}})
	x.stepDone(victim, step, map[string]any{"host": "app.example.com", "page": map[string]any{"text": "of the victim"}})
	if got := <-a; got.out["page"].(map[string]any)["text"] != "of the victim" {
		t.Errorf("the agent gets %v", got)
	}
}

// A browser that says nothing, a hunt that ends, and requests of others.
func TestBrowserDriveEnds(t *testing.T) {
	shorter(t, &browserDrivePoll, 10*time.Millisecond)
	shorter(t, &browserDriveStep, 100*time.Millisecond)
	x := newLinkTest(t)
	token := x.link(12, "attacker")
	x.poll(token)
	open := map[string]any{"work": 7, "do": "goto", "url": "https://app.example.com/"}
	if got := <-x.work(12, "", open); got.out["error"] != browserDriveLate {
		t.Errorf("nobody took it: %v", got)
	}
	if step := x.poll(token); step != nil {
		t.Errorf("a step that nobody waits for: %v", step)
	}
	shorter(t, &browserDriveGrace, 0)
	x.refused("a browser that asks no more", <-x.work(12, "", open), "it has not answered for")
	if l := x.links(12)[0].(map[string]any); l["lent"] != false || l["seen_seconds_ago"].(float64) > 60 {
		t.Errorf("its line: %v", l)
	}
	dropBrowserDrive(x.links(12)[0].(map[string]any)["id"].(string))
	x.refused("nobody lends it", <-x.work(12, "", open), "No browser is lent")
	browserDrivesSince = time.Now()
	x.refused("AutoAR has just started", <-x.work(12, "", open), "try again then")
	x.refused("a hunt without a linked browser", <-x.work(13, "", open), "No browser is lent")
	browserDrivesSince = time.Time{}
	browserDriveGrace = time.Minute
	x.poll(token)

	for path, in := range map[string]any{"/api/browser-link/drive": map[string]any{}, "/api/browser-link/drive/done": map[string]any{"id": 1}} {
		if code, _ := x.call("abl_wrong", "POST", path, in); code != http.StatusUnauthorized {
			t.Errorf("%s without a link: %d", path, code)
		}
	}
	for _, bearer := range []string{"", token, "s1"} {
		if code, _ := x.call(bearer, "POST", huntengine.BrowserDrivePath, map[string]any{"task": 12, "created": 1_800_000_012, "step": open}); code != http.StatusUnauthorized && code != http.StatusForbidden && code != http.StatusNotFound {
			t.Errorf("a step of %q: %d", bearer, code)
		}
	}
	if got := <-x.work(12, "", map[string]any{"do": "goto"}); got.code != http.StatusBadRequest {
		t.Errorf("a step of nobody: %v", got)
	}

	x.e.tasks[0]["status"] = "done"
	if code, _ := x.call(token, "POST", "/api/browser-link/drive", map[string]any{}); code == http.StatusOK {
		t.Error("the hunt is over, and its browser is still asked for")
	}
	x.refused("the AutoAi run is over", <-x.work(12, "", open), "No browser is lent")
}
