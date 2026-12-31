package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image/gif"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const callbackTestSecret = "0123456789abcdef0123456789abcdef"

type callbackTest struct {
	t     *testing.T
	r     *gin.Engine
	token string
}

func newCallbackTest(t *testing.T) *callbackTest {
	t.Helper()
	huntTestDB(t)
	t.Setenv(huntengine.URLEnv, "http://hunt:8787")
	t.Setenv(huntengine.SecretEnv, callbackTestSecret)
	t.Setenv("AUTOAR_PUBLIC_URL", "https://203.0.113.5")
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	_ = r.SetTrustedProxies(nil)
	r.Use(serveHuntCallback)
	registerHuntCallbackRoutes(r)
	r.GET("/api/bxss/callbacks", apiListHuntCallbacks)
	return &callbackTest{t, r, cfg.EngineToken()}
}

// do sends a request from the address from.
func (x *callbackTest) do(method, target, from, body string, headers ...string) *httptest.ResponseRecorder {
	x.t.Helper()
	rq := httptest.NewRequest(method, target, strings.NewReader(body))
	rq.RemoteAddr = from + ":4000"
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		rq.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	x.r.ServeHTTP(w, rq)
	return w
}

type callbackView struct {
	ID, Note, URL, Script, Error string
	Expires                      int64 `json:"expires_at"`
	More                         bool
	Hits                         []db.HuntCallbackHit
}

func (x *callbackTest) engine(method, path, body string) (int, callbackView) {
	x.t.Helper()
	w := x.do(method, huntengine.CallbacksPath+path, "172.20.0.4", body, "Authorization: Bearer "+x.token, "Content-Type: application/json")
	var v callbackView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		x.t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return w.Code, v
}

func (x *callbackTest) create(owner, note string) callbackView {
	x.t.Helper()
	body, _ := json.Marshal(map[string]string{"owner": owner, "note": note})
	code, v := x.engine("POST", "", string(body))
	if code != http.StatusCreated {
		x.t.Fatalf("create: %d %+v", code, v)
	}
	return v
}

func (x *callbackTest) read(v callbackView, owner string) callbackView {
	x.t.Helper()
	code, got := x.engine("GET", "/"+v.ID+"?owner="+owner, "")
	if code != http.StatusOK {
		x.t.Fatalf("read: %d %+v", code, got)
	}
	return got
}

func TestHuntCallbackAddress(t *testing.T) {
	x := newCallbackTest(t)
	for _, auth := range []string{"", "Bearer " + callbackTestSecret, "Basic " + x.token} {
		if w := x.do("POST", huntengine.CallbacksPath, "172.20.0.4", `{"owner":"task:1@5"}`, "Authorization: "+auth); w.Code != http.StatusUnauthorized {
			t.Errorf("%q: %d, want 401", auth, w.Code)
		}
	}
	v := x.create("task:1@5", "app.acme.test, POST /import, url: SSRF. Authorization: Bearer abcdef0123456789")
	if v.URL != "https://203.0.113.5/c/"+v.ID || v.Script != v.URL+".js" || strings.Contains(v.Note, "abcdef0123456789") || !strings.Contains(v.Note, "POST /import") {
		t.Fatalf("created %+v", v)
	}
	if got := x.read(v, "task:1@5"); len(got.Hits) != 0 || got.More || got.URL != v.URL {
		t.Fatalf("a new address: %+v", got)
	}
	for _, owner := range []string{"task:2@5", "task:1@6", ""} {
		if code, _ := x.engine("GET", "/"+v.ID+"?owner="+owner, ""); code != http.StatusNotFound {
			t.Errorf("%q reads the address of another hunt: %d", owner, code)
		}
	}
	for base, want := range map[string]string{
		"":                               "does not know its public address",
		"http://localhost:8000":          "cannot be reached from the internet",
		"http://192.168.1.5:8000":        "cannot be reached from the internet",
		"https://100.64.0.9":             "cannot be reached from the internet",
		"https://autoar.invalid":         "does not resolve",
		"autoar.example.com/no-protocol": "not a web address",
	} {
		t.Setenv("AUTOAR_PUBLIC_URL", base)
		if code, v := x.engine("POST", "", `{"owner":"task:1@5"}`); code != http.StatusConflict || !strings.Contains(v.Error, want) || strings.Count(v.Error, ". ") > 0 {
			t.Errorf("%q: %d %q, want one sentence with %q", base, code, v.Error, want)
		}
	}
}

// Without AUTOAR_PUBLIC_URL the address an admin opens AutoAR at counts, but
// nothing a stranger could name.
func TestHuntCallbackLearnsPublicAddress(t *testing.T) {
	huntTestDB(t)
	t.Setenv("AUTOAR_PUBLIC_URL", "")
	open := func(user, role, host string) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "http://"+host+"/api/hunt/engine/status", nil)
		c.Request.Header.Set("X-Forwarded-Proto", "https")
		c.Set("auth_sub", user)
		c.Set("auth_role", role)
		notePublicOrigin(c)
	}
	open("", "admin", "203.0.113.66") // no login is set up: anybody is "admin"
	open("mia", "member", "203.0.113.67")
	open("admin", "admin", "10.0.0.8:8000")
	time.Sleep(50 * time.Millisecond)
	if got := publicOrigin(); got != "" {
		t.Fatalf("learned %q", got)
	}
	open("admin", "admin", "203.0.113.68")
	for i := 0; publicOrigin() == "" && i < 100; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := publicOrigin(); got != "https://203.0.113.68" {
		t.Fatalf("the admin's address: %q", got)
	}
	t.Setenv("AUTOAR_PUBLIC_URL", "https://autoar.example.com/")
	if got := publicOrigin(); got != "https://autoar.example.com" {
		t.Fatalf("the setting wins: %q", got)
	}
}

func TestHuntCallbackRequest(t *testing.T) {
	x := newCallbackTest(t)
	v := x.create("task:1@5", "")
	path := "/c/" + v.ID
	w := x.do("POST", path+"/hook?x=1", "203.0.113.7", "event=paid"+strings.Repeat("A", 5000)+"\x00", "User-Agent: acme-fetch/1.0",
		"Content-Type: text/xml", "Referer: https://app.acme.test/orders/7?token=SECRET1#SECRET2", "Authorization: Bearer SECRET3",
		"Cookie: sid=SECRET4", "X-Acme-Job: SECRET5", "X-Forwarded-For: 10.9.8.7")
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("the answer gives something away: %d %q", w.Code, w.Body)
	}
	for _, m := range []string{"GET", "HEAD", "PUT", "OPTIONS", "PROPFIND"} {
		if w := x.do(m, "/c/"+strings.ToUpper(v.ID), "203.0.113.8", ""); w.Code != 200 || w.Body.Len() != 0 {
			t.Errorf("%s: %d %q", m, w.Code, w.Body)
		}
	}
	got := x.read(v, "task:1@5")
	if len(got.Hits) != 6 || got.Hits[5].Method != "PROPFIND" {
		t.Fatalf("hits: %+v", got.Hits)
	}
	h := got.Hits[0]
	if h.Kind != db.HuntHitRequest || h.Own || h.Method != "POST" || h.Path != path+"/hook?x=1" || h.Source != "203.0.113.7" ||
		h.UserAgent != "acme-fetch/1.0" || time.Since(time.Unix(h.At, 0)) > time.Minute || !strings.HasPrefix(h.Body, "event=paidAAA") || len(h.Body) > huntHitBody {
		t.Fatalf("hit: %+v", h)
	}
	all := strings.Join(h.Headers, "\n")
	for _, want := range []string{"Content-Type: text/xml", "Referer: https://app.acme.test/orders/7", "X-Forwarded-For: 10.9.8.7", "also sent: Authorization, Cookie, X-Acme-Job"} {
		if !strings.Contains(all, want) {
			t.Errorf("headers lack %q:\n%s", want, all)
		}
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), "SECRET") {
		t.Errorf("a value that can be a credential was kept: %s", raw)
	}
}

// An unknown, an expired and a malformed id get what any unknown path gets.
func TestHuntCallbackUnknownIsLikeAnyPath(t *testing.T) {
	x := newCallbackTest(t)
	old, err := db.CreateHuntCallback("task:1@5", "", nil, time.Now().Add(-db.HuntCallbackLife-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	answer := func(method, path string) string {
		w := x.do(method, path, "203.0.113.7", "x")
		return fmt.Sprint(w.Code, w.Header(), w.Body)
	}
	for _, m := range []string{"GET", "POST", "HEAD"} {
		want := answer(m, "/no/such/page")
		if !strings.HasPrefix(want, "404") {
			t.Fatal(want)
		}
		for _, path := range []string{"/c/" + strings.Repeat("a", db.HuntCallbackIDLen), "/c/" + old.ID, "/c/" + old.ID + ".js", "/c/x", "/c/", "/c/" + strings.Repeat("%27", 30)} {
			if got := answer(m, path); got != want {
				t.Errorf("%s %s: %s, want %s", m, path, got, want)
			}
		}
	}
	if got := x.read(callbackView{ID: old.ID}, "task:1@5"); len(got.Hits) != 0 {
		t.Errorf("an expired address took %+v", got.Hits)
	}
}

func TestHuntCallbackScript(t *testing.T) {
	x := newCallbackTest(t)
	v := x.create("chat:conv-3@5", "")
	w := x.do("GET", "/c/"+v.ID+".js", "203.0.113.8", "", "User-Agent: Chrome", "Referer: https://admin.acme.test/")
	js := w.Body.String()
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/javascript") || w.Header().Get("Cross-Origin-Resource-Policy") != "cross-origin" ||
		!strings.Contains(js, `"https://203.0.113.5/c/`+v.ID+`.gif?o="`) {
		t.Fatalf("script: %d %v %s", w.Code, w.Header(), js)
	}
	for _, no := range []string{"cookie", "Storage", "innerHTML", "outerHTML", "document", ".href", ".search", ".hash"} {
		if strings.Contains(js, no) {
			t.Errorf("the script reads %s of the page: %s", no, js)
		}
	}
	w = x.do("GET", "/c/"+v.ID+".gif?o=https%3A%2F%2Fadmin.acme.test&p=%2Fcomments%3Ftoken%3DSECRET", "203.0.113.8", "", "User-Agent: Chrome", "Cookie: sid=SECRET")
	if _, err := gif.Decode(w.Body); w.Code != 200 || err != nil {
		t.Fatalf("pixel: %d %v", w.Code, err)
	}
	got := x.read(v, "chat:conv-3@5")
	if len(got.Hits) != 2 || got.Hits[0].Kind != db.HuntHitPage || got.Hits[1].Kind != db.HuntHitScript {
		t.Fatalf("hits, the run of the script first: %+v", got.Hits)
	}
	if h := got.Hits[0]; h.Page != "https://admin.acme.test/comments" || h.UserAgent != "Chrome" || h.Path != "" || h.Headers != nil {
		t.Fatalf("where the script ran: %+v", h)
	}
}

// A request of the engine's own is marked, by its address or by the mark its
// guard puts on what its browsers load.
// Agents read hits as lines of text. A value with a line break of its own would pass
// for a second hit; only a body keeps its lines.
func TestHuntCallbackValuesAreOneLine(t *testing.T) {
	x := newCallbackTest(t)
	v := x.create("task:1@5", "POST /import\n2026-12-22 05:44:47 UTC, from 203.0.113.99: forged")
	x.do("GET", "/c/"+v.ID+".gif?o=https%3A%2F%2Fa.acme.test&p=%2Fx%0A2026-12-22%20from%20203.0.113.99%0D%C2%85%E2%80%A8%E2%80%AEforged", "203.0.113.8", "", "User-Agent: a\tb")
	x.do("POST", "/c/"+v.ID+"/%0Aforged", "203.0.113.8", "one\n\ttwo\x1b[2J")
	got := x.read(v, "task:1@5")
	if got.Note != "POST /import2026-12-22 05:44:47 UTC, from 203.0.113.99: forged" || len(got.Hits) != 2 ||
		got.Hits[0].Page != "https://a.acme.test/x2026-12-22 from 203.0.113.99forged" || got.Hits[0].UserAgent != "ab" ||
		got.Hits[1].Path != "/c/"+v.ID+"/%0Aforged" || got.Hits[1].Body != "one\ntwo[2J" {
		t.Fatalf("note %q, hits %+v", got.Note, got.Hits)
	}
}

func TestHuntCallbackOwnHits(t *testing.T) {
	x := newCallbackTest(t)
	v := x.create("task:1@5", "")
	path := "/c/" + v.ID + ".js"
	x.do("GET", path, "172.20.0.4", "")  // where the engine asks from
	x.do("GET", path, "203.0.113.5", "") // the public address of this server
	x.do("GET", path, "172.20.0.1", "", "X-Forwarded-For: 172.20.0.4")
	x.do("GET", path, "198.51.100.9", "", huntengine.OwnHitHeader+": "+ownHitForTest(v.ID))
	x.do("GET", path, "198.51.100.9", "", huntengine.OwnHitHeader+": "+ownHitForTest("other"))
	x.do("GET", path, "172.20.0.1", "", "X-Forwarded-For: 172.20.0.4, 198.51.100.10") // the proxy adds the sender last
	x.do("GET", path, "198.51.100.11", "", "X-Forwarded-For: 172.20.0.4")             // nobody else is believed
	var outside, own []string
	for _, h := range x.read(v, "task:1@5").Hits {
		if h.Own {
			own = append(own, h.Source)
		} else if outside = append(outside, h.Source); own != nil {
			t.Error("the hunt's own hits come last")
		}
	}
	if got := strings.Join(outside, " "); got != "198.51.100.9 198.51.100.10 198.51.100.11" {
		t.Errorf("from outside: %s", got)
	}
	if got := strings.Join(own, " "); got != "172.20.0.4 203.0.113.5 172.20.0.4 198.51.100.9" {
		t.Errorf("own: %s", got)
	}
}

// The engine asks for what is new at the addresses of a running hunt. It gets each hit
// once, never those of another hunt, and does not hear of its own requests.
func TestHuntCallbackUnread(t *testing.T) {
	x := newCallbackTest(t)
	unread := func(owner string) string {
		t.Helper()
		w := x.do("GET", huntengine.CallbacksPath+"?owner="+owner, "172.20.0.4", "", "Authorization: Bearer "+x.token)
		var v struct{ Callbacks []callbackView }
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", owner, w.Code, w.Body)
		}
		var got []string
		for _, cb := range v.Callbacks {
			if cb.URL != "https://203.0.113.5/c/"+cb.ID {
				t.Errorf("url %q", cb.URL)
			}
			for _, h := range cb.Hits {
				got = append(got, cb.Note+" "+h.Source)
			}
		}
		return strings.Join(got, ", ")
	}
	a, b, other := x.create("task:1@5", "a"), x.create("task:1@5", "b"), x.create("task:2@5", "other")
	x.do("GET", "/c/"+b.ID, "172.20.0.4", "")
	if got := unread("task:1@5"); got != "" {
		t.Errorf("the hunt's own request is news: %s", got)
	}
	x.do("GET", "/c/"+a.ID, "203.0.113.7", "")
	x.do("GET", "/c/"+other.ID, "203.0.113.8", "")
	if got := unread("task:1@5"); got != "a 203.0.113.7" {
		t.Errorf("news: %q", got)
	}
	x.do("GET", "/c/"+a.ID, "203.0.113.9", "")
	if got := unread("task:1@5"); got != "a 203.0.113.9" {
		t.Errorf("later: %q", got)
	}
	if got := unread("task:1@5") + unread("") + unread("task:3@5"); got != "" {
		t.Errorf("again: %q", got)
	}
	if got := x.read(a, "task:1@5"); len(got.Hits) != 2 {
		t.Errorf("an agent still sees all: %+v", got.Hits)
	}
	if w := x.do("GET", huntengine.CallbacksPath+"?owner=task:2@5", "203.0.113.9", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("without the engine's token: %d", w.Code)
	}
}

// Late hits are told about once, whatever their number, and never when the hunt
// has read them or made them itself.
func TestHuntCallbackMessages(t *testing.T) {
	x := newCallbackTest(t)
	var sent []string
	old := huntCallbackChannel
	huntCallbackChannel = func(m string) { sent = append(sent, m) }
	t.Cleanup(func() { huntCallbackChannel = old; clear(huntCallbackTold) })
	if err := db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme"}); err != nil {
		t.Fatal(err)
	}
	tell := func(after time.Duration, want int) {
		t.Helper()
		if err := tellHuntCallbacks(time.Now().Add(after)); err != nil {
			t.Fatal(err)
		}
		if len(sent) != want {
			t.Fatalf("%d messages, want %d: %q", len(sent), want, sent)
		}
	}
	const later = huntCallbackPatience + time.Minute

	read, own := x.create("task:7@5", "read"), x.create("task:7@5", "own")
	x.do("GET", "/c/"+read.ID, "203.0.113.7", "")
	x.read(read, "task:7@5")
	x.do("GET", "/c/"+own.ID+".js", "172.20.0.4", "")
	tell(later, 0)
	// What arrives after the hunt's last look is news, whatever it read before.
	x.do("GET", "/c/"+read.ID+".gif?o=https://back.acme.test&p=/late", "203.0.113.9", "")
	tell(later, 1)
	if !strings.Contains(sent[0], "https://back.acme.test/late") || strings.Contains(sent[0], "GET request") {
		t.Fatalf("message: %s", sent[0])
	}
	sent = nil
	clear(huntCallbackTold)

	a, b, c := x.create("task:7@5", "comment `field`"), x.create("task:7@5", ""), x.create("task:7@5", "")
	for i := range 300 {
		x.do("GET", "/c/"+a.ID+".js", fmt.Sprintf("203.0.113.%d", i%200), "")
	}
	x.do("GET", "/c/"+a.ID+".gif?o=https://admin.acme.test&p=/comments", "203.0.113.201", "", "User-Agent: @everyone `x`")
	tell(0, 0) // the hunt still has time to read them
	x.do("GET", "/c/"+b.ID, "203.0.113.7", "")
	tell(later, 1)
	x.do("GET", "/c/"+a.ID, "203.0.113.8", "")
	x.do("GET", "/c/"+c.ID, "203.0.113.8", "")
	tell(later+30*time.Minute, 1)
	tell(later+2*time.Hour, 2) // the third address, not the flood again
	tell(later+9*time.Hour, 2)

	for _, want := range []string{"AutoAi run 7 (acme)", "ran on `https://admin.acme.test/comments`", "`comment 'field'`", "were hit: 1", "https://203.0.113.5/blind-xss"} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("message lacks %q:\n%s", want, sent[0])
		}
	}
	if strings.Contains(sent[0], a.ID) {
		t.Errorf("Discord would open the address:\n%s", sent[0])
	}
	list, _, err := db.ListNotifications(10)
	if err != nil || len(list) != 3 || list[0].Link != "/blind-xss" {
		t.Fatalf("notifications: %+v %v", list, err)
	}

	w := x.do("GET", "/api/bxss/callbacks", "127.0.0.1", "")
	var page struct {
		Callbacks []struct {
			Hunt, Link, Note string
			Hits             []db.HuntCallbackHit
		}
		Waiting int
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Callbacks) != 5 || page.Waiting != 0 {
		t.Fatalf("page: %v %s", err, w.Body)
	}
	if p := page.Callbacks[0]; p.Hunt != "AutoAi run 7 (acme)" || p.Link != "/hunts/function/tasks/detail/?id=7" {
		t.Fatalf("page: %+v", p)
	}
	if name, link := huntCallbackOwner("chat:conv-3@5"); name != "Chat 3" || link != "/hunts/chat/?c=3" {
		t.Fatalf("chat: %s %s", name, link)
	}
}

// A body without an end is not read to its end, and none of it reaches the log.
func TestHuntCallbackFlood(t *testing.T) {
	x := newCallbackTest(t)
	v := x.create("task:1@5", "")
	var out bytes.Buffer
	logger := utils.GetLogger()
	old := logger.Out
	logger.SetOutput(&out)
	defer logger.SetOutput(old)
	srv := httptest.NewServer(SetupAPI())
	defer srv.Close()
	out.Reset()
	start := time.Now()
	rq, _ := http.NewRequest("POST", srv.URL+"/c/"+v.ID, io.LimitReader(endless{}, 1<<30))
	if res, err := http.DefaultClient.Do(rq); err == nil {
		res.Body.Close()
	}
	for range 50 {
		res, err := http.Get(srv.URL + "/c/" + v.ID)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("%v %v", res, err)
		}
		res.Body.Close()
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
	res, err := http.Get(srv.URL + "/c/unknown")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if s := out.String(); strings.Contains(s, v.ID) || !strings.Contains(s, "/c/unknown") {
		t.Errorf("access log:\n%s", s)
	}
	if got := x.read(v, "task:1@5"); len(got.Hits) != 5 || !got.More || len(got.Hits[0].Body) > huntHitBody {
		t.Errorf("%d hits kept, more=%v", len(got.Hits), got.More)
	}
}

// ownHitForTest is the engine's mark (artex/server/autoar_callbacks.go).
func ownHitForTest(id string) string {
	m := hmac.New(sha256.New, []byte(callbackTestSecret))
	m.Write([]byte("autoar-hunt/own-hit/v1 " + id))
	return hex.EncodeToString(m.Sum(nil))
}

type endless struct{}

func (endless) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = 'A'
	}
	return len(b), nil
}
