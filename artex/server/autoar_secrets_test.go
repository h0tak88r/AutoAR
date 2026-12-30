package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/artex/traffic"
	"github.com/andybalholm/brotli"
)

func TestSecretFormsAreMasked(t *testing.T) {
	const password = `S3 "pw&1'!*`
	m := newTextMasker(secretForms("alice", password), nil)
	for name, text := range map[string]string{
		"raw":                password,
		"form":               "pw=S3+%22pw%261%27%21*&x=1",
		"curl":               "pw=S3%20%22pw%261%27%21%2A",
		"lower case hex":     "pw=S3%20%22pw%261%27%21%2a",
		"encodeURIComponent": "pw=S3%20%22pw%261'!*",
		"basic":              "Authorization: Basic YWxpY2U6UzMgInB3JjEnISo=",
		"base64":             `{"pw":"UzMgInB3JjEnISo="}`,
		"json":               `{"pw":"S3 \"pw&1'!*"}`,
		"json from Go":       `{"pw":"S3 \"pw\u00261'!*"}`,
		"json in json":       `{"arguments":"{\"pw\":\"S3 \\\"pw&1'!*\"}"}`,
	} {
		if got := m.Replace(text); !strings.Contains(got, secretMask) || strings.Contains(got, "pw&1") || strings.Contains(got, "pw%261") || strings.Contains(got, "UzMg") {
			t.Errorf("%s: %s", name, got)
		}
	}
	// A password of digits must not break a document's numbers or fields.
	m = newTextMasker([]string{"123456"}, nil)
	if got := string(m.json([]byte(`{"123456":123456,"status":"123456","x":["a123456"]}`))); got != `{"123456":123456,"status":"123456","x":["a[hidden]"]}` {
		t.Errorf("json = %s", got)
	}
	if got := newTextMasker([]string{"hunter2", "hunter2-long"}, nil).Replace("a hunter2-long b"); got != "a [hidden] b" {
		t.Errorf("one password begins with another: %q", got)
	}
	// A password that runs into the next one, as a reader can add it to a test account.
	m = newTextMasker([]string{"word=h", "hunter2", "hunter2-long", "2-long, and"}, nil)
	if got := m.Replace("password=hunter2-long, and word=hunter2, hunter2hunter2"); got != "pass[hidden] [hidden], [hidden][hidden]" {
		t.Errorf("passwords that overlap: %q", got)
	}
	if got := (&textMasker{}).Replace("text"); got != secretMask {
		t.Errorf("unknown secrets: %q", got)
	}
}

// When the passwords cannot be read, a reader reads no text at all.
func TestUnreadPasswordsHideEveryText(t *testing.T) {
	doc := `{"id":1,"list":["y"],"note":"x","status":"open"}`
	if got := string((&textMasker{}).json([]byte(doc))); got != `{"id":1,"list":["[hidden]"],"note":"[hidden]","status":"open"}` {
		t.Errorf("a reader: %s", got)
	}
	if got := string((*textMasker)(nil).json([]byte(doc))); got != doc {
		t.Errorf("an admin: %s", got)
	}
}

// AutoAR stores what it reads as a reader, so a text that is all hidden is no answer.
func TestAnswersThatCannotBeCheckedAreNotSent(t *testing.T) {
	g, _ := memberServer(t, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the passwords cannot be read
	w := httptest.NewRecorder()
	g.s.masked(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"note": "x"}) })(w,
		withPrincipal(httptest.NewRequest("GET", "/", nil).WithContext(ctx), Principal{Username: "bob", Method: AuthAutoAR, Role: roleReader}))
	if w.Code != 503 || strings.Contains(w.Body.String(), "note") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestReadersNeverSeeTestAccountPasswords(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	m.traffic = tr
	s := &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode(""), ctx: t.Context(),
		side: newSideQuestionState()}
	task, id := resumeTestTask(t, m)
	secret := fmt.Sprintf("Hunter2-&%d", time.Now().UnixNano())
	encoded := strings.ReplaceAll(secret, "&", "%26")
	// The password was replaced since: records made with it stay hidden.
	for _, p := range []string{secret, "another-one"} {
		if _, err := m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "alice", Password: p}); err != nil {
			t.Fatal(err)
		}
	}

	big := strings.Repeat("x", 300<<10) + secret
	if err := tr.RecordExternal(traffic.ExternalExchange{Method: "POST", URL: "https://shop.example/login?pw=" + encoded, Status: 200,
		RequestHeaders: map[string]string{"X-Pw": secret}, RequestBody: "pw=" + encoded, ResponseBody: big}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"tool_use", "tool_result"} {
		if _, err := task.Store.AppendActivity(db.Activity{Worker: "work#1", Kind: kind, Tool: "Bash", Summary: "Bash curl -d pw=" + secret, Detail: "curl -d pw=" + secret}); err != nil {
			t.Fatal(err)
		}
	}
	conv, err := m.pg.CreateConversation("mainagent", "x", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteConversation(conv.ID) })
	step, err := m.pg.AppendConvActivity(conv.ID, db.Activity{Kind: "tool_use", Tool: "Bash", Summary: "curl " + secret, Detail: "curl " + secret})
	if err != nil {
		t.Fatal(err)
	}
	snap := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: conv.ID}, RunID: 1, Version: 1, CapturedAt: time.Now()}
	if err := m.pg.SaveSideSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	side, _, err := m.pg.StartSideRequest(t.Context(), snap, "c1", "is "+secret+" right?")
	if err != nil {
		t.Fatal(err)
	}
	side.Status, side.Sequence = "completed", 1
	if _, err := m.pg.UpdateSideRequest(t.Context(), *side); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]any{"command": "curl -d pw=" + secret, "timeout": 5})
	var pending int64
	if err := m.pg.QueryRow(`INSERT INTO intercept_pending (task_id, agent_name, tool_name, tool_input, status, reason) VALUES ($1,'worker','Bash',$2,'pending',$3) RETURNING id`,
		task.ID, input, "sends "+secret).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) }) // other tests count what waits
	// Agents quote their requests in what they record.
	quoted := "log in with curl -d pw=" + secret
	for kind, state := range map[string]string{"fact": "confirmed", "intent": "open", "goal": "open"} {
		if _, err := task.Store.AddNode(kind, map[string]any{"summary": quoted, "text": quoted, "evidence": quoted}, 1, state, "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	node, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": quoted, "evidence": quoted, "severity": "high"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := m.pg.AddFinding(id, node, "idor", "x", "high", quoted, quoted, "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFindingsByTask(id) })
	var asset int64
	if err := m.pg.QueryRow(`INSERT INTO assets(type,domain,root_domain) VALUES ('subdomain',$1,'example.test') RETURNING id`, fmt.Sprintf("s%d.example.test", id)).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM assets WHERE id=$1`, asset) })
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": quoted}, 1, "confirmed", "worker", []int64{asset}); err != nil {
		t.Fatal(err)
	}
	for q, row := range map[string]int64{
		`INSERT INTO finding_retests(finding_id,notes,snapshot,evidence) VALUES ($2,'','{}',$1)`: finding,
		`UPDATE conversations SET title=$1 WHERE id=$2`:                                          conv.ID,
		`UPDATE tasks SET description=$1 WHERE id=$2`:                                            id, // an agent can write one, with spawn_task
	} {
		if _, err := m.pg.Exec(q, quoted, row); err != nil {
			t.Fatal(err)
		}
	}
	task.Description = quoted
	task.Guard.Hooks().PreToolUse(t.Context(), "Bash", input)
	h := s.Handler()
	get := func(role, path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signAs(httptest.NewRequest("GET", path, nil), "alice", role, time.Now()))
		return w.Code, w.Body.String()
	}
	_, list := get("admin", "/api/traffic?host=shop.example")
	var page struct{ Exchanges []struct{ ID string } }
	if err := json.Unmarshal([]byte(list), &page); err != nil || len(page.Exchanges) != 1 {
		t.Fatalf("traffic list: %v %s", err, list)
	}
	exchange := page.Exchanges[0].ID
	_, detail := get("admin", "/api/traffic/exchange?id="+exchange)
	paths := []string{
		"/api/traffic?host=shop.example",
		"/api/traffic/exchange?id=" + exchange,
		"/api/traffic/export/har?host=shop.example",
		"/api/commands?q=curl",
		"/api/intercept/pending",
		"/api/intercept/pending/" + strconv.FormatInt(pending, 10),
		"/api/intercept/history",
		"/api/intercept/history?page=1&size=50",
		"/api/intercept/history/" + strconv.FormatInt(pending, 10),
		"/api/intercept/task/" + task.ID,
		"/api/exploration/findings?task=" + task.ID,
		fmt.Sprintf("/api/exploration/findings/%d", finding),
		"/api/exploration/findings/export?scope=all&format=json",
		"/api/exploration/findings/export?scope=all&format=md-single",
		"/api/exploration/findings/stats",
		fmt.Sprintf("/api/exploration/findings/%d/retests", finding),
		"/api/exploration/graph?task=" + task.ID,
		"/api/exploration/nodes?kind=fact&task=" + task.ID,
		"/api/exploration/intents?task=" + task.ID,
		"/api/tasks",
		"/api/tasks/" + task.ID,
		"/api/tasks/" + task.ID + "/goals",
		fmt.Sprintf("/api/tasks/%s/asset-refs?asset_id=%d", task.ID, asset),
		"/api/report?task=" + task.ID,
		"/api/chat/mentions?task=" + task.ID,
		"/api/conversations",
		fmt.Sprintf("/api/conversations/%d/messages", conv.ID),
		fmt.Sprintf("/api/conversations/%d/messages/%d", conv.ID, step),
		fmt.Sprintf("/api/conversations/%d/side-questions", conv.ID),
		"/api/side-questions/" + side.ID + "/events",
		"/api/audit?task=" + task.ID,
	}
	bound, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: id, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST",
		Summary: "bound evidence", Name: "Login", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.evidenceStore().BindAllowUnowned(t.Context(), bound.FindingID, []db.TrafficRef{{TrafficID: exchange, Role: "proof"}}); err != nil {
		t.Fatal(err)
	}
	evidence := fmt.Sprintf("/api/exploration/findings/%d/traffic", bound.FindingID)
	_, list = get("admin", evidence)
	var bindings struct{ Bindings []struct{ ID json.Number } }
	if err := json.Unmarshal([]byte(list), &bindings); err != nil || len(bindings.Bindings) != 1 {
		t.Fatalf("evidence: %v %s", err, list)
	}
	one := fmt.Sprintf("%s/%s", evidence, bindings.Bindings[0].ID)
	paths = append(paths, evidence, one, one+"/body?side=request", one+"/body?side=response&download=1")
	if hash := blobHash(detail); hash != "" {
		paths = append(paths, "/api/traffic/blob?hash="+hash)
	} else {
		t.Fatalf("the large body has no blob: %.300s", detail)
	}
	escaped, _ := json.Marshal(secret)
	shows := func(body string) bool {
		for _, f := range []string{secret, encoded, strings.Trim(string(escaped), `"`)} {
			if strings.Contains(body, f) {
				return true
			}
		}
		return false
	}
	check := func(when string) {
		t.Helper()
		for _, p := range paths {
			if code, body := get("admin", p); code != http.StatusOK || !shows(body) {
				t.Errorf("%s: admin %s: %d without the password: %.200s", when, p, code, body)
			}
			code, body := get("reader", p)
			if code != http.StatusOK || shows(body) || !strings.Contains(body, secretMask) {
				t.Errorf("%s: member %s: %d %.300s", when, p, code, body)
			}
			if !slices.ContainsFunc([]string{"blob", "md-single", "/api/report", "/events", "download"}, func(t string) bool { return strings.Contains(p, t) }) && !json.Valid([]byte(body)) {
				t.Errorf("%s: member %s: not JSON", when, p)
			}
		}
	}
	check("replaced")

	// A change that is allowed does not show it either, and none writes the mask back.
	template, err := m.pg.CreateTaskTemplate(db.TaskTemplateInput{Name: "log in " + task.ID, Description: quoted, Goal: quoted})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteTaskTemplate(template.ID) })
	rule, err := m.pg.Assets().CreateTaskInterceptRule(id, "block", "fuzzy_url", "shop.example/x", quoted, true)
	if err != nil {
		t.Fatal(err)
	}
	change := func(method, path, body string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signAs(httptest.NewRequest(method, path, strings.NewReader(body)), "alice", "reader", time.Now()))
		return w.Code, w.Body.String()
	}
	templatePath := fmt.Sprintf("/api/task-templates/%d", template.ID)
	for path, body := range map[string]string{fmt.Sprintf("/api/exploration/findings/%d", finding): `{"severity":"high"}`, "/api/tasks/" + task.ID: `{"pinned":true}`,
		"/api/tasks/" + task.ID + "/category": `{"category_id":null}`, templatePath: `{"name":"renamed ` + task.ID + `"}`} {
		if code, answer := change("PATCH", path, body); code != http.StatusOK || shows(answer) || !strings.Contains(answer, secretMask) {
			t.Errorf("reader PATCH %s: %d %.300s", path, code, answer)
		}
	}
	for _, c := range [][3]string{
		{"PATCH", fmt.Sprintf("/api/conversations/%d", conv.ID), `{"title":"log in with ` + secretMask + `"}`},
		{"PATCH", templatePath, `{"goal":"log in with ` + secretMask + `"}`},
		{"PUT", fmt.Sprintf("/api/tasks/%s/intercept-rules/%d", task.ID, rule.ID), `{"action":"block","kind":"fuzzy_url","pattern":"shop.example/x","note":"` + secretMask + `","enabled":true}`},
	} {
		if code, answer := change(c[0], c[1], c[2]); code != http.StatusConflict {
			t.Errorf("%s %s saved the mask: %d %.300s", c[0], c[1], code, answer)
		}
	}

	// The archive of all findings: the texts are inside its files.
	for role, want := range map[string]bool{"admin": true, "reader": false} {
		_, body := get(role, "/api/exploration/findings/export?scope=all&format=md-zip")
		archive, err := zip.NewReader(strings.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("%s: %v %.200s", role, err, body)
		}
		found := false
		for _, f := range archive.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			text, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			found = found || shows(string(text))
		}
		if found != want || len(archive.File) == 0 {
			t.Errorf("%s: password in the archive: %v, want %v (%d files)", role, found, want, len(archive.File))
		}
	}

	// A reader removes the test account: the records stay hidden.
	creds, err := m.pg.TaskCredentials(id)
	if err != nil || len(creds) != 1 {
		t.Fatalf("credentials: %v %v", creds, err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, signAs(httptest.NewRequest("DELETE", fmt.Sprintf("/api/tasks/%d/credentials/%d", id, creds[0].ID), nil), "alice", "reader", time.Now()))
	if w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	check("deleted")
}

// blobHash finds the reference a large body leaves in an exchange.
func blobHash(detail string) string {
	for _, w := range strings.FieldsFunc(detail, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) {
		if len(w) == 64 || len(w) == 40 {
			return w
		}
	}
	return ""
}

// Bodies are stored as they were sent: compressed, in chunks, as messages of a stream. Whatever
// a reader gets of them, the password is in nothing that can be made of it.
func TestReadersNeverSeePasswordsInsideBodies(t *testing.T) {
	g, do := memberServer(t, "")
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	g.m.traffic = tr
	task := g.newTask(t, db.TaskCreateOptions{})
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.DeleteFindingsByTask(id) })
	secret := fmt.Sprintf("fake-word-2a-%d", time.Now().UnixNano())
	if _, err := g.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "alice", Password: secret}); err != nil {
		t.Fatal(err)
	}

	text := "the password is " + secret + " today"
	var noise []byte // too large for the row even when it is compressed
	for sum := sha256.Sum256(nil); len(noise) < 900<<10; sum = sha256.Sum256(sum[:]) {
		noise = hex.AppendEncode(noise, sum[:])
	}
	gz := func(s string) string { return string(gzipBody(t, []byte(s))) }
	chunks := func(s string) string { // the first ends in the middle of the password
		cut := min(len(s)/2, len("the password is fake-w"))
		return fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", cut, s[:cut], len(s)-cut, s[cut:])
	}
	const whole, refused = false, true
	for i, c := range []struct {
		name, side, headers, body string
		refused                   bool
	}{
		{"gzip", "response", "Content-Encoding: gzip\nContent-Length: 7\n", gz(text), whole},
		{"large", "response", "Content-Encoding: gzip\n", gz(string(noise) + text), whole},
		{"large request", "request", "Content-Encoding: gzip\n", gz(string(noise) + text), whole},
		{"request", "request", "Content-Encoding: gzip\n", gz(text), whole},
		{"br", "response", "content-encoding: BR\n", string(brotliBody(t, []byte(text))), whole},
		{"deflate", "response", "Content-Encoding: deflate\n", string(compressBody(t, func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }, []byte(text))), whole},
		{"chunks", "response", "Transfer-Encoding: chunked\r\n", chunks(text), whole},
		{"chunks of a request", "request", "Transfer-Encoding: chunked\r\n", chunks(text), whole},
		{"gzip in chunks", "response", "Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n", chunks(gz(text)), whole},
		{"gzip on the way", "response", "Transfer-Encoding: gzip, chunked\r\n", chunks(gz(text)), whole},
		{"gzip on the way of a request", "request", "Transfer-Encoding: gzip\n", gz(text), whole},
		{"text under a wrong name", "response", "Content-Encoding: br\n", text, whole}, // as a browser saves a HAR
		{"cut off", "response", "Content-Encoding: gzip\n", gz(text)[:len(gz(text))-9], refused},
		{"twice", "response", "Content-Encoding: gzip, gzip\n", gz(gz(text)), refused},
		{"two lines", "response", "Content-Encoding: gzip\nContent-Encoding: gzip\n", gz(gz(text)), refused},
		{"unknown", "response", "Content-Encoding: zstd\n", "\x28\xb5\x2f\xfd" + gz(text), refused},
		{"gzip file", "response", "Content-Type: application/gzip\n", gz(text), refused},
		{"gzip file in gzip", "response", "Content-Encoding: gzip\n", gz(gz(text)), refused},
		{"message", "response", "", "", whole},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := fmt.Sprintf("s%d.example.com", i)
			end := "\n"
			if strings.Contains(c.headers, "\r\n") {
				end = "\r\n"
			}
			x := traffic.WireExchange{Method: "POST", URL: "https://" + host + "/login", Status: 200,
				RequestHead: []byte("POST /login HTTP/1.1" + end + "Host: " + host + end), ResponseHead: []byte("HTTP/1.1 200 OK" + end + "Content-Type: text/plain" + end)}
			if c.side == "request" {
				x.RequestHead, x.RequestBody = append(x.RequestHead, c.headers...), []byte(c.body)
			} else {
				x.ResponseHead, x.ResponseBody = append(x.ResponseHead, c.headers...), []byte(c.body)
			}
			if end == "\r\n" { // a raw tool keeps the empty line as well
				x.RequestHead, x.ResponseHead = append(x.RequestHead, end...), append(x.ResponseHead, end...)
			}
			exchange, err := tr.RecordWireExchange(x)
			if err != nil {
				t.Fatal(err)
			}
			if c.name == "message" { // a binary one, which the evidence has as hex
				if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,1,1,'s2c',2,9,?)`, exchange, []byte("\x00"+text)); err != nil {
					t.Fatal(err)
				}
			}
			bound, err := g.s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: id, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST",
				Summary: "bound evidence", Name: c.name, Severity: "low"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			list, err := g.s.evidenceStore().BindAllowUnowned(t.Context(), bound.FindingID, []db.TrafficRef{{TrafficID: exchange, Role: "proof"}})
			if err != nil || len(list.Bindings) != 1 {
				t.Fatal(list, err)
			}
			page, detail := "/api/traffic/exchange?id="+exchange, fmt.Sprintf("/api/exploration/findings/%d/traffic/%d", bound.FindingID, list.Bindings[0].ID)
			body := detail + "/body?side=" + c.side
			har := "/api/traffic/export/har?host=" + host
			paths := []string{page, detail, body, body + "&download=1", har, fmt.Sprintf("/api/exploration/findings/export?scope=selected&format=md-zip&ids=%d", bound.FindingID)}
			if len(c.body) > 256<<10 {
				paths = append(paths, fmt.Sprintf("/api/traffic/blob?hash=%x", sha256.Sum256([]byte(c.body))))
			}
			for _, p := range paths {
				code, all := do("admin", "GET", p, "")
				raw := strings.Contains(p, "download") || strings.Contains(p, "blob")
				if code != 200 || raw && c.body != "" && all != c.body {
					t.Errorf("admin %s: %d, %d bytes, not as stored", p, code, len(all))
				}
				partOnly := p == page || p == har && c.name == "message" || p == detail || p == body // no bytes of what is compressed
				if !partOnly && !strings.Contains(opened([]byte(all), 6), secret) && c.name != "unknown" {
					t.Errorf("admin %s: this test does not find the password in it", p)
				}
				code, got := do("reader", "GET", p, "")
				seen := opened([]byte(got), 6)
				if strings.Contains(seen, secret) {
					t.Errorf("reader %s: the password is in it: %.300q", p, got)
				}
				switch {
				case c.refused && raw:
					if code != 422 || !strings.Contains(got, "ask an admin") {
						t.Errorf("reader %s: %d %.300q", p, code, got)
					}
				case code != 200:
					t.Errorf("reader %s: %d %.300q", p, code, got)
				case c.refused:
					if p != page && !strings.Contains(seen, "ask an admin") {
						t.Errorf("reader %s: no word about the body that is left out: %.300q", p, got)
					}
				case p == page && (c.side == "request" || strings.HasPrefix(c.name, "gzip ") || c.name == "message"), p == har && c.name == "message":
				case len(c.body) > 256<<10 && (p == detail || p == body): // its first part
				case !strings.Contains(seen, secretMask):
					t.Errorf("reader %s: nothing is hidden in it: %.300q", p, got)
				}
			}
			for _, format := range []string{"json", "python", "shell", "zip"} { // the script that proves it, with the body it sends
				code, got := do("reader", "GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=%s", bound.FindingID, format), "")
				seen := opened([]byte(got), 6)
				for _, b := range regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`).FindAllString(seen, -1) {
					if raw, err := base64.StdEncoding.DecodeString(b); err == nil {
						seen += opened(raw, 6)
					}
				}
				if code != 200 || strings.Contains(seen, secret) {
					t.Errorf("reader, proof as %s: %d, the password is in it: %v", format, code, strings.Contains(seen, secret))
				}
			}
			if c.name == "gzip" { // while a reader reads it, a hunt saves its evidence
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				if err := readBinding(ctx, g.s.evidenceStore(), bound.FindingID, list.Bindings[0].ID, func(db.FindingTrafficBinding) error {
					return g.m.pg.WithEvidenceTx(ctx, func(*sql.Tx) error { return nil })
				}); err != nil {
					t.Error(err)
				}
			}
			if _, got := do("reader", "GET", har, ""); c.name == "gzip" {
				if want := fmt.Sprintf(`{"name":"Content-Length","value":"%d"}`, len(strings.ReplaceAll(text, secret, secretMask))); strings.Contains(got, "Content-Encoding") || !strings.Contains(got, want) {
					t.Errorf("the head of a decoded body: %s", got)
				}
			}
		})
	}

	// A body without a password goes as it is: its chunks can be what a finding is about.
	smuggled := "3\r\nabc\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n\r\n"
	m := newTextMasker([]string{secret}, nil)
	for _, more := range []string{"", "Transfer-Encoding: cow\r\n", "Transfer-Encoding: xchunked\r\n"} {
		head := "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n" + more + "\r\n"
		if fits, got, err := m.body(head, []byte(smuggled), heldMax); err != nil || fits != head || string(got) != smuggled {
			t.Errorf("%q %q %v", fits, got, err)
		}
		if got := m.unchunked(head + smuggled); got != head+smuggled {
			t.Errorf("%q", got)
		}
	}
	file := gz("a wordlist")
	if _, got, err := m.body("HTTP 200\n", []byte(file), heldMax); err != nil || string(got) != file {
		t.Errorf("a gzip file: %q %v", got, err)
	}

	// Decompression bombs: an answer with many bodies soon unpacks only small ones.
	if first, later := decodeMax(time.Now()), decodeMax(time.Now().Add(-time.Minute)); first != heldMax || later != 1<<20 {
		t.Errorf("bodies unpack to %d, later to %d", first, later)
	}
	large := strings.Repeat("a", 2<<20)
	if _, got, err := m.body("HTTP 200\n", []byte(large), 1<<20); err != nil || string(got) != large {
		t.Errorf("a large body that is not compressed: %d bytes, %v", len(got), err)
	}
	for _, head := range []string{"HTTP 200\nContent-Encoding: gzip\n", "HTTP 200\n"} {
		if _, got, err := m.body(head, []byte(gz(large)), 1<<20); err == nil || !strings.Contains(err.Error(), "too large") || got != nil {
			t.Errorf("%q: %d bytes, %v", head, len(got), err)
		}
	}
}

var chunkLine = regexp.MustCompile(`(?:^|\r\n)[0-9a-f]+\r\n`)

// opened is b with all that can be made of it: the files of an archive, the texts of a JSON
// document, and what is compressed, in chunks, in base64 or in hex.
func opened(b []byte, depth int) string {
	out := string(b)
	if depth == 0 || len(b) == 0 {
		return out
	}
	more := func(part []byte) {
		if !bytes.Equal(part, b) {
			out += "\n" + opened(part, depth-1)
		}
	}
	read := func(r io.Reader, err error) { // also the start of what is cut off
		if err == nil {
			part, _ := io.ReadAll(io.LimitReader(r, 4<<20))
			more(part)
		}
	}
	if z, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
		for _, f := range z.File {
			read(f.Open())
		}
		return out
	}
	var doc any
	if json.Unmarshal(b, &doc) == nil {
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case string:
				more([]byte(x))
				if raw, err := base64.StdEncoding.DecodeString(x); err == nil {
					more(raw)
				}
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(doc)
		return out
	}
	read(gzip.NewReader(bytes.NewReader(b)))
	read(zlib.NewReader(bytes.NewReader(b)))
	read(brotli.NewReader(bytes.NewReader(b)), nil)
	more(chunkLine.ReplaceAll(b, nil))
	for _, m := range regexp.MustCompile(`hex:([0-9a-f]+)`).FindAllSubmatch(b, -1) {
		raw, _ := hex.DecodeString(string(m[1]))
		more(raw)
	}
	return out
}
