package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
	_ "modernc.org/sqlite"
)

var probeSleepRe = regexp.MustCompile(`SLEEP\((\d+)\)`)

// probeShop is an application in front of a real SQL engine: the statement and
// its errors are SQLite's, not a simulation of them.
type probeShop struct {
	*matrixRun
	srv  *httptest.Server
	mu   sync.Mutex
	n    int
	last []string // what the parameter held, decoded, one per request
}

func newProbeShop(t *testing.T) *probeShop {
	t.Helper()
	db, err := sql.Open("sqlite", "file::memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE items(id INTEGER, cat TEXT, name TEXT);
		INSERT INTO items VALUES (1,'Gifts','Blue lamp'),(2,'Gifts','Red vase'),(3,'Books','Go in Depth')`); err != nil {
		t.Fatal(err)
	}
	s := &probeShop{matrixRun: newMatrixRun(t)}
	query := func(q string, args ...any) (string, error) {
		rows, err := db.Query(q, args...)
		if err != nil {
			return "", err
		}
		defer rows.Close()
		out := "<ul>"
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return "", err
			}
			out += "<li>" + name + "</li>"
		}
		return out + "</ul>", rows.Err()
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		v := r.URL.Query().Get("v")
		switch {
		case strings.Contains(r.Header.Get("Content-Type"), "json"):
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			v = fmt.Sprint(in["v"])
		case len(raw) > 0:
			r.Body = io.NopCloser(strings.NewReader(string(raw)))
			v = r.PostFormValue("v")
		case strings.HasPrefix(r.URL.Path, "/item/"):
			v = strings.TrimPrefix(r.URL.Path, "/item/")
		}
		s.mu.Lock()
		s.n++
		n := s.n
		s.last = append(s.last, v)
		s.mu.Unlock()
		show := func(page string, err error, status int, message string) {
			if err != nil {
				http.Error(w, message, status)
				return
			}
			fmt.Fprint(w, "<h1>Shop</h1>"+page)
		}
		switch path := r.URL.Path; {
		case path == "/text": // injectable, shows the error
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/quiet": // injectable, hides the error
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			show(page, err, 500, "something went wrong")
		case path == "/silent": // injectable, the error is an empty page
			page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
			if err != nil {
				page = ""
			}
			show(page, nil, 0, "")
		case path == "/number" || strings.HasPrefix(path, "/item/"): // injectable, no quotes around the value
			page, err := query("SELECT name FROM items WHERE id=" + v)
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/quietnumber":
			page, err := query("SELECT name FROM items WHERE id=" + v)
			show(page, err, 500, "something went wrong")
		case path == "/double":
			page, err := query(`SELECT name FROM items WHERE cat="` + v + `"`)
			show(page, err, 500, fmt.Sprintf("SQLITE_ERROR: %v", err))
		case path == "/safe": // bound parameter, echoes its input
			page, err := query("SELECT name FROM items WHERE cat=?", v)
			show("<p>You searched for "+v+"</p>"+page, err, 500, "x")
		case path == "/waf": // injectable behind a filter
			if strings.ContainsAny(v, `'"`) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			show(query2(query, v))
		case path == "/softwaf":
			if strings.ContainsAny(v, `'"`) {
				fmt.Fprint(w, "Your request was blocked. Incident 42")
				return
			}
			show(query2(query, v))
		case path == "/oddwaf": // refuses only an odd number of quotes
			if strings.Count(v, "'")%2 == 1 || strings.Contains(v, `"`) || strings.HasSuffix(v, "-") {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/strict": // validates
			if strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
				http.Error(w, "bad value", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/manual": // a page about SQL errors
			fmt.Fprint(w, "You have an error in your SQL syntax: what it means")
		case path == "/noisy": // another page every time
			fmt.Fprintf(w, "r%d s%d t%d", rand.Int(), rand.Int(), rand.Int())
		case path == "/flaky": // fails once
			if n == 2 {
				http.Error(w, "SQLITE_ERROR: near \"x\": syntax error", 500)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/broken":
			http.Error(w, "down", 500)
		case path == "/busy":
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case path == "/busylater":
			if n > 4 {
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(w, "welcome")
		case path == "/cut":
			if n > 1 {
				panic(http.ErrAbortHandler)
			}
			fmt.Fprint(w, "welcome")
		case path == "/sleep":
			if m := probeSleepRe.FindStringSubmatch(v); m != nil {
				ms, _ := strconv.Atoi(m[1])
				time.Sleep(time.Duration(ms) * time.Second)
			}
			fmt.Fprint(w, "done")
		case path == "/template":
			if v == "{{7*7}}" || v == "${7*7}" {
				v = "49"
			}
			fmt.Fprint(w, "<p>Hello "+v+"</p>")
		case path == "/whoami":
			fmt.Fprint(w, "cookie "+r.Header.Get("Cookie"))
		case path == "/cookiesqli":
			c, err := r.Cookie("sid")
			val := ""
			if err == nil {
				val = c.Value
			}
			page, qerr := query("SELECT name FROM items WHERE cat='" + val + "'")
			show(page, qerr, 500, fmt.Sprintf("SQLITE_ERROR: %v", qerr))
		case path == "/cookiequiet":
			c, err := r.Cookie("sid")
			val := ""
			if err == nil {
				val = c.Value
			}
			page, qerr := query("SELECT name FROM items WHERE cat='" + val + "'")
			show(page, qerr, 500, "something went wrong")
		case path == "/authsqli":
			val := r.Header.Get("Authorization")
			page, qerr := query("SELECT name FROM items WHERE cat='" + val + "'")
			show(page, qerr, 500, fmt.Sprintf("SQLITE_ERROR: %v", qerr))
		case path == "/cookieecho":
			c, err := r.Cookie("sid")
			val := ""
			if err == nil {
				val = c.Value
			}
			if val == aliceSession {
				fmt.Fprint(w, "ok")
				return
			}
			w.Header().Set("Location", "/err?c="+val)
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, "bad:"+val)
		case path == "/authecho":
			val := r.Header.Get("Authorization")
			if strings.Contains(val, "SECRETTOKEN") {
				fmt.Fprint(w, "ok")
				return
			}
			w.Header().Set("Location", "/err/"+strings.Repeat("x", 100)+val)
			w.WriteHeader(http.StatusFound)
			fmt.Fprint(w, strings.Repeat("p", 140)+" "+val)
		case path == "/deepjson":
			if v == "deep" {
				var b strings.Builder
				b.WriteString(`{"`)
				b.WriteString(strings.Repeat("k", 262144))
				b.WriteString(`":`)
				for range 512 {
					b.WriteString(`{"a":`)
				}
				b.WriteString("1")
				for range 512 {
					b.WriteString("}")
				}
				b.WriteString("}")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, b.String())
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		case path == "/err400": // unbalanced returns SQL error, balanced returns 400 validation error
			if strings.HasSuffix(v, "''") || strings.Contains(v, "'||'") || strings.Contains(v, "' '") || strings.Contains(v, "'+'") || strings.HasSuffix(v, `""`) {
				http.Error(w, "bad input", http.StatusBadRequest)
				return
			}
			if strings.ContainsAny(v, `'"`) {
				http.Error(w, `SQLITE_ERROR: near "'": syntax error`, http.StatusInternalServerError)
				return
			}
			fmt.Fprint(w, "<h1>Shop</h1><ul><li>ok</li></ul>")
		case path == "/lazy429": // 1st baseline: "one", unbalanced: "two", lazy 2nd baseline: 429
			switch n {
			case 1:
				fmt.Fprint(w, "one")
			case 2:
				fmt.Fprint(w, "two")
			default:
				http.Error(w, "slow down", http.StatusTooManyRequests)
			}
		case path == "/wafsleep": // controls return 200 fast; delayed values sleep then return 403
			if m := probeSleepRe.FindStringSubmatch(v); m != nil {
				sec, _ := strconv.Atoi(m[1])
				if sec > 0 {
					time.Sleep(time.Duration(sec) * time.Second)
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
			fmt.Fprint(w, "done")
		case path == "/truncsleep": // returns invalid gzip so NewAccessAnswer sets Whole=false with nil error
			if m := probeSleepRe.FindStringSubmatch(v); m != nil {
				sec, _ := strconv.Atoi(m[1])
				if sec > 0 {
					time.Sleep(time.Duration(sec) * time.Second)
				}
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-valid-gzip"))
		case path == "/emptytrunc": // empty baseline; probe "bad" returns invalid gzip (Whole=false, Body=nil)
			if v == "bad" {
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("not-valid-gzip"))
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			fmt.Fprint(w, "welcome")
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func query2(query func(string, ...any) (string, error), v string) (string, error, int, string) {
	page, err := query("SELECT name FROM items WHERE cat='" + v + "'")
	return page, err, 500, "x"
}

func (s *probeShop) call(tool actool.CoreTool, ctx context.Context, in map[string]any, out any) string {
	s.t.Helper()
	s.mu.Lock()
	s.n, s.last = 0, nil
	s.mu.Unlock()
	raw, _ := json.Marshal(in)
	res, err := tool.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		s.t.Fatal(err)
	}
	text := res.Flatten()
	if res.IsError {
		return text
	}
	_, body, framed := strings.Cut(text, "field="+tool.Name()+"]]\n")
	body, _, closed := strings.Cut(body, "\n"+dataClosePrefix)
	if !framed || !closed {
		s.t.Fatalf("the result is not in a data envelope: %s", text)
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		s.t.Fatalf("%v: %s", err, body)
	}
	return text
}

func (s *probeShop) values() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.last)
}

func (s *probeShop) get(path string) map[string]any {
	return map[string]any{"request": map[string]any{"url": s.srv.URL + path}, "param": "v"}
}

func TestVerifySQLi(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").verifySQLiTool()
	post := func(path, contentType, body string) map[string]any {
		return map[string]any{"param": "v", "allow_mutations": true, "request": map[string]any{
			"method": "post", "url": s.srv.URL + path, "body": body, "headers": []wire.Header{{Name: "Content-Type", Value: contentType}}}}
	}
	item := s.get("/item/1")
	item["param"], item["in"] = "1", "path"
	for _, c := range []struct {
		name               string
		in                 map[string]any
		verdict, technique string
		requests           int
	}{
		{"error shown", s.get("/text?v=Gifts"), "confirmed", "error_based", 5},
		{"error hidden behind a 500", s.get("/quiet?v=Gifts"), "likely", "evaluated_expression", 7},
		{"error is an empty page", s.get("/silent?v=Gifts"), "likely", "evaluated_expression", 7},
		{"number", s.get("/number?v=1"), "confirmed", "error_based", 10},
		{"number, error hidden", s.get("/quietnumber?v=1"), "likely", "evaluated_expression", 11},
		{"path segment", item, "confirmed", "error_based", 10},
		{"double quotes", s.get("/double?v=Gifts"), "confirmed", "error_based", 11},
		{"form", post("/text", "application/x-www-form-urlencoded", "v=Gifts"), "confirmed", "error_based", 5},
		{"json", post("/text", "application/json", `{"v":"Gifts"}`), "confirmed", "error_based", 5},
		{"bound parameter with an echo", s.get("/safe?v=Gifts"), "not_detected", "", 0},
		{"filter", s.get("/waf?v=Gifts"), "filtered", "", 0},
		{"filter that answers 200", s.get("/softwaf?v=Gifts"), "filtered", "", 0},
		{"filter on odd quotes", s.get("/oddwaf?v=7"), "filtered", "", 0},
		{"validation", s.get("/strict?v=7"), "not_detected", "", 0},
		{"page about errors", s.get("/manual?v=a"), "inconclusive", "", 1},
		{"page that changes", s.get("/noisy?v=a"), "inconclusive", "", 0},
		{"one failure", s.get("/flaky?v=a"), "inconclusive", "", 0},
		{"target is down", s.get("/broken?v=a"), "inconclusive", "", 1},
		{"rate limit", s.get("/busy?v=a"), "inconclusive", "", 1},
		{"lost answers", s.get("/cut?v=a"), "inconclusive", "", 2},
		{"unused parameter", s.get("/other?v=a"), "not_detected", "", 0},
	} {
		var out probeVerdict
		text := s.call(tool, s.ctx, c.in, &out)
		if out.Verdict != c.verdict || out.Technique != c.technique {
			t.Errorf("%s: %s %s, want %s %s: %s", c.name, out.Verdict, out.Technique, c.verdict, c.technique, text)
		}
		if out.RequestsSent != len(s.values()) || out.RequestsSent != len(out.Steps) || out.RequestsSent > 16 || c.requests > 0 && out.RequestsSent != c.requests {
			t.Errorf("%s: %d requests sent, %d seen, %d shown, want %d", c.name, out.RequestsSent, len(s.values()), len(out.Steps), c.requests)
		}
		for _, step := range out.Steps {
			if step.Error == "" && step.ExchangeID == "" {
				t.Errorf("%s: %s has no exchange", c.name, step.Step)
			}
		}
	}
	for _, e := range s.tr.exchanges {
		if e.TaskID != "7" || e.IntentID != 99 {
			t.Fatalf("recorded for task %s, intent %d", e.TaskID, e.IntentID)
		}
	}
}

// The session of a recorded request is reused and never shown.
func TestProbeReusesTheRecordedSession(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	id := s.record("GET", s.srv.URL+"/whoami?v=1", "", session(aliceSession))
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), s.ctx, map[string]any{"exchange_id": id, "param": "v", "probes": []any{map[string]any{"value": "2"}}}, &out)
	if len(out.Same) != 1 || strings.Contains(text, aliceSession) {
		t.Errorf("%s", text)
	}
	if last := s.tr.exchanges[len(s.tr.exchanges)-1]; !strings.Contains(string(last.RequestHead), aliceSession) || !strings.Contains(last.URL, "v=2") {
		t.Errorf("sent %s", last.RequestHead)
	}
}

func TestProbeToolsRefuseBeforeSending(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	set := NewToolSet(nil, "worker")
	with := func(in map[string]any, k string, v any) map[string]any { in[k] = v; return in }
	request := func(method, url string, headers ...wire.Header) map[string]any {
		return map[string]any{"param": "v", "request": map[string]any{"method": method, "url": url, "headers": headers, "body": "v=1"}}
	}
	one := []any{map[string]any{"value": "x"}}
	for _, c := range []struct {
		tool actool.CoreTool
		in   map[string]any
		want string
	}{
		{set.verifySQLiTool(), map[string]any{"param": "v"}, "either exchange_id or request"},
		{set.verifySQLiTool(), with(s.get("/text?v=1"), "exchange_id", "1"), "either exchange_id or request"},
		{set.verifySQLiTool(), map[string]any{"param": "v", "exchange_id": "nope"}, "complete exchange of this task"},
		{set.verifySQLiTool(), request("GET", "/relative"), "absolute"},
		{set.verifySQLiTool(), request("POST", s.srv.URL+"/text"), "allow_mutations"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/items/7/delete?v=1"), "allow_mutations"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/logout?v=1"), "logout_route"},
		{set.verifySQLiTool(), request("GET", s.srv.URL+"/text?v=1", wire.Header{Name: "Host", Value: "other.test"}), "other_host_header"},
		{set.verifySQLiTool(), s.get("/text?w=1"), "no parameter"},
		{set.verifySQLiTool(), request("GET", "http://192.0.2.7/text?v=1"), "blocked"},
		{set.verifyTimingTool(), with(s.get("/sleep?v=1"), "payload", "SLEEP(5)"), "{delay}"},
		{set.verifyTimingTool(), with(with(s.get("/sleep?v=1"), "payload", "SLEEP({delay})"), "delay_s", 6), "1 to 5"},
		{set.verifyTimingTool(), with(s.get("/sleep?w=1"), "payload", "SLEEP({delay})"), "no parameter"},
		{set.batchProbeTool(), s.get("/text?v=1"), "1 to 25"},
		{set.batchProbeTool(), with(s.get("/text?v=1"), "probes", slices.Repeat(one, 26)), "1 to 25"},
		{set.batchProbeTool(), with(with(s.get("/text?v=1"), "param", ""), "probes", one), "has no param"},
		{set.batchProbeTool(), with(s.get("/text?v=1"), "probes", append(one, map[string]any{"value": "x", "in": "header", "param": "Host"})), "probe 1"},
	} {
		var out json.RawMessage
		if text := s.call(c.tool, s.ctx, c.in, &out); !strings.Contains(text, c.want) || out != nil || len(s.values()) != 0 {
			t.Errorf("%s: want %q, %d requests: %s", c.tool.Name(), c.want, len(s.values()), text)
		}
	}
	var out json.RawMessage
	if text := s.call(set.verifySQLiTool(), t.Context(), s.get("/text?v=1"), &out); !strings.Contains(text, "traffic recording") {
		t.Error(text)
	}
}

func TestBatchProbe(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").batchProbeTool()
	run := func(path string, probes ...any) (out batchProbeOutput, text string) {
		in := s.get(path)
		list := []any{}
		for _, p := range probes {
			if v, ok := p.(string); ok {
				p = map[string]any{"value": v}
			}
			list = append(list, p)
		}
		in["probes"] = list
		text = s.call(tool, s.ctx, in, &out)
		return out, text
	}
	out, text := run("/template?v=bob", "eve", "{{7*7}}", "<%=7*7%>", "${7*7}", "{{8*8}}", "<b>x</b>")
	if !slices.Equal(out.Same, []int{0, 4}) || len(out.Different) != 2 || out.RequestsSent != 8 {
		t.Fatal(text)
	}
	if d := out.Different[0]; d.Probe != 1 || d.NewText != "49" || !slices.Equal(d.Also, []int{3}) || d.ExchangeID == "" || d.Reflected != "" {
		t.Errorf("template: %+v", d)
	}
	if d := out.Different[1]; d.Probe != 2 || d.Reflected != "raw" || !slices.Equal(d.Also, []int{5}) || d.Value != "<%=7*7%>" {
		t.Errorf("reflection: %+v", d)
	}
	out, text = run("/text?v=Gifts", "Books", "Gifts'", "None", map[string]any{"value": "1", "param": "debug"})
	if !slices.Equal(out.Same, []int{3}) || len(out.Different) != 3 || out.Different[1].SQLError == "" || out.Different[1].Status != 500 || out.Different[0].NewText == "" {
		t.Error(text)
	}
	if v := s.values(); !slices.Equal(v, []string{"Gifts", "Gifts", "Books", "Gifts'", "None", "Gifts"}) {
		t.Error(v)
	}
	if out, text = run("/waf?v=Gifts", "a'"); len(out.Different) != 1 || !out.Different[0].Filtered {
		t.Error(text)
	}
	if out, text = run("/noisy?v=1", "2"); !out.Unstable {
		t.Error(text)
	}
	if out, text = run("/busylater?v=1", "2", "3", "4", "5"); out.Stopped != "rate_limit_or_bot_check" || !slices.Equal(out.Same, []int{0, 1}) || !slices.Equal(out.NotSent, []int{3}) || out.RequestsSent != 5 {
		t.Error(text)
	}
	if out, text = run("/sleep?v=1", "SLEEP(2)"); len(out.Different) != 1 || !out.Different[0].Slow {
		t.Error(text)
	}
	if _, text = run("/broken?v=1", "2"); strings.Contains(text, "no complete answer") {
		t.Error("a failing page can still be compared", text)
	}
	if _, text = run("/busy?v=1", "2"); !strings.Contains(text, "no complete answer") {
		t.Error(text)
	}
}

func TestVerifyTimingEndToEnd(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").verifyTimingTool()
	in := s.get("/sleep?v=1")
	in["payload"], in["delay_s"] = "1 SLEEP({delay})", 1
	var out probeVerdict
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "confirmed" || out.DetectableDelayMS < timingMinDetectable || out.DetectableDelayMS >= 800 || out.RequestsSent < 12 || out.Steps[2].Value != "1 SLEEP(1)" || out.Steps[2].MS < 1000 {
		t.Error(text)
	}
	in["payload"] = "1 WAIT({delay_ms})"
	out = probeVerdict{}
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "not_delayed" || out.RequestsSent != 5 || s.values()[2] != "1 WAIT(1000)" {
		t.Error(text)
	}
	// A header that the request does not have is added.
	in["param"], in["in"], in["payload"] = "X-Forwarded-For", "header", "{delay}"
	out = probeVerdict{}
	if text := s.call(tool, s.ctx, in, &out); out.Verdict != "not_delayed" || !strings.Contains(string(s.tr.exchanges[len(s.tr.exchanges)-1].RequestHead), "X-Forwarded-For: 1") {
		t.Error(text)
	}
}

// The verdict is right on slow, uneven and failing servers.
func TestVerifyTimingOnUnevenServers(t *testing.T) {
	t.Parallel()
	const delay = 2000
	for _, c := range []struct {
		name     string
		answer   func(r *rand.Rand, n int, delayMS int64) int64
		want     string // the usual verdict
		atLeast  int    // how often, of 500
		confirms bool   // whether a confirmed is right
	}{
		{"injectable, quiet", func(r *rand.Rand, _ int, d int64) int64 { return 20 + r.Int63n(30) + d }, "confirmed", 500, true},
		{"injectable, jitter", func(r *rand.Rand, _ int, d int64) int64 { return 100 + r.Int63n(300) + d }, "confirmed", 500, true},
		{"injectable, one spike in ten", func(r *rand.Rand, _ int, d int64) int64 {
			if r.Intn(10) == 0 {
				d += 3000
			}
			return 50 + r.Int63n(50) + d
		}, "confirmed", 485, true},
		{"injectable, runs for three rows", func(r *rand.Rand, _ int, d int64) int64 { return 50 + r.Int63n(50) + 3*d }, "confirmed", 500, true},
		{"fast", func(r *rand.Rand, _ int, d int64) int64 { return 20 + r.Int63n(30) }, "not_delayed", 500, false},
		{"always slow", func(r *rand.Rand, _ int, d int64) int64 { return 5000 + r.Int63n(500) }, "not_delayed", 500, false},
		{"slow half of the time", func(r *rand.Rand, _ int, d int64) int64 { return 50 + 2500*r.Int63n(2) }, "", 0, false},
		{"uneven", func(r *rand.Rand, _ int, d int64) int64 { return r.Int63n(6000) }, "", 0, false},
		{"slower with every request", func(r *rand.Rand, n int, d int64) int64 { return int64(n) * 400 }, "not_delayed", 500, false},
		{"injectable, slower with every request", func(r *rand.Rand, n int, d int64) int64 { return int64(n)*400 + r.Int63n(50) + d }, "confirmed", 500, true},
		{"injectable, faster with every request", func(r *rand.Rand, n int, d int64) int64 { return 8000 - int64(n)*400 + r.Int63n(50) + d }, "confirmed", 500, true},
		{"injectable, but as uneven as the delay", func(r *rand.Rand, n int, d int64) int64 { return int64(n%4/2)*1900 + r.Int63n(50) + d }, "", 0, true},
		{"a filter that holds every delay payload", func(r *rand.Rand, _ int, d int64) int64 {
			if d > 0 {
				return 5000 + r.Int63n(100)
			}
			return 40
		}, "inconclusive", 500, false},
	} {
		got := map[string]int{}
		for seed := range 500 {
			r, n := rand.New(rand.NewSource(int64(seed))), 0
			res := verifyTiming(delay, func(_ string, d int64) (int64, string) { n++; return c.answer(r, n, d), "" })
			got[res.verdict]++
			if n > timingMaxRequests || res.reason == "" {
				t.Fatalf("%s: %d requests, reason %q", c.name, n, res.reason)
			}
			if res.verdict == "confirmed" && res.detectable >= delay*8/10 || res.verdict == "noisy" && res.detectable < delay*8/10 {
				t.Fatalf("%s: %+v", c.name, res)
			}
		}
		if got[c.want] < c.atLeast || !c.confirms && got["confirmed"] > 2 {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// The time of the requests in order: a warm-up, three times a control and the
	// delay, twice a control and twice the delay, a control.
	for name, c := range map[string]struct {
		extra, twice int64
		want         string
	}{
		"steady":                          {0, 4000, "confirmed"},
		"controls far slower than before": {1500, 4000, "confirmed"},
		"three times for twice the delay": {0, 6000, "inconclusive"},
	} {
		n := 0
		res := verifyTiming(delay, func(_ string, d int64) (int64, string) {
			n++
			switch {
			case n == 1:
				return 100, ""
			case d > delay:
				d = c.twice
			}
			return 100 + c.extra + d, ""
		})
		if res.verdict != c.want {
			t.Errorf("%s: %+v", name, res)
		}
	}
	for fail := 1; fail <= 12; fail++ {
		n := 0
		if res := verifyTiming(delay, func(_ string, d int64) (int64, string) {
			if n++; n == fail {
				return 30_000, "transport_error"
			}
			return 40 + d, ""
		}); res.verdict != "inconclusive" || !strings.Contains(res.reason, "transport_error") || n != fail {
			t.Errorf("lost answer %d: %+v after %d", fail, res, n)
		}
	}
}

func TestTimingUnevenControls(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		answers []int64 // warm-up, control, then delayed answer and control in turn
		verdict string
	}{
		{"late, but so are controls", []int64{4000, 4000, 4500, 1000, 3500, 2400}, "noisy"},
		{"one too soon, one not late", []int64{4000, 4000, 2000, 1000, 6000, 2400, 3500, 2400}, "noisy"},
		{"two too soon", []int64{4000, 4000, 9000, 1000, 2000, 2400, 2000}, "not_delayed"},
		{"even controls", []int64{100, 100, 2450, 100, 2450, 100}, "not_delayed"},
	} {
		n := 0
		res := verifyTiming(3000, func(string, int64) (int64, string) { n++; return c.answers[n-1], "" })
		if res.verdict != c.verdict || n != len(c.answers) {
			t.Errorf("%s: %+v after %d answers", c.name, res, n)
		}
	}
}

func TestTimingGainUsesTheControlsAround(t *testing.T) {
	t.Parallel()
	controls := []int64{100, 200, 3000, 400, 500} // one slow control, and a drift
	for i, want := range []int64{850, 700, 550, 550} {
		if got := timingGain(controls, []int64{1000, 1000, 1000, 1000}, i); got != want {
			t.Errorf("%d: +%d ms, want +%d", i, got, want)
		}
	}
}

// The noise floor is measured on the controls alone and does not grow with a drift.
func TestTimingDetectable(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		controls []int64
		want     int64
	}{
		{nil, 0}, {[]int64{40, 900}, 0},
		{[]int64{40, 40, 40, 40}, timingMinDetectable},
		{[]int64{100, 500, 900, 1300}, timingMinDetectable},
		{[]int64{1300, 900, 500, 100}, timingMinDetectable},
		{[]int64{100, 400, 100}, 600}, {[]int64{400, 100, 400}, 600},
	} {
		if got := timingDetectable(c.controls); got != c.want {
			t.Errorf("%v: %d, want %d", c.controls, got, c.want)
		}
	}
}

func TestWorkerGetsTheVerifiersWhileTrafficIsRecorded(t *testing.T) {
	d, s, id := impactFixture(t)
	intent, err := s.AddNode("intent", map[string]any{"summary": "look"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(toolRAGEnv, "")
	for _, tc := range []struct {
		name     string
		env      string
		deferred bool
	}{
		{"default_deferred", "", true},
		{"opt_out_inline", "off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(deferredBuiltinEnv, tc.env)
			for _, recorded := range []bool{false, true} {
				model := &captureToolNamesProvider{}
				w := NewWorker(model, "fixture", t.TempDir(), nil, 0, 1)
				if recorded {
					w.SetWireRecorder(&fakeWireRecorder{})
				}
				if _, _, err := w.Execute(t.Context(), "work#1", id, d.Assets(), s, &db.Node{ID: intent, Payload: []byte(`{"summary":"look"}`)}, nil, nil, nil, nil); err != nil {
					t.Fatal(err)
				}
				seen := model.seen()
				sys := model.systemText()
				for _, tool := range []string{verifySQLiTool, verifyGraphQLTool, verifyJWTTool} {
					if tc.deferred {
						if seen[tool] {
							t.Errorf("traffic recorded %v: %s was sent inline while deferred", recorded, tool)
						}
						listed := strings.Contains(sys, "\n"+tool+"\n")
						if listed != recorded {
							t.Errorf("traffic recorded %v: %s listed as deferred %v, want %v", recorded, tool, listed, recorded)
						}
					} else if seen[tool] != recorded {
						t.Errorf("traffic recorded %v: %s offered %v", recorded, tool, !recorded)
					}
				}
				if tc.deferred && recorded && (!seen["SearchExtraTools"] || !seen["ExecuteExtraTool"]) {
					t.Errorf("traffic recorded true: deferred access tools missing")
				}
			}
		})
	}
}

func TestProbeToolsExistWhileTrafficIsRecorded(t *testing.T) {
	t.Parallel()
	names := func(ctx context.Context) (out []string) {
		tsx := NewToolSet(nil, "worker")
		for _, c := range withProtocolVerifiers(ctx, tsx, withWireTools(ctx, tsx, nil)) {
			schema, err := json.Marshal(c.InputSchema())
			if err != nil || strings.Contains(string(schema), "null") {
				t.Errorf("%s: %v %s", c.Name(), err, schema)
			}
			out = append(out, c.Name())
		}
		return out
	}
	on := names(WithWireRecorder(t.Context(), &fakeWireRecorder{}))
	for _, tool := range []string{verifySQLiTool, verifyTimingTool, batchProbeTool, verifyGraphQLTool, verifyJWTTool, paramMineTool} {
		if !slices.Contains(on, tool) || !strings.Contains(probeToolsRule, tool) {
			t.Errorf("%s is missing", tool)
		}
	}
	if !slices.Contains(on, probeBodyContractTool) {
		t.Errorf("%s is missing", probeBodyContractTool)
	}
	// A worker finds a deferred tool only by its name and the way to load it.
	if !strings.Contains(probeToolsRule, paramMineTool+" (SearchExtraTools)") {
		t.Error("the rule does not say how to load " + paramMineTool)
	}
	if len(names(t.Context())) != 0 || strings.Count(workerTrafficBlock(true), probeToolsRule) != 1 {
		t.Error("the tools and their rule belong to recorded traffic")
	}
}

var _ accessExchangeReader = (*traffic.Traffic)(nil)

// shrinkingScope is a run whose scope loses the target after three requests.
type shrinkingScope struct {
	context.Context
	after context.Context
	sent  func() []string
}

func (c shrinkingScope) Value(key any) any {
	if len(c.sent()) >= 3 {
		return c.after.Value(key)
	}
	return c.Context.Value(key)
}

func TestProbesAreCheckedOneByOne(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	ctx := shrinkingScope{s.ctx, wireTestContext("7", []string{"192.0.2.0/24"}, s.tr), s.values}
	in := s.get("/text?v=Gifts")
	in["probes"] = []any{map[string]any{"value": "Books"}, map[string]any{"value": "a"}, map[string]any{"value": "b"}}
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), ctx, in, &out)
	if out.RequestsSent != 3 || out.Stopped != "blocked_by_policy" || !slices.Equal(out.NotSent, []int{2}) || len(out.Different) != 2 || out.Different[1].Error != "not_sent" || len(s.values()) != 3 {
		t.Fatal(text)
	}
}

// Post-mutation safety checks refuse logout, method-override, and unconsented
// mutations even when the original request was a safe read.
func TestProbesRecheckSafetyAfterMutation(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	set := NewToolSet(nil, "worker")
	for _, c := range []struct {
		name string
		tool actool.CoreTool
		in   map[string]any
		want string
	}{
		{
			name: "batch path to delete without allow_mutations",
			tool: set.batchProbeTool(),
			in: map[string]any{
				"request": map[string]any{"url": s.srv.URL + "/items/7/view"},
				"param":   "view", "in": "path",
				"probes": []any{map[string]any{"value": "delete"}},
			},
			want: "allow_mutations",
		},
		{
			name: "batch path to logout even with allow_mutations",
			tool: set.batchProbeTool(),
			in: map[string]any{
				"request": map[string]any{"url": s.srv.URL + "/items/7/view"},
				"param":   "view", "in": "path",
				"allow_mutations": true,
				"probes":          []any{map[string]any{"value": "logout"}},
			},
			want: "logout_route",
		},
		{
			name: "batch query action to delete without allow_mutations",
			tool: set.batchProbeTool(),
			in: map[string]any{
				"request": map[string]any{"url": s.srv.URL + "/items?action=view"},
				"param":   "action", "in": "query",
				"probes": []any{map[string]any{"value": "delete"}},
			},
			want: "allow_mutations",
		},
		{
			name: "batch header method override even with allow_mutations",
			tool: set.batchProbeTool(),
			in: map[string]any{
				"request":         map[string]any{"url": s.srv.URL + "/text?v=1"},
				"allow_mutations": true,
				"probes":          []any{map[string]any{"in": "header", "param": " X-HTTP-Method-Override ", "value": "DELETE"}},
			},
			want: "method_override",
		},
		{
			name: "padded Host header in initial request",
			tool: set.verifySQLiTool(),
			in: map[string]any{
				"param": "v",
				"request": map[string]any{
					"url":     s.srv.URL + "/text?v=1",
					"headers": []wire.Header{{Name: " Host ", Value: "other.test"}},
				},
			},
			want: "other_host_header",
		},
		{
			name: "padded method override header in initial request",
			tool: set.verifySQLiTool(),
			in: map[string]any{
				"param": "v",
				"request": map[string]any{
					"url":     s.srv.URL + "/text?v=1",
					"headers": []wire.Header{{Name: " X-HTTP-Method-Override ", Value: "DELETE"}},
				},
			},
			want: "method_override",
		},
		{
			name: "verify_timing mutating payload without allow_mutations",
			tool: set.verifyTimingTool(),
			in: map[string]any{
				"request": map[string]any{"url": s.srv.URL + "/items?action=view"},
				"param":   "action", "in": "query",
				"payload": "delete{delay}",
			},
			want: "allow_mutations",
		},
		{
			name: "verify_timing method override header",
			tool: set.verifyTimingTool(),
			in: map[string]any{
				"request": map[string]any{"url": s.srv.URL + "/sleep?v=1"},
				"param":   "X-HTTP-Method-Override", "in": "header",
				"allow_mutations": true,
				"payload":         "DELETE{delay}",
			},
			want: "method_override",
		},
	} {
		var out json.RawMessage
		if text := s.call(c.tool, s.ctx, c.in, &out); !strings.Contains(text, c.want) || out != nil || len(s.values()) != 0 {
			t.Errorf("%s: want %q with 0 requests, got %d requests: %s", c.name, c.want, len(s.values()), text)
		}
	}
	// Direct prober.send also enforces safety after mutation and allows with allow_mutations.
	p, err := newProber(s.ctx, batchProbeTool, probeRequest{
		Request: &struct {
			Method  string        `json:"method"`
			URL     string        `json:"url"`
			Headers []wire.Header `json:"headers"`
			Body    string        `json:"body"`
		}{URL: s.srv.URL + "/items/7/view"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.send("m", traffic.ProbeInPath, "view", "delete"); err == nil || !strings.Contains(err.Error(), "allow_mutations") {
		t.Errorf("direct prober.send allowed unconsented mutation: %v", err)
	}
	if len(s.values()) != 0 {
		t.Errorf("expected 0 requests sent after refusal, got %d", len(s.values()))
	}
	// With allow_mutations=true, probeSafetyCheck reports mutation=true for the mutated request.
	mutated, err := traffic.WithProbeValue(p.x, traffic.ProbeInPath, "view", "delete")
	if err != nil {
		t.Fatal(err)
	}
	if mutation, err := probeSafetyCheck(mutated, true); err != nil || !mutation {
		t.Errorf("probeSafetyCheck(mutated, true) = %v, %v; want true, nil", mutation, err)
	}
}

// Recorded cookie and credential header values never appear in probe tool output.
func TestProbeRedactsRecordedCredentials(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	set := NewToolSet(nil, "worker")

	// 1. verify_sqli on recorded Cookie (confirmed error_based)
	cookieID := s.record("GET", s.srv.URL+"/cookiesqli", "", session(aliceSession))
	var sqliOut probeVerdict
	text := s.call(set.verifySQLiTool(), s.ctx, map[string]any{
		"exchange_id": cookieID, "in": "cookie", "param": "sid",
	}, &sqliOut)
	if sqliOut.Verdict != "confirmed" || sqliOut.Technique != "error_based" {
		t.Fatalf("cookie error_based: %s", text)
	}
	if strings.Contains(text, aliceSession) {
		t.Fatalf("cookie secret leaked in verify_sqli confirmed output: %s", text)
	}
	if !strings.Contains(sqliOut.Reason, redactedProbeValue) {
		t.Errorf("expected placeholder in reason: %q", sqliOut.Reason)
	}
	for _, st := range sqliOut.Steps {
		if st.ExchangeID == "" || strings.Contains(st.Value, aliceSession) || !strings.Contains(st.Value, redactedProbeValue) {
			t.Errorf("bad step %+v", st)
		}
	}

	// 2. verify_sqli on recorded Cookie (likely evaluated_expression)
	quietID := s.record("GET", s.srv.URL+"/cookiequiet", "", session(aliceSession))
	sqliOut = probeVerdict{}
	text = s.call(set.verifySQLiTool(), s.ctx, map[string]any{
		"exchange_id": quietID, "in": "cookie", "param": "sid",
	}, &sqliOut)
	if sqliOut.Verdict != "likely" || sqliOut.Technique != "evaluated_expression" {
		t.Fatalf("cookie likely: %s", text)
	}
	if strings.Contains(text, aliceSession) {
		t.Fatalf("cookie secret leaked in verify_sqli likely output: %s", text)
	}

	// 3. verify_sqli on recorded Authorization header
	const bearerSecret = "Bearer-top-secret-token-98765"
	authID := s.record("GET", s.srv.URL+"/authsqli", "", wire.Header{Name: "Authorization", Value: bearerSecret})
	sqliOut = probeVerdict{}
	text = s.call(set.verifySQLiTool(), s.ctx, map[string]any{
		"exchange_id": authID, "in": "header", "param": "Authorization",
	}, &sqliOut)
	if sqliOut.Verdict != "confirmed" {
		t.Fatalf("auth header sqli: %s", text)
	}
	if strings.Contains(text, bearerSecret) {
		t.Fatalf("Authorization secret leaked in verify_sqli output: %s", text)
	}

	// 4. batch_probe probing a recorded Cookie must not leak it via restored echo in Location/NewText
	echoID := s.record("GET", s.srv.URL+"/cookieecho", "", session(aliceSession))
	var batchOut batchProbeOutput
	text = s.call(set.batchProbeTool(), s.ctx, map[string]any{
		"exchange_id": echoID, "in": "cookie", "param": "sid",
		"probes": []any{map[string]any{"value": "probeval"}},
	}, &batchOut)
	if strings.Contains(text, aliceSession) {
		t.Fatalf("cookie secret leaked in batch_probe output: %s", text)
	}
	if len(batchOut.Different) != 1 {
		t.Fatalf("expected 1 different row: %s", text)
	}

	// 5. batch_probe probing a recorded Authorization header with multi-space
	//    whitespace and a long secret must not leak via whitespace collapse or
	//    preview clipping at 120/160 bytes.
	const spacedSecret = "Bearer  SECRETTOKEN-" + "0123456789abcdef0123456789abcdef0123456789abcdef"
	authEchoID := s.record("GET", s.srv.URL+"/authecho", "", wire.Header{Name: "Authorization", Value: spacedSecret})
	batchOut = batchProbeOutput{}
	text = s.call(set.batchProbeTool(), s.ctx, map[string]any{
		"exchange_id": authEchoID, "in": "header", "param": "Authorization",
		"probes": []any{map[string]any{"value": "probeval"}},
	}, &batchOut)
	if strings.Contains(text, "SECRETTOKEN") || strings.Contains(text, "Bearer") {
		t.Fatalf("spaced/long Authorization secret leaked in batch_probe preview: %s", text)
	}
	if len(batchOut.Different) != 1 {
		t.Fatalf("expected 1 different row for authecho: %s", text)
	}
}

func TestBatchProbeRejectsUnusableDeepJSON(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	in := s.get("/deepjson?v=ok")
	in["probes"] = []any{map[string]any{"value": "deep"}, map[string]any{"value": "ok2"}}
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), s.ctx, in, &out)
	if !slices.Equal(out.Same, []int{1}) || len(out.Different) != 1 || out.Different[0].Probe != 0 || out.Different[0].Error != "unusable_comparison" {
		t.Fatalf("expected probe 0 unusable_comparison and probe 1 same: %s", text)
	}
}

// A 400 validation error on a balanced quote does not count as an error-based repair.
func TestVerifySQLiRejectsStatus400AsRepair(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	var out probeVerdict
	text := s.call(NewToolSet(nil, "worker").verifySQLiTool(), s.ctx, s.get("/err400?v=Gifts"), &out)
	if out.Verdict == "confirmed" || out.Verdict != "inconclusive" {
		t.Fatalf("expected inconclusive (not confirmed) when balanced quote returns 400: %s", text)
	}
}

// When the lazy second baseline is rate-limited, no further probe is sent.
func TestVerifySQLiStopsOnLazyBaselineRateLimit(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	var out probeVerdict
	text := s.call(NewToolSet(nil, "worker").verifySQLiTool(), s.ctx, s.get("/lazy429?v=a"), &out)
	if out.Verdict != "inconclusive" || out.Stopped != "rate_limit_or_bot_check" {
		t.Fatalf("expected inconclusive + rate_limit_or_bot_check: %s", text)
	}
	if out.RequestsSent != 3 || len(s.values()) != 3 {
		t.Fatalf("expected exactly 3 requests (no follow-up after 429), got sent=%d seen=%d: %s", out.RequestsSent, len(s.values()), text)
	}
	// deliver itself must refuse once stopped is set.
	sender := &authMatrixSender{ctx: s.ctx, tool: verifySQLiTool, stopped: "rate_limit_or_bot_check"}
	_, shown := sender.deliver(wire.RawHTTPRequest{Method: http.MethodGet, URL: s.srv.URL + "/text?v=1"}, false)
	if shown.Error != "not_sent" || sender.sent != 0 {
		t.Errorf("deliver sent after stopped: %+v sent=%d", shown, sender.sent)
	}
}

// verify_timing reports filtered on WAF 403 responses and inconclusive on incomplete responses.
func TestVerifyTimingRejectsBlockedAndIncompleteAnswers(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	tool := NewToolSet(nil, "worker").verifyTimingTool()

	in := s.get("/wafsleep?v=1")
	in["payload"], in["delay_s"] = "1 SLEEP({delay})", 1
	var out probeVerdict
	text := s.call(tool, s.ctx, in, &out)
	if out.Verdict != "filtered" {
		t.Fatalf("expected filtered on delayed 403, got: %s", text)
	}
	if out.RequestsSent > 4 {
		t.Errorf("expected early stop on filter, sent %d requests: %s", out.RequestsSent, text)
	}

	truncIn := s.get("/truncsleep?v=1")
	truncIn["payload"], truncIn["delay_s"] = "1 SLEEP({delay})", 1
	out = probeVerdict{}
	text = s.call(tool, s.ctx, truncIn, &out)
	if out.Verdict != "inconclusive" || !strings.Contains(out.Reason, "cut short") {
		t.Fatalf("expected inconclusive for incomplete timing answer, got: %s", text)
	}
}

// batch_probe treats incomplete answers (Whole=false) as an error, never as same.
func TestBatchProbeRejectsIncompleteAnswers(t *testing.T) {
	t.Parallel()
	s := newProbeShop(t)
	in := s.get("/emptytrunc?v=ok")
	in["probes"] = []any{map[string]any{"value": "bad"}, map[string]any{"value": "ok2"}}
	var out batchProbeOutput
	text := s.call(NewToolSet(nil, "worker").batchProbeTool(), s.ctx, in, &out)
	if !slices.Equal(out.Same, []int{1}) || len(out.Different) != 1 || out.Different[0].Probe != 0 || out.Different[0].Error != "incomplete_answer" {
		t.Fatalf("expected probe 0 incomplete_answer and probe 1 same: %s", text)
	}
}

func TestBatchProbeRedactsLoginSecretFields(t *testing.T) {
	t.Parallel()
	s := &probeShop{matrixRun: newMatrixRun(t)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "probe-trigger") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("rejected: " + string(raw)))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(s.srv.Close)

	for _, c := range []struct {
		field, secret string
	}{
		{"passphrase", "phrase-alpha-secret"},
		{"passcode", "code-beta-secret"},
		{"pin", "pin-gamma-secret"},
		{"verification_code", "verify-delta-secret"},
	} {
		t.Run(c.field, func(t *testing.T) {
			var out batchProbeOutput
			text := s.call(NewToolSet(nil, "worker").batchProbeTool(), s.ctx, map[string]any{
				"allow_mutations": true,
				"param":           c.field,
				"in":              "json",
				"request": map[string]any{
					"method":  "POST",
					"url":     s.srv.URL + "/login",
					"headers": []any{map[string]any{"name": "Content-Type", "value": "application/json"}},
					"body":    fmt.Sprintf(`{%q:%q}`, c.field, c.secret),
				},
				"probes": []any{map[string]any{"value": c.secret + "-probe-trigger"}},
			}, &out)
			if strings.Contains(text, c.secret) {
				t.Fatalf("secret for %s leaked in batch_probe output: %s", c.field, text)
			}
			if !strings.Contains(text, redactedProbeValue) {
				t.Fatalf("expected redacted placeholder for %s in batch_probe output: %s", c.field, text)
			}
		})
	}
}
