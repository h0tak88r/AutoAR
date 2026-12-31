package traffic

import (
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unique"
)

const flowHost = "shop.test"

// flowRow is a request of a caller ("" for an anonymous one) and its JSON answer.
func flowRow(who, method, path string, status int, answer string) leadRow {
	r := leadRow{task: "7", host: flowHost, method: method, path: path, status: status, respBody: answer}
	if who != "" {
		r.reqHead = "Authorization: Bearer tok-" + who + "-0123456789abcdef\n"
	}
	return r
}

func flowLogin(who string) leadRow {
	return leadRow{task: "7", host: flowHost, method: "POST", path: "/api/login", reqHead: "Content-Type: application/json\n",
		reqBody: `{"username":"` + who + `","password":"x"}`, respBody: `{"access":"tok-` + who + `-0123456789abcdef"}`}
}

// plannerOnly returns the leads of the planner's own detectors for these exchanges,
// recorded in this order.
func plannerOnly(t *testing.T, rows ...leadRow) []PassiveSignal {
	t.Helper()
	tr, _ := openTraffic(t)
	for i := range rows {
		rows[i].id, rows[i].ts = "x-"+strconv.Itoa(i), int64(1000+i)
	}
	insertRow(t, tr, rows...)
	return slices.DeleteFunc(readLeads(t, tr, 7, []SignalTarget{{Host: flowHost, IncludeSubdomains: true}}), func(s PassiveSignal) bool { return !isPlannerOnly(s) })
}

func TestObjectFlowLeads(t *testing.T) {
	t.Parallel()
	list := flowRow("alice", "GET", "/api/orders", 200, `{"data":[{"id":88421},{"id":88422}]}`)
	read := flowRow("bob", "GET", "/api/orders/88421", 200, `{"total":12}`)
	named := flowRow("alice", "GET", "/api/orders", 200, `[{"id":"ord_81726"},{"id":"ord_81727"}]`)
	html := func(r leadRow) leadRow { r.respHead = "Content-Type: text/html\n"; return r }
	jsonBody := func(r leadRow, body string) leadRow {
		r.reqHead, r.reqBody = r.reqHead+"Content-Type: application/json\n", body
		return r
	}
	jwtOf := func(r leadRow, sub string) leadRow {
		r.reqHead = "Authorization: Bearer " + accessJWT(sub, "sig") + "\n"
		return r
	}
	many := func(n int) string {
		var ids []string
		for i := range n {
			ids = append(ids, fmt.Sprintf(`{"id":%d}`, 1000+i))
		}
		return "[" + strings.Join(ids, ",") + "]"
	}
	uuid := "0b2c4d6e-1111-4222-8333-444455556666"
	for _, tc := range []struct {
		name string
		rows []leadRow
		want string // key without its host, "" for no lead
	}{
		{"a list, then one of its objects", []leadRow{list, read}, "GET|/api/orders/{id}||path"},
		{"without a login, by the token", []leadRow{jwtOf(list, "u1"), jwtOf(read, "u2")}, "GET|/api/orders/{id}||path"},
		{"a created object", []leadRow{{task: "7", host: flowHost, method: "POST", path: "/api/orders", status: 201, reqHead: list.reqHead, respHead: "Location: /api/orders/88421\nContent-Type: application/json\n"}, read}, "GET|/api/orders/{id}||path"},
		{"asked for in a query", []leadRow{list, flowRow("bob", "GET", "/api/export?order_id=88421", 200, `{}`)}, "GET|/api/export|order_id|query"},
		{"asked for in a body", []leadRow{list, jsonBody(flowRow("bob", "POST", "/api/refund", 200, `{}`), `{"order":{"id":88421}}`)}, "POST|/api/refund|id|body"},
		{"given under its own id", []leadRow{flowRow("alice", "GET", "/api/mine", 200, `{"orders":{"88421":{"id":88421}}}`), read}, "GET|/api/orders/{id}||path"},
		{"an id that is unique without a noun", []leadRow{flowRow("alice", "GET", "/api/files", 200, `{"ref":"`+uuid+`"}`), flowRow("bob", "GET", "/download/"+uuid, 200, `{}`)}, "GET|/download/{uuid}||path"},
		{"two objects of one route, whose ids name their kind", []leadRow{named, flowRow("bob", "GET", "/api/orders/ord_81726", 200, `{}`), flowRow("bob", "GET", "/api/orders/ord%5F81727", 200, `{}`)}, "GET|/api/orders/{id}||path"},
		{"a number given by such an object", []leadRow{flowRow("alice", "GET", "/api/orders/ord_81726", 200, `{"id":88421}`), read}, "GET|/api/orders/{id}||path"},
		{"a number asked for beside such an object", []leadRow{list, flowRow("bob", "GET", "/api/orders/ord_81726?id=88421", 200, `{}`)}, "GET|/api/orders/{id}|id|query"},

		{"the owner reads it", []leadRow{list, flowRow("alice", "GET", "/api/orders/88421", 200, `{}`)}, ""},
		{"a renewed token of the owner", []leadRow{jwtOf(list, "u1"), jwtOf(read, "u1")}, ""},
		{"refused", []leadRow{list, flowRow("bob", "GET", "/api/orders/88421", 403, `{}`)}, ""},
		{"refused with a 200", []leadRow{list, flowRow("bob", "GET", "/api/orders/88421", 200, `{"error":"Access denied"}`)}, ""},
		{"an anonymous reader", []leadRow{list, flowRow("", "GET", "/api/orders/88421", 200, `{}`)}, ""},
		{"a reader who may be anonymous", []leadRow{list, {task: "7", host: flowHost, path: "/api/orders/88421", reqHead: "Cookie: session=nobody-knows\n"}}, ""},
		{"a route open to anybody", []leadRow{list, read, flowRow("", "GET", "/api/orders/88421", 200, `{}`)}, ""},
		{"a route open to anybody, whose ids name their kind", []leadRow{named, flowRow("bob", "GET", "/api/orders/ord_81726", 200, `{}`), flowRow("", "GET", "/api/orders/ord_81727", 200, `{}`)}, ""},
		{"listed to the reader too", []leadRow{list, flowRow("bob", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`), read}, ""},
		{"listed to the reader later", []leadRow{list, read, flowRow("bob", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`)}, ""},
		{"listed to anybody", []leadRow{list, flowRow("", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`), read}, ""},
		{"listed to a third account", []leadRow{list, flowRow("carol", "GET", "/api/orders", 200, `{"data":[{"id":88421}]}`), read}, ""},
		{"linked in a page of the reader", []leadRow{list, html(flowRow("bob", "GET", "/home", 200, `<a href="/orders/88421">my order</a>`)), read}, ""},
		{"given by the login of the reader", []leadRow{flowRow("alice", "GET", "/api/users", 200, `[{"id":4711}]`),
			{task: "7", host: flowHost, method: "POST", path: "/api/login", reqHead: "Content-Type: application/json\n", reqBody: `{"username":"bob","password":"x"}`, respBody: `{"access":"tok-bob-0123456789abcdef","user":{"id":4711}}`},
			flowRow("bob", "GET", "/api/users/4711", 200, `{}`)}, ""},
		{"the reader's own id", []leadRow{flowRow("alice", "GET", "/api/users", 200, `[{"id":4711}]`), jwtOf(flowRow("", "GET", "/api/users/4711", 200, `{}`), "4711")}, ""},
		{"asked for before it was given", []leadRow{read, list}, ""},
		{"the same number of something else", []leadRow{list, flowRow("bob", "GET", "/api/users/88421", 200, `{}`)}, ""},
		{"a number that may count anything", []leadRow{flowRow("alice", "GET", "/", 200, `{"id":88421}`), flowRow("bob", "GET", "/88421", 200, `{}`)}, ""},
		{"the number 1", []leadRow{flowRow("alice", "GET", "/api/orders", 200, `[{"id":1}]`), flowRow("bob", "GET", "/api/orders/1", 200, `{}`)}, ""},
		{"an id that the owner had asked for", []leadRow{flowRow("alice", "GET", "/api/orders/88421", 200, `{"id":88421}`), read}, ""},
		{"another host", []leadRow{{task: "7", host: "cdn." + flowHost, path: "/api/orders", reqHead: list.reqHead, respBody: list.respBody}, read}, ""},
		{"a reader who was given more than is kept", []leadRow{list, flowRow("bob", "GET", "/api/things", 200, many(flowMaxIDs+1)), read}, ""},
		{"a reader who was given as many as are kept", []leadRow{list, flowRow("bob", "GET", "/api/things", 200, many(flowMaxIDs)), read}, "GET|/api/orders/{id}||path"},
		{"a reader with a cut answer", []leadRow{list, flowRow("bob", "GET", "/api/things", 200, strings.Repeat(" ", signalMaxBodyParse)+"[]"), read}, ""},
		{"a picture", []leadRow{list, {task: "7", host: flowHost, path: "/api/orders/88421", reqHead: read.reqHead, respHead: "Content-Type: image/png\n"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := plannerOnly(t, append([]leadRow{flowLogin("alice"), flowLogin("bob"), flowLogin("carol")}, tc.rows...)...)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("leads %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Key != "OBJECT_CROSS_ACCOUNT|"+flowHost+"|"+tc.want || strings.Contains(got[0].Template+got[0].Detail, "8172") {
				t.Fatalf("leads %+v, want %s", got, tc.want)
			}
		})
	}
}

// An answer can have its objects under their ids or their owners. The lead has the name
// of the field and none of the keys above it.
func TestObjectFlowLeadsHoldNoKeyOfTheData(t *testing.T) {
	t.Parallel()
	const uuid = "0b2c4d6e-1111-4222-8333-444455556666"
	refund := flowRow("bob", "POST", "/api/refund", 200, `{}`)
	refund.reqHead, refund.reqBody = refund.reqHead+"Content-Type: application/json\n", `{"orders":{"88421":{"order_id":88421}}}`
	for _, tc := range []struct {
		name   string
		answer string
		read   leadRow
	}{
		{"an answer under the account", `{"alice@corp.example":{"order_id":88421}}`, flowRow("bob", "GET", "/api/orders/88421", 200, `{}`)},
		{"an id under the account", `{"alice":"` + uuid + `"}`, flowRow("bob", "GET", "/download/"+uuid, 200, `{}`)},
		{"a request under the object id", `{"data":[{"id":88421}]}`, refund},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := plannerOnly(t, flowLogin("alice"), flowLogin("bob"), flowRow("alice", "GET", "/api/orders", 200, tc.answer), tc.read)
			if len(got) != 1 {
				t.Fatalf("leads %+v", got)
			}
			if text := got[0].Key + " " + got[0].Param + " " + got[0].Detail; strings.Contains(text, "88421") || strings.Contains(text, "corp") || strings.Contains(text, "alice") || !strings.Contains(text, "id of GET /api/orders") {
				t.Fatalf("lead %q", text)
			}
		})
	}
}

// The names of the id fields are the target's choice, and to redact one costs more than
// to parse it: past the ids that are kept, none is.
func TestObjectIDsOfAHugeAnswerAreCheap(t *testing.T) {
	allocs := func(n int) float64 {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"a%d_id":%d,`, i, 100+i)
		}
		body := []byte("{" + b.String() + `"z":1}`)
		parse := testing.AllocsPerRun(3, func() { pcWalkResponseIDs(nil, body, signalMaxBodyParse, func(string, string, string) {}) })
		return testing.AllocsPerRun(3, func() {
			l := newRowLeads(signalExchange{url: "https://app.test/j", status: 200}, "GET", "application/json", "/j", nil, nil, body, "")
			if len(l.given) != flowMaxIDs || !l.incomplete {
				t.Fatalf("%d ids kept, incomplete: %v", len(l.given), l.incomplete)
			}
		}) - parse
	}
	few, many := allocs(2*flowMaxIDs), allocs(20*flowMaxIDs)
	if many > 5*few {
		t.Fatalf("%.0f allocations beside the parse, %.0f for ten times the ids", few, many)
	}
}

func TestObjectFlowLeadsAreBounded(t *testing.T) {
	t.Parallel()
	rows := []leadRow{flowLogin("alice"), flowLogin("bob"), flowRow("alice", "GET", "/api/orders", 200, `[{"id":88421}]`)}
	long := strings.Repeat("a_very_long_field_name_", 5)
	rows = append(rows, flowRow("alice", "GET", "/api/files", 200, `{"`+long+`id":"file_12345"}`), flowRow("bob", "GET", "/api/file-content/file_12345", 200, "{}"))
	for i := range flowLeadMax + 5 {
		rows = append(rows, flowRow("bob", "GET", "/r"+strconv.Itoa(i)+"/orders/88421", 200, "{}"))
	}
	got := plannerOnly(t, rows...)
	if len(got) != flowLeadMax {
		t.Fatalf("%d leads", len(got))
	}
	cut := false
	for _, s := range got {
		cut = cut || strings.Contains(s.Detail, "...: given")
		if len(s.Detail) > 160 || !strings.HasSuffix(s.Detail, "traffic_object_flow") {
			t.Errorf("detail of %d characters: %s", len(s.Detail), s.Detail)
		}
	}
	if !cut {
		t.Error("the long field is not in the leads")
	}
}

func TestAISurfaceLeads(t *testing.T) {
	t.Parallel()
	chat := leadRow{task: "7", host: flowHost, method: "POST", path: "/v1/chat/completions", reqBody: `{"messages":[{"role":"user","content":"hi"}]}`}
	with := func(r leadRow, status int, ctype string) leadRow {
		r.status, r.respHead = status, "Content-Type: "+ctype+"\n"
		return r
	}
	pathOnly := leadRow{task: "7", host: flowHost, path: "/v1/chat/completions"}
	for _, tc := range []struct {
		name string
		row  leadRow
		want string // the categories
	}{
		{"a chat", with(chat, 200, "application/json"), "llm_chat"},
		{"a stream", with(chat, 200, "text/event-stream; charset=utf-8"), "llm_chat"},
		{"a refused chat", with(chat, 401, "application/json"), "llm_chat"},
		{"a chat with a bad request", with(chat, 422, "application/json"), "llm_chat"},
		{"the path answers", with(pathOnly, 200, "application/json"), "llm_chat"},
		{"an MCP server", leadRow{task: "7", host: flowHost, method: "POST", path: "/rpc", reqBody: `{"jsonrpc":"2.0","method":"tools/list"}`, respBody: `{"jsonrpc":"2.0","result":{"tools":[{"name":"x"}]}}`}, "agent_tools,mcp_server"},
		{"the path is refused", with(pathOnly, 401, "application/json"), ""},
		{"not found", with(chat, 404, "application/json"), ""},
		{"a server error", with(chat, 500, "application/json"), ""},
		{"a page", with(chat, 200, "text/html; charset=utf-8"), ""},
		{"a weak path", leadRow{task: "7", host: flowHost, path: "/api/chat"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := plannerOnly(t, tc.row)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("leads %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Context != tc.want || got[0].Key != "AI_SURFACE|"+flowHost+"|"+canonicalMethod(tc.row.method)+"|"+tc.row.path || got[0].Severity != "medium" {
				t.Fatalf("leads %+v", got)
			}
		})
	}
	t.Run("one lead per route, with three signs", func(t *testing.T) {
		more := chat
		more.reqBody = `{"model":"gpt-4o","messages":[{"role":"user"}],"tools":[{"function":{"name":"x"}}]}`
		got := plannerOnly(t, chat, more, chat)
		if len(got) != 1 || got[0].Count != 3 || got[0].Context != "agent_tools,llm_chat" ||
			got[0].Detail != "signs: req_key:messages, req_key:model, req_key:tools; use traffic_ai_surface" {
			t.Fatalf("leads %+v", got)
		}
	})
	t.Run("one lead for the objects of a route", func(t *testing.T) {
		one, two := chat, chat
		one.path, two.path = "/t/thr_81726"+chat.path, "/t/thr_81727"+chat.path
		got := plannerOnly(t, one, two)
		if len(got) != 1 || got[0].Count != 2 || got[0].Key != "AI_SURFACE|"+flowHost+"|POST|/t/{id}"+chat.path || got[0].Template != "/t/{id}"+chat.path {
			t.Fatalf("leads %+v", got)
		}
	})
	t.Run("bounded", func(t *testing.T) {
		var rows []leadRow
		for i := range aiLeadMax + 3 {
			r := chat
			r.path = "/t" + strconv.Itoa(i) + chat.path
			rows = append(rows, r)
		}
		if got := plannerOnly(t, rows...); len(got) != aiLeadMax {
			t.Fatalf("%d leads", len(got))
		}
	})
}

func timed(path string, status int, durations []int64) []leadRow {
	var out []leadRow
	for _, d := range durations {
		out = append(out, leadRow{task: "7", host: flowHost, path: path, status: status, ms: d})
	}
	return out
}

func TestTwoSpeedLeads(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(3))
	fast, slow := between(r, 5, 40), between(r, 1000, 1100)
	repeat := func(n int, f func() int64) []int64 {
		out := make([]int64, n)
		for i := range out {
			out[i] = f()
		}
		return out
	}
	search := blindExtraction("flag{two}", fast, slow)
	for _, tc := range []struct {
		name string
		rows []leadRow
		want bool
	}{
		{"a blind extraction", timed("/s", 200, search), true},
		{"three switches", timed("/s", 200, slices.Concat(repeat(4, fast), repeat(4, slow), repeat(4, fast), repeat(4, slow))), true},
		{"two switches", timed("/s", 200, slices.Concat(repeat(5, fast), repeat(5, slow), repeat(5, fast))), false},
		{"a server that became slow", timed("/s", 200, slices.Concat(repeat(20, fast), repeat(20, slow))), false},
		{"one speed", timed("/s", 200, repeat(60, slow)), false},
		{"too few answers", timed("/s", 200, search[:8]), false},
		{"durations nobody measured", timed("/s", 200, repeat(40, func() int64 { return []int64{0, 1000}[r.Intn(2)] })), false},
		{"a fast refusal and a slow page", append(timed("/s", 403, repeat(10, fast)), timed("/s", 200, repeat(10, slow))...), false},
		{"two routes", append(timed("/fast", 200, repeat(20, fast)), timed("/slow", 200, repeat(20, slow))...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "a fast refusal and a slow page" {
				r.Shuffle(len(tc.rows), func(i, j int) { tc.rows[i], tc.rows[j] = tc.rows[j], tc.rows[i] })
			}
			got := plannerOnly(t, tc.rows...)
			if !tc.want {
				if len(got) != 0 {
					t.Fatalf("leads %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Key != "TIMING_ANOMALY|two_speeds|"+flowHost+"|GET|/s" || got[0].Kind != "TIMING_ANOMALY" || got[0].Severity != "medium" || len(got[0].Detail) > 160 {
				t.Fatalf("leads %+v", got)
			}
		})
	}
	t.Run("one lead for the objects of a route", func(t *testing.T) {
		rows := timed("", 200, search)
		for i := range rows {
			rows[i].path = "/s/itm_" + strconv.Itoa(81726+i)
		}
		if got := plannerOnly(t, rows...); len(got) != 1 || got[0].Key != "TIMING_ANOMALY|two_speeds|"+flowHost+"|GET|/s/{id}" || got[0].Template != "/s/{id}" {
			t.Fatalf("leads %+v", got)
		}
	})
	// Rare slow answers of a server with one speed are no second speed.
	leads := 0
	for range 200 {
		var rows []*signalRow
		access := newAccessObserver()
		for _, d := range mixed(r, .04, 60, between(r, 20, 200), between(r, 300, 3000)) {
			rows = append(rows, &signalRow{leads: rowLeads{route: unique.Make("/s"), status: 200, durationMS: d}})
			access.exchanges = append(access.exchanges, accessExchange{})
		}
		leads += len(twoSpeedLeads(rows, access))
	}
	t.Logf("%d of 200 routes with rare slow answers have a lead", leads)
	if leads > 10 {
		t.Errorf("%d of 200 routes with rare slow answers have a lead", leads)
	}
	t.Run("bounded", func(t *testing.T) {
		var rows []leadRow
		for i := range speedLeadMax + 2 {
			rows = append(rows, timed("/s"+strconv.Itoa(i), 200, search)...)
		}
		if got := plannerOnly(t, rows...); len(got) != speedLeadMax {
			t.Fatalf("%d leads", len(got))
		}
	})
}

// The planner has one line for the timing of a route: that of the causal analyzer when
// there is one.
func TestTwoSpeedLeadIsNotToldTwice(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/s", "/s/itm_81726"} {
		tr, _ := openTraffic(t)
		r := rand.New(rand.NewSource(3))
		rows := append(timed(path, 200, blindExtraction("flag", between(r, 5, 40), between(r, 1000, 1100))), timed("/other", 200, blindExtraction("flag", between(r, 5, 40), between(r, 1000, 1100)))...)
		for i := range rows {
			rows[i].id, rows[i].ts = "x-"+strconv.Itoa(i), int64(i)
		}
		insertRow(t, tr, rows...)
		for i := range 40 {
			d := int64(20 + i%3)
			if i == 39 {
				d = 5000
			}
			tr.CausalAnalyzer().Observe(Observed{ID: "c-" + strconv.Itoa(i), TaskID: "7", Method: "GET", URL: "https://" + flowHost + ":443" + path, Host: flowHost + ":443", Template: path, Status: 200, DurationMS: d})
		}
		if causal := tr.CausalSignalsForTask(7); len(causal) != 1 || causal[0].Kind != "TIMING_ANOMALY" {
			t.Fatalf("%s: causal signals %+v", path, causal)
		}
		got := slices.DeleteFunc(readLeads(t, tr, 7, domains(flowHost)), func(s PassiveSignal) bool { return !isPlannerOnly(s) })
		if len(got) != 1 || got[0].Template != "/other" {
			t.Fatalf("%s: leads %+v", path, got)
		}
	}
}

func TestLeadRoute(t *testing.T) {
	t.Parallel()
	for tmpl, want := range map[string]string{
		"/api/orders/ord_81726": "/api/orders/{id}", "/api/orders/ord%5F81726/items": "/api/orders/{id}/items", "/api/orders/{uuid}/lines/{id}": "/api/orders/{uuid}/lines/{id}",
		"/api/user_profile/v2": "/api/user_profile/v2", "/a%zz/ord_81726": "/a%zz/{id}", "/": "/", "": "",
		"/ord_1234/ord_a1b2/cus_NffrFeUfNV2Hib/inv_A123": "/{id}/{id}/{id}/{id}", "/rpc/get_user2/sign_sha256/orders_2024/log_report1999": "/rpc/get_user2/sign_sha256/orders_2024/log_report1999",
	} {
		if got := leadRoute(tmpl); got != want {
			t.Errorf("leadRoute(%q) = %q, want %q", tmpl, got, want)
		}
	}
}

func TestFieldNoun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ field, tmpl, want string }{
		{"order_id", "/x", "order"}, {"orderId", "/x", "order"}, {"orders.id", "/x", "order"}, {"data.id", "/api/orders", "order"},
		{"id", "/api/categories", "category"}, {"id", "/api/orders/{id}", "order"}, {"userid", "/x", "user"}, {"order", "/x", "order"},
		{"header.Location", "/api/orders", "order"}, {"id", "/", ""}, {"orders.88421.id", "/x", "order"}, {"88421.id", "/api/orders", "order"},
	} {
		if got := fieldNoun(tc.field, tc.tmpl); got != tc.want {
			t.Errorf("fieldNoun(%q, %q) = %q, want %q", tc.field, tc.tmpl, got, tc.want)
		}
	}
}

// deceptionPathTokens reads every recorded body. It finds what this expression does.
func TestDeceptionPathTokens(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`(?:^|[\s"'` + "`" + `(<={,:])(/[A-Za-z0-9._-][A-Za-z0-9._~/-]{0,199})`)
	r := rand.New(rand.NewSource(1))
	pieces := []string{"/", "/", "/a", "b", "~", ".", " ", "\t", "\v", "\"", "'", "`", "(", "<", "=", "{", ",", ":", ">", ")", "\u00e9", "\xa0", "https://x.test/p", strings.Repeat("c/", 99), "dd"}
	found := 0
	for range 5000 {
		var b strings.Builder
		for range r.Intn(14) {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		var want []string
		for _, m := range re.FindAllStringSubmatch(b.String(), -1) {
			want = append(want, m[1])
		}
		found += len(want)
		if got := deceptionPathTokens(b.String()); !slices.Equal(got, want) {
			t.Fatalf("%q: %q, want %q", b.String(), got, want)
		}
	}
	if found < 500 {
		t.Fatalf("only %d paths in the texts", found)
	}
}
