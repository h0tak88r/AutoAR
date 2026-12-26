package traffic

import (
	"context"
	"fmt"
	"testing"
)

func recordPage(t *testing.T, tr *Traffic, task, host, path, headers, body string) string {
	t.Helper()
	id, err := tr.RecordWireExchange(WireExchange{TaskID: task, Method: "GET", URL: "https://" + host + path,
		RequestHead:  []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + headers + "\r\n"), ResponseBody: []byte(body)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

const (
	shopHead = "Content-Type: text/html\r\nServer: Apache/2.4\r\nX-Powered-By: PHP/8.4\r\n"
	baitHead = "Content-Type: text/plain\r\n"
	apiHead  = "Content-Type: application/json\r\nServer: uvicorn\r\n"
)

func recordShop(t *testing.T, tr *Traffic, more string) {
	t.Helper()
	recordPage(t, tr, "5", "app.test", "/", shopHead, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`+more)
	for _, p := range []string{"/a", "/b", "/c", "/d"} {
		recordPage(t, tr, "5", "app.test", p, shopHead, "<p>"+p+"</p>")
	}
}

// recordNoise adds requests that tell nothing, which push the ones before out of the newest thousand.
func recordNoise(t *testing.T, tr *Traffic, n int) {
	t.Helper()
	if _, err := tr.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?), had(n, ts) AS (SELECT COUNT(*), MAX(ts) FROM exchanges)
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) SELECT 'noise-'||(had.n+i),had.ts,'app.test','GET','/a','https://app.test/a',403,'5' FROM n, had`, n); err != nil {
		t.Fatal(err)
	}
}

func recordStatus(t *testing.T, tr *Traffic, path, line, headers string) {
	t.Helper()
	if _, err := tr.RecordWireExchange(WireExchange{TaskID: "5", Method: "GET", URL: "https://app.test" + path,
		RequestHead:  []byte("GET " + path + " HTTP/1.1\r\nHost: app.test\r\n\r\n"),
		ResponseHead: []byte("HTTP/1.1 " + line + "\r\n" + headers + "\r\n"), ResponseBody: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
}

// Only an exchange that the application is known to have answered is cleared.
func TestClearedOfDecoy(t *testing.T) {
	tr, _ := openTraffic(t)
	bait := recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
	file := recordPage(t, tr, "5", "app.test", "/backup/.env", shopHead+"ETag: \"1\"\r\n", "DB_PASSWORD=real")
	alone := recordPage(t, tr, "5", "alone.test", "/.env", baitHead, "DB_PASSWORD=x")
	want := func(id string, cleared bool, marks int) {
		t.Helper()
		ok, err := tr.DecoyCheck().ClearedOfDecoy(context.Background(), 5, id)
		if err != nil || ok != cleared {
			t.Fatalf("cleared = %v %v, want %v", ok, err, cleared)
		}
		if got, err := tr.SuspectedDecoys(context.Background(), 5, []string{id}); err != nil || len(got) != marks {
			t.Fatalf("suspected = %v %v, want %d", got, err, marks)
		}
	}
	want(bait, false, 0) // no page of the application yet
	want(file, false, 0)
	recordShop(t, tr, "")
	want(bait, false, 1)
	want(file, true, 0)
	want(alone, false, 0)

	// The filter that hands out the bait answers something else with an error. Its answers have
	// nothing that tells it from any other server: that clears nobody.
	recordStatus(t, tr, "/%00", "400 Bad Request", baitHead)
	want(bait, false, 1)
	if ok, err := tr.DecoyCheck().ClearedOfDecoy(context.Background(), 6, file); ok || err == nil {
		t.Fatalf("another task's exchange: %v %v", ok, err)
	}
}

// What shows that an API behind another server is real was seen once, and a thousand requests
// later the newest ones no longer hold it.
func TestRealAnswerStaysRealOnABusyHost(t *testing.T) {
	for name, tc := range map[string]struct {
		link  string
		proof func(*testing.T, *Traffic)
	}{
		"it said not found": {"", func(t *testing.T, tr *Traffic) { recordStatus(t, tr, "/api/none", "404 Not Found", apiHead) }},
		"a script links it": {`<script src="/app.js"></script>`, func(t *testing.T, tr *Traffic) {
			recordPage(t, tr, "5", "app.test", "/app.js", "Content-Type: application/javascript\r\nServer: Apache/2.4\r\n", `fetch("/api/orders")`)
		}},
		"behind 250 moves": {"", func(t *testing.T, tr *Traffic) {
			for i := range 250 {
				recordStatus(t, tr, fmt.Sprintf("/old/%d", i), "302 Found", shopHead+fmt.Sprintf("Location: /new/%d\r\n", i))
			}
			recordStatus(t, tr, "/api/none", "404 Not Found", apiHead)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			recordShop(t, tr, tc.link)
			tc.proof(t, tr)
			recordNoise(t, tr, 600)
			recordShop(t, tr, tc.link)
			orders := recordPage(t, tr, "5", "app.test", "/api/orders", apiHead, `{"orders":[{"id":7,"email":"bob@example.com"}]}`)
			bait := recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
			for _, n := range []int{0, 500, 700} {
				if n > 0 {
					recordNoise(t, tr, n)
					recordShop(t, tr, tc.link)
				}
				check := tr.DecoyCheck()
				got, err := check.SuspectedDecoys(context.Background(), 5, []string{orders, bait})
				if err != nil || len(got) != 1 || got[bait] != guessedDecoyReason {
					t.Fatalf("after %d more: %v %v", n, got, err)
				}
				if ok, err := check.ClearedOfDecoy(context.Background(), 5, orders); err != nil || !ok {
					t.Fatalf("after %d more it is not cleared: %v", n, err)
				}
			}
		})
	}
}

// An answer that names no server speaks for the top folder of its path. One odd request that the
// filter answers with an error makes its /.env no file of the application, however busy the host is.
func TestServerWithoutANameSpeaksForItsFolder(t *testing.T) {
	const unnamed = "Content-Type: application/json\r\n"
	tr, _ := openTraffic(t)
	recordShop(t, tr, "")
	recordStatus(t, tr, "/?q=../../etc/passwd", "400 Bad Request", baitHead)
	recordStatus(t, tr, "/api/none", "404 Not Found", unnamed)
	look := func(when string) {
		t.Helper()
		users := recordPage(t, tr, "5", "app.test", "/api/users", unnamed, `{"users":[{"id":7,"email":"bob@example.com"}]}`)
		bait := recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
		check := tr.DecoyCheck()
		got, err := check.SuspectedDecoys(context.Background(), 5, []string{users, bait})
		if err != nil || len(got) != 1 || got[bait] != guessedDecoyReason {
			t.Fatalf("%s: %v %v", when, got, err)
		}
		if ok, err := check.MayBeReal(context.Background(), 5, bait); err != nil || !ok {
			t.Fatalf("%s: it may still be the application: %v %v", when, ok, err)
		}
	}
	look("at first")
	recordNoise(t, tr, 600)
	recordShop(t, tr, "")
	recordNoise(t, tr, 600)
	look("with the pages in the newest thousand")
	for i := range 250 { // more answers than the original reads of a host
		recordStatus(t, tr, fmt.Sprintf("/old/%d", i), "302 Found", shopHead+fmt.Sprintf("Location: /new/%d\r\n", i))
	}
	recordNoise(t, tr, 1100)
	look("without them")
}

// The start page links the path only for a while, between more visits than are read of one page.
func TestRealAnswerLinkedForAWhile(t *testing.T) {
	tr, _ := openTraffic(t)
	for range 6 {
		recordShop(t, tr, "")
	}
	recordShop(t, tr, `<a href="/api/orders">Orders</a>`)
	recordNoise(t, tr, 300)
	recordShop(t, tr, "")
	orders := recordPage(t, tr, "5", "app.test", "/api/orders", apiHead, `{"orders":[{"id":7,"email":"bob@example.com"}]}`)
	recordNoise(t, tr, 800)
	for range 6 {
		recordShop(t, tr, "")
	}
	if got, err := tr.SuspectedDecoys(context.Background(), 5, []string{orders}); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

// One look reads a host once, however many findings it has and whatever arrives meanwhile.
func TestDecoyCheckReadsAHostOnce(t *testing.T) {
	tr, _ := openTraffic(t)
	recordShop(t, tr, "")
	bait := recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
	scans := 0
	tr.sigScanBeforeCache = func() { scans++ }
	check := tr.DecoyCheck()
	sigs, err := check.HostDecoys(context.Background(), 5, "app.test:443")
	if err != nil || len(sigs) != 1 || sigs[0].Kind != "SUSPECTED_DECOY_TRAP" || sigs[0].Template != "/.env" {
		t.Fatalf("%+v %v", sigs, err)
	}
	for range 5 {
		if got, err := check.SuspectedDecoys(context.Background(), 5, []string{bait}); err != nil || len(got) != 1 {
			t.Fatal(got, err)
		}
		recordShop(t, tr, "")
	}
	if scans != 1 {
		t.Fatalf("%d scans", scans)
	}
}

// The planner hears of a decoy from the scan of the domain and from that of the host. They must
// be the same signal, or it reads each one twice.
func TestHostDecoysAreNamedAsInTheDomain(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, host := range []string{"app.example.test", "app.example.test:8443"} {
		recordPage(t, tr, "5", host, "/", shopHead, `<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>`)
		for _, p := range []string{"/a", "/b", "/c", "/d"} {
			recordPage(t, tr, "5", host, p, shopHead, "<p>"+p+"</p>")
		}
		recordPage(t, tr, "5", host, "/.env", baitHead, "DB_PASSWORD=bait")
	}
	rep, err := tr.SignalsForTaskWithUnowned(context.Background(), SignalOptions{Host: "example.test", IncludeSubdomains: true}, []int64{5})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, sig := range rep.Signals {
		keys[sig.Key] = true
	}
	hosts, err := tr.TaskHosts(context.Background(), 5)
	if err != nil || len(hosts) != 2 {
		t.Fatal(hosts, err)
	}
	for _, h := range hosts {
		sigs, err := tr.DecoyCheck().HostDecoys(context.Background(), 5, h)
		if err != nil || len(sigs) != 1 || !keys[sigs[0].Key] {
			t.Errorf("%s: %+v %v, the domain has %v", h, sigs, err, keys)
		}
	}
}

func TestTaskHosts(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, r := range [][2]string{{"5", "old.test"}, {"5", "app.test:8443"}, {"", "browser.test"}, {"6", "other.test"}, {"5", "new.test"}, {"5", "app.test:8443"}, {"5", "app.test"}} {
		recordPage(t, tr, r[0], r[1], "/", "", "x")
	}
	got, err := tr.TaskHosts(context.Background(), 5)
	if want := "[app.test:443 app.test:8443 new.test:443 browser.test:443 old.test:443]"; err != nil || fmt.Sprint(got) != want {
		t.Fatalf("%v %v, want %s", got, err, want)
	}
	// Every name it gives finds the host's requests again.
	for _, h := range got {
		if rep, err := tr.SignalsForTaskWithUnowned(context.Background(), SignalOptions{Host: h}, []int64{5}); err != nil || rep.Scanned == 0 {
			t.Errorf("%s: %+v %v", h, rep, err)
		}
	}
}

func decoyRows(records []deceptionRecord) []decoyRow {
	rows := make([]decoyRow, len(records))
	for i, rec := range records {
		rows[i] = newDecoyRow(rec, deceptionRecordAuthority(rec))
	}
	return rows
}

// The proxy records the headers of a request in random order. Two requests that differ in
// nothing else are the same one, and a host that answers them differently gives itself away.
func TestInconsistentStateIgnoresHeaderOrder(t *testing.T) {
	var newestFirst []deceptionRecord
	for i, head := range []string{"Accept: */*\nUser-Agent: x\nHost: pot.test\n", "Host: pot.test\nAccept: */*\nUser-Agent: x\n"} {
		for _, p := range []string{"/api/a", "/api/b"} {
			newestFirst = append(newestFirst, deceptionRecord{Method: "GET", Status: 200, URL: "https://pot.test" + p,
				RespBody: []byte(fmt.Sprintf(`{"user%d":1,"name%d":2}`, i, i)), Facts: honeypotFacts{RequestHead: "GET " + p + " HTTP/1.1\n" + head}})
		}
	}
	if !inconsistentState(decoyRows(newestFirst)) {
		t.Fatal("the same request with another answer was not seen")
	}
	for i := range newestFirst[2:] {
		newestFirst[i].Facts.RequestHead += "Cookie: s=2\n"
	}
	if inconsistentState(decoyRows(newestFirst)) {
		t.Fatal("another session may get another answer")
	}
}

// A shop whose footer has a sentence that models like, too, and whose API answers 200 when the
// session is over. Neither makes it a honeypot.
func TestEndOfASessionIsNoInconsistentState(t *testing.T) {
	ask := func(head string, bodies ...string) (newestFirst []deceptionRecord) {
		for _, body := range bodies {
			for _, p := range []string{"/api/me", "/api/cart"} {
				newestFirst = append([]deceptionRecord{{Method: "GET", Status: 200, URL: "https://app.test" + p, RespBody: []byte(body),
					Facts: honeypotFacts{RequestHead: "GET " + p + " HTTP/1.1\nHost: app.test\n" + head}}}, newestFirst...)
			}
		}
		return newestFirst
	}
	const in, out, other = `{"id":7,"email":"bob@example.com"}`, `{"redirect":"/login","reason":"expired"}`, `{"total":1,"currency":"EUR"}`
	for _, tc := range []struct {
		name    string
		records []deceptionRecord
		want    bool
	}{
		{"refused with a session", ask("Cookie: s=1\n", in, `{"success":false,"redirect":"/login"}`), false},
		{"refused without one", ask("", in, `{"authenticated":false,"login":"/login"}`), false},
		{"another answer once the session is over", ask("Cookie: s=1\n", in, in, out, out), false},
		{"another answer without a session", ask("", in, other), true},
		{"another one each time", ask("Cookie: s=1\n", in, out, other), true},
		{"a job goes on", ask("Cookie: s=1\n", `{"status":"queued","position":3,"eta":10}`, `{"status":"running","percent":40}`, `{"status":"done","url":"/files/1","rows":20}`), false},
		{"a state that stays the same", ask("", `{"status":"ok","user":"admin","password":"x"}`, `{"status":"ok","login":"root","hash":"y"}`), true},
		{"it succeeds in two ways", ask("", `{"success":true,"id":1,"name":"a"}`, `{"success":true,"rows":1,"next":2,"of":3}`), true},
	} {
		if got := inconsistentState(decoyRows(tc.records)); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestAnsweredAnew(t *testing.T) {
	tr, _ := openTraffic(t)
	made := recordPage(t, tr, "5", "pot.test", "/api/admin", apiHead, `{"user":"admin","password":"x"}`)
	same := recordPage(t, tr, "5", "pot.test", "/api/orders", apiHead, `{"id":7,"email":"bob@example.com"}`)
	recordPage(t, tr, "5", "pot.test", "/api/admin", apiHead, `{"login":"root","hash":"y"}`)
	recordPage(t, tr, "5", "pot.test", "/api/orders", apiHead, `{"id":8,"email":"eve@example.com"}`)
	recordPage(t, tr, "6", "pot.test", "/api/orders", apiHead, `{"of":"another","hunt":1}`)
	for id, want := range map[string]bool{made: true, same: false} {
		if got, err := tr.DecoyCheck().AnsweredAnew(context.Background(), 5, id); err != nil || got != want {
			t.Errorf("%v %v, want %v", got, err, want)
		}
	}
}

// What a program does to an object on purpose, or needs a moment for, is no sign that somebody
// makes its answers up.
func TestObjectsThatChangeAreNotLost(t *testing.T) {
	get := func(path, body string) hpx { return hpx{path: path, body: body} }
	create := func(id string) hpx {
		return hpx{method: "POST", path: "/api/notes", status: 201, body: `{"id":` + id + `,"text":"t"}`}
	}
	gone := func(id string) hpx { return hpx{path: "/api/notes/" + id, status: 404} }
	remove := func(id string) hpx {
		return hpx{method: "POST", path: "/api/notes/" + id + "/delete", body: `{"ok":true}`}
	}
	other := get("/api/notes/99", `{"id":99,"text":"t"}`)
	for _, tc := range []struct {
		name string
		xs   []hpx
		want bool
	}{
		{"there a moment later", []hpx{other, create("5"), gone("5"), get("/api/notes/5", `{"id":5}`), create("6"), gone("6"), get("/api/notes/6", `{"id":6}`)}, false},
		{"removed with a POST below them", []hpx{other, create("5"), remove("5"), gone("5"), create("6"), remove("6"), gone("6")}, false},
		{"never there", []hpx{other, create("5"), gone("5"), create("6"), gone("6"), remove("7")}, true},
	} {
		if got := inconsistentState(hpRecords(tc.xs...)); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// The old copy of a site has the same files as the site, and a trap can hand out one file on many
// paths. The date of the file does not tell them apart: it is suspected, and it may be real.
func TestOneFileOnTwoPaths(t *testing.T) {
	const file = "DB_HOST=10.0.0.40\nDB_USER=shop\nDB_PASSWORD=real-value-2\nMAIL_HOST=10.0.0.41\n"
	const own = "Content-Type: text/plain\r\nServer: Apache/2.4\r\n"
	for headers, real := range map[string]bool{own: false, own + "Last-Modified: Mon, 01 Dec 2025 10:00:00 GMT\r\nETag: \"5f-61\"\r\n": true} {
		tr, _ := openTraffic(t)
		recordShop(t, tr, "")
		recordPage(t, tr, "5", "app.test", "/old/.env", headers, file)
		id := recordPage(t, tr, "5", "app.test", "/.env", headers, file)
		if got, err := tr.SuspectedDecoys(context.Background(), 5, []string{id}); err != nil || len(got) != 1 {
			t.Fatalf("%q: suspected %v %v", headers, got, err)
		}
		if got, err := tr.DecoyCheck().MayBeReal(context.Background(), 5, id); err != nil || got != real {
			t.Fatalf("%q: may be real: %v %v", headers, got, err)
		}
	}
}

// The files that an application loads for its pages are no guesses. One of data can be bait.
func TestBaitInAJSONFile(t *testing.T) {
	const keys = `{"aws_access_key_id":"bait","aws_secret_access_key":"bait-value-3"}`
	for header, want := range map[string]int{"X-Cache": 1, "ETag": 0} {
		got := analyzeDeception(append(guessedApp(), guessedRec("/config.json", 200, keys, header, "x"), guessedRec("/logo.svg", 200, "<svg/>"))).Quarantined
		if len(got) != want || want == 1 && got["/config.json"] == "" {
			t.Errorf("with %s: %v", header, got)
		}
	}
}

// A script names a route with a place for the number in it.
func TestScriptNamesARouteWithAHole(t *testing.T) {
	tr, _ := openTraffic(t)
	recordShop(t, tr, `<script src="/app.js"></script>`)
	recordPage(t, tr, "5", "app.test", "/app.js", "Content-Type: application/javascript\r\nServer: Apache/2.4\r\n", "fetch(`/api/orders/${order.id}`)")
	recordStatus(t, tr, "/api/orders/1001", "403 Forbidden", apiHead)
	order := recordPage(t, tr, "5", "app.test", "/api/orders/1002", apiHead, `{"id":1002,"email":"bob@example.com"}`)
	bait := recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
	check := tr.DecoyCheck()
	got, err := check.SuspectedDecoys(context.Background(), 5, []string{order, bait})
	if err != nil || len(got) != 1 || got[bait] == "" {
		t.Fatal(got, err)
	}
	if ok, err := check.ClearedOfDecoy(context.Background(), 5, order); err != nil || !ok {
		t.Fatalf("the script names it: %v %v", ok, err)
	}
}

// Bait says the same to everybody. An application answers what it was asked, and a server that
// also says "not found" is more than a file.
func TestMayBeReal(t *testing.T) {
	const orders = `{"id":%d,"email":"user%d@example.com"}`
	graphql := func(t *testing.T, tr *Traffic, query, answer string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(WireExchange{TaskID: "5", Method: "POST", URL: "https://app.test/graphql",
			RequestHead: []byte("POST /graphql HTTP/1.1\r\nHost: app.test\r\n\r\n"), RequestBody: []byte(query),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\n" + apiHead + "\r\n"), ResponseBody: []byte(answer)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const unnamed = "Content-Type: application/json\r\n"
	for _, tc := range []struct {
		name string
		want bool
		act  func(*testing.T, *Traffic) string
	}{
		{"bait", false, func(t *testing.T, tr *Traffic) string {
			recordPage(t, tr, "5", "app.test", "/.env?x=1", baitHead, "DB_PASSWORD=bait")
			return recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
		}},
		{"the filter blocks elsewhere", false, func(t *testing.T, tr *Traffic) string {
			recordStatus(t, tr, "/.git/config", "403 Forbidden", baitHead)
			return recordPage(t, tr, "5", "app.test", "/.env", baitHead, "DB_PASSWORD=bait")
		}},
		{"one order", false, func(t *testing.T, tr *Traffic) string {
			recordPage(t, tr, "5", "app.test", "/api/orders/1002", apiHead, fmt.Sprintf(orders, 1002, 2))
			recordPage(t, tr, "6", "app.test", "/api/orders/1001", apiHead, fmt.Sprintf(orders, 1001, 1)) // another hunt
			return recordPage(t, tr, "5", "app.test", "/api/orders/1002", apiHead, fmt.Sprintf(orders, 1002, 2))
		}},
		{"two orders", true, func(t *testing.T, tr *Traffic) string {
			recordPage(t, tr, "5", "app.test", "/api/orders/1001", apiHead, fmt.Sprintf(orders, 1001, 1))
			return recordPage(t, tr, "5", "app.test", "/api/orders/1002", apiHead, fmt.Sprintf(orders, 1002, 2))
		}},
		{"two queries", true, func(t *testing.T, tr *Traffic) string {
			graphql(t, tr, `{"query":"{order(id:1001){email}}"}`, `{"data":{"order":{"email":"bob@example.com"}}}`)
			return graphql(t, tr, `{"query":"{order(id:1002){email}}"}`, `{"data":{"order":{"email":"eve@example.com"}}}`)
		}},
		{"a server that refuses what is next to it", true, func(t *testing.T, tr *Traffic) string {
			recordStatus(t, tr, "/api/users", "403 Forbidden", unnamed)
			return recordPage(t, tr, "5", "app.test", "/api/actuator/env", unnamed, `{"db":"10.0.0.40","password":"x"}`)
		}},
		{"a server without a name that also says no", true, func(t *testing.T, tr *Traffic) string {
			recordStatus(t, tr, "/api/none", "401 Unauthorized", unnamed)
			return recordPage(t, tr, "5", "app.test", "/api/actuator/env", unnamed, `{"db":"10.0.0.40","password":"x"}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			recordShop(t, tr, "")
			id := tc.act(t, tr)
			if got, err := tr.DecoyCheck().MayBeReal(context.Background(), 5, id); err != nil || got != tc.want {
				t.Fatalf("%v %v, want %v", got, err, tc.want)
			}
			if ok, err := tr.DecoyCheck().ClearedOfDecoy(context.Background(), 5, id); err != nil || ok {
				t.Fatalf("that clears nothing: %v %v", ok, err)
			}
		})
	}
}
