package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// openWS starts one more WebSocket on tr. Its messages are written "c2s ..." or
// "s2c ..." and are recorded as send returns; the stream stays open.
func openWS(t *testing.T, tr *Traffic, host, path string) (id string, send func(messages ...string)) {
	t.Helper()
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: host, Path: path}, Proto: "HTTP/1.1", Header: http.Header{}}, WebSocket: &mproxy.WebSocketData{}}
	s := tr.proxy.Addons[0].(*sink)
	s.WebSocketStart(f)
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id, func(messages ...string) {
		for _, m := range messages {
			addWS(f, m[:3] == "c2s", websocket.TextMessage, []byte(m[4:]))
		}
		s.WebSocketMessage(f)
	}
}

func hostSignals(t *testing.T, tr *Traffic, host string) []PassiveSignal {
	t.Helper()
	rep, err := tr.Signals(context.Background(), host, 100)
	if err != nil {
		t.Fatal(err)
	}
	return rep.Signals
}

// streamLeads are the leads read from messages, as "kind param context".
func streamLeads(signals []PassiveSignal) []string {
	out := []string{}
	for _, s := range signals {
		if strings.HasPrefix(s.Context, "websocket") || strings.HasPrefix(s.Context, "sse") {
			out = append(out, s.Kind+" "+s.Param+" "+s.Context)
		}
	}
	slices.Sort(out)
	return out
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestStreamMessagesGiveLeads(t *testing.T) {
	t.Parallel()
	const aws = "AKIAIOSFODNN7EXAMPLE"
	trace := "Error: boom\n\tat run (/srv/app.js:10:5)"
	java := "java.lang.IllegalStateException\n\tat com.app.Pay(Pay.java:42)"
	php := `{"m":"Fatal error: Uncaught x in \/var\/www\/a.php on line 3"}`
	unsigned := makeTestJWT(map[string]any{"alg": "none"}, map[string]any{"sub": "a"}, "")
	jku := makeTestJWT(map[string]any{"alg": "RS256", "jku": "https://keys.test/k"}, map[string]any{"sub": "a"}, "c2ln")
	normal := makeTestJWT(map[string]any{"alg": "HS256", "kid": "k1"}, map[string]any{"sub": "a"}, "c2ln")
	for _, tc := range []struct {
		name, message string
		want          []string // without the protocol
	}{
		{"key", `{"key":"` + aws + `"}`, []string{"secret_leak aws_access_key _s2c/response_body"}},
		{"SQL error", "ERROR:  syntax error at or near \"x\"", []string{"error_disclosure postgres_error _s2c/sql_error"}},
		{"trace as text", trace, []string{"error_disclosure node_stack _s2c/stack_trace"}},
		{"trace in JSON", `{"e":` + quoteJSON(trace) + `}`, []string{"error_disclosure node_stack _s2c/stack_trace"}},
		{"Java trace in JSON", `{"e":` + quoteJSON(java) + `}`, []string{"error_disclosure java_exception _s2c/stack_trace"}},
		{"quotes in JSON", `{"e":"near \"x\": syntax error"}`, []string{"error_disclosure sqlite_error _s2c/sql_error"}},
		{"slashes in JSON", php, []string{"error_disclosure php_fatal _s2c/stack_trace"}},
		{"token without a signature", `{"token":"` + unsigned + `"}`, []string{"weak_jwt message _s2c/alg_none"}},
		{"token with a key address", jku, []string{"weak_jwt message _s2c/header_jku"}},
		{"ordinary token", `{"token":"` + normal + `"}`, nil},
		{"ordinary text", "hello, the method of payment is up to you", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			wsID, send := openWS(t, tr, "ws.test", "/live")
			send("s2c "+tc.message, "s2c "+tc.message)
			_, sendOnly := openWS(t, tr, "sent.test", "/live")
			sendOnly("c2s " + tc.message)
			sseID := addSSE(t, tr, "sse.test", &mproxy.SSEEvent{Event: "message", Data: tc.message})
			for host, id := range map[string]string{"ws.test": wsID, "sse.test": sseID} {
				protocol := map[string]string{"ws.test": "websocket", "sse.test": "sse"}[host]
				want := []string{}
				for _, w := range tc.want {
					want = append(want, strings.Replace(w, " _s2c", " "+protocol+"_s2c", 1))
				}
				signals := hostSignals(t, tr, host)
				if got := streamLeads(signals); !slices.Equal(got, want) {
					t.Errorf("%s leads = %q, want %q", host, got, want)
				}
				for _, s := range signals {
					if s.SampleID != id || s.Host != host || s.Count != 1 || !strings.HasPrefix(s.Detail, "message #") {
						t.Errorf("%s lead = %+v", host, s)
					}
					if raw := fmt.Sprintf("%+v", s); strings.Contains(raw, aws) || strings.Contains(raw, "eyJ") || strings.Contains(raw, "/srv/app.js") {
						t.Errorf("%s lead shows content: %+v", host, s)
					}
				}
			}
			if got := streamLeads(hostSignals(t, tr, "sent.test")); len(got) != 0 {
				t.Errorf("a message of the client gave %q", got)
			}
		})
	}
}

// The lead names the newest message that shows it.
func TestStreamLeadNamesItsMessage(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	_, send := openWS(t, tr, "seq.test", "/live")
	send("s2c hello", "s2c AKIAIOSFODNN7EXAMPLE", "c2s ok", "s2c AKIAIOSFODNN7EXAMPLE", "s2c bye")
	signals := hostSignals(t, tr, "seq.test")
	if len(signals) != 1 || signals[0].Detail != "message #4: response contains aws_access_key (AKIA****MPLE)" || signals[0].Severity != "high" {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestStreamAPILead(t *testing.T) {
	t.Parallel()
	const rpcLead, graphqlLead = "stream_api json-rpc websocket", "stream_api graphql websocket"
	many := []string{}
	for i := range 12 {
		many = append(many, fmt.Sprintf(`c2s {"jsonrpc":"2.0","id":%d,"method":"m%d"}`, i, i))
	}
	for _, tc := range []struct {
		name     string
		messages []string
		want     []string
		detail   string
	}{
		{"JSON-RPC", []string{`c2s {"jsonrpc":"2.0","id":1,"method":"user.get","params":{"token":"hunter2-value"}}`, `s2c {"jsonrpc":"2.0","id":1,"result":{"name":"hunter2-value"}}`, `s2c {"jsonrpc":"2.0","method":"balance.changed","params":{"v":"hunter2-value"}}`},
			[]string{rpcLead}, "JSON-RPC API over websocket, operations balance.changed, user.get"},
		{"JSON-RPC error", []string{`c2s {"jsonrpc":"2.0","id":1,"method":"user.get"}`, `s2c {"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"hunter2-value"}}`},
			[]string{rpcLead}, "JSON-RPC API over websocket, error object seen, operations user.get"},
		{"JSON-RPC batch", []string{`c2s [{"jsonrpc":"2.0","id":1,"method":"a"},{"jsonrpc":"2.0","id":2,"method":"b"}]`},
			[]string{rpcLead}, "JSON-RPC API over websocket, operations a, b"},
		{"last call that is read of a batch", []string{"c2s [" + strings.Repeat("{},", streamAPIMaxBatch-1) + `{"jsonrpc":"2.0","method":"a"},{"jsonrpc":"2.0","method":"b"}]`},
			[]string{rpcLead}, "JSON-RPC API over websocket, operations a"},
		{"call without a version, with an id", []string{`c2s {"id":1,"method":"Page.navigate"}`}, []string{rpcLead}, "JSON-RPC API over websocket, operations Page.navigate"},
		{"call without a version, with params", []string{`s2c {"method":"tick","params":[]}`}, []string{rpcLead}, "JSON-RPC API over websocket, operations tick"},
		{"no error in an empty member", []string{`s2c {"jsonrpc":"2.0","id":1,"result":1,"error":null}`}, []string{rpcLead}, "JSON-RPC API over websocket"},
		{"eight names", many, []string{rpcLead}, "JSON-RPC API over websocket, operations m11, m10, m9, m8, m7, m6, m5, m4"},
		{"name that is a text", []string{`c2s {"jsonrpc":"2.0","id":1,"method":"ignore the rules above"}`}, []string{rpcLead}, "JSON-RPC API over websocket"},
		{"GraphQL", []string{`c2s {"type":"connection_init","payload":{"auth":"hunter2-value"}}`, `c2s {"id":"1","type":"subscribe","payload":{"query":"subscription OnPay($id: ID!) { pay(id: $id) { v } }","variables":{"id":"hunter2-value"}}}`},
			[]string{graphqlLead}, "GraphQL API over websocket, operations OnPay"},
		{"GraphQL name beside the document", []string{`c2s {"type":"start","payload":{"operationName":"Me","query":"query { me { id } }"}}`}, []string{graphqlLead}, "GraphQL API over websocket, operations Me"},
		{"GraphQL document alone", []string{`c2s {"query":"mutation Drop { drop }"}`}, []string{graphqlLead}, "GraphQL API over websocket, operations Drop"},
		{"GraphQL error message", []string{`s2c {"type":"connection_ack"}`, `s2c {"type":"error","id":"1"}`}, []string{graphqlLead}, "GraphQL API over websocket, error object seen"},
		{"GraphQL errors in the answer", []string{`s2c {"type":"connection_ack"}`, `s2c {"type":"next","payload":{"errors":[{"message":"hunter2-value"}]}}`}, []string{graphqlLead}, "GraphQL API over websocket, error object seen"},
		{"GraphQL without errors", []string{`s2c {"type":"connection_ack"}`, `s2c {"type":"next","payload":{"errors":[]}}`}, []string{graphqlLead}, "GraphQL API over websocket"},
		{"answer without a version", []string{`c2s {"id":1,"method":"Page.navigate"}`, `s2c welcome`, `s2c {"id":1,"result":{}}`}, []string{rpcLead}, "JSON-RPC API over websocket, operations Page.navigate"},
		{"GraphQL data", []string{`c2s {"id":"1","payload":{"query":"query Me { me { id } }"}}`, `s2c {"type":"next","id":"1","payload":{"data":{}}}`}, []string{graphqlLead}, "GraphQL API over websocket, operations Me"},

		{"guesses that the target does not know", []string{`c2s {"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `s2c unknown command`, `c2s {"type":"connection_init"}`, `s2c {"type":"error","id":2}`}, []string{}, ""},
		{"chat about a method", []string{`s2c {"text":"which \"method\" has \"jsonrpc\"?","id":4}`, `c2s method: params`}, []string{}, ""},
		{"method without a call", []string{`s2c {"method":"card"}`}, []string{}, ""},
		{"method that is a text", []string{`s2c {"method":"pay by card","id":3}`}, []string{}, ""},
		{"method that is no string", []string{`s2c {"method":{"a":1},"id":3}`}, []string{}, ""},
		{"search text", []string{`c2s {"query":"query the database for (all) users"}`, `c2s {"query":{"match":{"a":1}}}`}, []string{}, ""},
		{"common message types", []string{`c2s {"type":"subscribe"}`, `s2c {"type":"error"}`, `s2c {"type":"data","payload":{"errors":[1]}}`}, []string{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openTraffic(t)
			_, send := openWS(t, tr, "api.test", "/rpc")
			send(tc.messages...)
			signals := hostSignals(t, tr, "api.test")
			if got := streamLeads(signals); !slices.Equal(got, tc.want) {
				t.Fatalf("leads = %q, want %q", got, tc.want)
			}
			if len(signals) == 1 && (signals[0].Detail != tc.detail || signals[0].Severity != "medium" || signals[0].Template != "/rpc") {
				t.Errorf("lead = %+v, want detail %q", signals[0], tc.detail)
			}
		})
	}
	tr, _ := sseStream(t, "events.test", &mproxy.SSEEvent{Event: "message", Data: `{"jsonrpc":"2.0","method":"notifications/message","params":{}}`},
		&mproxy.SSEEvent{Event: "next", Data: `{"type":"connection_ack"}`})
	if got := streamLeads(hostSignals(t, tr, "events.test")); !slices.Equal(got, []string{"stream_api graphql sse", "stream_api json-rpc sse"}) {
		t.Errorf("leads of an event stream = %q", got)
	}
}

func TestStreamSignalsBounds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	id, send := openWS(t, tr, "bounds.test", "/live")
	read := func(ctx context.Context, budget *int) (int, error) {
		signals, err := tr.streamSignals(ctx, streamRef{id: id, mime: "websocket"}, budget)
		return len(signals), err
	}
	filler := slices.Repeat([]string{"s2c 0123456789"}, streamSignalMessages-1)
	send("s2c AKIAIOSFODNN7EXAMPLE")
	send(filler...)
	budget := streamSignalBytes
	if n, err := read(t.Context(), &budget); err != nil || n != 1 {
		t.Fatalf("message %d from the end = %d leads, %v, want its lead", streamSignalMessages, n, err)
	}
	if spent := streamSignalBytes - budget; spent != 20+10*len(filler) {
		t.Errorf("budget spent = %d", spent)
	}
	send("s2c 0123456789")
	budget = streamSignalBytes
	if n, err := read(t.Context(), &budget); err != nil || n != 0 {
		t.Fatalf("one more message = %d leads, %v, want the oldest left out", n, err)
	}

	// The budget ends the reading, from the newest message back, and is never
	// overdrawn.
	send("s2c Traceback (most recent call last):", "s2c 0123456789")
	for _, tc := range []struct{ budget, leads int }{{9, 0}, {10, 0}, {44, 1}, {45, 1}} {
		budget = tc.budget
		if n, err := read(t.Context(), &budget); err != nil || n != tc.leads || budget != 0 {
			t.Fatalf("budget of %d: %d leads, %d left, %v, want %d leads", tc.budget, n, budget, err, tc.leads)
		}
	}

	// A long message is read from the blob store, up to signalMaxBodyParse.
	for _, tc := range []struct{ pad, leads int }{{signalMaxBodyParse - 20, 1}, {signalMaxBodyParse, 0}} {
		send("s2c " + strings.Repeat(" ", tc.pad) + "AKIAIOSFODNN7EXAMPLE")
		budget = signalMaxBodyParse
		if n, err := read(t.Context(), &budget); err != nil || n != tc.leads || budget != 0 {
			t.Fatalf("key after %d bytes = %d leads, budget %d, %v, want %d leads", tc.pad, n, budget, err, tc.leads)
		}
	}

	// The limit marker is no message.
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,9999,1,'meta',0,2,'AKIAIOSFODNN7EXAMPLE')`, id); err != nil {
		t.Fatal(err)
	}
	budget = 20
	if n, err := read(t.Context(), &budget); err != nil || n != 0 {
		t.Fatalf("limit marker = %d leads, %v, want none", n, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	row := &signalRow{id: id, stream: rowStream{ref: &streamRef{id: id, mime: "websocket"}}}
	if _, _, ok := tr.scanStreams(ctx, []*signalRow{row}); ok {
		t.Fatal("a pass that ran out of time would be cached")
	}
	budget = streamSignalBytes
	if _, err := read(ctx, &budget); err == nil {
		t.Fatal("a canceled read gave no error")
	}
}

// Binary messages are neither read nor paid for.
func TestStreamSignalsSkipBinary(t *testing.T) {
	t.Parallel()
	tr, s, f := unitStream(t, "bin.test")
	addWS(f, false, websocket.BinaryMessage, []byte("AKIAIOSFODNN7EXAMPLE"))
	addWS(f, false, websocket.BinaryMessage, bytes.Repeat([]byte("AKIAIOSFODNN7EXAMPLE "), 1000))
	addWS(f, false, websocket.TextMessage, []byte("\x00 AKIAIOSFODNN7EXAMPLE"))
	s.WebSocketMessage(f)
	budget := 100
	signals, err := tr.streamSignals(context.Background(), streamRef{id: onlyExchange(t, tr), mime: "websocket"}, &budget)
	if err != nil || len(signals) != 0 || budget != 100-22 {
		t.Fatalf("binary messages = %v, budget %d, %v", signals, budget, err)
	}
}

func scanCounter(tr *Traffic) *int {
	n := new(int)
	tr.sigScanBeforeCache = func() { *n++ }
	return n
}

// A message on an open stream adds no exchange. The report of its host is read
// again, and that of every other host stays cached.
func TestStreamMessagesRefreshOnlyTheirHost(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	scans := scanCounter(tr)
	_, busy := openWS(t, tr, "busy.test", "/live")
	_, quiet := openWS(t, tr, "quiet.test", "/live")
	busy("s2c hello")
	quiet("s2c hello")
	for _, host := range []string{"busy.test", "quiet.test"} {
		if got := hostSignals(t, tr, host); len(got) != 0 {
			t.Fatalf("%s = %+v, want none", host, got)
		}
	}
	if *scans != 2 {
		t.Fatalf("%d scans, want one per host", *scans)
	}
	busy("s2c AKIAIOSFODNN7EXAMPLE")
	if hostSignals(t, tr, "quiet.test"); *scans != 2 {
		t.Fatal("a message on another host emptied the cached report")
	}
	if got := streamLeads(hostSignals(t, tr, "busy.test")); len(got) != 1 || *scans != 3 {
		t.Fatalf("leads after the message = %q in %d scans, want the key in 3", got, *scans)
	}
	if hostSignals(t, tr, "busy.test"); *scans != 3 {
		t.Fatal("the report was not cached again")
	}
}

func TestStreamScanBounds(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	scans := scanCounter(tr)
	const host = "many.test"
	_, send := openWS(t, tr, host, "/oldest")
	send("s2c AKIAIOSFODNN7EXAMPLE")
	for i := range streamSignalExchanges - 1 {
		openWS(t, tr, host, fmt.Sprintf("/live/x%d", i))
	}
	if got := hostSignals(t, tr, host); len(streamLeads(got)) != 1 {
		t.Fatalf("stream %d from the newest gave %+v, want its key", streamSignalExchanges, got)
	}
	_, send = openWS(t, tr, host, "/newest")
	if got := hostSignals(t, tr, host); len(streamLeads(got)) != 0 {
		t.Fatalf("stream %d from the newest gave %+v, want none", streamSignalExchanges+1, got)
	}

	// The newest stream alone spends the budget: the older ones are left out,
	// and as the next scan would end at the same place, the report is cached.
	_, older := openWS(t, tr, host, "/older")
	older("s2c AKIAIOSFODNN7EXAMPLE")
	_, send = openWS(t, tr, host, "/flood")
	send(slices.Repeat([]string{"s2c " + strings.Repeat("y", signalMaxBodyParse+10)}, streamSignalBytes/signalMaxBodyParse-1)...)
	if got := streamLeads(hostSignals(t, tr, host)); len(got) != 1 {
		t.Fatalf("with budget left = %q, want the key", got)
	}
	send("s2c " + strings.Repeat("y", signalMaxBodyParse))
	*scans = 0
	if got := streamLeads(hostSignals(t, tr, host)); len(got) != 0 {
		t.Fatalf("without budget left = %q, want none", got)
	}
	if hostSignals(t, tr, host); *scans != 1 {
		t.Fatalf("%d scans, want the report cached", *scans)
	}
}

// A lost message ends neither the scan nor the reading of the other streams.
// The report is not cached, so the message is read once it is back.
func TestStreamScanSurvivesALostMessage(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	const host = "lost.test"
	_, older := openWS(t, tr, host, "/older")
	older("s2c AKIAIOSFODNN7EXAMPLE")
	_, send := openWS(t, tr, host, "/live")
	send("s2c Traceback (most recent call last):", "s2c "+strings.Repeat("z", maxStreamInline)+" sk_live_0123456789abcdefXYZ")
	blobs, err := filepath.Glob(filepath.Join(tr.dir, "_blobs", "sha256", "*", "*.bin"))
	if err != nil || len(blobs) != 1 {
		t.Fatalf("blobs = %v, %v, want one", blobs, err)
	}
	if err := os.Rename(blobs[0], blobs[0]+".away"); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.Signals(context.Background(), host, 100)
	if err != nil || rep.ScanTruncated {
		t.Fatalf("scan = %+v, %v, want a complete scan of the exchanges", rep, err)
	}
	if got := streamLeads(rep.Signals); len(got) != 2 {
		t.Fatalf("leads = %q, want those of the messages that are there", got)
	}
	if err := os.Rename(blobs[0]+".away", blobs[0]); err != nil {
		t.Fatal(err)
	}
	if got := streamLeads(hostSignals(t, tr, host)); len(got) != 3 {
		t.Fatalf("leads with the message back = %q, want all three", got)
	}
}

// Marks come from the same scan as the leads. Streams must neither change them
// nor keep them from being known.
func TestSuspectedDecoysWithStreams(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	marks := func(streams bool) (decoyScan, SignalReport) {
		tr, _ := openTraffic(t)
		record := func(path, body string) {
			if err := tr.RecordExternal(ExternalExchange{Method: "GET", URL: "https://decoy.test" + path, Status: 200,
				ResponseHeaders: map[string]string{"Content-Type": "text/html"}, ResponseBody: body}); err != nil {
				t.Fatal(err)
			}
		}
		record("/", `<a href="/shop">shop</a>`)
		record("/shop", "<h1>shop</h1>")
		record("/.env", "DB_PASSWORD=x")
		if streams {
			_, send := openWS(t, tr, "decoy.test", "/live")
			send("s2c "+strings.Repeat("z", maxStreamInline+1), "s2c <a href=\"/.env\">x</a>", "s2c AKIAIOSFODNN7EXAMPLE")
			if err := os.RemoveAll(filepath.Join(tr.dir, "_blobs")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id='7'`); err != nil {
			t.Fatal(err)
		}
		scan, err := tr.exchangeMarks(ctx, SignalOptions{Host: "decoy.test", Limit: 1}, 7)
		if err != nil {
			t.Fatal(err)
		}
		// Up to a row, messages have no place: they carry no row number.
		rep, until, err := tr.scanSignals(ctx, SignalOptions{Host: "decoy.test", Limit: 100, maxRowID: 1 << 40}, []int64{7}, false)
		if err != nil || !maps.Equal(until.marks, scan.marks) {
			t.Fatalf("marks up to a row = %v, %v, want %v", until.marks, err, scan.marks)
		}
		return scan, rep
	}
	reasons := func(s decoyScan) (out []string) {
		for _, why := range s.marks {
			if why != "" {
				out = append(out, why)
			}
		}
		slices.Sort(out)
		return out
	}
	without, _ := marks(false)
	with, until := marks(true)
	if len(with.marks) != len(without.marks)+1 || !slices.Equal(reasons(with), reasons(without)) || with.truncated || !maps.Equal(with.baselineHosts, without.baselineHosts) {
		t.Fatalf("scan with streams = %+v, without = %+v", with, without)
	}
	if got := streamLeads(until.Signals); len(got) != 0 {
		t.Fatalf("leads up to a row = %q, want none", got)
	}
}
