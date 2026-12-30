package traffic

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// hintRunner sends recorded answers as the Bash calls of an intent of task 7.
type hintRunner struct {
	t      *testing.T
	tr     *Traffic
	intent int64
	call   *BashLoopCall
}

func newHintRunner(t *testing.T) *hintRunner {
	t.Helper()
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return &hintRunner{t: t, tr: tr, intent: 1}
}

// bash runs one command that sends requests and returns what its result says.
func (r *hintRunner) bash(command string, requests func()) string {
	r.t.Helper()
	r.call = r.tr.BashLoopGuard().BeginBashCallForIntent("7", r.intent, func() { r.t.Errorf("%q is stopped", command) })
	defer func() { r.call = nil }()
	r.tr.ObserveBashCommand(r.call, command)
	if requests != nil {
		requests()
	}
	return r.call.Finish()
}

func (r *hintRunner) send(method, path, body string, status int, page string, header ...string) {
	r.t.Helper()
	u, err := url.Parse("http://app.test" + path)
	if err != nil {
		r.t.Fatal(err)
	}
	h := http.Header{"Content-Type": {"text/html"}}
	for i := 0; i < len(header); i += 2 {
		h.Set(header[i], header[i+1])
	}
	r.tr.recordViewsWithCall(requestView{method: method, url: u, proto: "HTTP/1.1", header: http.Header{}, body: []byte(body)},
		responseView{status: status, header: h, body: []byte(page)}, nil, "7", r.call.Token(), 5)
}

func (r *hintRunner) lastID() string {
	r.t.Helper()
	var id string
	if err := r.tr.db.QueryRow(`SELECT id FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

func TestHintWAF(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	payloads := func(path string, from, to int) func() {
		return func() {
			for n := from; n < to; n++ {
				r.send("GET", fmt.Sprintf("%s?q=%%27+or+%d%%3D%d", path, n, n), "", 403, "Forbidden")
			}
		}
	}
	var normal string
	text := r.bash("curl", func() {
		r.send("GET", "/search?q=lamp", "", 200, "results")
		normal = r.lastID()
		r.send("GET", "/search?q=%27", "", 200, "an accepted payload is no baseline")
		payloads("/search", 0, 2)()
		payloads("/search", 0, 2)()
	})
	if text != "" {
		t.Fatalf("two different refused requests are told: %q", text)
	}
	text = r.bash("curl", payloads("/search", 2, 6))
	if strings.Count(text, "[ARTEX tool hint]") != 1 || !strings.Contains(text, "3 different requests to GET app.test/search were refused (HTTP 403, blocked exchange ") ||
		!strings.Contains(text, "(exchange "+normal+")") || !strings.Contains(text, "waf_differential {benign_baseline, blocked_probe}") {
		t.Fatalf("the third refused request adds %q, normal is %s", text, normal)
	}
	if text = r.bash("curl", payloads("/search", 6, 20)); text != "" {
		t.Fatalf("one endpoint is told twice: %q", text)
	}
	text = r.bash("curl", func() {
		r.send("POST", "/comment", "text=hello", 200, "ok")
		for _, p := range []string{"text=%253Cscript%253E", "text=%3Cimg+src%3Dx%3E", "text={{7*7}}"} {
			r.send("POST", "/comment", p, 406, "Not Acceptable")
		}
	})
	if !strings.Contains(text, "POST app.test/comment were refused (HTTP 406") {
		t.Fatalf("another endpoint adds %q", text)
	}
	r.intent = 2
	if text = r.bash("curl", payloads("/search", 0, 3)); !strings.Contains(text, "waf_differential") {
		t.Fatalf("another intent is not told: %q", text)
	}
	r.tr.ForgetReconRuns("7", 2)
	if text = r.bash("curl", payloads("/search", 0, 2)); text != "" {
		t.Fatalf("a new run keeps the old count: %q", text)
	}
	if text = r.bash("curl", payloads("/search", 2, 3)); !strings.Contains(text, "waf_differential") {
		t.Fatalf("a new run is not told: %q", text)
	}
}

// The normal request may come from RawHTTP.
func TestHintWAFKnowsWireExchanges(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	id, err := r.tr.RecordWireExchange(WireExchange{TaskID: "7", Method: "GET", URL: "http://app.test/search?q=lamp", Status: 200,
		RequestHead: []byte("GET /search?q=lamp HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\n\r\n")})
	if err != nil {
		t.Fatal(err)
	}
	text := r.bash("curl", func() {
		for n := range 3 {
			r.send("GET", fmt.Sprintf("/search?q=%%27%d", n), "", 403, "Forbidden")
		}
	})
	if !strings.Contains(text, "(exchange "+id+")") {
		t.Fatalf("%q, want the exchange %s", text, id)
	}
}

// A 403 that is a missing right, a dead route or a rate limit is no WAF.
func TestHintWAFSparesOtherRefusals(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	for name, requests := range map[string]func(n int){
		"object ids": func(n int) {
			r.send("GET", fmt.Sprintf("/orders?id=%d", n), "", 403, `{"error":"forbidden"}`)
		},
		"json body": func(n int) {
			r.send("POST", "/orders", fmt.Sprintf(`{"id":%d,"note":"a (small) box; fragile"}`, n), 403, "forbidden")
		},
		"route that never answers": func(n int) {
			r.send("GET", fmt.Sprintf("/admin?q=%%27%d", n), "", 403, "forbidden")
		},
		"one request again": func(int) { r.send("GET", "/orders?id=%27", "", 403, "forbidden") },
		"rate limit":        func(n int) { r.send("GET", fmt.Sprintf("/orders?id=%%27x%d", n), "", 403, "rate limit exceeded") },
		"other status":      func(n int) { r.send("GET", fmt.Sprintf("/orders?id=%%27y%d", n), "", 400, "bad request") },
	} {
		r.intent++
		text := r.bash("curl", func() {
			r.send("GET", "/orders?id=0", "", 200, "order")
			r.send("POST", "/orders", `{"id":0}`, 200, "order")
			for n := range 9 {
				requests(n + 1)
			}
		})
		if strings.Contains(text, "tool hint") {
			t.Errorf("%s: %q", name, text)
		}
	}
	r.intent++
	text := r.bash("curl", func() {
		for n := range 3 {
			r.send("GET", fmt.Sprintf("/shop?page=%d", n), "", 403, "<h1>Blocked</h1> by ModSecurity")
		}
	})
	if !strings.Contains(text, "GET app.test/shop") || strings.Contains(text, "normal request got") {
		t.Errorf("the page of a known WAF adds %q", text)
	}
}

func TestHintRace(t *testing.T) {
	t.Parallel()
	const threads = "python3 - <<'E'\nfrom concurrent.futures import ThreadPoolExecutor\nE"
	r := newHintRunner(t)
	twice := func() {
		r.send("POST", "/profile", "name=a", 200, "ok")
		r.send("POST", "/profile", "name=a", 200, "ok")
	}
	for name, c := range map[string]struct {
		command  string
		requests func()
		want     string
	}{
		"xargs":        {"seq 20 | xargs -P 10 -I{} curl -d name=a http://app.test/profile", twice, "same POST app.test/profile more than once"},
		"xargs one":    {"seq 20 | xargs -P 1 -I{} curl -d name=a http://app.test/profile", twice, ""},
		"background":   {"for i in 1 2; do curl -d name=a http://app.test/profile & done; wait", twice, "more than once"},
		"no wait":      {"curl -d name=a 'http://app.test/profile?a=1&b=2' 2>&1 && curl http://app.test/", twice, ""},
		"listener":     {"python3 -m http.server 8000 & sleep 1; curl -d name=a http://app.test/profile", twice, ""},
		"url and wait": {"curl 'http://app.test/?a=1&b=2' 2>&1 && echo wait", twice, ""},
		"threads":      {threads, twice, "more than once"},
		"gather":       {"python3 -c 'await asyncio.gather(*jobs)'", twice, "more than once"},
		"reads": {threads, func() {
			for range 5 {
				r.send("GET", "/profile", "", 200, "ok")
			}
		}, ""},
		"refused reads": {threads, func() {
			r.send("GET", "/profile", "", 200, "ok")
			for range 5 {
				r.send("GET", "/profile?q=%27", "", 403, "forbidden")
			}
		}, ""},
		"different requests": {threads, func() {
			for n := range 50 {
				r.send("POST", "/login", fmt.Sprintf("p=%d", n), 200, "no")
			}
		}, ""},
		"two methods": {threads, func() {
			r.send("POST", "/profile", "name=a", 200, "ok")
			r.send("PUT", "/profile", "name=a", 200, "ok")
		}, ""},
		"one after the other": {"curl; curl", twice, ""},
		"race route": {"curl", func() {
			for n := range 3 {
				r.send("POST", "/api/coupons/redeem", fmt.Sprintf("code=%d", n), 400, "no")
			}
		}, "3 requests of this intent went to POST app.test/api/coupons/redeem"},
		"race route twice": {"curl", func() {
			for range 2 {
				r.send("POST", "/api/coupons/redeem", "code=1", 200, "ok")
			}
		}, ""},
		"race route read": {"curl", func() {
			for range 5 {
				r.send("GET", "/wallet/balance", "", 200, "ok")
			}
		}, ""},
	} {
		r.intent++
		text := r.bash(c.command, c.requests)
		if c.want == "" && text != "" || !strings.Contains(text, c.want) || c.want != "" && (strings.Count(text, "tool hint") != 1 || !strings.Contains(text, `"count":20`)) {
			t.Errorf("%s: %q, want %q", name, text, c.want)
		}
		if again := r.bash(threads, twice); c.want != "" && again != "" {
			t.Errorf("%s: told twice: %q", name, again)
		}
	}

	r.intent++
	if text := r.bash("cat > race.py <<'E'\nthreading.Thread(target=f)\nE", nil); text != "" {
		t.Errorf("a script that sent nothing: %q", text)
	}
	if text := r.bash("curl; curl", twice); text != "" {
		t.Errorf("a command that does not run the script: %q", text)
	}
	if text := r.bash("python3 race.py", twice); !strings.Contains(text, "RaceHTTP") {
		t.Errorf("the script written before: %q", text)
	}
}

func TestHintRaceRoutes(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]bool{
		"/api/redeem": true, "/cart/applyCoupon": true, "/vouchers/7": true, "/transfer": true, "/account/withdrawals": true,
		"/checkout": true, "/wallet/balance": true, "/claimReward": true, "/polls/3/vote": true, "/post/upvote": true, "/rewards/claims": true,
		"/login": false, "/pivoted": false, "/reclaimed": false, "/loadbalancer": false, "/devotee": false, "/orders": false,
	} {
		if got := hintRaceRouteRe.MatchString(path); got != want {
			t.Errorf("%s: %v", path, got)
		}
	}
}

func TestHintDesync(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	const get = `printf 'GET / HTTP/1.1\r\nHost: app.test\r\n\r\n' | nc app.test 80`
	for name, c := range map[string]struct {
		command string
		want    string
	}{
		"nc":                  {`printf 'POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG' | nc other.test 80`, "ambiguous HTTP framing"},
		"tls":                 {`printf 'Content-Length: 6\r\nTransfer-Encoding : chunked\r\n' | openssl s_client -connect other.test:443`, "ambiguous HTTP framing"},
		"python":              {"python3 -c 's = socket.create_connection(a); s.send(b\"Transfer-Encoding: x\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n\")'", "ambiguous HTTP framing"},
		"two lengths":         {`printf 'POST / HTTP/1.1\r\nContent-Length: 6\r\nContent-Length: 0\r\n\r\nabcdef' | nc other.test 80`, "ambiguous HTTP framing"},
		"obfuscated":          {`printf 'POST / HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding:\tchunked\r\n\r\n' | nc other.test 80`, "ambiguous HTTP framing"},
		"heredoc":             {"nc other.test 80 <<EOF\nPOST / HTTP/1.1\nHost: other.test\nContent-Length: 6\nTransfer-Encoding: chunked\n\n0\nEOF", "ambiguous HTTP framing"},
		"list":                {`python3 -c 's = socket.create_connection(a); s.send("\r\n".join(["POST / HTTP/1.1", "Content-Length: 4", "Transfer-Encoding: chunked", "", "0"]).encode())'`, "ambiguous HTTP framing"},
		"added value":         {`python3 -c 's = socket.create_connection(a); s.send(b"POST / HTTP/1.1\r\nContent-Length: " + n + b"\r\nTransfer-Encoding: chunked\r\n\r\n0")'`, "ambiguous HTTP framing"},
		"curl":                {`curl -H 'Transfer-Encoding: chunked' -H "Content-Length: 4" -d x http://other.test/`, "curl may change them"},
		"curl lengths":        {`curl -H 'Content-Length: 4' -H 'Content-Length: 6' -d x http://other.test/`, "curl may change them"},
		"two curls":           {`curl -H 'Transfer-Encoding: chunked' -d @f http://other.test/; curl -H 'Content-Length: 4' -d x http://other.test/`, ""},
		"curl upload":         {`curl -H 'Transfer-Encoding: chunked' -d @f http://other.test/`, ""},
		"filter":              {`curl -si http://other.test/ | grep -iE 'transfer-encoding:|content-length:'`, ""},
		"raw filter":          {`openssl s_client -connect other.test:443 < req | grep -iE 'transfer-encoding:|content-length:'`, ""},
		"one length":          {`printf 'POST / HTTP/1.1\r\nContent-Length: 6\r\n\r\nabcdef' | nc other.test 80`, ""},
		"two requests":        {`printf 'POST /a HTTP/1.1\r\nContent-Length: 1\r\n\r\naPOST /b HTTP/1.1\r\nContent-Length: 1\r\n\r\nb' | nc other.test 80`, ""},
		"chunked then length": {`printf 'POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /b HTTP/1.1\r\nContent-Length: 1\r\n\r\nb' | nc other.test 80`, ""},
		"answer parser":       {"python3 - <<'EOF'\ns = socket.create_connection(a)\ns.send(b\"POST / HTTP/1.1\\r\\nContent-Length: 1\\r\\n\\r\\na\")\nif b\"transfer-encoding: chunked\" in head.lower():\n    pass\nelif b\"content-length:\" in head.lower():\n    n = int(head.lower().split(b\"content-length:\")[1].split(b\"\\r\\n\")[0])\nm = re.search(rb\"Content-Length: (\\d+)\", head)\nEOF", ""},
		"two lists":           {`python3 -c 's = socket.create_connection(a); s.send("\r\n".join(["POST /a HTTP/1.1", "Content-Length: 1", "", "a"]).encode()); s.send("\r\n".join(["POST /b HTTP/1.1", "Content-Length: 1", "", "b"]).encode())'`, ""},
		"two header blocks":   {"nc other.test 80 <<EOF\nContent-Length: 1\n\na\nContent-Length: 1\n\nb\nEOF", ""},
		"escaped blocks":      {`printf 'Content-Length: 1\r\n\r\naContent-Length: 1\n\nbContent-Length: 1\r\n\r\nc' | nc other.test 80`, ""},
		"answer patterns":     {`python3 -c 's = socket.create_connection(a); m = re.search(rb"Content-Length: (\d+)", h) or re.search(rb"content-length: (\d+)", h)'`, ""},
		"saved request":       {`printf 'POST / HTTP/1.1\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n' > req.txt`, ""},
		"notes":               {`echo 'Transfer-Encoding: chunked with Content-Length: 4' >> notes.md`, ""},
		"port scan":           {`nc -zv app.test 80`, ""},
		"no proxy":            {get, ""},
	} {
		r.intent++
		text := r.bash(c.command, nil)
		if c.want == "" && text != "" || !strings.Contains(text, c.want) || c.want != "" && !strings.Contains(text, `{"desync_probe":{"carrier":`) {
			t.Errorf("%s: %q, want %q", name, text, c.want)
		}
		if again := r.bash(c.command, nil); again != "" {
			t.Errorf("%s: told twice: %q", name, again)
		}
	}
	r.bash("curl", func() { r.send("GET", "/", "", 200, "home", "Via", "1.1 varnish", "Server", "nginx") })
	if len(r.tr.ProxyStacksForTask(7)) == 0 {
		t.Fatal("no proxy stack is known")
	}
	r.intent++
	// A proxy in front of the host is no reason: only conflicting framing is.
	for _, command := range []string{get, strings.Replace(get, "GET / HTTP/1.1", `POST / HTTP/1.1\r\nContent-Length: 0`, 1), "nc -zv app.test 80", "curl http://app.test/"} {
		if text := r.bash(command, nil); text != "" {
			t.Errorf("%s to a proxied host adds %q", command, text)
		}
	}
}

// The examples of the hints are valid JSON, and the tools take their fields.
func TestHintTextsAreShortAndValid(t *testing.T) {
	t.Parallel()
	for _, text := range []string{raceHintAdvice, desyncHintAdvice} {
		_, example, _ := strings.Cut(text, "Minimal call: ")
		if err := json.NewDecoder(strings.NewReader(example)).Decode(&map[string]any{}); err != nil {
			t.Errorf("%v: %s", err, example)
		}
	}
	for _, text := range []string{raceHintAdvice, desyncHintAdvice, wafHintAdvice} {
		if len(text) > 900 {
			t.Errorf("%d bytes: %s", len(text), text)
		}
	}
}

func TestHintsWithoutAnIntent(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	r.intent = 0
	text := r.bash("nc -H 'Transfer-Encoding: x' 'Content-Length: 1' && xargs -P 5", func() {
		for range 5 {
			r.send("POST", "/redeem", "", 200, "ok")
		}
	})
	if text != "" || len(r.tr.hints.runs) != 0 {
		t.Fatalf("a call without an intent adds %q, %d runs", text, len(r.tr.hints.runs))
	}
	r.tr.ObserveBashCommand(nil, "nc")
	(*Traffic)(nil).ObserveBashCommand(nil, "nc")
}

// A hint that no result carried is given by the next command.
func TestHintOfAnEndedCallIsNotLost(t *testing.T) {
	t.Parallel()
	r := newHintRunner(t)
	h := r.tr.hints
	state := h.runLocked("7", 1)
	h.tellLocked(r.tr.BashLoopGuard(), state, "7", "ended", "race", "text")
	if len(state.told) != 0 {
		t.Fatalf("told: %v", state.told)
	}
}

func TestHintMemoryIsBounded(t *testing.T) {
	t.Parallel()
	m := map[int]int{}
	for n := range 50 {
		makeRoom(m, n, 10)
		m[n] = n
		makeRoom(m, n, 10)
	}
	if len(m) != 10 || m[49] != 49 {
		t.Fatalf("%v", m)
	}
}

func TestSignalNextSteps(t *testing.T) {
	t.Parallel()
	steps := signalNextSteps([]PassiveSignal{{Kind: "PROXY_STACK"}, {Kind: "cors"}, {Kind: "PROXY_STACK"}, {Kind: "DIRTY_STATE_MUTATION"}})
	if len(steps) != 2 || !strings.Contains(steps[0], "RaceHTTP") || !strings.Contains(steps[1], "desync_probe") {
		t.Fatalf("%q", steps)
	}
	for _, kind := range []string{"js_chunk_manifest", "browser_only_routes", "postmessage_no_origin_check", "postmessage_wildcard_target"} {
		if steps := signalNextSteps([]PassiveSignal{{Kind: kind}, {Kind: kind}}); len(steps) != 1 || !strings.HasPrefix(steps[0], kind+": ") {
			t.Errorf("%s: %q", kind, steps)
		}
	}
	r := newHintRunner(t)
	for name, header := range map[string][]string{"with": {"Server", "nginx", "Via", "1.1 varnish"}, "without": nil} {
		r.bash("curl", func() { r.send("GET", "/?q=reflected-value", "", 200, "reflected-value", header...) })
		tool := r.tr.signalsTool(nil)
		res, err := tool.Call(t.Context(), []byte(`{"host":"app.test"}`), nil)
		if err != nil || strings.Contains(res.Flatten(), `"next_steps":["PROXY_STACK`) != (len(r.tr.ProxyStacksForTask(7)) > 0) || !strings.Contains(res.Flatten(), `"signals":[{`) {
			t.Errorf("%s: %v %s", name, err, res.Flatten())
		}
	}
}
