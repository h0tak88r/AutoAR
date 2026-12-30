package traffic

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

func bashSample(taskID, callToken, id string, status int, body string, duration int64) BashLoopSample {
	return BashLoopSample{
		TaskID: taskID, CallToken: callToken, ExchangeID: id, Method: "GET", Host: "target.test", Template: "/api/loop",
		Status: status, ContentType: "application/json", Header: http.Header{"Content-Type": {"application/json"}},
		Body: []byte(body), DurationMS: duration,
	}
}

func TestBashPreemptRepeatConfiguration(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "")
	if got := BashPreemptRepeat(); got != 80 {
		t.Fatalf("default repeat = %d, want 80", got)
	}
	t.Setenv(BashPreemptRepeatEnv, "7")
	if got := BashPreemptRepeat(); got != 7 {
		t.Fatalf("configured repeat = %d, want 7", got)
	}
	for _, off := range []string{"0", "off", "OFF", " Off "} {
		t.Setenv(BashPreemptRepeatEnv, off)
		if got := BashPreemptRepeat(); got != 0 {
			t.Fatalf("disable repeat %q = %d, want 0", off, got)
		}
		g := NewBashLoopGuard()
		if call := g.BeginBashCall("42", nil); call != nil {
			t.Fatalf("disabled guard (%q) registered a call", off)
		}
	}
	for _, bad := range []string{"-3", "nope", "10000000"} {
		t.Setenv(BashPreemptRepeatEnv, bad)
		if got := BashPreemptRepeat(); got != 80 {
			t.Fatalf("invalid repeat %q = %d, want 80", bad, got)
		}
	}
}

func TestBashLoopGuardPreemptsAfterRepeatAndAnswers429(t *testing.T) {
	g := newBashLoopGuard(80)
	var cancels atomic.Int64
	call := g.BeginBashCall("42", func() { cancels.Add(1) })
	defer call.Finish()
	tok := call.Token()
	if !validBashCallToken(tok) {
		t.Fatalf("call token %q is not valid hex", tok)
	}
	for i := 1; i <= 79; i++ {
		g.ObserveResponse(bashSample("42", tok, "id-"+itoa(i), 200, `{"ok":true}`, 50))
	}
	if cancels.Load() != 0 {
		t.Fatalf("cancel fired before 80th response")
	}
	u := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	if resp := g.PreemptResponse("42", tok, "GET", u); resp != nil {
		t.Fatalf("preempt response before threshold: %+v", resp)
	}
	g.ObserveResponse(bashSample("42", tok, "id-80", 200, `{"ok":true}`, 50))
	if cancels.Load() != 1 {
		t.Fatalf("cancel calls = %d, want 1", cancels.Load())
	}
	resp := g.PreemptResponse("42", tok, "GET", u)
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("synthetic preempt response = %+v", resp)
	}
	wantBody := "[ARTEX-PROXY: loop preempted after 80 identical responses]"
	if string(resp.Body) != wantBody {
		t.Fatalf("synthetic body = %q, want %q", resp.Body, wantBody)
	}
	if resp.Header.Get("Content-Type") == "" {
		t.Fatalf("synthetic response has no content type")
	}
	if got := g.PreemptResponse("42", "", "GET", u); got != nil {
		t.Fatalf("empty call token was preempted: %+v", got)
	}
	if got := g.PreemptResponse("42", tok, "POST", u); got != nil {
		t.Fatalf("different method was preempted: %+v", got)
	}
	if got := g.PreemptResponse("42", tok, "GET", &url.URL{Scheme: "http", Host: "target.test", Path: "/other"}); got != nil {
		t.Fatalf("different endpoint was preempted: %+v", got)
	}
	if got := g.PreemptResponse("99", tok, "GET", u); got != nil {
		t.Fatalf("other task was preempted: %+v", got)
	}
	// Once primary is set, additional endpoints must not expand call.preempted.
	for i := 0; i < 85; i++ {
		s := bashSample("42", tok, "other-"+itoa(i), 200, `{"ok":true}`, 50)
		s.Template = "/api/other"
		g.ObserveResponse(s)
	}
	if got := len(call.preempted); got != 1 {
		t.Fatalf("preempted map grew after primary was set: len=%d, want 1", got)
	}
	digest := call.Finish()
	for _, want := range []string{"GET", "target.test/api/loop", "status 200", "skeleton", "last exchange_id id-80", "change angle"} {
		if !strings.Contains(digest, want) {
			t.Errorf("digest missing %q: %s", want, digest)
		}
	}
	if again := call.Finish(); again != "" {
		t.Fatalf("second Finish returned %q", again)
	}
}

func TestBashLoopGuardIsolatesConcurrentCallsAndUnattributedTraffic(t *testing.T) {
	g := newBashLoopGuard(3)
	var cancelA, cancelB atomic.Int64
	callA := g.BeginBashCall("42", func() { cancelA.Add(1) })
	defer callA.Finish()
	callB := g.BeginBashCall("42", func() { cancelB.Add(1) })
	defer callB.Finish()
	if callA.Token() == callB.Token() {
		t.Fatal("distinct calls shared a call token")
	}

	// Unattributed samples (empty callToken) must be ignored.
	for i := 0; i < 5; i++ {
		g.ObserveResponse(bashSample("42", "", "unattr-"+itoa(i), 200, `{"ok":true}`, 20))
	}
	if cancelA.Load() != 0 || cancelB.Load() != 0 {
		t.Fatalf("unattributed traffic canceled active calls: A=%d B=%d", cancelA.Load(), cancelB.Load())
	}

	// Stagnant responses on call B only preempt call B.
	for i := 0; i < 3; i++ {
		g.ObserveResponse(bashSample("42", callB.Token(), "b-"+itoa(i), 200, `{"ok":true}`, 20))
	}
	if cancelB.Load() != 1 || cancelA.Load() != 0 {
		t.Fatalf("cancels A=%d B=%d, want A=0 B=1", cancelA.Load(), cancelB.Load())
	}
	u := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	if resp := g.PreemptResponse("42", callB.Token(), "GET", u); resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("call B was not 429'd: %+v", resp)
	}
	if resp := g.PreemptResponse("42", callA.Token(), "GET", u); resp != nil {
		t.Fatalf("call A was poisoned by call B: %+v", resp)
	}
	if resp := g.PreemptResponse("42", "", "GET", u); resp != nil {
		t.Fatalf("unattributed traffic was poisoned by call B: %+v", resp)
	}
}

func TestBashLoopGuardResetsOnValueSignatureStatusRedirectAndLatency(t *testing.T) {
	t.Run("value delta 200", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		g.ObserveResponse(bashSample("7", tok, "a", 200, `{"count":1}`, 20))
		g.ObserveResponse(bashSample("7", tok, "b", 200, `{"count":1}`, 20))
		g.ObserveResponse(bashSample("7", tok, "c", 200, `{"count":2}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("value change did not reset the streak")
		}
		g.ObserveResponse(bashSample("7", tok, "d", 200, `{"count":2}`, 20))
		g.ObserveResponse(bashSample("7", tok, "e", 200, `{"count":2}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired before a new streak of 3")
		}
		g.ObserveResponse(bashSample("7", tok, "f", 200, `{"count":2}`, 20))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1 after a fresh streak of 3", cancels.Load())
		}
	})
	t.Run("201 created changing JSON resets", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		g.ObserveResponse(bashSample("7", tok, "a", 201, `{"id":1}`, 20))
		g.ObserveResponse(bashSample("7", tok, "b", 201, `{"id":2}`, 20))
		g.ObserveResponse(bashSample("7", tok, "c", 201, `{"id":3}`, 20))
		g.ObserveResponse(bashSample("7", tok, "d", 201, `{"id":4}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("changing 201 Created JSON responses preempted the call")
		}
	})
	t.Run("4xx changing error body resets", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		g.ObserveResponse(bashSample("7", tok, "a", 400, `{"error":"invalid field a"}`, 20))
		g.ObserveResponse(bashSample("7", tok, "b", 400, `{"error":"invalid field b"}`, 20))
		g.ObserveResponse(bashSample("7", tok, "c", 400, `{"error":"invalid field c"}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("changing 400 error bodies preempted the call")
		}
	})
	t.Run("404 to 403 exact status change resets", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		g.ObserveResponse(bashSample("7", tok, "a", 404, `{"err":"denied"}`, 20))
		g.ObserveResponse(bashSample("7", tok, "b", 404, `{"err":"denied"}`, 20))
		g.ObserveResponse(bashSample("7", tok, "c", 403, `{"err":"denied"}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("404 -> 403 status change did not reset the streak")
		}
		g.ObserveResponse(bashSample("7", tok, "d", 403, `{"err":"denied"}`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired after only two 403 responses")
		}
		g.ObserveResponse(bashSample("7", tok, "e", 403, `{"err":"denied"}`, 20))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1 after three identical 403s", cancels.Load())
		}
	})
	t.Run("302 changing Location resets", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		mk302 := func(id, loc string) BashLoopSample {
			s := bashSample("7", tok, id, 302, "", 20)
			s.ContentType = "text/plain"
			s.Header = http.Header{"Location": {loc}}
			return s
		}
		g.ObserveResponse(mk302("a", "https://target.test/step/1"))
		g.ObserveResponse(mk302("b", "https://target.test/step/1"))
		g.ObserveResponse(mk302("c", "https://target.test/step/2"))
		if cancels.Load() != 0 {
			t.Fatalf("changing 302 Location did not reset the streak")
		}
		g.ObserveResponse(mk302("d", "https://target.test/step/2"))
		g.ObserveResponse(mk302("e", "https://target.test/step/2"))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired before three identical 302s after reset")
		}
		g.ObserveResponse(mk302("f", "https://target.test/step/2"))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1", cancels.Load())
		}
	})
	t.Run("signature change", func(t *testing.T) {
		g := newBashLoopGuard(3)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		g.ObserveResponse(bashSample("7", tok, "a", 404, `s1`, 20))
		g.ObserveResponse(bashSample("7", tok, "b", 404, `s1`, 20))
		g.ObserveResponse(bashSample("7", tok, "c", 404, `different page`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("signature change did not reset the streak")
		}
		g.ObserveResponse(bashSample("7", tok, "d", 404, `different page`, 20))
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired before the new signature repeated 3 times")
		}
		g.ObserveResponse(bashSample("7", tok, "e", 404, `different page`, 20))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1", cancels.Load())
		}
	})
	t.Run("latency jump", func(t *testing.T) {
		g := newBashLoopGuard(80)
		var cancels atomic.Int64
		call := g.BeginBashCall("7", func() { cancels.Add(1) })
		defer call.Finish()
		tok := call.Token()
		for i := 0; i < 8; i++ {
			g.ObserveResponse(bashSample("7", tok, "warm-"+itoa(i), 200, `{"ok":true}`, 50))
		}
		g.ObserveResponse(bashSample("7", tok, "slow", 200, `{"ok":true}`, 400))
		if cancels.Load() != 0 {
			t.Fatalf("latency jump did not reset before threshold")
		}
		for i := 1; i <= 79; i++ {
			g.ObserveResponse(bashSample("7", tok, "steady-"+itoa(i), 200, `{"ok":true}`, 50))
		}
		if cancels.Load() != 0 {
			t.Fatalf("cancel fired after a latency reset and only 79 identical responses")
		}
		g.ObserveResponse(bashSample("7", tok, "steady-80", 200, `{"ok":true}`, 50))
		if cancels.Load() != 1 {
			t.Fatalf("cancel calls = %d, want 1", cancels.Load())
		}
	})
}

func TestBashLoopGuardBoundsEndpointsAndBodies(t *testing.T) {
	g := newBashLoopGuard(100)
	call := g.BeginBashCall("9", nil)
	defer call.Finish()
	tok := call.Token()
	big := strings.Repeat("x", bashPreemptMaxBodyBytes*2)
	for i := 0; i < bashPreemptMaxEndpoints+20; i++ {
		s := bashSample("9", tok, "id-"+itoa(i), 200, big, 10)
		s.Template = "/api/loop/" + itoa(i)
		g.ObserveResponse(s)
	}
	if got := len(call.endpoints); got != bashPreemptMaxEndpoints {
		t.Fatalf("tracked endpoints = %d, want cap %d", got, bashPreemptMaxEndpoints)
	}
	for key, st := range call.endpoints {
		if len(st.body) > bashPreemptMaxBodyBytes {
			t.Fatalf("endpoint %+v stored %d body bytes, cap %d", key, len(st.body), bashPreemptMaxBodyBytes)
		}
		if !st.bodyTruncated {
			t.Fatalf("endpoint %+v did not mark oversized body truncated", key)
		}
	}
}

func TestBashLoopGuardTruncatedBodyBreaksStreak(t *testing.T) {
	g := newBashLoopGuard(3)
	var cancels atomic.Int64
	call := g.BeginBashCall("7", func() { cancels.Add(1) })
	defer call.Finish()
	tok := call.Token()
	for i := 0; i < 5; i++ {
		s := bashSample("7", tok, "id-"+itoa(i), 200, `{"ok":true}`, 20)
		s.BodyTruncated = true
		g.ObserveResponse(s)
	}
	if cancels.Load() != 0 {
		t.Fatalf("truncated identical bodies preempted the call")
	}
	// Oversized body truncated internally (s.BodyTruncated == false) must also break streak.
	big := `{"pad":"` + strings.Repeat("z", bashPreemptMaxBodyBytes+128) + `"}`
	for i := 0; i < 5; i++ {
		s := bashSample("7", tok, "big-"+itoa(i), 200, big, 20)
		s.Template = "/api/big"
		g.ObserveResponse(s)
	}
	if cancels.Load() != 0 {
		t.Fatalf("internally truncated bodies preempted the call")
	}
}

func TestBashLoopGuardCaptureEnabledAndRace(t *testing.T) {
	g := newBashLoopGuard(2)
	g.SetCaptureEnabled(false)
	if call := g.BeginBashCall("1", nil); call != nil {
		t.Fatalf("disabled guard registered a call")
	}
	g.SetCaptureEnabled(true)
	var cancels atomic.Int64
	call := g.BeginBashCall("1", func() { cancels.Add(1) })
	defer call.Finish()
	tok := call.Token()
	g.ObserveResponse(bashSample("1", tok, "a", 200, `{"ok":true}`, 20))
	g.ObserveResponse(bashSample("1", tok, "b", 200, `{"ok":true}`, 20))
	if cancels.Load() != 1 {
		t.Fatalf("enabled guard did not preempt: cancels=%d", cancels.Load())
	}
	u := &url.URL{Scheme: "http", Host: "target.test", Path: "/api/loop"}
	if resp := g.PreemptResponse("1", tok, "GET", u); resp == nil {
		t.Fatalf("enabled guard did not answer synthetic 429")
	}
	g.SetCaptureEnabled(false)
	if resp := g.PreemptResponse("1", tok, "GET", u); resp != nil {
		t.Fatalf("disabled guard still short-circuited: %+v", resp)
	}
	g.SetCaptureEnabled(true)
	if resp := g.PreemptResponse("1", tok, "GET", u); resp != nil {
		t.Fatalf("re-enabled guard revived a pre-switch refusal: %+v", resp)
	}

	// Concurrent toggle + active calls under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				c := g.BeginBashCall("task-"+itoa(n), func() {})
				if c != nil {
					g.ObserveResponse(bashSample("task-"+itoa(n), c.Token(), "e", 200, `{"ok":true}`, 10))
					_ = g.PreemptResponse("task-"+itoa(n), c.Token(), "GET", u)
					_ = c.Finish()
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 60; j++ {
			g.SetCaptureEnabled(j%2 == 0)
		}
		g.SetCaptureEnabled(true)
	}()
	wg.Wait()
}

func TestBashLoopGuardComparesComplete20KiBResponses(t *testing.T) {
	g := newBashLoopGuard(3)
	var cancels atomic.Int64
	call := g.BeginBashCall("7", func() { cancels.Add(1) })
	defer call.Finish()
	body := `{"pad":"` + strings.Repeat("a", 20<<10) + `"}`
	for i := 0; i < 3; i++ {
		g.ObserveResponse(bashSample("7", call.Token(), "id-"+itoa(i), 200, body, 20))
	}
	if cancels.Load() != 1 {
		t.Fatalf("complete 20 KiB responses did not preempt: cancels=%d", cancels.Load())
	}
}

func TestBashLoopGuardRewrittenExchangeResetsStreak(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "3")
	tr, _ := openTraffic(t)
	var cancels atomic.Int64
	call := tr.BashLoopGuard().BeginBashCall("42", func() { cancels.Add(1) })
	defer call.Finish()
	tok := call.Token()
	u, err := url.Parse("http://target.test/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	rq := requestView{method: "GET", url: u, proto: "HTTP/1.1", header: http.Header{"Cookie": {"sid=x"}}}
	rs := responseView{status: 200, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"ok":true}`)}
	rewritten := []rewrite.TraceLine{{Field: "body", Action: "replace", Outcome: rewrite.OutcomeApplied}}

	// Build a partial streak of 2, then send a rewritten exchange: it must reset.
	tr.recordViewsWithCall(rq, rs, nil, "42", tok, 20)
	tr.recordViewsWithCall(rq, rs, nil, "42", tok, 20)
	tr.recordViewsWithCall(rq, rs, rewritten, "42", tok, 20)
	tr.recordViewsWithCall(rq, rs, nil, "42", tok, 20)
	tr.recordViewsWithCall(rq, rs, nil, "42", tok, 20)
	if cancels.Load() != 0 {
		t.Fatalf("rewritten exchange did not reset the active streak")
	}
	tr.recordViewsWithCall(rq, rs, nil, "42", tok, 20)
	if cancels.Load() != 1 {
		t.Fatalf("three consecutive unrewritten exchanges did not preempt: cancels=%d", cancels.Load())
	}
}

func TestBashCallProxyURLAndCaptureDirectLegAttribution(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.addr = "127.0.0.1:8788"
	const tok = "0123456789abcdef0123456789abcdef"

	// Plain recording proxy URL -> 3-part pace credential.
	u1 := tr.BashCallProxyURL("http://127.0.0.1:8788", "42", tok)
	parsed1, err := url.Parse(u1)
	if err != nil {
		t.Fatal(err)
	}
	if parsed1.User == nil || parsed1.User.Username() != egress.PaceUser {
		t.Fatalf("BashCallProxyURL user = %v, want %s", parsed1.User, egress.PaceUser)
	}
	pass1, _ := parsed1.User.Password()
	auth1 := "Basic " + base64.StdEncoding.EncodeToString([]byte(egress.PaceUser+":"+pass1))
	gotTask, gotTok := tr.verifyTaskAttribution(auth1)
	if gotTask != "42" || gotTok != tok {
		t.Fatalf("verifyTaskAttribution(3-part) = (%q, %q), want (42, %q)", gotTask, gotTok, tok)
	}

	// Existing TaskProxyURL (2-part) on the same recording proxy is upgraded.
	baseTaskURL := tr.TaskProxyURL("http://127.0.0.1:8788", "42", true)
	if u2 := tr.BashCallProxyURL(baseTaskURL, "42", tok); u2 != u1 {
		t.Fatalf("upgraded URL = %q, want %q", u2, u1)
	}

	// 2-part TaskProxyURL verifies with empty callToken.
	parsedTask, _ := url.Parse(baseTaskURL)
	taskPass, _ := parsedTask.User.Password()
	auth2 := "Basic " + base64.StdEncoding.EncodeToString([]byte(egress.PaceUser+":"+taskPass))
	gotTask2, gotTok2 := tr.verifyTaskAttribution(auth2)
	if gotTask2 != "42" || gotTok2 != "" {
		t.Fatalf("verifyTaskAttribution(2-part) = (%q, %q), want (42, \"\")", gotTask2, gotTok2)
	}

	// Unrelated external proxy or unrelated credentials must stay untouched.
	for _, untouched := range []string{
		"http://10.0.0.5:3128",
		"http://alice:secret@127.0.0.1:8788",
		"socks5://127.0.0.1:1080",
	} {
		if got := tr.BashCallProxyURL(untouched, "42", tok); got != untouched {
			t.Fatalf("BashCallProxyURL(%q) = %q, want unchanged", untouched, got)
		}
	}

	// Sandbox captureDirectLeg parses optional 4th callToken field.
	mkCaptureAuth := func(pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser+":"+pass))
	}
	leg, tid, ctok, _ := tr.captureDirectLeg(mkCaptureAuth("3129:"+tr.CaptureToken()+":42:"+tok), "127.0.0.1:50000")
	if leg == nil || tid != "42" || ctok != tok {
		t.Fatalf("captureDirectLeg(4-part) = (%v, %q, %q)", leg, tid, ctok)
	}
	leg, tid, ctok, _ = tr.captureDirectLeg(mkCaptureAuth("3129:"+tr.CaptureToken()+":42:NOTHEX"), "127.0.0.1:50000")
	if leg == nil || tid != "42" || ctok != "" {
		t.Fatalf("captureDirectLeg(invalid callToken) = (%v, %q, %q), want empty callToken", leg, tid, ctok)
	}
	leg, tid, ctok, _ = tr.captureDirectLeg(mkCaptureAuth("3129:"+tr.CaptureToken()+":42"), "127.0.0.1:50000")
	if leg == nil || tid != "42" || ctok != "" {
		t.Fatalf("captureDirectLeg(3-part) = (%v, %q, %q)", leg, tid, ctok)
	}
}

func TestBoundedOneLineUTF8Safe(t *testing.T) {
	s := "日本語テスト文字列"
	got := boundedOneLine(s, 4)
	if !utf8.ValidString(got) {
		t.Fatalf("boundedOneLine produced invalid UTF-8: %q", got)
	}
	if len([]rune(got)) != 4 {
		t.Fatalf("rune len = %d, want 4 (%q)", len([]rune(got)), got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestBashLoopGuardProxyShortCircuitIsolatesWorkers(t *testing.T) {
	t.Setenv(BashPreemptRepeatEnv, "3")
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer origin.Close()
	tr, _, proxyURL := startProxy(t)

	var cancelA, cancelB atomic.Int64
	callA := tr.BashLoopGuard().BeginBashCall("42", func() { cancelA.Add(1) })
	defer callA.Finish()
	callB := tr.BashLoopGuard().BeginBashCall("42", func() { cancelB.Add(1) })
	defer callB.Finish()

	clientA := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "42", callA.Token()))
	clientB := proxyClient(t, tr, tr.BashCallProxyURL(proxyURL, "42", callB.Token()))
	clientWebFetch := proxyClient(t, tr, tr.TaskProxyURL(proxyURL, "42", false))

	// Worker B hits the threshold (3 stagnant responses).
	for i := 0; i < 3; i++ {
		resp, err := clientB.Get(origin.URL + "/api/loop")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("worker B request %d status = %d", i, resp.StatusCode)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("origin hits = %d, want 3", hits.Load())
	}

	// Worker B's 4th request is short-circuited with synthetic 429.
	resp, err := clientB.Get(origin.URL + "/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("worker B excess status = %d, want 429; body=%q", resp.StatusCode, body)
	}
	if string(body) != "[ARTEX-PROXY: loop preempted after 3 identical responses]" {
		t.Fatalf("worker B excess body = %q", body)
	}
	if hits.Load() != 3 {
		t.Fatalf("worker B excess request reached origin: hits = %d", hits.Load())
	}
	if cancelB.Load() != 1 || cancelA.Load() != 0 {
		t.Fatalf("cancels A=%d B=%d, want A=0 B=1", cancelA.Load(), cancelB.Load())
	}

	// Worker A under the SAME taskID still reaches upstream untouched.
	respA, err := clientA.Get(origin.URL + "/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respA.Body)
	respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("worker A status = %d, want 200", respA.StatusCode)
	}

	// Unattributed task traffic (WebFetch, callToken == "") also reaches upstream untouched.
	respWF, err := clientWebFetch.Get(origin.URL + "/api/loop")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respWF.Body)
	respWF.Body.Close()
	if respWF.StatusCode != http.StatusOK {
		t.Fatalf("WebFetch status = %d, want 200", respWF.StatusCode)
	}
	if hits.Load() != 5 {
		t.Fatalf("origin hits = %d, want 5", hits.Load())
	}
}
