package traffic

import (
	"strings"
	"testing"
)

func stagnationSample(status int, skeleton, body, exchange string) StagnationSample {
	return StagnationSample{
		TaskID: "7", Host: "app.example.test", Method: "GET", Template: "/api/items",
		ExchangeID: exchange, StatusCode: status, Skeleton: skeleton, HeaderFP: "fp1",
		ContentType: "application/json", Body: []byte(body),
	}
}

func TestStagnationDefaultRepeatIs25(t *testing.T) {
	t.Setenv(StagnationRepeatEnv, "")
	if got := StagnationRepeat(); got != 25 {
		t.Fatalf("StagnationRepeat() = %d, want 25", got)
	}
	if got := StagnationThreshold(25, 1); got != 25 {
		t.Fatalf("tier 1 = %d", got)
	}
	if got := StagnationThreshold(25, 2); got != 75 {
		t.Fatalf("tier 2 = %d", got)
	}
	if got := StagnationThreshold(25, 3); got != 150 {
		t.Fatalf("tier 3 = %d", got)
	}
	t.Setenv(StagnationRepeatEnv, "9")
	if got := StagnationRepeat(); got != 9 {
		t.Fatalf("override = %d, want 9", got)
	}
	t.Setenv(StagnationRepeatEnv, "bad")
	if got := StagnationRepeat(); got != 25 {
		t.Fatalf("invalid override = %d, want 25", got)
	}
}

func TestStagnationTiers25_75_150(t *testing.T) {
	tr := NewStagnationTracker(25)
	var warns []int
	for i := 1; i <= 150; i++ {
		ev := tr.Observe(stagnationSample(200, "sk1", `{"count":1}`, "100-0001"))
		if ev.Warn {
			warns = append(warns, i)
			if ev.Tier != i {
				t.Fatalf("warning at %d has tier %d", i, ev.Tier)
			}
		}
		if i != 25 && i != 75 && i != 150 && ev.Warn {
			t.Fatalf("unexpected warning at %d", i)
		}
	}
	if len(warns) != 3 || warns[0] != 25 || warns[1] != 75 || warns[2] != 150 {
		t.Fatalf("warning positions = %v, want [25 75 150]", warns)
	}
}

func TestStagnationResetsOnNewSignature(t *testing.T) {
	tr := NewStagnationTracker(25)
	for i := 0; i < 24; i++ {
		if ev := tr.Observe(stagnationSample(404, "sk1", "", "100-0001")); ev.Warn {
			t.Fatalf("warning before tier at %d", i)
		}
	}
	ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0002"))
	if !ev.Novelty || ev.Consecutive != 1 || ev.Warn {
		t.Fatalf("new signature did not reset: %+v", ev)
	}
	for i := 0; i < 23; i++ {
		if ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0003")); ev.Warn {
			t.Fatalf("warning after reset too early at %d", i)
		}
	}
	if ev := tr.Observe(stagnationSample(404, "sk2", "", "100-0004")); !ev.Warn || ev.Tier != 25 {
		t.Fatalf("first tier after reset = %+v", ev)
	}
}

func TestStagnationDoesNotBlockChanging200Scalars(t *testing.T) {
	tr := NewStagnationTracker(25)
	for i := 0; i < 40; i++ {
		body := `{"count":` + string(rune('1'+(i%9))) + `,"token":"SECRET` + string(rune('A'+(i%20))) + `"}`
		ev := tr.Observe(stagnationSample(200, "sk1", body, "100-0001"))
		if i == 0 {
			if !ev.Novelty {
				t.Fatalf("first sample should be novel: %+v", ev)
			}
			continue
		}
		if ev.Warn {
			t.Fatalf("changing 200 scalars warned at %d: %+v", i, ev)
		}
		if !ev.OracleChanged || len(ev.Delta.ChangedFields) == 0 {
			t.Fatalf("changing 200 scalars did not produce a delta at %d: %+v", i, ev)
		}
		for _, field := range ev.Delta.ChangedFields {
			if strings.Contains(field, "SECRET") {
				t.Fatalf("delta leaked a value: %q", field)
			}
		}
		if ev.Consecutive != 0 {
			t.Fatalf("streak not reset on oracle change at %d: %d", i, ev.Consecutive)
		}
	}
}

func TestCompactOKValuesFieldsAndNoValues(t *testing.T) {
	delta := CompactOKValues(
		[]byte(`{"id":1,"user":{"name":"alice","token":"SECRET-ONE"},"items":[1,2]}`),
		[]byte(`{"id":2,"user":{"name":"alice2","token":"SECRET-TWO"},"items":[1,2,3]}`),
		"application/json",
	)
	if len(delta.ChangedFields) == 0 || delta.Truncated {
		t.Fatalf("delta = %+v", delta)
	}
	got := strings.Join(delta.ChangedFields, "|")
	for _, want := range []string{"$.id", "$.user.name", "$.user.token", "$.items:length"} {
		if !strings.Contains(got, want) {
			t.Errorf("delta %q missing %q", got, want)
		}
	}
	for _, secret := range []string{"SECRET-ONE", "SECRET-TWO", "alice", "alice2"} {
		if strings.Contains(got, secret) {
			t.Fatalf("delta leaked %q: %q", secret, got)
		}
	}
	same := CompactOKValues([]byte(`{"a":1}`), []byte(`{"a":1}`), "application/json")
	if len(same.ChangedFields) != 0 {
		t.Fatalf("equal JSON changed: %+v", same)
	}

	htmlDelta := CompactOKValues(
		[]byte(`<html><body><h1>Alpha SECRETVALUE</h1><p data-x="1">hello</p></body></html>`),
		[]byte(`<html><body><h1>Alpha SECRETVALUE2</h1><p data-x="2">hello</p></body></html>`),
		"text/html",
	)
	if len(htmlDelta.ChangedFields) == 0 || htmlDelta.Truncated {
		t.Fatalf("html delta = %+v", htmlDelta)
	}
	hgot := strings.Join(htmlDelta.ChangedFields, "|")
	if strings.Contains(hgot, "SECRETVALUE") {
		t.Fatalf("html delta leaked value: %q", hgot)
	}
	if !strings.Contains(hgot, "text()") && !strings.Contains(hgot, "/@data-x") {
		t.Fatalf("html delta has no paths: %q", hgot)
	}
}

func TestCompactOKValuesDetectsChangesBeyondReportingLimits(t *testing.T) {
	makeArray := func(last int) []byte {
		parts := make([]string, 65)
		for i := range parts {
			parts[i] = "1"
		}
		parts[64] = string(rune('0' + last))
		return []byte("[" + strings.Join(parts, ",") + "]")
	}
	delta := CompactOKValues(makeArray(1), makeArray(2), "application/json")
	if len(delta.ChangedFields) == 0 || !delta.Truncated {
		t.Fatalf("array tail change missed: %+v", delta)
	}
	same := CompactOKValues(makeArray(1), makeArray(1), "application/json")
	if len(same.ChangedFields) != 0 {
		t.Fatalf("equal large array changed: %+v", same)
	}
	deepA := strings.Repeat(`{"a":`, 10) + `1` + strings.Repeat(`}`, 10)
	deepB := strings.Repeat(`{"a":`, 10) + `2` + strings.Repeat(`}`, 10)
	deep := CompactOKValues([]byte(deepA), []byte(deepB), "application/json")
	if len(deep.ChangedFields) == 0 {
		t.Fatalf("deep value change missed: %+v", deep)
	}
}

func TestCompactOKValuesKeepsRepeatedHTMLInputsDistinct(t *testing.T) {
	delta := CompactOKValues(
		[]byte(`<html><body><input value="1"><input value="fixed"></body></html>`),
		[]byte(`<html><body><input value="2"><input value="fixed"></body></html>`),
		"text/html",
	)
	if len(delta.ChangedFields) == 0 {
		t.Fatalf("repeated input change missed: %+v", delta)
	}
	for _, field := range delta.ChangedFields {
		if strings.Contains(field, `value="2"`) || strings.Contains(field, ">2<") {
			t.Fatalf("delta leaked a value: %q", field)
		}
	}
}

func TestStagnationDoesNotTreatTruncatedEqualPrefixAsStagnant(t *testing.T) {
	tr := NewStagnationTracker(25)
	body := strings.Repeat("a", 128)
	for i := 0; i < 40; i++ {
		s := stagnationSample(200, "sk1", body, "100-0001")
		s.BodyTruncated = true
		ev := tr.Observe(s)
		if i > 0 && ev.Warn {
			t.Fatalf("truncated prefix counted as stagnant at %d: %+v", i, ev)
		}
		if i > 0 && !ev.OracleChanged {
			t.Fatalf("truncated prefix did not reset oracle at %d: %+v", i, ev)
		}
	}
}

func TestStagnationEventCurrentBecomesStaleAfterOracleChange(t *testing.T) {
	tr := NewStagnationTracker(3)
	sample := func(status int, body string, id string) StagnationEvent {
		return tr.Observe(StagnationSample{
			TaskID: "7", Host: "app.example.test", Method: "GET", Template: "/api",
			ExchangeID: id, StatusCode: status, ContentType: "application/json",
			Body: []byte(body),
		})
	}
	var ev StagnationEvent
	for i := 0; i < 3; i++ {
		ev = sample(200, `{"count":1}`, "1700000000-0001")
	}
	if !ev.Warn || !tr.EventCurrent(ev) {
		t.Fatalf("tier event = %+v current=%v", ev, tr.EventCurrent(ev))
	}
	sample(200, `{"count":2}`, "1700000000-0002")
	if tr.EventCurrent(ev) {
		t.Fatal("queued tier event stayed current after oracle changed")
	}
	// Climbing back to the same tier on a new streak must not revive the old event.
	var evAfterOracle StagnationEvent
	for i := 0; i < 3; i++ {
		evAfterOracle = sample(200, `{"count":2}`, "1700000000-0003")
	}
	if !evAfterOracle.Warn || !tr.EventCurrent(evAfterOracle) {
		t.Fatalf("new streak tier event = %+v current=%v", evAfterOracle, tr.EventCurrent(evAfterOracle))
	}
	if tr.EventCurrent(ev) {
		t.Fatal("pre-oracle tier event revived once a new streak reached the same tier")
	}
}

func TestStagnationEventCurrentBecomesStaleAcrossSignatureChange(t *testing.T) {
	tr := NewStagnationTracker(3)
	sample := func(skeleton, id string) StagnationEvent {
		return tr.Observe(stagnationSample(404, skeleton, "", id))
	}
	var evA StagnationEvent
	for i := 0; i < 3; i++ {
		evA = sample("sk-a", "1700000000-0001")
	}
	if !evA.Warn || !tr.EventCurrent(evA) {
		t.Fatalf("signature A tier event = %+v current=%v", evA, tr.EventCurrent(evA))
	}
	var evB StagnationEvent
	for i := 0; i < 3; i++ {
		evB = sample("sk-b", "1700000000-0002")
	}
	if !evB.Warn || !tr.EventCurrent(evB) {
		t.Fatalf("signature B tier event = %+v current=%v", evB, tr.EventCurrent(evB))
	}
	if tr.EventCurrent(evA) {
		t.Fatal("signature A tier event stayed current after signature B reached the same tier")
	}
}

func TestStagnationDoesNotBlockChanging4xxOr5xxErrorOracles(t *testing.T) {
	for _, status := range []int{400, 500} {
		tr := NewStagnationTracker(10)
		for i := 0; i < 20; i++ {
			body := `{"error":"invalid field value ` + string(rune('a'+(i%20))) + `"}`
			ev := tr.Observe(stagnationSample(status, "sk-err", body, "100-0001"))
			if i == 0 {
				continue
			}
			if ev.Warn {
				t.Fatalf("status %d changing error oracle warned at %d: %+v", status, i, ev)
			}
			if !ev.OracleChanged || ev.Consecutive != 0 {
				t.Fatalf("status %d changing error oracle did not reset streak at %d: %+v", status, i, ev)
			}
		}
		// Identical error bodies still trigger stagnation at tier 10.
		trIdentical := NewStagnationTracker(10)
		warned := false
		for i := 0; i < 10; i++ {
			ev := trIdentical.Observe(stagnationSample(status, "sk-err", `{"error":"bad request"}`, "100-0002"))
			if ev.Warn {
				warned = true
			}
		}
		if !warned {
			t.Fatalf("status %d identical error bodies did not trigger stagnation", status)
		}
	}
}

func TestStagnationIgnoresStaticAssets(t *testing.T) {
	staticCases := []struct {
		name        string
		method      string
		template    string
		status      int
		contentType string
		body        string
	}{
		{"js_media_type", "GET", "/assets/app.js", 200, "application/javascript; charset=utf-8", "console.log(1);"},
		{"text_js", "GET", "/bundle", 200, "text/javascript", "console.log(2);"},
		{"css", "GET", "/static/site.css", 200, "text/css; charset=utf-8", "body{color:#000}"},
		{"head_png", "HEAD", "/img/logo.png", 200, "image/png", ""},
		{"dynamic_path_image_ct", "GET", "/api/avatar/1", 200, "image/webp", "RIFF"},
		{"font_woff2", "GET", "/fonts/inter.woff2", 200, "font/woff2", "wOF2"},
		{"not_modified_js_no_ct", "GET", "/assets/app.js?v=42#top", 304, "", ""},
		{"partial_wasm_octet_stream", "GET", "/static/module.wasm", 206, "application/octet-stream", "\x00asm"},
		{"sourcemap_empty_ct", "GET", "/assets/app.min.js.map", 200, "", `{"version":3}`},
		{"video_partial", "GET", "/media/intro", 206, "video/mp4", "ftyp"},
		{"svg_image", "GET", "/icons/check.svg", 200, "image/svg+xml; charset=utf-8", "<svg/>"},
	}
	for _, tc := range staticCases {
		t.Run("ignore/"+tc.name, func(t *testing.T) {
			tr := NewStagnationTracker(5)
			for i := 0; i < 25; i++ {
				ev := tr.Observe(StagnationSample{
					TaskID: "7", IntentID: 1, Host: "app.example.test",
					Method: tc.method, Template: tc.template, ExchangeID: "100-0001",
					StatusCode: tc.status, Skeleton: "sk-static", HeaderFP: "fp-static",
					ContentType: tc.contentType, Body: []byte(tc.body),
				})
				if ev.Warn || ev.Consecutive != 0 {
					t.Fatalf("static asset %s produced event %+v at %d", tc.name, ev, i)
				}
			}
			tr.mu.Lock()
			endpoints, retained := len(tr.endpoints), tr.retainedBytes
			tr.mu.Unlock()
			if endpoints != 0 || retained != 0 {
				t.Fatalf("static asset %s retained state: endpoints=%d retainedBytes=%d", tc.name, endpoints, retained)
			}
		})
	}

	trackedCases := []struct {
		name        string
		method      string
		template    string
		status      int
		contentType string
		body        string
	}{
		{"json_at_js_path", "GET", "/api/config.js", 200, "application/json", `{"ok":true}`},
		{"html_at_js_path", "GET", "/assets/app.js", 200, "text/html; charset=utf-8", "<html>fallback</html>"},
		{"text_plain_at_js_path", "GET", "/assets/data.js", 200, "text/plain", "not found"},
		{"404_js", "GET", "/assets/missing.js", 404, "application/javascript", "missing"},
		{"post_js", "POST", "/assets/app.js", 200, "application/javascript", "ok"},
		{"octet_stream_non_static_path", "GET", "/api/export", 200, "application/octet-stream", "blob"},
		{"host_js_no_path", "GET", "https://cdn.example.js", 200, "", "ok"},
	}
	for _, tc := range trackedCases {
		t.Run("track/"+tc.name, func(t *testing.T) {
			tr := NewStagnationTracker(5)
			warned := false
			for i := 0; i < 5; i++ {
				ev := tr.Observe(StagnationSample{
					TaskID: "7", IntentID: 1, Host: "app.example.test",
					Method: tc.method, Template: tc.template, ExchangeID: "100-0002",
					StatusCode: tc.status, Skeleton: "sk-dyn", HeaderFP: "fp-dyn",
					ContentType: tc.contentType, Body: []byte(tc.body),
				})
				if ev.Warn {
					warned = true
				}
			}
			if !warned {
				t.Fatalf("non-static sample %s did not trigger stagnation at tier 5", tc.name)
			}
		})
	}
}
