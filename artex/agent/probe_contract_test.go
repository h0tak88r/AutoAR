package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// contractShop has one JSON endpoint per way of validating a body.
func contractShop(t *testing.T) *probeShop {
	t.Helper()
	s := &probeShop{matrixRun: newMatrixRun(t)}
	fail := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	detail := func(field, message string) map[string]any {
		return map[string]any{"detail": []any{map[string]any{"loc": []any{"body", field}, "msg": message}}, "trace": contractWord() + "9"}
	}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.n++
		n := s.n
		s.last = append(s.last, string(raw))
		s.mu.Unlock()
		var in map[string]any
		_ = json.Unmarshal(raw, &in)
		email, isText := in["email"].(string)
		switch r.URL.Path {
		case "/signup", "/once", "/strict", "/tired": // names the field; age is coerced, note is free
			if _, has := in["email"]; !has {
				fail(w, 422, detail("email", "field required"))
				return
			}
			if !isText {
				fail(w, 422, detail("email", "str type expected"))
				return
			}
			if _, isObject := in["age"].(map[string]any); isObject {
				http.Error(w, "boom", 500)
				return
			}
			if role, has := in["role"]; has && role != "user" && role != "admin" {
				fail(w, 422, detail("role", fmt.Sprintf("%v is not one of user, admin", role)))
				return
			}
			if owner, has := in["owner"]; has {
				if _, isObject := owner.(map[string]any); isObject {
					fail(w, 422, detail("owner", "str type expected"))
					return
				}
			}
			for name := range in {
				if r.URL.Path == "/strict" && !slices.Contains([]string{"email", "age", "note", "role", "password"}, name) {
					fail(w, 400, map[string]any{"error": `json: unknown field "` + name + `"`})
					return
				}
			}
			if r.URL.Path == "/once" && n > 1 {
				fail(w, 409, map[string]any{"error": email + " is taken"})
				return
			}
			if r.URL.Path == "/tired" && n > 6 {
				fail(w, 402, map[string]any{"error": "quota used up"})
				return
			}
			fail(w, 201, map[string]any{"id": n * 7919, "created": "2026-01-02T03:04:05Z", "received": in})
		case "/graphqlish": // errors with status 200
			if !isText {
				fail(w, 200, map[string]any{"errors": []any{r.URL.Query().Get("as") + " is required"}})
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		case "/tips": // another word in every answer to an unknown name
			if len(in) > 1 {
				fail(w, 200, map[string]any{"ok": true, "tip": contractWord()})
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		case "/leaky": // repeats the credentials in one error
			if role, has := in["role"]; has {
				fail(w, 400, map[string]any{"error": fmt.Sprintf("role %v: %v %v", role, in["password"], in["profile"])})
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		case "/all": // lists every error, one of them always; size may be text but no object
			errs := []any{"captcha is wrong"}
			if !isText {
				errs = append(errs, "email is required")
			}
			if _, isObject := in["size"].(map[string]any); isObject {
				errs = append(errs, "size must be a number")
			}
			fail(w, 400, map[string]any{"errors": errs})
		case "/first": // stops at the first error, always
			fail(w, 400, map[string]any{"error": "captcha is wrong"})
		case "/waf":
			if strings.Contains(string(raw), "is_admin") {
				http.Error(w, "Request blocked", 403)
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		case "/random":
			fail(w, 200+n, map[string]any{"ok": true})
		case "/down":
			http.Error(w, "down", 500)
		case "/flicker": // one odd answer to a candidate
			if _, has := in["role"]; has && n%2 == 0 {
				fail(w, 200, map[string]any{"ok": true, "role": "changed"})
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		case "/busy":
			if n > 4 {
				http.Error(w, "slow down", http.StatusTooManyRequests)
				return
			}
			fail(w, 200, map[string]any{"ok": true})
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func contractRequest(s *probeShop, path, body string, extra map[string]any) map[string]any {
	in := map[string]any{"allow_mutations": true, "request": map[string]any{
		"method": "POST", "url": s.srv.URL + path, "body": body,
		"headers": []any{map[string]any{"name": "Content-Type", "value": "application/json"}},
	}}
	for k, v := range extra {
		in[k] = v
	}
	return in
}

// contractLabels reads the labels as "email=REQUIRED+TYPE_VALIDATED ...".
func contractLabels(rows []*contractRow) string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Field+"="+strings.Join(r.Labels, "+"))
	}
	return strings.Join(out, " ")
}

func TestProbeBodyContract(t *testing.T) {
	t.Parallel()
	const body = `{"email":"bob@example.test","age":30,"note":null}`
	for _, c := range []struct {
		name, path, body   string
		extra              map[string]any
		fields, candidates string
		changed            bool
	}{
		{"names its fields", "/signup", body, map[string]any{"candidates": []string{"role", "owner", "color"}},
			"age=NOT_REQUIRED email=REQUIRED+TYPE_VALIDATED note=NOT_REQUIRED", "role=RECOGNIZED owner=RECOGNIZED color=IGNORED", false},
		{"creates once", "/once", body, map[string]any{"candidates": []string{"role", "color"}},
			"age=UNCLEAR email=REQUIRED+TYPE_VALIDATED note=UNCLEAR", "role=RECOGNIZED color=UNCLEAR", false},
		{"refuses unknown names", "/strict", body, map[string]any{"candidates": []string{"password", "role", "color"}, "fields": []string{"note"}},
			"note=NOT_REQUIRED", "password=RECOGNIZED role=RECOGNIZED color=REJECTED", false},
		{"errors with status 200", "/graphqlish?as=E-Mail", `{"email":"a","x":1}`, nil,
			"email=REQUIRED+TYPE_VALIDATED x=NOT_REQUIRED", "", false},
		{"errors about something else", "/graphqlish?as=contact", `{"email":"a","x":1}`, nil,
			"email=UNCLEAR x=NOT_REQUIRED", "", false},
		{"stops at the first error", "/first", body, map[string]any{"candidates": []string{"role"}},
			"age=UNCLEAR email=UNCLEAR note=UNCLEAR", "role=UNCLEAR", false},
		{"lists every error", "/all", `{"email":"a","size":1}`, nil,
			"email=REQUIRED+TYPE_VALIDATED size=UNCLEAR", "", false},
		{"changes by itself", "/tips", `{"a":null}`, map[string]any{"candidates": []string{"role"}},
			"a=NOT_REQUIRED", "role=IGNORED", false},
		{"filter", "/waf", `{"a":"b"}`, map[string]any{"candidates": []string{"is_admin", "role"}},
			"a=NOT_REQUIRED", "is_admin=FILTERED role=IGNORED", false},
		{"does not repeat", "/flicker", `{"a":null}`, map[string]any{"candidates": []string{"role"}},
			"a=NOT_REQUIRED", "role=UNCLEAR", false},
		{"changes on the way", "/tired", body, map[string]any{"fields": []string{"email", "age"}},
			"age=NOT_REQUIRED email=REQUIRED+TYPE_VALIDATED", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := contractShop(t)
			var out contractOutput
			text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx, contractRequest(s, c.path, c.body, c.extra), &out)
			if got := contractLabels(out.Fields); got != c.fields {
				t.Errorf("fields %s\nwant   %s", got, c.fields)
			}
			if got := contractLabels(out.Candidates); got != c.candidates {
				t.Errorf("candidates %s\nwant       %s", got, c.candidates)
			}
			if out.BaseChanged != c.changed || out.RequestsSent != len(s.values()) || len(out.NotChecked) != 0 {
				t.Errorf("changed %v, sent %d of %d, not checked %v", out.BaseChanged, out.RequestsSent, len(s.values()), out.NotChecked)
			}
			for _, row := range append(out.Fields, out.Candidates...) {
				if row.Type == "null" && len(row.Answers) != 1 {
					t.Errorf("%s: any type can be right for null: %+v", row.Field, row.Answers)
				}
				for _, a := range row.Answers {
					if a.ExchangeID == "" || a.Status == 0 {
						t.Errorf("%s: no evidence: %+v", row.Field, a)
					}
				}
			}
			if t.Failed() {
				t.Log(text)
			}
		})
	}
}

// What an answer says is shown without the values that were sent, and a server
// error and an accepted type stand out.
func TestProbeBodyContractAnswers(t *testing.T) {
	t.Parallel()
	s := contractShop(t)
	var out contractOutput
	s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
		contractRequest(s, "/signup", `{"email":"bob@example.test","age":30}`, map[string]any{"candidates": []string{"role"}}), &out)
	results := map[string]string{}
	for _, row := range append(out.Fields, out.Candidates...) {
		for _, a := range row.Answers {
			results[row.Field+" "+a.Sent] = a.Result + " " + a.Said
		}
	}
	for what, want := range map[string]string{
		"age object":    "server_error",
		"age string":    "accepted",
		"email removed": "rejected /detail/#/msg=field required",
		"email object":  "rejected /detail/#/msg=str type expected",
		"role string":   "recognized /detail/#/loc/#={name}",
	} {
		if got := results[what]; !strings.HasPrefix(got, want) && !(what == "email removed" && strings.HasPrefix(got, "rejected /detail/#/loc/#=email")) && !(what == "email object" && strings.HasPrefix(got, "rejected /detail/#/loc/#=email")) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	seen := map[string]bool{}
	for _, v := range s.values()[3:] {
		if seen[v] && strings.Contains(v, "zq") {
			t.Errorf("a value was sent twice: %s", v)
		}
		seen[v] = true
	}
}

func TestProbeBodyContractNested(t *testing.T) {
	t.Parallel()
	s := contractShop(t)
	var out contractOutput
	s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
		contractRequest(s, "/waf", `{"items":[{"id":1,"name":"x"}],"keep":12345678901234567890}`, map[string]any{"object": "items.0"}), &out)
	if got := contractLabels(out.Fields); got != "id=NOT_REQUIRED name=NOT_REQUIRED" {
		t.Error(got)
	}
	for _, v := range s.values() {
		if !strings.Contains(v, `"keep":12345678901234567890`) || !strings.Contains(v, `"items":[{`) {
			t.Errorf("the rest of the body changed: %s", v)
		}
	}
}

// Everything that is refused is refused before a request is sent.
func TestProbeBodyContractRefuses(t *testing.T) {
	t.Parallel()
	s := contractShop(t)
	tool := NewToolSet(nil, "worker").probeBodyContractTool()
	many := make([]string, contractMaxCandidates+1)
	for i := range many {
		many[i] = fmt.Sprint("c", i)
	}
	const body = `{"email":"a"}`
	for name, c := range map[string]struct {
		body  string
		extra map[string]any
		want  string
	}{
		"no mutations allowed": {body, map[string]any{"allow_mutations": false}, "allow_mutations"},
		"too many":             {body, map[string]any{"candidates": many}, "at most 15"},
		"a field already":      {body, map[string]any{"candidates": []string{"email"}}, "already"},
		"twice":                {body, map[string]any{"candidates": []string{"a", "a"}}, "twice"},
		"empty name":           {body, map[string]any{"candidates": []string{" "}}, "1 to 100"},
		"unknown field":        {body, map[string]any{"fields": []string{"mail"}}, `no field "mail"`},
		"no object there":      {body, map[string]any{"object": "email"}, "no object"},
		"a list":               {`[{"a":1}]`, nil, "not an object"},
		"not JSON":             {`a=1`, nil, "not JSON"},
		"nothing to do":        {`{}`, nil, "no field"},
	} {
		if text := s.call(tool, s.ctx, contractRequest(s, "/signup", c.body, c.extra), nil); !strings.Contains(text, c.want) || len(s.values()) != 0 {
			t.Errorf("%s: %q after %d requests", name, text, len(s.values()))
		}
	}
	del := contractRequest(s, "/signup", body, nil)
	del["request"].(map[string]any)["method"] = "DELETE"
	if text := s.call(tool, s.ctx, del, nil); !strings.Contains(text, "DELETE") || len(s.values()) != 0 {
		t.Error(text)
	}
	for path, want := range map[string]string{"/down": "status 500", "/random": "differently every time"} {
		if text := s.call(tool, s.ctx, contractRequest(s, path, body, nil), nil); !strings.Contains(text, want) || len(s.values()) > 3 {
			t.Errorf("%s: %q after %d requests", path, text, len(s.values()))
		}
	}
}

func TestProbeBodyContractStops(t *testing.T) {
	t.Parallel()
	s := contractShop(t)
	tool := NewToolSet(nil, "worker").probeBodyContractTool()
	var out contractOutput
	s.call(tool, s.ctx, contractRequest(s, "/busy", `{"a":"1","b":"2","c":"3"}`, map[string]any{"candidates": []string{"role"}}), &out)
	if out.Stopped != "rate_limit_or_bot_check" || len(s.values()) != 5 || !slices.Contains(out.NotChecked, "c: removed") || contractLabels(out.Fields) != "a=NOT_REQUIRED b=NOT_REQUIRED c=" {
		t.Errorf("%+v after %d requests, %s", out, len(s.values()), contractLabels(out.Fields))
	}
	// A large body stops at the limit and says what is left.
	fields := map[string]any{}
	for i := range 40 {
		fields[fmt.Sprintf("f%02d", i)] = "x"
	}
	raw, _ := json.Marshal(fields)
	out = contractOutput{}
	s.call(tool, s.ctx, contractRequest(s, "/waf", string(raw), nil), &out)
	if out.RequestsSent != contractMaxRequests || len(s.values()) != contractMaxRequests || len(out.NotChecked) != 40*3+3-contractMaxRequests || out.BaseChanged {
		t.Errorf("sent %d, not checked %d", out.RequestsSent, len(out.NotChecked))
	}
}

// A credential in the body never comes back in the result, wherever it stands.
func TestProbeBodyContractHidesSecrets(t *testing.T) {
	t.Parallel()
	s := contractShop(t)
	var out contractOutput
	text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx, contractRequest(s, "/leaky",
		`{"email":"bob@example.test","password":"Hunter-22-secret","profile":{"api_key":"k-99-abc","passphrase":"phrase-alpha","passcode":"code-beta","pin":["pin-gamma"],"verification_code":{"code":"verify-delta"}}}`,
		map[string]any{"fields": []string{"email"}, "candidates": []string{"role"}}), &out)
	if !strings.Contains(text, "<redacted>") || contractLabels(out.Candidates) != "role=RECOGNIZED" {
		t.Fatal(text)
	}
	for _, secret := range []string{"unter-", "k-99", "-secret", "phrase-alpha", "code-beta", "pin-gamma", "verify-delta"} {
		if strings.Contains(text, secret) {
			t.Errorf("secret %q leaked in output: %s", secret, text)
		}
	}
}

func TestProbeBodyContractEdgeCases(t *testing.T) {
	t.Parallel()
	t.Run("echoed error field is not a refusal and type probe values are masked", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(in)
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/echo", `{"error":"ok","count":5}`, nil), &out)
		if got := contractLabels(out.Fields); got != "count=NOT_REQUIRED error=NOT_REQUIRED" {
			t.Fatalf("fields = %q, want count=NOT_REQUIRED error=NOT_REQUIRED\n%s", got, text)
		}
		for _, row := range out.Fields {
			for _, a := range row.Answers {
				if a.Result != "accepted" {
					t.Errorf("%s %s: got result=%q, want accepted", row.Field, a.Sent, a.Result)
				}
				if (a.Sent == "string" || a.Sent == "object") && strings.Contains(a.Said, "zq") {
					t.Errorf("%s %s: unmasked generated token in said=%q", row.Field, a.Sent, a.Said)
				}
				if (a.Sent == "string" || a.Sent == "object") && !strings.Contains(a.Said, "{value}") {
					t.Errorf("%s %s: expected {value} mask in said=%q", row.Field, a.Sent, a.Said)
				}
			}
		}
	})

	t.Run("bracketed scalar validation string marks field required", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			w.Header().Set("Content-Type", "application/json")
			if _, ok := in["email"]; !ok {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "[email is required]"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/bracket", `{"email":"a@b.test"}`, nil), &out)
		if got := contractLabels(out.Fields); got != "email=REQUIRED" {
			t.Fatalf("fields = %q, want email=REQUIRED\n%s", got, text)
		}
	})

	t.Run("a candidate whose object was not tried is not ignored", func(t *testing.T) {
		for _, c := range []struct {
			drop   int
			labels string
		}{{0, "extra=IGNORED"}, {9, "extra=UNCLEAR"}, {8, ""}} {
			s := &probeShop{matrixRun: newMatrixRun(t)}
			var calls int
			s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// 2 baselines, 1 without the field, 4 controls, then the string and the object.
				if calls++; calls == c.drop {
					panic(http.ErrAbortHandler)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true}`)
			}))
			t.Cleanup(s.srv.Close)
			var out contractOutput
			text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
				contractRequest(s, "/cut", `{"name":"alice"}`, map[string]any{"fields": []string{}, "candidates": []string{"extra"}}), &out)
			if got := contractLabels(out.Candidates); got != c.labels {
				t.Errorf("request %d fails: candidates = %q, want %q\n%s", c.drop, got, c.labels, text)
			}
		}
	})

	t.Run("an empty list in the answer shows a field that is read", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			body := `{"ok":true}`
			if strings.Contains(string(raw), `"expand"`) {
				body = `{"ok":true,"tags":[]}`
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(s.srv.Close)
		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/expand", `{"name":"alice"}`, map[string]any{"candidates": []string{"expand", "other"}}), &out)
		if got := contractLabels(out.Candidates); got != "expand=RECOGNIZED other=IGNORED" {
			t.Fatalf("candidates = %q\n%s", got, text)
		}
	})

	t.Run("final baseline transport failure is recorded", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		var calls int
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			// 2 initial baselines + 3 probes for one string field = 5; 6th is final baseline.
			if calls == 6 {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/drop-final", `{"name":"alice"}`, nil), &out)
		if out.BaseChanged || out.Stopped != "" {
			t.Fatalf("want BaseChanged=false and empty Stopped, got changed=%v stopped=%q\n%s", out.BaseChanged, out.Stopped, text)
		}
		if len(out.Baseline) != 3 || out.Baseline[2].Error != "transport_error" {
			t.Fatalf("expected failed final baseline step recorded, got %+v\n%s", out.Baseline, text)
		}
		if !slices.Contains(out.NotChecked, "baseline: final check") {
			t.Fatalf("expected final baseline in NotChecked, got %v", out.NotChecked)
		}
		if got := contractLabels(out.Fields); got != "name=NOT_REQUIRED" {
			t.Fatalf("labels lost: %q", got)
		}
	})

	t.Run("final baseline incomplete answer is recorded", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		var calls int
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 6 {
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("not-valid-gzip"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/trunc-final", `{"name":"alice"}`, nil), &out)
		if out.BaseChanged || out.Stopped != "" {
			t.Fatalf("want BaseChanged=false and empty Stopped, got changed=%v stopped=%q\n%s", out.BaseChanged, out.Stopped, text)
		}
		if len(out.Baseline) != 3 || out.Baseline[2].Error != "incomplete_answer" {
			t.Fatalf("expected incomplete final baseline step recorded, got %+v\n%s", out.Baseline, text)
		}
		if !slices.Contains(out.NotChecked, "baseline: final check") {
			t.Fatalf("expected final baseline in NotChecked, got %v", out.NotChecked)
		}
	})

	t.Run("canceled context stops before remaining probes", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		ctx, cancel := context.WithCancel(s.ctx)
		defer cancel()
		var calls int
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 3 {
				cancel()
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), ctx,
			contractRequest(s, "/cancel", `{"a":"1","b":"2","c":"3"}`, nil), &out)
		if out.Stopped != "time_or_cancel" || calls != 3 {
			t.Fatalf("expected early stop on cancel after 3 calls, got calls=%d stopped=%q\n%s", calls, out.Stopped, text)
		}
		if !slices.Contains(out.NotChecked, "b: removed") || !slices.Contains(out.NotChecked, "c: removed") {
			t.Fatalf("expected skipped probes in NotChecked, got %v", out.NotChecked)
		}
	})

	t.Run("multi-space body secret is redacted in HTML fallback error", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			if _, ok := in["email"]; !ok {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprintf(w, "<p>email is required: %v</p>", in["password"])
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/html-secret", `{"email":"a@b.test","password":"violet   meadow"}`, map[string]any{"fields": []string{"email"}}), &out)
		if strings.Contains(text, "violet") || strings.Contains(text, "meadow") {
			t.Fatalf("multi-space password leaked in HTML fallback: %s", text)
		}
		if !strings.Contains(text, "<redacted>") || contractLabels(out.Fields) != "email=REQUIRED" {
			t.Fatalf("unexpected output: %s", text)
		}
	})

	t.Run("object-only response jitter is learned from repeated object control", func(t *testing.T) {
		s := &probeShop{matrixRun: newMatrixRun(t)}
		s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			var in map[string]any
			_ = json.Unmarshal(raw, &in)
			w.Header().Set("Content-Type", "application/json")
			for k, v := range in {
				if k != "a" {
					if _, isObj := v.(map[string]any); isObj {
						_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "trace": contractWord()})
						return
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s.srv.Close)

		var out contractOutput
		text := s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
			contractRequest(s, "/obj-jitter", `{"a":null}`, map[string]any{"candidates": []string{"role"}}), &out)
		if got := contractLabels(out.Candidates); got != "role=IGNORED" {
			t.Fatalf("candidates = %q, want role=IGNORED\n%s", got, text)
		}
		if len(out.Controls) != 4 {
			t.Fatalf("expected 4 controls (2 string + 2 object), got %d", len(out.Controls))
		}
	})

	t.Run("unusable deep JSON responses are rejected or marked unchecked", func(t *testing.T) {
		deepJSON := func(leaf string) string {
			var b strings.Builder
			b.WriteString(`{"`)
			b.WriteString(strings.Repeat("k", 262144))
			b.WriteString(`":`)
			for range 512 {
				b.WriteString(`{"a":`)
			}
			b.WriteString(`"` + leaf + `"`)
			for range 512 {
				b.WriteString(`}`)
			}
			b.WriteString(`}`)
			return b.String()
		}

		// Initial baseline unusable -> refused before any probe.
		s1 := &probeShop{matrixRun: newMatrixRun(t)}
		s1.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(deepJSON("base")))
		}))
		t.Cleanup(s1.srv.Close)
		if text := s1.call(NewToolSet(nil, "worker").probeBodyContractTool(), s1.ctx,
			contractRequest(s1, "/deep-base", `{"a":"1"}`, nil), nil); !strings.Contains(text, "unusable_comparison") {
			t.Fatalf("expected unusable baseline error, got: %s", text)
		}

		// Final baseline unusable -> recorded as unusable_comparison and listed in NotChecked.
		s2 := &probeShop{matrixRun: newMatrixRun(t)}
		var calls int
		s2.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			if calls == 3 {
				_, _ = w.Write([]byte(deepJSON("probe")))
				return
			}
			if calls == 6 {
				_, _ = w.Write([]byte(deepJSON("final")))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}))
		t.Cleanup(s2.srv.Close)
		var out contractOutput
		text := s2.call(NewToolSet(nil, "worker").probeBodyContractTool(), s2.ctx,
			contractRequest(s2, "/deep-later", `{"a":"1"}`, nil), &out)
		if out.BaseChanged {
			t.Fatalf("unusable final baseline must not set BaseChanged: %s", text)
		}
		if len(out.Baseline) != 3 || out.Baseline[2].Error != "unusable_comparison" {
			t.Fatalf("expected final baseline error=unusable_comparison, got %+v\n%s", out.Baseline, text)
		}
		if !slices.Contains(out.NotChecked, "a: removed") || !slices.Contains(out.NotChecked, "baseline: final check") {
			t.Fatalf("expected unusable probe and final baseline in NotChecked, got %v", out.NotChecked)
		}
	})
}
