package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/wire"
)

// mineShop answers one path per way of reading a parameter that it never shows.
func mineShop(t *testing.T) *probeShop {
	t.Helper()
	s := &probeShop{matrixRun: newMatrixRun(t)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.n++
		n := s.n
		s.last = append(s.last, r.URL.RawQuery+string(raw))
		s.mu.Unlock()
		q := r.URL.Query()
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		switch {
		case r.URL.Path == "/busy" && n > 4:
			w.WriteHeader(http.StatusTooManyRequests)
		case r.URL.Path == "/checked" && n > 4:
			w.Header().Set("X-Amzn-Waf-Action", "challenge")
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == "/dump-redirect" && q.Get("debug") == "true":
			w.Header().Set("Location", "/trace?leaked="+q.Get("api_key"))
			w.WriteHeader(http.StatusFound)
			return
		}
		fmt.Fprint(w, "<h1>Orders</h1>")
		switch r.URL.Path {
		case "/query":
			if q.Get("expand") != "" {
				fmt.Fprint(w, "<table>customer address</table>")
			}
		case "/json":
			if body["admin"] == true { // the text "true" is not enough
				fmt.Fprint(w, "<p>all tenants</p>")
			}
		case "/form":
			if strings.Contains(string(raw), "role=admin") {
				fmt.Fprint(w, "<p>all tenants</p>")
			}
		case "/header":
			if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
				fmt.Fprint(w, "<p>console</p>")
			}
		case "/dump":
			if q.Get("debug") == "true" {
				fmt.Fprintf(w, "<pre>cookie %s token %v</pre>", r.Header.Get("Cookie"), q.Get("api_key"))
			}
		case "/dump-form":
			form, _ := url.ParseQuery(string(raw))
			if form.Get("debug") == "true" || q.Get("debug") == "true" {
				fmt.Fprintf(w, "<pre>pw %s key %s</pre>", form.Get("password"), form.Get("access_token"))
			}
		case "/dump-overlap":
			if q.Get("debug") == "true" {
				fmt.Fprintf(w, "<pre>long %s short %s</pre>", q.Get("access_token"), q.Get("api_key"))
			}
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func mineRequest(s *probeShop, path, contentType, body string, more map[string]any) map[string]any {
	request := map[string]any{"url": s.srv.URL + path}
	in := map[string]any{"request": request}
	if contentType != "" {
		request["method"], request["body"] = "POST", body
		request["headers"] = []wire.Header{{Name: "Content-Type", Value: contentType}}
		in["allow_mutations"] = true
	}
	for k, v := range more {
		in[k] = v
	}
	return in
}

func TestParamMine(t *testing.T) {
	t.Parallel()
	s := mineShop(t)
	const form, js = "application/x-www-form-urlencoded", "application/json"
	for _, c := range []struct {
		name  string
		in    map[string]any
		place string
		hit   string
		sent  string // how the request that proves it holds the parameter
	}{
		{"query", mineRequest(s, "/query?page=2", "", "", nil), "query", "expand", "expand="},
		{"json", mineRequest(s, "/json", js, `{"note":"a"}`, nil), "json", "admin", `"admin":true`},
		{"form", mineRequest(s, "/form", form, "note=a", map[string]any{"candidates": []string{"level", "role=admin"}}), "form", "role", "role=admin"},
		{"header", mineRequest(s, "/header", "", "", map[string]any{"in": "header"}), "header", "X-Forwarded-For", "X-Forwarded-For: 127.0.0.1"},
		{"query of a post", mineRequest(s, "/query", js, `{"note":"a"}`, map[string]any{"in": "query"}), "query", "expand", "expand="},
		{"nothing hidden", mineRequest(s, "/plain", "", "", nil), "query", "", ""},
	} {
		s.tr.exchanges = nil
		var out paramMineOutput
		text := s.call(NewToolSet(nil, "worker").paramMineTool(), s.ctx, c.in, &out)
		if out.In != c.place || out.RequestsSent != len(s.values()) || out.RequestsSent != len(s.tr.exchanges) || out.RequestsSent > wire.MineMaxRequests || len(out.BaselineIDs) != 3 {
			t.Fatalf("%s: %d requests arrived, %d are recorded: %s", c.name, len(s.values()), len(s.tr.exchanges), text)
		}
		if c.hit == "" {
			if len(out.Active)+len(out.Unconfirmed)+len(out.NotTested) > 0 {
				t.Errorf("%s: %s", c.name, text)
			}
			continue
		}
		if len(out.Active) != 1 || out.Active[0].Param != c.hit || len(out.Active[0].ExchangeIDs) != 3 {
			t.Errorf("%s: want %s: %s", c.name, c.hit, text)
			continue
		}
		for i, id := range out.Active[0].ExchangeIDs {
			x, err := s.tr.AccessExchange(s.ctx, 7, id)
			if err != nil {
				t.Fatal(err)
			}
			request := x.URL + "\n" + string(x.Body)
			for _, h := range x.Headers {
				request += "\n" + h.Name + ": " + h.Value
			}
			if got := strings.Contains(request, c.sent); got != (i < 2) { // the third is the random name
				t.Errorf("%s: exchange %d holds %q: %v", c.name, i, c.sent, got)
			}
		}
	}
}

func TestParamMineLeavesOutWhatTheRequestHas(t *testing.T) {
	t.Parallel()
	s := mineShop(t)
	var out paramMineOutput
	text := s.call(NewToolSet(nil, "worker").paramMineTool(), s.ctx, mineRequest(s, "/query?page=2", "", "", map[string]any{"candidates": []string{"page", "expand"}}), &out)
	if !slices.Equal(out.InRequest, []string{"page"}) || len(out.Active) != 1 || out.Active[0].Param != "expand" {
		t.Fatal(text)
	}
	for _, sent := range s.values() {
		if !strings.HasPrefix(sent, "page=2") {
			t.Fatalf("the request lost its own parameter: %q", sent)
		}
	}
}

func TestParamMineRefusesBeforeSending(t *testing.T) {
	t.Parallel()
	s := mineShop(t)
	js := mineRequest(s, "/json", "application/json", `{"note":"a"}`, map[string]any{"allow_mutations": false})
	for want, in := range map[string]map[string]any{
		"set allow_mutations":                js,
		"in has to be query":                 mineRequest(s, "/query", "", "", map[string]any{"in": "path"}),
		"whose body is a JSON object":        mineRequest(s, "/query", "application/json", `[1]`, map[string]any{"in": "json"}),
		"x-www-form-urlencoded":              mineRequest(s, "/query", "application/json", `{}`, map[string]any{"in": "form"}),
		"is given twice":                     mineRequest(s, "/query", "", "", map[string]any{"candidates": []string{"a", "a"}}),
		"at most 48 candidates":              mineRequest(s, "/query", "", "", map[string]any{"candidates": strings.Split(strings.Repeat("a,", 48), ",")}),
		"every candidate already":            mineRequest(s, "/query?a=1", "", "", map[string]any{"candidates": []string{"a"}}),
		"frames or routes the request":       mineRequest(s, "/query", "", "", map[string]any{"in": "header", "candidates": []string{"Host=x"}}),
		`candidate "action": this request`:   mineRequest(s, "/query", "", "", map[string]any{"candidates": []string{"action=delete"}}),
		"give either exchange_id or request": {"candidates": []string{"a"}},
	} {
		if text := s.call(NewToolSet(nil, "worker").paramMineTool(), s.ctx, in, &paramMineOutput{}); !strings.Contains(text, want) || len(s.values()) > 0 {
			t.Errorf("want %q before the first request, got %d requests: %s", want, len(s.values()), text)
		}
	}
}

func TestParamMineStops(t *testing.T) {
	t.Setenv(intercept.StatefulGuardEnv, "on")
	s := mineShop(t)
	tool := NewToolSet(nil, "worker").paramMineTool()
	for path, reason := range map[string]string{"/busy": "rate_limit_or_bot_check", "/checked": "bot_checkpoint"} {
		var out paramMineOutput
		if text := s.call(tool, s.ctx, mineRequest(s, path, "", "", nil), &out); out.Stopped != reason || len(s.values()) != 5 || len(out.NotTested) == 0 || len(out.Active) > 0 {
			t.Errorf("%s: %d requests: %s", path, len(s.values()), text)
		}
	}
	// The scope is checked for every request, not once per call.
	ctx := shrinkingScope{s.ctx, wireTestContext("7", []string{"192.0.2.0/24"}, s.tr), s.values}
	var out paramMineOutput
	if text := s.call(tool, ctx, mineRequest(s, "/query", "", "", nil), &out); out.Stopped != "blocked_by_policy" || out.RequestsSent != 3 || len(s.values()) != 3 {
		t.Errorf("%d requests: %s", len(s.values()), text)
	}
	// So is the lease of the host.
	g := intercept.NewStatefulTargetGuard()
	g.RecordBaseline("7", "127.0.0.1")
	if ok, _ := g.AcquireMutationLease("7", "127.0.0.1", 98); !ok {
		t.Fatal("no lease for the other intent")
	}
	held := intercept.WithStatefulActor(intercept.WithStatefulGuard(s.ctx, g), "7", 99)
	if text := s.call(tool, held, mineRequest(s, "/json", "application/json", `{"note":"a"}`, nil), &out); !strings.Contains(text, "host_lease_or_baseline_missing") || len(s.values()) != 0 {
		t.Errorf("under the lease of another intent: %d requests: %s", len(s.values()), text)
	}
}

// A page that shows its request does not put the session into the result.
func TestParamMineHidesTheSession(t *testing.T) {
	t.Parallel()
	s := mineShop(t)
	in := mineRequest(s, "/dump", "", "", nil)
	in["request"].(map[string]any)["headers"] = []wire.Header{{Name: "Cookie", Value: "sid=s3cr3tsessionvalue"}}
	var out paramMineOutput
	text := s.call(NewToolSet(nil, "worker").paramMineTool(), s.ctx, in, &out)
	if len(out.Active) != 1 || out.Active[0].Param != "debug" || !strings.Contains(out.Active[0].NewText, "redacted") || strings.Contains(text, "s3cr3t") {
		t.Fatal(text)
	}
}

// Query-only, form-only, redirect-echoed, overlapping, and beyond-256-param
// credentials are all redacted before comparison and output.
func TestParamMineRedactsQueryAndFormCredentials(t *testing.T) {
	t.Parallel()
	const form = "application/x-www-form-urlencoded"
	manyParams := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "p%d=v%d&", i, i)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name   string
		makeIn func(s *probeShop) map[string]any
		secret []string
		check  func(t *testing.T, out paramMineOutput, text string)
	}{
		{
			name: "query api_key echoed in body",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump?api_key=q_s3cr3t_api_key", "", "", map[string]any{"candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"q_s3cr3t_api_key"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].NewText, "redacted") {
					t.Fatalf("expected redacted marker in new_text: %s", text)
				}
			},
		},
		{
			name: "query api_key echoed in redirect Location",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump-redirect?api_key=r_s3cr3t_redir", "", "", map[string]any{"candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"r_s3cr3t_redir"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].Location, redactedProbeValue) {
					t.Fatalf("expected redacted marker in location: %s", text)
				}
			},
		},
		{
			name: "form password echoed in body",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump-form", form, "user=alice&password=f_s3cr3t_password", map[string]any{"candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"f_s3cr3t_password"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].NewText, "redacted") {
					t.Fatalf("expected redacted marker in new_text: %s", text)
				}
			},
		},
		{
			name: "overlapping query secrets redacted longest first",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump-overlap?api_key=tok99&access_token=prefix_tok99_suffix", "", "", map[string]any{"candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"tok99", "prefix_", "_suffix"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].NewText, "redacted") {
					t.Fatalf("expected redacted marker in new_text: %s", text)
				}
			},
		},
		{
			name: "query credential past 256 RequestValues limit",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump?"+manyParams(270)+"api_key=tail_q_s3cr3t_270", "", "", map[string]any{"candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"tail_q_s3cr3t_270"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].NewText, "redacted") {
					t.Fatalf("expected redacted marker in new_text: %s", text)
				}
			},
		},
		{
			name: "form credential past 256 RequestValues limit",
			makeIn: func(s *probeShop) map[string]any {
				return mineRequest(s, "/dump-form", form, manyParams(270)+"password=tail_f_s3cr3t_270", map[string]any{"in": "query", "candidates": []string{"debug=true", "other"}})
			},
			secret: []string{"tail_f_s3cr3t_270"},
			check: func(t *testing.T, out paramMineOutput, text string) {
				if !strings.Contains(out.Active[0].NewText, "redacted") {
					t.Fatalf("expected redacted marker in new_text: %s", text)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := mineShop(t)
			var out paramMineOutput
			text := s.call(NewToolSet(nil, "worker").paramMineTool(), s.ctx, tc.makeIn(s), &out)
			if len(out.Active) != 1 || out.Active[0].Param != "debug" {
				t.Fatalf("expected debug hit, got: %s", text)
			}
			for _, sec := range tc.secret {
				if strings.Contains(text, sec) {
					t.Fatalf("output leaked %q: %s", sec, text)
				}
			}
			tc.check(t, out, text)
		})
	}
}
