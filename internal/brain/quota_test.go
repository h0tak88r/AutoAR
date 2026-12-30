package brain

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// said writes a quota the way the page reads it.
func said(q *Quota) string {
	var out []string
	if q.Plan != "" {
		out = append(out, "plan "+q.Plan)
	}
	for _, p := range q.Parts {
		s := p.Name
		if p.Used != nil {
			s += fmt.Sprintf(" %g%%", *p.Used)
		}
		if p.Text != "" {
			s += " " + p.Text
		}
		if p.ResetsAt != 0 {
			s += fmt.Sprintf(" @%d", p.ResetsAt)
		}
		if p.Out {
			s += " OUT"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// quotaAt is provider id asking a server that answers each path with this.
func quotaAt(t *testing.T, id string, answers map[string]string) (Provider, *[]string) {
	t.Helper()
	asked := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = append(*asked, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		body, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			body = `{"error":{"code":403,"message":"Only management keys can perform this operation, not quota-key-1"}}`
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	p, ok := ProviderByID(id)
	if !ok {
		t.Fatalf("no provider %s", id)
	}
	p.quotaURL = srv.URL + "/key"
	return p.WithKey("quota-key-1"), asked
}

func TestQuotaOfEachProvider(t *testing.T) {
	for _, tc := range []struct {
		name, id, key, credits, want string
	}{
		{"deepseek", "deepseek", `{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"9.87","granted_balance":"0.00","topped_up_balance":"9.87"},{"currency":"CNY","total_balance":"110.5","granted_balance":"10.00","topped_up_balance":"100.50"}]}`, "",
			"Balance $9.87 left; Balance 110.50 CNY left"},
		{"deepseek writes -0.00", "deepseek", `{"is_available":false,"balance_infos":[{"currency":"USD","total_balance":"-0.00","granted_balance":"0.00","topped_up_balance":"-0.00"}]}`, "",
			"Balance $0.00 left OUT"},
		{"opencode go", "opencode-go", `{"usage":{"rolling":{"status":"ok","percent":12.34,"resetsAt":"2026-12-23T15:00:00.000Z"},"weekly":{"status":"rate-limited","percent":99.6,"resetsAt":"2026-12-28T00:00:00Z"},"monthly":{"status":"ok","percent":40}}}`, "",
			"5 hours 12.3% @1798038000; Week 99.6% @1798416000 OUT; Month 40%"},
		{"command code", "commandcode", `{"credits":{"monthlyCredits":7.5,"monthlyCreditsGranted":"10","purchasedCredits":"3.20","freeCredits":0},"windowLimits":{"limited":true,"fiveHour":{"used":1,"cap":4,"exceeded":false,"resetAt":1798038000000},"weekly":{"used":"11","cap":10,"exceeded":true,"resetAt":"1798416000000"}}}`, "",
			"5 hours 25% $3.00 of $4.00 left @1798038000; Week 100% $0.00 of $10.00 left @1798416000 OUT; Month 25% $7.50 of $10.00 left; Bought credits $3.20 left"},
		{"command code without a plan", "commandcode", `{"credits":{"monthlyCredits":0,"purchasedCredits":0,"freeCredits":0},"windowLimits":{"limited":false,"fiveHour":{"used":0,"cap":0,"resetAt":0},"weekly":null}}`, "",
			"Credits $0.00 left OUT"},
		{"command code, free credits only", "commandcode", `{"credits":{"monthlyCredits":0,"freeCredits":1.5}}`, "",
			"Free credits $1.50 left"},
		{"z.ai", "zai", `{"code":200,"success":true,"data":{"level":"pro","limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":31,"nextResetTime":1798038000000},{"type":"CREDIT_LIMIT","unit":6,"number":1,"percentage":64},{"type":"TIME_LIMIT","unit":5,"number":1,"usage":1000,"currentValue":100,"remaining":900,"percentage":10,"nextResetTime":1798416000000},{"type":"NEW","unit":99,"percentage":1}]}}`, "",
			"plan pro; 5 hours 31% @1798038000; Week 64%; Web tools, month 10% 900 of 1000 left @1798416000"},
		{"openrouter with the account's credit", "openrouter", `{"data":{"limit":null,"limit_remaining":null,"usage_monthly":25.5,"is_free_tier":false,"free_model_daily_requests":{"limit":50,"remaining":38,"used":12}}}`, `{"data":{"total_credits":100.5,"total_usage":25.75}}`,
			"Credits $74.75 left; Free requests, day 24% 38 of 50 left"},
		{"openrouter without it", "openrouter", `{"data":{"limit":100,"limit_remaining":0,"limit_reset":"monthly","usage_monthly":100}}`, "",
			"Key limit, month 100% $0.00 of $100.00 left OUT"},
	} {
		answers := map[string]string{"/key": tc.key}
		if tc.credits != "" {
			answers["/credits"] = tc.credits
		}
		p, asked := quotaAt(t, tc.id, answers)
		q, err := p.Quota(context.Background())
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := said(q); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
		if (*asked)[0] != "GET /key Bearer quota-key-1" || time.Now().Unix()-q.At > 60 {
			t.Errorf("%s: asked %q at %d", tc.name, *asked, q.At)
		}
	}
}

// 100millionseek names the tokens of the day in the headers of every answer.
func TestMillionSeekQuotaIsInTheHeaders(t *testing.T) {
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour).Unix()
	for _, tc := range []struct{ limit, left, want string }{
		{"1000000000", "620000000", fmt.Sprintf("Day 38%% 620M of 1000M tokens left @%d", midnight)},
		{"200000000", "0", fmt.Sprintf("Day 100%% 0M of 200M tokens left @%d OUT", midnight)},
		{"400000000", "-5", fmt.Sprintf("Day 100%% 0M of 400M tokens left @%d OUT", midnight)},
		{"400000000", "400000000", fmt.Sprintf("Day 0%% 400M of 400M tokens left @%d", midnight)},
		{"", "", ""},
		{"0", "0", ""},
		{"400000000", "", ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Quota-Limit", tc.limit)
			w.Header().Set("X-Quota-Remaining", tc.left)
			fmt.Fprint(w, `{"object":"list","data":[{"id":"deepseek-v4.1-flash-free"}]}`)
		}))
		p, _ := ProviderByID("100millionseek")
		p.quotaURL = srv.URL
		q, err := p.WithKey("quota-key-1").Quota(context.Background())
		srv.Close()
		switch {
		case tc.want == "" && !errors.Is(err, ErrNoQuotaAPI):
			t.Errorf("%+v: %v", tc, err)
		case tc.want != "" && (err != nil || said(q) != tc.want):
			t.Errorf("%+v: %v %v", tc, q, err)
		}
	}
}

func TestQuotaThatCannotBeRead(t *testing.T) {
	for _, tc := range []struct{ id, body, want string }{
		{"commandcode", "", "HTTP 403"},
		{"zai", `{"code":401,"msg":"token expired or incorrect","success":false}`, "HTTP 401"},
		{"zai", `{"code":200,"data":{"limits":[]}}`, "names no quota"},
		{"opencode-go", `{"usage":{}}`, "names no quota"},
		{"deepseek", `<html>`, "unreadable quota"},
		{"commandcode", `{"message":"quota-key-1"}`, "names no quota"},
	} {
		answers := map[string]string{}
		if tc.body != "" {
			answers["/key"] = tc.body
		}
		p, _ := quotaAt(t, tc.id, answers)
		q, err := p.Quota(context.Background())
		if err == nil {
			t.Errorf("%s %s: got %s", tc.id, tc.body, said(q))
			continue
		}
		if !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "quota-key-1") {
			t.Errorf("%s %s: %v, want %q and no key", tc.id, tc.body, err, tc.want)
		}
	}
	for _, id := range []string{"opencode", "gemini", "openscale", "vercel"} {
		p, _ := ProviderByID(id)
		if _, err := p.WithKey("k").Quota(context.Background()); !errors.Is(err, ErrNoQuotaAPI) {
			t.Errorf("%s: %v", id, err)
		}
	}
	p, _ := quotaAt(t, "openrouter", map[string]string{"/key": `{"data":{"limit":null,"usage_monthly":100}}`})
	if _, err := p.Quota(context.Background()); !errors.Is(err, ErrNoQuotaAPI) {
		t.Errorf("openrouter without a limit: %v", err)
	}
	p, _ = ProviderByID("deepseek")
	t.Setenv(p.KeyEnv, "")
	if _, err := p.Quota(context.Background()); !errors.Is(err, errNotConfigured) {
		t.Errorf("no key: %v", err)
	}
}

// The plan is never asked: the CLI says how much of it is used with every answer.
func TestClaudeQuotaComesWithAnAnswer(t *testing.T) {
	reset := func() { claudePlan.token, claudePlan.parts = "", nil }
	reset()
	t.Cleanup(reset)
	soon := time.Now().Add(time.Hour).Unix()
	event := fmt.Sprintf(`{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":%d,"rateLimitType":"five_hour","unifiedWindows":{"five_hour":{"utilization":0.114,"resetsAt":%d},"seven_day":{"utilization":0.61,"resetsAt":%d},"made_up":{"utilization":1}}}}`, soon, soon, soon+9)
	dir := fakeClaude(t, printJSON(event+"\n"+fakeClaudeOK))
	p, _ := ProviderByID("claudecode")
	if _, err := p.Quota(context.Background()); !errors.Is(err, ErrQuotaNotYet) || ranFake(dir) {
		t.Fatalf("before the first answer: %v, CLI started: %v", err, ranFake(dir))
	}
	if _, err := p.ChatReply(WithAdmin(context.Background()), "s", []Message{{Role: "user", Content: "hi"}}, Options{}); err != nil {
		t.Fatal(err)
	}
	q, err := p.Quota(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := said(q), fmt.Sprintf("5 hours 11.4%% @%d; Week 61%% @%d", soon, soon+9); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	// A new token is another account, and a window that began anew has no known use.
	if _, err := p.WithKey("another").Quota(context.Background()); !errors.Is(err, ErrQuotaNotYet) {
		t.Errorf("another token: %v", err)
	}
	if q, err = claudePlan.quota("cc-fixture-token", time.Unix(soon+1, 0)); err != nil || said(q) != fmt.Sprintf("Week 61%% @%d", soon+9) {
		t.Errorf("after the first reset: %v %v", q, err)
	}
	if _, err = claudePlan.quota("cc-fixture-token", time.Unix(soon+10, 0)); !errors.Is(err, ErrQuotaNotYet) {
		t.Errorf("after both: %v", err)
	}
	// Older CLIs name only the window that refused; a call without numbers forgets nothing.
	claudePlan.note("t", []byte(fmt.Sprintf(`{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":%d,"rateLimitType":"seven_day_opus"}}`, soon)), time.Now())
	claudePlan.note("t", []byte(`{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","rateLimitType":"five_hour"}}`), time.Now())
	if q, err = claudePlan.quota("t", time.Now()); err != nil || said(q) != fmt.Sprintf("Week, Opus 100%% @%d OUT", soon) {
		t.Errorf("refused: %v %v", q, err)
	}
}
