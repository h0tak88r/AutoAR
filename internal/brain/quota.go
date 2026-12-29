package brain

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Quota is what a provider says is left for one key.
type Quota struct {
	Plan  string      `json:"plan,omitempty"`
	Parts []QuotaPart `json:"parts"`
	At    int64       `json:"at"` // when the provider said it, unix seconds
}

// QuotaPart is one limit or one balance.
type QuotaPart struct {
	Name     string   `json:"name"`
	Used     *float64 `json:"used,omitempty"` // percent of the limit; nil for a balance
	Text     string   `json:"text,omitempty"` // "$12.30 left"
	Note     string   `json:"note,omitempty"`
	ResetsAt int64    `json:"resets_at,omitempty"` // unix seconds
	Out      bool     `json:"out,omitempty"`       // nothing is left
}

var (
	// ErrNoQuotaAPI: the provider does not tell an API key what is left.
	ErrNoQuotaAPI = errors.New("provider does not report its quota")
	// ErrQuotaNotYet: the plan's numbers come with an answer, and there was none yet.
	ErrQuotaNotYet = errors.New("no answer from the plan yet")
)

// Quota asks the provider what is left for the key in use. It costs no tokens. Claude is not
// asked at all: the CLI reports the plan's windows with every answer, and the last ones count.
func (p Provider) Quota(ctx context.Context) (*Quota, error) {
	key := p.Key()
	if key == "" {
		return nil, fmt.Errorf("%w: %s has no API key", errNotConfigured, p.Name)
	}
	if p.cli {
		return claudePlan.quota(key, time.Now())
	}
	if p.quotaURL == "" {
		return nil, ErrNoQuotaAPI
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second) // the Overview waits for it
	defer cancel()
	raw, header, err := p.askQuota(ctx, p.quotaURL, key)
	if err != nil {
		return nil, scrubKey(err, key)
	}
	q := &Quota{At: time.Now().Unix()}
	switch p.ID {
	case "deepseek":
		err = q.readDeepSeek(raw)
	case "opencode-go":
		err = q.readOpenCodeGo(raw)
	case "commandcode":
		err = q.readCommandCode(raw)
	case "100millionseek":
		err = q.readMillionSeek(header)
	case "zai":
		err = q.readZai(raw)
	case "openrouter":
		// The account's credit is only told to a management key; the key's own limits to any.
		credits, _, _ := p.askQuota(ctx, strings.TrimSuffix(p.quotaURL, "/key")+"/credits", key)
		err = q.readOpenRouter(raw, credits)
	}
	if err == nil && len(q.Parts) == 0 {
		err = errors.New("the answer names no quota")
	}
	if err != nil {
		return nil, scrubKey(fmt.Errorf("unreadable quota: %w", err), key)
	}
	return q, nil
}

func (p Provider) askQuota(ctx context.Context, url, key string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil, statusError(resp.StatusCode, raw)
	}
	return raw, resp.Header, nil
}

// amount is a number that some providers write as a string; ok is false for null, for a
// missing one and for anything else.
type amount struct {
	v  float64
	ok bool
}

func (a *amount) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseFloat(strings.TrimSpace(strings.Trim(string(b), `"`)), 64)
	if err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) {
		*a = amount{v, true}
	}
	return nil
}

// unix reads a time in seconds or milliseconds, 0 when there is none.
func (a amount) unix() int64 {
	switch {
	case !a.ok || a.v <= 0:
		return 0
	case a.v >= 1e11:
		return int64(a.v / 1000)
	}
	return int64(a.v)
}

func money(v float64) string {
	if v = math.Round(v*100) / 100; v < 0 {
		return fmt.Sprintf("-$%.2f", -v)
	}
	return fmt.Sprintf("$%.2f", math.Abs(v)) // no "-0.00"
}

// limit adds a limit of which this percentage is used.
func (q *Quota) limit(name string, used float64, text string, resets int64) {
	used = math.Round(min(max(used, 0), 100)*10) / 10
	q.Parts = append(q.Parts, QuotaPart{Name: name, Used: &used, Text: text, ResetsAt: resets, Out: used >= 100})
}

// balance adds an amount of money.
func (q *Quota) balance(name string, left float64) {
	q.Parts = append(q.Parts, QuotaPart{Name: name, Text: money(left) + " left", Out: left < 0.005})
}

// https://api-docs.deepseek.com/api/get-user-balance
func (q *Quota) readDeepSeek(raw []byte) error {
	var r struct {
		Available bool `json:"is_available"`
		Infos     []struct {
			Currency string `json:"currency"`
			Total    amount `json:"total_balance"`
			Granted  amount `json:"granted_balance"`
			ToppedUp amount `json:"topped_up_balance"`
		} `json:"balance_infos"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	for _, i := range r.Infos {
		in := func(v float64) string {
			if i.Currency == "USD" {
				return money(v)
			}
			return strings.TrimPrefix(money(v), "$") + " " + truncate(i.Currency, 8)
		}
		q.Parts = append(q.Parts, QuotaPart{Name: "Balance", Text: in(i.Total.v) + " left", Out: !r.Available,
			Note: "Topped up " + in(i.ToppedUp.v) + ", granted " + in(i.Granted.v)})
	}
	return nil
}

// https://opencode.ai/docs/console/go
func (q *Quota) readOpenCodeGo(raw []byte) error {
	type meter struct {
		Status  string    `json:"status"`
		Percent amount    `json:"percent"`
		Resets  time.Time `json:"resetsAt"`
	}
	var r struct {
		Usage struct{ Rolling, Weekly, Monthly *meter }
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	for _, m := range []struct {
		name string
		*meter
	}{{"5 hours", r.Usage.Rolling}, {"Week", r.Usage.Weekly}, {"Month", r.Usage.Monthly}} {
		if m.meter == nil {
			continue
		}
		q.limit(m.name, m.Percent.v, "", max(m.Resets.Unix(), 0))
		if m.Status == "rate-limited" {
			q.Parts[len(q.Parts)-1].Out = true
		}
	}
	return nil
}

// readCommandCode reads what Command Code's own CLI asks for its /usage. There is no
// documentation of it, so every part can be missing.
func (q *Quota) readCommandCode(raw []byte) error {
	type window struct {
		Used, Cap amount
		ResetAt   amount
		Exceeded  bool
	}
	var r struct {
		Credits struct {
			Monthly   amount `json:"monthlyCredits"` // what is left of it
			Granted   amount `json:"monthlyCreditsGranted"`
			Purchased amount `json:"purchasedCredits"`
			Free      amount `json:"freeCredits"`
		} `json:"credits"`
		Limits struct{ FiveHour, Weekly *window } `json:"windowLimits"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	for _, w := range []struct {
		name string
		*window
	}{{"5 hours", r.Limits.FiveHour}, {"Week", r.Limits.Weekly}} {
		if w.window == nil || w.Cap.v <= 0 {
			continue
		}
		q.limit(w.name, w.Used.v/w.Cap.v*100, money(max(w.Cap.v-w.Used.v, 0))+" of "+money(w.Cap.v)+" left", w.ResetAt.unix())
		if w.Exceeded {
			q.Parts[len(q.Parts)-1].Out = true
		}
	}
	c := r.Credits
	switch {
	case c.Granted.v > 0:
		q.limit("Month", (c.Granted.v-c.Monthly.v)/c.Granted.v*100, money(c.Monthly.v)+" of "+money(c.Granted.v)+" left", 0)
	case c.Monthly.v > 0 || len(q.Parts) > 0 && c.Monthly.ok:
		q.balance("Month", c.Monthly.v)
	}
	if c.Purchased.v > 0 {
		q.balance("Bought credits", c.Purchased.v)
	}
	if c.Free.v > 0 {
		q.balance("Free credits", c.Free.v)
	}
	if len(q.Parts) == 0 && (c.Monthly.ok || c.Purchased.ok) {
		q.balance("Credits", 0)
	}
	return nil
}

// readMillionSeek reads the tokens of the day, which starts at 00:00 UTC
// (https://100milionseek.top/docs).
func (q *Quota) readMillionSeek(h http.Header) error {
	var limit, left amount
	_ = limit.UnmarshalJSON([]byte(h.Get("x-quota-limit")))
	_ = left.UnmarshalJSON([]byte(h.Get("x-quota-remaining")))
	if limit.v <= 0 || !left.ok {
		return ErrNoQuotaAPI
	}
	midnight := time.Now().UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	q.limit("Day", (limit.v-left.v)/limit.v*100, fmt.Sprintf("%.0fM of %.0fM tokens left", max(left.v, 0)/1e6, limit.v/1e6), midnight.Unix())
	return nil
}

// readZai reads the quota of the GLM Coding Plan. Errors come with HTTP 200.
func (q *Quota) readZai(raw []byte) error {
	var r struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			Level  string `json:"level"`
			Limits []struct {
				Type    string `json:"type"`
				Unit    int    `json:"unit"`
				Number  int    `json:"number"`
				Total   amount `json:"usage"`
				Left    amount `json:"remaining"`
				Percent amount `json:"percentage"`
				Resets  amount `json:"nextResetTime"`
			} `json:"limits"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	if r.Code != 0 && r.Code != http.StatusOK {
		return statusError(r.Code, []byte(cmp.Or(r.Msg, "refused")))
	}
	q.Plan = truncate(r.Data.Level, 30)
	for _, l := range r.Data.Limits {
		name := map[int]string{3: strconv.Itoa(cmp.Or(l.Number, 5)) + " hours", 5: "Month", 6: "Week"}[l.Unit]
		if name == "" || !l.Percent.ok {
			continue
		}
		text := ""
		if l.Total.v > 0 && l.Left.ok {
			text = fmt.Sprintf("%.0f of %.0f left", l.Left.v, l.Total.v)
		}
		if l.Type == "TIME_LIMIT" {
			name = "Web tools, " + strings.ToLower(name)
		}
		q.limit(name, l.Percent.v, text, l.Resets.unix())
	}
	return nil
}

// https://openrouter.ai/docs/api/api-reference/api-keys/get-current-key and
// https://openrouter.ai/docs/api/api-reference/credits/get-credits
func (q *Quota) readOpenRouter(raw, credits []byte) error {
	var acc struct {
		Data struct {
			Total amount `json:"total_credits"`
			Used  amount `json:"total_usage"`
		} `json:"data"`
	}
	if json.Unmarshal(credits, &acc) == nil && acc.Data.Total.ok {
		q.balance("Credits", acc.Data.Total.v-acc.Data.Used.v)
	}
	var r struct {
		Data struct {
			Limit amount `json:"limit"`
			Left  amount `json:"limit_remaining"`
			Reset string `json:"limit_reset"`
			Free  *struct {
				Limit amount `json:"limit"`
				Left  amount `json:"remaining"`
			} `json:"free_model_daily_requests"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	d := r.Data
	if d.Limit.ok {
		name := map[string]string{"daily": "Key limit, day", "weekly": "Key limit, week", "monthly": "Key limit, month"}[d.Reset]
		used := 100.0
		if d.Limit.v > 0 {
			used = (d.Limit.v - d.Left.v) / d.Limit.v * 100
		}
		q.limit(cmp.Or(name, "Key limit"), used, money(d.Left.v)+" of "+money(d.Limit.v)+" left", 0)
	}
	if d.Free != nil && d.Free.Limit.v > 0 {
		q.limit("Free requests, day", (d.Free.Limit.v-d.Free.Left.v)/d.Free.Limit.v*100, fmt.Sprintf("%.0f of %.0f left", d.Free.Left.v, d.Free.Limit.v), 0)
	}
	if len(q.Parts) == 0 { // a key without a limit, and the credit is not told
		return ErrNoQuotaAPI
	}
	return nil
}

// planWindows keeps the windows of the Claude plan as the CLI reported them last.
type planWindows struct {
	sync.Mutex
	token string
	at    time.Time
	parts []QuotaPart
}

var claudePlan planWindows

var claudeWindows = []struct{ id, name string }{
	{"five_hour", "5 hours"}, {"seven_day", "Week"}, {"seven_day_opus", "Week, Opus"}, {"seven_day_sonnet", "Week, Sonnet"},
}

// note reads the CLI's rate_limit_event lines.
func (w *planWindows) note(token string, out []byte, now time.Time) {
	if !bytes.Contains(out, []byte(`"rate_limit_event"`)) {
		return
	}
	cliEvents(out, func(kind string, line []byte) {
		if kind != "rate_limit_event" {
			return
		}
		type window struct {
			Used   amount `json:"utilization"` // 1 is all of it
			Resets amount `json:"resetsAt"`
		}
		var e struct {
			Info struct {
				Status  string            `json:"status"`
				Type    string            `json:"rateLimitType"`
				Resets  amount            `json:"resetsAt"`
				Windows map[string]window `json:"unifiedWindows"`
			} `json:"rate_limit_info"`
		}
		if json.Unmarshal(line, &e) != nil {
			return
		}
		var q Quota
		for _, known := range claudeWindows {
			v, ok := e.Info.Windows[known.id]
			if known.id == e.Info.Type && e.Info.Status == "rejected" {
				v, ok = window{amount{1, true}, e.Info.Resets}, true
			}
			if ok && v.Used.ok {
				q.limit(known.name, v.Used.v*100, "", v.Resets.unix())
			}
		}
		if len(q.Parts) == 0 {
			return
		}
		w.Lock()
		defer w.Unlock()
		w.token, w.at, w.parts = token, now, q.Parts
	})
}

// quota leaves out a window that has started anew since.
func (w *planWindows) quota(token string, now time.Time) (*Quota, error) {
	w.Lock()
	defer w.Unlock()
	q := &Quota{At: w.at.Unix()}
	for _, part := range w.parts {
		if part.ResetsAt == 0 || part.ResetsAt > now.Unix() {
			q.Parts = append(q.Parts, part)
		}
	}
	if w.token != token || len(q.Parts) == 0 {
		return nil, ErrQuotaNotYet
	}
	return q, nil
}
