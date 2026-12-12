package api

// HackerOne program metrics: payout table, average/top bounty, response
// efficiency and response times, resolved-report count. They come from the
// public GraphQL `team` object (the same numbers the program page shows; the
// SLA averages are hours — "2" renders as "2 hours", "1905" as "2 months, 2
// weeks"). Private programs return no team anonymously, so those retry once
// with a stored H1 web session. A slow background pass keeps every H1
// program's row under a day old; the program drawer refreshes one on demand.

import (
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/tidwall/gjson"
)

const h1TeamMetricsQuery = `query TeamMetrics($handle: String!) { team(handle: $handle) { handle currency offers_bounties resolved_report_count response_efficiency_percentage minimum_bounty_table_value maximum_bounty_table_value average_bounty_lower_amount average_bounty_upper_amount top_bounty_lower_amount top_bounty_upper_amount bounty_table { bounty_table_rows(first: 50) { nodes { low medium high critical } } } most_recent_sla_snapshot { average_time_to_first_program_response average_time_to_report_triage average_time_to_bounty_awarded average_time_to_report_resolved } } }`

const (
	programMetricsMaxAge   = 24 * time.Hour
	programMetricsPassGap  = 6 * time.Hour
	programMetricsPace     = 2500 * time.Millisecond
	programMetricsBootWait = 3 * time.Minute
)

var (
	// Seams for tests.
	h1MetricsAnonPost = func(body string) (string, int, error) {
		req, err := http.NewRequest("POST", h1GraphQLURL, strings.NewReader(body))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
		if err != nil {
			return "", 0, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), resp.StatusCode, err
	}
	h1MetricsSessionPost = func(body string) (string, int, error) {
		sess := firstH1PolicySession()
		if sess == nil {
			return "", 0, nil
		}
		return h1GQL(sess, body)
	}
	metricsFetchMu sync.Mutex
)

// parseH1TeamMetrics turns a TeamMetrics response into stored metrics; ok is
// false when the team is absent (private without access, or unknown handle).
func parseH1TeamMetrics(handle, raw string) (db.ProgramMetrics, bool) {
	t := gjson.Get(raw, "data.team")
	if !t.Exists() || t.Type == gjson.Null {
		return db.ProgramMetrics{}, false
	}
	m := db.ProgramMetrics{Platform: "h1", Handle: handle, Source: "h1-graphql", Currency: strings.ToUpper(t.Get("currency").Str)}
	m.BountyMin = t.Get("minimum_bounty_table_value").Float()
	m.BountyMax = t.Get("maximum_bounty_table_value").Float()
	m.AvgBountyLow = t.Get("average_bounty_lower_amount").Float()
	m.AvgBountyHigh = t.Get("average_bounty_upper_amount").Float()
	m.TopBountyLow = t.Get("top_bounty_lower_amount").Float()
	m.TopBountyHigh = t.Get("top_bounty_upper_amount").Float()
	var table db.BountyTable
	for _, row := range t.Get("bounty_table.bounty_table_rows.nodes").Array() {
		table.Low = maxF(table.Low, row.Get("low").Float())
		table.Medium = maxF(table.Medium, row.Get("medium").Float())
		table.High = maxF(table.High, row.Get("high").Float())
		table.Critical = maxF(table.Critical, row.Get("critical").Float())
	}
	if table != (db.BountyTable{}) {
		m.BountyTable = &table
		if m.BountyMax == 0 {
			m.BountyMax = table.Critical
		}
	}
	fptr := func(v gjson.Result) *float64 {
		if v.Exists() && v.Type == gjson.Number {
			f := v.Float()
			return &f
		}
		return nil
	}
	m.ResponseEfficiency = fptr(t.Get("response_efficiency_percentage"))
	// A 0 average is what H1 returns when it has no data for the window
	// (e.g. 39% efficiency with a "0 h" first response), so only positive
	// averages are kept.
	hours := func(v gjson.Result) *float64 {
		if p := fptr(v); p != nil && *p > 0 {
			return p
		}
		return nil
	}
	sla := t.Get("most_recent_sla_snapshot")
	m.FirstResponseHours = hours(sla.Get("average_time_to_first_program_response"))
	m.TriageHours = hours(sla.Get("average_time_to_report_triage"))
	m.BountyHours = hours(sla.Get("average_time_to_bounty_awarded"))
	m.ResolutionHours = hours(sla.Get("average_time_to_report_resolved"))
	if v := t.Get("resolved_report_count"); v.Exists() && v.Type == gjson.Number {
		n := int(v.Int())
		m.ResolvedReports = &n
	}
	return m, true
}

func maxF(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

// fetchH1ProgramMetrics reads one program's metrics (anonymous first, then
// the stored web session for private programs) and stores them.
func fetchH1ProgramMetrics(handle string) (db.ProgramMetrics, bool) {
	if !validProgramHandle(handle) {
		return db.ProgramMetrics{}, false
	}
	metricsFetchMu.Lock()
	defer metricsFetchMu.Unlock()
	body := h1Body("TeamMetrics", h1TeamMetricsQuery, map[string]any{"handle": handle})
	raw, status, err := h1MetricsAnonPost(body)
	m, ok := db.ProgramMetrics{}, false
	if err == nil && status == http.StatusOK {
		m, ok = parseH1TeamMetrics(handle, raw)
	}
	if !ok {
		if raw2, status2, err2 := h1MetricsSessionPost(body); err2 == nil && status2 == http.StatusOK && !h1SessionDead(raw2, status2) {
			m, ok = parseH1TeamMetrics(handle, raw2)
		}
	}
	if !ok {
		return db.ProgramMetrics{}, false
	}
	m.FetchedAt = time.Now().Unix()
	if err := db.SaveProgramMetrics(m); err != nil {
		utils.GetLogger().Infof("[WARN] storing H1 metrics for %s: %v", handle, err)
	}
	invalidateTypeIndex()
	return m, true
}

func invalidateTypeIndex() {
	typeIndexMu.Lock()
	typeIndexAt = time.Time{}
	typeIndexMu.Unlock()
}

// h1HandlesDueForMetrics lists cached H1 programs whose metrics are missing or
// older than programMetricsMaxAge, oldest first.
func h1HandlesDueForMetrics(programs []ProgramSummary, ages map[string]int64, now time.Time) []string {
	type due struct {
		handle string
		at     int64
	}
	var list []due
	seen := map[string]bool{}
	for _, p := range programs {
		if p.Platform != "h1" || p.Handle == "" {
			continue
		}
		h := strings.ToLower(p.Handle)
		if seen[h] {
			continue
		}
		seen[h] = true
		at := ages["h1|"+h]
		if at > 0 && now.Sub(time.Unix(at, 0)) < programMetricsMaxAge {
			continue
		}
		list = append(list, due{h, at})
	}
	// Never-fetched first, then oldest.
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].at < list[j-1].at; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d.handle
	}
	return out
}

func runProgramMetricsPass() {
	payload, ok := loadProgramsCache()
	if !ok {
		return
	}
	ages, err := db.ProgramMetricsAge()
	if err != nil {
		utils.GetLogger().Infof("[WARN] program metrics pass: %v", err)
		return
	}
	handles := h1HandlesDueForMetrics(payload.Programs, ages, time.Now())
	if len(handles) == 0 {
		return
	}
	got := 0
	for _, h := range handles {
		if _, ok := fetchH1ProgramMetrics(h); ok {
			got++
		}
		time.Sleep(programMetricsPace)
	}
	utils.GetLogger().Infof("[INFO] Program metrics: refreshed %d/%d HackerOne program(s)", got, len(handles))
}

// StartProgramMetricsCollector keeps H1 program metrics fresh. Set
// PROGRAM_METRICS=off to disable.
func StartProgramMetricsCollector() {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("PROGRAM_METRICS")), "off") {
		return
	}
	go func() {
		defer utils.RecoverPanic("program-metrics")
		time.Sleep(programMetricsBootWait)
		for {
			utils.GuardedRun("program-metrics:pass", runProgramMetricsPass)
			time.Sleep(programMetricsPassGap)
		}
	}()
}
