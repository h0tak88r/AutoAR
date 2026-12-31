package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

type llmTimingSummary struct {
	Calls   int      `json:"calls"`
	Samples int      `json:"ttft_samples"`
	Errors  int      `json:"errors"`
	P50     *float64 `json:"p50_ms"`
	P95     *float64 `json:"p95_ms"`
	Average *float64 `json:"average_ms"`
}

type modelTiming struct {
	Model string `json:"model"`
	llmTimingSummary
}

func summarizeTimings(items []db.LLMCallTiming) llmTimingSummary {
	out := llmTimingSummary{Calls: len(items)}
	values := make([]float64, 0, len(items))
	var total float64
	for _, item := range items {
		if item.Status == "error" {
			out.Errors++
		}
		if item.TTFTMs != nil && *item.TTFTMs >= 0 {
			ms := float64(*item.TTFTMs)
			values = append(values, ms)
			total += ms
		}
	}
	if len(values) == 0 {
		return out
	}
	slices.Sort(values)
	out.Samples = len(values)
	// Linear interpolation between the two adjacent ranked samples.
	percentile := func(p float64) *float64 {
		rank := p * float64(len(values)-1)
		lo := int(rank)
		hi := min(lo+1, len(values)-1)
		v := values[lo] + (values[hi]-values[lo])*(rank-float64(lo))
		return &v
	}
	avg := total / float64(len(values))
	out.P50, out.P95, out.Average = percentile(.50), percentile(.95), &avg
	return out
}

// GET /api/llm/telemetry samples the usage ledger, even when recording
// message bodies is disabled. All summaries describe exactly the returned rows.
func (s *Server) llmTelemetry(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["hours"]) > 1 || len(q["task_id"]) > 1 {
		writeErr(w, 400, "invalid telemetry query")
		return
	}
	hours := 1
	if q.Has("hours") {
		switch q.Get("hours") {
		case "1", "6", "24":
			hours, _ = strconv.Atoi(q.Get("hours"))
		default:
			writeErr(w, 400, "hours must be 1, 6 or 24")
			return
		}
	}
	task := q.Get("task_id")
	if q.Has("task_id") {
		id, err := strconv.ParseInt(task, 10, 64)
		if err != nil || id <= 0 || strconv.FormatInt(id, 10) != task {
			writeErr(w, 400, "invalid task_id")
			return
		}
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	items, at, err := pg.RecentLLMTimings(ctx, hours, task)
	if err != nil {
		writeErr(w, 503, "model telemetry temporarily unavailable")
		return
	}
	byModel := map[string][]db.LLMCallTiming{}
	for _, item := range items {
		byModel[item.Model] = append(byModel[item.Model], item)
	}
	groups := make([]modelTiming, 0, len(byModel))
	for model, calls := range byModel {
		groups = append(groups, modelTiming{model, summarizeTimings(calls)})
	}
	slices.SortFunc(groups, func(a, b modelTiming) int {
		if a.Calls != b.Calls {
			return b.Calls - a.Calls
		}
		return strings.Compare(a.Model, b.Model)
	})
	writeJSON(w, 200, map[string]any{
		"items": items, "summary": summarizeTimings(items), "providers": groups,
		"hours": hours, "sample_limit": db.LLMTimingSampleLimit, "sampled_at": at,
		"ttft_definition": "Milliseconds from call start to first non-empty text, thinking or tool output in a stream",
	})
}
