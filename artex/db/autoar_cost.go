package db

import (
	"context"
	"database/sql"
	"strings"
)

// HuntCost is what the model calls of a hunt cost, worked out from the tokens that each call
// reported and the list price at its hour.
type HuntCost struct {
	USD      float64 `json:"usd"`
	Plan     int     `json:"plan_calls"`     // on the Claude plan, which has a fixed price
	Unpriced int     `json:"unpriced_calls"` // of a model whose price is not known; not in USD
}

type modelPrice struct{ cached, input, output float64 }

// modelPrices are DeepSeek's prices in USD per 1M tokens in its peak hours; at all other times
// a call costs half. Command Code bills the same, Vercel the lower price at all hours, and
// Command Code's MOAT 40% of it. AutoAR names the last two before the model. They are those of internal/brain/usage.go,
// whose test compares them.
var modelPrices = map[string]modelPrice{
	"deepseek-flash":               {0.006, 0.30, 1.20},
	"deepseek-v4-flash":            {0.006, 0.30, 1.20},
	"deepseek-v4-flash-vision-exp": {0.006, 0.30, 1.20},
	"deepseek-v4.1-flash":          {0.006, 0.30, 1.20},
	"deepseek-v4.1-flash-1214":     {0.006, 0.30, 1.20},
	"deepseek-v4-pro":              {0.044, 1.32, 3.96},
}

// openScalePrice is what OpenScale bills for DeepSeek V4.1 Flash at all hours, without a plan
// (openscale.so/pricing, read on 2026-12-30).
var openScalePrice = modelPrice{0.003, 0.06, 0.24}

// peakSQL is true for a call in DeepSeek's peak hours: 01:00-04:00 and 06:00-10:00 UTC from
// Monday to Friday.
const peakSQL = `(EXTRACT(ISODOW FROM ts AT TIME ZONE 'UTC') < 6 AND EXTRACT(HOUR FROM ts AT TIME ZONE 'UTC') IN (1,2,3,6,7,8,9))`

// add counts calls of one model. input holds the cached tokens too.
func (c *HuntCost) add(model string, peak bool, calls int, input, cached, output float64) {
	onPlan := strings.HasPrefix(model, "claude-") // sold by the call it has its seller in front
	by, _, _ := strings.Cut(model, "/")
	model = strings.ToLower(model[strings.LastIndexByte(model, '/')+1:])
	price, known := modelPrices[model]
	if by == "openscale" {
		price, known, peak = openScalePrice, model == "deepseek-v4.1-flash", true
	}
	switch {
	case onPlan:
		c.Plan += calls
	case by == "openscale-plan" || strings.HasSuffix(model, "-free") || strings.HasSuffix(model, ":free"):
	case !known:
		c.Unpriced += calls
	default:
		usd := (cached*price.cached + (input-cached)*price.input + output*price.output) / 1e6
		if !peak || by == "vercel" {
			usd /= 2
		}
		if by == "moat" {
			usd *= 0.4
		}
		c.USD += usd
	}
}

// HuntCosts is the cost of every hunt by its number. A call that failed before it used a
// token cost nothing.
func (d *DB) HuntCosts(ctx context.Context) (map[string]HuntCost, error) {
	if d == nil {
		return nil, nil
	}
	type row struct {
		task, model           string
		peak                  bool
		calls                 int
		input, cached, output float64
	}
	rows, err := queryListContext(ctx, d, func(rows *sql.Rows) (r row, err error) {
		err = rows.Scan(&r.task, &r.model, &r.peak, &r.calls, &r.input, &r.cached, &r.output)
		return r, err
	}, `SELECT task_id, COALESCE(model,''), `+peakSQL+`, count(*), sum(input_tokens)::float8, sum(LEAST(cache_read, input_tokens))::float8, sum(output_tokens)::float8
FROM llm_usage WHERE task_id<>'' AND input_tokens+output_tokens>0 GROUP BY 1,2,3`)
	if err != nil {
		return nil, err
	}
	costs := map[string]HuntCost{}
	for _, r := range rows {
		c := costs[r.task]
		c.add(r.model, r.peak, r.calls, r.input, r.cached, r.output)
		costs[r.task] = c
	}
	return costs, nil
}
