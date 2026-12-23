package api

// AI spend analytics for the Overview page: what every model call cost,
// metered from the provider's own token counts (see brain/usage.go), plus the
// quota that is left where the provider tells it.

import (
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func init() {
	brain.SetUsageSink(func(u brain.Usage) {
		err := db.InsertAIUsage(db.AIUsageRow{
			TS: u.Time.Unix(), Provider: u.Provider, Model: u.Model, Feature: u.Feature,
			PromptTokens: int64(u.PromptTokens), CacheHitTokens: int64(u.CacheHitTokens),
			CompletionTokens: int64(u.CompletionTokens), ReasoningTokens: int64(u.ReasoningTokens),
			LatencyMS: u.LatencyMS, OK: u.OK, Error: u.Error, CostUSD: u.CostUSD, Priced: u.Priced,
		})
		if err != nil {
			log.Printf("[ai-usage] record failed: %v", err)
		}
	})
}

// today is when the viewer's day began and their offset east of UTC, in seconds.
// JS getTimezoneOffset (?tz=) is minutes WEST of UTC (Cairo summer = -180).
func today(c *gin.Context, now time.Time) (start, tz int64) {
	tzMin, _ := strconv.Atoi(c.DefaultQuery("tz", "0"))
	if tzMin < -14*60 || tzMin > 14*60 {
		tzMin = 0
	}
	tz = int64(-tzMin) * 60
	return ((now.Unix()+tz)/86400)*86400 - tz, tz
}

// apiAIUsage (GET /api/ai/usage?tz=<JS getTimezoneOffset minutes>).
func apiAIUsage(c *gin.Context) {
	now := time.Now()
	todayStart, tz := today(c, now)

	windows := map[string]int64{
		"today": todayStart,
		"7d":    now.Add(-7 * 24 * time.Hour).Unix(),
		"30d":   now.Add(-30 * 24 * time.Hour).Unix(),
		"all":   0,
	}
	totals := gin.H{}
	for k, since := range windows {
		t, err := db.AIUsageSince(since)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		totals[k] = t
	}
	daily, err := db.AIUsageDaily(30, tz, now)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	byFeature, _ := db.AIUsageBy("feature", windows["30d"])
	byModel, _ := db.AIUsageBy("model", windows["30d"])
	first, _ := db.AIUsageFirstTS()

	p := brain.Active()
	resp := gin.H{
		"provider":       gin.H{"id": p.ID, "name": p.Name, "model": p.Model(), "configured": p.Configured()},
		"totals":         totals,
		"daily":          daily,
		"by_feature":     byFeature,
		"by_model":       byModel,
		"tracking_since": first,
	}
	if p.ID == "deepseek" {
		pricing := gin.H{"source": brain.PricingSource, "checked": brain.PricingChecked, "peak_now": brain.DeepSeekPeakAt(now)}
		if price, ok := brain.DeepSeekPrice(p.Model(), now); ok {
			pricing["model"] = p.Model()
			pricing["now"] = price
		}
		resp["pricing"] = pricing
	}
	if p.Configured() {
		resp["quota"] = quotaOf(c.Request.Context(), p)
	}
	c.JSON(http.StatusOK, resp)
}
