package server

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Traffic retention deletes recorded exchanges older than the configured
// window. Bound finding evidence lives in the evidence store and is not
// touched. 0 (the default) keeps traffic forever.
const (
	settingTrafficRetentionDays = "traffic_retention_days"
	maxTrafficRetentionDays     = 36500 // 100 years; keeps day arithmetic sane
	trafficRetentionInterval    = time.Hour
)

// trafficRetentionDays reads the stored window. Missing, unparseable or
// out-of-range values disable retention rather than guess.
func trafficRetentionDays(pg *db.DB) int {
	v, ok, err := pg.GetSetting(settingTrafficRetentionDays)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > maxTrafficRetentionDays {
		return 0
	}
	return n
}

func trafficRetentionCutoff(days int, now time.Time) int64 {
	return now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
}

// sweepTrafficRetention applies the stored window once; it is a no-op when
// retention is off or the traffic store is not running.
func (s *Server) sweepTrafficRetention(now time.Time) {
	tr := s.m.Traffic()
	if tr == nil {
		return
	}
	days := trafficRetentionDays(s.m.pg)
	if days <= 0 {
		return
	}
	cutoff := trafficRetentionCutoff(days, now)
	if cutoff <= 0 {
		// A window longer than the Unix epoch cannot select a recorded
		// exchange; treat it as a no-op, not a failed sweep.
		return
	}
	n, err := tr.DeleteOlderThan(cutoff)
	if err != nil {
		slog.Error("[traffic] retention sweep failed", "days", days, "err", err)
		return
	}
	if n > 0 {
		slog.Info("[traffic] retention sweep deleted exchanges", "deleted", n, "days", days)
	}
}

// runTrafficRetention applies retention at startup and then hourly, so a
// restart enforces a newly shortened window without waiting for the ticker.
func (s *Server) runTrafficRetention(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	sweep := func(now time.Time) {
		s.sweepTrafficRetention(now)
		if s.autoar != nil {
			s.sweepAutoAR(ctx, now, huntTrafficMax)
		}
	}
	sweep(time.Now())
	ticker := time.NewTicker(trafficRetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			sweep(now)
		}
	}
}

// pruneTrafficRetention runs the configured sweep now (the Settings page's
// "Prune now") and reports how many exchanges were removed.
func (s *Server) pruneTrafficRetention(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	days := trafficRetentionDays(s.m.pg)
	if days <= 0 {
		writeErr(w, 400, "traffic retention is disabled (set traffic_retention_days)")
		return
	}
	cutoff := trafficRetentionCutoff(days, time.Now())
	if cutoff <= 0 {
		// Accepted window, but no exchange can be older than the epoch.
		writeJSON(w, 200, map[string]any{"deleted": 0, "days": days})
		return
	}
	n, err := tr.DeleteOlderThan(cutoff)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "days": days})
}
