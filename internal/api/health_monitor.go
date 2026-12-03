package api

// Self health monitor. The app watches its own vitals — database reachability,
// free disk and memory pressure — rather than trying to reach a public URL that
// a DDoS-blocked VPS may not even answer on. GET /api/health/detailed serves the
// same snapshot to Settings ▸ System; the background loop alerts Discord (and
// the dashboard bell) when a threshold is crossed, at most once an hour.

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
)

const (
	// healthCheckEvery is how often the loop samples the system.
	healthCheckEvery = 5 * time.Minute
	// healthAlertEvery rate-limits alerts so a disk that stays full does not
	// post to Discord every five minutes.
	healthAlertEvery = time.Hour
	// healthMinDiskGB is the free-disk floor.
	healthMinDiskGB = 1.0
	// healthMaxMemoryPct is the memory-pressure ceiling.
	healthMaxMemoryPct = 90.0
	// healthAlertKey stores the unix time of the last alert.
	healthAlertKey = "health_last_alert_unix"
)

// HealthDetailed is the machine-readable health snapshot.
type HealthDetailed struct {
	DBConnected   bool     `json:"db_connected"`
	DiskFreeGB    float64  `json:"disk_free_gb"`
	DiskTotalGB   float64  `json:"disk_total_gb"`
	DiskUsedPct   float64  `json:"disk_used_pct"`
	MemoryUsedPct float64  `json:"memory_used_pct"`
	MemoryTotalGB float64  `json:"memory_total_gb"`
	UptimeSeconds int64    `json:"uptime_seconds"`
	Version       string   `json:"version"`
	Status        string   `json:"status"`
	Warnings      []string `json:"warnings"`
	CheckedAt     string   `json:"checked_at"`
}

// moneyOrHealthDBPing runs the cheapest possible round-trip against the
// settings table. A missing key is a successful ping — an error means the
// database is unreachable.
func healthDBPing() bool {
	_, err := db.GetSetting("__health_ping")
	return err == nil
}

// healthCollect gathers one snapshot. Every probe is best-effort: a failed
// gopsutil call reports zero rather than failing the whole snapshot, so the
// endpoint always answers while the process is up.
func healthCollect() HealthDetailed {
	h := HealthDetailed{
		Version:   version.Version,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Warnings:  []string{},
	}
	h.DBConnected = healthDBPing()

	if du, err := disk.Usage("/"); err == nil {
		h.DiskFreeGB = round2dp(float64(du.Free) / (1 << 30))
		h.DiskTotalGB = round2dp(float64(du.Total) / (1 << 30))
		h.DiskUsedPct = round2dp(du.UsedPercent)
	} else {
		h.Warnings = append(h.Warnings, "disk usage unavailable: "+err.Error())
	}

	if vm, err := mem.VirtualMemory(); err == nil {
		h.MemoryUsedPct = round2dp(vm.UsedPercent)
		h.MemoryTotalGB = round2dp(float64(vm.Total) / (1 << 30))
	} else {
		h.Warnings = append(h.Warnings, "memory usage unavailable: "+err.Error())
	}

	h.UptimeSeconds = int64(time.Since(apiProcessStart).Seconds())

	switch {
	case !h.DBConnected:
		h.Status = "critical"
		h.Warnings = append(h.Warnings, "database unreachable")
	case h.DiskFreeGB > 0 && h.DiskFreeGB < healthMinDiskGB:
		h.Status = "critical"
		h.Warnings = append(h.Warnings, fmt.Sprintf("low disk: %.2f GB free", h.DiskFreeGB))
	case h.MemoryUsedPct > healthMaxMemoryPct:
		h.Status = "degraded"
		h.Warnings = append(h.Warnings, fmt.Sprintf("high memory: %.1f%% used", h.MemoryUsedPct))
	default:
		h.Status = "healthy"
	}
	return h
}

func round2dp(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

// GET /api/health/detailed — admin-gated snapshot for Settings ▸ System.
// Always 200 while the process serves requests: the verdict lives in `status`
// (healthy / degraded / critical) so the dashboard can render it instead of
// treating a critical snapshot as a failed request.
func apiHealthDetailed(c *gin.Context) {
	h := healthCollect()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, h)
}

// StartHealthMonitor samples the system shortly after boot and then every few
// minutes, alerting when something crosses a threshold.
func StartHealthMonitor() {
	utils.SafeGo("health:monitor", func() {
		time.Sleep(3 * time.Minute)
		for {
			runHealthCheck()
			time.Sleep(healthCheckEvery)
		}
	})
}

// runHealthCheck logs warnings and raises a rate-limited alert when unhealthy.
func runHealthCheck() {
	h := healthCollect()
	if h.Status == "healthy" {
		return
	}
	log.Printf("[health] %s: %s (db=%v disk_free=%.2fGB mem=%.1f%%)",
		h.Status, strings.Join(h.Warnings, "; "), h.DBConnected, h.DiskFreeGB, h.MemoryUsedPct)

	if !healthAlertAllowed() {
		return
	}

	msg := fmt.Sprintf("[HEALTH] **AutoAR %s**\n**Issues:** %s\n**DB:** %s · **Disk free:** %.2f GB · **Memory:** %.1f%%\n**Uptime:** %s · **Version:** %s",
		strings.ToUpper(h.Status),
		strings.Join(h.Warnings, "; "),
		map[bool]string{true: "connected", false: "UNREACHABLE"}[h.DBConnected],
		h.DiskFreeGB, h.MemoryUsedPct, fmtUptime(h.UptimeSeconds), h.Version)
	if err := utils.SendPurposeWebhookErr("monitoring", msg); err != nil {
		log.Printf("[health] alert webhook failed: %v", err)
	}
	if err := db.CreateNotification(db.Notification{
		Kind:  "health",
		Title: "System health: " + h.Status,
		Body:  strings.Join(h.Warnings, "; "),
		Link:  "/settings",
	}); err != nil {
		log.Printf("[health] alert notification failed: %v", err)
	}
	_ = db.SetSetting(healthAlertKey, strconv.FormatInt(time.Now().Unix(), 10))
}

// healthAlertAllowed reports whether the hourly alert cooldown has passed.
func healthAlertAllowed() bool {
	raw := strings.TrimSpace(db.GetSettingOr(healthAlertKey, ""))
	if raw == "" {
		return true
	}
	last, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || last <= 0 {
		return true
	}
	return time.Since(time.Unix(last, 0)) >= healthAlertEvery
}

// fmtUptime renders a duration as "3d 4h", "4h 12m" or "12m".
func fmtUptime(secs int64) string {
	if secs <= 0 {
		return "0m"
	}
	d := time.Duration(secs) * time.Second
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	mins := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	default:
		return fmt.Sprintf("%dm", mins)
	}
}
