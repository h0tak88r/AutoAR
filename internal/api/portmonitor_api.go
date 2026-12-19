package api

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/portmonitor"
	naabutool "github.com/h0tak88r/AutoAR/internal/tools/naabu"
)

// ─────────────────────────────────────────────────────────────────────────────
// Port monitor — a domain (plus its known live subdomains), host or IP whose
// open ports are scanned every 6/12/24h. The scanning, diffing and alerting
// live in internal/scanner/portmonitor; members use it like the admin.
// ─────────────────────────────────────────────────────────────────────────────

// registerPortMonitorRoutes adds the port-monitor endpoints to the /api group.
func registerPortMonitorRoutes(g *gin.RouterGroup) {
	g.GET("/monitor/port-targets", apiPortMonitorTargets)
	g.POST("/monitor/port-targets", apiPostPortMonitorTarget)
	g.GET("/monitor/port-targets/:id/ports", apiPortMonitorTargetPorts)
	g.POST("/monitor/port-targets/:id/scan", apiScanPortMonitorTarget)
	g.POST("/monitor/port-targets/:id/pause", apiPausePortMonitorTarget)
	g.POST("/monitor/port-targets/:id/resume", apiResumePortMonitorTarget)
	g.DELETE("/monitor/port-targets/:id", apiDeletePortMonitorTarget)
}

// StartPortMonitor starts the port-monitor scheduler (one scan at a time).
func StartPortMonitor() { portmonitor.Start() }

// portMonitorTargetView is a target plus what the scheduler is doing with it.
type portMonitorTargetView struct {
	*db.PortMonitorTarget
	Scanning bool  `json:"scanning"`
	Queued   bool  `json:"queued"`
	HostCap  int   `json:"host_cap"`
	Now      int64 `json:"now"`
}

func portMonitorView(t *db.PortMonitorTarget, st portmonitor.Status, now int64) portMonitorTargetView {
	v := portMonitorTargetView{PortMonitorTarget: t, HostCap: portmonitor.HostCap, Now: now}
	if st.Scanning != nil && st.Scanning.TargetID == t.ID {
		v.Scanning = true
	}
	for _, q := range st.Queued {
		if q == t.ID {
			v.Queued = true
		}
	}
	return v
}

func parsePortMonitorID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid port monitor id"})
		return 0, false
	}
	return id, true
}

// portMonitorTargetOr404 loads the target or answers 404/500.
func portMonitorTargetOr404(c *gin.Context, id int64) (*db.PortMonitorTarget, bool) {
	t, err := db.GetPortMonitorTarget(id)
	if errors.Is(err, db.ErrPortMonitorNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return nil, false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, false
	}
	return t, true
}

// GET /api/monitor/port-targets
func apiPortMonitorTargets(c *gin.Context) {
	targets, err := db.ListPortMonitorTargets()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	st := portmonitor.CurrentStatus()
	now := time.Now().UTC().Unix()
	out := make([]portMonitorTargetView, 0, len(targets))
	for _, t := range targets {
		out = append(out, portMonitorView(t, st, now))
	}
	c.JSON(http.StatusOK, gin.H{
		"targets":   out,
		"total":     len(out),
		"scanning":  st.Scanning,
		"queued":    st.Queued,
		"host_cap":  portmonitor.HostCap,
		"intervals": portmonitor.AllowedIntervals,
	})
}

// POST /api/monitor/port-targets — add a target (or change the settings of
// one that exists). A new running target is due at once: its first run sets
// the baseline.
func apiPostPortMonitorTarget(c *gin.Context) {
	var body struct {
		Target            string `json:"target"`
		IntervalSeconds   int    `json:"interval_seconds"`
		IncludeSubdomains *bool  `json:"include_subdomains"`
		TopPorts          string `json:"top_ports"`
		Start             *bool  `json:"start"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	target, kind, err := portmonitor.NormalizeTarget(body.Target)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	interval := body.IntervalSeconds
	if interval == 0 {
		interval = portmonitor.DefaultIntervalSeconds
	}
	if !portmonitor.ValidInterval(interval) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "interval must be 6, 12 or 24 hours (21600, 43200 or 86400 seconds)"})
		return
	}
	top, err := naabutool.NormalizeTopPorts(body.TopPorts)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	includeSubs := kind != portmonitor.KindIP
	if body.IncludeSubdomains != nil && kind != portmonitor.KindIP {
		includeSubs = *body.IncludeSubdomains
	}
	start := body.Start == nil || *body.Start
	t, created, err := db.AddPortMonitorTarget(db.PortMonitorTarget{
		Target: target, Kind: kind, IncludeSubdomains: includeSubs, TopPorts: top,
		IntervalSeconds: interval, IsRunning: start, CreatedBy: currentUsername(c),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if start {
		portmonitor.Kick()
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"created": created,
		"target":  portMonitorView(t, portmonitor.CurrentStatus(), time.Now().UTC().Unix()),
	})
}

// portMonitorPortView is one port as the dashboard shows it.
type portMonitorPortView struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	Service   string `json:"service,omitempty"` // the usual service on this port, not a detected banner
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	ClosedAt  int64  `json:"closed_at,omitempty"`
	New       bool   `json:"new"`
}

type portMonitorHostView struct {
	Host      string                `json:"host"`
	FirstSeen int64                 `json:"first_seen"`
	LastSeen  int64                 `json:"last_seen"`
	New       int                   `json:"new"`
	Ports     []portMonitorPortView `json:"ports"`
	Closed    []portMonitorPortView `json:"closed"`
}

// groupPortMonitorHosts groups a target's ports by host: open ports as Ports,
// ports that closed in the latest run as Closed. Hosts with a newly opened
// port come first, then hosts in name order.
func groupPortMonitorHosts(ports []db.PortMonitorPort, lastRunAt int64) []portMonitorHostView {
	byHost := map[string]*portMonitorHostView{}
	var order []string
	for _, p := range ports {
		h := byHost[p.Host]
		if h == nil {
			h = &portMonitorHostView{Host: p.Host, Ports: []portMonitorPortView{}, Closed: []portMonitorPortView{}}
			byHost[p.Host] = h
			order = append(order, p.Host)
		}
		pv := portMonitorPortView{
			Port: p.Port, Protocol: p.Protocol, Service: portmonitor.ServiceName(p.Port),
			FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, ClosedAt: p.ClosedAt, New: p.IsNew && p.ClosedAt == 0,
		}
		if p.ClosedAt != 0 {
			if lastRunAt > 0 && p.ClosedAt >= lastRunAt {
				h.Closed = append(h.Closed, pv)
			}
			continue
		}
		h.Ports = append(h.Ports, pv)
		if pv.New {
			h.New++
		}
		if h.FirstSeen == 0 || p.FirstSeen < h.FirstSeen {
			h.FirstSeen = p.FirstSeen
		}
		if p.LastSeen > h.LastSeen {
			h.LastSeen = p.LastSeen
		}
	}
	out := make([]portMonitorHostView, 0, len(order))
	for _, name := range order {
		if h := byHost[name]; len(h.Ports)+len(h.Closed) > 0 {
			out = append(out, *h)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].New > 0) != (out[j].New > 0) {
			return out[i].New > 0
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// GET /api/monitor/port-targets/:id/ports — the hosts of a target with their
// open ports, and the ports that closed in the latest run.
func apiPortMonitorTargetPorts(c *gin.Context) {
	id, ok := parsePortMonitorID(c)
	if !ok {
		return
	}
	t, ok := portMonitorTargetOr404(c, id)
	if !ok {
		return
	}
	ports, err := db.PortMonitorPortsForView(id, t.LastRunAt)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	hosts := groupPortMonitorHosts(ports, t.LastRunAt)
	closed := 0
	for _, h := range hosts {
		closed += len(h.Closed)
	}
	c.JSON(http.StatusOK, gin.H{
		"target":       portMonitorView(t, portmonitor.CurrentStatus(), time.Now().UTC().Unix()),
		"hosts":        hosts,
		"open_ports":   t.OpenPorts,
		"closed_ports": closed,
	})
}

// POST /api/monitor/port-targets/:id/scan — queue a run now (even when the
// target is paused). Runs are one at a time, so it may wait for another.
func apiScanPortMonitorTarget(c *gin.Context) {
	id, ok := parsePortMonitorID(c)
	if !ok {
		return
	}
	t, ok := portMonitorTargetOr404(c, id)
	if !ok {
		return
	}
	if !portmonitor.RequestRun(id) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "queued": false, "scanning": true,
			"message": t.Target + " is being scanned right now."})
		return
	}
	st := portmonitor.CurrentStatus()
	msg := "Scan of " + t.Target + " starts now."
	if st.Scanning != nil && st.Scanning.TargetID != id {
		msg = "Scan of " + t.Target + " is queued: it starts after the scan of " + st.Scanning.Target + " finishes."
	}
	if !st.DaemonRunning {
		msg = "Scan of " + t.Target + " is queued; the port-monitor scheduler is not running on this server."
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "queued": true, "message": msg})
}

// POST /api/monitor/port-targets/:id/pause
func apiPausePortMonitorTarget(c *gin.Context) {
	setPortMonitorRunning(c, false)
}

// POST /api/monitor/port-targets/:id/resume — a target whose run came due
// while it was paused runs on the scheduler's next pass.
func apiResumePortMonitorTarget(c *gin.Context) {
	setPortMonitorRunning(c, true)
}

func setPortMonitorRunning(c *gin.Context, running bool) {
	id, ok := parsePortMonitorID(c)
	if !ok {
		return
	}
	if _, ok := portMonitorTargetOr404(c, id); !ok {
		return
	}
	if err := db.SetPortMonitorRunning(id, running); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if running {
		portmonitor.Kick()
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "running": running})
}

// DELETE /api/monitor/port-targets/:id — remove the target and its ports
// (its change history stays in monitor_changes).
func apiDeletePortMonitorTarget(c *gin.Context) {
	id, ok := parsePortMonitorID(c)
	if !ok {
		return
	}
	if _, ok := portMonitorTargetOr404(c, id); !ok {
		return
	}
	portmonitor.Forget(id)
	if err := db.DeletePortMonitorTarget(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
