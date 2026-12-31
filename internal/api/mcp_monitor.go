package api

import (
	"fmt"
	"log"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/huntermonitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/jsmonitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/monitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/portmonitor"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomainmonitor"
	naabutool "github.com/h0tak88r/AutoAR/internal/tools/naabu"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// mcpMonitorTargets is the single handler behind the monitor_targets MCP tool.
// It covers all four daemons on the Monitor page — subdomain, port, hunter
// (HackerOne username tracking) and url (page-change watch) — selected by the
// `kind` argument (default "subdomain" for backward compatibility). Mutating
// actions mirror the UI handlers: add/resume also mark the target running and
// wake its daemon so a target created over MCP actually starts checking.
//
// action is one of list | add | remove | pause | resume; the alias layer in
// mcp_server.go already restricts the advertised surface to those.
func mcpMonitorTargets(role, action string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getInt := func(k string, def int) int {
		if f, ok := args[k].(float64); ok {
			return int(f)
		}
		return def
	}
	// getBool returns (value, present); it accepts a JSON bool or the strings
	// "true"/"false" (the AI agent sometimes passes flags as strings).
	getBool := func(k string) (bool, bool) {
		switch v := args[k].(type) {
		case bool:
			return v, true
		case string:
			switch strings.TrimSpace(strings.ToLower(v)) {
			case "true", "1", "yes":
				return true, true
			case "false", "0", "no":
				return false, true
			}
		}
		return false, false
	}

	// changes is kind-independent: the recent change feed the Monitor page shows.
	if action == "changes" {
		rows, err := db.ListMonitorChanges(getStr("domain"), getInt("limit", 50))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(rows))
	}

	kind := strings.TrimSpace(strings.ToLower(getStr("kind")))
	if kind == "" {
		kind = "subdomain"
	}

	// start (default true) controls whether add/resume also mark the target
	// running and wake its daemon; pass start=false to stage a paused target.
	start := true
	if v, ok := getBool("start"); ok {
		start = v
	}

	// Every kind takes a domain in place of the id, when it names exactly one target.
	if d := getStr("domain"); d != "" && getInt("id", 0) <= 0 && getStr("url") == "" && (kind == "js" || kind == "port" || kind == "url") &&
		slices.Contains([]string{"remove", "pause", "resume", "run", "files"}, action) {
		id, err := monitorIDForDomain(kind, d)
		if err != nil {
			return mcpErr(err)
		}
		args = maps.Clone(args)
		args["id"] = float64(id)
	}

	switch kind {
	case "subdomain":
		return mcpMonitorSubdomain(action, start, getStr, getInt, getBool)
	case "port":
		return mcpMonitorPort(role, action, start, getStr, getInt, getBool)
	case "hunter":
		return mcpMonitorHunter(action, start, getStr, getInt)
	case "url":
		return mcpMonitorURL(action, start, getStr, getInt)
	case "js":
		return mcpMonitorJS(action, getStr, getInt)
	default:
		return mcpErr(fmt.Errorf("monitor_targets: kind must be one of subdomain | port | hunter | url | js (got %q)", kind))
	}
}

// monitorIDForDomain finds the one monitor target of kind js, port or url
// whose domain is the given root domain.
func monitorIDForDomain(kind, domain string) (int, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	var ids []int
	switch kind {
	case "js":
		targets, err := db.ListJSMonitorTargets()
		if err != nil {
			return 0, err
		}
		for _, t := range targets {
			if strings.ToLower(strings.TrimSpace(t.Domain)) == domain {
				ids = append(ids, t.ID)
			}
		}
	case "port":
		targets, err := db.ListPortMonitorTargets()
		if err != nil {
			return 0, err
		}
		for _, t := range targets {
			if strings.ToLower(strings.TrimSpace(t.Target)) == domain {
				ids = append(ids, int(t.ID))
			}
		}
	case "url":
		targets, err := db.ListMonitorTargets()
		if err != nil {
			return 0, err
		}
		for _, t := range targets {
			u, err := url.Parse(t.URL)
			if err != nil {
				continue
			}
			if strings.ToLower(u.Hostname()) == domain {
				ids = append(ids, t.ID)
			}
		}
	}
	if len(ids) == 0 {
		return 0, fmt.Errorf("no %s monitor target for domain %q", kind, domain)
	}
	if len(ids) > 1 {
		return 0, fmt.Errorf("domain %q names %d %s monitor targets; use id", domain, len(ids), kind)
	}
	return ids[0], nil
}

// mcpMonitorJS handles the JS monitor (one daemon per domain, no pause/resume:
// it has no per-target running flag). action=list | add | remove | run | files.
func mcpMonitorJS(action string, getStr func(string) string, getInt func(string, int) int) map[string]any {
	switch action {
	case "list":
		targets, err := db.ListJSMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(targets))

	case "add":
		domain := getStr("domain")
		if domain == "" {
			return mcpErr(fmt.Errorf("domain is required (kind=js add)"))
		}
		id, err := db.AddJSMonitorTarget(domain, getInt("interval_seconds", 86400), getInt("threads", 20))
		if err != nil {
			return mcpErr(err)
		}
		mcpAudit("add_monitor_target", domain, "kind=js")
		return mcpText(fmt.Sprintf("js monitor target added (id %d): %s", id, domain))

	case "remove":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=js remove)"))
		}
		if err := db.DeleteJSMonitorTarget(id); err != nil {
			return mcpErr(err)
		}
		mcpAudit("remove_monitor_target", fmt.Sprintf("%d", id), "kind=js")
		return mcpText(fmt.Sprintf("js monitor target %d removed", id))

	case "files":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=js files)"))
		}
		files, err := db.ListJSMonitorFiles(id)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(files))

	case "run":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=js run)"))
		}
		targets, err := db.ListJSMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		for _, t := range targets {
			if t.ID == id {
				domain := t.Domain
				utils.SafeGo("js-monitor:mcp-sweep", func() {
					if err := jsmonitor.MonitorDomain(domain); err != nil {
						log.Printf("[JS-MONITOR] mcp sweep of %s: %v", domain, err)
					}
				})
				return mcpText("js monitor sweep started: " + domain)
			}
		}
		return mcpErr(fmt.Errorf("js monitor target %d not found", id))
	}
	return mcpErr(fmt.Errorf("monitor_targets kind=js: action must be one of list | add | remove | run | files"))
}

func mcpMonitorSubdomain(action string, start bool, getStr func(string) string, getInt func(string, int) int, getBool func(string) (bool, bool)) map[string]any {
	switch action {
	case "list":
		targets, err := db.ListSubdomainMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(targets))

	case "add":
		domain := getStr("domain")
		if domain == "" {
			return mcpErr(fmt.Errorf("domain is required (kind=subdomain add)"))
		}
		interval := getInt("interval_seconds", 86400)
		if interval < 300 {
			interval = 300
		}
		monitorJS, _ := getBool("monitor_js")
		if err := db.AddSubdomainMonitorTarget(domain, interval, 100, true, monitorJS); err != nil {
			return mcpErr(err)
		}
		if start {
			// Mark running and wake the daemon, mirroring the UI add.
			targets, err := db.ListSubdomainMonitorTargets()
			if err != nil {
				return mcpErr(err)
			}
			for _, t := range targets {
				if t.Domain == domain {
					_ = db.SetSubdomainMonitorRunningStatus(t.ID, true)
					break
				}
			}
			if !subdomainmonitor.IsDaemonRunning() {
				_ = subdomainmonitor.StartDaemon()
			}
		}
		mcpAudit("add_monitor_target", domain, "kind=subdomain")
		return mcpText("subdomain monitor target added: " + domain)

	case "remove":
		domain := getStr("domain")
		if domain == "" {
			if id := getInt("id", 0); id > 0 {
				t, err := db.GetSubdomainMonitorTargetByID(id)
				if err != nil {
					return mcpErr(err)
				}
				domain = t.Domain
			}
		}
		if domain == "" {
			return mcpErr(fmt.Errorf("domain or id is required (kind=subdomain remove)"))
		}
		if err := db.RemoveSubdomainMonitorTarget(domain); err != nil {
			return mcpErr(err)
		}
		mcpAudit("remove_monitor_target", domain, "kind=subdomain")
		return mcpText("subdomain monitor target removed: " + domain)

	case "pause":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=subdomain pause)"))
		}
		if err := db.SetSubdomainMonitorRunningStatus(id, false); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("subdomain monitor target %d paused", id))

	case "resume":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=subdomain resume)"))
		}
		if err := db.SetSubdomainMonitorRunningStatus(id, true); err != nil {
			return mcpErr(err)
		}
		if !subdomainmonitor.IsDaemonRunning() {
			_ = subdomainmonitor.StartDaemon()
		}
		return mcpText(fmt.Sprintf("subdomain monitor target %d resumed", id))
	}
	return mcpErr(fmt.Errorf("monitor_targets: action must be one of list | add | remove | pause | resume (run needs kind=port or js, files kind=js, changes takes any kind)"))
}

func mcpMonitorPort(role, action string, start bool, getStr func(string) string, getInt func(string, int) int, getBool func(string) (bool, bool)) map[string]any {
	switch action {
	case "list":
		targets, err := db.ListPortMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(targets))

	case "add":
		raw := getStr("target")
		if raw == "" {
			return mcpErr(fmt.Errorf("target is required (kind=port add)"))
		}
		target, k, err := portmonitor.NormalizeTarget(raw)
		if err != nil {
			return mcpErr(err)
		}
		interval := getInt("interval_seconds", portmonitor.DefaultIntervalSeconds)
		if !portmonitor.ValidInterval(interval) {
			return mcpErr(fmt.Errorf("interval must be 6, 12 or 24 hours (21600, 43200 or 86400 seconds)"))
		}
		top, err := naabutool.NormalizeTopPorts(getStr("top_ports"))
		if err != nil {
			return mcpErr(err)
		}
		includeSubs := k != portmonitor.KindIP
		if v, ok := getBool("include_subdomains"); ok && k != portmonitor.KindIP {
			includeSubs = v
		}
		t, created, err := db.AddPortMonitorTarget(db.PortMonitorTarget{
			Target: target, Kind: k, IncludeSubdomains: includeSubs, TopPorts: top,
			IntervalSeconds: interval, IsRunning: start, CreatedBy: "mcp",
		})
		if err != nil {
			return mcpErr(err)
		}
		if start {
			portmonitor.Kick()
		}
		mcpAudit("add_monitor_target", target, "kind=port")
		verb := "added"
		if !created {
			verb = "updated"
		}
		return mcpText(fmt.Sprintf("port monitor target %s (id %d): %s", verb, t.ID, target))

	case "remove":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=port remove)"))
		}
		portmonitor.Forget(id)
		if err := db.DeletePortMonitorTarget(id); err != nil {
			return mcpErr(err)
		}
		mcpAudit("remove_monitor_target", fmt.Sprintf("%d", id), "kind=port")
		return mcpText(fmt.Sprintf("port monitor target %d removed", id))

	case "pause":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=port pause)"))
		}
		if err := db.SetPortMonitorRunning(id, false); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("port monitor target %d paused", id))

	case "resume":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=port resume)"))
		}
		if err := db.SetPortMonitorRunning(id, true); err != nil {
			return mcpErr(err)
		}
		portmonitor.Kick()
		return mcpText(fmt.Sprintf("port monitor target %d resumed", id))

	case "run":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=port run)"))
		}
		out, err := mcpPage(role, apiScanPortMonitorTarget, mcpPageCall{ID: strconv.Itoa(id), Body: map[string]any{}})
		if err != nil {
			return mcpErr(err)
		}
		auditActor(mcpActorOf(role), "run_monitor_target", strconv.Itoa(id), "kind=port")
		return mcpText(mcpStrArg(out["message"]))
	}
	return mcpErr(fmt.Errorf("monitor_targets: action must be one of list | add | remove | pause | resume (run needs kind=port or js, files kind=js, changes takes any kind)"))
}

func mcpMonitorHunter(action string, start bool, getStr func(string) string, getInt func(string, int) int) map[string]any {
	switch action {
	case "list":
		targets, err := db.ListHunterMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(targets))

	case "add":
		username := getStr("username")
		if username == "" {
			return mcpErr(fmt.Errorf("username is required (kind=hunter add)"))
		}
		interval := getInt("interval_seconds", 3600)
		if interval <= 0 {
			interval = 3600
		}
		id, err := db.AddHunterMonitorTarget(username, interval)
		if err != nil {
			return mcpErr(err)
		}
		if start {
			if err := db.SetHunterMonitorRunningStatus(id, true); err != nil {
				return mcpErr(err)
			}
			if !huntermonitor.IsDaemonRunning() {
				_ = huntermonitor.StartDaemon()
			}
		}
		mcpAudit("add_monitor_target", username, "kind=hunter")
		return mcpText(fmt.Sprintf("hunter monitor target added (id %d): %s", id, username))

	case "remove":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=hunter remove)"))
		}
		if err := db.RemoveHunterMonitorTarget(id); err != nil {
			return mcpErr(err)
		}
		mcpAudit("remove_monitor_target", fmt.Sprintf("%d", id), "kind=hunter")
		return mcpText(fmt.Sprintf("hunter monitor target %d removed", id))

	case "pause":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=hunter pause)"))
		}
		if err := db.SetHunterMonitorRunningStatus(id, false); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("hunter monitor target %d paused", id))

	case "resume":
		id := int64(getInt("id", 0))
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=hunter resume)"))
		}
		if err := db.SetHunterMonitorRunningStatus(id, true); err != nil {
			return mcpErr(err)
		}
		if !huntermonitor.IsDaemonRunning() {
			_ = huntermonitor.StartDaemon()
		}
		return mcpText(fmt.Sprintf("hunter monitor target %d resumed", id))
	}
	return mcpErr(fmt.Errorf("monitor_targets: action must be one of list | add | remove | pause | resume (run needs kind=port or js, files kind=js, changes takes any kind)"))
}

func mcpMonitorURL(action string, start bool, getStr func(string) string, getInt func(string, int) int) map[string]any {
	switch action {
	case "list":
		targets, err := db.ListMonitorTargets()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(targets))

	case "add":
		rawURL := getStr("url")
		if rawURL == "" {
			return mcpErr(fmt.Errorf("url is required (kind=url add)"))
		}
		canonical, err := normalizeMonitorPageURL(rawURL)
		if err != nil {
			return mcpErr(err)
		}
		strategy := strings.TrimSpace(strings.ToLower(getStr("strategy")))
		if strategy == "" {
			strategy = "hash"
		}
		if strategy != "hash" && strategy != "regex" {
			return mcpErr(fmt.Errorf("strategy must be hash or regex"))
		}
		pattern := getStr("pattern")
		if strategy == "regex" && pattern == "" {
			pattern = `([A-Z][a-z]{2,9} [0-9]{1,2}, [0-9]{4}|[0-9]{4}-[0-9]{2}-[0-9]{2})`
		}
		if err := db.AddMonitorTarget(canonical, strategy, pattern); err != nil {
			return mcpErr(err)
		}
		id, err := monitorTargetIDForURL(canonical)
		if err != nil {
			return mcpErr(err)
		}
		if start {
			if err := db.SetMonitorRunningStatus(id, true); err != nil {
				return mcpErr(err)
			}
			monitor.StartURLMonitorDaemon()
		}
		mcpAudit("add_monitor_target", canonical, "kind=url")
		return mcpText(fmt.Sprintf("url monitor target added (id %d, %s): %s", id, strategy, canonical))

	case "remove":
		url := getStr("url")
		if url == "" {
			if id := getInt("id", 0); id > 0 {
				t, err := db.GetMonitorTargetByID(id)
				if err != nil {
					return mcpErr(err)
				}
				url = t.URL
			}
		}
		if url == "" {
			return mcpErr(fmt.Errorf("url or id is required (kind=url remove)"))
		}
		if err := db.RemoveMonitorTarget(url); err != nil {
			return mcpErr(err)
		}
		mcpAudit("remove_monitor_target", url, "kind=url")
		return mcpText("url monitor target removed: " + url)

	case "pause":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=url pause)"))
		}
		if err := db.SetMonitorRunningStatus(id, false); err != nil {
			return mcpErr(err)
		}
		return mcpText(fmt.Sprintf("url monitor target %d paused", id))

	case "resume":
		id := getInt("id", 0)
		if id <= 0 {
			return mcpErr(fmt.Errorf("id is required (kind=url resume)"))
		}
		if err := db.SetMonitorRunningStatus(id, true); err != nil {
			return mcpErr(err)
		}
		monitor.StartURLMonitorDaemon()
		return mcpText(fmt.Sprintf("url monitor target %d resumed", id))
	}
	return mcpErr(fmt.Errorf("monitor_targets: action must be one of list | add | remove | pause | resume (run needs kind=port or js, files kind=js, changes takes any kind)"))
}
