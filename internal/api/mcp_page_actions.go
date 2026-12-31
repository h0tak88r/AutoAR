package api

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// callPageAction runs the actions that are one button or one box of a page and need
// nothing of their own: they hand the call to the page's handler. handled is false for
// any other name.
func callPageAction(role, name string, args map[string]any) (answer map[string]any, handled bool) {
	str := func(k string) string { return argStr(args, k) }
	query := func(keys ...string) url.Values {
		q := url.Values{}
		for _, k := range keys {
			if v := huntWord(args[k]); v != "" {
				q.Set(k, v)
			}
		}
		return q
	}
	read := func(h gin.HandlerFunc, q url.Values) (map[string]any, bool) {
		return mcpPageText(role, h, mcpPageCall{Query: q}), true
	}
	send := func(h gin.HandlerFunc, body map[string]any) (map[string]any, bool) {
		return mcpPageText(role, h, mcpPageCall{Body: body}), true
	}
	switch name {
	// corpus
	case "asset_overview":
		return mcpOverview(role), true
	case "search_everything":
		if str("q") == "" {
			return mcpErr(fmt.Errorf("q is required: what to look for")), true
		}
		return read(apiGlobalSearch, query("q"))
	case "resolve_missing_cnames":
		return send(apiRetryCnames, map[string]any{"match_string": str("q")})
	case "cname_progress":
		return read(apiRetryCnamesProgress, nil)

	// cves
	case "rereview_cves":
		body := map[string]any{"days": argInt(args, "days", 0), "limit": argInt(args, "limit", 0)}
		if v, ok := args["send"].(bool); ok {
			body["send"] = v
		}
		return send(apiCVERereviewStart, body)
	case "cve_rereview_status":
		return mcpPageList(role, apiCVERereviewStatus, mcpPageCall{}, "results", argInt(args, "offset", 0), argInt(args, "limit", 50)), true

	// programs
	case "catalog_programs":
		return mcpProgramList(role, args), true
	case "program_inventory":
		q := query("q", "platform", "type", "offset")
		q.Set("scope", firstNonEmptyStr(str("only"), "all"))
		q.Set("limit", strconv.Itoa(min(max(argInt(args, "limit", 50), 1), 200)))
		return read(apiListProgramAssets, q)
	case "lookup_programs":
		if mode := str("mode"); mode != "" && !slices.Contains([]string{"auto", "keyword", "domain"}, strings.ToLower(mode)) {
			return mcpErr(fmt.Errorf("mode must be auto, keyword or domain")), true // the page's handler would find nothing
		}
		return mcpPageList(role, apiProgramLookup, mcpPageCall{Query: query("q", "mode")}, "results", argInt(args, "offset", 0), 50), true
	case "sync_program_catalog":
		return send(apiProgramSync, map[string]any{})
	case "program_catalog_status":
		return read(apiCatalogStatus, nil)
	case "scope_watch_status":
		return read(apiProgramWatchStatus, nil)
	case "disclosed_reports":
		return read(apiDisclosures, query("platform", "handle"))
	case "scope_watch_test":
		return send(apiProgramWatchTest, map[string]any{})
	case "program_test_accounts":
		q := query("target", "role", "offset")
		q.Set("program", str("handle"))
		q.Set("limit", "50")
		return read(apiListHuntAccounts, q)

	// monitor_targets
	case "suggest_monitor_pages":
		return send(apiPostMonitorSuggestFromDomain, map[string]any{"domain": str("domain")})
	case "monitored_ports":
		id := argInt(args, "id", 0)
		if id <= 0 {
			if domain := str("domain"); domain != "" {
				n, err := monitorIDForDomain("port", domain)
				if err != nil {
					return mcpErr(err), true
				}
				id = n
			}
		}
		return mcpPageList(role, apiPortMonitorTargetPorts, mcpPageCall{ID: strconv.Itoa(id)}, "hosts", argInt(args, "offset", 0), argInt(args, "limit", 50)), true
	case "clear_monitor_changes":
		if err := mcpSaidTwice(args, "changes", "clearing the change feed of all monitors"); err != nil {
			return mcpErr(fmt.Errorf("%w (confirm=changes)", err)), true
		}
		return send(apiClearMonitorChanges, map[string]any{})
	}
	return nil, false
}

// mcpPageList is a page's answer with the list under key cut to one part of it.
func mcpPageList(role string, h gin.HandlerFunc, in mcpPageCall, key string, offset, limit int) map[string]any {
	out, err := mcpPage(role, h, in)
	if err != nil {
		return mcpErr(err)
	}
	rows, _ := out[key].([]any)
	from, to, next := mcpPart(len(rows), offset, min(limit, 200))
	out[key], out[key+"_total"] = append([]any{}, rows[from:to]...), len(rows)
	if next > 0 {
		out["next_offset"] = next
	}
	return mcpAnswer(out)
}

// mcpProgramList is the list of the Programs page. Its search box filters in the browser,
// so that is done here.
func mcpProgramList(role string, args map[string]any) map[string]any {
	out, err := mcpPage(role, apiListPrograms, mcpPageCall{Query: url.Values{"platform": {firstNonEmptyStr(argStr(args, "platform"), "all")}}})
	if err != nil {
		return mcpErr(err)
	}
	words := strings.ToLower(argStr(args, "q"))
	pays, only := args["offers_bounty"].(bool)
	rows, _ := out["programs"].([]any)
	found := []any{}
	for _, row := range rows {
		p, _ := row.(map[string]any)
		if only && p["offers_bounties"] != pays || !strings.Contains(strings.ToLower(mcpStrArg(p["name"])+" "+mcpStrArg(p["handle"])), words) {
			continue
		}
		found = append(found, p)
	}
	switch by := argStr(args, "sort"); by {
	case "", "name":
	case "latest":
		changed := func(row any) time.Time {
			at, _ := parseProgramTime(mcpStrArg(row.(map[string]any)["latest_target_updated_at"]))
			return at
		}
		slices.SortStableFunc(found, func(a, b any) int { return changed(b).Compare(changed(a)) })
	default:
		return mcpErr(fmt.Errorf("sort must be name or latest"))
	}
	from, to, next := mcpPart(len(found), argInt(args, "offset", 0), min(argInt(args, "limit", 50), 200))
	answer := map[string]any{"total": len(found), "programs": found[from:to]}
	if next > 0 {
		answer["next_offset"] = next
	}
	return mcpAnswer(answer)
}

// mcpOverview is the numbers of the Overview page, of the tabs of Assets and of the server.
func mcpOverview(role string) map[string]any {
	out, err := mcpPage(role, apiDashboardStats, mcpPageCall{})
	if err != nil {
		return mcpErr(err)
	}
	for key, h := range map[string]gin.HandlerFunc{"assets": apiAssetCounts, "server": apiGetSystemMetrics} {
		part, err := mcpPage(role, h, mcpPageCall{})
		if err != nil {
			return mcpErr(err)
		}
		out[key] = part
	}
	return mcpAnswer(out)
}
