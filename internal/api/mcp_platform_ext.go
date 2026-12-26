package api

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// This file folds several Monitor-page-adjacent and program-workflow features
// into existing MCP umbrellas (corpus, coverage, programs, submissions) so
// the advertised tool count stays small. Each function is a thin wrapper over
// the same db/handler logic the dashboard uses.

// ───────────────────────── corpus: domains / subdomains ─────────────────────

func mcpListDomains(args map[string]any) map[string]any {
	rows, err := db.ListDomainsWithCounts()
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(mcpListPart("domains", rows, args, 500, 5000)))
}

func mcpListSubdomains(args map[string]any) map[string]any {
	domain := argStr(args, "domain")
	if domain == "" {
		return mcpErr(fmt.Errorf("domain is required (corpus subdomains)"))
	}
	if live, _ := args["live"].(bool); live {
		rows, err := db.ListLiveSubdomains(domain)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(mcpListPart("subdomains", rows, args, 500, 5000)))
	}
	subs, err := db.ListSubdomains(domain)
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(mcpListPart("subdomains", subs, args, 500, 5000)))
}

// ───────────────────────── coverage: map / resolve / skip ───────────────────

func mcpCoverageMap(role string, getStr func(string) string) map[string]any {
	view, err := buildCoverageMap(getStr("platform"), firstNonEmptyStr(getStr("handle"), getStr("program")),
		getStr("target"), role != mcpRoleAdmin)
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(view))
}

// mcpCoverageCell is the test that resolve and skip are about: cell, or the
// number in id that the former coverage tool took.
func mcpCoverageCell(args map[string]any) (*db.HuntCoverage, error) {
	id := argInt(args, "cell", argInt(args, "id", 0))
	if s, ok := args["id"].(string); ok && id == 0 {
		id, _ = strconv.Atoi(strings.TrimSpace(s))
	}
	if id <= 0 {
		return nil, fmt.Errorf("cell is required: the number of the test")
	}
	cell, err := db.GetHuntCoverage(int64(id))
	if err == nil && cell == nil {
		err = fmt.Errorf("cell %d not found", id)
	}
	return cell, err
}

// mcpCoverageResolve clears a blocked cell (agents then retry it); mcpCoverageSkip
// marks an open cell won't-do. Both mirror the coverage_map_api handlers.
func mcpCoverageResolve(args map[string]any, note string) map[string]any {
	cell, err := mcpCoverageCell(args)
	if err != nil {
		return mcpErr(err)
	}
	if cell.Result != db.CoverageBlocked {
		return mcpErr(fmt.Errorf("only a blocked cell can be resolved (this one is %s)", cell.Result))
	}
	detail := "Unblocked by mcp"
	if note != "" {
		detail += ": " + note
	}
	if cell.Detail != "" {
		detail += " (was blocked: " + cell.Detail + ")"
	}
	row, _, err := db.RecordHuntCoverage(db.HuntCoverage{
		Host: cell.Host, Area: cell.Area, Class: cell.Class, Result: db.CoverageRetry, Detail: detail,
		Program: cell.Program, Platform: cell.Platform, Source: "mcp", Agent: "mcp", Session: cell.Session,
	})
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(row))
}

func mcpCoverageSkip(args map[string]any, note string) map[string]any {
	cell, err := mcpCoverageCell(args)
	if err != nil {
		return mcpErr(err)
	}
	switch cell.Result {
	case db.CoverageBlocked, db.CoverageRetry, db.CoveragePartial:
	default:
		return mcpErr(fmt.Errorf("only an open cell (blocked, retry, in progress) can be skipped (this one is %s)", cell.Result))
	}
	detail := "Won't do — mcp"
	if note != "" {
		detail += ": " + note
	}
	if cell.Detail != "" {
		detail += " (was " + cell.Result + ": " + cell.Detail + ")"
	}
	row, _, err := db.RecordHuntCoverage(db.HuntCoverage{
		Host: cell.Host, Area: cell.Area, Class: cell.Class, Result: db.CoverageSkipped, Detail: detail,
		Program: cell.Program, Platform: cell.Platform, Source: "mcp", Agent: "mcp", Session: cell.Session,
	})
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(row))
}

// ───────────────────────── programs: decisions / intel ──────────────────────

func mcpProgramDecisions(getStr func(string) string) map[string]any {
	rows, err := db.ListAllProgramDecisions()
	if err != nil {
		return mcpErr(err)
	}
	platform, program := mcpProgramRef(strings.ToLower(getStr("platform")), getStr("handle"), getStr("program"))
	if platform != "" || program != "" {
		filtered := rows[:0]
		for _, d := range rows {
			if platform != "" && strings.ToLower(d.Platform) != platform {
				continue
			}
			if program != "" && !strings.EqualFold(d.Program, program) {
				continue
			}
			filtered = append(filtered, d)
		}
		rows = filtered
	}
	return mcpText(mcpJSON(rows))
}

func mcpProgramAddDecision(getStr func(string) string) map[string]any {
	platform, program := mcpProgramRef(strings.ToLower(getStr("platform")), getStr("handle"), getStr("program"))
	decision := strings.TrimSpace(strings.ToLower(getStr("decision")))
	reason := strings.TrimSpace(getStr("reason"))
	if platform == "" || program == "" {
		return mcpErr(fmt.Errorf("platform and handle are required (programs add_decision)"))
	}
	if !db.ValidProgramDecision(decision) {
		return mcpErr(fmt.Errorf("decision must be chosen, refused, killed or hold (programs add_decision)"))
	}
	if reason == "" {
		return mcpErr(fmt.Errorf("reason is required (programs add_decision): one honest sentence"))
	}
	d := db.ProgramDecision{
		Platform: platform, Program: program, ProgramName: getStr("program_name"),
		Decision: decision, ReasonCode: getStr("reason_code"), Reason: reason,
		Evidence: getStr("evidence"), DecidedBy: "mcp", DecidedAt: time.Now().UTC().Unix(), Source: "mcp",
	}
	if err := db.CreateProgramDecision(d); err != nil {
		return mcpErr(err)
	}
	mcpAudit("program_add_decision", platform+"|"+program, decision)
	return mcpText(fmt.Sprintf("decision recorded: %s|%s → %s", platform, program, decision))
}

func mcpProgramIntel(getStr func(string) string) map[string]any {
	platform, program := mcpProgramRef(strings.ToLower(getStr("platform")), getStr("handle"), getStr("program"))
	if platform != "" && program != "" {
		pi, err := db.GetProgramIntel(platform, program)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(pi))
	}
	rows, err := db.ListProgramIntel()
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(rows))
}

func mcpProgramSetIntel(getStr func(string) string, args map[string]any) map[string]any {
	platform, program := mcpProgramRef(strings.ToLower(getStr("platform")), getStr("handle"), getStr("program"))
	if platform == "" || program == "" {
		return mcpErr(fmt.Errorf("platform and handle are required (programs set_intel)"))
	}
	labels := []string{}
	if raw, ok := args["labels"].([]any); ok {
		for _, x := range raw {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				labels = append(labels, strings.TrimSpace(s))
			}
		}
	}
	pi := db.ProgramIntel{
		Platform: platform, Program: program, ProgramName: getStr("program_name"),
		Labels: labels, Note: getStr("note"), UpdatedBy: "mcp",
	}
	// What the call leaves out stays.
	old, err := db.GetProgramIntel(platform, program)
	if err != nil {
		return mcpErr(err)
	}
	if old != nil {
		if _, set := args["labels"]; !set {
			pi.Labels = old.Labels
		}
		if _, set := args["note"]; !set {
			pi.Note = old.Note
		}
		pi.ProgramName, pi.Evidence = firstNonEmptyStr(pi.ProgramName, old.ProgramName), old.Evidence
	}
	_, setLabels := args["labels"]
	_, setNote := args["note"]
	drop := setLabels && setNote && len(pi.Labels) == 0 && strings.TrimSpace(pi.Note) == ""
	if drop {
		pi.Evidence = nil // nothing is left of it, so the row goes
	}
	if _, err := db.UpsertProgramIntel(pi); err != nil {
		return mcpErr(err)
	}
	mcpAudit("program_set_intel", platform+"|"+program, strings.Join(pi.Labels, ","))
	if drop {
		return mcpText(fmt.Sprintf("intel deleted: %s|%s", platform, program))
	}
	return mcpText(fmt.Sprintf("intel saved: %s|%s (labels: %s)", platform, program, strings.Join(pi.Labels, ", ")))
}

// ───────────────────────── submissions ──────────────────────────────────────

// mcpListSubmissions lists platform submissions. A member sees everything but
// the bounty amount (the dashboard hides it from members too).
func mcpListSubmissions(role string, args map[string]any) map[string]any {
	rows, err := db.ListPlatformSubmissions()
	if err != nil {
		return mcpErr(err)
	}
	platform := strings.TrimSpace(strings.ToLower(argStr(args, "platform")))
	status := strings.TrimSpace(strings.ToLower(argStr(args, "status")))
	out := make([]db.PlatformSubmission, 0, len(rows))
	for _, s := range rows {
		if platform != "" && strings.ToLower(s.Platform) != platform {
			continue
		}
		if status != "" && strings.ToLower(s.Status) != status {
			continue
		}
		if role != mcpRoleAdmin {
			s.Bounty = 0
			s.Currency = ""
		}
		out = append(out, s)
	}
	return mcpText(mcpJSON(mcpListPart("submissions", out, args, 100, 1000)))
}
