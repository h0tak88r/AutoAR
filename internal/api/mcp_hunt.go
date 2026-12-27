package api

// MCP tools for what a hunt leaves behind besides findings: coverage (what was
// tested where, and how it went) and found secrets (credentials the target
// leaked). Both exist so the next agent, or the next session, starts from what
// is already known instead of redoing it — see internal/db/hunt_coverage.go and
// internal/db/hunt_loot.go (found secrets) for the model.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func argStr(args map[string]any, k string) string {
	s, _ := args[k].(string)
	return strings.TrimSpace(s)
}

func argInt(args map[string]any, k string, def int) int {
	if f, ok := args[k].(float64); ok {
		return int(f)
	}
	return def
}

func argBool(args map[string]any, k string) bool {
	b, _ := args[k].(bool)
	return b
}

// ─────────────────────────────────────────────────────────────────────────────
// Coverage
// ─────────────────────────────────────────────────────────────────────────────

// maxCoverageRows caps one record call. A hunt that touched more cells than
// this reports them in batches.
const maxCoverageRows = 300

type coverageRowOut struct {
	Index  int    `json:"index"`
	Host   string `json:"host,omitempty"`
	Area   string `json:"area,omitempty"`
	Class  string `json:"class,omitempty"`
	Result string `json:"result,omitempty"` // the result now stored
	Reason string `json:"reason,omitempty"` // what a blocked result waits on
	// Action: created | updated | kept (a stronger stored result stayed) | error.
	Action string `json:"action"`
	Filed  string `json:"filed,omitempty"` // under another program than the row named, and why
	Error  string `json:"error,omitempty"`
}

type coverageRecordResult struct {
	Total   int              `json:"total"`
	Created int              `json:"created"`
	Updated int              `json:"updated"`
	Kept    int              `json:"kept"`
	Errors  int              `json:"errors"`
	Rows    []coverageRowOut `json:"rows"`
}

func coverageRowFromArgs(m, defaults map[string]any) db.HuntCoverage {
	pick := func(k string) string {
		if v := argStr(m, k); v != "" {
			return v
		}
		return argStr(defaults, k)
	}
	h := db.HuntCoverage{
		Host: pick("host"), Area: pick("area"), Class: pick("class"), Result: pick("result"),
		Detail: argStr(m, "detail"), Reason: argStr(m, "reason"), Program: pick("program"), Platform: pick("platform"),
		Source: pick("source"), Agent: pick("agent"), Session: pick("session"),
	}
	// An agent often gives only the URL it tested: take the host from it.
	if h.Host == "" && strings.Contains(h.Area, "://") {
		h.Host = db.HostOf(h.Area)
	}
	if h.Source == "" {
		h.Source = "mcp"
	}
	// A blocked test is kept also when it does not say in our words what it waits on.
	if strings.EqualFold(strings.TrimSpace(h.Result), db.CoverageBlocked) && db.NormalizeBlockReason(h.Reason) == "" && h.Reason+h.Detail != "" {
		h.Detail = strings.Trim(h.Reason+": "+h.Detail, ": ")
		h.Reason = "other"
	}
	return h
}

func mcpRecordCoverage(args map[string]any) map[string]any {
	list, ok := args["rows"].([]any)
	if args["rows"] == nil && argStr(args, "result") != "" { // one test, given without a list
		list, ok = []any{args}, true
	}
	if !ok || len(list) == 0 {
		return mcpErr(fmt.Errorf("rows is required: an array of {host, class, result, area?, detail?}"))
	}
	if len(list) > maxCoverageRows {
		return mcpErr(fmt.Errorf("%d rows in one call; the limit is %d", len(list), maxCoverageRows))
	}
	defaults, _ := args["defaults"].(map[string]any)
	out := coverageRecordResult{Total: len(list), Rows: make([]coverageRowOut, 0, len(list))}
	programs := map[string][2]string{} // the programs tested, each gets its engagement card
	defer func() { coverageEnsureCards(programs) }()
	var stored recordPrograms
	for i, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			out.Errors++
			out.Rows = append(out.Rows, coverageRowOut{Index: i, Action: "error", Error: "not an object"})
			continue
		}
		in := coverageRowFromArgs(m, defaults)
		if in.Program == "" && in.Host != "" {
			if hp := resolveHostProgramCached(db.HostOf(in.Host)); hp.Program != "" {
				in.Program, in.Platform = hp.Program, hp.Platform
			}
		}
		filed := ""
		in.Platform, in.Program, filed = stored.file(in.Platform, in.Program, in.Host)
		asked := strings.ToLower(strings.TrimSpace(in.Result))
		row, created, err := db.RecordHuntCoverage(in)
		if err != nil {
			out.Errors++
			out.Rows = append(out.Rows, coverageRowOut{Index: i, Host: in.Host, Area: in.Area, Class: in.Class, Action: "error", Error: err.Error()})
			continue
		}
		r := coverageRowOut{Index: i, Host: row.Host, Area: row.Area, Class: row.Class, Result: row.Result, Reason: row.Reason, Filed: filed}
		if row.Program != "" {
			programs[strings.ToLower(row.Platform+"|"+row.Program)] = [2]string{row.Platform, row.Program}
		}
		switch {
		case created:
			r.Action = "created"
			out.Created++
		case row.Result != asked:
			r.Action = "kept"
			out.Kept++
		default:
			r.Action = "updated"
			out.Updated++
		}
		out.Rows = append(out.Rows, r)
	}
	return mcpText(mcpJSON(out))
}

func coverageFilterFromArgs(args map[string]any) db.HuntCoverageFilter {
	return db.HuntCoverageFilter{
		Target: argStr(args, "target"), Host: argStr(args, "host"), Class: argStr(args, "class"),
		Result: argStr(args, "result"), Program: argStr(args, "program"), Session: argStr(args, "session"),
		Limit: argInt(args, "limit", 0), Offset: argInt(args, "offset", 0),
	}
}

func mcpListCoverage(args map[string]any) map[string]any {
	f := coverageFilterFromArgs(args)
	if f.Limit <= 0 {
		f.Limit = 100
	}
	rows, total, err := db.ListHuntCoverage(f)
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(fmt.Sprintf("%d cell(s) (total %d):\n%s", len(rows), total, mcpJSON(rows)))
}

// coverageSummaryRank picks the result to show for a class tested in several
// areas of one host: any finding wins, then clean, then the inconclusive ones.
var coverageSummaryRank = map[string]int{db.CoverageBlocked: 0, db.CoverageRetry: 0, db.CoveragePartial: 1, db.CoverageSkipped: 1, db.CoverageClean: 2, db.CoverageFinding: 3}

// coverageSummaryCap bounds how many cells one summary reads.
const coverageSummaryCap = 5000

type coverageHostSummary struct {
	Host       string            `json:"host"`
	Program    string            `json:"program,omitempty"`
	Cells      int               `json:"cells"`
	Classes    map[string]string `json:"classes"` // class -> result
	LastTested int64             `json:"last_tested"`
}

func mcpCoverageSummary(args map[string]any) map[string]any {
	f := coverageFilterFromArgs(args)
	f.Limit, f.Offset = coverageSummaryCap, 0
	rows, total, err := db.ListHuntCoverage(f)
	if err != nil {
		return mcpErr(err)
	}
	byHost := map[string]*coverageHostSummary{}
	byResult := map[string]int{}
	for _, r := range rows {
		byResult[r.Result]++
		h := byHost[r.Host]
		if h == nil {
			h = &coverageHostSummary{Host: r.Host, Classes: map[string]string{}}
			byHost[r.Host] = h
		}
		h.Cells++
		if h.Program == "" {
			h.Program = r.Program
		}
		if r.UpdatedAt > h.LastTested {
			h.LastTested = r.UpdatedAt
		}
		if cur, ok := h.Classes[r.Class]; !ok || coverageSummaryRank[r.Result] > coverageSummaryRank[cur] {
			h.Classes[r.Class] = r.Result
		}
	}
	hosts := make([]*coverageHostSummary, 0, len(byHost))
	for _, h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Host < hosts[j].Host })
	out := mcpListPart("per_host", hosts, args, 100, 1000)
	delete(out, "total") // hosts says it
	out["cells"], out["hosts"], out["by_result"], out["truncated"] = total, len(hosts), byResult, total > len(rows)
	return mcpText(mcpJSON(out))
}

func mcpCoverageGaps(args map[string]any) map[string]any {
	target := db.NormalizeTarget(argStr(args, "target"))
	if target == "" {
		return mcpErr(fmt.Errorf("target is required: the root domain as it is stored in the corpus (example.com)"))
	}
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	live, err := db.ListLiveSubdomains(target)
	if err != nil {
		return mcpErr(err)
	}
	if len(live) == 0 {
		return mcpText(fmt.Sprintf("no live hosts are stored under %s — it is not a root domain in the corpus, or it has not been scanned. tasks action=cells target=%s still shows what was tested.", target, target))
	}
	rows, total, err := db.ListHuntCoverage(db.HuntCoverageFilter{Target: target, Limit: coverageSummaryCap})
	if err != nil {
		return mcpErr(err)
	}
	touched := map[string]bool{}               // host has any cell
	conclusive := map[string]map[string]bool{} // class -> hosts with a clean/finding cell
	for _, r := range rows {
		touched[r.Host] = true
		if r.Result == db.CoverageClean || r.Result == db.CoverageFinding {
			if conclusive[r.Class] == nil {
				conclusive[r.Class] = map[string]bool{}
			}
			conclusive[r.Class][r.Host] = true
		}
	}
	hosts := make([]string, 0, len(live))
	for _, s := range live {
		hosts = append(hosts, strings.ToLower(strings.TrimSpace(s.Subdomain)))
	}
	sort.Strings(hosts)
	clip := func(list []string) []string {
		if len(list) > limit {
			return list[:limit]
		}
		return list
	}
	var untested []string
	tested := 0
	for _, h := range hosts {
		if touched[h] {
			tested++
		} else {
			untested = append(untested, h)
		}
	}
	out := map[string]any{
		"target": target, "live_hosts": len(hosts), "tested_hosts": tested,
		"untested_count": len(untested), "untested_hosts": clip(untested),
		"truncated": total > len(rows),
	}
	if raw, ok := args["classes"].([]any); ok && len(raw) > 0 {
		missing := map[string]any{}
		for _, x := range raw {
			s, _ := x.(string)
			cl := db.NormalizeCoverageClass(s)
			if cl == "" {
				continue
			}
			var list []string
			for _, h := range hosts {
				if !conclusive[cl][h] {
					list = append(list, h)
				}
			}
			missing[cl] = map[string]any{"count": len(list), "hosts": clip(list)}
		}
		out["missing"] = missing
	}
	return mcpText(mcpJSON(out))
}

// ─────────────────────────────────────────────────────────────────────────────
// Found secrets
// ─────────────────────────────────────────────────────────────────────────────

// foundSecretPreview is what a listing shows instead of the value: enough to
// tell which key it is (a provider prefix such as "sk_l", "AKIA", "ghp_") and
// how long, never enough to use. Passwords and short values show length only.
func foundSecretPreview(kind, secret string) string {
	n := len(secret)
	if kind == "password" || n <= 12 {
		return fmt.Sprintf("(%d chars)", n)
	}
	return fmt.Sprintf("%s…(%d chars)", secret[:4], n)
}

type foundSecretRow struct {
	ID          int64  `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Host        string `json:"host,omitempty"`
	Program     string `json:"program,omitempty"`
	Platform    string `json:"platform,omitempty"`
	Location    string `json:"location,omitempty"`
	Status      string `json:"status"`
	Access      string `json:"access,omitempty"`
	FindingID   int64  `json:"finding_id,omitempty"`
	Note        string `json:"note,omitempty"`
	Fingerprint string `json:"fingerprint"`
	HasLogin    bool   `json:"has_login"`
	Preview     string `json:"preview"`
	Seen        int    `json:"seen"`
	FirstSeen   int64  `json:"first_seen"`
	UpdatedAt   int64  `json:"updated_at"`
}

// foundSecretShort is the length under which a value can be an ordinary word.
const foundSecretShort = 6

// foundSecretMask stands where a text repeats the value.
const foundSecretMask = "<the value>"

var percentEscapeRE = regexp.MustCompile(`%[0-9A-F]{2}`)

// foundSecretForms returns the value as texts repeat it: as is, inside a JSON
// string, and URL-encoded as Go, a browser and .NET (%2f) do it.
func foundSecretForms(value string) []string {
	inJSON, _ := json.Marshal(value)
	query := url.QueryEscape(value)
	component := strings.ReplaceAll(query, "+", "%20")
	browser := strings.NewReplacer("%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*").Replace(component)
	forms := []string{value, strings.Trim(string(inJSON), `"`)}
	for _, f := range []string{query, component, browser, url.PathEscape(value)} {
		forms = append(forms, f, percentEscapeRE.ReplaceAllStringFunc(f, strings.ToLower))
	}
	return forms
}

// hideFoundSecret replaces a value wherever text repeats it; a short one only as
// a whole word. A text of limit characters was cut there, so a piece of the value
// at its end goes too.
func hideFoundSecret(value, text string, limit int) string {
	if value == "" || text == "" {
		return text
	}
	if len(value) < foundSecretShort {
		word := regexp.MustCompile(`\w`)
		expr := regexp.QuoteMeta(value)
		if word.MatchString(value[:1]) {
			expr = `\b` + expr
		}
		if word.MatchString(value[len(value)-1:]) {
			expr += `\b`
		}
		return regexp.MustCompile(expr).ReplaceAllLiteralString(text, foundSecretMask)
	}
	forms := foundSecretForms(value)
	var pairs []string
	for _, f := range forms {
		pairs = append(pairs, f, foundSecretMask)
	}
	out := strings.NewReplacer(pairs...).Replace(text)
	if utf8.RuneCountInString(text) < limit {
		return out
	}
	piece := 0
	for _, f := range forms {
		for n := min(len(f), len(out)); n > piece && n >= foundSecretShort; n-- {
			if strings.HasSuffix(out, f[:n]) {
				piece = n
			}
		}
	}
	if piece > 0 {
		out = out[:len(out)-piece] + foundSecretMask
	}
	return out
}

// unhideFoundSecret puts back what a list hid in the stored text, in an edit that
// started from the shown one. Without room for the value the mask stays.
func unhideFoundSecret(value, stored, shown string, edit *string, limit int) {
	if edit == nil || shown == stored {
		return
	}
	full := strings.ReplaceAll(*edit, foundSecretMask, value)
	if before, after, whole := strings.Cut(*edit, shown); whole {
		full = before + stored + after
	}
	if utf8.RuneCountInString(strings.TrimSpace(full)) <= limit {
		*edit = full
	}
}

func redactFoundSecret(s *db.FoundSecret) foundSecretRow {
	hide := func(text string, limit int) string { return hideFoundSecret(s.Secret, text, limit) }
	// A short value ("admin") is part of many addresses; it leaks in the query.
	at := 0
	if len(s.Secret) < foundSecretShort {
		if at = strings.IndexAny(s.Location, "?#"); at < 0 {
			at = len(s.Location)
		}
	}
	return foundSecretRow{
		ID: s.ID, Kind: s.Kind, Name: hide(s.Name, db.FoundSecretNameMax), Host: s.Host, Program: s.Program, Platform: s.Platform,
		Location: s.Location[:at] + hide(s.Location[at:], db.FoundSecretLocationMax), Status: s.Status,
		Access: hide(s.Access, db.FoundSecretAccessMax), FindingID: s.FindingID, Note: hide(s.Note, db.FoundSecretNoteMax),
		Fingerprint: s.Fingerprint, HasLogin: s.Login != "", Preview: foundSecretPreview(s.Kind, s.Secret),
		Seen: s.Seen, FirstSeen: s.FirstSeen, UpdatedAt: s.UpdatedAt,
	}
}

func foundSecretTarget(s *db.FoundSecret) string {
	return strings.Trim(s.Host+"/"+s.Kind+"/"+hideFoundSecret(s.Secret, s.Name, db.FoundSecretNameMax), "/")
}

func mcpAddFoundSecret(args map[string]any) map[string]any {
	in := db.FoundSecret{
		Kind: argStr(args, "kind"), Name: argStr(args, "name"), Host: argStr(args, "host"),
		Program: argStr(args, "program"), Platform: argStr(args, "platform"), Location: argStr(args, "location"),
		Login: argStr(args, "login"), Secret: argStr(args, "secret"), Status: argStr(args, "status"),
		Access: argStr(args, "access"), FindingID: int64(argInt(args, "finding_id", 0)), Note: argStr(args, "note"),
		Source: argStr(args, "source"), Agent: argStr(args, "agent"), Session: argStr(args, "session"),
	}
	if in.Host == "" && strings.Contains(in.Location, "://") {
		in.Host = db.HostOf(in.Location)
	}
	if in.Source == "" {
		in.Source = "mcp"
	}
	if in.Program == "" && in.Host != "" {
		if hp := resolveHostProgramCached(db.HostOf(in.Host)); hp.Program != "" {
			in.Program, in.Platform = hp.Program, hp.Platform
		}
	}
	id, created, err := db.AddFoundSecret(in)
	if err != nil {
		return mcpErr(err)
	}
	row, err := db.GetFoundSecret(id)
	if err != nil {
		return mcpErr(err)
	}
	if !created {
		return mcpText(fmt.Sprintf("already stored as found secret #%d (fingerprint %s, status %s, seen %d times) — not duplicated", id, row.Fingerprint, row.Status, row.Seen))
	}
	mcpAudit("found_secret.add", foundSecretTarget(row), "via MCP") // never the value
	return mcpText(fmt.Sprintf("stored found secret #%d (fingerprint %s, status %s). Verify it, then: found_secrets action=update id=%d status=valid access=\"what it reaches\"", id, row.Fingerprint, row.Status, id))
}

func mcpListFoundSecrets(args map[string]any) map[string]any {
	rows, total, err := db.ListFoundSecrets(db.FoundSecretFilter{
		Target: argStr(args, "target"), Program: argStr(args, "program"), Status: argStr(args, "status"),
		Kind: argStr(args, "kind"), Limit: argInt(args, "limit", 0), Offset: argInt(args, "offset", 0),
	})
	if err != nil {
		return mcpErr(err)
	}
	out := make([]foundSecretRow, 0, len(rows))
	for _, s := range rows {
		out = append(out, redactFoundSecret(s))
	}
	return mcpText(fmt.Sprintf("%d found secret(s) (total %d), values redacted — reveal one by id:\n%s", len(out), total, mcpJSON(out)))
}

func mcpRevealFoundSecret(id int64) map[string]any {
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	s, err := db.GetFoundSecret(id)
	if err != nil {
		return mcpErr(err)
	}
	mcpAudit("found_secret.reveal", foundSecretTarget(s), "fields: login,secret")
	return mcpText(mcpJSON(s))
}

func mcpUpdateFoundSecret(args map[string]any) map[string]any {
	id := int64(argInt(args, "id", 0))
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	var e db.FoundSecretEdit
	strField := func(k string) *string {
		if v, ok := args[k].(string); ok {
			return &v
		}
		return nil
	}
	e.Name, e.Status, e.Access, e.Note, e.Location = strField("name"), strField("status"), strField("access"), strField("note"), strField("location")
	if v, ok := args["finding_id"].(float64); ok {
		n := int64(v)
		e.FindingID = &n
	}
	s, err := db.GetFoundSecret(id)
	if err != nil {
		return mcpErr(err)
	}
	// The client knows only what the list shows.
	shown := redactFoundSecret(s)
	unhideFoundSecret(s.Secret, s.Name, shown.Name, e.Name, db.FoundSecretNameMax)
	unhideFoundSecret(s.Secret, s.Location, shown.Location, e.Location, db.FoundSecretLocationMax)
	unhideFoundSecret(s.Secret, s.Access, shown.Access, e.Access, db.FoundSecretAccessMax)
	unhideFoundSecret(s.Secret, s.Note, shown.Note, e.Note, db.FoundSecretNoteMax)
	if err := db.UpdateFoundSecret(id, e); err != nil {
		return mcpErr(err)
	}
	if s, err = db.GetFoundSecret(id); err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(redactFoundSecret(s)))
}

func mcpDeleteFoundSecret(args map[string]any) map[string]any {
	id := int64(argInt(args, "id", 0))
	if id <= 0 {
		return mcpErr(fmt.Errorf("id is required"))
	}
	s, err := db.GetFoundSecret(id)
	if err != nil {
		return mcpErr(err)
	}
	if err := mcpSaidTwice(args, fmt.Sprint(id), "deleting a found secret"); err != nil {
		return mcpErr(err)
	}
	if err := db.DeleteFoundSecret(id); err != nil {
		return mcpErr(err)
	}
	mcpAudit("found_secret.delete", foundSecretTarget(s), "via MCP")
	return mcpText(fmt.Sprintf("deleted found secret #%d", id))
}

// mcpCoverageTodo lists the cells that still need work for a target or
// program: the ones the operator unblocked (retry) first, then the ones left
// partial, then the ones still blocked.
func mcpCoverageTodo(args map[string]any) map[string]any {
	base := coverageFilterFromArgs(args)
	if base.Target == "" && base.Program == "" && base.Host == "" {
		return mcpErr(fmt.Errorf("target, program or host is required"))
	}
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	out := map[string]any{}
	n := 0
	for _, res := range []string{db.CoverageRetry, db.CoveragePartial, db.CoverageBlocked} {
		f := base
		f.Result, f.Limit, f.Offset = res, limit, 0
		rows, total, err := db.ListHuntCoverage(f)
		if err != nil {
			return mcpErr(err)
		}
		if rows == nil {
			rows = []*db.HuntCoverage{}
		}
		out[res] = map[string]any{"total": total, "cells": rows}
		n += total
	}
	return mcpText(fmt.Sprintf("%d cell(s) need work — retry: the operator cleared the blocker (read detail), test again and record the result; partial: finish it; blocked: still blocked, skip unless you can get past it.\n%s", n, mcpJSON(out)))
}

// coverageEnsureCards gives each program that was just tested its engagement
// card, so every row on the Tasks page has a status to set. A failure
// only costs the card, never the record.
func coverageEnsureCards(programs map[string][2]string) {
	for _, pp := range programs {
		if _, _, err := engagementEnsureCard(pp[0], pp[1]); err != nil {
			log.Printf("[WARN] coverage: engagement card for %s|%s: %v", pp[0], pp[1], err)
		}
	}
}
