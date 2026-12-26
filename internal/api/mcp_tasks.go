package api

// The `tasks` MCP umbrella: the same tasks and engagements the dashboard shows
// under Tasks, so an agent working a program records what it tested, noticed
// and proved, logs notes, moves the work along and links the findings it files.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpRetiredTools still answer a client that knows them, with the actions they
// had; the tool named here has all of them.
var mcpRetiredTools = map[string]string{"engagements": "tasks", "coverage": "tasks"}

// mcpTaskCoverageActions are the actions about tests: for them the
// engagement's id stands for its program.
var mcpTaskCoverageActions = map[string]bool{"record": true, "todo": true, "cells": true, "summary": true, "map": true}

var mcpTasksTool = mcpTool{Name: "tasks",
	Description: `Tasks: the operator's work list, live on the dashboard's Tasks page. Two kinds of card: a task is a plain to-do; an engagement is one program you hunt, with everything known about the work on it (steps, tests, observations, facts, notes, findings).
When you hunt a program, start here: get id=platform|program (such as h1|acme) shows what is already known, tested and still open. Work the unticked steps and the open tests, and write everything down as you go. If the program has no engagement yet, the first thing you write makes it.
Every action takes id = the card's id, or platform|program for an engagement.
READ: list (every card; optional kind, status, q) | get (one card: fields, steps, notes, linked findings; an engagement also has its facts and observations, and coverage: the tests still open — retry, blocked, in progress — and the live hosts nobody tested) | facts (all observations and facts; optional kind).
WORK, both kinds: add (name; kind = task or engagement, by default an engagement when platform or program_url is given and a task otherwise; optional status, priority, due_date, tags, finding_ids, checklist) | update (any of those; finding_ids and checklist replace the list, steps kept by text stay ticked) | note (text) | add_step (text, or checklist[] for several) | check (item = step number, id or text; done=false unticks) | edit_step (item, and what changes: text, status = todo, doing, blocked or done, priority, who, note, finding_ids, to = its new place) | link (ids: finding ids to link).
DELETE, for good, only what the person asked for, with the same number or id once more in confirm: delete_step (item) | delete_note (item = the note's id, from get) | delete_fact (entry = the number of an observation or fact) | delete (id = the card's own id: the card and the tests of its program; findings, facts and observations stay. platform|program deletes the tests of a program without a card).
KNOW, engagements: observe (text, optional host, finding_ids: something you noticed that is not proven yet, e.g. "the export takes a raw account id") | fact (text, optional host, finding_ids: something a request proved, e.g. "a member token gets 200 on GET /admin/export"; or observation = the number of an observation that is now proven, which turns it into a fact). One statement each; the same text twice is one entry. No passwords or tokens in them. correct (entry = the number of an observation or fact that is wrong, with the right text, or kind to turn one into the other).
TEST, engagements: record (rows[], max 300: one row is host + area + class with a result: clean | finding | partial (started) | blocked (give reason, the rest in detail). Record a test as partial when you start it and its result when you finish, also what came back clean; partial and blocked never replace a stored clean or finding) | todo (tests that need work: retry first, then partial, then blocked) | cells (the recorded tests, latest first; filters target, host, class, result, session) | summary (per host: the classes tested and how each went) | gaps (target = a root domain in the corpus: its live hosts without any test, and for each class in classes[] the hosts without a clean/finding) | map (all hosts and tests) | resolve (cell: the blocker is gone, test it again; optional note) | skip (cell: do not test it; optional note).`,
	InputSchema: obj(map[string]any{
		"action":      strProp("list | get | add | update | note | add_step | check | edit_step | link | delete_step | delete_note | delete_fact | delete | observe | fact | correct | facts | record | todo | cells | summary | gaps | map | resolve | skip"),
		"id":          strProp("the card's id, or platform|program for an engagement, e.g. h1|acme (every action but list, add, gaps, resolve and skip; delete takes the card's id)"),
		"text":        strProp("what you noticed (observe) or proved (fact), or what is right (correct), at most 2000 characters; the note (note), at most 5000; the step (add_step, edit_step)"),
		"host":        strProp("host it is about (observe, fact); exact host (cells, summary, todo)"),
		"observation": intProp("number of the observation that is now proven (fact)"),
		"entry":       intProp("number of the observation or fact (correct, delete_fact)"),
		"agent":       strProp("your name: model or skill (observe, fact, record)"),
		"session":     strProp("hunt session id (observe, fact, record); filter for cells and summary"),
		"rows": map[string]any{"type": "array", "description": "tests to record (record)",
			"items": obj(map[string]any{
				"host":   strProp("host that was tested (a URL is reduced to its hostname); may stand in defaults instead"),
				"area":   strProp("endpoint or feature, e.g. /v2/invoices/{id} or \"password reset\"; omit for the host as a whole"),
				"class":  strProp("what was tested, as a short slug: idor, sqli, xss, ssrf, auth-bypass, race, business-logic, recon, ..."),
				"result": strProp("clean | finding | partial | blocked (retry and skipped are set by the operator)"),
				"reason": strProp("when result=blocked, what it waits on: account (needs an account) | second-account (needs a 2nd account) | mfa (2FA/OTP/verification) | waf (WAF/bot protection/rate limit) | captcha | payment (payment/paid plan/KYC) | operator (needs info or a decision from the operator) | tool (tool or environment error) | other"),
				"detail": strProp("one line: what was tried and what came back, or why it was blocked"),
			}, "class", "result")},
		"defaults": obj(map[string]any{"host": strProp("host for rows that name none"), "program": strProp("program handle"), "platform": strProp("h1/bc/ywh/it/bizone/other"),
			"source": strProp("who records it (default mcp)"), "agent": strProp("model or skill that did the testing"), "session": strProp("hunt session id")}),
		"cell":        intProp("number of the test (resolve, skip)"),
		"note":        strProp("why it is unblocked, or why it is not tested (resolve, skip); one line on a step, such as what blocks it (edit_step)"),
		"target":      strProp("a domain and everything under it (cells, summary, todo, map), or the root domain to find gaps in (gaps)"),
		"class":       strProp("class filter (cells, summary)"),
		"result":      strProp("result filter (cells, summary)"),
		"program":     strProp("program handle (cells, summary, todo, map), instead of id"),
		"classes":     strArrProp("classes to check every live host for (gaps)"),
		"limit":       intProp("most rows or hosts to return (cells and summary: default 100; todo and gaps: default 200)"),
		"offset":      intProp("rows or hosts to skip (cells, summary)"),
		"q":           strProp("text filter on name, platform, URL and tags (list)"),
		"kind":        strProp("task | engagement (add, update; filter for list); observation | fact (filter for facts; correct)"),
		"name":        strProp("what needs doing, or the program's name for an engagement (add, update)"),
		"platform":    strProp("h1 | ywh | bc | it | sa | bizone | private | other (add, update; map with program)"),
		"program_url": strProp("program page URL, http(s) (add, update)"),
		"status":      strProp("not_started | in_progress | on_hold | done (add, update; filter for list); todo | doing | blocked | done (edit_step)"),
		"priority":    strProp("low | normal | high (add, update, edit_step)"),
		"who":         strProp("who works on the step, a person or an agent (edit_step)"),
		"to":          intProp("place of the step in the list, 1 is the first (edit_step)"),
		"confirm":     strProp("what is deleted, once more: the same item, entry or id"),
		"start_date":  strProp("YYYY-MM-DD (update; set automatically when work starts)"),
		"due_date":    strProp("YYYY-MM-DD, empty clears (add, update)"),
		"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "tags, at most 8 (add, update)"},
		"finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids; must exist (observe, fact, add, update, edit_step)"},
		"ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids to link (link)"},
		"checklist":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "steps in order, at most 200 (add, update: replaces the steps; add_step: appended)"},
		"item":        strProp("the step: 1-based number, step id, or text (exact, or a unique part of it) (check, edit_step, delete_step); the note's id (delete_note)"),
		"done":        map[string]any{"type": "boolean", "description": "tick (default true) or untick the step (check)"},
	}, "action")}

// mcpEngagementCardID resolves a card id or "platform|program" to a card id,
// making the program's card when create is set and it has none.
func mcpEngagementCardID(ref string, create bool) (string, error) {
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return "", err
	}
	card, plat, prog, err := engagementRef(list, ref)
	if err != nil {
		return "", err
	}
	if card != nil {
		return card.ID, nil
	}
	if !create {
		return "", taskBad("%s|%s has no card yet: add a step or a note first", plat, prog)
	}
	e, _, err := engagementEnsureCard(plat, prog)
	if err != nil {
		return "", err
	}
	return e.ID, nil
}

// mcpChecklistArg reads checklist steps given as an array of strings (or of
// {text} objects) or as one newline-separated string.
func mcpChecklistArg(v any) ([]string, bool) {
	if v == nil {
		return nil, false
	}
	steps := []string{}
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			switch y := x.(type) {
			case string:
				steps = append(steps, y)
			case map[string]any:
				if s, ok := y["text"].(string); ok {
					steps = append(steps, s)
				}
			}
		}
	case string:
		steps = append(steps, strings.Split(t, "\n")...)
	default:
		return nil, false
	}
	return steps, true
}

// mcpMergeChecklist builds the new checklist from steps, keeping the id and
// ticked state of any existing step with the same text. Steps may repeat a
// text, so existing steps are matched in order: the first new step with a
// text takes the first existing step with it, the second the second.
func mcpMergeChecklist(existing []TaskCheckItem, steps []string) []TaskCheckItem {
	byText := map[string][]TaskCheckItem{}
	for _, it := range existing {
		key := strings.ToLower(strings.TrimSpace(it.Text))
		byText[key] = append(byText[key], it)
	}
	out := []TaskCheckItem{}
	for _, s := range steps {
		key := strings.ToLower(strings.TrimSpace(s))
		if key == "" {
			continue
		}
		if olds := byText[key]; len(olds) > 0 {
			old := olds[0]
			byText[key] = olds[1:]
			out = append(out, TaskCheckItem{ID: old.ID, Text: s, Done: old.Done})
			continue
		}
		out = append(out, TaskCheckItem{Text: s})
	}
	return out
}

// mcpFindStep resolves a checklist step by 1-based number, id, exact text or
// a part of the text that matches exactly one step.
func mcpFindStep(items []TaskCheckItem, ref string) (int, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return -1, taskBad("item is required: the step number, id or text")
	}
	if n, err := strconv.Atoi(ref); err == nil {
		if n >= 1 && n <= len(items) {
			return n - 1, nil
		}
		return -1, taskBad("there is no step %d; the checklist has %d steps", n, len(items))
	}
	for i, it := range items {
		if it.ID == ref || strings.EqualFold(strings.TrimSpace(it.Text), ref) {
			return i, nil
		}
	}
	match := -1
	for i, it := range items {
		if strings.Contains(strings.ToLower(it.Text), strings.ToLower(ref)) {
			if match >= 0 {
				return -1, taskBad("more than one step matches %q; use its number", ref)
			}
			match = i
		}
	}
	if match < 0 {
		return -1, taskBad("no checklist step matches %q", ref)
	}
	return match, nil
}

// mcpTaskPatch turns the provided arguments into a partial update; keys that
// are absent stay nil so they leave the engagement unchanged.
func mcpTaskPatch(args map[string]any) taskPatch {
	var p taskPatch
	str := func(k string) *string {
		v, ok := args[k]
		if !ok || v == nil {
			return nil
		}
		s, _ := v.(string)
		return &s
	}
	p.Kind, p.Name, p.Platform, p.ProgramURL = str("kind"), str("name"), str("platform"), str("program_url")
	p.Status, p.Priority, p.StartDate, p.DueDate = str("status"), str("priority"), str("start_date"), str("due_date")
	if v, ok := args["tags"]; ok && v != nil {
		tags := []string{}
		switch t := v.(type) {
		case []any:
			for _, x := range t {
				if s, ok := x.(string); ok {
					tags = append(tags, s)
				}
			}
		case string:
			tags = append(tags, strings.Split(t, ",")...)
		}
		p.Tags = &tags
	}
	if v, ok := args["finding_ids"]; ok && v != nil {
		ids := mcpIDs(v)
		if ids == nil {
			ids = []int64{}
		}
		p.FindingIDs = &ids
	}
	return p
}

func mcpTasksCall(name string, args map[string]any) map[string]any {
	return mcpTasksCallRole(mcpRoleAdmin, name, args)
}

// mcpTasksCallRole: a member's view of a task leaves out findings from
// private scans (the stored task keeps them).
func mcpTasksCallRole(role, name string, args map[string]any) map[string]any {
	hide := role != mcpRoleAdmin
	view := func(e TaskEngagement) taskView { return taskViewOf(taskHidePrivate(e, hide)) }
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	switch name {
	case "tasks_list":
		tasksMu.Lock()
		list, err := loadTasks()
		tasksMu.Unlock()
		if err != nil {
			return mcpErr(err)
		}
		views, stats := taskViews(taskListHidePrivate(list, hide), taskNow())
		status, q, kind := strings.ToLower(getStr("status")), strings.ToLower(getStr("q")), strings.ToLower(getStr("kind"))
		rows := []map[string]any{}
		for _, v := range views {
			if status != "" && v.Status != status {
				continue
			}
			if kind != "" && v.Kind != kind {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(v.Name+" "+v.Platform+" "+v.ProgramURL+" "+strings.Join(v.Tags, " ")), q) {
				continue
			}
			rows = append(rows, map[string]any{
				"id": v.ID, "kind": v.Kind, "name": v.Name, "platform": v.Platform, "status": v.Status, "priority": v.Priority,
				"program_url": v.ProgramURL, "due_date": v.DueDate, "tags": v.Tags,
				"findings": len(v.FindingIDs), "reportable": v.Reportable, "notes": v.Notes,
				"checklist": map[string]int{"done": v.ChecklistDone, "total": len(v.Checklist)},
				"stale":     v.Stale, "overdue": v.Overdue, "updated_at": v.UpdatedAt,
			})
		}
		return mcpText(mcpJSON(map[string]any{"tasks": rows, "stats": stats}))
	case "tasks_get":
		tasksMu.Lock()
		list, err := loadTasks()
		tasksMu.Unlock()
		if err != nil {
			return mcpErr(err)
		}
		card, plat, prog, err := engagementRef(list, getStr("id"))
		if err != nil {
			return mcpErr(err)
		}
		cov := engagementCoverageBrief(plat, prog, hide)
		if card == nil {
			if cov == nil {
				return mcpErr(errTaskNotFound)
			}
			out := map[string]any{"id": plat + "|" + prog, "card": nil, "coverage": cov,
				"hint": "this program has no card yet: tasks action=add_step id=" + plat + "|" + prog + " (or note, observe, fact) makes one"}
			if err := engagementFactsBrief(db.EngagementScope{Platform: plat, Program: prog}, !hide, out); err != nil {
				return mcpErr(err)
			}
			return mcpText(mcpJSON(out))
		}
		// The card's own fields stay at the top level, as before; coverage is
		// added beside them.
		out := map[string]any{}
		if b, err := json.Marshal(view(*card)); err == nil {
			_ = json.Unmarshal(b, &out)
		}
		out["coverage"] = cov
		if err := engagementFactsBrief(engagementScope(*card), !hide, out); err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(out))
	case "tasks_add_step":
		steps, _ := mcpChecklistArg(args["checklist"])
		if t := getStr("text"); t != "" {
			steps = append(steps, t)
		}
		if len(steps) == 0 {
			return mcpErr(taskBad("text (or checklist[]) is required: the step to add"))
		}
		id, err := mcpEngagementCardID(getStr("id"), true)
		if err != nil {
			return mcpErr(err)
		}
		added := 0
		e, err := taskMutate(id, func(e *TaskEngagement, _ time.Time) error {
			have := map[string]bool{}
			for _, it := range e.Checklist {
				have[strings.ToLower(it.Text)] = true
			}
			for _, st := range steps {
				st = taskClip(st, 300)
				if st == "" || have[strings.ToLower(st)] {
					continue
				}
				if len(e.Checklist) >= tasksMaxChecklist {
					return taskBad("the checklist is full (%d steps)", tasksMaxChecklist)
				}
				have[strings.ToLower(st)] = true
				e.Checklist = append(e.Checklist, TaskCheckItem{ID: taskNewID(), Text: st})
				added++
			}
			return nil
		})
		if err != nil {
			return mcpErr(err)
		}
		v := view(e)
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "added": added, "checklist": v.Checklist,
			"progress": strconv.Itoa(v.ChecklistDone) + "/" + strconv.Itoa(len(e.Checklist))}))
	case "tasks_add":
		p := mcpTaskPatch(args)
		if steps, ok := mcpChecklistArg(args["checklist"]); ok {
			items := mcpMergeChecklist(nil, steps)
			p.Checklist = &items
		}
		if hide {
			var err error
			if p, err = taskMemberPatch(nil, p); err != nil {
				return mcpErr(err)
			}
		}
		if p.Kind == nil || strings.TrimSpace(*p.Kind) == "" {
			kind := "task"
			if plat := getStr("platform"); (plat != "" && plat != "other") || getStr("program_url") != "" {
				kind = "engagement"
			}
			p.Kind = &kind
		}
		e, err := taskCreate(p)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(view(e)))
	case "tasks_update":
		p := mcpTaskPatch(args)
		steps, hasSteps := mcpChecklistArg(args["checklist"])
		id, err := mcpEngagementCardID(getStr("id"), true)
		if err != nil {
			return mcpErr(err)
		}
		e, err := taskMutate(id, func(e *TaskEngagement, now time.Time) error {
			if hasSteps {
				items := mcpMergeChecklist(e.Checklist, steps)
				p.Checklist = &items
			}
			patch := p
			if hide {
				// A member's finding list keeps the card's private findings.
				var err error
				if patch, err = taskMemberPatch(e, p); err != nil {
					return err
				}
			}
			return taskApply(e, patch, now)
		})
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(view(e)))
	case "tasks_note":
		id, err := mcpEngagementCardID(getStr("id"), true)
		if err != nil {
			return mcpErr(err)
		}
		e, err := taskAddNote(id, getStr("text"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "notes": view(e).Notes}))
	case "tasks_check":
		done := true
		if b, ok := args["done"].(bool); ok {
			done = b
		}
		item := getStr("item")
		if n, ok := args["item"].(float64); ok {
			item = strconv.Itoa(int(n))
		}
		id, err := mcpEngagementCardID(getStr("id"), false)
		if err != nil {
			return mcpErr(err)
		}
		e, err := taskMutate(id, func(e *TaskEngagement, _ time.Time) error {
			i, err := mcpFindStep(e.Checklist, item)
			if err != nil {
				return err
			}
			e.Checklist[i].Done = done
			return nil
		})
		if err != nil {
			return mcpErr(err)
		}
		v := view(e)
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "checklist": v.Checklist,
			"progress": strconv.Itoa(v.ChecklistDone) + "/" + strconv.Itoa(len(e.Checklist))}))
	case "tasks_link_findings":
		ids := mcpIDs(args["ids"])
		if len(ids) == 0 {
			return mcpErr(taskBad("ids is required: the finding ids to link"))
		}
		id, err := mcpEngagementCardID(getStr("id"), true)
		if err != nil {
			return mcpErr(err)
		}
		e, err := taskLinkFindings(id, ids)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "finding_ids": view(e).FindingIDs}))
	case "tasks_edit_step", "tasks_delete_step":
		return mcpTaskStep(role, name == "tasks_delete_step", args)
	case "tasks_delete_note":
		note := huntWord(args["item"])
		if err := mcpSaidTwice(args, note, "deleting a note"); err != nil {
			return mcpErr(err)
		}
		id, err := mcpEngagementCardID(getStr("id"), false)
		if err != nil {
			return mcpErr(err)
		}
		if _, err := mcpPage(role, apiDeleteTaskNote, mcpPageCall{ID: id, Params: gin.Params{{Key: "entry", Value: note}}, Body: map[string]any{}}); err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": id, "deleted_note": note}))
	case "tasks_delete":
		id := getStr("id")
		key := id
		if plat, prog, ok := strings.Cut(id, "|"); ok {
			// The page knows a program without a card by this key.
			key = canonicalWatchPlatform(strings.TrimSpace(plat)) + "|" + strings.ToLower(strings.TrimSpace(prog))
			if card, err := mcpEngagementCardID(key, false); err == nil {
				return mcpErr(taskBad("%s has a card: give its own id, %s, in id and confirm", id, card))
			}
		}
		if err := mcpSaidTwice(args, id, "deleting a card"); err != nil {
			return mcpErr(err)
		}
		out, err := mcpPage(role, apiRemoveEngagement, mcpPageCall{Body: map[string]any{"key": key}})
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": id, "deleted": true, "deleted_tests": out["removed_cells"]}))
	}
	return mcpErr(taskBad("unknown tasks action"))
}

// mcpTaskStep edits, moves or deletes one step, as its row on the page does.
func mcpTaskStep(role string, remove bool, args map[string]any) map[string]any {
	item := huntWord(args["item"])
	if remove {
		if err := mcpSaidTwice(args, item, "deleting a step"); err != nil {
			return mcpErr(err)
		}
	}
	id, err := mcpEngagementCardID(argStr(args, "id"), false)
	if err != nil {
		return mcpErr(err)
	}
	tasksMu.Lock()
	list, err := loadTasks()
	tasksMu.Unlock()
	if err != nil {
		return mcpErr(err)
	}
	card := taskFind(list, id)
	if card < 0 {
		return mcpErr(errTaskNotFound)
	}
	i, err := mcpFindStep(list[card].Checklist, item)
	if err != nil {
		return mcpErr(err)
	}
	var steps any
	send := func(h gin.HandlerFunc, body map[string]any) error {
		body["id"], body["item"] = id, list[card].Checklist[i].ID
		out, err := mcpPage(role, h, mcpPageCall{Body: body})
		if err == nil {
			view, _ := out["card"].(map[string]any)
			steps = view["checklist"]
		}
		return err
	}
	if remove {
		err = send(apiDeleteEngagementStep, map[string]any{})
	} else {
		edit := map[string]any{}
		for _, k := range []string{"text", "status", "priority", "who", "note"} {
			if v, ok := args[k].(string); ok {
				edit[k] = v
			}
		}
		if v, ok := args["finding_ids"]; ok && v != nil {
			edit["finding_ids"] = append([]int64{}, mcpIDs(v)...)
		}
		to := argInt(args, "to", 0)
		if len(edit) == 0 && to <= 0 {
			return mcpErr(taskBad("nothing to change: give text, status, priority, who, note, finding_ids or to"))
		}
		if len(edit) > 0 {
			err = send(apiUpdateEngagementStep, edit)
		}
		if err == nil && to > 0 {
			err = send(apiMoveEngagementStep, map[string]any{"to": to - 1})
		}
	}
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{"ok": true, "id": id, "checklist": steps}))
}
