package api

// The `tasks` MCP umbrella: the same Tasks board the dashboard shows, so an
// agent working a program can log notes, move the engagement along and link
// the findings it files.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

var mcpTasksTool = mcpTool{Name: "tasks",
	Description: "Tasks board: plain to-do tasks (kind=task) and hunting engagements (kind=engagement: a program you work, with platform, program URL and a methodology checklist). Both have status, notes and linked findings. action=list (compact board; optional kind=task|engagement, status=not_started|in_progress|on_hold|done, q=text) | get (one engagement to continue: id = the engagement id, or platform|program such as h1|acme; returns the card with its notes timeline, checklist and resolved findings, plus coverage: the cells still open — retry, blocked, in progress — and the live hosts nobody tested) | add_step (id or platform|program + text, or checklist[] for several: append steps to the checklist, keeping the rest; makes the program's card if it has none) | add (name required; kind defaults to engagement — pass kind=task for a to-do, which starts with no checklist; optional platform, program_url, status, priority, due_date, tags, finding_ids, checklist) | update (id + any of name, platform, program_url, status, priority, start_date, due_date, tags, finding_ids, checklist — finding_ids and checklist replace the list; steps kept by text stay ticked) | note (id or platform|program, text: append a note; makes the program's card if it has none) | link (id, ids: link more findings, keeping existing links) | check (id or platform|program, item = step number, id or text; done=false unticks) | delete (id: remove a task or engagement card for good). Continuing an engagement from another session: get it, work the unticked steps and the open cells, record each test with coverage action=record, tick steps with check, add what you plan with add_step and log progress with note.",
	InputSchema: obj(map[string]any{
		"action":      strProp("list | get | add | update | note | link | check | add_step | delete"),
		"kind":        strProp("task | engagement (add, update; filter for list)"),
		"id":          strProp("engagement id (get, update, note, link, check, add_step); get, note, check and add_step also take platform|program, e.g. h1|acme"),
		"q":           strProp("text filter on name, platform, URL and tags (action=list)"),
		"name":        strProp("engagement name, usually the program (add, update)"),
		"platform":    strProp("h1 | ywh | bc | it | sa | bizone | private | other (add, update)"),
		"program_url": strProp("program page URL, http(s) (add, update)"),
		"status":      strProp("not_started | in_progress | on_hold | done (add, update; filter for list)"),
		"priority":    strProp("low | normal | high (add, update)"),
		"start_date":  strProp("YYYY-MM-DD (update; set automatically when work starts)"),
		"due_date":    strProp("YYYY-MM-DD, empty clears (add, update)"),
		"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "tags, at most 8 (add, update)"},
		"finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids; must exist (add, update)"},
		"ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids to link (action=link)"},
		"text":        strProp("note text, at most 5000 characters (action=note); the step to add (action=add_step)"),
		"checklist":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "checklist steps in order, at most 200 (add, update: replaces the checklist; a step whose text is kept stays ticked; add_step: appended)"},
		"item":        strProp("checklist step to tick: 1-based number, step id, or text (exact, or a unique part of it) (action=check)"),
		"done":        map[string]any{"type": "boolean", "description": "tick (default true) or untick the step (action=check)"},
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
			return mcpText(mcpJSON(map[string]any{"id": plat + "|" + prog, "card": nil, "coverage": cov,
				"hint": "this program has no card yet: tasks action=add_step id=" + plat + "|" + prog + " (or note) makes one"}))
		}
		// The card's own fields stay at the top level, as before; coverage is
		// added beside them.
		out := map[string]any{}
		if b, err := json.Marshal(view(*card)); err == nil {
			_ = json.Unmarshal(b, &out)
		}
		out["coverage"] = cov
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
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "added": added, "checklist": e.Checklist,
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
		e, err := taskCreate(p)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(view(e)))
	case "tasks_update":
		p := mcpTaskPatch(args)
		steps, hasSteps := mcpChecklistArg(args["checklist"])
		e, err := taskMutate(getStr("id"), func(e *TaskEngagement, now time.Time) error {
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
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "checklist": e.Checklist,
			"progress": strconv.Itoa(v.ChecklistDone) + "/" + strconv.Itoa(len(e.Checklist))}))
	case "tasks_link_findings":
		ids := mcpIDs(args["ids"])
		if len(ids) == 0 {
			return mcpErr(taskBad("ids is required: the finding ids to link"))
		}
		e, err := taskLinkFindings(getStr("id"), ids)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "finding_ids": e.FindingIDs}))
	case "tasks_delete":
		// Deleting a task/engagement is admin-only (dashboard policy: a member
		// MCP token cannot delete tasks), even though the rest of tasks is open.
		if role != mcpRoleAdmin {
			return mcpErr(taskBad("deleting a task or engagement needs an admin token"))
		}
		id := getStr("id")
		if id == "" {
			return mcpErr(taskBad("id is required: the task or engagement to delete"))
		}
		if err := taskDelete(id); err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": id, "deleted": true}))
	}
	return mcpErr(taskBad("unknown tasks action"))
}
