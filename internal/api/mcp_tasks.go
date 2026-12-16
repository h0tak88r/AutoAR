package api

// The `tasks` MCP umbrella: the same Tasks board the dashboard shows, so an
// agent working a program can log notes, move the engagement along and link
// the findings it files.

import (
	"strconv"
	"strings"
	"time"
)

var mcpTasksTool = mcpTool{Name: "tasks",
	Description: "Tasks board: plain to-do tasks (kind=task) and hunting engagements (kind=engagement: a program you work, with platform, program URL and a methodology checklist). Both have status, notes and linked findings. action=list (compact board; optional kind=task|engagement, status=not_started|in_progress|on_hold|done, q=text) | get (one card with its notes timeline and resolved findings: id) | add (name required; kind defaults to engagement — pass kind=task for a to-do, which starts with no checklist; optional platform, program_url, status, priority, due_date, tags, finding_ids, checklist) | update (id + any of name, platform, program_url, status, priority, start_date, due_date, tags, finding_ids, checklist — finding_ids and checklist replace the list; steps kept by text stay ticked) | note (id, text: append a note) | link (id, ids: link more findings, keeping existing links) | check (id, item = step number, id or text; done=false unticks).",
	InputSchema: obj(map[string]any{
		"action":      strProp("list | get | add | update | note | link | check"),
		"kind":        strProp("task | engagement (add, update; filter for list)"),
		"id":          strProp("engagement id (get, update, note, link)"),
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
		"text":        strProp("note text, at most 5000 characters (action=note)"),
		"checklist":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "checklist steps in order, at most 50 (add, update: replaces the checklist; a step whose text is kept stays ticked)"},
		"item":        strProp("checklist step to tick: 1-based number, step id, or text (exact, or a unique part of it) (action=check)"),
		"done":        map[string]any{"type": "boolean", "description": "tick (default true) or untick the step (action=check)"},
	}, "action")}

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
		i := taskFind(list, getStr("id"))
		if i < 0 {
			return mcpErr(errTaskNotFound)
		}
		return mcpText(mcpJSON(view(list[i])))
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
		e, err := taskAddNote(getStr("id"), getStr("text"))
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
		e, err := taskMutate(getStr("id"), func(e *TaskEngagement, _ time.Time) error {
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
	}
	return mcpErr(taskBad("unknown tasks action"))
}
