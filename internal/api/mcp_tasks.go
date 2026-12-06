package api

// The `tasks` MCP umbrella: the same Tasks board the dashboard shows, so an
// agent working a program can log notes, move the engagement along and link
// the findings it files.

import (
	"strings"
)

var mcpTasksTool = mcpTool{Name: "tasks",
	Description: "Tasks board of hunting engagements (programs you work: status, notes, linked findings). action=list (compact board; optional status=not_started|in_progress|on_hold|done, q=text) | get (one engagement with its notes timeline and resolved findings: id) | add (name required; optional platform, program_url, status, priority, due_date, tags, finding_ids) | update (id + any of name, platform, program_url, status, priority, start_date, due_date, tags, finding_ids — finding_ids replaces the list) | note (id, text: append a note) | link (id, ids: link more findings, keeping existing links).",
	InputSchema: obj(map[string]any{
		"action":      strProp("list | get | add | update | note | link"),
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
	}, "action")}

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
	p.Name, p.Platform, p.ProgramURL = str("name"), str("platform"), str("program_url")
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
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	switch name {
	case "tasks_list":
		tasksMu.Lock()
		list, err := loadTasks()
		tasksMu.Unlock()
		if err != nil {
			return mcpErr(err)
		}
		views, stats := taskViews(list, taskNow())
		status, q := strings.ToLower(getStr("status")), strings.ToLower(getStr("q"))
		rows := []map[string]any{}
		for _, v := range views {
			if status != "" && v.Status != status {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(v.Name+" "+v.Platform+" "+v.ProgramURL+" "+strings.Join(v.Tags, " ")), q) {
				continue
			}
			rows = append(rows, map[string]any{
				"id": v.ID, "name": v.Name, "platform": v.Platform, "status": v.Status, "priority": v.Priority,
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
		return mcpText(mcpJSON(taskViewOf(list[i])))
	case "tasks_add":
		e, err := taskCreate(mcpTaskPatch(args))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(taskViewOf(e)))
	case "tasks_update":
		e, err := taskUpdate(getStr("id"), mcpTaskPatch(args))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(taskViewOf(e)))
	case "tasks_note":
		e, err := taskAddNote(getStr("id"), getStr("text"))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(map[string]any{"ok": true, "id": e.ID, "notes": len(e.Entries)}))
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
