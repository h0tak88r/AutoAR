package api

import (
	"fmt"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The `report_templates` MCP umbrella: the Markdown report templates a
// person copies from. Admin-only (dashboard policy: report template edits
// are an admin action, and the same holds through a member MCP token).
var mcpReportTemplatesTool = mcpTool{Name: "report_templates",
	Description: "Report templates saved under Settings (Markdown), for a person to copy; admin only. write_finding_report does not use them. action=list (every template, name + content) | get (one by name) | save (name + content; creates or overwrites) | delete (name; 'default' cannot be deleted).",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | get | save | delete"),
		"name":    strProp("template name (get, save, delete)"),
		"content": strProp("template Markdown (action=save)"),
	}, "action")}

func init() { mcpTools = append(mcpTools, mcpReportTemplatesTool) }

func mcpReportTemplates(action string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	switch action {
	case "list":
		rows, err := db.ListReportTemplates()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(rows))
	case "get":
		name := getStr("name")
		if name == "" {
			return mcpErr(fmt.Errorf("name is required (report_templates get)"))
		}
		t, err := db.GetReportTemplate(name)
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(t))
	case "save":
		name := getStr("name")
		content := getStr("content")
		if name == "" || content == "" {
			return mcpErr(fmt.Errorf("name and content are required (report_templates save)"))
		}
		if err := db.UpsertReportTemplate(name, content); err != nil {
			return mcpErr(err)
		}
		mcpAudit("report_template_save", name, "")
		return mcpText("report template saved: " + name)
	case "delete":
		name := getStr("name")
		if name == "" {
			return mcpErr(fmt.Errorf("name is required (report_templates delete)"))
		}
		if name == "default" {
			return mcpErr(fmt.Errorf("the default template cannot be deleted"))
		}
		if err := db.DeleteReportTemplate(name); err != nil {
			return mcpErr(err)
		}
		mcpAudit("report_template_delete", name, "")
		return mcpText("report template deleted: " + name)
	}
	return mcpErr(fmt.Errorf("report_templates: action must be one of list | get | save | delete"))
}
