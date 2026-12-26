package api

import (
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The `report_templates` MCP umbrella: the Markdown report templates a person copies
// from. Everybody who is signed in edits them on their page, so members do here too.
var mcpReportTemplatesTool = mcpTool{Name: "report_templates",
	Description: "Report templates of the Report templates page (Markdown), for a person to copy. write_finding_report does not use them. action=list (every template, name + content) | get (one by name) | save (name + content; creates or overwrites) | delete (name, and the same once more in confirm; 'default' cannot be deleted).",
	InputSchema: obj(map[string]any{
		"action":  strProp("list | get | save | delete"),
		"name":    strProp("template name (get, save, delete)"),
		"content": strProp("template Markdown (action=save)"),
		"confirm": strProp("the same name once more (action=delete)"),
	}, "action")}

func init() { mcpTools = append(mcpTools, mcpReportTemplatesTool) }

func mcpReportTemplates(role, action string, args map[string]any) map[string]any {
	name := argStr(args, "name")
	at := gin.Params{{Key: "name", Value: name}}
	switch action {
	case "list":
		ensureReportTemplatesMigrated()
		rows, err := db.ListReportTemplates()
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(rows))
	case "get":
		return mcpPageText(role, apiGetReportTemplate, mcpPageCall{Params: at})
	case "save":
		content := argStr(args, "content")
		if name == "" || content == "" {
			return mcpErr(fmt.Errorf("name and content are required (report_templates save)"))
		}
		out, err := mcpPage(role, apiSaveReportTemplate, mcpPageCall{Body: map[string]any{"name": name, "content": content}})
		if err != nil {
			return mcpErr(err)
		}
		auditActor(mcpActorOf(role), "report_template_save", mcpStrArg(out["name"]), "")
		return mcpText("report template saved: " + mcpStrArg(out["name"]))
	case "delete":
		if strings.EqualFold(normalizeTemplateName(name), "default") {
			return mcpErr(fmt.Errorf("the default template cannot be deleted"))
		}
		if err := mcpSaidTwice(args, name, "deleting a template"); err != nil {
			return mcpErr(err)
		}
		if _, err := mcpPage(role, apiDeleteReportTemplate, mcpPageCall{Params: at, Body: map[string]any{}}); err != nil {
			return mcpErr(err)
		}
		auditActor(mcpActorOf(role), "report_template_delete", name, "")
		return mcpText("report template deleted: " + name)
	}
	return mcpErr(fmt.Errorf("report_templates: action must be one of list | get | save | delete"))
}
