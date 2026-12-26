package api

// What the scan's page does and the MCP tools scan_detail and scan_control offer too.

import (
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

const mcpScanLogLines = 200

// mcpActorOf is who a scan started over MCP belongs to.
func mcpActorOf(role string) string {
	if role != mcpRoleAdmin {
		return mcpMemberScanActor
	}
	return mcpScanActor
}

// mcpScanRefHider blanks the ids of private scans for a member's token.
func mcpScanRefHider(role string) func(*string) {
	if role == mcpRoleAdmin {
		return func(*string) {}
	}
	return privateScanHider()
}

// mcpScanLog is the end of the log on the scan's page.
func mcpScanLog(scanID string) []string {
	lines := phaseLogLines(scanID, utils.ScanLogKey)
	return lines[max(len(lines)-mcpScanLogLines, 0):]
}

// mcpScanPageAction runs a button of the scan's page (rescan, resume-run).
func mcpScanPageAction(h gin.HandlerFunc, scanID, role string) map[string]any {
	if scanID == "" {
		return mcpErr(fmt.Errorf("scan_id is required"))
	}
	res, err := mcpPage(role, h, mcpPageCall{ID: scanID, Body: map[string]any{}})
	if err != nil {
		return mcpErr(err)
	}
	started, message := mcpStrArg(res["new_scan_id"]), mcpStrArg(res["message"])
	mcpAudit("scan_run_again", scanID, firstNonEmptyStr(started, message))
	if started == "" {
		return mcpText(message)
	}
	return mcpText(fmt.Sprintf("%s: scan_id %s", message, started))
}

// mcpEditScan changes the title, the description and who sees a scan, as its page does.
func mcpEditScan(role, scanID string, args map[string]any) map[string]any {
	body := map[string]any{}
	for _, k := range []string{"name", "description"} {
		if v, ok := args[k].(string); ok {
			body[k] = v
		}
	}
	if v, ok := args["private"].(bool); ok {
		body["private"] = v
	}
	if scanID == "" || len(body) == 0 {
		return mcpErr(fmt.Errorf("give scan_id and name, description or private"))
	}
	if _, err := mcpPage(role, scanGate(apiUpdateScanMeta), mcpPageCall{ID: scanID, Body: body}); err != nil {
		return mcpErr(err)
	}
	return mcpText("scan updated")
}

func mcpDeleteScan(role, scanID string, args map[string]any) map[string]any {
	if err := mcpSaidTwice(args, scanID, "deleting a scan"); err != nil {
		return mcpErr(err)
	}
	if _, err := mcpPage(role, scanGate(apiDeleteScan), mcpPageCall{ID: scanID, Body: map[string]any{}}); err != nil {
		return mcpErr(err)
	}
	return mcpText("deleted " + scanID)
}

// mcpSaidTwice refuses what is final until confirm names the same thing once more, as the
// hunt tools do.
func mcpSaidTwice(args map[string]any, id, what string) error {
	if id == "" || !strings.EqualFold(huntWord(args["confirm"]), id) {
		return fmt.Errorf("%s is final. Say the same id once more in confirm, and only when the person wants exactly this", what)
	}
	return nil
}

// scanTypePipeline is the scan over the root domains of all programs. Only run_scan has it:
// the page starts it by hand too, so it is no type for schedules or the scope autopilot.
const scanTypePipeline = "pipeline"

func mcpLaunchPipeline(role, target, template, name string, args map[string]any) (scanID, msg string, err error) {
	if target != "" {
		return "", "", fmt.Errorf("pipeline takes no target: it goes over every program. For one root domain use recon or domain_run")
	}
	if !argBool(args, "corpus") {
		return "", "", fmt.Errorf("pipeline goes over the root domains of EVERY program and can run for hours; set corpus=true to confirm that")
	}
	body := map[string]any{"name": name, "template": template, "collect_only": argBool(args, "collect_only"),
		"max_roots": max(argInt(args, "max_roots", 0), 0), "threads": max(argInt(args, "threads", 0), 0)}
	if v, ok := args["new_roots_only"].(bool); ok {
		body["new_roots_only"] = v
	}
	res, err := mcpPage(role, apiRunRootPipeline, mcpPageCall{Body: body})
	if err != nil {
		return "", "", err
	}
	return mcpStrArg(res["scan_id"]), mcpStrArg(res["message"]), nil
}
