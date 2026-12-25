package api

// What the scan's page does and the MCP tools scan_detail and scan_control offer too.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"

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
	entries, _ := utils.ReadPhaseLogFile(scanID, utils.ScanLogKey)
	entries = append(entries, utils.ReadPhaseLogBuffer(scanID, utils.ScanLogKey)...)
	if len(entries) > mcpScanLogLines {
		entries = entries[len(entries)-mcpScanLogLines:]
	}
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		lines = append(lines, fmt.Sprintf("%s %s %s", e.Timestamp.UTC().Format("15:04:05"), e.Level, e.Message))
	}
	return lines
}

// mcpScanPageAction runs a button of the scan's page (rescan, resume-run).
func mcpScanPageAction(h gin.HandlerFunc, scanID, role string) map[string]any {
	if scanID == "" {
		return mcpErr(fmt.Errorf("scan_id is required"))
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/scans/mcp", nil)
	c.Params = gin.Params{{Key: "id", Value: scanID}}
	c.Set("auth_sub", mcpActorOf(role))
	h(c)
	var out struct {
		New     string `json:"new_scan_id"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK {
		return mcpErr(fmt.Errorf("%s", firstNonEmptyStr(out.Error, http.StatusText(w.Code))))
	}
	mcpAudit("scan_run_again", scanID, firstNonEmptyStr(out.New, out.Message))
	if out.New == "" {
		return mcpText(out.Message)
	}
	return mcpText(fmt.Sprintf("%s: scan_id %s", out.Message, out.New))
}
