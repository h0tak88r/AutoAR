package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// A finding's label is derived from its status + human verdict (see
// db.findingStageExpr). The row pill lets the operator SET one of the four
// labels, so each choice maps to the stored fields that land the finding
// there. Setting a label never touches the reminder: "revisit this in 30
// days" is an independent axis, and a deferred finding keeps the label it
// earned.
type stageMutation struct {
	status     string
	verdict    string // human verdict to apply
	setVerdict bool   // false = leave the current verdict (e.g. "reported")
}

var settableStages = map[string]stageMutation{
	// The verdict keeps it there: without one, the label a review or a hunt gave
	// would come straight back.
	"not_reviewed":   {status: "discovered", verdict: "not_reviewed", setVerdict: true},
	"reportable":     {status: "validated", verdict: "", setVerdict: true},
	"reported":       {status: "submitted"},
	"not_reportable": {status: "rejected", verdict: "false_positive", setVerdict: true},
}

// applyFindingStage moves a finding to one of the four labels, mapping it to
// the stored status/verdict. Shared by the HTTP handler and the MCP tool.
// Returns the updated finding and any non-fatal warnings (e.g. a manual
// finding with no scan key can't carry a human verdict).
func applyFindingStage(id int64, stage string) (*db.Finding, []string, error) {
	_ = db.Init()
	m, ok := settableStages[stage]
	if !ok {
		return nil, nil, fmt.Errorf("unknown stage: %s (want %s)", stage, strings.Join(db.FindingStages, ", "))
	}
	f, err := db.GetFinding(id)
	if err != nil || f == nil {
		return nil, nil, fmt.Errorf("finding not found")
	}
	var warns []string
	refused := db.UpdateFindingStatus(id, m.status, "", "")
	if refused != nil {
		warns = append(warns, "status: "+refused.Error())
	}
	if m.setVerdict {
		if err := db.SetFindingVerdict(f, m.verdict); err != nil {
			warns = append(warns, "verdict: "+err.Error())
		}
	}
	// Refused, it may still have the label asked for: the one its review gave.
	// If not, it keeps the verdict it had, and with it the label it had.
	if refused != nil && m.setVerdict && f.AI != nil {
		if refs, err := db.FindingRefs([]int64{id}); err == nil && refs[id].Stage != stage {
			_ = db.SetFindingVerdict(f, f.AI.HumanVerdict)
		}
	}
	out, _ := db.GetFinding(id)
	return out, warns, nil
}

// POST /api/findings/:id/stage {stage} — move a finding to a lifecycle stage.
func apiFindingSetStage(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	var body struct {
		Stage string `json:"stage"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	out, warns, err := applyFindingStage(id, body.Stage)
	if err != nil {
		code := http.StatusBadRequest
		if err.Error() == "finding not found" {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.stage", fmt.Sprintf("#%d", id), body.Stage)
	hideFromMembers(requestIsAdmin(c), out)
	resp := gin.H{"status": "ok", "stage": body.Stage, "finding": out}
	if len(warns) > 0 {
		resp["warnings"] = warns
	}
	c.JSON(http.StatusOK, resp)
}
