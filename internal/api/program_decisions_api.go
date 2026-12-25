package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Program decisions — the chosen/refused/killed record behind the Programs
// page kill button and the Product validation panel. The full log is the
// training export ("why we pick some programs and refuse others").

// programDecisionReasonCodes is the curated reason vocabulary. Free text is
// always allowed alongside; the code makes the class machine-learnable.
var programDecisionReasonCodes = []string{
	"vdp_no_bounty",
	"scope_mismatch",
	"scope_wildcard_oos",
	"policy_exclusion_class",
	"program_gone",
	"private_no_invite",
	"cve_window",
	"informative_class_version_arm",
	"triage_precedent",
	"waf_blocked",
	"submission_gate",
	"low_value",
	"too_competitive",
	"other",
}

type programDecisionRequest struct {
	Platform    string `json:"platform" binding:"required"`
	Program     string `json:"program" binding:"required"`
	ProgramName string `json:"program_name"`
	Decision    string `json:"decision" binding:"required"`
	ReasonCode  string `json:"reason_code"`
	Reason      string `json:"reason"`
	Evidence    string `json:"evidence"`
	Outcome     string `json:"outcome"`
	Source      string `json:"source"`
}

// apiCreateProgramDecision is POST /api/programs/decisions — used by the
// Programs page kill button and by review flows recording verdicts.
func apiCreateProgramDecision(c *gin.Context) {
	var req programDecisionRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform, program and decision are required"})
		return
	}
	d := db.ProgramDecision{
		Platform:    strings.ToLower(strings.TrimSpace(req.Platform)),
		Program:     strings.TrimSpace(req.Program),
		ProgramName: strings.TrimSpace(req.ProgramName),
		Decision:    strings.ToLower(strings.TrimSpace(req.Decision)),
		ReasonCode:  strings.ToLower(strings.TrimSpace(req.ReasonCode)),
		Reason:      strings.TrimSpace(req.Reason),
		Evidence:    strings.TrimSpace(req.Evidence),
		Outcome:     strings.TrimSpace(req.Outcome),
		DecidedBy:   currentUsername(c),
	}
	if d.Source == "" {
		d.Source = "ui"
	}
	if d.ReasonCode != "" && !validReasonCode(d.ReasonCode) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown reason_code", "allowed": programDecisionReasonCodes})
		return
	}
	if !db.ValidProgramDecision(d.Decision) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "decision must be one of chosen, refused, killed, hold"})
		return
	}
	if !validProgramRef(d.Platform, d.Program) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid program handle"})
		return
	}
	if err := db.CreateProgramDecision(d); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "recorded"})
}

func validReasonCode(code string) bool {
	for _, allowed := range programDecisionReasonCodes {
		if code == allowed {
			return true
		}
	}
	return false
}

// apiListProgramDecisions is GET /api/programs/decisions — the latest verdict
// per program plus counts, for the Product validation panel.
func apiListProgramDecisions(c *gin.Context) {
	decisions, err := db.ListLatestProgramDecisions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	counts := map[string]int{}
	for _, d := range decisions {
		counts[d.Decision]++
	}
	c.JSON(http.StatusOK, gin.H{
		"decisions":    decisions,
		"total":        len(decisions),
		"counts":       counts,
		"reason_codes": programDecisionReasonCodes,
	})
}

// apiExportProgramDecisions is GET /api/programs/decisions/export — the full
// append-only log (training corpus).
func apiExportProgramDecisions(c *gin.Context) {
	all, err := db.ListAllProgramDecisions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if all == nil {
		all = []db.ProgramDecision{}
	}
	c.JSON(http.StatusOK, gin.H{"decisions": all, "total": len(all)})
}
