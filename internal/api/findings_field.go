package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// Inline per-cell edits for the Notion-style Findings grid. One contract for
// every editable cell: {field, value}. The field is validated against the
// allowlist and the value by the underlying store (severity / status enums,
// stage mapping). Member-accessible like the rest of the Findings pipeline.
var inlineFindingFields = map[string]bool{
	"status":   true,
	"severity": true,
	"program":  true,
	"owner":    true,
	"title":    true,
	"host":     true,
	"label":    true, // one of db.FindingStages → mapped to status/verdict
}

// apiFindingSetField handles PATCH /api/findings/:id/field {field, value}.
func apiFindingSetField(c *gin.Context) {
	_ = db.Init()
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	var body struct {
		Field string `json:"field"`
		Value string `json:"value"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	field := strings.ToLower(strings.TrimSpace(body.Field))
	if !inlineFindingFields[field] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unknown field: " + field})
		return
	}
	val := strings.TrimSpace(body.Value)

	// The label is a derived lifecycle stage, so it has its own mapping.
	if field == "label" {
		out, warns, err := applyFindingStage(id, val)
		if err != nil {
			code := http.StatusBadRequest
			if err.Error() == "finding not found" {
				code = http.StatusNotFound
			}
			c.JSON(code, gin.H{"error": err.Error()})
			return
		}
		audit(c, "finding.field", strconv.FormatInt(id, 10), "label="+val)
		resp := gin.H{"status": "updated", "finding": out}
		if len(warns) > 0 {
			resp["warnings"] = warns
		}
		c.JSON(http.StatusOK, resp)
		return
	}

	var e db.FindingEdit
	switch field {
	case "status":
		e.Status = &val
	case "severity":
		e.Severity = &val
	case "program":
		e.Program = &val
	case "owner":
		e.Owner = &val
	case "title":
		e.Title = &val
	case "host":
		e.Host = &val
	}
	if err := db.UpdateFindingFields(id, e); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, db.ErrFindingNotFound) {
			code = http.StatusNotFound
		}
		c.JSON(code, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.field", strconv.FormatInt(id, 10), field+"="+val)
	rec, _ := db.GetFinding(id)
	c.JSON(http.StatusOK, gin.H{"status": "updated", "finding": rec})
}
