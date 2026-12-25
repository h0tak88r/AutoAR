package api

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// Program intel — the "Hall of Fame" labels + notes behind the Programs-tab
// drawer editor and the Hall of Fame panel. Labels record how a program
// actually behaves on triage; one label ("accepts-version-only") is read by the
// template watcher to lift the fleet-wide version-only suppression for that
// program's hosts (see versionOnlyLabeledPass). Operator-only surface, audited.

// programLabelDef is a curated label with its meaning. Custom (free) slugs are
// allowed alongside; the curated set drives the UI chips and tooltips, and
// marks the one label the pipeline acts on.
type programLabelDef struct {
	Slug           string `json:"slug"`
	Display        string `json:"display"`
	Meaning        string `json:"meaning"`
	DrivesPipeline bool   `json:"drives_pipeline"`
}

// programIntelLabels is the curated vocabulary. Order is the chip order in the
// drawer.
var programIntelLabels = []programLabelDef{
	{
		Slug: db.LabelAcceptsVersionOnly, Display: "Accepts version-only", DrivesPipeline: true,
		Meaning: "Pays for a version/banner finding backed by reachability, without a landed exploit. " +
			"Lifts the v4.75.0 suppression: version-only CVE templates run as a targeted pass against this program's scope hosts (High/Critical, alert-only).",
	},
	{
		Slug: "accepts-fresh-cve", Display: "Accepts fresh CVEs",
		Meaning: "Pays on CVEs reported inside the first ~30 days of publication — no disclosure-window wait. Intelligence only; there is no code gate to lift.",
	},
	{
		Slug: "pays-cve", Display: "Pays for CVEs",
		Meaning: "Accepts known-CVE / n-day reports at all (does not exclude the class).",
	},
	{
		Slug: "fast-triage", Display: "Fast triage",
		Meaning: "Quick validation and payout turnaround.",
	},
	{
		Slug: "generous", Display: "Generous",
		Meaning: "Pays at or above market for the severity.",
	},
}

// validLabelSlug accepts the kebab-case tags the UI emits (curated or custom):
// lowercase letters, digits and single hyphens, 2–40 chars.
var labelSlugRE = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func validLabelSlug(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) >= 2 && len(s) <= 40 && labelSlugRE.MatchString(s)
}

type programIntelRequest struct {
	Platform    string                    `json:"platform" binding:"required"`
	Program     string                    `json:"program" binding:"required"`
	ProgramName string                    `json:"program_name"`
	Labels      []string                  `json:"labels"`
	Note        string                    `json:"note"`
	Evidence    []db.ProgramIntelEvidence `json:"evidence"`
}

// apiListProgramIntel is GET /api/programs/intel — every labeled/noted program
// (the Hall of Fame) plus the curated label vocabulary for the UI.
func apiListProgramIntel(c *gin.Context) {
	rows, err := db.ListProgramIntel()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if rows == nil {
		rows = []db.ProgramIntel{}
	}
	c.JSON(http.StatusOK, gin.H{
		"programs": rows,
		"total":    len(rows),
		"labels":   programIntelLabels,
	})
}

// apiSaveProgramIntel is POST /api/programs/intel — upsert one program's labels
// and notes. An empty payload clears the row.
func apiSaveProgramIntel(c *gin.Context) {
	var req programIntelRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and program are required"})
		return
	}
	program := strings.TrimSpace(req.Program)
	if !validProgramRef(strings.ToLower(strings.TrimSpace(req.Platform)), program) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid program handle"})
		return
	}
	labels := make([]string, 0, len(req.Labels))
	for _, l := range req.Labels {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" {
			continue
		}
		if !validLabelSlug(l) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid label: " + l + " (use lowercase-kebab, 2–40 chars)"})
			return
		}
		labels = append(labels, l)
	}
	// Keep only evidence rows that carry something.
	var evidence []db.ProgramIntelEvidence
	for _, e := range req.Evidence {
		e.Label = strings.ToLower(strings.TrimSpace(e.Label))
		e.URL = strings.TrimSpace(e.URL)
		e.Severity = strings.TrimSpace(e.Severity)
		e.Outcome = strings.TrimSpace(e.Outcome)
		e.Bounty = strings.TrimSpace(e.Bounty)
		e.Note = strings.TrimSpace(e.Note)
		if e.URL == "" && e.Note == "" && e.Severity == "" && e.Outcome == "" && e.Bounty == "" {
			continue
		}
		evidence = append(evidence, e)
	}
	id, err := db.UpsertProgramIntel(db.ProgramIntel{
		Platform:    strings.ToLower(strings.TrimSpace(req.Platform)),
		Program:     program,
		ProgramName: strings.TrimSpace(req.ProgramName),
		Labels:      labels,
		Note:        strings.TrimSpace(req.Note),
		Evidence:    evidence,
		UpdatedBy:   currentUsername(c),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	audit(c, "program.intel.save", strings.ToLower(strings.TrimSpace(req.Platform))+"/"+program, strings.Join(labels, ","))
	c.JSON(http.StatusOK, gin.H{"status": "saved", "id": id, "cleared": id == 0})
}
