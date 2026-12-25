package api

// One CVE with everything a person can see and change about it: did it run,
// is it real, its template, its PoCs and its last PoC-day run. The CVE Radar
// page opens it with a click, and the MCP tool "cves" reads and changes the
// same things. Only the page starts or approves a scan.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

type cveDetail struct {
	*db.CVERecord
	Run    *db.PocdayRun   `json:"run"`
	Flag   *db.CVEFlag     `json:"flag,omitempty"`
	Proofs []db.CVEPoCLink `json:"proofs"`
	// The template shown on the CVE: the one that waits for approval, else the
	// saved one, else that of its last run.
	Template       string `json:"template"`
	TemplateID     string `json:"template_id,omitempty"`
	TemplateSource string `json:"template_source,omitempty"`
	TemplateBy     string `json:"template_by,omitempty"`
	TemplateAt     int64  `json:"template_at,omitempty"`
	TemplateCut    bool   `json:"template_cut,omitempty"` // too long, shown in part: not to be edited
}

// cveDetailOf collects a tracked CVE's detail; hide blanks the ids of scans
// the reader may not see.
func cveDetailOf(cve string, hide func(*string)) (*cveDetail, error) {
	rec, err := db.GetCVE(cve)
	if err != nil {
		return nil, err
	}
	run, err := db.GetPocdayRun(cve)
	if err != nil {
		return nil, err
	}
	saved, err := db.GetCVETemplate(cve)
	if err != nil {
		return nil, err
	}
	// Retroactive PoC-author blocklist: drop proofs from a now-blocked
	// author/link and un-confirm a CVE whose proofs were all blocked.
	cveRadarFilterProofs(rec)
	rec.RunState = db.CVERunState(rec, run)
	hide(&rec.ScanID)
	d := &cveDetail{CVERecord: rec, Run: run, Flag: cveFlagOf(cve), Proofs: []db.CVEPoCLink{}}
	if l := pocdayLinks(rec); len(l) > 0 {
		d.Proofs = l
	}
	if saved != nil {
		rec.SavedTemplate = saved.Source
	}
	d.Template, d.TemplateID, d.TemplateSource = cveTemplateNow(run, saved)
	if saved != nil && saved.Body == d.Template {
		d.TemplateBy, d.TemplateAt = saved.SavedBy, saved.SavedAt
	}
	if len(d.Template) > pocdayTemplateMax {
		d.Template, d.TemplateCut = clipText(d.Template, pocdayTemplateMax), true
	}
	if run != nil {
		hide(&run.ScanID)
		hide(&run.SweepScanID)
	}
	return d, nil
}

// cveTemplateNow is the template a CVE shows, its id and its source.
func cveTemplateNow(run *db.PocdayRun, saved *db.CVETemplate) (text, id, source string) {
	if run != nil && (saved == nil || run.Status == pocdayAwaiting) {
		if text = pocdayTemplateText(run.TemplatePath); text != "" {
			return text, run.TemplateID, run.TemplateSource
		}
	}
	if saved != nil {
		return saved.Body, saved.TemplateID, saved.Source
	}
	return "", "", ""
}

// GET /api/cves/:id
func apiGetCVE(c *gin.Context) {
	d, err := cveDetailOf(strings.ToUpper(strings.TrimSpace(c.Param("id"))), scanRefHider(c))
	if err != nil {
		cveChangeError(c, err)
		return
	}
	c.JSON(http.StatusOK, d)
}

func cveChangeError(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, db.ErrCVENotFound) {
		status = http.StatusNotFound
	} else if errors.Is(err, db.ErrCVERemoved) {
		status = http.StatusConflict
	}
	c.JSON(status, gin.H{"error": err.Error()})
}

// cveVerdictOf maps how people write a verdict to the stored one; ok is false
// when it is none of them ("" and "none" clear it).
func cveVerdictOf(s string) (verdict string, ok bool) {
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case "", "none", "not_checked":
		return db.CVEVerdictNone, true
	case db.CVEVerdictValidated, "valid":
		return db.CVEVerdictValidated, true
	default:
		k := db.NormalizeCVEFlagKind(v)
		return k, k == db.CVEFlagFalsePositive || k == db.CVEFlagInvalid
	}
}

const cveVerdictHelp = "verdict must be validated, false_positive, invalid or none"

// PATCH /api/cves/:id/verdict {"verdict": "validated" | "false_positive" | "invalid" | "none", "reason": "…"}
// (admin and members). A false positive leaves the table and is not scanned or
// alerted until the verdict changes.
func apiSetCVEVerdict(c *gin.Context) {
	id := strings.ToUpper(strings.TrimSpace(c.Param("id")))
	var body struct {
		Verdict *string `json:"verdict"`
		Reason  string  `json:"reason"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Verdict == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": cveVerdictHelp})
		return
	}
	verdict, ok := cveVerdictOf(*body.Verdict)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": cveVerdictHelp})
		return
	}
	if err := db.SetCVEVerdict(id, verdict, body.Reason, firstNonEmptyStr(currentUsername(c), "dashboard")); err != nil {
		cveChangeError(c, err)
		return
	}
	audit(c, "cve.verdict", id, strings.TrimSpace(firstNonEmptyStr(verdict, "none")+" "+clipText(body.Reason, 300)))
	c.JSON(http.StatusOK, gin.H{"cve_id": id, "verdict": verdict})
}

// PUT /api/cves/:id/template {"template": "…"} — save a template on the CVE
// (admin and members); an empty one takes the saved one off. It does not start
// a scan.
func apiSaveCVETemplate(c *gin.Context) {
	id := strings.ToUpper(strings.TrimSpace(c.Param("id")))
	var body struct {
		Template string `json:"template"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send the template"})
		return
	}
	if strings.TrimSpace(body.Template) == "" {
		if run, err := db.GetPocdayRun(id); err == nil && run != nil && run.Status == pocdayAwaiting {
			c.JSON(http.StatusConflict, gin.H{"error": "this template waits for approval: reject it instead"})
			return
		}
		if err := db.DeleteCVETemplate(id); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		audit(c, "cve.template", id, "removed")
		c.JSON(http.StatusOK, gin.H{"cve_id": id, "template_id": ""})
		return
	}
	t, status, why := cveSaveTemplate(id, body.Template, pocdayEditedSource, firstNonEmptyStr(currentUsername(c), "dashboard"))
	if status != 0 {
		c.JSON(status, gin.H{"error": why})
		return
	}
	audit(c, "cve.template", id, t.TemplateID+" sha256:"+templateSHA(t.Body)[:12])
	c.JSON(http.StatusOK, gin.H{"cve_id": id, "template_id": t.TemplateID})
}

// cveSaveTemplate checks a template and saves it on a tracked CVE. When the CVE
// already asked for a scan (it waits for approval, or no template was found),
// the new template is the one that waits. It returns an HTTP status and why
// when it refuses (0 = saved).
func cveSaveTemplate(cve, text, source, by string) (saved db.CVETemplate, status int, why string) {
	rec, err := db.GetCVE(cve)
	if errors.Is(err, db.ErrCVENotFound) {
		return saved, http.StatusNotFound, cve + " is not tracked by the radar"
	}
	if f := cveFlagOf(cve); f != nil {
		return saved, http.StatusConflict, fmt.Sprintf("%s is off the radar (%s): restore it or change its verdict first", cve, db.CVEFlagLabel(f.Kind))
	}
	run, runErr := db.GetPocdayRun(cve)
	if err = errors.Join(err, runErr); err != nil {
		return saved, http.StatusInternalServerError, err.Error()
	}
	t, status, why := pocdayCheckTemplate(text)
	if status != 0 {
		return saved, status, why
	}
	saved = db.CVETemplate{CVEID: cve, Source: source, TemplateID: t.ID, Body: t.Raw, SavedBy: by}
	if err := db.SaveCVETemplate(saved); err != nil {
		return saved, http.StatusInternalServerError, err.Error()
	}
	if run == nil || !(run.Status == pocdayAwaiting || (run.SweepScanID == "" && (run.Status == pocdayNoTemplate || run.Status == pocdayError))) {
		return saved, 0, ""
	}
	prev := run.Status
	run.TemplateSource, run.TemplateID = source, t.ID
	var saveErr error
	tpl := &pocdayTemplate{T: t, Source: source}
	save := func(st, note string) {
		run.Status, run.Note = st, note
		saveErr = db.SavePocdayRun(run)
	}
	if source == pocdayAgentSource {
		pocdayAwaitApproval(run, rec, tpl, prev, false, save)
	} else {
		pocdayPark(run, tpl, prev, save) // the person who saved it knows
	}
	if saveErr != nil {
		return saved, http.StatusInternalServerError, saveErr.Error()
	}
	return saved, 0, ""
}

// pocdayOwnTemplate is the template saved on a CVE, ready for a run (nil = none).
func pocdayOwnTemplate(cve string) *pocdayTemplate {
	saved, err := db.GetCVETemplate(cve)
	if err != nil || saved == nil {
		return nil
	}
	t, err := templateFromRaw(saved.Body, "", false)
	if err != nil {
		return nil
	}
	path, _, err := pocdayStageTemplateCopy(cve, saved.Source, saved.Body)
	if err != nil {
		return nil
	}
	return &pocdayTemplate{T: t, Source: saved.Source, Path: path}
}

// pocdayRunText runs exactly the text a person has in front of them on the
// CVE's page: a changed one is saved on the CVE first. Their click is the
// approval. It returns an HTTP status and why when it refuses (0 = queued).
func pocdayRunText(cve, text, actor string) (queued bool, run *db.PocdayRun, status int, why string) {
	run, err := db.GetPocdayRun(cve)
	if err != nil {
		return false, nil, http.StatusInternalServerError, err.Error()
	}
	if run == nil {
		run = &db.PocdayRun{CVEID: cve, QueuedAt: pocdayNow().Unix()}
	} else if pocdayActive(run.Status) {
		return false, run, http.StatusConflict, cve + " is already queued or running"
	}
	saved, err := db.GetCVETemplate(cve)
	if err != nil {
		return false, run, http.StatusInternalServerError, err.Error()
	}
	have, id, source := cveTemplateNow(run, saved)
	if templateLines(text) != templateLines(have) {
		t, status, why := pocdayCheckTemplate(text)
		if status != 0 {
			return false, run, status, why
		}
		have, id, source = t.Raw, t.ID, pocdayEditedSource
		if err := db.SaveCVETemplate(db.CVETemplate{CVEID: cve, Source: source, TemplateID: id, Body: have, SavedBy: actor}); err != nil {
			return false, run, http.StatusInternalServerError, err.Error()
		}
	}
	if strings.TrimSpace(have) == "" {
		return false, run, http.StatusBadRequest, "the template is empty"
	}
	path, _, err := pocdayStageTemplateCopy(cve, pocdayStageLabel(source), have)
	if err != nil {
		return false, run, http.StatusInternalServerError, "could not store the template: " + err.Error()
	}
	run.TemplateSource, run.TemplateID, run.TemplatePath, run.PendingSHA = source, id, path, templateSHA(have)
	return pocdayApproveRun(run, actor)
}

// templateLines is a template with plain line ends (a browser may send Windows ones).
func templateLines(s string) string {
	return strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s)
}
