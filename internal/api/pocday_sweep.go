package api

// The run of a PoC-day template: one nuclei sweep over every live target. No
// host is picked or left out by its fingerprint. A fingerprint misses products
// behind a proxy, a custom title or a blank page, and those are exactly the
// hosts nobody else has tested.
//
//	queued + SweepPending   waiting for the scan slot
//	running + SweepScanID   the sweep runs; a restart resumes it by its scan id
//	done | error            settled from the scan's own record

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Sources of the templates saved on a CVE: one a person wrote or changed, and
// one an agent sent over MCP.
const (
	pocdayEditedSource = "edited"
	pocdayAgentSource  = "agent"
)

// pocdayTemplateMax caps an edited template and what the drawer loads.
const pocdayTemplateMax = 256 << 10

// pocdaySweepMu makes "is it still pending → launch → save the scan id" one
// step, so the worker and the housekeeping tick cannot launch a CVE twice and
// a sweep that ends at once is settled after its scan id was saved.
var pocdaySweepMu sync.Mutex

// pocdayPausedNote is a run's note while its sweep is paused.
const pocdayPausedNote = "the scan is paused; Resume on the Scans page goes on"

// pocdaySweepFn is a seam for tests.
var pocdaySweepFn = pocScanLaunchSweep

// pocdaySweeping reports whether a run is waiting for its sweep or in it.
func pocdaySweeping(r *db.PocdayRun) bool {
	return r != nil && ((r.Status == pocdayQueued && r.SweepPending) || (r.Status == pocdayRunning && r.SweepScanID != ""))
}

// pocdaySweepWait says what the sweep has to wait for ("" = go). A template a
// person approved does not wait behind a running sweep: it takes the slot
// after that sweep's current batch (see acquireGlobalSweep).
func pocdaySweepWait(r *db.PocdayRun) string {
	if pocScanBridgeBusy.Load() {
		return "another CVE's scan"
	}
	if r.ApprovedSHA != "" {
		return rootPipelinesBusy()
	}
	return globalNucleiSweepBusy()
}

// pocdayLaunchSweep starts the pending sweep of a run when nothing is in its
// way. It returns false when the sweep did not start now.
func pocdayLaunchSweep(r *db.PocdayRun) bool {
	pocdaySweepMu.Lock()
	defer pocdaySweepMu.Unlock()
	cur, err := db.GetPocdayRun(r.CVEID)
	if err != nil || cur == nil {
		return false
	}
	*r = *cur
	if !r.SweepPending || r.SweepScanID != "" || r.TemplatePath == "" {
		return false
	}
	if db.CVEFlagged(r.CVEID) {
		return false // stays pending: it runs once the CVE is unflagged
	}
	save := func() {
		if err := db.SavePocdayRun(r); err != nil {
			logger.GetLogger().Infof("[POC-DAY] %s: save failed: %v", r.CVEID, err)
		}
	}
	if wait := pocdaySweepWait(r); wait != "" {
		if note := "waiting for " + wait + " to finish, then it runs on all live targets"; r.Note != note {
			r.Note = note
			save()
		}
		return false
	}
	drop := func(status, why string) bool {
		r.SweepPending, r.Status, r.Note = false, status, why
		save()
		return false
	}
	raw, err := os.ReadFile(r.TemplatePath)
	if err != nil {
		return drop(pocdayError, "not run: the template copy is gone")
	}
	if !pocdayTemplateApproved(r, string(raw)) {
		// Queued again, it stops at the approval step.
		return drop(pocdayQueued, "not run: the template is not approved")
	}
	t, err := templateFromRaw(string(raw), r.TemplatePath, r.TemplateSource == "pdcp" || r.TemplateSource == "github")
	if err != nil {
		return drop(pocdayError, "not run: "+err.Error())
	}
	cvss := 0.0
	if rec, err := db.GetCVE(r.CVEID); err == nil && rec != nil {
		cvss = rec.CVSSScore
	}
	scanID, ok := pocdaySweepFn(r.CVEID, cvss, t, r.ApprovedSHA != "")
	if !ok {
		return false
	}
	r.SweepScanID, r.SweepPending, r.Status = scanID, false, pocdayRunning
	r.StartedAt, r.FinishedAt, r.Hits = pocdayNow().Unix(), 0, 0
	r.Hosts = int(fingerprintCoverageCached().Live)
	r.Note = "running on all live targets"
	save()
	return true
}

// pocdaySettleSweep closes a run whose sweep ended, from the scan's record.
// The sweep calls it when it ends, and the housekeeping tick calls it for
// sweeps that a restart resumed.
func pocdaySettleSweep(cve string) {
	pocdaySweepMu.Lock()
	defer pocdaySweepMu.Unlock()
	r, err := db.GetPocdayRun(cve)
	if err != nil || r == nil || r.Status != pocdayRunning || r.SweepScanID == "" {
		return
	}
	rec, err := db.GetScan(r.SweepScanID)
	if err != nil || rec == nil {
		if err != nil && strings.Contains(err.Error(), "not found") && pocdayNow().Sub(time.Unix(r.UpdatedAt, 0)) > pocdayStuckAfter {
			r.Status, r.Note, r.FinishedAt = pocdayError, "the scan's record was deleted; Re-run starts it again", pocdayNow().Unix()
			_ = db.SavePocdayRun(r)
		}
		return
	}
	hits := rec.FilesUploaded // nuclei sweeps keep their match count here
	switch strings.ToLower(rec.Status) {
	case "completed", "done":
		r.Status, r.Note = pocdayDone, fmt.Sprintf("%d hit(s) on all live targets", hits)
	case "failed", "error", "cancelled", "canceled", "stopped", "timeout", "interrupted":
		r.Status, r.Note = pocdayError, fmt.Sprintf("the scan ended early (%s) with %d hit(s); Re-run starts it again", rec.Status, hits)
	default:
		// Still going, or paused: say which on the CVE's page.
		note := r.Note
		if strings.EqualFold(rec.Status, scanStatusPaused) {
			note = pocdayPausedNote
		} else if note == pocdayPausedNote {
			note = "running on all live targets"
		}
		if note != r.Note {
			r.Note = note
			_ = db.SavePocdayRun(r)
		}
		return
	}
	r.Hits, r.FinishedAt = hits, pocdayNow().Unix()
	if rec.CompletedAt != nil && !rec.CompletedAt.IsZero() {
		r.FinishedAt = rec.CompletedAt.Unix()
	}
	if err := db.SavePocdayRun(r); err != nil {
		logger.GetLogger().Infof("[POC-DAY] %s: save failed: %v", r.CVEID, err)
		return
	}
	tag := "[DONE]"
	if r.Status == pocdayError {
		tag = "[WARNING]"
	}
	pocdayNotify(fmt.Sprintf("%s **PoC-day** — `%s`: %s · PoC→result %s (scan `%s`).",
		tag, r.CVEID, utils.DiscordEscapeTrunc(r.Note, 300), pocdayAgo(r.PoCAt, time.Unix(r.FinishedAt, 0)), r.SweepScanID))
}

// pocdayCheckTemplate reads a template somebody wrote and says whether it can
// run here: it returns the HTTP status and why when it cannot (0 = it can). The
// returned template has plain line ends.
func pocdayCheckTemplate(text string) (t pdcpTemplate, status int, why string) {
	text = templateLines(text)
	refuse := func(why string) (pdcpTemplate, int, string) { return pdcpTemplate{}, http.StatusBadRequest, why }
	if strings.TrimSpace(text) == "" {
		return refuse("the template is empty")
	}
	if len(text) > pocdayTemplateMax {
		return refuse(fmt.Sprintf("the template is larger than %d KB", pocdayTemplateMax>>10))
	}
	t, err := templateFromRaw(text, "", false)
	if err != nil {
		return refuse(err.Error())
	}
	if reason := nucleiTemplateUnsafeReason(text); reason != "" {
		return refuse("this template cannot run here: " + reason)
	}
	if t.Severity == "" || t.Severity == "info" {
		return refuse("set info.severity to low, medium, high or critical: info templates are never run")
	}
	if missing := pocdayMissingInfo(text); missing != "" {
		return refuse("nuclei needs " + missing + " in the template")
	}
	if nucleiTemplateBlocked(t.ID) {
		return refuse(t.ID + " is on the list of templates that are never run (NUCLEI_TEMPLATE_IGNORE)")
	}
	if err := pocdayCompileText(text); err != nil {
		return refuse("nuclei does not accept this template. Check the indentation, the matcher and extractor types, the regular expressions, and that it has a request. (" + err.Error() + ")")
	}
	return t, 0, ""
}

// pocdayApplyEdit puts the approver's version of the template in place of the
// one that waits, and saves it on the CVE. It changes run only (the caller
// saves it together with the approval) and returns the HTTP status and why when
// the template cannot run. The version that waits, sent back unchanged, is not
// an edit.
func pocdayApplyEdit(run *db.PocdayRun, waiting, edited, by string) (status int, why string) {
	if templateLines(edited) == templateLines(waiting) {
		return 0, ""
	}
	t, status, why := pocdayCheckTemplate(edited)
	if status != 0 {
		return status, why
	}
	path, _, err := pocdayStageTemplateCopy(run.CVEID, pocdayEditedSource, t.Raw)
	if err == nil {
		err = db.SaveCVETemplate(db.CVETemplate{CVEID: run.CVEID, Source: pocdayEditedSource, TemplateID: t.ID, Body: t.Raw, SavedBy: by})
	}
	if err != nil {
		return http.StatusInternalServerError, "could not store the template: " + err.Error()
	}
	run.TemplateSource, run.TemplateID, run.TemplatePath = pocdayEditedSource, t.ID, path
	run.PendingSHA = templateSHA(t.Raw)
	return 0, ""
}

// pocdayMissingInfo names the info fields nuclei insists on that a template
// does not have; nuclei itself only says that nothing was loaded.
func pocdayMissingInfo(raw string) string {
	var m nucleiTemplateMeta
	if yaml.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	var missing []string
	if strings.TrimSpace(m.Info.Name) == "" {
		missing = append(missing, "info.name")
	}
	if len(yamlStrings(m.Info.Author)) == 0 {
		missing = append(missing, "info.author")
	}
	return strings.Join(missing, " and ")
}

// pocdayCompileText loads a template in nuclei without sending anything.
func pocdayCompileText(raw string) error {
	dir, err := os.MkdirTemp("", "pocday-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "template.yaml")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := pocdayCompileCheck(ctx, path); err != nil {
		// The path of the temporary file means nothing to the reader.
		return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), path, "it"))
	}
	return nil
}
