package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// Reports as the Findings page and the agents ask for them; finding_writeup.go writes them.

// apiWriteFindingReport (POST /api/findings/:id/report {action: write|check|rewrite}) queues
// the report; only rewrite replaces what a person wrote. The page reads the finding again until it is done.
func apiWriteFindingReport(c *gin.Context) {
	f, ok := findingFromParam(c)
	if !ok {
		return
	}
	body := struct {
		Action string `json:"action"`
	}{Action: db.WriteupWrite}
	_ = c.ShouldBindJSON(&body)
	if !slices.Contains([]string{db.WriteupWrite, db.WriteupCheck, db.WriteupRewrite}, body.Action) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action must be write, check or rewrite"})
		return
	}
	if f.Module == "platform-report" {
		c.JSON(http.StatusConflict, gin.H{"error": "You sent this report to the platform already, so AutoAR does not change it."})
		return
	}
	if err := askWriteup(f.ID, body.Action, requestIsAdmin(c)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "finding.report", "#"+strconv.FormatInt(f.ID, 10), body.Action)
	c.JSON(http.StatusAccepted, gin.H{"writeup": fillWriteup(f)})
}

// findingWithReport is a finding for a reader, with the exact passwords and tokens in the report.
type findingWithReport struct {
	*db.Finding
	Writeup *writeupView `json:"writeup,omitempty"`
	Draft   string       `json:"draft_md,omitempty"` // of a scan's hit without a report: what it looks like so far
}

func withReport(f *db.Finding) findingWithReport {
	if f == nil {
		return findingWithReport{}
	}
	return findingWithReport{f, fillWriteup(f), hitDraft(f)}
}

// afterFindingEdit has the report looked at again when a person or an agent changed it, and
// written when somebody confirms a bug that has none yet.
func afterFindingEdit(id int64, e db.FindingEdit, before *db.Finding, admin bool) {
	if before == nil || before.Module == "platform-report" {
		return
	}
	confirmed := e.BugStatus != nil && *e.BugStatus == "confirmed" || e.Status != nil && *e.Status == "validated"
	switch w, err := db.GetFindingWriteup(id); {
	case err != nil:
		return
	case e.ReportMD != nil && strings.TrimSpace(*e.ReportMD) != "" && *e.ReportMD != before.ReportMD:
		_ = checkWriteup(id, admin)
	case confirmed && before.BugStatus != "confirmed" && (w == nil || w.Checked == ""):
		_ = askWriteup(id, db.WriteupWrite, admin) // a person's text is only checked
	case e.Evidence != nil && *e.Evidence != before.Evidence:
		if list, _ := storedExchanges(&db.Finding{Evidence: *e.Evidence, MatchedAt: before.MatchedAt}); len(list) > 0 {
			_ = askWriteup(id, db.WriteupDraft, admin) // writes a confirmed finding's anew, and never over a person's text
		}
	}
}

// ── For the agents ──────────────────────────────────────────────────────

// reportableStatus are the statuses that call a finding ready to go out.
var reportableStatus = []string{"validated", "drafted", "approved"}

// mcpNotReady refuses to call findings reportable whose report is not ready to submit.
func mcpNotReady(ids ...int64) error {
	for _, id := range ids {
		if _, err := db.GetFinding(id); errors.Is(err, db.ErrFindingNotFound) {
			continue // the caller says so
		}
		if why := writeupMissing(id); why != "" {
			return fmt.Errorf("finding %d is not ready to be called reportable: %s\nCall write_finding_report with its id: it writes the report with the captured requests and the test accounts, checks it and corrects it", id, why)
		}
	}
	return nil
}

const mcpReportWait = 100 * time.Second

// mcpWriteReport is the tool write_finding_report.
func mcpWriteReport(role string, args map[string]any) map[string]any {
	admin := role == mcpRoleAdmin
	action := argStr(args, "action")
	if again, _ := args["regenerate"].(bool); again && action == "" {
		action = db.WriteupRewrite
	}
	if ids := mcpIDs(args["ids"]); len(ids) > 0 {
		if len(ids) > 200 {
			return mcpErr(fmt.Errorf("ids: at most 200"))
		}
		if action == "" {
			action = db.WriteupWrite
		}
		for i, id := range ids {
			if err := askWriteup(id, action, admin); err != nil {
				return mcpErr(fmt.Errorf("after %d queued, finding %d: %w", i, id, err))
			}
		}
		return mcpText(fmt.Sprintf("%d report(s) queued; get_finding shows each with its check", len(ids)))
	}
	id := int64(argInt(args, "id", 0))
	f, err := db.GetFinding(id)
	if err != nil {
		return mcpErr(err)
	}
	if f.Module == "platform-report" {
		return mcpText(f.ReportMD)
	}
	if err := mcpAddTraffic(id, args["requests"]); err != nil {
		return mcpErr(err)
	}
	w, err := db.GetFindingWriteup(id)
	if err != nil {
		return mcpErr(err)
	}
	unasked := w != nil && w.State == "queued" && w.Ask == db.WriteupHit // others of its scan can be before it
	if action == "" && (w == nil || unasked || w.State == "" && w.Checked == "" || args["requests"] != nil) {
		action = db.WriteupWrite
	}
	if action != "" {
		if err := askWriteup(id, action, admin); err != nil {
			return mcpErr(err)
		}
	}
	for end := time.Now().Add(mcpReportWait); ; time.Sleep(500 * time.Millisecond) {
		if w, err = db.GetFindingWriteup(id); err != nil {
			return mcpErr(err)
		}
		if w == nil || w.State == "" {
			break
		}
		if time.Now().After(end) {
			return mcpText("The report is still being written and checked. Call write_finding_report with the same id again in a minute or two; that does not start it anew.")
		}
	}
	if f, err = db.GetFinding(id); err != nil {
		return mcpErr(err)
	}
	view := withReport(f)
	content := []map[string]any{{"type": "text", "text": f.ReportMD}, {"type": "text", "text": "Readiness check (not part of the report):\n" + mcpJSON(view.Writeup)}}
	if view.Writeup != nil && len(view.Writeup.Changed) > 0 {
		content = append(content, map[string]any{"type": "text", "text": "Writing the report changed the finding (update_finding sets a value back, but change the report with it):\n- " + strings.Join(view.Writeup.Changed, "\n- ")})
	}
	return map[string]any{"content": content}
}

// cvssProp is the score in the tools' schemas.
var cvssProp = map[string]any{"type": []string{"number", "string"}, "description": "score from 0 to 10, or its CVSS 3.1 or 4.0 vector"}

// argCVSS reads a score that an agent gives as a number or as the vector it comes from.
func argCVSS(v any) (score float64, set bool, err error) {
	switch v := v.(type) {
	case nil:
		return 0, false, nil
	case float64:
		score = v
	case string:
		if v = strings.TrimSpace(v); v == "" {
			return 0, false, nil
		}
		if score, err = strconv.ParseFloat(v, 64); err != nil {
			vector, err := writeup.ParseCVSS(v)
			if err != nil {
				return 0, false, fmt.Errorf("cvss is a score from 0 to 10 or a CVSS 3.1 or 4.0 vector: %w", err)
			}
			score = vector.Score
		}
	default:
		return 0, false, errors.New("cvss is a score from 0 to 10 or a CVSS 3.1 or 4.0 vector")
	}
	if !(score >= 0 && score <= 10) {
		return 0, false, errors.New("cvss must be between 0 and 10")
	}
	return score, true, nil
}

// mcpAddTraffic adds captured requests of a hunt to a report, by their traffic id.
func mcpAddTraffic(id int64, arg any) error {
	list, ok := arg.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	w, err := db.GetFindingWriteup(id)
	if err != nil {
		return err
	}
	var have []writeupTraffic
	if w != nil {
		_ = json.Unmarshal([]byte(w.Traffic), &have)
	}
	for _, v := range list {
		var t writeupTraffic
		switch v := v.(type) {
		case string:
			t.ID = v
		case map[string]any:
			t = writeupTraffic{ID: argStr(v, "id"), Kind: argStr(v, "kind"), Shows: argStr(v, "shows")}
		}
		if t.ID = strings.TrimSpace(t.ID); t.ID == "" || len(t.ID) > 100 {
			return errors.New("requests: each needs the traffic id of an AutoAi run's request (AutoAi, Evidence, Traffic), not an id from captured_traffic")
		}
		if t.Kind == "" {
			t.Kind = writeup.KindOther
		}
		if !writeup.IsKind(t.Kind) {
			return fmt.Errorf("requests: kind must be one of %s", strings.Join(writeup.Kinds(), ", "))
		}
		if at := slices.IndexFunc(have, func(h writeupTraffic) bool { return h.ID == t.ID }); at >= 0 {
			have[at] = t
		} else {
			have = append(have, t)
		}
	}
	if len(have) > writeupRequests {
		return fmt.Errorf("requests: at most %d", writeupRequests)
	}
	raw, _ := json.Marshal(have)
	return db.SetFindingWriteupTraffic(id, string(raw))
}

func parseID64(s string) (int64, error) {
	// As strict as memberPrivateTarget: what that does not take for an id, this
	// must not either, or "5x" opens the private finding 5.
	return strconv.ParseInt(s, 10, 64)
}
