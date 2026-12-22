package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The report writer in AutoAR mode: it gives a verdict, and a report is saved
// only when it reads like one a bug bounty platform accepts.

const (
	verdictSubmit    = "submit"
	verdictLead      = "lead"
	verdictDuplicate = "duplicate"
	verdictReject    = "reject"

	// leadNotePrefix starts the verification note of a lead. AutoAR reads it.
	leadNotePrefix = "Lead: "

	bountyReportWords  = 600
	bountyReportTries  = 3 // refusals before a report is saved with its problems
	bountyTitleMax     = 180
	reportRetryAfter   = 10 * time.Minute // a finding this old without a report gets another run
	reportRetryMax     = 6 * time.Hour    // the longest wait between two runs
	reportRetryAge     = 3 * 24 * time.Hour
	reportRetryAtOnce  = 5
	reportRetryAgent   = "reporter"
	reportRetryTrigger = "report_finding"

	newEvidence = "new traffic was bound to this finding while you worked: read it with get_finding_traffic, then save the report"

	bountyPromptSetting = "autoar_reporter_prompt" // the prompt useBountyReporter installed last
)

var (
	reportFence         = regexp.MustCompile("(?s)```.*?(?:```|$)")
	reportInlineCode    = regexp.MustCompile("`[^`\n]*`")
	reportRequestLine   = regexp.MustCompile(`(?m)^\s*(?:[A-Z]{3,10} \S+ HTTP/[0-9.]+|curl\s)`)
	reportResponseLine  = regexp.MustCompile(`(?m)^\s*(?:<\s*)?HTTP(?:/[0-9.]+)? [1-5][0-9]{2}\b`)
	reportTheory        = regexp.MustCompile(`(?:\b(?i:could|might|potentially|possibly|theoretically|hypothetically)\b(?: not\b)?)|\bmay (?:be|allow|lead|enable|let|also|have|result|cause|expose|permit)\b`)
	reportScoreLine     = regexp.MustCompile(`(?im)^.*(?:CVSS|\bseverity\b\W*:).*\n?`)
	reportSteps         = regexp.MustCompile(`(?im)^#{1,4}\s*steps to reproduce\b.*$`)
	reportImpact        = regexp.MustCompile(`(?im)^#{1,4}\s*(?:impact|severity justification)\b`)
	reportFix           = regexp.MustCompile(`(?im)^#{1,4}\s*(?:recommended fix|suggested fix|fix|remediation|recommendation)\b`)
	reportTitleForm     = regexp.MustCompile(`(?i)\S.* (?:in|on|via) \S.* allows \S`)
	reportEmail         = regexp.MustCompile(`[\w.+-]+@[\w-]+\.[\w.-]+`)
	reportSecretHeader  = regexp.MustCompile(`(?im)^([ \t>]*(?:-H\s*['"])?(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)[ \t]*:[ \t]*)([^\r\n'"]+)`)
	reportRequestTarget = regexp.MustCompile(`(?m)^([A-Z]{3,10}) (\S+)( HTTP/[0-9.]+)`)
	reportHostHolder    = regexp.MustCompile(`(?mi)^([ \t]*host:[ \t]*)[<\[{$][^\r\n]*`)
	reportCookieValue   = regexp.MustCompile(`[^\s;=]+=[^;]*`)
	reportPlaceholder   = regexp.MustCompile(`[<>$\[\]{}]|\.\.\.|…|\b[A-Z]{3,}_[A-Z_]+\b`)
	reportJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	reportFormPassword  = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|client_secret|refresh_token)=([^&\s"'<$\x60]{4,})`)
	reportPassword      = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|secret|client_secret|access_token|refresh_token|id_token|token|api_key|otp)"\s*:\s*)"([^"<$]{4,})"`)

	// neverSubmitClass matches what programs close when it stands on its own.
	neverSubmitClass = regexp.MustCompile(`(?i)missing[\w\s-]*headers?|security headers?|\b(?:csp|hsts|x-frame-options|spf|dkim|dmarc)\b|cookie (?:flag|attribute)|httponly|(?:version|banner)[\w\s/-]*(?:disclos|leak|expos|reveal)|introspection|open[\s-]redirect|self[\s-]?xss|logout csrf|csrf (?:in|on) \S*logout|clickjack|tabnabbing|(?:missing|no|lack of|absent)[\w\s-]*rate[\s-]?limit|rate[\s-]?limit|(?:user|username|email|account)[\s-]enumeration|weak (?:ssl|tls|cipher)|stack trace|internal ip|autocomplete|session[\w\s]*(?:logout|log out)`)
	accessControl    = regexp.MustCompile(`(?i)\b(?:idor|bola|bfla|broken access|broken object|object[\s-]level|access[\s-]control|cross[\s-](?:account|tenant|user))\b`)
	loggedInActor    = regexp.MustCompile(`(?i)\b(?:authenticated|logged[\s-]in|low[\s-]privileged?|normal user|any user|free account)\b`)
	anonymousActor   = regexp.MustCompile(`(?i)\b(?:unauthenticated|anonymous|without (?:a |any )?(?:login|account|session|authentication))\b`)
)

// bountyReportInput is what AutoAR mode adds to update_finding_report.
type bountyReportInput struct {
	Verdict    string `json:"verdict"`
	Reason     string `json:"verdict_reason"`
	Title      string `json:"title"`
	CVSSVector string `json:"cvss_vector"`
	Duplicate  int64  `json:"duplicate_of"`
	Compared   string `json:"compared"`
	Replaces   int64  `json:"replaces"`
}

// bountyReportProperties are the extra parameters of update_finding_report.
func bountyReportProperties() map[string]any {
	return map[string]any{
		"verdict":        map[string]any{"type": "string", "enum": []string{verdictSubmit, verdictLead, verdictDuplicate, verdictReject}, "description": "required. submit = proven and worth reporting; lead = proof or impact incomplete; duplicate = same root cause as another finding of this task; reject = not a bug or on the never-submit list"},
		"verdict_reason": strParam("one or two sentences for the verdict; required for lead, duplicate and reject. For a lead: what is missing and the next test"),
		"duplicate_of":   map[string]any{"type": "integer", "description": "finding_id (not the node id) of the finding this one repeats; required for verdict duplicate"},
		"compared":       map[string]any{"type": "string", "enum": []string{"weaker", "same", "stronger"}, "description": "required for verdict duplicate: what this finding proves against the one in duplicate_of. stronger = it starts from a lower privilege or shows a worse impact"},
		"replaces":       map[string]any{"type": "integer", "description": "finding_id of a finding with the same root cause that proves less than this one; with verdict submit it is closed as a duplicate of this one"},
		"title":          strParam("report title: [Bug class] in [METHOD /path or feature] allows [who] to [do what]; ids in the path as {id}, no account names"),
		"cvss_vector":    strParam("CVSS 3.1 base vector of what was shown, for example CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N; the server computes score and severity and adds them to the report"),
	}
}

// reportTries counts refused reports per finding, so that a model that cannot
// satisfy the checks still leaves a report behind.
type reportTries struct {
	mu   sync.Mutex
	dup  sync.Mutex // one duplicate decision at a time
	n    map[int64]int
	next map[int64]reportRetry

	asked map[int64]string // what a writer was asked about the order of the requests

	runs map[int64]reportRun // by finding, the last one that was started
}

// reportRun is what a run of the report writer goes by, until the next one starts.
type reportRun struct {
	version int64   // of the evidence it has read
	checks  []int64 // the new later checks it was shown
	proven  bool    // the finding is proven: a run can only improve its report
	lead    bool    // that report is still the one of a lead: any proven one is better
}

func (t *reportTries) start(id int64, r reportRun) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.runs == nil {
		t.runs = map[int64]reportRun{}
	}
	t.runs[id] = r
}

func (t *reportTries) run(id int64) (reportRun, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.runs[id]
	return r, ok
}

// read notes what the run about the finding has seen since it started.
func (t *reportTries) read(id, version int64, checks []int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.runs[id]; ok {
		r.version = max(r.version, version)
		for _, c := range checks {
			if !slices.Contains(r.checks, c) {
				r.checks = append(slices.Clip(r.checks), c)
			}
		}
		t.runs[id] = r
	}
}

func (t *reportTries) end(id int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.runs, id)
}

// ask reports whether q is new for the finding; the same question is asked once.
func (t *reportTries) ask(id int64, q string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.asked[id] == q {
		return false
	}
	if t.asked == nil {
		t.asked = map[int64]string{}
	}
	t.asked[id] = q
	return true
}

type reportRetry struct {
	at   time.Time
	wait time.Duration
	had  reportInput
}

// reportInput is what a report run works with: the version of the evidence and the
// newest later check.
type reportInput struct{ version, check int64 }

func (t *reportTries) refused(id int64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n == nil {
		t.n = map[int64]int{}
	}
	t.n[id]++
	return t.n[id]
}

func (t *reportTries) saved(id int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.n, id)
	delete(t.asked, id)
}

// due reports whether another report run may start now, and plans the one after
// it. The wait doubles each time; evidence no run has seen does not wait.
func (t *reportTries) due(id int64, has reportInput, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r, ok := t.next[id]
	if ok && r.had != has {
		r, ok = reportRetry{}, false
	}
	if ok && now.Before(r.at) {
		return false
	}
	r.had = has
	if t.next == nil {
		t.next = map[int64]reportRetry{}
	}
	r.wait = min(max(r.wait*2, reportRetryAfter), reportRetryMax)
	r.at = now.Add(r.wait)
	t.next[id] = r
	return true
}

// duplicateProblem says why f cannot be closed as a duplicate of finding of. Two
// report writers can judge a pair at the same time, so one of them must stay.
func (s *Server) duplicateProblem(f *db.DBFinding, of int64, own *db.FindingTraffic) (string, error) {
	if of == 0 {
		return "duplicate_of is required: the finding_id of the finding this one repeats", nil
	}
	if of == f.ID {
		return "a finding cannot be a duplicate of itself: duplicate_of is the other finding's finding_id", nil
	}
	kept, err := s.m.pg.GetFinding(of)
	if err != nil {
		return "", err
	}
	if kept == nil || kept.TaskID == nil || f.TaskID == nil || *kept.TaskID != *f.TaskID {
		return fmt.Sprintf("no finding %d in this task: duplicate_of is the finding_id of another finding of the task", of), nil
	}
	if kept.VerificationStatus == db.VerificationFalsePositive && kept.Status == db.FindingPending {
		return fmt.Sprintf("finding %d is closed itself (%s), so this one stays: judge it on its own proof with verdict submit, lead or reject", of, kept.VerificationNote), nil
	}
	if hasProof(own) {
		tr, err := s.m.pg.GetFindingTraffic(context.Background(), of)
		if err != nil {
			return "", err
		}
		if !hasProof(tr) {
			return fmt.Sprintf("finding %d has no proof traffic and this one has: keep this one, write its report with verdict submit or lead. Pass replaces=%d, which closes the other one as its duplicate", of, of), nil
		}
	}
	return "", nil
}

func hasProof(tr *db.FindingTraffic) bool {
	return slices.ContainsFunc(tr.Bindings, func(b db.FindingTrafficBinding) bool { return b.Role == "proof" })
}

// saveBountyReport is update_finding_report in AutoAR mode.
func (s *Server) saveBountyReport(ctx context.Context, f *db.DBFinding, nodeID int64, report string, version *int64, in bountyReportInput, poe int, quotes []string) (actool.Result, error) {
	in.Verdict, in.Reason = strings.ToLower(strings.TrimSpace(in.Verdict)), strings.TrimSpace(in.Reason)
	in.Title = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(in.Title), "#"))
	run, known := s.autoar.reports.run(f.ID)
	switch {
	case version == nil && known:
		version = &run.version
	case version == nil:
		version = &f.EvidenceVersion // read a moment ago; a change in between is refused below
	case known && *version > run.version:
		return actool.Errorf(newEvidence), nil
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	secrets := boundSecrets(tr.Bindings)
	in.Reason, in.Title = maskReportSecrets(in.Reason, secrets), maskReportSecrets(in.Title, secrets)

	save := func(text string, v db.FindingVerdict) error {
		v.PoE = poe
		n, err := s.m.pg.SaveFindingReport(ctx, nodeID, text, version, &v)
		if errors.Is(err, db.ErrEvidenceConflict) {
			return errors.New(newEvidence)
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return db.ErrFindingNotFound
		}
		if err := s.m.pg.SetChecksShown(f.ID, run.checks); err != nil {
			return err
		}
		s.autoar.reports.saved(f.ID)
		return nil
	}
	keep := func() (actool.Result, error) {
		if err := s.m.pg.KeepFindingReport(f.ID, *version, run.checks); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		s.autoar.reports.saved(f.ID)
		return actool.Text(fmt.Sprintf("finding %d is proven already and keeps its report: nothing new shows more harm with proof. Nothing is left to do; do not call this again.", f.ID)), nil
	}
	if run.proven {
		if _, score, _, verr := cvss31Score(in.CVSSVector); in.Verdict != verdictSubmit || !run.lead && verr == nil && score <= savedScore(f) {
			return keep()
		}
	}

	switch in.Verdict {
	case verdictReject, verdictDuplicate:
		if len(strings.Fields(in.Reason)) < 4 {
			return actool.Errorf("verdict_reason is required: say in one or two sentences why this is not reported"), nil
		}
		// A person's decision is not taken back by a model.
		if f.Status == db.FindingConfirmed {
			return actool.Errorf("a person confirmed this finding: write its report with verdict submit or lead"), nil
		}
		what := "Not reported: "
		if in.Verdict == verdictDuplicate {
			s.autoar.reports.dup.Lock()
			defer s.autoar.reports.dup.Unlock()
			if msg, err := s.duplicateProblem(f, in.Duplicate, tr); err != nil || msg != "" {
				if err != nil {
					msg = err.Error()
				}
				return actool.Errorf(msg), nil
			}
			if msg, err := s.strongerProblem(f, in, tr); err != nil || msg != "" {
				if err != nil {
					msg = err.Error()
				}
				return actool.Errorf(msg), nil
			}
			what = duplicateNote(in.Duplicate)
		}
		poe = 0
		if err := save(what+in.Reason, db.FindingVerdict{Status: db.VerificationFalsePositive, Note: what + in.Reason}); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("saved: finding %d is closed as %s and is not reported. Nothing is left to do; do not call this again.", f.ID, in.Verdict)), nil
	case verdictSubmit, verdictLead:
		if in.Replaces != 0 {
			s.autoar.reports.dup.Lock()
			defer s.autoar.reports.dup.Unlock()
		}
		if msg, err := s.closedProblem(f, in); err != nil || msg != "" {
			if err != nil {
				msg = err.Error()
			}
			return actool.Errorf(msg), nil
		}
	default:
		return actool.Errorf("verdict is required: submit, lead, duplicate or reject"), nil
	}

	report = strings.TrimSpace(maskReportSecrets(report, secrets))
	lead := in.Verdict == verdictLead
	if lead && len(strings.Fields(in.Reason)) < 4 {
		return actool.Errorf("verdict_reason is required for a lead: what is not proven yet, and the next test"), nil
	}
	report = reportScoreLine.ReplaceAllStringFunc(report, func(line string) string {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || reportInFence(report, line) {
			return line
		}
		return ""
	})
	vector, score, rating, verr := cvss31Score(in.CVSSVector)
	report = fixReportExchange(report, tr.Bindings)
	proof, style := bountyReportProblems(in, report, f, tr.Bindings, rating, verr)
	var weaker *db.DBFinding
	if in.Replaces != 0 && !lead && verr == nil {
		msg := ""
		if weaker, msg, err = s.weakerFinding(f, in.Replaces, score); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if msg != "" {
			return actool.Errorf(msg), nil
		}
	}
	var order proofOrder
	var replay proofReplay
	byCallback := false
	if !lead {
		callbacks, err := s.callbackProof(ctx, f, tr.Bindings, in.Title)
		if err != nil {
			return actool.Errorf("report not saved, the callbacks cannot be read: " + err.Error() + ". Call this again in a minute"), nil
		}
		var problems []string
		problems, byCallback = callbacks.check(report, quotes)
		proof = append(proof, problems...)
		order = s.checkProofOrder(ctx, tr, quotes, secrets)
		proof = append(proof, order.refuse...)
		if q := strings.Join(order.ask, "\n- "); len(proof)+len(style) == 0 && q != "" && s.autoar.reports.ask(f.ID, q) {
			return actool.Errorf("report not saved yet. Between the state before and the proof:\n- " + q +
				"\nIf that is a step of the attack or its preparation, bind it as supporting and write it into the steps. If it explains the answer, use verdict lead: the check has to be repeated alone. If it has nothing to do with it, call update_finding_report again unchanged."), nil
		}
	}
	switch {
	case lead || len(proof) > 0:
	case byCallback:
		replay.note = "The proof request was not sent again: its proof is a callback, not the answer."
	default:
		replay = s.replayProof(ctx, f, tr.Bindings, strings.Join(reportFence.FindAllString(report, -1), "\n"), quotes)
		replay = replay.after(order.undone)
		if replay.problem != "" {
			proof = append(proof, replay.problem)
		}
	}
	if len(proof)+len(style) > 0 {
		if n := s.autoar.reports.refused(f.ID); n < bountyReportTries {
			return actool.Errorf("report not saved. Fix this and call update_finding_report again:\n- " + strings.Join(append(proof, style...), "\n- ")), nil
		}
		log.Printf("[autoar] finding %d: report saved with open points: %s", f.ID, strings.Join(append(slices.Clone(proof), style...), "; "))
		if len(proof) > 0 && !lead {
			lead, in.Reason = true, "the report misses proof: "+strings.Join(proof, "; ")
		}
	}
	status, note := db.VerificationUnverified, leadNotePrefix+in.Reason
	if !lead {
		status, note = s.assessFindingVerification(ctx, f.ID, poe, quotes)
		note = strings.TrimSpace(note + " " + order.note)
	}
	if run.proven && (status != db.VerificationVerified || verr != nil) {
		if !lead && s.autoar.reports.refused(f.ID) < bountyReportTries {
			return actool.Errorf("report not saved, the finding keeps the one it has: " + note + ". Bind the proof traffic, declare poe_level 3 or 4 and pass evidence_quotes copied exactly from the proof response body"), nil
		}
		return keep()
	}
	if verr == nil && score > 0 {
		report = addScoreLine(report, vector, score, rating)
		if _, err := s.m.pg.SetFindingSeverity(f.ID, rating); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	if in.Title != "" {
		if _, err := s.m.pg.SetFindingName(f.ID, clipReportText(in.Title, bountyTitleMax)); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	// What came of the second request is for the person who submits the report: a
	// model takes an ended session for a reason to withdraw it.
	saved := note
	if replay.note != "" {
		saved = strings.TrimPrefix(note+". "+replay.note, ". ")
	}
	verdict := db.FindingVerdict{Status: status, Note: saved, Lead: lead}
	if proof := s.reportedProof(tr.Bindings, strings.Join(reportFence.FindAllString(report, -1), "\n"), quotes); proof != nil {
		verdict.ProofID = proof.ID
	}
	if err := save(report, verdict); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	msg := fmt.Sprintf("finding %d report saved (%d words, CVSS %.1f %s)\nverification: %s", f.ID, len(strings.Fields(report)), score, rating, status)
	if note != "" {
		msg += " - " + note
	}
	if weaker != nil && status == db.VerificationVerified {
		if err := s.closeWeaker(ctx, weaker, f.ID); err != nil {
			return actool.Errorf(fmt.Sprintf("the report is saved, but finding %d could not be closed as its duplicate: %v. Call this again", weaker.ID, err)), nil
		}
		msg += fmt.Sprintf("\nfinding %d is closed as a duplicate of this one", weaker.ID)
	}
	if lead {
		s.hintNextTest(f, in.Reason)
	}
	if lead || status == db.VerificationVerified {
		msg += "\nNothing is left to do; do not call this again."
	} else {
		msg += "\nwarning: not verified yet. Bind the proof traffic, declare poe_level 3 or 4 and pass evidence_quotes copied exactly from the proof response body, then call this again. If that is not possible, call it again with verdict lead."
	}
	return actool.Text(msg), nil
}

// bountyReportProblems lists what keeps a report from being accepted: proof is
// what a triager would close it for, style what they would complain about.
func bountyReportProblems(in bountyReportInput, report string, f *db.DBFinding, bindings []db.FindingTrafficBinding, rating string, vectorErr error) (proof, style []string) {
	prose := reportInlineCode.ReplaceAllString(reportFence.ReplaceAllString(report, " "), " ")
	code := strings.Join(reportFence.FindAllString(report, -1), "\n")
	if vectorErr != nil {
		style = append(style, vectorErr.Error())
	}
	if in.Verdict == verdictSubmit {
		if vectorErr == nil && rating == "none" {
			proof = append(proof, "the CVSS vector has no impact at all; use verdict lead or reject")
		}
		if m := neverSubmitClass.FindString(in.Title); m != "" && rating != "high" && rating != "critical" {
			proof = append(proof, fmt.Sprintf("%q is on the never-submit list on its own; use verdict reject, or report the result of the working chain", strings.TrimSpace(m)))
		}
		var proofs []db.FindingTrafficBinding
		for _, b := range bindings {
			if b.Role == "proof" {
				proofs = append(proofs, b)
			}
		}
		if len(bindings) > 0 || strings.Contains(code, "HTTP/") {
			if !reportRequestLine.MatchString(code) {
				proof = append(proof, "the exact request is missing: a ```http block with request line, Host and body")
			}
			if !reportResponseLine.MatchString(code) {
				proof = append(proof, "the real response is missing: a code block with the status line and the body that proves the bug")
			}
		} else if strings.TrimSpace(code) == "" {
			proof = append(proof, "the exact command or request and its real output are missing (code blocks)")
		}
		if len(proofs) > 0 && !slices.ContainsFunc(proofs, func(b db.FindingTrafficBinding) bool { return reportShowsURL(code, b.Snapshot.URL) }) {
			proof = append(proof, "the request in the report is not the captured proof request ("+proofPath(proofs[0].Snapshot.URL)+")")
		}
		if accessControl.MatchString(in.Title+" "+f.VulnClass) && !anonymousActor.MatchString(in.Title) {
			low := strings.ToLower(report)
			if !strings.Contains(low, "attacker") || !strings.Contains(low, "victim") {
				proof = append(proof, "name both accounts with their ids in the steps: the attacker's and the victim's")
			}
		}
		if vectorErr == nil && strings.Contains(strings.ToUpper(in.CVSSVector), "PR:N") && loggedInActor.MatchString(in.Title) && !anonymousActor.MatchString(in.Title) {
			style = append(style, "the title says an account is needed but the CVSS vector says PR:N; use PR:L")
		}
	}
	switch {
	case !reportTitleForm.MatchString(in.Title):
		style = append(style, "title must read: [Bug class] in [METHOD /path or feature] allows [who] to [do what]")
	case len([]rune(in.Title)) > bountyTitleMax:
		style = append(style, fmt.Sprintf("title is longer than %d characters", bountyTitleMax))
	case reportEmail.MatchString(in.Title):
		style = append(style, "no account names in the title")
	}
	for _, sec := range []struct {
		re   *regexp.Regexp
		name string
	}{{reportSteps, "## Steps to Reproduce"}, {reportImpact, "## Impact"}, {reportFix, "a fix section (## Recommended Fix or ## Remediation)"}} {
		if in.Verdict == verdictSubmit && !sec.re.MatchString(report) {
			style = append(style, "missing section: "+sec.name)
		}
	}
	if n := len(strings.Fields(report)); n > bountyReportWords-20 {
		style = append(style, fmt.Sprintf("the report has %d words; stay under 450", n))
	}
	var theory []string
	for _, m := range reportTheory.FindAllString(prose+" "+in.Title, -1) {
		if m = strings.ToLower(m); !strings.HasSuffix(m, " not") && !slices.Contains(theory, m) {
			theory = append(theory, m)
		}
	}
	if len(theory) > 0 {
		style = append(style, "theoretical wording ("+strings.Join(theory, ", ")+"): state only what was shown, or leave the sentence out")
	}
	return proof, style
}

// fixReportExchange puts right what a model gets wrong without meaning it: a
// placeholder for the host, the status line as the capture shortens it, and a
// request target that was encoded anew.
func fixReportExchange(report string, bindings []db.FindingTrafficBinding) string {
	host := ""
	for _, b := range bindings {
		if u, err := url.Parse(b.Snapshot.URL); err == nil && (host == "" || b.Role == "proof") {
			host = u.Host
		}
	}
	return reportFence.ReplaceAllStringFunc(report, func(block string) string {
		block = statusLine(block)
		for _, b := range bindings {
			u, err := url.Parse(b.Snapshot.URL)
			if err != nil {
				continue
			}
			want, _ := url.PathUnescape(u.RequestURI())
			block = reportRequestTarget.ReplaceAllStringFunc(block, func(line string) string {
				m := reportRequestTarget.FindStringSubmatch(line)
				if got, err := url.PathUnescape(m[2]); err != nil || m[1] != b.Snapshot.Method || got != want {
					return line
				}
				return m[1] + " " + u.RequestURI() + m[3]
			})
		}
		if host == "" {
			return block
		}
		return reportHostHolder.ReplaceAllString(block, "${1}"+host)
	})
}

func proofPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.EscapedPath()
}

// reportShowsURL reports whether the code blocks contain the path of a captured
// request, as sent or decoded.
func reportShowsURL(code, raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return true
	}
	return strings.Contains(code, u.EscapedPath()) || strings.Contains(code, u.Path)
}

// reportInFence reports whether line stands inside a code block of report.
func reportInFence(report, line string) bool {
	for _, block := range reportFence.FindAllString(report, -1) {
		if strings.Contains(block, line) {
			return true
		}
	}
	return false
}

// addScoreLine puts the computed score above the steps.
func addScoreLine(report, vector string, score float64, rating string) string {
	line := fmt.Sprintf("**CVSS 3.1:** %.1f (%s), `%s`\n\n", score, strings.ToUpper(rating[:1])+rating[1:], vector)
	if at := reportSteps.FindStringIndex(report); at != nil {
		return report[:at[0]] + line + report[at[0]:]
	}
	return line + report
}

// boundSecrets are the session values in the captured requests of a finding.
func boundSecrets(bindings []db.FindingTrafficBinding) []string {
	var out []string
	add := func(v string) {
		if v = strings.TrimSpace(v); len(v) >= 8 && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	for _, b := range bindings {
		for line := range strings.SplitSeq(b.Snapshot.ReqHead, "\n") {
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "authorization", "proxy-authorization":
				if _, cred, ok := strings.Cut(strings.TrimSpace(value), " "); ok {
					value = cred
				}
				add(value)
			case "cookie":
				for c := range strings.SplitSeq(value, ";") {
					_, v, _ := strings.Cut(c, "=")
					add(v)
				}
			case "x-api-key", "api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token":
				add(value)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// maskReportSecrets replaces session tokens, cookies and passwords by
// placeholders. Placeholders the writer chose stay.
func maskReportSecrets(s string, known []string) string {
	for _, k := range known {
		s = strings.ReplaceAll(s, k, "<TOKEN>")
	}
	s = reportSecretHeader.ReplaceAllStringFunc(s, func(line string) string {
		m := reportSecretHeader.FindStringSubmatch(line)
		if strings.Contains(strings.ToLower(m[1]), "cookie") {
			return m[1] + reportCookieValue.ReplaceAllStringFunc(m[2], func(c string) string {
				name, value, _ := strings.Cut(c, "=")
				if reportPlaceholder.MatchString(value) || value == "" {
					return c
				}
				return name + "=<TOKEN>"
			})
		}
		if reportPlaceholder.MatchString(m[2]) {
			return line
		}
		if scheme, _, ok := strings.Cut(m[2], " "); ok && !strings.Contains(scheme, "=") {
			return m[1] + scheme + " <TOKEN>"
		}
		return m[1] + "<TOKEN>"
	})
	s = reportJWT.ReplaceAllString(s, "<TOKEN>")
	s = reportFormPassword.ReplaceAllString(s, "${1}=<HIDDEN>")
	return reportPassword.ReplaceAllString(s, `${1}"<HIDDEN>"`)
}

func clipReportText(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max])
	}
	return s
}

// useBountyReporter gives the report writer AutoAR's prompt, and its new version
// after an update. A prompt somebody edited stays.
func (s *Server) useBountyReporter() {
	if s.autoar == nil {
		return
	}
	a, err := s.m.pg.GetAgentByKey(reportRetryAgent)
	if err != nil || a == nil {
		return
	}
	cur, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil || cur == agent.BountyReporterPrompt {
		return
	}
	installed, _, _ := s.m.pg.GetSetting(bountyPromptSetting)
	if cur != agent.ReporterDefaultPrompt && cur != installed {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, agent.BountyReporterPrompt); err != nil {
		log.Printf("[autoar] report writer prompt: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(bountyPromptSetting, agent.BountyReporterPrompt)
}

// retryReports starts the report writer again for findings that still have no
// report, or one older than their evidence or than a later check of the finding: a
// run that a model error, a full quota or a restart ended is not repeated by its
// trigger, and a worker who proves a lead later only records a fact.
func (s *Server) retryReports(now time.Time) {
	if s.guardProblem() != "" {
		return // the run would only fail and double the wait
	}
	s.queueMu.Lock()
	busy := s.triggerActive[reportRetryAgent] > 0 || len(s.triggerQ[reportRetryAgent]) > 0
	s.queueMu.Unlock()
	if busy {
		return
	}
	a, err := s.m.pg.GetAgentByKey(reportRetryAgent)
	if err != nil || a == nil || !a.Enabled {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor(reportRetryAgent)
	if err != nil {
		return
	}
	i := slices.IndexFunc(triggers, func(t *db.AgentTrigger) bool {
		return t.Enabled && t.OnToolCall && containsFold(t.ToolNames, reportRetryTrigger)
	})
	if i < 0 {
		return
	}
	list, err := s.m.pg.FindingsWithoutReport(now.Add(-reportRetryAge), now.Add(-reportRetryAfter))
	if err != nil {
		log.Printf("[autoar] findings without a report: %v", err)
		return
	}
	checked, newest, err := s.m.pg.FindingsWithLaterChecks(now.Add(-reportRetryAge))
	if err != nil {
		log.Printf("[autoar] findings with later checks: %v", err)
	}
	started, had := 0, map[int64]bool{}
	for _, f := range append(list, checked...) {
		if started == reportRetryAtOnce {
			return
		}
		task := s.m.ResolveTask(strconv.FormatInt(*f.TaskID, 10))
		if task == nil || had[f.ID] || !s.autoar.reports.due(f.ID, reportInput{f.EvidenceVersion, newest[f.ID]}, now) {
			continue
		}
		had[f.ID] = true
		raw, _ := json.Marshal(map[string]any{"finding_id": strconv.FormatInt(f.ID, 10), "finding_node_id": strconv.FormatInt(*f.NodeID, 10),
			"task_id": *f.TaskID, "vulnclass": f.VulnClass, "severity": f.Severity, "name": f.Name, "summary": f.Summary})
		log.Printf("[autoar] finding %d has no current report: starting the report writer again", f.ID)
		s.StartTriggeredRun(reportRetryAgent, fmt.Sprintf("Report retry · finding %d · task#%d", f.ID, *f.TaskID),
			triggers[i].ToolCallMessage+"\n\n[This run was triggered again because the finding has no current report]"+agent.FrameTriggerData(string(raw)),
			*f.TaskID, false, f.TaskDescription, "")
		started++
	}
}

func (s *Server) retryReportsLoop() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-tick.C:
			s.retryReports(now)
		}
	}
}
