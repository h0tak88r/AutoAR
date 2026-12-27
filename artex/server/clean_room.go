package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// Clean-room re-verification (opt-in, ARTEX_CLEAN_ROOM_RETEST). The only place
// that marks a finding verified is update_finding_report, once the quotes of the
// report were found in the bound responses. With the switch on, a high or
// critical finding that gets there is held as unverified, and a retest session
// reproduces the recorded exchange without being told what was claimed. The
// server marks the finding verified when that session ends with a reproduction
// and the checks below agree. Every other end leaves the finding as it is,
// visible and unverified, with the reason in its verification note. Nobody waits
// for the session: the report call returns at once and the task goes on.

const (
	cleanRoomRunsPerEvidence       = 2                // one run, and one more when the first was cut short
	cleanRoomRunsPerFinding        = 5                // over all versions of the evidence
	cleanRoomMaxDuration           = 30 * time.Minute // of one session, whatever the agent's own limit
	cleanRoomExchanges             = 3                // proof exchanges shown to the session
	cleanRoomHeadBytes             = 8 << 10
	cleanRoomBodyBytes             = 16 << 10
	reportVerificationWriteTimeout = 10 * time.Second

	cleanRoomHeldNote = "\nThe quotes passed the check against the bound traffic. Before a high or critical finding becomes verified, a separate session has to reproduce its exchange; the note on the finding says how that stands. There is nothing to change in the quotes."
)

// cleanRoomSlots bounds the clean-room sessions that run at the same time. The
// others wait as pending retests.
var cleanRoomSlots = make(chan struct{}, 2)

var errCleanRoomTimeout = errors.New("the clean-room session reached its time limit")

// cleanRoomEnabled reads the switch, off by default. It is read when a report
// is saved, so a change needs no new task. Behind the scope guard it stays off: a
// retest is recorded there under the hunt that found the bug, not under its own id,
// which replayed looks for, so no finding would ever be confirmed.
func cleanRoomEnabled() bool {
	if agent.NetworkGuarded() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_CLEAN_ROOM_RETEST"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// onReportVerificationAttempt is an optional test hook invoked between
// assessFindingVerification and recordReportVerification on each attempt.
var onReportVerificationAttempt func(attempt int)

// recordReportVerification decides what becomes of the evidence check and
// stores the verification result in one transaction locked against the
// finding's clean-room retests. Any new clean-room retest is reserved inside
// that same transaction before releasing the finding lock so an intervening
// report save sees and supersedes it even before the worker goroutine starts.
func (s *Server) recordReportVerification(ctx context.Context, findingID int64, expectedVersion *int64, status, note string, poe int, quotes []string) (string, string, func() string, error) {
	var decide func(current *db.DBFinding, runs []db.CleanRoomRun) (string, string, *db.CleanRoomRecord)
	if status == db.VerificationVerified && cleanRoomEnabled() {
		unavailCode, unavailReason := s.retestUnavailable()
		var keptQuotes []string
		for _, q := range quotes {
			if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
				keptQuotes = append(keptQuotes, q)
			}
		}
		decide = func(current *db.DBFinding, runs []db.CleanRoomRun) (string, string, *db.CleanRoomRecord) {
			severity := db.NormalizeSeverity(current.Severity)
			if severity != "high" && severity != "critical" {
				return status, note, nil
			}
			if current.VerificationStatus == db.VerificationVerified {
				kept := current.VerificationNote
				if kept == "" {
					kept = note
				}
				return db.VerificationVerified, kept, nil
			}
			allowed, reason := cleanRoomNext(runs, current.EvidenceVersion)
			if allowed == cleanRoomConfirmed {
				return db.VerificationVerified, reason, nil
			}
			if allowed == cleanRoomRefused {
				return db.VerificationUnverified, reason + "; save the report again after it ends", nil
			}
			if unavailCode != 0 {
				return db.VerificationUnverified, "clean-room re-verification not started: " + unavailReason, nil
			}
			record := &db.CleanRoomRecord{
				EvidenceVersion: current.EvidenceVersion,
				PoELevel:        poe,
				Quotes:          keptQuotes,
			}
			return db.VerificationUnverified, "held for a clean-room re-verification", record
		}
	}
	writeCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(ctx), reportVerificationWriteTimeout)
	res, err := s.m.pg.ApplyReportVerification(writeCtx, findingID, expectedVersion, status, poe, note, decide)
	cancelWrite()
	if err != nil {
		return "", "", nil, err
	}
	if res.ReservedRetest != nil && res.ReservedConv != nil {
		retest, conv, storedNote := res.ReservedRetest, res.ReservedConv, res.Note
		return res.Status, storedNote, func() string {
			s.launchReservedCleanRoom(retest, conv)
			return storedNote
		}, nil
	}
	if res.Held {
		storedNote := res.Note
		return res.Status, storedNote, func() string { return storedNote }, nil
	}
	return res.Status, res.Note, nil, nil
}

// assessAndRecordReportVerification runs assessFindingVerification and commits
// the result via recordReportVerification against the assessed evidence
// version. If a concurrent traffic edit commits a newer version in between,
// assessment is repeated against the updated traffic (bounded to 3 attempts).
// If all attempts mismatch, a non-verified status and mismatch note are
// atomically recorded so a newly saved report never inherits a prior verified
// status.
func (s *Server) assessAndRecordReportVerification(ctx context.Context, findingID int64, poe int, quotes []string) (string, string, func() string, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		status, note, assessedVersion, hasVersion := s.assessFindingVerification(ctx, findingID, poe, quotes)
		status, note = s.decoyVerdict(ctx, findingID, status, note)
		if onReportVerificationAttempt != nil {
			onReportVerificationAttempt(attempt)
		}
		var expected *int64
		if hasVersion {
			v := assessedVersion
			expected = &v
		}
		finalStatus, finalNote, startRetest, err := s.recordReportVerification(ctx, findingID, expected, status, note, poe, quotes)
		if errors.Is(err, db.ErrEvidenceVersionMismatch) {
			if attempt+1 < maxAttempts {
				continue
			}
			mismatchNote := "finding evidence changed repeatedly during verification assessment; save the report again to re-verify"
			writeCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(ctx), reportVerificationWriteTimeout)
			_, recErr := s.m.pg.ApplyReportVerification(writeCtx, findingID, nil, db.VerificationUnverified, poe, mismatchNote, nil)
			cancelWrite()
			if recErr != nil {
				return "", "", nil, recErr
			}
			return db.VerificationUnverified, mismatchNote, nil, nil
		}
		return finalStatus, finalNote, startRetest, err
	}
	return "", "", nil, db.ErrEvidenceVersionMismatch
}

type cleanRoomDecision int

const (
	cleanRoomStart cleanRoomDecision = iota
	cleanRoomConfirmed
	cleanRoomRefused
)

// cleanRoomNext decides from the earlier runs of a finding, newest first,
// whether another may start for this version of its evidence. A run that
// reached a conclusion is final for its version.
func cleanRoomNext(runs []db.CleanRoomRun, version int64) (cleanRoomDecision, string) {
	sameVersion := 0
	for _, run := range runs {
		if run.Status == "pending" || run.Status == "running" {
			return cleanRoomRefused, fmt.Sprintf("clean-room retest #%d of this finding has not ended", run.RetestID)
		}
		if run.Record.EvidenceVersion != version {
			continue
		}
		sameVersion++
		if run.Record.Outcome == db.CleanRoomPassed {
			return cleanRoomConfirmed, fmt.Sprintf("confirmed by clean-room retest #%d", run.RetestID)
		}
		if run.Status == "completed" && run.Record.Outcome != "" && run.Record.Outcome != db.CleanRoomSuperseded {
			return cleanRoomRefused, fmt.Sprintf("clean-room retest #%d did not confirm the finding: %s", run.RetestID, run.Record.Outcome)
		}
	}
	if sameVersion >= cleanRoomRunsPerEvidence || len(runs) >= cleanRoomRunsPerFinding {
		return cleanRoomRefused, fmt.Sprintf("no further clean-room retest: %d ran for this finding without a conclusion that confirms it", len(runs))
	}
	return cleanRoomStart, ""
}

// launchReservedCleanRoom dispatches a clean-room retest that
// ApplyReportVerification already reserved inside its transaction.
func (s *Server) launchReservedCleanRoom(retest *db.FindingRetest, conv *db.Conversation) {
	if s.ctx.Err() != nil {
		s.finishRetest(retest.ID, "stopped", "server is shutting down")
		s.settleCleanRoom(conv.ID, retest, &cleanRoomRun{}, false)
		return
	}
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	ctx, cancel := s.conversationRunContext(conv.ID, busyKey)
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		if s.replayCleanRoom(ctx, cancel, retest, conv, busyKey) {
			return
		}
		select {
		case cleanRoomSlots <- struct{}{}:
			defer func() { <-cleanRoomSlots }()
		case <-ctx.Done(): // Stopped while waiting: the turn below seals the retest.
		}
		limit := time.AfterFunc(cleanRoomMaxDuration, func() { cancel(errCleanRoomTimeout) })
		defer limit.Stop()
		room := s.newCleanRoomRun(ctx, retest)
		if room.metaErr != "" {
			cancel(agent.AbortChatTurnFinished)
			s.chatMu.Lock()
			delete(s.chatBusy, busyKey)
			delete(s.chatCancel, busyKey)
			s.chatMu.Unlock()
			s.finishRetest(retest.ID, "failed", room.metaErr)
			s.settleCleanRoom(conv.ID, retest, room, false)
			return
		}
		s.runConversationTurn(room.enter(ctx), cancel, conv, db.CleanRoomMessage, busyKey)
		s.settleCleanRoom(conv.ID, retest, room, errors.Is(context.Cause(ctx), errCleanRoomTimeout))
	}()
}

// cleanRoomRun is what the server knows of one running session.
type cleanRoomRun struct {
	marker    string // fresh for each run
	inBrowser bool   // the finding claims script in a page
	metaErr   string // non-empty if finding metadata could not be read; fails closed
	hosts     map[string]bool
	proofs    []db.FindingTrafficBinding
	started   time.Time

	mu       sync.Mutex
	browser  bool // the session has browser tools
	onTarget bool // the last page reported by the browser is on one of hosts
	seen     bool // the marker came back from script the page ran
}

type cleanRoomKey struct{}

func cleanRoomFrom(ctx context.Context) *cleanRoomRun {
	room, _ := ctx.Value(cleanRoomKey{}).(*cleanRoomRun)
	return room
}

// newCleanRoomRun reads what a session is about. A finding metadata read
// failure is recorded in metaErr so the run fails closed rather than treating
// an unknown finding class as a non-browser finding.
func (s *Server) newCleanRoomRun(ctx context.Context, r *db.FindingRetest) *cleanRoomRun {
	room := &cleanRoomRun{marker: newCleanRoomMarker(), hosts: map[string]bool{}, started: time.Now()}
	if f, err := s.m.pg.GetFinding(r.FindingID); err != nil {
		log.Printf("[clean-room] retest %d: finding not read: %v", r.ID, err)
		room.metaErr = "the finding metadata could not be read: " + err.Error()
	} else if f == nil {
		log.Printf("[clean-room] retest %d: finding not found", r.ID)
		room.metaErr = "the finding could not be found"
	} else {
		room.inBrowser = agent.FindingRunsInBrowser(f.VulnClass, f.Summary)
	}
	if list, err := s.m.pg.GetFindingTraffic(ctx, r.FindingID); err != nil {
		log.Printf("[clean-room] retest %d: traffic not read: %v", r.ID, err)
	} else {
		for _, b := range list.Bindings {
			if u, err := url.Parse(b.Snapshot.URL); err == nil && u.Hostname() != "" {
				room.hosts[strings.ToLower(u.Hostname())] = true
			}
			if (b.Role == "proof" || b.Role == "verification") && len(room.proofs) < cleanRoomExchanges {
				room.proofs = append(room.proofs, b)
			}
		}
	}
	return room
}

// enter gives the runs under ctx the tools of a clean-room session.
func (room *cleanRoomRun) enter(ctx context.Context) context.Context {
	return agent.WithRunToolFilter(context.WithValue(ctx, cleanRoomKey{}, room), room.filterTools)
}

func newCleanRoomMarker() string {
	var b [10]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	return "cr" + hex.EncodeToString(b[:])
}

// cleanRoomTools are the tools a session keeps besides the browser: what sends a
// request, files of its own working directory, and its two retest tools. A tool
// that is not named here, such as one that reads findings, graph nodes, traces
// or recorded traffic, could show what was claimed.
var cleanRoomTools = []string{
	"get_finding_retest_context", "record_finding_retest_result",
	"Bash", "WebFetch", "RawHTTP", "RaceHTTP", "dnslog", "Sleep",
	"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
	"Skill", // general methods; browser tools can be unlocked by one
}

const cleanRoomBrowserPrefix = "mcp__" + browserMCPName + "__"

func (room *cleanRoomRun) filterTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		name, isBrowser := strings.CutPrefix(t.Name(), cleanRoomBrowserPrefix)
		switch {
		case isBrowser && !cleanRoomRunsScript(name):
			room.mu.Lock()
			room.browser = true
			room.mu.Unlock()
			out = append(out, &cleanRoomBrowserTool{CoreTool: t, name: name, room: room})
		case !isBrowser && slices.Contains(cleanRoomTools, t.Name()):
			out = append(out, t)
		}
	}
	return out
}

// cleanRoomRunsScript reports whether a browser tool runs script of the agent in
// the page. The marker would then prove nothing about the target.
func cleanRoomRunsScript(name string) bool {
	return strings.Contains(name, "evaluate") || strings.Contains(name, "run_code") || strings.Contains(name, "init_script")
}

// cleanRoomBrowserTool watches one browser tool for the marker of the run.
type cleanRoomBrowserTool struct {
	actool.CoreTool
	name string
	room *cleanRoomRun
}

func (t *cleanRoomBrowserTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (t *cleanRoomBrowserTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if err := t.room.opening(t.name, in); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err == nil && !res.IsError {
		t.room.observe(t.name, res.Flatten())
	}
	return res, err
}

func cleanRoomBrowserNavTool(name string) bool {
	return name == "browser_navigate" || name == "browser_navigate_back" || name == "browser_tabs"
}

// opening enforces that only http(s) URLs are requested and clears onTarget
// before navigation runs. The actual page origin is determined only after
// navigation from the page URL the browser reports in observe (so a redirect
// from a recorded host to another host cannot keep onTarget true).
func (room *cleanRoomRun) opening(name string, in json.RawMessage) error {
	if !cleanRoomBrowserNavTool(name) {
		return nil
	}
	var a struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(in, &a)
	raw := strings.TrimSpace(a.URL)
	if raw != "" {
		u, err := url.Parse(raw)
		if err == nil && u.Scheme == "" {
			u, err = url.Parse("https://" + raw)
		}
		if err != nil || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("a clean-room session opens http and https pages only")
		}
	}
	room.mu.Lock()
	room.onTarget = false
	room.mu.Unlock()
	return nil
}

func (room *cleanRoomRun) urlOnTarget(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	return room.hosts[strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))]
}

// cleanRoomBrowserPageURL extracts the current page URL from Playwright MCP's
// server-emitted "### Page" (or legacy "### Page state") section. It ignores
// fenced code blocks and stops at "### Snapshot" so untrusted page content
// cannot forge a Page URL section.
func cleanRoomBrowserPageURL(output string) (string, bool) {
	inFence := false
	inPage := false
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(line, "### ") {
			title := strings.TrimSpace(strings.TrimPrefix(line, "### "))
			if title == "Page" || title == "Page state" {
				inPage = true
				continue
			}
			if inPage || title == "Snapshot" || strings.HasPrefix(title, "Snapshot ") {
				return "", false
			}
			continue
		}
		if inPage {
			if raw, ok := strings.CutPrefix(trimmed, "- Page URL:"); ok {
				raw = strings.TrimSpace(raw)
				return raw, raw != ""
			}
			return "", false
		}
	}
	return "", false
}

// observe updates onTarget from the browser-reported page URL and looks for
// the marker where only running script puts it: a dialog the page opened, or a
// line of the console log. Text of the page, an address or a response that
// contains the marker is not that.
func (room *cleanRoomRun) observe(name, output string) {
	var (
		updateTarget bool
		onTarget     bool
	)
	if name != "browser_console_messages" {
		if pageURL, ok := cleanRoomBrowserPageURL(output); ok {
			updateTarget = true
			onTarget = room.urlOnTarget(pageURL)
		} else if cleanRoomBrowserNavTool(name) {
			updateTarget = true
			onTarget = false
		}
	}
	pattern := `(?m)^- \["(?:alert|confirm|prompt)" dialog with message "` + room.marker + `"\]: can be handled by `
	if name == "browser_console_messages" {
		pattern = `(?m)^\[LOG\] ` + room.marker + ` @ `
	}
	hit := regexp.MustCompile(pattern).MatchString(output)
	room.mu.Lock()
	if updateTarget {
		room.onTarget = onTarget
	}
	room.seen = room.seen || hit && room.onTarget
	room.mu.Unlock()
}

type cleanRoomExchange struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	RequestHead    string `json:"request_head"`
	RequestBody    string `json:"request_body,omitempty"`
	RequestNote    string `json:"request_note,omitempty"`
	Identity       string `json:"identity"`
	ExpectedStatus int    `json:"expected_status"`
}

// cleanRoomContext answers get_finding_retest_context in a clean-room session:
// the exchange, what its response must show, and the rules. The name, class,
// severity, summary, evidence, report and traffic notes of the finding are left
// out. The exchange is read from the bound traffic each time and is not stored
// with the retest, whose snapshot would keep the request headers in clear.
func (s *Server) cleanRoomContext(ctx context.Context, r *db.FindingRetest, record db.CleanRoomRecord, constraints []db.Constraint) (actool.Result, error) {
	room := cleanRoomFrom(ctx)
	if room == nil {
		return actool.Errorf("this clean-room session is not running"), nil
	}
	if room.metaErr != "" {
		return actool.Errorf(room.metaErr), nil
	}
	if len(room.proofs) == 0 {
		return actool.Errorf("no recorded exchange to reproduce; record the verdict inconclusive"), nil
	}
	if constraints == nil {
		var snapshot struct {
			Constraints []db.Constraint `json:"constraints"`
		}
		if err := json.Unmarshal(r.Snapshot, &snapshot); err != nil {
			return actool.Errorf("the constraints of the task could not be read: " + err.Error()), nil
		}
		constraints = snapshot.Constraints
	}
	exchanges := make([]cleanRoomExchange, 0, len(room.proofs))
	for _, b := range room.proofs {
		exchanges = append(exchanges, s.cleanRoomExchange(b.Snapshot))
	}
	out := map[string]any{
		"clean_room":  true,
		"rules":       agent.CleanRoomRules,
		"exchanges":   exchanges,
		"expected":    map[string]any{"response_contains": record.Quotes},
		"constraints": constraints,
	}
	if room.inBrowser {
		out["browser_check"] = room.browserCheck()
	}
	return jsonResult(out)
}

func (room *cleanRoomRun) browserCheck() map[string]any {
	room.mu.Lock()
	defer room.mu.Unlock()
	if !room.browser {
		return map[string]any{"available": false, "note": "No browser is configured, so whether the response runs script cannot be checked here. Reproduce the exchange and say so in the evidence."}
	}
	return map[string]any{
		"available": true,
		"marker":    room.marker,
		"note": "The exchange has to run script in a page. Put this marker in the script part of the request, as console.log('" + room.marker + "') or alert('" + room.marker + "'), open the page of the target with browser_navigate, " +
			"then call browser_console_messages, or read the dialog. The server looks for the marker itself; without it the finding is not confirmed.",
	}
}

func (s *Server) cleanRoomExchange(snap db.TrafficEvidenceSnapshot) cleanRoomExchange {
	out := cleanRoomExchange{Method: snap.Method, URL: snap.URL, RequestHead: snap.ReqHead,
		Identity: cleanRoomIdentity(snap.ReqHead), ExpectedStatus: db.ResponseStatus(snap.Status, snap.RespHead)}
	if len(out.RequestHead) > cleanRoomHeadBytes {
		out.RequestHead = strings.ToValidUTF8(out.RequestHead[:cleanRoomHeadBytes], "")
		out.RequestNote = "the request head is cut"
	}
	if snap.ReqLen > 0 {
		body, note := s.cleanRoomBody(snap)
		if out.RequestNote != "" && note != "" {
			note = "; " + note
		}
		out.RequestBody, out.RequestNote = body, out.RequestNote+note
	}
	return out
}

func (s *Server) cleanRoomBody(snap db.TrafficEvidenceSnapshot) (string, string) {
	f, _, err := s.evidenceStore().OpenBody(snap, "request")
	if err != nil {
		return "", "the request body could not be read"
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, cleanRoomBodyBytes+1))
	if err != nil {
		return "", "the request body could not be read"
	}
	if len(raw) > cleanRoomBodyBytes {
		return "", fmt.Sprintf("the request body is not shown: it has %d bytes", snap.ReqLen)
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return "", fmt.Sprintf("the request body is not shown: it is binary, %d bytes", snap.ReqLen)
	}
	return string(raw), ""
}

// cleanRoomIdentity names the headers that say who sent the request.
func cleanRoomIdentity(head string) string {
	var names []string
	for _, line := range strings.Split(head, "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch name = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(name)); name {
		case "Cookie", "Authorization", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-Csrf-Token":
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return "none: the request carried no credential header"
	}
	return "the request is sent as the identity of its " + strings.Join(names, ", ") + " header; the value may have expired"
}

// settleCleanRoom writes the result of an ended clean-room session on the
// finding.
func (s *Server) settleCleanRoom(conversationID int64, r *db.FindingRetest, room *cleanRoomRun, timedOut bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	passed, detail := false, "the retest could not be read"
	if timedOut {
		detail = errCleanRoomTimeout.Error()
	} else if ended, err := s.m.pg.FindingRetestForConversation(ctx, conversationID); err == nil && ended != nil {
		passed, detail = s.judgeCleanRoom(ctx, conversationID, ended, room)
	}
	confirmed, err := s.m.pg.SettleCleanRoom(ctx, r.ID, passed, detail)
	if err != nil {
		log.Printf("[clean-room] retest %d: result not stored: %v", r.ID, err)
		return
	}
	log.Printf("[clean-room] retest %d of finding %d: confirmed=%t", r.ID, r.FindingID, confirmed)
}

// judgeCleanRoom decides whether an ended session confirms its finding, and
// says why not or what could not be checked. The verdict is the agent's; that a
// request was sent and that script ran is looked up by the server.
func (s *Server) judgeCleanRoom(ctx context.Context, conversationID int64, r *db.FindingRetest, room *cleanRoomRun) (bool, string) {
	if r.Status != "completed" {
		return false, r.Error
	}
	if r.Verdict != "reproduced" {
		return false, r.Verdict + ": " + r.Summary
	}
	if room.metaErr != "" {
		return false, room.metaErr
	}
	var unchecked []string
	if s.m.traffic == nil || !s.m.TrafficEnabled() {
		unchecked = append(unchecked, "traffic capture was off, so the request was not looked up")
	} else if sent, err := room.replayed(ctx, s, "retest-"+strconv.FormatInt(conversationID, 10)); err != nil {
		return false, "the recorded traffic could not be read: " + err.Error()
	} else if !sent {
		return false, "the session reported a reproduction, but no such request was recorded while it ran"
	}
	if room.inBrowser {
		room.mu.Lock()
		browser, seen := room.browser, room.seen
		room.mu.Unlock()
		if !browser {
			unchecked = append(unchecked, "no browser was available to see the script run")
		} else if !seen {
			return false, "the session reported a reproduction, but its marker was not seen running in the browser"
		}
	}
	return true, strings.Join(unchecked, "; ")
}

func (room *cleanRoomRun) replayed(ctx context.Context, s *Server, owner string) (bool, error) {
	for _, b := range room.proofs {
		sent, err := s.m.traffic.ReplayCaptured(ctx, b.Snapshot.Method, b.Snapshot.URL, owner, room.started)
		if sent || err != nil {
			return sent, err
		}
	}
	return false, nil
}
