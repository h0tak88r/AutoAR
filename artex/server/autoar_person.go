package server

import (
	"context"
	"encoding/json"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// What only a person can settle, in a hunt in Turbo mode. ARTEX delivers no question there,
// because nobody attends. But a code on a phone or a CAPTCHA that is shown takes a person a
// moment and stops a check for good. So such a question is delivered as without Turbo: only
// the check that asks pauses. When nobody answers within personWait, it goes on as Turbo has
// it, and records the block. Everything else in Turbo stays as it is.

const personWait = 30 * time.Minute

// personAfter is how long a person who gives the browser of a check back has to write the
// answer, when the question would be over by then.
const personAfter = 5 * time.Minute

// personAskNote stands below ARTEX's description of ask_operator in a hunt in Turbo mode.
const personAskNote = "\n\nThis task is in Turbo mode. Unlike what stands above, one kind of question is delivered all the same: what only a person can settle. That is a CAPTCHA that is really shown to you, a code sent to a phone, a code of an authenticator app, a sign-in only the operator can do, a mailed code or link in a mailbox you cannot read, and a mailed link on a host that stays closed to you. With the tool signup_mail, look there first. " +
	"Ask for that one thing and say where it is needed: the host, the page and the account. Only this intent pauses, for at most 30 minutes. Without an answer it goes on, and you record the block. A site key, a CAPTCHA field in the code or a library that is loaded is no CAPTCHA that is shown: send the form first. Nobody answers any other question."

// personReadsMail answers a question for a mail that the hunt can read itself.
const personReadsMail = "Not delivered: this task reads mails itself. Use signup_mail with action=mails and the address the mail went to, wait some minutes and look again. When it does not show the mails to that address, ask again and name it. " +
	"When a link is on a host you cannot reach, ask for that host with network_access, and ask again for the link only when the host stays closed."

// personUnanswered is the next input of a check whose question nobody answered.
const personUnanswered = "This is from the engine, not from a person: nobody answered your question in time, and the task goes on without the answer. Do not ask again in this run, and do not try to work around the block. Record it with record_fact: outcome blocked, what you tried and what came back as the evidence, and a revisit_condition that names exactly what the operator would have to provide. Then go on with the steps that do not depend on it, or finish with what you have."

var (
	personCaptcha = regexp.MustCompile(`(?i)captcha|\bturnstile\b|not a robot|\b(?:human|bot|browser) (?:verification|check|challenge)\b|\bverif\w+ (?:that )?(?:you are|i am|you're) (?:a )?human|\bcloudflare (?:challenge|check)\b|\bpress and hold\b`)
	personPhone   = regexp.MustCompile(`(?i)\bsms\b|\btext message\b|\bphone (?:number|code|call|verification)\b|\b(?:verification|voice) call\b|\bwhatsapp (?:code|message)\b|\bcode\b[^.?!]{0,40}\b(?:phone|mobile)\b`)
	personFactor  = regexp.MustCompile(`(?i)\b(?:2fa|mfa|totp|otp)\b|\b(?:two|2|multi)[- ]?(?:factor|step)\b|\bsecond[- ]factor\b|\bauthenticator\b|\bone[- ]time (?:code|password|passcode)\b|\b(?:backup|recovery) codes?\b|\b(?:security|hardware) key\b|\bpasskey\b`)
	personSignIn  = regexp.MustCompile(`(?i)\b(?:please|you|operator|kindly)\b[^.?!]{0,80}\b(?:sign|log)[- ]?(?:in|on)\b|\b(?:sign|log)[- ]?(?:in|on)\b[^.?!]{0,80}\b(?:by hand|manually|yourself|for me|take over)\b|\btake over\b[^.?!]{0,60}\bbrowser\b`)
	personMail    = regexp.MustCompile(`(?i)\b(?:code|link|otp)\b[^?!]{0,80}\b(?:(?:e-?)?mail(?:ed)?|inbox|mailbox)\b|\b(?:(?:e-?)?mail(?:ed)?|inbox|mailbox)\b[^?!]{0,80}\b(?:code|link|otp)\b`)

	// A link the hunt has read, on a host it does not reach.
	personOpensLink = regexp.MustCompile(`(?i)\b(?:open|click|follow)\b[^?!]{0,200}\blink\b`)
	personClosed    = regexp.MustCompile(`(?i)\bout[ _-]of[ _-]scope\b|\b(?:cannot|can't|not) (?:be )?(?:reach|open)\w*|\b(?:closed|refused|denied|blocked)\b`)

	// A question for leave is a decision, unless it also asks for the thing itself.
	personDecides = regexp.MustCompile(`(?i)\b(?:may|should|shall) (?:i|we)\b|\b(?:can|could) (?:i|we)\b|\bis it ok(?:ay)?\b|\bdo you want\b|\bpermission\b|\bwhich (?:option|one|of)\b|\bapprove\b`)
	personGives   = regexp.MustCompile(`(?i)\b(?:solve|enter|send me|paste|provide|give me|type|complete|pass|take over|reply with|need the|sign in|log in)\b`)

	// An address without a tag is none that signup_mail gave out.
	personOwnMailbox = regexp.MustCompile(`(?i)(?:^|[\s<("'` + "`" + `])[a-z0-9._%-]+@[a-z0-9.-]+\.[a-z]{2,}`)
)

// onlyPerson reports whether nobody but a person can settle question. readsMail says that
// the hunt has a mailbox of its own: then mail reports a question about a mail there.
func onlyPerson(question string, readsMail bool) (yes, mail bool) {
	if personDecides.MatchString(question) && !personGives.MatchString(question) {
		return false, false
	}
	if personCaptcha.MatchString(question) || personPhone.MatchString(question) {
		return true, false
	}
	if personMail.MatchString(question) && readsMail && !personOwnMailbox.MatchString(question) {
		closed := personOpensLink.MatchString(question) && personClosed.MatchString(question)
		return closed, !closed
	}
	return personFactor.MatchString(question) || personSignIn.MatchString(question) || personMail.MatchString(question), false
}

// turboAsk is what ask_operator answers in a hunt in Turbo mode, "" when the question goes
// to a person like in any other hunt.
func (s *Server) turboAsk(t *Task, run agent.RunInfo, question string) string {
	grant, err := s.m.PG().TaskSignupGrant(run.TaskID)
	if err != nil {
		log.Printf("[ask] task %s: may it sign up: %v", t.ID, err)
	}
	yes, mail := onlyPerson(question, grant != "")
	if mail {
		return personReadsMail
	}
	if !yes {
		return askOperatorTurboReply
	}
	first, err := t.Store.AskPerson(run.IntentID)
	if err != nil {
		log.Printf("[ask] task %s intent #%d: %v", t.ID, run.IntentID, err)
	}
	if !first {
		return askOperatorTurboReply // nobody answered it the last time
	}
	return ""
}

// withPersonNote puts personAskNote below the description of ask_operator for a worker of a
// hunt in Turbo mode.
func withPersonNote(pg *db.DB, run agent.RunInfo, tools []actool.CoreTool) []actool.CoreTool {
	if run.IntentID <= 0 || !pg.TaskInTurbo(run.TaskID) {
		return tools
	}
	for i, tool := range tools {
		if tool.Name() == "ask_operator" {
			tools[i] = agent.DecorateTool(tool, tool.Description()+personAskNote, tool.InputSchema())
		}
	}
	return tools
}

// endUnanswered lets the checks go on whose question waited for personWait. Only those of
// a hunt in Turbo mode have such an end, and only while the hunt runs. A person cannot answer
// a hunt that stands still, so when it runs again, or the engine has started again, its open
// questions have the whole time once more.
func (e *Engine) endUnanswered(ctx context.Context, t *Task) {
	lc := t.lifecycleSnapshot()
	if !t.turbo.Load() || lc.Paused || lc.Queued || e.IsPaused(t.ID) || e.isSettling(t.ID) || isTerminalStatus(e.m.TaskStatus(t.ID)) {
		t.asksRun.Store(false)
		return
	}
	if !t.asksRun.Load() {
		if err := t.Store.AskAnew(ctx); err != nil {
			log.Printf("[ask] task %s: the time of its questions: %v", t.ID, err)
			return
		}
		t.asksRun.Store(true)
	}
	old, err := t.Store.OldQuestions(ctx, personWait)
	if err != nil {
		log.Printf("[ask] task %s: questions nobody answered: %v", t.ID, err)
		return
	}
	task, _ := strconv.ParseInt(t.ID, 10, 64)
	for _, id := range old {
		holder, _ := browserRunHolder(agent.RunInfo{TaskID: task, IntentID: id}, "worker")
		if personInBrowser(holder) {
			continue // somebody is at it, or was a moment ago
		}
		if ended, err := t.Store.EndUnanswered(ctx, id); err != nil || !ended {
			if err != nil {
				log.Printf("[ask] task %s intent #%d: %v", t.ID, id, err)
			}
			continue
		}
		e.emitActivity(t, db.Activity{NodeID: &id, Worker: "system", Kind: "system",
			Summary: "Nobody answered this question within 30 minutes. The check goes on without the answer."})
		log.Printf("[ask] task %s intent #%d goes on without an answer", t.ID, id)
	}
}

// personInBrowser reports whether a person has the browser of the run holder, or had it less
// than personAfter ago.
func personInBrowser(holder string) bool {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	for _, b := range runBrowsers.open {
		if b.holder == holder && time.Since(b.view.lastUse()) < personAfter {
			return true
		}
	}
	return false
}

// noAnswerID starts the request id of personUnanswered. An engine message like a saved
// answer, it is no word of a person.
const noAnswerID = savedAnswerID + "none-"

// askOver forgets the question of an intent when it runs again.
func (e *Engine) askOver(t *Task, id int64, requestID, message string) {
	if err := t.Store.AskOver(id, message != "" && !strings.HasPrefix(requestID, noAnswerID)); err != nil {
		log.Printf("[ask] task %s intent #%d: its question could not be closed: %v", t.ID, id, err)
	}
}

// wentUnanswered reports whether the check has to be told that nobody answered.
func wentUnanswered(intent *db.Node) bool {
	var p struct {
		Unanswered string `json:"unanswered"`
	}
	return json.Unmarshal(intent.Payload, &p) == nil && p.Unanswered == db.UnansweredNew
}
