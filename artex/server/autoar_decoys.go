package server

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// ARTEX warns the agent that reports a finding on a decoy, and lets such a finding close no
// goal. AutoAR announces what is verified and nobody sits beside a hunt, so here the same
// doubt also stands in the note of the finding. It keeps a finding from being verified when
// something speaks for bait (decoyHolds); a person decides about the others.

const (
	decoyRest = " Apart from that: " // what the check says without the doubt
	decoyHelp = ". Send the request once more and check it by hand, or prove it on a page the application links to, on another host or with a callback."

	// A host that ARTEX does not suspect gave the proof, and something else when it was asked again.
	// Real programs do that too, so this is only said in the note.
	otherAnswer = traffic.HoneypotReason + "the same request got another kind of answer"

	decoyRoundMax  = 30 * time.Second // for each half of a round beside the planner
	decoyRoundRest = 4                // times as long as a round took, there is none
)

// decoyWatch is what the looks for decoys in one hunt remember.
type decoyWatch struct {
	run  sync.Mutex // one look at a time
	last int64      // the finding that was looked at last
	rest time.Time  // no round before

	mu      sync.Mutex
	signals map[string][]traffic.PassiveSignal // for the planner, by host
}

func (s *Server) decoyWatch(taskID int64) *decoyWatch {
	w, _ := s.decoys.LoadOrStore(taskID, &decoyWatch{signals: map[string][]traffic.PassiveSignal{}})
	return w.(*decoyWatch)
}

// withDecoyDoubt puts the doubt in front of the note of a verdict.
func withDecoyDoubt(status, note, why string) string {
	doubt := db.DecoyDoubt + why + decoyHelp
	if status != db.VerificationVerified {
		doubt += decoyRest + cmp.Or(note, "the proof was not checked yet")
	}
	return doubt
}

// withoutDecoyDoubt is the verdict that withDecoyDoubt started from.
func withoutDecoyDoubt(note string) (string, string) {
	if _, rest, ok := strings.Cut(note, decoyRest); ok {
		return db.VerificationUnverified, rest
	}
	return db.VerificationVerified, ""
}

// decoyDoubt returns why the proof of a finding was suspected so far, "" when it was not.
func decoyDoubt(note string) string {
	why, ok := strings.CutPrefix(note, db.DecoyDoubt)
	if !ok {
		return ""
	}
	why, _, _ = strings.Cut(why, decoyHelp)
	return why
}

// decoyVerdict is the verdict about a finding whose bound proof was just checked.
func (s *Server) decoyVerdict(ctx context.Context, findingID int64, status, note string) (string, string) {
	if status != db.VerificationVerified && status != db.VerificationUnverified || s.m.traffic == nil {
		return status, note
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return status, note
	}
	was := db.FindingVerdict{FindingID: findingID, Status: f.VerificationStatus, Note: f.VerificationNote}
	return s.doubtedVerdict(ctx, s.m.traffic.DecoyCheck(), *f.TaskID, was, status, note)
}

// doubtedVerdict adds what speaks against the proof of a finding to a verdict about it. was is
// the one it has: a doubt from before stays while all the proof is from the same host and nothing
// shows who answered. Saving the report once more proves nothing.
func (s *Server) doubtedVerdict(ctx context.Context, check *traffic.DecoyCheck, taskID int64, was db.FindingVerdict, status, note string) (string, string) {
	proof := s.boundProof(ctx, was.FindingID)
	before, why := decoyDoubt(was.Note), suspectedProof(ctx, check, taskID, was.FindingID, proof)
	switch {
	case before == "":
		if why == "" && status == db.VerificationVerified && answeredAnew(ctx, check, taskID, proof) {
			why = otherAnswer
		}
	case why == "" && (!oneHost(proof) || !doubtsHost(before) && clearedOfDecoy(ctx, check, taskID, proof)):
		return status, note
	case why == "" || before != otherAnswer && doubtsHost(before) && doubtsHost(why):
		why = before
	}
	if why == "" {
		return status, note
	}
	doubt := withDecoyDoubt(status, note, why)
	if decoyHolds(ctx, check, taskID, was, why, proof) {
		status = db.VerificationUnverified
	}
	return status, doubt
}

// boundProof returns the exchanges that carry the claim of a finding: supporting ones stand in
// when none is marked as proof, as in the agent's own check (agent/decoy_evidence.go).
func (s *Server) boundProof(ctx context.Context, findingID int64) []db.FindingTrafficBinding {
	list, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		log.Printf("[autoar] finding %d: its proof was not checked for decoys: %v", findingID, err)
		return nil
	}
	return proofExchanges(list.Bindings)
}

func proofExchanges(bindings []db.FindingTrafficBinding) []db.FindingTrafficBinding {
	var proof, other []db.FindingTrafficBinding
	for _, b := range bindings {
		switch b.Role {
		case "proof", "verification":
			proof = append(proof, b)
		case "baseline":
		default:
			other = append(other, b)
		}
	}
	if len(proof) > 0 {
		return proof
	}
	return other
}

func oneHost(proof []db.FindingTrafficBinding) bool {
	hosts := map[string]bool{}
	for _, b := range proof {
		if u, err := url.Parse(b.Snapshot.URL); err == nil {
			hosts[strings.ToLower(u.Host)] = true
		}
	}
	return len(hosts) < 2
}

// suspectedProof says why every exchange that proves a finding is suspected to be a decoy,
// "" when one is not.
func suspectedProof(ctx context.Context, check *traffic.DecoyCheck, taskID, findingID int64, proof []db.FindingTrafficBinding) string {
	var reasons []string
	for _, b := range proof {
		id := b.Snapshot.SourceTrafficID
		suspected, err := check.SuspectedDecoys(ctx, taskID, []string{id})
		if err != nil && !errors.Is(err, db.ErrTrafficExchangeNotFound) {
			log.Printf("[autoar] finding %d: exchange %s was not checked for decoys: %v", findingID, id, err)
		}
		why := suspected[id]
		if why == "" {
			return ""
		}
		if !slices.Contains(reasons, why) {
			reasons = append(reasons, why)
		}
	}
	return strings.Join(reasons, "; ")
}

// clearedOfDecoy reports whether something shows that the application gave one of the answers.
// That ends the doubt about a path. Nothing ends the one about a host that makes its pages up:
// only a person does, or proof from elsewhere.
func clearedOfDecoy(ctx context.Context, check *traffic.DecoyCheck, taskID int64, proof []db.FindingTrafficBinding) bool {
	return anyProof(proof, func(id string) (bool, error) { return check.ClearedOfDecoy(ctx, taskID, id) })
}

// decoyHolds reports whether a doubt keeps a finding from being verified. Shops and APIs give
// ARTEX the same reasons to suspect them as bait does, so more must speak against the proof: on a
// suspected host a request that got another kind of answer each time, on a suspected path that
// nothing at all speaks for the application. What was seen of either counts for good.
func decoyHolds(ctx context.Context, check *traffic.DecoyCheck, taskID int64, was db.FindingVerdict, why string, proof []db.FindingTrafficBinding) bool {
	if why == otherAnswer {
		return false
	}
	before := decoyDoubt(was.Note)
	checked, _ := withoutDecoyDoubt(was.Note)
	verified := was.Status == db.VerificationVerified
	madeUp := func() bool {
		return doubtsHost(before) && !doubtsPath(before) && checked == db.VerificationVerified && !verified ||
			answeredAnew(ctx, check, taskID, proof)
	}
	mayBeReal := func() bool {
		return doubtsPath(before) && verified ||
			anyProof(proof, func(id string) (bool, error) { return check.MayBeReal(ctx, taskID, id) })
	}
	return doubtsHost(why) && madeUp() || doubtsPath(why) && !mayBeReal()
}

func answeredAnew(ctx context.Context, check *traffic.DecoyCheck, taskID int64, proof []db.FindingTrafficBinding) bool {
	return anyProof(proof, func(id string) (bool, error) { return check.AnsweredAnew(ctx, taskID, id) })
}

func doubtsHost(why string) bool { return strings.Contains(why, traffic.HoneypotReason) }

func doubtsPath(why string) bool {
	return why != "" && slices.ContainsFunc(strings.Split(why, "; "), func(r string) bool { return !strings.HasPrefix(r, traffic.HoneypotReason) })
}

func anyProof(proof []db.FindingTrafficBinding, is func(trafficID string) (bool, error)) bool {
	return slices.ContainsFunc(proof, func(b db.FindingTrafficBinding) bool {
		ok, err := is(b.Snapshot.SourceTrafficID)
		return ok && err == nil
	})
}

// recheckDecoys looks at all open findings of a task again. What gives a decoy away is often
// recorded after the finding, and what looked like one can turn out to be the application.
func (s *Server) recheckDecoys(ctx context.Context, taskID int64) {
	if s.m.pg == nil || s.m.traffic == nil {
		return
	}
	w := s.decoyWatch(taskID)
	w.run.Lock()
	defer w.run.Unlock()
	s.recheckFindings(ctx, taskID, s.m.traffic.DecoyCheck(), w)
}

// watchDecoys looks for decoys beside the planner, which asks once a round and must not wait:
// a busy host takes seconds to read. A round that finds the last look at work, or just over,
// starts none: a big hunt must not keep a core busy with this.
func (s *Server) watchDecoys(taskID int64) {
	w := s.decoyWatch(taskID)
	if !w.run.TryLock() {
		return
	}
	began := time.Now()
	if began.Before(w.rest) {
		w.run.Unlock()
		return
	}
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		defer w.run.Unlock()
		check := s.m.traffic.DecoyCheck()
		ctx, cancel := context.WithTimeout(base, decoyRoundMax)
		s.readHostDecoys(ctx, taskID, check, w)
		cancel()
		ctx, cancel = context.WithTimeout(base, decoyRoundMax)
		defer cancel()
		s.recheckFindings(ctx, taskID, check, w)
		w.rest = time.Now().Add(decoyRoundRest * time.Since(began))
	}()
}

// huntEnded is called when a task reaches its end. A look without a time limit makes sure that
// no finding was left out. A chat afterwards changes none of them.
func (s *Server) huntEnded(taskID string) {
	s.releaseFinishedTaskSandbox(taskID)
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || s.m.pg == nil || s.m.traffic == nil {
		return
	}
	if err := s.m.pg.SetDecoyLookDue(id, true); err != nil {
		log.Printf("[autoar] task %d: a stop of the server now loses its last look for decoys: %v", id, err)
	}
	s.lastDecoyLook(id)
}

// lastDecoyLooks does what a stop of the server cut off.
func (s *Server) lastDecoyLooks() {
	if s.m.pg == nil || s.m.traffic == nil {
		return
	}
	due, err := s.m.pg.DecoyLooksDue()
	if err != nil {
		log.Printf("[autoar] the last looks for decoys: %v", err)
	}
	for _, id := range due {
		s.lastDecoyLook(id)
	}
}

func (s *Server) lastDecoyLook(id int64) {
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		ctx, cancel := context.WithTimeout(base, finishedSandboxQuietWait)
		_ = s.waitTaskQuiescent(ctx, strconv.FormatInt(id, 10)) // its last checks may still report something
		cancel()
		s.recheckDecoys(base, id)
		s.decoys.Delete(id)
		if base.Err() != nil {
			return // the next start does it
		}
		if err := s.m.pg.SetDecoyLookDue(id, false); err != nil {
			log.Printf("[autoar] task %d: %v", id, err)
		}
	}()
}

// recheckFindings starts after the finding that the last look ended with, so that every one
// has its turn however short a look is.
func (s *Server) recheckFindings(ctx context.Context, taskID int64, check *traffic.DecoyCheck, w *decoyWatch) {
	open, err := s.m.pg.FindingsToRecheck(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] task %d: its findings were not checked for decoys: %v", taskID, err)
		return
	}
	for i, v := range findingsAfter(open, w.last) {
		s.recheckFinding(ctx, taskID, check, v)
		cut := ctx.Err() != nil
		if cut && i > 0 {
			return // the next look starts with this one
		}
		w.last = v.FindingID // also when it took a whole look alone, or none came after it
		if cut {
			return
		}
	}
}

func findingsAfter(open []db.FindingVerdict, last int64) []db.FindingVerdict {
	i := slices.IndexFunc(open, func(v db.FindingVerdict) bool { return v.FindingID > last })
	if i <= 0 {
		return open
	}
	return append(slices.Clone(open[i:]), open[:i]...)
}

func (s *Server) recheckFinding(ctx context.Context, taskID int64, check *traffic.DecoyCheck, v db.FindingVerdict) {
	status, note := v.Status, v.Note
	if decoyDoubt(note) != "" {
		status, note = withoutDecoyDoubt(note)
	}
	status, note = s.doubtedVerdict(ctx, check, taskID, v, status, note)
	if ctx.Err() != nil || status == v.Status && note == v.Note {
		return // an answer that ran out of time is none
	}
	changed, err := s.m.pg.ChangeVerdict(ctx, v, status, note)
	if err != nil {
		log.Printf("[autoar] finding %d: %v", v.FindingID, err)
	} else if changed {
		log.Printf("[autoar] finding %d is %s now: %s", v.FindingID, status, cmp.Or(note, "its proof comes from the application"))
	}
}

// readHostDecoys reads the hosts in scope that the hunt worked on last, each one on its own: the
// planner's scan of a wildcard sees no more than the last thousand requests of all its hosts.
func (s *Server) readHostDecoys(ctx context.Context, taskID int64, check *traffic.DecoyCheck, w *decoyWatch) {
	hosts, err := s.m.traffic.TaskHosts(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] task %d: its hosts were not checked for decoys: %v", taskID, err)
		return
	}
	declared := s.declaredScopeTargetsForSignals(taskID)
	read := 0
	for _, h := range hosts {
		if !causalHostInDeclaredScope(h, declared) {
			continue
		}
		if read++; read > passiveSignalMaxHosts {
			return
		}
		sigs, err := check.HostDecoys(ctx, taskID, h)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[autoar] task %d: %s was not checked for decoys: %v", taskID, h, err)
			continue
		}
		w.mu.Lock()
		w.signals[h] = sigs
		w.mu.Unlock()
	}
}

// addHostDecoys adds the decoys that the last looks found to the planner's leads.
func (s *Server) addHostDecoys(byKey map[string]agent.PassiveSignalSummary, taskID int64, declared []declaredSignalTarget) {
	w := s.decoyWatch(taskID)
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, sigs := range w.signals {
		for _, sig := range sigs {
			if causalHostInDeclaredScope(sig.Host, declared) {
				addPassiveSignal(byKey, sig)
			}
		}
	}
}

// firstTargets are the declared entries that the original reads. The planner has a desync probe made
// for each proxy it hears of, so more of them would keep a hunt from its end.
func firstTargets(declared []declaredSignalTarget) []declaredSignalTarget {
	return declared[:min(len(declared), passiveSignalMaxHosts)]
}

// signalTargets are the declared entries to read signals from: those that cover the hosts the
// task worked on last. A program can have a hundred entries, and most have no traffic.
func (s *Server) signalTargets(ctx context.Context, taskID int64, declared []declaredSignalTarget) []declaredSignalTarget {
	hosts, err := s.m.traffic.TaskHosts(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] task %d: hosts with traffic: %v", taskID, err)
		return firstTargets(declared)
	}
	var out []declaredSignalTarget
	for _, h := range hosts {
		for _, d := range declared {
			if len(out) == min(len(declared), passiveSignalMaxHosts) {
				return out
			}
			if causalHostInDeclaredScope(h, []declaredSignalTarget{d}) && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out
}
