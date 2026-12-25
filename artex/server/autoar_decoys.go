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
// doubt also keeps a finding from being verified. The finding stays open, and its note says why.

const (
	decoyRest = " Apart from that: " // what the check says without the doubt
	decoyHelp = ". Prove it on a page the application links to, on another host or with a callback."
	hostDoubt = "The host looks like an AI honeypot (" // the note of a finding that stays verified on one

	decoyRoundMax = 30 * time.Second // for each half of a round beside the planner
)

// decoyWatch is what the looks for decoys in one hunt remember.
type decoyWatch struct {
	run  sync.Mutex // one look at a time
	last int64      // the finding that was looked at last

	mu      sync.Mutex
	signals map[string][]traffic.PassiveSignal // for the planner, by host
}

func (s *Server) decoyWatch(taskID int64) *decoyWatch {
	w, _ := s.decoys.LoadOrStore(taskID, &decoyWatch{signals: map[string][]traffic.PassiveSignal{}})
	return w.(*decoyWatch)
}

// withDecoyDoubt puts the doubt in front of a verdict.
func withDecoyDoubt(status, note, why string) (string, string) {
	doubt := db.DecoyDoubt + why + decoyHelp
	if status != db.VerificationVerified {
		doubt += decoyRest + cmp.Or(note, "the proof was not checked yet")
	}
	return db.VerificationUnverified, doubt
}

// withoutDecoyDoubt is the verdict that withDecoyDoubt started from.
func withoutDecoyDoubt(note string) (string, string) {
	if _, rest, ok := strings.Cut(note, decoyRest); ok {
		return db.VerificationUnverified, rest
	}
	return db.VerificationVerified, ""
}

// heldAsDecoy returns why a finding is held back, "" when it is not.
func heldAsDecoy(note string) string {
	why, ok := strings.CutPrefix(note, db.DecoyDoubt)
	if !ok {
		return ""
	}
	why, _, _ = strings.Cut(why, decoyHelp)
	return why
}

// decoyVerdict is the verdict about a finding whose bound proof was just checked. A doubt from
// before stays while all the proof is from the same host and nothing shows who answered:
// saving the report once more proves nothing.
func (s *Server) decoyVerdict(ctx context.Context, findingID int64, status, note string) (string, string) {
	if status != db.VerificationVerified && status != db.VerificationUnverified || s.m.traffic == nil {
		return status, note
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return status, note
	}
	check := s.m.traffic.DecoyCheck()
	proof := s.boundProof(ctx, findingID)
	why := suspectedProof(ctx, check, *f.TaskID, findingID, proof)
	if held := heldAsDecoy(f.VerificationNote); why == "" && held != "" && oneHost(proof) && !decoyDoubtEnds(ctx, check, *f.TaskID, held, proof) {
		why = held
	}
	if why == "" {
		return status, note
	}
	if f.VerificationStatus == db.VerificationVerified && status == db.VerificationVerified {
		if noted, ok := verifiedAnyway(ctx, check, *f.TaskID, note, why, proof); ok {
			return status, noted
		}
	}
	return withDecoyDoubt(status, note, why)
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

// decoyDoubtEnds reports whether something shows that the application gave one of the answers.
// Nothing does that on a host that makes its pages up: only a person ends that doubt, or proof
// from elsewhere.
func decoyDoubtEnds(ctx context.Context, check *traffic.DecoyCheck, taskID int64, held string, proof []db.FindingTrafficBinding) bool {
	return !strings.Contains(held, traffic.HoneypotReason) && slices.ContainsFunc(proof, func(b db.FindingTrafficBinding) bool {
		cleared, err := check.ClearedOfDecoy(ctx, taskID, b.Snapshot.SourceTrafficID)
		return cleared && err == nil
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
// a busy host takes seconds to read. A round that finds the last look at work starts none.
func (s *Server) watchDecoys(taskID int64) {
	w := s.decoyWatch(taskID)
	if !w.run.TryLock() {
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
	}()
}

// huntEnded is called when a task reaches its end. A look without a time limit makes sure that
// no finding was left out. A chat afterwards changes none of them.
func (s *Server) huntEnded(taskID string) {
	s.releaseFinishedTaskSandbox(taskID)
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return
	}
	base := s.ctx
	if base == nil {
		base = context.Background()
	}
	s.conversationWG.Add(1)
	go func() {
		defer s.conversationWG.Done()
		ctx, cancel := context.WithTimeout(base, finishedSandboxQuietWait)
		_ = s.waitTaskQuiescent(ctx, taskID) // its last checks may still report something
		cancel()
		s.recheckDecoys(base, id)
		s.decoys.Delete(id)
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
	proof := s.boundProof(ctx, v.FindingID)
	held, why := heldAsDecoy(v.Note), suspectedProof(ctx, check, taskID, v.FindingID, proof)
	status, note := v.Status, v.Note
	if held != "" {
		status, note = withoutDecoyDoubt(note)
	}
	switch {
	case why == "":
		if held == "" || !decoyDoubtEnds(ctx, check, taskID, held, proof) {
			return
		}
	case held != "" && (strings.Contains(held, traffic.HoneypotReason) || !strings.Contains(why, traffic.HoneypotReason)):
		return // it says so already
	default:
		noted, stays := "", false
		if status == db.VerificationVerified && held == "" {
			noted, stays = verifiedAnyway(ctx, check, taskID, note, why, proof)
		}
		if stays {
			note = noted
		} else {
			status, note = withDecoyDoubt(status, note, why)
		}
	}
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

// verifiedAnyway returns the note of a finding that was verified before its host was taken for a
// honeypot, and stays so: the traces of one also occur on real hosts, so they take back no proof
// that nothing else speaks against.
func verifiedAnyway(ctx context.Context, check *traffic.DecoyCheck, taskID int64, note, why string, proof []db.FindingTrafficBinding) (string, bool) {
	families, only := onlyTheHost(why)
	if !only || madeUp(ctx, check, taskID, proof) {
		return "", false
	}
	if strings.HasPrefix(note, hostDoubt) {
		return note, true
	}
	return strings.TrimSpace(hostDoubt + families + "). Check the finding by hand before you report it. " + note), true
}

// onlyTheHost returns what the host shows when a proof is suspected for that alone.
func onlyTheHost(why string) (families string, ok bool) {
	var shown []string
	for _, reason := range strings.Split(why, "; ") {
		if reason, ok = strings.CutPrefix(reason, traffic.HoneypotReason+"the host shows "); !ok {
			return "", false
		}
		shown = append(shown, reason)
	}
	return strings.Join(shown, ","), true
}

// madeUp reports whether a request that proves a finding got another kind of answer each time.
func madeUp(ctx context.Context, check *traffic.DecoyCheck, taskID int64, proof []db.FindingTrafficBinding) bool {
	return slices.ContainsFunc(proof, func(b db.FindingTrafficBinding) bool {
		anew, err := check.AnsweredAnew(ctx, taskID, b.Snapshot.SourceTrafficID)
		return anew && err == nil
	})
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

// signalTargets are the declared entries to read signals from: those that cover the hosts the
// task worked on last. A program can have a hundred entries, and most have no traffic.
func (s *Server) signalTargets(ctx context.Context, taskID int64, declared []declaredSignalTarget) []declaredSignalTarget {
	hosts, err := s.m.traffic.TaskHosts(ctx, taskID)
	if err != nil {
		log.Printf("[autoar] task %d: hosts with traffic: %v", taskID, err)
		return declared[:min(len(declared), passiveSignalMaxHosts)]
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
