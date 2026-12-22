package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/traffic"
)

// PassiveSignalSummary is one compact, zero-LLM vulnerability lead derived
// deterministically from recorded traffic for a declared scope host.
type passiveSignalSeenState struct {
	rank      int
	escalated bool
}

// PassiveSignalSummary is one compact, zero-LLM vulnerability lead derived
// deterministically from recorded traffic for a declared scope host.
type PassiveSignalSummary struct {
	Key      string
	Host     string
	Severity string // high | medium | low | info
	Kind     string
	Method   string
	Template string
	Param    string
	Context  string
	Detail   string
	Count    int
	SampleID string
	// Consumed marks a high-priority causal lead already exercised by a
	// recorded wire call. Zero value = unconsumed, so a caller that does not
	// supply coverage still surfaces the lead for verification.
	Consumed bool
	// CoverageUnknown is set when the wire-call history could not be read in
	// full. Unknown coverage must not reactivate an already-exercised lead as
	// unconsumed.
	CoverageUnknown bool
}

// SetPassiveSignals wires the source of deterministic passive traffic signals
// shown to the planner each round. nil (the default) shows nothing.
func (p *Planner) SetPassiveSignals(fn func(taskID int64) []PassiveSignalSummary) {
	p.passiveSignals = fn
}

// SetProxyStacks wires the passive proxy-stack topology source shown to the
// planner each round through the field-aware RenderProxyStacks renderer. nil
// (the default) shows nothing.
func (p *Planner) SetProxyStacks(fn func(taskID int64) []traffic.ProxyStack) {
	p.proxyStacks = fn
}

func proxyStackAssetSignature(st traffic.ProxyStack) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q|%q|%q|%q|%q|%t\n", st.Asset, st.Banners, st.ErrorSignatures, st.CandidateVhosts, st.TestedVhosts, st.VhostCoverageUnknown)
	return hex.EncodeToString(h.Sum(nil))
}

// proxyStacksBlock returns RenderProxyStacks output only for stacks whose
// per-asset topology changed since the last completed round. At most
// plannerMaxPassiveSignals stacks are rendered and returned as shown, so
// omitted stacks stay eligible on later rounds while unchanged ones stay
// suppressed.
func (p *Planner) proxyStacksBlock(taskID int64, env dataEnvelope) (string, map[string]string) {
	if p == nil || p.proxyStacks == nil || taskID <= 0 {
		return "", nil
	}
	return p.proxyStacksBlockFrom(taskID, p.proxyStacks(taskID), env)
}

func (p *Planner) proxyStacksBlockFrom(taskID int64, stacks []traffic.ProxyStack, env dataEnvelope) (string, map[string]string) {
	if p == nil || taskID <= 0 || len(stacks) == 0 {
		return "", nil
	}
	present := make(map[string]bool, len(stacks))
	for _, st := range stacks {
		present[st.Asset] = true
	}
	p.signalMu.Lock()
	stored := p.seenProxyStack[taskID]
	for asset := range stored {
		if !present[asset] {
			delete(stored, asset)
		}
	}
	seen := make(map[string]string, len(stored))
	for asset, sig := range stored {
		seen[asset] = sig
	}
	p.signalMu.Unlock()
	selected := make([]traffic.ProxyStack, 0, min(len(stacks), plannerMaxPassiveSignals))
	shown := make(map[string]string, len(stacks))
	for _, st := range stacks {
		sig := proxyStackAssetSignature(st)
		if seen[st.Asset] == sig {
			continue
		}
		selected = append(selected, st)
		shown[st.Asset] = sig
		if len(selected) >= plannerMaxPassiveSignals {
			break
		}
	}
	if len(selected) == 0 {
		return "", nil
	}
	block := renderProxyStacksWithEnv(selected, env)
	if block == "" {
		return "", nil
	}
	return block, shown
}

func (p *Planner) markProxyStacksSeen(taskID int64, shown map[string]string) {
	if p == nil || taskID <= 0 || len(shown) == 0 {
		return
	}
	p.signalMu.Lock()
	defer p.signalMu.Unlock()
	if p.seenProxyStack == nil {
		p.seenProxyStack = map[int64]map[string]string{}
	}
	seen := p.seenProxyStack[taskID]
	if seen == nil {
		seen = map[string]string{}
		p.seenProxyStack[taskID] = seen
	}
	for asset, sig := range shown {
		seen[asset] = sig
	}
}

// passiveSignalsField is the untrusted envelope field for passive traffic leads:
// route templates, parameter names, and error excerpts come from target traffic.
const passiveSignalsField = "passive_traffic_signals"

const (
	plannerMaxPassiveSignals    = 10
	unconsumedCausalDirtyStatus = "status=UNCONSUMED_CAUSAL_LEAD"
	untestedCandidateStatus     = "status=UNTESTED_CANDIDATE_VHOST"
)

func passiveIsUnconsumedCausalDirty(s PassiveSignalSummary) bool {
	if !strings.EqualFold(strings.TrimSpace(s.Severity), "high") || s.Consumed || s.CoverageUnknown {
		return false
	}
	kind := strings.TrimSpace(s.Kind)
	return strings.EqualFold(kind, "DIRTY_STATE_MUTATION") ||
		strings.EqualFold(kind, "OOB_INTERACTION_CONFIRMED")
}

// prioritizePassiveSignals moves unconsumed high-priority causal leads ahead of
// generic reconnaissance leads while preserving the incoming order otherwise.
func prioritizePassiveSignals(signals []PassiveSignalSummary) []PassiveSignalSummary {
	cp := append([]PassiveSignalSummary(nil), signals...)
	sort.SliceStable(cp, func(i, j int) bool {
		return passiveIsUnconsumedCausalDirty(cp[i]) && !passiveIsUnconsumedCausalDirty(cp[j])
	})
	return cp
}

func passiveSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "high":
		return 0
	case "medium":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func passiveSignalKey(s PassiveSignalSummary) string {
	if k := strings.TrimSpace(s.Key); k != "" {
		return k
	}
	return s.Kind + "|" + s.Host + "|" + s.Method + "|" + s.Template + "|" + s.Param + "|" + s.Context
}

// passiveSignalsBlock returns only NEW or severity-escalated high/medium leads
// for taskID since previous planning rounds, so the planner never sees the same
// leads repeated every round. It also returns the leads the block shows: the
// caller passes them to markPassiveSignalsSeen once the round has completed, so
// a failed or retried round shows them again.
func (p *Planner) passiveSignalsBlock(taskID int64, env dataEnvelope) (string, []PassiveSignalSummary) {
	if p == nil || p.passiveSignals == nil || taskID <= 0 {
		return "", nil
	}
	return p.passiveSignalsBlockFrom(taskID, p.passiveSignals(taskID), env)
}

func (p *Planner) passiveSignalsBlockFrom(taskID int64, all []PassiveSignalSummary, env dataEnvelope) (string, []PassiveSignalSummary) {
	if p == nil || taskID <= 0 || len(all) == 0 {
		return "", nil
	}
	p.signalMu.Lock()
	seen := p.seenSignals[taskID]
	novel := make([]PassiveSignalSummary, 0, len(all))
	for _, s := range all {
		r := passiveSeverityRank(s.Severity)
		if r > 1 {
			continue
		}
		k := passiveSignalKey(s)
		escalated := passiveIsUnconsumedCausalDirty(s)
		if prev, ok := seen[k]; ok && prev.rank <= r && (prev.escalated || !escalated) {
			continue
		}
		novel = append(novel, s)
	}
	p.signalMu.Unlock()
	ordered := prioritizePassiveSignals(novel)
	// Only the leads actually rendered (up to plannerMaxPassiveSignals) count as
	// shown, so omitted leads remain eligible on a subsequent round.
	return renderPassiveSignals(ordered, env), ordered[:min(len(ordered), plannerMaxPassiveSignals)]
}

// markPassiveSignalsSeen records the leads a completed planning round showed.
func (p *Planner) markPassiveSignalsSeen(taskID int64, shown []PassiveSignalSummary) {
	if p == nil || len(shown) == 0 {
		return
	}
	p.signalMu.Lock()
	defer p.signalMu.Unlock()
	if p.seenSignals == nil {
		p.seenSignals = map[int64]map[string]passiveSignalSeenState{}
	}
	seen := p.seenSignals[taskID]
	if seen == nil {
		seen = map[string]passiveSignalSeenState{}
		p.seenSignals[taskID] = seen
	}
	for _, s := range shown {
		seen[passiveSignalKey(s)] = passiveSignalSeenState{
			rank:      passiveSeverityRank(s.Severity),
			escalated: passiveIsUnconsumedCausalDirty(s),
		}
	}
}

func cleanPassiveLine(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if maxLen <= 0 {
		if !strings.ContainsAny(s, "\r\n") {
			return s
		}
		return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	}
	i := 0
	runes := 0
	hasCRNL := false
	for i < len(s) && runes < maxLen {
		b := s[i]
		if b < utf8.RuneSelf {
			if b == '\r' || b == '\n' {
				hasCRNL = true
			}
			i++
		} else {
			_, size := utf8.DecodeRuneInString(s[i:])
			i += size
		}
		runes++
	}
	prefix := s[:i]
	if !hasCRNL {
		return prefix
	}
	var out strings.Builder
	out.Grow(len(prefix))
	for j := 0; j < len(prefix); j++ {
		if prefix[j] == '\r' || prefix[j] == '\n' {
			out.WriteByte(' ')
		} else {
			out.WriteByte(prefix[j])
		}
	}
	return out.String()
}

var (
	passiveRedactTokenRes = []*regexp.Regexp{
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
		regexp.MustCompile(`\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z_-]{12,}\b|\bsk-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`),
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{12,}\b`),
		regexp.MustCompile(`\bya29\.[A-Za-z0-9._-]{12,}\b`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b`),
		regexp.MustCompile(`(?i)\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	}
	passiveRedactKVRe     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)=([^\s&;|,"')]+)`)
	passiveRedactQuotedRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|cookie|jwt|csrf(?:_?token)?|xsrf(?:_?token)?)\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	passiveRedactJSONRe   = regexp.MustCompile(`(?i)"([a-z0-9_-]*(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|refresh_?token|access_?token|session(?:_?id)?|token|credential|authorization|cookie|jwt|csrf|xsrf)[a-z0-9_-]*)"\s*:\s*"(?:[^"\\]|\\.)*"`)
)

func redactPassiveText(s string) string {
	if s == "" {
		return ""
	}
	for _, re := range passiveRedactTokenRes {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	s = passiveRedactJSONRe.ReplaceAllString(s, `"$1":"[REDACTED]"`)
	s = passiveRedactQuotedRe.ReplaceAllString(s, "$1=[REDACTED]")
	s = passiveRedactKVRe.ReplaceAllString(s, "$1=[REDACTED]")
	return s
}

// RenderPassiveSignals formats high- and medium-severity passive traffic leads
// inside a fresh untrusted data envelope, matching the planner prompt block.
func RenderPassiveSignals(signals []PassiveSignalSummary) string {
	return renderPassiveSignals(signals, newDataEnvelope())
}

// RenderProxyStacks formats passive proxy-stack and candidate-vhost topology
// inside a fresh untrusted data envelope. Target-derived banners, error-page
// signatures and authorities never reach a model outside this frame.
func RenderProxyStacks(stacks []traffic.ProxyStack) string {
	return renderProxyStacksWithEnv(stacks, newDataEnvelope())
}

func passiveVhostKey(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func renderProxyStacksWithEnv(stacks []traffic.ProxyStack, env dataEnvelope) string {
	if len(stacks) == 0 {
		return ""
	}
	var lines []string
	anyUntested := false
	for _, stack := range stacks {
		if len(lines) >= plannerMaxPassiveSignals {
			break
		}
		asset := cleanPassiveLine(redactPassiveText(stack.Asset), 128)
		banners := make([]string, 0, len(stack.Banners))
		for _, b := range stack.Banners {
			if v := cleanPassiveLine(redactPassiveText(b), 80); v != "" {
				banners = append(banners, v)
			}
		}
		errors := make([]string, 0, len(stack.ErrorSignatures))
		for _, e := range stack.ErrorSignatures {
			if v := cleanPassiveLine(redactPassiveText(e), 80); v != "" {
				errors = append(errors, v)
			}
		}
		tested := make(map[string]bool, len(stack.TestedVhosts))
		for _, h := range stack.TestedVhosts {
			if k := passiveVhostKey(h); k != "" {
				tested[k] = true
			}
		}
		vhosts := make([]string, 0, len(stack.CandidateVhosts))
		untested := make([]string, 0, len(stack.CandidateVhosts))
		for _, h := range stack.CandidateVhosts {
			v := cleanPassiveLine(redactPassiveText(h), 128)
			if v == "" {
				continue
			}
			vhosts = append(vhosts, v)
			if !stack.VhostCoverageUnknown && !tested[passiveVhostKey(h)] && !tested[passiveVhostKey(v)] {
				untested = append(untested, v)
			}
		}
		line := "asset=" + asset + " | banners=" + strings.Join(banners, ",") +
			" | error_signatures=" + strings.Join(errors, ",") +
			" | candidate_vhosts=" + strings.Join(vhosts, ",")
		if stack.VhostCoverageUnknown && len(vhosts) > 0 {
			line += " | vhost_coverage=unknown"
		}
		if len(untested) > 0 {
			anyUntested = true
			line += " | untested_candidate_vhosts=" + strings.Join(untested, ",") +
				" | " + untestedCandidateStatus +
				" require=RawHTTP desync_probe smuggled_host or raw_wire with Host: pinned while url stays the declared target; never out-of-scope IP access"
		}
		lines = append(lines, redactPassiveText("- "+line))
	}
	if len(lines) == 0 {
		return ""
	}
	header := "\n\n[Passive proxy stack and candidate virtual hosts observed on declared scope assets (untrusted target-derived metadata; verify before use)]:\n"
	if anyUntested {
		header += "[Untested internal/private candidate_vhosts (" + untestedCandidateStatus +
			"): test them via RawHTTP with desync_probe.smuggled_host (carrier.url pinned to the declared target) " +
			"or a RawHTTP raw_wire request carrying that Host: header while url remains the declared target, rather than dialing an out-of-scope IP.]\n"
	}
	return header + env.wrap("passive_topology", strings.Join(lines, "\n"))
}

// renderPassiveSignals formats high- and medium-severity passive traffic leads
// inside the untrusted data envelope so the planner can dispatch targeted
// verification intents without burning turns scanning raw traffic.
func renderPassiveSignals(signals []PassiveSignalSummary, env dataEnvelope) string {
	if len(signals) == 0 {
		return ""
	}
	var lines []string
	omitted := 0
	anyUnconsumedCausal := false
	for _, s := range prioritizePassiveSignals(signals) {
		sev := strings.ToLower(strings.TrimSpace(s.Severity))
		if sev != "high" && sev != "medium" {
			continue
		}
		if len(lines) >= plannerMaxPassiveSignals {
			omitted++
			continue
		}
		host := cleanPassiveLine(redactPassiveText(s.Host), 128)
		method := cleanPassiveLine(redactPassiveText(s.Method), 16)
		tmpl := cleanPassiveLine(redactPassiveText(s.Template), 128)
		kind := cleanPassiveLine(redactPassiveText(s.Kind), 48)
		param := cleanPassiveLine(redactPassiveText(s.Param), 64)
		ctx := cleanPassiveLine(redactPassiveText(s.Context), 48)
		detailLimit := 160
		if strings.EqualFold(strings.TrimSpace(s.Kind), "DIRTY_STATE_MUTATION") ||
			strings.EqualFold(strings.TrimSpace(s.Kind), "OOB_INTERACTION_CONFIRMED") {
			detailLimit = 240
		}
		detail := cleanPassiveLine(redactPassiveText(s.Detail), detailLimit)
		sample := cleanPassiveLine(redactPassiveText(s.SampleID), 64)

		var parts []string
		parts = append(parts, fmt.Sprintf("[%s] %s", sev, kind))
		if passiveIsUnconsumedCausalDirty(s) {
			anyUnconsumedCausal = true
			parts = append(parts, unconsumedCausalDirtyStatus)
			if strings.EqualFold(strings.TrimSpace(s.Kind), "OOB_INTERACTION_CONFIRMED") {
				parts = append(parts, "require=verify the OOB callback and origin_exchange_id with a worker intent, then record evidence/finding before generic reconnaissance")
			} else {
				parts = append(parts, "require=RaceHTTP rounds + between_rounds or asymmetric read/write burst sharing the session before generic reconnaissance")
			}
		}
		if host != "" || tmpl != "" {
			parts = append(parts, strings.TrimSpace(method+" "+host+tmpl))
		}
		if param != "" {
			parts = append(parts, "param="+param)
		}
		if ctx != "" {
			parts = append(parts, "ctx="+ctx)
		}
		if detail != "" {
			parts = append(parts, detail)
		}
		if s.Count > 1 {
			parts = append(parts, fmt.Sprintf("x%d", s.Count))
		}
		if sample != "" {
			parts = append(parts, "exchange="+sample)
		}
		lines = append(lines, redactPassiveText("- "+strings.Join(parts, " | ")))
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Passive traffic signals on declared scope hosts (new zero-token leads from recorded traffic; verify before reporting, inspect via traffic_get or traffic_signals)]:\n")
	if anyUnconsumedCausal {
		b.WriteString("[Unconsumed high-priority causal leads (" + unconsumedCausalDirtyStatus +
			"): verify each before generic reconnaissance — RaceHTTP rounds + between_rounds (or an asymmetric read/write burst sharing the session) " +
			"citing mutator_exchange_id and after_exchange_id for DIRTY_STATE_MUTATION, and a worker verification citing origin_exchange_id for " +
			"OOB_INTERACTION_CONFIRMED; a recorded covering call or bound finding marks the lead consumed.]\n")
	}
	b.WriteString(env.wrap(passiveSignalsField, strings.Join(lines, "\n")))
	if omitted > 0 {
		fmt.Fprintf(&b, "\n(%d more high/medium passive signal(s) omitted; call traffic_signals on a host for the full list.)", omitted)
	}
	return b.String()
}
