package cspgadget

// Ranking. A host is worth a manual test for the Mermaid + click-to-script +
// CSP-JSONP chain when three things line up:
//
//	sink   — Mermaid renders on it (user diagrams become SVG markup)
//	click  — jquery-ujs turns a clicked element's data-* attributes into a
//	         <script src> that jQuery inserts
//	script — that script can run under the CSP: the CSP allows a host that
//	         serves a verified JSONP callback, or it does not limit script
//	         hosts at all, or 'strict-dynamic' trusts jQuery-inserted scripts
//
// All three = top. Scores order hosts inside a tier. Nothing here is a
// vulnerability: every tier is a lead for a manual test.

import (
	"fmt"
	"sort"
	"strings"
)

// Tier names, best first.
const (
	TierTop    = "top"
	TierHigh   = "high"
	TierMedium = "medium"
	TierLow    = "low"
)

var tierRank = map[string]int{TierTop: 0, TierHigh: 1, TierMedium: 2, TierLow: 3}

// Weights of each signal in a host's score.
const (
	wMermaid          = 30
	wMermaidMention   = 10
	wJQueryUJS        = 25
	wRailsUJS         = 10
	wDataRemote       = 5
	wFramework        = 12
	wVerifiedGadget   = 35
	wReflectedGadget  = 12 // reflects, but not with a JavaScript content type
	wAllowedGadget    = 6  // allowed host, endpoint did not reflect
	wOpenScript       = 30 // CSP absent or allows any host
	wStrictDynamicUJS = 30
	wUnsafeInline     = 10
	wWildcard         = 6
)

// GadgetMatch is a gadget the host's CSP allows, with its probe result.
type GadgetMatch struct {
	Label     string      `json:"label"`
	AllowedBy string      `json:"allowed_by"`
	Check     GadgetCheck `json:"check"`
}

// FrameworkMatch is a script-gadget framework whose bypass applies here.
type FrameworkMatch struct {
	Name     string   `json:"name"`
	Applies  []string `json:"applies"` // CSP modes of this host it bypasses
	Tested   string   `json:"tested_version"`
	Evidence []string `json:"evidence"`
}

// Signals are the inputs to scoring for one host.
type Signals struct {
	Mermaid        []string
	MermaidMention []string
	JQueryUJS      []string
	RailsUJS       []string
	DataRemote     []string
	JQuery         bool
	Frameworks     []FrameworkMatch
	Gadgets        []GadgetMatch
	CSPFlags       []string
	CSPRestricts   bool
	StrictDynamic  bool
}

// Score is the ranking of one host.
type Score struct {
	Tier    string   `json:"tier"`
	Score   int      `json:"score"`
	Signals []string `json:"signals"`
	// ScriptPath says how a click-inserted script would run under the CSP.
	ScriptPath string `json:"script_path,omitempty"`
}

func hasFlagPrefix(flags []string, prefix string) (string, bool) {
	for _, f := range flags {
		if strings.HasPrefix(f, prefix) {
			return f, true
		}
	}
	return "", false
}

// Rank scores one host. keep is false when nothing ties the host to the chain
// (a missing or weak CSP alone is not a lead).
func Rank(s Signals) (sc Score, keep bool) {
	add := func(w int, sig string) {
		sc.Score += w
		sc.Signals = append(sc.Signals, sig)
	}
	chain := false

	mermaid := len(s.Mermaid) > 0
	if mermaid {
		add(wMermaid, "mermaid")
		chain = true
	} else if len(s.MermaidMention) > 0 {
		add(wMermaidMention, "mermaid-mention")
		chain = true
	}
	click := len(s.JQueryUJS) > 0
	if click {
		add(wJQueryUJS, "jquery-ujs")
		chain = true
	}
	partialClick := false
	if len(s.RailsUJS) > 0 {
		add(wRailsUJS, "rails-ujs")
		partialClick, chain = true, true
	}
	if len(s.DataRemote) > 0 && (click || partialClick) {
		add(wDataRemote, "data-remote-in-use")
	}
	if len(s.Frameworks) > 0 {
		names := make([]string, 0, len(s.Frameworks))
		for _, f := range s.Frameworks {
			names = append(names, f.Name)
		}
		add(wFramework, "framework-gadget:"+strings.Join(names, ","))
		partialClick, chain = true, true
	}

	// How would an inserted script run?
	scriptPath := ""
	best := 0
	for _, g := range s.Gadgets {
		chain = true
		switch {
		case g.Check.Verified && best < wVerifiedGadget:
			best, scriptPath = wVerifiedGadget, "verified JSONP "+g.Check.URL+" allowed by "+g.AllowedBy
		case g.Check.Reflected && !g.Check.Verified && best < wReflectedGadget:
			best = wReflectedGadget
		case !g.Check.Reflected && best < wAllowedGadget:
			best = wAllowedGadget
		}
	}
	for _, g := range s.Gadgets {
		switch {
		case g.Check.Verified:
			sc.Signals = append(sc.Signals, "jsonp-verified:"+g.Label)
		case g.Check.Reflected:
			sc.Signals = append(sc.Signals, "jsonp-reflected-non-js:"+g.Label)
		default:
			sc.Signals = append(sc.Signals, "jsonp-allowed-not-reflecting:"+g.Label)
		}
	}
	sc.Score += best

	if !s.CSPRestricts {
		add(wOpenScript, firstOr(s.CSPFlags, "csp:none"))
		if scriptPath == "" {
			scriptPath = "no enforced script CSP"
		}
	} else if f, ok := hasFlagPrefix(s.CSPFlags, "csp:any-host"); ok {
		add(wOpenScript, f)
		if scriptPath == "" {
			scriptPath = "CSP allows scripts from any host (" + strings.TrimPrefix(f, "csp:any-host:") + ")"
		}
	}
	if s.StrictDynamic && click {
		add(wStrictDynamicUJS, "csp:strict-dynamic+jquery-ujs")
		if scriptPath == "" {
			scriptPath = "'strict-dynamic' trusts scripts jQuery inserts, from any host"
		}
	}
	if _, ok := hasFlagPrefix(s.CSPFlags, "csp:unsafe-inline"); ok && s.CSPRestricts {
		add(wUnsafeInline, "csp:unsafe-inline")
	}
	for _, f := range s.CSPFlags {
		if strings.HasPrefix(f, "csp:wildcard-") {
			add(wWildcard, f)
			chain = true
		}
	}
	sc.ScriptPath = scriptPath

	if !chain {
		return sc, false
	}
	script := scriptPath != ""
	anyMermaid := mermaid || len(s.MermaidMention) > 0
	switch {
	case mermaid && click && script:
		sc.Tier = TierTop
	case anyMermaid && (click || partialClick) && script,
		mermaid && (click || partialClick),
		mermaid && script,
		click && script:
		sc.Tier = TierHigh
	case anyMermaid, click, partialClick && script, best == wVerifiedGadget:
		sc.Tier = TierMedium
	default:
		sc.Tier = TierLow
	}
	return sc, true
}

func firstOr(list []string, def string) string {
	if len(list) > 0 {
		return list[0]
	}
	return def
}

// SortResults orders hosts best tier first, then by score, then by host.
func SortResults(rs []HostResult) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if tierRank[a.Tier] != tierRank[b.Tier] {
			return tierRank[a.Tier] < tierRank[b.Tier]
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Host < b.Host
	})
}

// HuntHint tells hunt mode what to test by hand on a host, or "" when the
// host is not worth it yet.
func HuntHint(r HostResult) string {
	if r.Tier != TierTop && r.Tier != TierHigh {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Candidate only, not a finding. Test by hand on %s with your OWN test accounts: ", r.Host)
	fmt.Fprintf(&b, "1) scope_check %s. ", r.Host)
	fmt.Fprintf(&b, "2) test_accounts action=list target=%s; sign in as the attacker account (register one only if none exists, then test_accounts action=add with role attacker, and a second one with role victim). ", r.Host)
	if len(r.Mermaid) > 0 {
		b.WriteString("3) Find where a user stores Mermaid text that another user views (comments, issues, wiki or docs pages, markdown previews). ")
	} else {
		b.WriteString("3) Mermaid was not seen on unauthenticated pages: signed in, look for diagram rendering (```mermaid blocks in markdown, comments, docs) before anything else; without a stored Mermaid sink there is no chain. ")
	}
	b.WriteString("4) Store a benign diagram whose node label uses the A@{ label: \"...\" } form with an encoded < (for example \\x3c or \\U0000003c) and check in the rendered SVG whether the markup survives and which elements and data-* attributes the sanitizer keeps (the public report kept <button> and every data-*). ")
	if r.ScriptPath != "" {
		fmt.Fprintf(&b, "5) Script path to try: %s. ", r.ScriptPath)
	} else {
		b.WriteString("5) No script path was verified: check the CSP by hand before building a chain. ")
	}
	b.WriteString("Show it only to your own victim account, never other users; record coverage (class xss) whatever the result.")
	return b.String()
}
