package db

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func boundExchange(id, role, method, url string, status int) FindingTrafficBinding {
	return FindingTrafficBinding{SnapshotID: id, Role: role, Snapshot: TrafficEvidenceSnapshot{ID: id, SourceTrafficID: "t-" + id, Method: method, URL: url, Status: status, ReqHash: "h", ReqHead: "head"}}
}

func TestBetterProofComesFromBoundExchanges(t *testing.T) {
	t.Parallel()
	hosts := map[string]bool{"t.local": true, ".corp.test": true}
	oldProof := boundExchange("p0", "proof", "GET", "https://t.local/a?id=1'", 200)
	oldBase := boundExchange("b0", "baseline", "GET", "https://t.local/a?id=1", 200)
	oldSupport := boundExchange("s0", "supporting", "GET", "https://t.local/a", 200)
	proof := boundExchange("p1", "proof", "GET", "https://t.local/a?id=2'", 200)
	verification := boundExchange("v1", "verification", "GET", "https://T.local.:8443/a?id=2'", 500)
	base := boundExchange("b1", "baseline", "GET", "https://t.local/a?id=2", 200)
	unansweredBase := boundExchange("b0u", "baseline", "GET", "https://t.local/a?id=1", 0)
	validCORSProof := boundExchange("cp1", "proof", "GET", "https://t.local/api", 200)
	validCORSProof.Snapshot.ReqHead = "GET /api HTTP/1.1\r\nHost: t.local\r\nOrigin: https://evil.test\r\n"
	validCORSProof.Snapshot.RespHead = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.test\r\nAccess-Control-Allow-Credentials: true\r\n"
	invalidCORSProofOnSub := boundExchange("cp0s", "proof", "GET", "https://api.corp.test/api", 200)
	repeated := proof
	repeated.SnapshotID, repeated.Role = "r1", "baseline"
	// An open stream bound twice: its messages are its body, and it has grown.
	grown := repeated
	grown.SnapshotID, grown.Snapshot.ID, grown.Snapshot.ReqHash = "r2", "r2", "h2"
	both := []string{BetterProofTraffic, BetterControlTraffic}
	for name, tc := range map[string]struct {
		before, added []FindingTrafficBinding
		cors          bool
		want          []string
		wantAdded     int
	}{
		"first proof":                            {nil, []FindingTrafficBinding{proof}, false, both[:1], 1},
		"first verification":                     {[]FindingTrafficBinding{oldSupport}, []FindingTrafficBinding{verification}, false, both[:1], 1},
		"proof and control":                      {nil, []FindingTrafficBinding{base, proof}, false, both, 2},
		"proof beside an earlier control":        {[]FindingTrafficBinding{oldBase}, []FindingTrafficBinding{proof}, false, both[:1], 1},
		"missing control":                        {[]FindingTrafficBinding{oldProof}, []FindingTrafficBinding{base}, false, both[1:], 1},
		"one more proof":                         {[]FindingTrafficBinding{oldProof, oldBase}, []FindingTrafficBinding{proof}, false, nil, 0},
		"one more control":                       {[]FindingTrafficBinding{oldProof, oldBase}, []FindingTrafficBinding{base}, false, nil, 0},
		"one more proof, no control":             {[]FindingTrafficBinding{oldProof}, []FindingTrafficBinding{proof}, false, nil, 0},
		"only supporting":                        {nil, []FindingTrafficBinding{oldSupport}, false, nil, 0},
		"supporting page is no control":          {nil, []FindingTrafficBinding{proof, oldSupport}, false, both[:1], 1},
		"control beside an unanswered proof":     {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://t.local/a?id=2'", 0), base}, false, nil, 0},
		"control beside a bad CORS proof":        {nil, []FindingTrafficBinding{proof, base}, true, nil, 0},
		"control without a proof":                {nil, []FindingTrafficBinding{base}, false, nil, 0},
		"nothing new":                            {[]FindingTrafficBinding{oldProof}, nil, false, nil, 0},
		"proof of another host":                  {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://u.local/", 200)}, false, nil, 0},
		"lookalike of a known host":              {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://xt.local/", 200)}, false, nil, 0},
		"subdomain of a root domain":             {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://api.corp.test/", 200)}, false, both[:1], 1},
		"lookalike of a root domain":             {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://xcorp.test/", 200)}, false, nil, 0},
		"proof without a response":               {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "https://t.local/", 0)}, false, nil, 0},
		"callback acknowledgement":               {nil, []FindingTrafficBinding{boundExchange("x", "proof", "POST", "https://t.local/callback", 202)}, false, nil, 0},
		"no usable URL":                          {nil, []FindingTrafficBinding{boundExchange("x", "proof", "GET", "://", 200)}, false, nil, 0},
		"control repeats the proof":              {nil, []FindingTrafficBinding{proof, repeated}, false, both[:1], 1},
		"control is the proof stream, grown":     {nil, []FindingTrafficBinding{proof, grown}, false, both[:1], 1},
		"control of a host with no proof":        {nil, []FindingTrafficBinding{proof, boundExchange("x", "baseline", "GET", "https://api.corp.test/", 200)}, false, both[:1], 1},
		"control without a response":             {[]FindingTrafficBinding{oldProof}, []FindingTrafficBinding{boundExchange("x", "baseline", "GET", "https://t.local/a", 0)}, false, nil, 0},
		"CORS proof without CORS headers":        {nil, []FindingTrafficBinding{proof}, true, nil, 0},
		"already bound proof is not added":       {[]FindingTrafficBinding{proof}, []FindingTrafficBinding{proof}, false, nil, 0},
		"bad CORS proof then valid CORS proof":   {[]FindingTrafficBinding{proof}, []FindingTrafficBinding{validCORSProof}, true, both[:1], 1},
		"unanswered baseline then valid control": {[]FindingTrafficBinding{oldProof, unansweredBase}, []FindingTrafficBinding{base}, false, both[1:], 1},
		"bad CORS proof on host rejects control": {[]FindingTrafficBinding{validCORSProof, invalidCORSProofOnSub}, []FindingTrafficBinding{boundExchange("bs", "baseline", "GET", "https://api.corp.test/api", 200)}, true, nil, 0},
	} {
		after := append(slices.Clone(tc.before), tc.added...)
		better, added := betterProof(&FindingTraffic{Bindings: tc.before}, &FindingTraffic{Bindings: after}, tc.cors, hosts)
		if !slices.Equal(better, tc.want) || len(added) != tc.wantAdded {
			t.Errorf("%s: better=%v added=%d, want %v and %d", name, better, len(added), tc.want, tc.wantAdded)
		}
	}
	if better, _ := betterProof(&FindingTraffic{}, &FindingTraffic{Bindings: []FindingTrafficBinding{proof}}, false, nil); better != nil {
		t.Errorf("a finding that names no host was improved: %v", better)
	}
}

// A control that differs from the proof in one part of the request is a control.
func TestRepeatsProofComparesTheWholeRequest(t *testing.T) {
	t.Parallel()
	hosts := map[string]bool{"t.local": true}
	proof := boundExchange("p", "proof", "GET", "https://t.local/a", 200)
	for name, change := range map[string]func(*TrafficEvidenceSnapshot){
		"method": func(s *TrafficEvidenceSnapshot) { s.Method = "POST" },
		"url":    func(s *TrafficEvidenceSnapshot) { s.URL += "?b=1" },
		"body":   func(s *TrafficEvidenceSnapshot) { s.ReqHash = "other" },
		"head":   func(s *TrafficEvidenceSnapshot) { s.ReqHead = "other" },
	} {
		control := proof
		control.Role, control.Snapshot.SourceTrafficID = "baseline", "t-c"
		change(&control.Snapshot)
		if repeatsProof(control, []FindingTrafficBinding{proof, control}, false, hosts) {
			t.Errorf("%s: a different request was called a repetition", name)
		}
	}
	// Two unrelated bindings with empty SourceTrafficID must not match as duplicates (#2318).
	emptyProof := boundExchange("ep", "proof", "GET", "https://t.local/a?id=1'", 200)
	emptyProof.Snapshot.SourceTrafficID = ""
	emptyControl := boundExchange("ec", "baseline", "GET", "https://t.local/a?id=1", 200)
	emptyControl.Snapshot.SourceTrafficID = ""
	if repeatsProof(emptyControl, []FindingTrafficBinding{emptyProof, emptyControl}, false, hosts) {
		t.Fatal("distinct bindings with empty SourceTrafficID were treated as repeating the same proof")
	}
	better, added := betterProof(&FindingTraffic{}, &FindingTraffic{Bindings: []FindingTrafficBinding{emptyProof, emptyControl}}, false, hosts)
	if !slices.Equal(better, []string{BetterProofTraffic, BetterControlTraffic}) || len(added) != 2 {
		t.Fatalf("empty SourceTrafficID better=%v added=%d, want both and 2", better, len(added))
	}
}

func TestMergeBetterEvidenceKeepsTheEarlierText(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC)
	added := []FindingTrafficBinding{boundExchange("p", "proof", "GET", "https://t.local/a", 200)}
	head := "### Better proof from a later report (2026-12-24)\n- proof: GET https://t.local/a, HTTP 200 (traffic t-p)"
	if got := mergeBetterEvidence(" old proof\n", "new\x00 proof", added, now); got != "old proof\n\n"+head+"\n\nnew proof" {
		t.Errorf("merged: %q", got)
	}
	if got := mergeBetterEvidence("", "", added, now); got != head {
		t.Errorf("without texts: %q", got)
	}
	if got := mergeBetterEvidence("old proof", "old proof", added, now); strings.Count(got, "old proof") != 1 {
		t.Errorf("the same text twice: %q", got)
	}
	if got := mergeBetterEvidence("", strings.Repeat("x", 9000), added, now); strings.Count(got, "x") != betterProofEvidenceRunes {
		t.Errorf("the added text is not bounded: %d", strings.Count(got, "x"))
	}
}
