package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// What stands in for the fingerprint of a finding that sameFinding found.
const (
	sameName = "same class and name"
	sameFlaw = "same flaw on the same host"
	variant  = "variant of a finding" // variantOf
)

// knownFinding is ARTEX's own duplicate check, after it sameFinding, and in the mode Bug hunt variantOf.
func (t *ToolSet) knownFinding(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	if m, ok := t.fingerprintDuplicate(in); ok {
		return m, true
	}
	if m, ok := t.sameFinding(in); ok {
		return m, true
	}
	return t.variantOf(in)
}

// sameFinding is the open finding of this hunt that a report repeats word for word: the same
// class and the same name, which says where the bug is. prove_goal sends the planner back to
// report_finding when a finding has no asset or no traffic yet. ARTEX's check compares the
// assets and one single path, so the report that brings the missing asset did not match, and
// the bug was recorded again.
//
// Without one it is the oldest open finding with the same flaw on another route of the same host
// (sameFlawAs). A part that all routes share, such as a decryption helper or a firewall, was
// recorded once for every route behind it.
func (t *ToolSet) sameFinding(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	none := findingFingerprintMatch{}
	in.Name = db.ResolveFindingName(in.Name, in.Summary, in.VulnClass)
	class, name := normalizeFingerprintToken(in.VulnClass), normalizeFingerprintToken(in.Name)
	placed := namesPlace(in.Name)
	if t.ts == nil || class == "" {
		return none, false
	}
	nodes, err := t.ts.ListByKind(db.KindFinding, 500)
	if err == nil {
		err = t.ts.PopulateFindingTrafficIDs(nodes)
	}
	var ids []int64
	for _, n := range nodes {
		ids = append(ids, n.FindingID)
	}
	meta := map[int64]db.FindingDedupMeta{}
	if err == nil {
		meta, err = t.ts.FindingDedupMetadata(ids)
	}
	if err != nil {
		slog.Warn("[dedup] findings of the same name not compared", "err", err)
		return none, false
	}
	flaw := findingFingerprintMatch{}
	for _, n := range nodes { // the newest first
		var was struct {
			VulnClass string `json:"vulnclass"`
			Name      string `json:"name"`
			Severity  string `json:"severity"`
			Summary   string `json:"summary"`
			Status    string `json:"status"`
			Evidence  struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		m, known := meta[n.FindingID]
		if !known || json.Unmarshal(n.Payload, &was) != nil || isDismissedFindingStatus(m.Status) || isDismissedFindingStatus(was.Status) {
			continue
		}
		if normalizeFingerprintToken(was.VulnClass) != class {
			continue
		}
		if m.Status != db.FindingFixed && m.Status != db.FindingResolved && sameFlawAs(in, db.RecordFindingInput{
			VulnClass: was.VulnClass, Name: was.Name, Severity: was.Severity, Summary: was.Summary, Evidence: was.Evidence.PoC, AssetIDs: m.AssetIDs,
		}) {
			flaw = findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: sameFlaw}
		}
		if !placed || normalizeFingerprintToken(was.Name) != name || apart(in.AssetIDs, m.AssetIDs) || otherHost(namedHosts(in.Summary+"\n"+in.Evidence), namedHosts(was.Summary+"\n"+was.Evidence.PoC)) {
			continue
		}
		slog.Info("[dedup] the report repeats a finding of the same class and name", "finding_id", n.FindingID, "node_id", n.ID)
		return findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: sameName}, true
	}
	if flaw.FindingID > 0 {
		slog.Info("[dedup] the report has the flaw of a finding on another route", "finding_id", flaw.FindingID, "node_id", flaw.NodeID)
	}
	return flaw, flaw.FindingID > 0
}

// namesPlace tells whether a name says where the bug is. "Reflected XSS" can be two bugs.
func namesPlace(name string) bool {
	return fpURLRe.MatchString(name) || fpMethodPathRe.MatchString(name) || fpBarePathRe.MatchString(name)
}

// apart tells whether both sides name assets and none of them is the same.
func apart(a, b []int64) bool {
	return len(a) > 0 && len(b) > 0 && !slices.ContainsFunc(a, func(id int64) bool { return slices.Contains(b, id) })
}

// otherHost tells whether two texts are about two hosts. The first one named counts: a second
// one can be a login page or the hunter's own server, which two bugs have in common.
func otherHost(a, b []string) bool {
	return len(a) > 0 && len(b) > 0 && (!slices.Contains(b, a[0]) || !slices.Contains(a, b[0]))
}

func namedHosts(text string) (hosts []string) {
	for _, raw := range fpURLRe.FindAllString(text, -1) {
		if u, err := url.Parse(raw); err == nil && canonicalURLHost(u) != "" {
			hosts = append(hosts, canonicalURLHost(u))
		}
	}
	return hosts
}

// sameFlawAs tells whether a report is about the flaw of a finding, on a route of the same host.
// Both name the flaw with the same words, one more or less, before they say where it is. A worse
// impact is a finding of its own, and so is a bug that each route has for itself (routeBug).
func sameFlawAs(in, was db.RecordFindingInput) bool {
	a, hostsA := flawOf(in.Name)
	b, hostsB := flawOf(was.Name)
	short, long := a, b
	if len(short) > len(long) {
		short, long = long, short
	}
	if len(short) < minFlawWords || len(long)-len(short) > 1 || slices.ContainsFunc(short, func(w string) bool { return !slices.Contains(long, w) }) ||
		severityOrder(in.Severity) > severityOrder(was.Severity) || routeBug(in.VulnClass, strings.Join(a, " ")) || routeBug(was.VulnClass, strings.Join(b, " ")) {
		return false
	}
	// The host has to be known on both sides: from the names, or else from the first address.
	if len(hostsA) == 0 || len(hostsB) == 0 {
		hostsA, hostsB = namedHosts(in.Summary+"\n"+in.Evidence), namedHosts(was.Summary+"\n"+was.Evidence)
		if len(hostsA) == 0 || len(hostsB) == 0 {
			return len(in.AssetIDs) > 0 && len(was.AssetIDs) > 0 && !apart(in.AssetIDs, was.AssetIDs)
		}
		return hostsA[0] == hostsB[0]
	}
	return slices.Equal(hostsA, hostsB)
}

// minFlawWords is how many words have to say what the flaw is. "Reflected XSS" can be two bugs.
const minFlawWords = 4

// flawFillers are words that say nothing about the flaw.
var flawFillers = strings.Fields("a an the and or of on in at to for via with from by as is are also again another additional further same " +
	"confirmed repeat repeats repeated extend extends extended route routes endpoint endpoints")

// flawOf reads the name of a finding: the words for the flaw, which stand before the first host,
// route or bracket, and the hosts it names, both sorted. An IP address can be what the flaw gives
// away ("internal address 10.0.0.1 shown in redirects of ..."), so it only ends a text that says enough.
func flawOf(name string) (words, hosts []string) {
	end, address := len(name), len(name)
	if i := strings.IndexByte(name, '('); i >= 0 {
		end = i
	}
	for _, at := range [][]int{fpURLRe.FindStringIndex(name), fpMethodPathRe.FindStringIndex(name), fpBarePathRe.FindStringIndex(name)} {
		if at != nil {
			end = min(end, at[0])
		}
	}
	for _, field := range strings.Fields(name) {
		h := canonicalWireHost(extractFirstHost(field))
		if h == "" {
			continue
		}
		hosts = append(hosts, h)
		if at := strings.Index(name, field); net.ParseIP(h) == nil {
			end = min(end, at)
		} else {
			address = min(address, at)
		}
	}
	if words = flawWords(name[:min(end, address)]); len(words) < minFlawWords {
		words = flawWords(name[:end])
	}
	return words, dedupSortedStrings(hosts)
}

func flawWords(text string) (words []string) {
	for w := range strings.SplitSeq(normalizeFingerprintToken(text), "_") {
		if w != "" && !slices.Contains(flawFillers, w) {
			words = append(words, w)
		}
	}
	return dedupSortedStrings(words)
}

// routeBug tells whether a bug belongs to the route it was found on: a check that is missing
// there, or an input that is used unsafely there. Two of those are two bugs.
func routeBug(class, flaw string) bool {
	if p := findingPowerOf(class, flaw); p != nil && p.class != disclosureClass {
		return true
	}
	text := " " + strings.ReplaceAll(normalizeFingerprintToken(class+" "+flaw), "_", " ") + " "
	return systemicOtherClassRe.MatchString(text) || strings.Contains(text, "inject")
}

// sweepRecord changes how a sweep over the routes next to a flaw has them recorded: ARTEX asks for
// a finding for each, which is right only for a bug of the route itself.
func sweepRecord(action string, f sweptFinding) string {
	if routeBug(f.words, "") {
		return action
	}
	return strings.Replace(action, "report it as a finding of its own", fmt.Sprintf("report it with the name of finding #%d and only the route changed, "+
		"which adds the route to that finding (a variant with a worse impact gets a name of its own)", f.id), 1)
}

func severityOrder(severity string) int {
	return slices.Index([]string{"low", "medium", "high", "critical"}, strings.ToLower(strings.TrimSpace(severity)))
}

// routeOf is the place that a report is about, for the list of routes of a finding.
func routeOf(in db.RecordFindingInput) string {
	for _, text := range []string{in.Name, in.Summary} {
		if m := fpMethodPathRe.FindString(text); m != "" {
			return strings.TrimRight(m, ".,;:!?")
		}
		if m := fpBarePathRe.FindStringSubmatch(text); m != nil {
			return strings.TrimRight(m[1], ".,;:!?")
		}
	}
	return in.Name
}

// joinFinding gives the finding that a report repeats the assets it did not name yet. The note
// of the original names a tool that only the report writer has.
func (t *ToolSet) joinFinding(ctx context.Context, res map[string]any, dup findingFingerprintMatch, in db.RecordFindingInput) {
	added, err := t.ts.AddFindingAssets(ctx, t.taskID, dup.FindingID, in.AssetIDs)
	if err != nil {
		slog.Warn("[dedup] assets not added to the finding", "finding_id", dup.FindingID, "err", err)
		res["assets_note"] = "The assets of this report were not added to the finding: " + err.Error()
	} else if len(added) > 0 {
		res["assets_added"] = added
	}
	if dup.Fingerprint == sameFlaw || dup.Fingerprint == variant {
		in.Name = db.ResolveFindingName(in.Name, in.Summary, in.VulnClass)
		route := routeOf(in)
		added, err := t.ts.AddFindingRoute(ctx, t.taskID, dup.FindingID, route, strings.TrimSpace(in.Name+"\n\n"+in.Summary+"\n\n"+in.Evidence))
		if err != nil {
			slog.Warn("[dedup] route not added to the finding", "finding_id", dup.FindingID, "err", err)
			res["note"] = fmt.Sprintf("Finding %d has the same flaw on the same host, but this route was not added to it: %v. Report it again with force_register=true.", dup.NodeID, err)
			return
		}
		done := route + " is now one of its routes, with the assets, traffic_refs and evidence of this report"
		if !added {
			done = "it already has " + route + ", and only the assets and traffic_refs of this report were added"
		}
		res["note"] = fmt.Sprintf("Finding %d of this hunt has the same flaw on the same host, so no second one was recorded: %s. "+
			"Use finding_id=%d from now on, also for prove_goal. Only if this report has another cause, another parameter or a worse impact, call report_finding again with force_register=true.", dup.NodeID, done, dup.NodeID)
		if dup.Fingerprint == variant {
			res["note"] = fmt.Sprintf("You call this a variant of finding %d, and a variant is not recorded as a finding of its own in the mode Bug hunt: %s. "+
				"Use finding_id=%d from now on, also for prove_goal, and do not look for it on more routes. force_register does not change this. "+
				"Only if it has another cause or a worse impact, report it with a name and a summary that say so and do not call it a variant.", dup.NodeID, done, dup.NodeID)
		}
	}
	if dup.Fingerprint == sameName {
		res["note"] = fmt.Sprintf("Finding %d of this hunt has the same class and name, so no second one was recorded. The assets and traffic_refs of this report go to that finding. "+
			"Use finding_id=%d from now on, also for prove_goal. If this is another defect, call report_finding again with force_register=true.", dup.NodeID, dup.NodeID)
	}
}
