package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxGrantsPerReport    = 5
	maxCapabilityPathHops = 4
	grantObjectMaxRunes   = 200
	grantEvidenceMaxRunes = 300
)

// capabilityKinds is the shared vocabulary of the capability ledger: what a
// worker can grant with a finding or a fact, and what capabilityHops connects.
// A planner may still record any other verb; it is then matched by its words
// only (bridgeCandidates).
var capabilityKinds = []struct{ verb, meaning string }{
	{"read_file", "read files of the server"},
	{"write_file", "write or upload files on the server"},
	{"read_source", "read the application source or its repository"},
	{"read_database", "read data through the database"},
	{"write_database", "change data through the database"},
	{"request_internal", "make the server send requests to addresses it can reach"},
	{"run_script_in_browser", "run script in the browser of another user"},
	{"read_other_user_data", "read data of another user"},
	{"know_credential", "know a login that works"},
	{"know_signing_key", "know a key or secret that signs sessions, tokens or serialized data"},
	{"act_as_user", "act with the session of another user"},
	{"act_as_admin", "act with an administrator session or role"},
	{"execute_command", "run commands or code on the server"},
}

// capabilityHop says that one capability can lead to another, and how.
type capabilityHop struct{ from, to, how string }

// capabilityHops is data, not a promise: a hop is worth one intent when its first
// capability is held, and the next one is only computed from what that intent
// granted. Of two equally short paths the one listed first wins.
var capabilityHops = []capabilityHop{
	{"read_file", "know_signing_key", "read the application configuration, environment and key files for the secret that signs sessions or tokens"},
	{"read_file", "know_credential", "read configuration, history and backup files for a login that works"},
	{"read_file", "read_source", "read the application source through the file read"},
	{"read_source", "know_signing_key", "look for a hard-coded or committed signing secret, history included"},
	{"read_source", "know_credential", "look for a hard-coded or committed login, history included"},
	{"read_source", "execute_command", "find an input that reaches a command, template, deserialization or file inclusion sink, and trigger it"},
	{"read_source", "act_as_admin", "find a flaw in the login, role or reset logic, and use it"},
	{"read_database", "act_as_admin", "read a live session, a reset token or an administrator hash, and use it to sign in"},
	{"read_database", "know_credential", "read stored logins, and crack or reuse them"},
	{"read_database", "read_file", "read server files with the database's own file functions"},
	{"write_database", "act_as_admin", "raise the role of your own test account, or plant a session for it"},
	{"write_database", "write_file", "write a file with the database's own export functions"},
	{"request_internal", "know_credential", "read a metadata or configuration service the server can reach"},
	{"request_internal", "read_file", "try the file scheme and internal file services"},
	{"request_internal", "execute_command", "reach an internal administration or job interface that runs commands"},
	{"run_script_in_browser", "act_as_admin", "have an administrator's browser perform the action, or give you the session"},
	{"run_script_in_browser", "act_as_user", "have another user's browser perform the action, or give you the session"},
	{"read_other_user_data", "know_credential", "look in the exposed records for a reset link, an API key or a password"},
	{"read_other_user_data", "act_as_user", "use an exposed token, reset link or identifier to take the account over"},
	{"know_signing_key", "act_as_admin", "sign a session or token for an administrator"},
	{"know_signing_key", "execute_command", "sign a serialized payload the application will load"},
	{"know_credential", "act_as_admin", "sign in with it on every login surface, administration first"},
	{"know_credential", "act_as_user", "sign in with it"},
	{"act_as_user", "act_as_admin", "test role changes, administrator routes and mass assignment from this session"},
	{"act_as_user", "read_other_user_data", "replay object identifiers of other users from this session"},
	{"act_as_admin", "write_file", "use an administration feature that stores files: upload, theme, plugin, import"},
	{"act_as_admin", "execute_command", "use an administration feature that runs templates, jobs, plugins or commands"},
	{"act_as_admin", "read_database", "use an administration feature that exports or queries data"},
	{"write_file", "execute_command", "write to a place the server executes or loads"},
	{"execute_command", "read_file", "read the file with the command execution"},
	{"execute_command", "read_database", "use the application's own database configuration"},
	{"execute_command", "know_credential", "read the application's configuration and environment"},
}

// capabilityKind returns verb as a word of capabilityKinds, or "".
func capabilityKind(verb string) string {
	v := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(verb)))
	for _, k := range capabilityKinds {
		if k.verb == v {
			return v
		}
	}
	return ""
}

func capabilityHost(c capabilityPayload) string {
	return extractFirstHost(c.Object + " " + c.Evidence)
}

func (r capRef) hostName() string { return cmp.Or(r.host, capabilityHost(r.cap)) }

// capabilityPathID names one hop taken toward a required capability.
func capabilityPathID(required int64, hop capabilityHop) string {
	return fmt.Sprintf("capability_path#%d:%s-to-%s", required, hop.from, hop.to)
}

// capabilityPath returns the shortest path from a held capability to the kind of
// the required one, and the held capability it starts from. The path is empty
// when the kind is unknown, already held, or out of reach. closed says that a
// first hop was tried and ended negative: the search then takes another way.
func capabilityPath(r capRef, held []capRef, closed func(id string, evidence []int64) bool) (capRef, []capabilityHop) {
	want := capabilityKind(r.cap.Verb)
	if want == "" {
		return capRef{}, nil
	}
	type step struct {
		start capRef
		kind  string
		path  []capabilityHop
	}
	host := capabilityHost(r.cap)
	seen := map[string]bool{}
	var queue []step
	for _, h := range slices.SortedFunc(slices.Values(held), func(a, b capRef) int { return cmp.Compare(b.id, a.id) }) {
		kind := capabilityKind(h.cap.Verb)
		if kind == "" || seen[kind] {
			continue
		}
		// A power over one host says nothing of another, except for those that
		// reach out by themselves.
		if from := h.hostName(); from != "" && host != "" && from != host &&
			kind != "know_credential" && kind != "request_internal" && kind != "execute_command" {
			continue
		}
		if kind == want {
			return capRef{}, nil
		}
		seen[kind] = true
		queue = append(queue, step{start: h, kind: kind})
	}
	for ; len(queue) > 0; queue = queue[1:] {
		cur := queue[0]
		if len(cur.path) >= maxCapabilityPathHops {
			continue
		}
		for _, hop := range capabilityHops {
			if hop.from != cur.kind || seen[hop.to] {
				continue
			}
			if len(cur.path) == 0 && closed(capabilityPathID(r.id, hop), []int64{cur.start.id, r.id}) {
				continue
			}
			path := append(slices.Clone(cur.path), hop)
			if hop.to == want {
				return cur.start, path
			}
			seen[hop.to] = true
			queue = append(queue, step{start: cur.start, kind: hop.to, path: path})
		}
	}
	return capRef{}, nil
}

// capabilityPathChain is the lead for the first hop of a path. The rest of the
// path is shown, not dispatched: it holds only if the first hop does.
func capabilityPathChain(r, start capRef, path []capabilityHop) UnlockedChain {
	kinds := []string{path[0].from}
	for _, hop := range path {
		kinds = append(kinds, hop.to)
	}
	return UnlockedChain{
		ID:       capabilityPathID(r.id, path[0]),
		RuleID:   "capability_path",
		Priority: 96,
		Host:     cmp.Or(capabilityHost(r.cap), start.hostName()),
		Preconditions: []string{
			fmt.Sprintf("held_verified(%s:%s:%s)", start.cap.Holder, start.cap.Verb, start.cap.Object),
			fmt.Sprintf("required(%s:%s:%s)", r.cap.Holder, r.cap.Verb, r.cap.Object),
		},
		Path: kinds,
		NextAction: fmt.Sprintf("step 1 of %d toward %q on %q: with %s on %q, %s; expected grant: %s",
			len(path), r.cap.Verb, r.cap.Object, path[0].from, start.cap.Object, path[0].how, path[0].to),
		EvidenceNodeIDs: []int64{start.id, r.id},
	}
}

// capabilityGrant is a capability a worker declares with the finding or fact
// that proves it.
type capabilityGrant struct {
	Verb   string `json:"verb"`
	Object string `json:"object"`
	Holder string `json:"holder"`
}

func capabilityGrantsSchema() map[string]any {
	verbs := make([]string, 0, len(capabilityKinds))
	meanings := make([]string, 0, len(capabilityKinds))
	for _, k := range capabilityKinds {
		verbs = append(verbs, k.verb)
		meanings = append(meanings, k.verb+" = "+k.meaning)
	}
	return map[string]any{
		"type": "array", "maxItems": maxGrantsPerReport,
		"description": "optional: the powers over the target this proves and a later step can use. The next step of an exploit chain is computed from them. Only what you saw work.",
		"items": obj(map[string]any{
			"verb":   map[string]any{"type": "string", "enum": verbs, "description": strings.Join(meanings, "; ")},
			"object": str("what exactly, with its host or URL. Never a password, token or key itself: say where it is stored"),
			"holder": str("optional: with which identity it works, e.g. anonymous, member session (default attacker)"),
		}, "verb", "object"),
	}
}

func clipRunes(s string, limit int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit])
}

// grantCapabilities writes the grants of a report to the capability ledger as
// held capabilities proven by the node proof, and says what became of each. A
// grant never fails the report it came with. verified is what the server knows
// of the proof, not what the worker says of it.
func (t *ToolSet) grantCapabilities(grants []capabilityGrant, proof, intent int64, verified bool, evidence string, anchors []int64) []map[string]any {
	if len(grants) == 0 || t.ts == nil {
		return nil
	}
	var ledger []capRef
	if nodes, err := t.ts.FactsBySubtype(db.FactSubtypeCapability); err == nil {
		for _, n := range t.provenOnly(nodes) {
			if c, ok := isCapabilityNode(n); ok && c.Status == "held" && (c.Verified || !verified) && !isInactiveChainNode(n) {
				ledger = append(ledger, capRef{id: n.ID, cap: c})
			}
		}
	}
	out := make([]map[string]any, 0, len(grants))
	for i, g := range grants {
		res := map[string]any{"verb": g.Verb}
		out = append(out, res)
		kind, object := capabilityKind(g.Verb), clipRunes(g.Object, grantObjectMaxRunes)
		switch {
		case i >= maxGrantsPerReport:
			res["rejected"] = fmt.Sprintf("at most %d grants per report", maxGrantsPerReport)
			continue
		case kind == "":
			res["rejected"] = "unknown verb: use one of the values of the schema"
			continue
		case object == "":
			res["rejected"] = "object is required: say what exactly, with its host"
			continue
		}
		c := capabilityPayload{Holder: cmp.Or(clipRunes(g.Holder, grantObjectMaxRunes), "attacker"), Verb: kind, Object: object}
		if j := slices.IndexFunc(ledger, func(l capRef) bool { return sameCapability(l.cap, c) }); j >= 0 {
			if (verified || !ledger[j].cap.Verified) && proof > 0 {
				merged, err := t.mergeCapabilityProofs(&ledger[j], []int64{proof}, nil)
				if err != nil {
					slog.Warn("[capability] grant proof not merged", "id", ledger[j].id, "proof", proof, "err", err)
				} else {
					if merged && intent > 0 {
						_ = t.ts.Link(intent, db.RelYields, ledger[j].id)
					}
					res["id"], res["already_held"] = ledger[j].id, true
					continue
				}
			} else {
				res["id"], res["already_held"] = ledger[j].id, true
				continue
			}
		}
		id, err := t.ts.AddNode(db.KindFact, map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "held",
			"holder": c.Holder, "verb": c.Verb, "object": c.Object,
			"evidence": clipRunes(evidence, grantEvidenceMaxRunes), "confidence": "observed",
			"verified": verified, "proving_ids": []int64{proof},
		}, 0, "confirmed", t.worker, anchors)
		if err != nil {
			slog.Warn("[capability] grant not recorded", "verb", kind, "err", err)
			res["rejected"] = "could not be recorded: " + err.Error()
			continue
		}
		_ = t.ts.Link(proof, db.RelDerivedFrom, id)
		if intent > 0 {
			_ = t.ts.Link(intent, db.RelYields, id)
		}
		c.Verified = verified
		if proof > 0 {
			c.ProvingIDs = []int64{proof}
		}
		ledger = append(ledger, capRef{id: id, cap: c})
		res["id"], res["verified"] = id, verified
	}
	return out
}

// grantFromFact applies the grants of a stored fact. They count as verified only
// when the server tied the evidence of the fact to recorded activity and the
// fact is neither inferred nor a dead end.
func (t *ToolSet) grantFromFact(grants []capabilityGrant, factID, intent int64) []map[string]any {
	if len(grants) == 0 || t.ts == nil {
		return nil
	}
	n, err := t.ts.GetNode(factID)
	if err != nil || n == nil {
		return []map[string]any{{"rejected": "the fact could not be read back"}}
	}
	var p struct {
		Summary    string  `json:"summary"`
		Outcome    string  `json:"outcome"`
		Confidence string  `json:"confidence"`
		Provenance string  `json:"provenance"`
		AssetIDs   []int64 `json:"asset_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	if isNonPositiveFactOutcome(p.Outcome) {
		return []map[string]any{{"rejected": "a " + p.Outcome + " fact grants nothing"}}
	}
	verified := (p.Provenance == factProvenanceRecorded || p.Provenance == factProvenanceOperator) &&
		!strings.EqualFold(strings.TrimSpace(p.Confidence), "inferred")
	return t.grantCapabilities(grants, factID, intent, verified, p.Summary, p.AssetIDs)
}
