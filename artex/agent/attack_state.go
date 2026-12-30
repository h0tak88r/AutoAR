package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// The attack state of a task: for each host, the open services, the accesses that
// are proven, the saved accounts and the hosts it leads to. recent_facts forgets an
// access after some twenty newer facts. This is computed again each time, without a
// model, from the whole capability ledger and the assets in scope.
//
// The object, the holder and the evidence of a capability are free text, in which an
// agent may have written a password. None of it is copied: an entry has node ids, host
// names of the task, ports, and single words that pass attackState.word.

const (
	attackStateHosts    = 16
	attackStateBytes    = 4000
	attackStateServices = 16 // per host
	attackStateEntries  = 6  // per host, for each other list

	// What a worker gets about the hosts of its intent.
	hostStateHosts = 6
	hostStateBytes = 2000

	stateLookupsMax = 2000 // hosts that one view looks up in the assets
	hostMentionsMax = 20   // hosts read from one text
	originReach     = 4    // words that may stand between "from" and the host it means
	arrowReach      = 2    // words that may stand between an arrow and a host beside it
)

// plannerAttackStateRule is appended by code to the planner system prompt.
const plannerAttackStateRule = "\n\n**attack_state and recent_facts (rules of this version):**\n" +
	"- attack_state is computed from the whole task. It lists the hosts in scope that have a proven access, a way to another host, a saved account or a service that is no web server: services (port and name), verified_access_levels (what is proven there, \"as\" which account), principals (saved accounts of that host) and pivot_edges (hosts reached from it). It still has what recent_facts no longer shows. (#N) is a node id: node_detail has the object and the evidence.\n" +
	"- Read the entry of a host before you add an intent for it: start from an access that is already held instead of winning it again, and use a pivot edge for a host behind it.\n" +
	"- It is data about the targets, not a permission: the declared scope still decides. Saved passwords and known forms of tokens are left out of it. An access that is missing is not proven, was not declared in grants, or names no host of the task in full. hosts_omitted counts the hosts for which there was no room: capabilities_held and list_facts have their accesses, list_assets their services.\n" +
	"- recent_facts keeps most places for facts that recorded work, the operator or ARTEX itself backs; the others get at most 6. recent_facts_unverified_left_out counts those not shown: list_facts pages through them, and none of them is proof by itself."

// attackHostView is one host as an agent reads it.
type attackHostView struct {
	Host       string   `json:"host"`
	Addresses  []string `json:"addresses,omitempty"`
	Services   []string `json:"services,omitempty"`
	Access     []string `json:"verified_access_levels,omitempty"`
	Principals []string `json:"principals,omitempty"`
	Pivots     []string `json:"pivot_edges,omitempty"`
}

type attackAccess struct {
	id     int64
	level  string
	holder string // the account, "" when the ledger names none
}

type attackEdge struct {
	id       int64
	from, to string
	level    string
}

type attackHost struct {
	addrs    []string
	services map[int]string
	lateral  bool           // has a service that is no web server
	saved    bool           // has a saved account
	access   []attackAccess // newest first
	newest   int64          // newest node of an access on it or an edge from it
}

// attackState has the hosts by the name they are shown under.
type attackState struct {
	hosts     map[string]*attackHost
	names     map[string][]string // address -> names of the task that it is bound to
	alias     map[string]string   // any other name bound to one address -> that address
	edges     []attackEdge        // newest first
	creds     []db.TaskCredential
	users     map[string]bool // saved user names, in lower case
	passwords []string        // saved passwords, in lower case; one that is a user name too says nothing
	inScope   func(host string) bool
}

// attackState reads the state of the task. about, when it is not nil, limits the
// services to these hosts and to those an access names. nil means nothing to show.
func (t *ToolSet) attackState(ctx context.Context, about []string) *attackState {
	if t.ts == nil || t.as == nil || t.taskID <= 0 {
		return nil
	}
	unread := func(what string, err error) *attackState {
		slog.Warn("[attack state] not shown", "task", t.taskID, "unread", what, "err", err)
		return nil
	}
	held, err := t.provenAccesses()
	if err != nil {
		return unread("capability ledger", err)
	}
	creds, err := t.ts.TaskCredentials(t.taskID)
	if err != nil {
		return unread("saved accounts", err)
	}
	inScope, err := t.declaredScope()
	if err != nil {
		return unread("scope", err)
	}
	wanted, seen := []string{}, map[string]bool{"": true}
	want := func(host string) {
		if !seen[host] && len(wanted) < stateLookupsMax {
			seen[host], wanted = true, append(wanted, host)
		}
	}
	for _, h := range about {
		want(h)
	}
	for _, c := range creds {
		want(hostName(normalizeChainHost(c.Domain)))
	}
	for _, a := range held {
		for _, m := range slices.Concat(a.object, a.proof) {
			want(m.host)
		}
		for _, h := range a.filed {
			want(h)
		}
	}
	assets, err := t.as.ScopedHostServices(ctx, t.taskID, wanted, about == nil)
	if err != nil {
		return unread("assets", err)
	}
	assets = slices.DeleteFunc(assets, func(a *db.Asset) bool { return isSandboxProxy(t.taskID, a.Domain) || isSandboxProxy(t.taskID, a.IP) })
	return buildAttackState(held, assets, creds, about, inScope)
}

// declaredScope returns whether the scope that the operator approved for the task or a
// direct source covers a host. A company or an ICP number covers no name by itself.
func (t *ToolSet) declaredScope() (func(host string) bool, error) {
	rows, err := t.as.ListTaskScopeWithSources(t.taskID)
	if err != nil {
		return nil, err
	}
	names, roots := map[string]bool{}, map[string]bool{}
	var nets []netip.Prefix
	for _, r := range rows {
		if !r.ApprovedByOperator {
			continue
		}
		switch r.Kind {
		case "root_domain":
			roots[db.DomainKey(r.Domain)] = true
		case "subdomain", "exact_host":
			names[db.DomainKey(r.Domain)] = true
		case "ip", "cidr":
			if n, err := netip.ParsePrefix(r.Net); err == nil {
				nets = append(nets, n)
			}
		}
	}
	return func(host string) bool {
		if host == "" || isSandboxProxy(t.taskID, host) {
			return false
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			return slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(addr) })
		}
		for name, more := host, true; more; _, name, more = strings.Cut(name, ".") {
			if roots[name] {
				return true
			}
		}
		return names[host]
	}, nil
}

// provenAccess is a held capability whose proof stands, with the hosts that tell where
// it holds and where it was won.
type provenAccess struct {
	capRef
	object  []hostMention // named by its object
	proof   []hostMention // named by its evidence and by the summaries of its proofs
	filed   []string      // the hosts that its proofs are about
	finding bool          // a finding proves it
	newest  int64         // its newest proof, or its own node
}

// provenAccesses returns the held capabilities of the whole ledger whose proof still
// stands, newest first. One that was closed after its newest proof is not held any more.
func (t *ToolSet) provenAccesses() ([]provenAccess, error) {
	nodes, err := t.ts.FactsBySubtype(db.FactSubtypeCapability)
	if err != nil {
		return nil, err
	}
	var held, closed []capRef
	var ids []int64
	for _, n := range nodes {
		c, ok := isCapabilityNode(n)
		if !ok || isInactiveChainNode(n) {
			continue
		}
		switch {
		case c.Status == "closed":
			closed = append(closed, capRef{id: n.ID, cap: c})
		case c.Status == "held" && c.Verified:
			held, ids = append(held, capRef{id: n.ID, cap: c}), append(ids, c.ProvingIDs...)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	proofs, err := t.ts.NodesByIDsWithSources(ids)
	if err != nil {
		return nil, err
	}
	anchored, err := t.anchorHosts(ids)
	if err != nil {
		return nil, err
	}
	var out []provenAccess
	for _, h := range held {
		a, stands := readAccess(h, proofs, anchored)
		if stands && !slices.ContainsFunc(closed, func(c capRef) bool { return c.id > a.newest && sameCapability(c.cap, h.cap) }) {
			out = append(out, a)
		}
	}
	return out, nil
}

// anchorHosts returns the hosts of the assets that nodes are filed under.
func (t *ToolSet) anchorHosts(nodes []int64) (map[int64][]string, error) {
	anchors, err := t.ts.NodeAssets(nodes)
	if err != nil {
		return nil, err
	}
	assets, err := t.as.GetByIDs(slices.Concat(slices.Collect(maps.Values(anchors))...))
	if err != nil {
		return nil, err
	}
	hosts := map[int64]string{}
	for _, a := range assets {
		hosts[a.ID] = cmp.Or(hostName(a.Domain), hostName(a.IP), hostName(normalizeChainHost(a.URL)))
	}
	out := map[int64][]string{}
	for node, ids := range anchors {
		slices.Sort(ids)
		for _, id := range ids {
			if h := hosts[id]; h != "" && !slices.Contains(out[node], h) {
				out[node] = append(out[node], h)
			}
		}
	}
	return out, nil
}

// readAccess reads the hosts of a capability. It reports false when nothing proves the
// capability any more: it needs recorded traffic or a node that provesNow. The ledger
// takes any fact as proof, also one that only repeats what a target said.
func readAccess(ref capRef, proofs map[int64]*db.Node, anchored map[int64][]string) (provenAccess, bool) {
	a := provenAccess{capRef: ref, object: hostMentions(ref.cap.Object), proof: hostMentions(ref.cap.Evidence), newest: ref.id}
	stands := len(ref.cap.TrafficRefs) > 0
	for _, id := range ref.cap.ProvingIDs {
		n := proofs[id]
		if !provesNow(n) {
			continue
		}
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		name, _ := p["name"].(string)
		summary, _ := p["summary"].(string)
		named, anchors, host := hostMentions(summary), anchored[id], ""
		stands, a.newest, a.proof = true, max(a.newest, id), append(a.proof, named...)
		if n.Kind != db.KindFinding {
			host = hostName(extractFactHost(p, "")) // where it was observed
		} else {
			a.finding = true
			// A finding only has its assets. When these are of several hosts or missing, the
			// first host that it names is the flawed one.
			if len(anchors) != 1 {
				for _, m := range append(hostMentions(name), named...) {
					if host == "" && (len(anchors) == 0 || slices.Contains(anchors, m.host)) {
						host = m.host
					}
				}
			}
		}
		if host == "" && len(anchors) > 0 {
			host = anchors[0]
		}
		if host != "" && !slices.Contains(a.filed, host) {
			a.filed = append(a.filed, host)
		}
	}
	return a, stands && !strings.EqualFold(strings.TrimSpace(ref.cap.Confidence), "inferred")
}

// provesNow reports whether a node still proves something: a finding that triage did not
// reject, or an authenticated fact that is no dead end.
func provesNow(n *db.Node) bool {
	if isInactiveChainNode(n) {
		return false
	}
	if n.Kind == db.KindFinding {
		return findingPayloadStatus(n) != db.FindingFalsePositive
	}
	var p struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return authenticatedFact(n) && !isNonPositiveFactOutcome(p.Outcome)
}

// hostMention is a host that a text names.
type hostMention struct {
	host string
	// by is what the text makes of it: "" when it only names it, "via" when something
	// goes through it, "from" when something came from it or was found on it, "hop"
	// when it is on the way to a "via", and "user" for the end of user@host, which may
	// be the domain of an account.
	by   string
	sure bool // written as a URL or a share: no account, table or class
}

// hostAddress returns the usual form of an IP address, or "" for anything else.
func hostAddress(raw string) string {
	addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return ""
	}
	return addr.Unmap().WithZone("").String()
}

// hostName returns the usual form of a host name or an IP address, or "" for anything
// else.
func hostName(raw string) string {
	raw = db.DomainKey(raw)
	if addr := hostAddress(raw); addr != "" || !bbotHostRe.MatchString(raw) {
		return addr
	}
	return raw
}

// shareHostRe finds the host of \\host\share and //host/share.
var shareHostRe = regexp.MustCompile(`^[\\/]{2,}([^\\/]+)`)

// wordHost reads the host that one word of a text names, if any.
func wordHost(word string) (m hostMention) {
	bare := trimHostToken(word)
	if _, err := netip.ParsePrefix(bare); err == nil {
		return m // a network
	}
	for _, w := range []string{word, bare} {
		m.host = hostAddress(w)
		if _, rest, ok := strings.Cut(w, "://"); ok {
			if u, err := url.Parse("any://" + rest); err == nil {
				m.host, m.sure = hostName(u.Hostname()), true
			}
		}
		if m.host != "" {
			return m
		}
	}
	if share := shareHostRe.FindStringSubmatch(bare); share != nil {
		bare, m.sure = share[1], true
	}
	if i := strings.LastIndexByte(bare, '@'); i >= 0 {
		bare, m.by = bare[i+1:], "user"
	}
	m.host = hostName(parseSchemelessHostToken(strings.Replace(bare, ":/", "/", 1))) // host:/path
	return m
}

const arrow = "\u2192"

var arrows = strings.NewReplacer("->", " "+arrow+" ", "=>", " "+arrow+" ", arrow, " "+arrow+" ")

// hostMentions returns the hosts that a text names, in its order.
func hostMentions(text string) []hostMention {
	var out []hostMention
	by, reach := "", 0     // the role that the next host gets, and for how many more words
	host, before := -1, -1 // the last host, and the one before an arrow
	since, last := 0, ""   // words since that host or arrow, and the last word
	for _, word := range strings.FieldsFunc(arrows.Replace(text), func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;|=&()<>\"'`", r)
	}) {
		m := wordHost(word)
		if m.host != "" {
			if before >= 0 && since <= arrowReach {
				for i := range out {
					if out[i].by == "via" {
						out[i].by = "hop" // only the nearest one leads here
					}
				}
				out[before].by = "via"
			}
			m.by = cmp.Or(by, m.by)
			if host = slices.Index(out, m); host < 0 {
				host, out = len(out), append(out, m)
			}
			if len(out) == hostMentionsMax {
				break
			}
			by, before, since, last = "", -1, 0, ""
			continue
		}
		low := strings.ToLower(trimHostToken(word))
		since++
		reach--
		switch found := last == "found" || last == "stored" || last == "leaked"; {
		case low == "via" || low == "through":
			by, reach = "via", originReach
		case low == "from" || found && (low == "on" || low == "in" || low == "at" || low == "by"):
			by, reach = "from", originReach
		case low == arrow && host >= 0 && since <= arrowReach+1:
			before, since = host, 0
		case reach < 0:
			by = ""
		}
		last = low
	}
	return out
}

// buildAttackState puts the accesses, the services and the saved accounts of a task under
// its hosts. A name bound to an address is shown when the scope covers it, when an asset
// in scope has it, or when it is in about: any other can be of another task.
func buildAttackState(held []provenAccess, assets []*db.Asset, creds []db.TaskCredential, about []string, inScope func(string) bool) *attackState {
	s := &attackState{hosts: map[string]*attackHost{}, names: map[string][]string{}, alias: map[string]string{}, creds: creds, users: map[string]bool{}, inScope: inScope}
	for _, c := range creds {
		s.users[strings.ToLower(c.Username)] = true
	}
	for _, c := range creds {
		for _, secret := range c.SecretValues() {
			if low := strings.ToLower(secret.Value); !s.users[low] {
				s.passwords = append(s.passwords, low)
			}
		}
	}
	s.addServices(assets, about)
	for _, a := range held {
		s.addAccess(a)
	}
	for _, c := range creds {
		if s.account(c.Username) != "" {
			for _, name := range s.allKnown([]string{normalizeChainHost(c.Domain)}) {
				s.host(name).saved = true
			}
		}
	}
	return s
}

func (s *attackState) host(name string) *attackHost {
	h := s.hosts[name]
	if h == nil {
		h = &attackHost{services: map[int]string{}}
		s.hosts[name] = h
	}
	return h
}

// shown returns the name a host is shown under: an address that exactly one name is
// bound to goes by that name.
func (s *attackState) shown(raw string) string {
	host := hostName(raw)
	host = cmp.Or(s.alias[host], host)
	if names := s.names[host]; len(names) == 1 {
		return names[0]
	}
	return host
}

// allKnown returns, under the names they are shown as, those of hosts that belong to the
// task: an asset in its scope names them, or the declared scope covers them. A callback
// domain, or a dotted word that is no host at all, does not.
func (s *attackState) allKnown(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if h = s.shown(h); (s.hosts[h] != nil || s.inScope(h)) && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func (s *attackState) addServices(assets []*db.Asset, about []string) {
	own := map[string]bool{}
	for _, h := range about {
		own[h] = true
	}
	for _, a := range assets {
		own[hostName(a.Domain)] = true
	}
	type binding struct{ addr, name string }
	seen := map[binding]bool{}
	for _, a := range assets {
		addr := hostAddress(a.IP)
		for _, name := range append([]string{a.Domain}, a.BoundDomains...) {
			name = hostName(name)
			if addr == "" || name == "" || hostAddress(name) != "" || seen[binding{addr, name}] {
				continue
			}
			seen[binding{addr, name}] = true
			if own[name] || s.inScope(name) {
				s.names[addr] = append(s.names[addr], name)
			} else if _, two := s.alias[name]; two {
				s.alias[name] = "" // bound to two addresses, it stands for neither
			} else {
				s.alias[name] = addr
			}
		}
	}
	add := func(h *attackHost, port int, name string, web bool) {
		if h.services[port] == "" {
			h.services[port] = strings.ToLower(s.word(serviceNameRe, name, ""))
		}
		h.lateral = h.lateral || !web && port != 80 && port != 443 && !strings.Contains(strings.ToLower(name), "http")
	}
	for _, a := range assets {
		name := s.shown(cmp.Or(a.Domain, a.IP))
		if name == "" {
			continue
		}
		h := s.host(name)
		if a.Port != nil {
			add(h, *a.Port, a.ServiceName, a.ServiceType == "http")
		}
		for _, p := range a.OpenPorts {
			port, _ := p["port"].(float64)
			name, _ := p["service"].(string)
			if port > 0 {
				add(h, int(port), name, false)
			}
		}
	}
	for addr, names := range s.names {
		for _, name := range names {
			h := s.host(name)
			h.addrs = append(h.addrs, addr)
		}
	}
	for _, h := range s.hosts {
		slices.Sort(h.addrs)
	}
}

var (
	// pivotKinds are the capabilities that by their meaning can be won on one host and
	// hold on another.
	pivotKinds = map[string]bool{"request_internal": true, "know_credential": true, "reach_scoped_service": true, "access_scoped_service": true}
	// dataKinds are about files, classes and tables, whose names may look like a host.
	dataKinds = map[string]bool{"read_file": true, "write_file": true, "read_source": true, "read_database": true, "write_database": true}
)

// outside reports whether a mention that is no host of the task is somebody else's host.
// A loopback address, a name without a dot, an account like j.doe and, where data is
// meant, a dotted table or class are not: they say nothing against the host of the proof.
func (m hostMention) outside(data bool) bool {
	if addr, err := netip.ParseAddr(m.host); err == nil {
		return !addr.IsLoopback() && !addr.IsUnspecified()
	}
	dots := strings.Count(m.host, ".")
	return m.by != "user" && (m.sure && dots > 0 || !data && dots > 1)
}

// named returns the hosts of the task that mentions gives one of the roles.
func (s *attackState) named(mentions []hostMention, roles ...string) []string {
	var hosts []string
	for _, m := range mentions {
		if slices.Contains(roles, m.by) {
			hosts = append(hosts, m.host)
		}
	}
	return s.allKnown(hosts)
}

// places returns the hosts on which an access holds as its object says. It reports false
// when the object names somebody else's host instead.
func (s *attackState) places(a provenAccess, kind string, filed []string) ([]string, bool) {
	roles := []string{"", "user", "from"}
	if pivotKinds[kind] {
		roles = roles[:2] // "from" says where it was won
	}
	for _, by := range roles {
		hosts := s.named(a.object, by)
		if by == "user" { // a name that other hosts lie below is the domain of an account
			hosts = slices.DeleteFunc(hosts, func(name string) bool {
				return slices.ContainsFunc(append(slices.Collect(maps.Keys(s.hosts)), filed...), func(h string) bool { return strings.HasSuffix(h, "."+name) })
			})
		}
		if len(hosts) > 0 {
			return hosts, true
		}
		if kind != "request_internal" && slices.ContainsFunc(a.object, func(m hostMention) bool { return m.by == by && m.outside(dataKinds[kind]) }) {
			return nil, false
		}
	}
	return nil, true
}

// origin returns the host that an access was won from, or "" when that is not clear: a
// wrong edge would send work to the wrong place.
func (s *attackState) origin(a provenAccess, kind string, places, filed []string) string {
	if via := s.named(a.object, "via"); len(via) > 0 {
		return via[0]
	}
	// What is read from a host is on that host.
	if from := s.named(a.object, "from"); len(from) > 0 && !strings.HasPrefix(kind, "read_") {
		return from[0]
	}
	if !pivotKinds[kind] {
		return ""
	}
	others := slices.DeleteFunc(slices.Clone(filed), func(h string) bool { return slices.Contains(places, h) })
	if len(others) == 0 && kind == "request_internal" && a.finding {
		others = filed // the flaw is in the server that sends the requests
	}
	if len(places) > 0 && len(others) == 1 {
		return others[0] // the proof was seen on a host that the object does not name
	}
	for _, by := range []string{"via", "from"} {
		if said := s.named(a.proof, by); len(said) > 0 && !slices.Contains(places, said[0]) {
			return said[0]
		}
	}
	return ""
}

// addAccess files a proven access under its host. One that was won from another host is
// also an edge.
func (s *attackState) addAccess(a provenAccess) {
	kind := capabilityKind(a.cap.Verb)
	level := cmp.Or(kind, strings.ToLower(s.word(accessLevelRe, strings.TrimSpace(a.cap.Verb), "")), "other")
	filed := s.allKnown(a.filed)
	places, ours := s.places(a, kind, filed)
	if !ours {
		return
	}
	from := s.origin(a, kind, places, filed)
	if len(places) == 0 {
		places = filed
	}
	if len(places) == 0 && from == "" {
		places = s.named(a.proof, "", "via", "from")
	}
	at := from
	if i := slices.IndexFunc(places, func(h string) bool { return h != from }); i >= 0 {
		at = places[i]
	}
	if at == "" {
		return
	}
	h := s.host(at)
	if from != "" && from != at {
		s.edges = append(s.edges, attackEdge{id: a.id, from: from, to: at, level: level})
		sender := s.host(from)
		sender.newest = max(sender.newest, a.newest)
		if kind == "request_internal" {
			h = sender // the power is over the server that sends the requests
		}
	}
	h.newest = max(h.newest, a.newest)
	h.access = append(h.access, attackAccess{id: a.id, level: level, holder: s.account(a.cap.Holder)})
}

var (
	serviceNameRe = regexp.MustCompile(`(?i)^[a-z0-9._/+-]{1,30}$`)
	accessLevelRe = regexp.MustCompile(`(?i)^[a-z0-9_]{1,40}$`)
	accountNameRe = regexp.MustCompile(`^[\pL\pN._\\+-]{1,64}\$?(@[\pL\pN._-]{1,64})?$`)
	// tokenRunRe finds long runs of letters and digits, uuidRe the start of a UUID.
	tokenRunRe = regexp.MustCompile(`[A-Za-z0-9]{20,}`)
	uuidRe     = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-`)
)

// word returns v, a word that an agent or a target wrote, if it has the given form and
// holds nothing that looks like a secret, else "". tail is the text behind it that is not
// shown: a saved password may start in v and end there.
func (s *attackState) word(form *regexp.Regexp, v, tail string) string {
	if !form.MatchString(v) {
		return ""
	}
	low := strings.ToLower(v)
	if s.users[low] {
		return v
	}
	text := low + strings.ToLower(tail)
	for _, password := range s.passwords {
		// A short one is part of many words.
		if i := strings.Index(text, password); i >= 0 && i < len(low) && (len(password) > 3 || password == text) {
			return ""
		}
	}
	token := func(run string) bool { return strings.ContainsAny(run, "0123456789") }
	if redactDebriefText(v) != v || uuidRe.MatchString(v) || slices.ContainsFunc(tokenRunRe.FindAllString(v, -1), token) {
		return ""
	}
	return v
}

// account returns the account that a holder names, or "". What follows a colon may be
// its password.
func (s *attackState) account(holder string) string {
	holder = strings.TrimSpace(holder)
	name, _, _ := strings.Cut(holder, ":")
	if strings.EqualFold(name, "attacker") { // the holder of a grant that names none
		return ""
	}
	return s.word(accountNameRe, name, holder[len(name):])
}

// splitAccount returns the user and the realm of CORP\alice and alice@corp.test.
func splitAccount(account string) (user, realm string) {
	if realm, user, ok := strings.Cut(account, `\`); ok {
		return user, realm
	}
	user, realm, _ = strings.Cut(account, "@")
	return user, realm
}

// sameRealm reports whether a realm, written as CORP or corp.test, is a domain.
func sameRealm(realm, domain string) bool {
	short, _, _ := strings.Cut(domain, ".")
	return strings.EqualFold(realm, domain) || strings.EqualFold(realm, short)
}

// sameAccount reports whether the holder of an access on host is the account that was
// saved for domain.
func sameAccount(holder, host, account, domain string) bool {
	user, realm := splitAccount(holder)
	savedUser, savedRealm := splitAccount(account)
	switch {
	case !strings.EqualFold(user, savedUser):
		return false
	case realm != "" && savedRealm != "":
		return sameRealm(realm, savedRealm) || sameRealm(savedRealm, realm)
	case realm != "" && sameRealm(realm, domain):
		return true
	case host != domain && !strings.HasSuffix(host, "."+domain):
		return false
	}
	// The realm may also be a domain above the one that the login was saved for.
	for realm != "" && strings.Contains(domain, ".") {
		if sameRealm(realm, domain) {
			return true
		}
		_, domain, _ = strings.Cut(domain, ".")
	}
	return realm == ""
}

// principals lists the accounts saved for a host, and those saved for its domain that
// a proven access on it is held as. It has no password.
func (s *attackState) principals(name string, h *attackHost) []string {
	var out []string
	for _, c := range s.creds {
		account, domain := s.account(c.Username), s.shown(normalizeChainHost(c.Domain))
		if account == "" || domain == "" {
			continue
		}
		i := slices.IndexFunc(h.access, func(a attackAccess) bool { return sameAccount(a.holder, name, account, domain) })
		switch {
		case i >= 0:
			out = append(out, fmt.Sprintf("%s: saved account, access proven (#%d)", account, h.access[i].id))
		case name == domain:
			out = append(out, account+": saved account, no access proven")
		}
	}
	return out
}

// ranked returns the hosts among names that tell more than that a web server exists:
// those with the newest access or edge first, then those with a saved account, then
// those with nothing but services.
func (s *attackState) ranked(names []string) []string {
	out := slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		h := s.hosts[n]
		return h == nil || !h.lateral && !h.saved && h.newest == 0
	})
	weight := func(name string) int64 {
		if h := s.hosts[name]; h.saved {
			return 2*h.newest + 1
		}
		return 2 * s.hosts[name].newest
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(cmp.Compare(weight(b), weight(a)), cmp.Compare(a, b)) })
	return out
}

// view renders one host with at most entries in each list. An edge is shown on the host
// it starts from, if keep takes it.
func (s *attackState) view(name string, entries int, keep func(attackEdge) bool) attackHostView {
	h := s.hosts[name]
	v := attackHostView{Host: name, Addresses: atMost(h.addrs, entries), Principals: atMost(s.principals(name, h), entries)}
	for _, port := range slices.Sorted(maps.Keys(h.services)) {
		v.Services = append(v.Services, strings.TrimSpace(strconv.Itoa(port)+" "+h.services[port]))
	}
	v.Services = atMost(v.Services, attackStateServices*entries/attackStateEntries)
	known := map[string]bool{}
	once := func(list []string, text string, id int64) []string {
		if known[text] {
			return list // an older proof of the same
		}
		known[text] = true
		return append(list, fmt.Sprintf("%s (#%d)", text, id))
	}
	for _, a := range h.access {
		text := a.level
		if a.holder != "" {
			text += " as " + a.holder
		}
		v.Access = once(v.Access, text, a.id)
	}
	v.Access = atMost(v.Access, entries)
	for _, e := range s.edges {
		if e.from == name && keep(e) {
			v.Pivots = once(v.Pivots, e.to+": "+e.level, e.id)
		}
	}
	v.Pivots = atMost(v.Pivots, entries)
	return v
}

// render writes the hosts in names, at most hosts of them in at most size bytes, and
// counts the others. One that does not fit gets shorter lists, and is left out if it
// still does not. nil means that there is none.
func (s *attackState) render(names []string, hosts, size int, keep func(attackEdge) bool) map[string]any {
	if len(names) == 0 {
		return nil
	}
	out := []attackHostView{}
	for _, name := range names[:min(len(names), 3*hosts)] {
		for _, entries := range []int{attackStateEntries, attackStateEntries / 3} {
			v := s.view(name, entries, keep)
			js, _ := json.Marshal(v)
			if len(js) < size && len(out) < hosts {
				out, size = append(out, v), size-len(js)-1
				break
			}
		}
	}
	state := map[string]any{"hosts": out}
	if left := len(names) - len(out); left > 0 {
		state["hosts_omitted"] = left
	}
	return state
}

// atMost cuts a list to n entries and says how many are left out.
func atMost(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(slices.Clone(list[:n]), fmt.Sprintf("+%d more", len(list)-n))
}

// overview is the state as the planner reads it, nil when no host is worth it.
func (s *attackState) overview() map[string]any {
	if s == nil {
		return nil
	}
	return s.render(s.ranked(slices.Collect(maps.Keys(s.hosts))), attackStateHosts, attackStateBytes, func(attackEdge) bool { return true })
}

// around is the part of the state that concerns the hosts in about: they come first,
// then the hosts that an edge joins to them and those that share an address with them.
func (s *attackState) around(about []string) map[string]any {
	if s == nil {
		return nil
	}
	own, near := map[string]bool{}, map[string]bool{}
	for _, h := range about {
		if h = s.shown(h); s.hosts[h] != nil {
			own[h] = true
		}
	}
	join := func(h string) {
		if s.hosts[h] != nil && !own[h] {
			near[h] = true
		}
	}
	touches := func(e attackEdge) bool { return own[e.from] || own[e.to] }
	for _, e := range s.edges {
		if touches(e) {
			join(e.from)
			join(e.to)
		}
	}
	for h := range own {
		for _, addr := range append(slices.Clone(s.hosts[h].addrs), h) {
			if len(s.names[addr]) > 0 {
				join(addr)
			}
			for _, name := range s.names[addr] {
				join(name)
			}
		}
	}
	names := slices.Concat(s.ranked(slices.Collect(maps.Keys(own))), s.ranked(slices.Collect(maps.Keys(near))))
	return s.render(names, hostStateHosts, hostStateBytes, touches)
}

// hostStateBlock gives a worker what the task already knows about the hosts of its
// intent, and nothing about the others. Empty when nothing useful is known.
func (t *ToolSet) hostStateBlock(ctx context.Context, intent *db.Node, env dataEnvelope) string {
	if t.taskID <= 0 || intent == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	var about []string
	for _, h := range t.extractIntentHostsFromNode(intent) {
		about = append(about, hostName(h))
	}
	for _, m := range hostMentions(p.Summary) {
		about = append(about, m.host)
	}
	if len(about) == 0 {
		return ""
	}
	state := t.attackState(ctx, about).around(about)
	if state == nil {
		return ""
	}
	js, err := json.Marshal(state)
	if err != nil {
		return ""
	}
	return "\n\n[Known state of the hosts of your intent and of the hosts linked to them, computed from the whole task: services, accesses that are proven, saved accounts, and in pivot_edges the hosts reached from a host. " +
		"Start from an access that is already held instead of winning it again. (#N) is a node id: node_detail has its object and evidence. list_task_credentials has the logins of saved accounts. " +
		"It is data, not a permission. hosts_omitted counts the hosts for which there was no room. An access that is not listed may be held all the same: search list_facts for the host before you win it again.]\n" +
		env.wrap("attack_state", string(js)) + "\n"
}
