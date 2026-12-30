package adgraph

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// EdgeText says what an edge allows and how to fix it.
type EdgeText struct {
	Category Category `json:"category"`
	Allows   string   `json:"allows"`
	Fix      string   `json:"fix"`
}

func (k EdgeKind) text() EdgeText {
	return EdgeText{Category: kinds[k].category, Allows: kinds[k].allows, Fix: kinds[k].fix}
}

// EdgeByName gives the text of an edge by the name that the paths show.
func EdgeByName(name string) (EdgeText, bool) {
	for i := range kinds {
		if kinds[i].name == name {
			return EdgeKind(i).text(), true
		}
	}
	return EdgeText{}, false
}

// NodeView is one object with its edges.
type NodeView struct {
	Name     string     `json:"name"`
	Kind     string     `json:"kind"`
	ID       string     `json:"id"`
	TierZero bool       `json:"tier_zero"`
	Settings []string   `json:"settings,omitempty"`
	In       []NodeEdge `json:"in,omitempty"`
	Out      []NodeEdge `json:"out,omitempty"`
	InTotal  int        `json:"in_total"`
	OutTotal int        `json:"out_total"`
}

// NodeEdge is an edge as one of its two ends sees it.
type NodeEdge struct {
	Node  string   `json:"node"`
	Edge  string   `json:"edge"`
	Via   []string `json:"via,omitempty"`
	Needs []string `json:"needs,omitempty"`
}

const (
	defaultNodeEdges = 50
	maxNodeEdges     = 200
)

// flagNames has the settings in the order of the flags.
var flagNames = []string{
	"enabled", "no_preauth", "no_password_required", "reversible_password", "not_delegated", "unconstrained_delegation",
	"protocol_transition", "service_principal_name", "managed_password", "password_in_attribute", "admin_sd_holder", "high_value",
	"domain_controller", "read_only_domain_controller", "laps", "web_client", "smb_signing", "ldap_signing", "ldap_channel_binding",
	"acl_protected", "owner_rights", "owner_rights_inherited",
	"collected", "owner_rights_blocked", "blocks_inheritance", "policy_disabled", "reversible_passwords",
	"approval", "supplies_subject", "no_sid_extension", "logon_eku", "schannel_eku", "agent_eku", "any_purpose", "agent_signature",
	"subject_upn", "subject_dns", "published",
	"requester_san", "issues", "rpc_encryption", "no_sid_extension_ca", "web_http", "web_https_unbound", "agent_restrictions", "permissions_known",
	"owner_rights_control", "no_ntlm", "more_templates", "trusts_known",
}

// Node shows one object with its edges; direction is in, out, or empty for both. No category
// means all.
func (g *Graph) Node(ctx context.Context, name, direction string, categories []Category, limit int) (NodeView, error) {
	if direction != "" && direction != "in" && direction != "out" {
		return NodeView{}, fmt.Errorf("the direction has to be in or out, or empty for both")
	}
	i, err := g.Find(name)
	if err != nil {
		return NodeView{}, err
	}
	if limit <= 0 {
		limit = defaultNodeEdges
	}
	limit = min(limit, maxNodeEdges)
	o := g.nodes[i]
	v := NodeView{Name: o.label(), Kind: o.Kind.String(), ID: o.ID, TierZero: g.tierMembers()[i]}
	for at, name := range flagNames {
		if o.has(1 << at) {
			v.Settings = append(v.Settings, name)
		}
	}
	if direction != "out" {
		v.In, v.InTotal = g.nodeEdges(g.into(i), func(e *edge) int32 { return e.from }, categories, limit)
	}
	if direction != "in" {
		out := make([]int32, 0, g.out[i+1]-g.out[i])
		for at := g.out[i]; at < g.out[i+1]; at++ {
			out = append(out, at)
		}
		v.Out, v.OutTotal = g.nodeEdges(out, func(e *edge) int32 { return e.to }, categories, limit)
	}
	return v, ctx.Err()
}

// nodeEdges shows the first of these edges and counts all. Memberships go to the end: a
// group can have very many.
func (g *Graph) nodeEdges(edges []int32, end func(*edge) int32, categories []Category, limit int) ([]NodeEdge, int) {
	order := func(a, b int32) int {
		x, y := &g.edges[a], &g.edges[b]
		if order := compareBools(x.kind == EdgeMemberOf, y.kind == EdgeMemberOf); order != 0 {
			return order
		}
		if x.kind != y.kind {
			return int(x.kind) - int(y.kind)
		}
		if order := g.compare(end(x), end(y)); order != 0 {
			return order
		}
		return g.compareEdges(a, b)
	}
	var first []int32 // of all in this order; to sort very many takes long
	total := 0
	for _, at := range edges {
		if len(categories) > 0 && !slices.Contains(categories, kinds[g.edges[at].kind].category) {
			continue
		}
		total++
		if i, _ := slices.BinarySearchFunc(first, at, order); i < limit {
			first = slices.Insert(first[:min(len(first), limit-1)], i, at)
		}
	}
	var out []NodeEdge
	for _, at := range first {
		e := &g.edges[at]
		out = append(out, NodeEdge{Node: g.nodes[end(e)].label(), Edge: e.kind.String(), Via: g.through(e), Needs: e.open.Texts()})
	}
	return out, total
}

// Surface is the summary of a directory.
type Surface struct {
	Schema       string              `json:"schema"`
	Sources      []Source            `json:"sources"`
	Objects      map[string]int      `json:"objects"` // by kind, without those that the analysis adds
	Domains      []DomainView        `json:"domains"`
	Exposures    []Exposure          `json:"exposures"`
	Paths        []Path              `json:"paths"` // from the groups that hold every ordinary account
	PathsTotal   int                 `json:"paths_total"`
	Exposed      []Path              `json:"exposed"` // from other principals
	ExposedTotal int                 `json:"exposed_total"`
	Edges        map[string]EdgeText `json:"edges,omitempty"`
	Notes        []string            `json:"notes,omitempty"`
	NotAssessed  []string            `json:"not_assessed"`
	LeftOut      map[string]int      `json:"left_out,omitempty"` // on purpose, by the reason
	Cut          []string            `json:"cut,omitempty"`      // the limits that cut something
}

// DomainView is a domain with its settings; one that no export shows is missing.
type DomainView struct {
	Name              string `json:"name"`
	Collected         bool   `json:"collected"` // false: other objects only name it
	Quota             *int   `json:"machine_account_quota,omitempty"`
	LockoutThreshold  *int   `json:"lockout_threshold,omitempty"`
	MinPasswordLength *int   `json:"min_password_length,omitempty"`
	DCs               int    `json:"domain_controllers"`
}

// Exposure is a setting that makes the directory weaker, with the objects that have it.
type Exposure struct {
	Title string   `json:"title"`
	Count int      `json:"count"`
	Names []string `json:"names"` // the first ones, tier zero before the others
	Fix   string   `json:"fix"`
}

const (
	surfaceSchema = "artex.ad_surface.v1"
	maxExposed    = 5
	maxExamples   = 10
	maxListed     = 100 // sources and domains
	noteListed    = "only the first 100 sources and domains are shown"
)

// exposures are the settings to look for. What the exports do not show is no exposure.
var exposures = []struct {
	title, fix string
	has        func(g *Graph, i int32, o *Object) bool
}{
	{"computers that do not require SMB signing", "require SMB signing on all hosts", func(_ *Graph, _ int32, o *Object) bool {
		return o.Kind == KindComputer && o.usable() && o.is(FlagSMBSigning) == no
	}},
	{"domain controllers that do not require LDAP signing or channel binding", "require LDAP signing and LDAPS channel binding on all domain controllers",
		func(_ *Graph, _ int32, o *Object) bool { // no other computer has these settings
			return o.Kind == KindComputer && o.usable() && (o.is(FlagLDAPSigning) == no || o.is(FlagLDAPChannelBinding) == no)
		}},
	{"user accounts with a service principal name", fixPwd, func(_ *Graph, _ int32, o *Object) bool {
		return o.Kind == KindUser && o.usable() && o.has(FlagServiceName) && !o.has(FlagManagedPassword) && role(o.ID) != "502"
	}},
	{"accounts without Kerberos pre-authentication", kinds[EdgeASREPRoastable].fix, func(_ *Graph, _ int32, o *Object) bool {
		return o.account() && o.usable() && o.has(FlagNoPreauth)
	}},
	{"accounts that may have an empty password", "take PASSWD_NOTREQD away and set a password", func(_ *Graph, _ int32, o *Object) bool {
		return o.account() && o.usable() && o.has(FlagNoPassword)
	}},
	{"accounts with a password that is stored in a reversible form", "turn off reversible encryption for the account and change its password",
		func(_ *Graph, _ int32, o *Object) bool {
			return o.account() && o.usable() && o.has(FlagReversiblePassword)
		}},
	{"domains that store all passwords in a reversible form", "turn off reversible encryption in the password policy, and have all passwords changed",
		func(_ *Graph, _ int32, o *Object) bool { return o.Kind == KindDomain && o.has(FlagReversiblePasswords) }},
	{"accounts with a value in an attribute that is meant for a password", "clear the attribute, which others may be able to read, and change the password",
		func(_ *Graph, _ int32, o *Object) bool { return o.account() && o.has(FlagPasswordInAttribute) }},
	{"unconstrained delegation outside of domain controllers", kinds[EdgeUnconstrained].fix, func(g *Graph, i int32, o *Object) bool {
		return o.account() && o.usable() && o.has(FlagUnconstrained) && !g.isDC(i)
	}},
	{"domains where every account may create computer accounts", kinds[EdgeAddComputer].fix, func(_ *Graph, _ int32, o *Object) bool {
		return o.Kind == KindDomain && o.Numbers[numQuota] > 0
	}},
	{"domains without account lockout", "set a lockout threshold, and watch for failed logons", func(_ *Graph, _ int32, o *Object) bool {
		threshold, known := o.Numbers[numLockout]
		return o.Kind == KindDomain && known && threshold == 0
	}},
	{"web enrollment that takes a logon that was passed on", kinds[EdgeESC8].fix, func(_ *Graph, _ int32, o *Object) bool {
		return o.Kind == KindCA && o.has(FlagWebHTTP|FlagWebHTTPSUnbound)
	}},
}

// usable tells whether an account is not known to be disabled.
func (o *Object) usable() bool { return o.is(FlagEnabled) != no }

// isDC tells whether a computer is a domain controller. Not every export has the setting, so
// the groups count too.
func (g *Graph) isDC(i int32) bool {
	if g.nodes[i].has(FlagDC | FlagReadOnlyDC) {
		return true
	}
	for _, e := range g.edges[g.out[i]:g.out[i+1]] {
		if group := role(g.nodes[e.to].ID); e.kind == EdgeMemberOf && (group == ridDomainControllers || group == ridReadOnlyDCs) {
			return true
		}
	}
	return false
}

// Surface sums up what the exports show: settings, the ways from every ordinary account to
// tier zero, those of other principals, and what cannot be told from the exports.
func (g *Graph) Surface(ctx context.Context) (Surface, error) {
	s, err := g.search(ctx, Query{})
	if err != nil {
		return Surface{}, err
	}
	ways, err := s.ways()
	if err != nil {
		return Surface{}, err
	}
	others, err := s.exposed()
	if err != nil {
		return Surface{}, err
	}
	paths, err := s.show(ways, defaultPaths)
	if err != nil {
		return Surface{}, err
	}
	exposed, err := s.show(others, maxExposed)
	if err != nil {
		return Surface{}, err
	}
	maps.Copy(paths.Edges, exposed.Edges)
	out := Surface{
		Schema: surfaceSchema, Sources: append([]Source{}, g.src.Sources...), Objects: g.objects(), Domains: g.domains(), Exposures: s.exposures(),
		Paths: paths.Paths, PathsTotal: paths.Total, Exposed: exposed.Paths, ExposedTotal: exposed.Total, Edges: paths.Edges,
		Notes: exposed.Notes, NotAssessed: g.notAssessed(), LeftOut: maps.Clone(g.src.left), Cut: g.full,
	}
	if len(out.Sources) > maxListed || len(out.Domains) > maxListed {
		out.Sources = out.Sources[:min(maxListed, len(out.Sources))]
		out.Domains = out.Domains[:min(maxListed, len(out.Domains))]
		out.Notes = append(out.Notes, noteListed)
	}
	return out, ctx.Err()
}

func (g *Graph) objects() map[string]int {
	out := map[string]int{}
	for _, o := range g.nodes {
		if _, ok := g.src.index[o.ID]; ok {
			out[o.Kind.String()]++
		}
	}
	return out
}

func (g *Graph) domains() []DomainView {
	dcs := map[string]int{}
	var nodes []int32
	for i, o := range g.nodes {
		if o.Kind == KindDomain {
			nodes = append(nodes, int32(i))
		} else if o.Kind == KindComputer && g.isDC(int32(i)) {
			dcs[o.Domain]++
		}
	}
	slices.SortFunc(nodes, g.compare)
	out := []DomainView{}
	for _, i := range nodes {
		o := g.nodes[i]
		number := func(key string) *int {
			if n, ok := o.Numbers[key]; ok {
				return &n
			}
			return nil
		}
		out = append(out, DomainView{
			Name: o.label(), Collected: o.has(FlagCollected), Quota: number(numQuota), LockoutThreshold: number(numLockout),
			MinPasswordLength: number(numMinPassword), DCs: dcs[o.Name],
		})
	}
	return out
}

// exposures lists the weak settings, and for each class of template faults the templates
// that the starts can use.
func (s *search) exposures() []Exposure {
	out := []Exposure{}
	add := func(title, fix string, nodes []int32) {
		if len(nodes) == 0 {
			return
		}
		slices.SortFunc(nodes, func(i, j int32) int {
			if s.zero[i] != s.zero[j] {
				return compareBools(s.zero[j], s.zero[i])
			}
			return s.g.compare(i, j)
		})
		e := Exposure{Title: title, Count: len(nodes), Fix: fix}
		for _, i := range nodes[:min(maxExamples, len(nodes))] {
			e.Names = append(e.Names, s.g.nodes[i].label())
		}
		out = append(out, e)
	}
	for _, x := range exposures {
		var nodes []int32
		for i, o := range s.g.nodes {
			if x.has(s.g, int32(i), o) {
				nodes = append(nodes, int32(i))
			}
		}
		add(x.title, x.fix, nodes)
	}
	var templates [edgeCount][]int32
	for i, depth := range s.depth {
		if depth < 0 {
			continue
		}
		for _, e := range s.g.edges[s.g.out[i]:s.g.out[i+1]] {
			if kinds[e.kind].category == PKI && e.via >= 0 && s.g.nodes[e.via].Kind == KindTemplate {
				templates[e.kind] = append(templates[e.kind], e.via)
			}
		}
	}
	for kind, nodes := range templates {
		slices.Sort(nodes)
		class := strings.TrimPrefix(kinds[kind].name, "ADCS")
		add("certificate templates that a group of all users or all computers can use for "+class+", as far as the exports show", kinds[kind].fix, slices.Compact(nodes))
	}
	return out
}

// notAssessed says what the exports do not show, so that silence is not read as a good
// result.
func (g *Graph) notAssessed() []string {
	var rels [relCount]bool
	// certipy has the permissions of templates and certificate authorities, and no others.
	permissions := g.src.left[leftTierZero] > 0 && slices.ContainsFunc(g.src.Sources, func(s Source) bool { return s.Format == "bloodhound" })
	for _, r := range g.src.rels {
		rels[r.rel] = true
		permissions = permissions || r.rel.right() && g.src.objects[r.to].Kind < KindTemplate
	}
	entries := g.src.left[leftTierZero] > 0 || slices.Contains(rels[RelGenericAll:RelManageCertificates+1], true)
	pki, binding, mapping, policies, names, certipy := false, false, false, false, true, false
	// How many computers there are and for how many SMB signing is not known. The same for domain
	// controllers and LDAP, where one setting that is off is enough of an answer.
	var smb, ldap struct{ all, open int }
	for i, o := range g.nodes {
		_, hasBinding := o.Numbers[numBinding]
		_, hasMapping := o.Numbers[numMapping]
		pki = pki || o.Kind == KindTemplate || o.Kind == KindCA
		policies = policies || o.Kind == KindGPO
		names = names && (o.Kind != KindCA || o.is(FlagRequesterSAN) != unknown)
		certipy = certipy || strings.HasPrefix(o.ID, byTemplate)
		binding, mapping = binding || hasBinding, mapping || hasMapping
		if o.Kind != KindComputer || !o.usable() {
			continue
		}
		smb.all++
		if o.is(FlagSMBSigning) == unknown {
			smb.open++
		}
		if g.isDC(int32(i)) || o.Known&(FlagLDAPSigning|FlagLDAPChannelBinding) != 0 { // no other computer has these settings
			ldap.all++
			if all(o.is(FlagLDAPSigning), o.is(FlagLDAPChannelBinding)) == unknown {
				ldap.open++
			}
		}
	}
	smbSigning, ldapSigning := "SMB signing: the exports do not show it for any host", "LDAP signing and channel binding: the exports do not show them for any domain controller"
	if smb.open < smb.all {
		smbSigning = fmt.Sprintf("SMB signing: the exports do not show it for %d of %d computers", smb.open, smb.all)
	}
	if ldap.open < ldap.all {
		ldapSigning = fmt.Sprintf("LDAP signing and channel binding: the exports do not show both for %d of %d domain controllers", ldap.open, ldap.all)
	}
	out := []string{}
	for _, gap := range []struct {
		open bool
		text string
	}{
		{!permissions, "permissions of accounts, groups, containers and domains: the exports have none, so no way through them is found"},
		{entries, "deny entries in permissions: collectors do not export them, so a right that is shown can be taken away by one"},
		{policies, "sites: a policy that is linked to one also applies to the computers in it, domain controllers among them, and no link to a site is evaluated"},
		{!rels[RelMember], "memberships: the exports have none, so ways that need a member of two groups, or lead through a group, are missing"},
		{!rels[RelLocalAdmin] && !rels[RelRemoteDesktop] && !rels[RelDCOM] && !rels[RelPSRemote], "local groups of the hosts: the exports have none"},
		{!rels[RelSession], "sessions: the exports do not show who is logged on where"},
		{smb.all == 0 || smb.open > 0, smbSigning},
		{ldap.all == 0 || ldap.open > 0, ldapSigning},
		{!pki, "certificate services: the exports have no certificate authority and no template"},
		{pki && (!binding || !mapping), "certificate settings of the domain controllers: the exports do not show how strictly they bind a certificate to an account"},
		{certipy, "rights to change certificate templates: certipy leaves some of them out, so a template without such a way can still have one"},
		{!names, "ESC6: the exports do not show for every certificate authority whether it takes additional names from the requester"},
		{pki, "ESC12, ESC14 and ESC17: they depend on the hardware of a certificate authority, on explicit certificate mappings and on who trusts a server certificate, which the exports do not show"},
	} {
		if gap.open {
			out = append(out, gap.text)
		}
	}
	return out
}
