package cloudgraph

import (
	"cmp"
	"iter"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// azureView is what the exports of Azure and Entra ID say, indexed for the questions of the
// graph and of the ways between providers.
type azureView struct {
	*builder
	subjects map[string]azureSubject // by object ID
	home     map[string]bool         // the tenants of the exports
	roles    map[string]*azureRole   // by GUID, with the built-in ones
	template map[string]string       // of a directory role, by the ID that the tenant gives it
	groups   map[string][]string     // of a member
	inside   map[string][]string     // the members of a group
	owners   map[string][]string     // by the ID of what they own
	above    map[string][]string     // a principal and all groups that it is in
	below    map[string][]string     // a group and all that is in it
	grants   map[string][]*azureHeld // by scope
	bans     map[string][]*azureBan  // by scope
	top      string                  // the management group that surely has every subscription, when the tenant is known
	managed  []string                // the other management groups that scopes name
	rights   map[string]bool         // principals that hold something

	found      map[azureQuestion]answer
	hits       map[azureHit]answer
	conditions map[string][]azureClause

	things     map[string]map[string][]*azureThing // by type and by every scope above
	identities map[string]int32                    // nodes of user-assigned identities, by resource ID
	apps       map[string]azureApp                 // by application ID
	registered map[string]string                   // application IDs, by the object ID of the registration
	bots       map[string][]string                 // object IDs of the service principals, by application ID
	makers     map[string]azureMaker               // principals that create or change resources
	both       map[string][]string                 // the answers of partners
	controlled map[string]int32                    // nodes of the control of a scope
	worthy     map[int32]bool                      // nodes whose control gives something
	noted      map[[2]int32]bool                   // what is already explained as blocked
	clusters   map[string]*azureThing              // by resource ID
	trusts     map[string][]azureTrusts            // federated credentials by issuer, without a slash at the end
}

// azureHeld is a role assignment with its role. The role is nil when no definition is known.
type azureHeld struct {
	azureGrant
	role  *azureRole
	text  string
	admin bool // it surely gives the control of its scope, and so everything below
}

type azureBan struct {
	azureDeny
	who, except map[string]bool
	text        string
}

// azureThing is a resource that runs with an identity, or that is one.
type azureThing struct {
	node    int32
	scope   string
	runner  azureRunner
	cluster *azureCluster
	bans    []*azureBan // the deny assignments that matter for it, without those of management groups
}

// azureTrusts is a federated credential whose identity is known.
type azureTrusts struct {
	azureTrust
	identity int32
	outside  int32 // the node of the subject; -1 when a known AKS cluster is the issuer
	ground   int32
}

type azureMaker struct {
	answer answer
	ground int32
}

type azureQuestion struct {
	role      *azureRole
	condition string
	way       *azureWay
}

type azureHit struct {
	ban *azureBan
	way *azureWay
}

const (
	azureRoot     = "/"
	azureTenant   = "tenant"
	azureManaged  = "/providers/microsoft.management/managementgroups/"
	azureEveryone = "00000000-0000-0000-0000-000000000000"
)

var (
	azureMember    = kind{name: "group member", provider: Azure, allows: "Has everything that the group has.", fix: "Remove members that do not need the rights of the group."}
	azureContains  = kind{name: "contains", provider: Azure, allows: "Control of the whole is control of each part.", fix: "Limit who controls the whole."}
	azureRunsAs    = kind{name: "managed identity", provider: Azure, allows: "Code on the resource gets tokens for each of its identities.", fix: "Give the resource an identity that has only the rights that its code needs."}
	azureNodeRole  = kind{name: "kubelet identity", provider: Azure, weight: 1, allows: "Whoever controls the cluster runs code on its nodes, which get tokens for their identities.", fix: "Give the identities of the nodes no more than the right to pull images."}
	azureAdminList = kind{name: "aadProfile.adminGroupObjectIDs", provider: Azure, weight: 1, allows: "Members of the group administer the cluster.", needs: "The API server can be reached over the network.", fix: "Keep the group small, or use Azure RBAC with eligible roles."}
	azureGroupOwn  = kind{name: "group owner", provider: Azure, weight: 2, allows: "Changes the members of the group, also to itself.", needs: "The members are assigned, not computed by a rule.", fix: "Remove owners from groups that hold roles."}
	azureAppOwn    = kind{name: "application owner", provider: Azure, weight: 2, allows: "Adds credentials to the application, which then acts with all its rights.", fix: "Remove owners from applications with strong rights, or use a managed identity."}
	azureFederated = kind{name: "federated credential", provider: Azure, weight: 1, allows: "A token of the issuer for this subject gives a token of the identity.", fix: "Name the exact subject of a protected environment, and use one identity for each workload."}
	azureElevate   = kind{name: "Microsoft.Authorization/elevateAccess/action", provider: Azure, weight: 2, allows: "A Global Administrator becomes User Access Administrator of all subscriptions.", fix: "Keep few Global Administrators, and remove assignments at the root scope."}
)

var (
	azureRobotAdmin    = exposure{"An application or a managed identity administers a whole subscription, a management group or the tenant", "Give it a role with only the actions that it uses, on the resource groups that it uses."}
	azureWideMaker     = exposure{"An application or a managed identity is Contributor of a whole subscription or more", "Give it a role on the resource groups that it uses."}
	azureOrdinaryAdmin = exposure{"A group that Groups Administrators can change administers a subscription or more", "Give the role to a group that directory roles can be assigned to; only few administrators can change its members."}
	azureBroadTrust    = exposure{"A federated credential accepts tokens of many subjects", "Name the exact subject of a protected environment."}
	azureLocalAdmin    = exposure{"The local accounts of an AKS cluster are not known to be disabled", "Disable the local accounts, so that every access goes through Entra ID."}
	azureWeakens       = exposure{"A principal can change what protects the sign-in, the activation of roles or the devices of the tenant", "Give the role only as eligible, and the permission only to applications that need it."}
)

const (
	azureNoRole    = "Azure: some role assignments name a role whose definition is not in the exports; they were not evaluated. Export the role definitions."
	azureNoGroups  = "Azure: the exports do not say which subscriptions are below a management group; what is assigned there is shown as conditional for every subscription."
	azureNoWide    = "Azure: there is no role assignment above a subscription in the exports. Export them with the inherited ones."
	azureNoDenies  = "Azure: there are no deny assignments in the exports, so none were considered."
	azureNoEntra   = "Entra ID: there are no directory roles or application permissions in the exports; who administers the tenant is not known."
	azureNoBot     = "Entra ID: an application has owners or federated credentials, but its service principal is not in the exports. Export the service principals."
	azureNoMembers = "Entra ID: the members of some groups with rights are not in the exports."
	azureNoWeak    = "Azure: a condition lets somebody give only roles that are no administrators. What the holder can reach with these roles was not followed."
	azureNoPower   = "Entra ID: some assignments name a directory role that is neither known nor defined in the exports; they were not evaluated. Export the role definitions of the directory."
	azureSlash     = "Entra ID: the issuer of a federated credential and the one of an AKS cluster differ in the slash at the end. They were taken as the same, but Entra ID compares them exactly."
)

// azure adds everything that Azure RBAC and Entra ID decide.
func (b *builder) azure() {
	v := &azureView{
		builder: b, subjects: load[azureSubject](b.Collector, kindAzureSubject), home: map[string]bool{}, roles: map[string]*azureRole{}, template: map[string]string{},
		groups: map[string][]string{}, inside: map[string][]string{}, owners: map[string][]string{},
		above: map[string][]string{}, below: map[string][]string{}, grants: map[string][]*azureHeld{}, bans: map[string][]*azureBan{}, rights: map[string]bool{},
		found: map[azureQuestion]answer{}, hits: map[azureHit]answer{}, conditions: map[string][]azureClause{},
		things: map[string]map[string][]*azureThing{}, identities: map[string]int32{}, apps: load[azureApp](b.Collector, kindAzureApp), registered: map[string]string{},
		bots: map[string][]string{}, makers: map[string]azureMaker{}, both: map[string][]string{}, controlled: map[string]int32{}, worthy: map[int32]bool{}, noted: map[[2]int32]bool{},
		clusters: map[string]*azureThing{}, trusts: map[string][]azureTrusts{},
	}
	b.azureView = v
	for id, s := range v.subjects { // each of its assignments shows it
		s.Name = clean(s.Name, maxLabel)
		v.subjects[id] = s
	}
	v.tenants()
	held, entra := v.rules(), load[azureEntra](b.Collector, kindAzureEntra)
	for _, e := range entra {
		v.rights[e.Principal] = true
	}
	before := len(b.nodes)
	v.people()
	v.resources()
	if len(b.nodes) == before && len(held) == 0 && len(entra) == 0 {
		return
	}
	v.assignments(held)
	v.ownership()
	v.federation()
	v.directory(entra)
	v.tree()
	v.remarks(held, len(entra))
}

// tenants finds out which tenant the exports are of: managed identities and registrations
// always belong to it. Its root management group has the ID of the tenant as its name.
func (v *azureView) tenants() {
	for client, app := range inOrder(v.apps) {
		if app.ID != "" {
			v.registered[app.ID] = client
		}
	}
	for _, s := range v.subjects {
		if _, here := v.apps[s.App]; s.Tenant != "" && (here || s.Kind == azureManagedIdentity) {
			v.home[s.Tenant] = true
		}
	}
	if len(v.home) == 1 {
		for tenant := range v.home {
			v.top = azureManaged + tenant
		}
	}
}

// rules reads the roles, the role assignments and the deny assignments.
func (v *azureView) rules() []*azureHeld {
	defined := maps.Clone(azureBuiltin)
	for guid, role := range load[azureRole](v.Collector, kindAzureRole) {
		if len(role.Blocks) > 0 { // some lists have only the names of the roles
			defined[guid] = role
		}
		if role.Template != "" {
			v.template[guid] = role.Template
		}
	}
	for guid, role := range defined {
		role.Blocks = azureLower(role.Blocks)
		v.roles[guid] = &role
	}
	seen := map[string]bool{}
	scoped := func(scope string) string {
		if group, ok := strings.CutPrefix(scope, azureManaged); ok && group != "" && scope != v.top && !seen[scope] {
			seen[scope] = true
			v.managed = append(v.managed, scope)
		}
		return scope
	}
	var held []*azureHeld
	for _, g := range inOrder(load[azureGrant](v.Collector, kindAzureGrant)) {
		if g.Scope == "" || len(g.Scope) > maxKey || g.Principal == "" {
			continue
		}
		role := v.roles[g.Role]
		h := &azureHeld{azureGrant: g, role: role}
		name := cmp.Or(g.RoleName, g.Role)
		if role != nil {
			name = cmp.Or(role.Name, name)
		}
		h.text = "role assignment: " + clean(name, maxLabel) + " for " + cmp.Or(v.subjects[g.Principal].Name, g.Principal) + " on " + g.Scope
		held = append(held, h)
		v.grants[scoped(g.Scope)] = append(v.grants[g.Scope], h)
		v.rights[g.Principal] = true
	}
	for id, d := range inOrder(load[azureDeny](v.Collector, kindAzureDeny)) {
		if d.Scope == "" || len(d.Scope) > maxKey {
			continue
		}
		d.Blocks = azureLower(d.Blocks)
		ban := &azureBan{azureDeny: d, who: azureSet(d.Principals), except: azureSet(d.Except), text: "deny assignment " + cmp.Or(d.Name, path.Base(id)) + " on " + d.Scope}
		v.bans[scoped(d.Scope)] = append(v.bans[d.Scope], ban)
	}
	slices.Sort(v.managed)
	return held
}

func azureSet(list []string) map[string]bool {
	out := make(map[string]bool, len(list))
	for _, one := range list {
		out[one] = true
	}
	return out
}

// azureLower gives the blocks that allow something, with their actions in lower case, because
// Azure does not regard the case.
func azureLower(blocks []azureBlock) []azureBlock {
	lower := func(list []string) []string {
		out := make([]string, len(list))
		for i, one := range list {
			out[i] = strings.ToLower(one)
		}
		return out
	}
	var out []azureBlock
	for _, b := range blocks {
		if len(b.Actions)+len(b.DataActions) > 0 {
			out = append(out, azureBlock{lower(b.Actions), lower(b.NotActions), lower(b.DataActions), lower(b.NotDataActions), b.Condition})
		}
	}
	return out
}

// people adds the nodes of all principals, and who is in which group.
func (v *azureView) people() {
	for id := range inOrder(v.subjects) {
		v.principal(id)
	}
	for id, s := range inOrder(v.subjects) {
		if s.App != "" && s.Kind != azureUser && s.Kind != azureGroup {
			v.bots[s.App] = append(v.bots[s.App], id)
		}
	}
	for _, l := range inOrder(load[azureLink](v.Collector, kindAzureLink)) {
		if l.Owner {
			v.owners[l.Of] = append(v.owners[l.Of], l.Who)
			continue
		}
		v.groups[l.Who], v.inside[l.Of] = append(v.groups[l.Who], l.Of), append(v.inside[l.Of], l.Who)
		v.edge(v.principal(l.Who), v.principal(l.Of), &azureMember, false, v.ground("member of the group "+cmp.Or(v.subjects[l.Of].Name, l.Of)))
	}
}

// principal gives the node of a principal, also of one that only a reference names.
func (v *azureView) principal(object string) int32 {
	if object == "" {
		return -1
	}
	s := v.subjects[object]
	n := node{id: azureSubjectID(object), provider: Azure, kind: "principal", name: cmp.Or(s.Name, object), start: startRobot}
	switch s.Kind {
	case azureUser, azureGroup:
		n.kind, n.start = s.Kind, startPerson
	case azureServicePrincipal:
		n.kind = "service principal"
	case azureManagedIdentity:
		n.kind, n.place = "managed identity", azurePlace(s.Resource)
	}
	switch {
	case s.Disabled:
		n.start = startNone // nobody signs in with it
	case s.Tenant != "" && len(v.home) > 0 && !v.home[s.Tenant]:
		n.start = startOutside // whoever owns the application there
	}
	return v.node(n)
}

// azurePlace gives the subscription of a scope.
func azurePlace(scope string) string {
	if parts := strings.SplitN(scope, "/", 4); len(parts) > 2 && parts[1] == "subscriptions" {
		return parts[2]
	}
	return ""
}

// azureScopes gives a scope and all that are above it, the widest first. A part of a name is
// no scope: "app" is not above "app-prod". Real scopes have far fewer levels than the limit.
func azureScopes(scope string) []string {
	const levels = 16
	out := []string{azureRoot}
	for i, parts := 1, 0; i < len(scope) && len(out) < levels; i++ {
		if scope[i] == '/' {
			if parts++; parts%2 == 0 {
				out = append(out, scope[:i])
			}
		}
	}
	if scope != azureRoot {
		out = append(out, scope)
	}
	return out
}

// azureLevel says what a scope is. It is empty for a single resource.
func azureLevel(scope string) string {
	switch parts := strings.Count(scope, "/"); {
	case scope == azureRoot:
		return "root scope"
	case strings.HasPrefix(scope, azureManaged):
		return "management group"
	case strings.HasPrefix(scope, "/subscriptions/") && parts == 2:
		return "subscription"
	case strings.HasPrefix(scope, "/subscriptions/") && parts == 4 && strings.Contains(scope, "/resourcegroups/"):
		return "resource group"
	}
	return ""
}

// azureWide tells whether a scope is a subscription or more.
func azureWide(scope string) bool {
	level := azureLevel(scope)
	return level != "" && level != "resource group"
}

// upward gives a scope and all that surely are above it, the widest first.
func (v *azureView) upward(scope string) []string {
	out := azureScopes(scope)
	if v.top != "" && scope != v.top && (strings.HasPrefix(scope, "/subscriptions/") || strings.HasPrefix(scope, azureManaged)) {
		out = slices.Insert(out, 1, v.top)
	}
	return out
}

// over gives a scope and all that are above it, and whether they surely are. No export says
// which subscriptions a management group has.
func (v *azureView) over(scope string) iter.Seq2[string, answer] {
	return func(yield func(string, answer) bool) {
		for _, one := range v.upward(scope) {
			if !yield(one, yes) {
				return
			}
		}
		if !strings.HasPrefix(scope, "/subscriptions/") {
			return
		}
		const cost = 8
		for _, one := range v.managed {
			if !v.spend(cost) || !yield(one, unknown) {
				return
			}
		}
	}
}

// closure gives a principal and all that next leads to, in circles too. What it finds stays
// in memory, so it costs more than a comparison.
func (v *azureView) closure(known map[string][]string, first string, next func(string) []string) []string {
	if out, ok := known[first]; ok {
		return out
	}
	const cost = 64
	out, seen := []string{first}, map[string]bool{first: true}
	for i := 0; i < len(out); i++ {
		for _, one := range next(out[i]) {
			if !v.spend(1) {
				return out
			}
			if !seen[one] && v.spend(cost) {
				seen[one] = true
				out = append(out, one)
			}
		}
	}
	known[first] = out
	return out
}

func (v *azureView) groupsOf(who string) []string {
	return v.closure(v.above, who, func(id string) []string { return v.groups[id] })
}

// within tells whether a principal is a group or in it.
func (v *azureView) within(who, group string) bool {
	groups := v.groupsOf(who)
	return v.spend(1+len(groups)) && slices.Contains(groups, group)
}

func (v *azureView) members(who string) []string {
	return v.closure(v.below, who, func(id string) []string { return v.inside[id] })
}

// allowed tells whether a role assignment allows one action. What a block excludes counts
// for this block only, so another block or another role can still allow it.
func (v *azureView) allowed(role *azureRole, condition, action string, data bool) answer {
	out := no
	for i := range role.Blocks {
		if !v.spend(1) {
			return no
		}
		if v.covers(&role.Blocks[i], action, data) {
			out = max(out, all(v.met(role.Blocks[i].Condition, action), v.met(condition, action)))
		}
	}
	return out
}

func (v *azureView) covers(b *azureBlock, action string, data bool) bool {
	allow, not := b.Actions, b.NotActions
	if data {
		allow, not = b.DataActions, b.NotDataActions
	}
	match := func(pattern string) bool { return v.like(pattern, action) }
	return slices.ContainsFunc(allow, match) && !slices.ContainsFunc(not, match)
}

// allows tells whether a role assignment allows everything that a way needs. An open answer
// comes with its ground.
func (v *azureView) allows(h *azureHeld, w *azureWay) (answer, int32) {
	if h.role == nil {
		return no, 0
	}
	q := azureQuestion{h.role, h.Condition, w}
	out, ok := v.found[q]
	if !ok {
		out = yes
		for _, actions := range w.need {
			one := no
			for _, action := range actions {
				one = max(one, v.allowed(h.role, h.Condition, action, w.data))
			}
			out = min(out, one)
		}
		v.found[q] = out
	}
	if out == unknown {
		return out, v.open("Check the condition of this assignment or its role, which limits when it holds or which roles may be given.")
	}
	return out, 0
}

// forbids tells whether the actions of a deny assignment take a way away. When it denies
// only some of the actions that are each enough, that is open.
func (v *azureView) forbids(d *azureBan, w *azureWay) answer {
	hit := azureHit{d, w}
	out, ok := v.hits[hit]
	if !ok {
		for _, actions := range w.need {
			some, every := false, true
			for _, action := range actions {
				one := slices.ContainsFunc(d.Blocks, func(b azureBlock) bool { return v.covers(&b, action, w.data) })
				some, every = some || one, every && one
			}
			if every {
				out = yes
			} else if some {
				out = max(out, unknown)
			}
		}
		conditional := func(b azureBlock) bool { return b.Condition != "" }
		if d.Condition != "" || slices.ContainsFunc(d.Blocks, conditional) {
			out = min(out, unknown)
		}
		v.hits[hit] = out
	}
	return out
}

// banned tells whether a deny assignment is for a principal. For a group that has a member
// that it names, this is open: it holds for some and not for others.
func (v *azureView) banned(d *azureBan, who string) answer {
	groups := v.groupsOf(who)
	const cost = 8 // to look something up
	if !v.spend(cost * len(groups)) {
		return unknown
	}
	in := func(set map[string]bool) bool {
		return slices.ContainsFunc(groups, func(id string) bool { return set[id] })
	}
	switch {
	case in(d.except):
		return no
	case d.who[azureEveryone] || in(d.who):
		return yes
	case len(d.who) == 0:
		return unknown
	case len(v.inside[who]) > 0:
		for _, one := range d.Principals {
			if v.within(one, who) {
				return unknown
			}
		}
	}
	return no
}

// denied tells whether a deny assignment takes a way away from a principal, and which. With
// below, the question is about what lies below the scope.
func (v *azureView) denied(who string, w *azureWay, scope string, below bool) (answer, int32) {
	if len(v.bans) == 0 {
		return no, 0
	}
	out, by := no, ""
	for at, sure := range v.over(scope) {
		for _, d := range v.bans[at] {
			if !v.spend(1) {
				return unknown, 0
			}
			if d.OnlyHere && (below || at != scope) {
				continue
			}
			a := min(sure, v.forbids(d, w))
			if a > out {
				a = min(a, v.banned(d, who))
			}
			if a > out {
				out, by = a, d.text
			}
		}
	}
	if out == unknown {
		return out, v.open("Check whether this applies here: " + by)
	}
	return out, v.ground(by)
}

func azureBelow(group string) string {
	return "Check whether the subscription is below the management group " + path.Base(group) + "."
}

// azureClause is one part of a condition; all parts have to be met.
type azureClause struct {
	other []string // it is met by an action that one of these patterns does not match
	roles []string // or when only these roles are given; empty: something else
}

// met tells whether the condition of an assignment lets an action through. Decided are only
// the common forms: a part that is about other actions, and a list of the roles that may be
// given. With a list without a role of an administrator the action leads nowhere.
func (v *azureView) met(condition, action string) answer {
	if condition == "" {
		return yes
	}
	clauses, ok := v.conditions[condition]
	if !ok {
		clauses = azureClauses(condition)
		v.conditions[condition] = clauses
	}
	out := yes
	for _, c := range clauses {
		other := func(action string) bool {
			return slices.ContainsFunc(c.other, func(pattern string) bool { return !v.like(pattern, action) })
		}
		if other(action) {
			// The documentation does not say whether a limit on giving roles also holds for the
			// requests of Privileged Identity Management.
			if strings.HasSuffix(action, "schedulerequests/write") && !other(azureGrantAction) {
				out = min(out, unknown)
			}
			continue
		}
		out = min(out, unknown)
		if len(c.roles) > 0 && strings.HasPrefix(action, "microsoft.authorization/role") && !slices.ContainsFunc(c.roles, v.strong) {
			out = no
			v.note(azureNoWeak)
		}
	}
	return out
}

// strong tells whether a role is as good as an administrator, or not known.
func (v *azureView) strong(guid string) bool {
	role, ok := v.roles[guid]
	return !ok || slices.ContainsFunc(role.Blocks, func(b azureBlock) bool {
		return v.covers(&b, azureAll[0], false) || v.covers(&b, azureGrantAction, false)
	})
}

var (
	azureOther = regexp.MustCompile(`^(?:!|not\b)\s*\(?\s*actionmatches\s*\{\s*'([^']*)'\s*\}\s*\)?$`)
	azureLists = regexp.MustCompile(`^@request\s*\[[^\]]*:roledefinitionid\]\s*(?:foranyofanyvalues:)?guidequals\s*\{([^{}]*)\}$`)
)

func azureClauses(text string) []azureClause {
	const longest = 64 << 10
	if len(text) > longest {
		return []azureClause{{}}
	}
	var out []azureClause
	parts := azureCut(strings.ToLower(text), "and", "&&")
	for _, part := range parts {
		either := azureCut(part, "or", "||")
		var c azureClause
		var rest []string
		for _, one := range either {
			if m := azureOther.FindStringSubmatch(azureBare(one)); m != nil {
				c.other = append(c.other, m[1])
			} else {
				rest = append(rest, one)
			}
		}
		// Without brackets it is not certain what belongs together.
		if len(parts) > 1 && len(either) > 1 && azureBare(part) == strings.TrimSpace(part) {
			return []azureClause{{}}
		}
		if len(rest) == 1 && len(azureCut(rest[0], "or", "||")) == 1 {
			for _, one := range azureCut(rest[0], "and", "&&") {
				if m := azureLists.FindStringSubmatch(azureBare(one)); m != nil {
					c.roles = strings.FieldsFunc(m[1], func(r rune) bool { return r == ',' || r == ' ' || r == '\'' || r == '\t' || r == '\n' || r == '\r' })
				}
			}
		}
		out = append(out, c)
	}
	return out
}

// azureCut cuts a condition at an operator, a word or a sign, that stands outside of
// brackets and quotes.
func azureCut(s, word, sign string) []string {
	s = azureBare(s)
	inWord := func(i int) bool {
		return i >= 0 && i < len(s) && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= '0' && s[i] <= '9' || s[i] == '_')
	}
	var out []string
	from := 0
	azureOutside(s, func(i int) {
		switch end := i + len(word); {
		case i < from:
		case strings.HasPrefix(s[i:], sign):
			out, from = append(out, s[from:i]), i+len(sign)
		case strings.HasPrefix(s[i:], word) && !inWord(i-1) && !inWord(end):
			out, from = append(out, s[from:i]), end
		}
	})
	return append(out, s[from:])
}

// azureOutside visits the positions outside of brackets and quotes.
func azureOutside(s string, visit func(i int)) {
	depth, quoted := 0, false
	for i := range len(s) {
		switch c := s[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case strings.IndexByte("([{", c) >= 0:
			depth++
		case strings.IndexByte(")]}", c) >= 0:
			depth--
		case depth == 0:
			visit(i)
		}
	}
}

// azureBare takes away brackets around the whole. More than a few pairs are not usual.
func azureBare(s string) string {
	for range 8 {
		s = strings.TrimSpace(s)
		if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
			break
		}
		whole := true
		azureOutside(s[:len(s)-1], func(int) { whole = false })
		if !whole {
			break
		}
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// resources adds what runs with an identity, the identities themselves and the clusters.
func (v *azureView) resources() {
	for id := range inOrder(v.rights) {
		v.worthy[v.principal(id)] = true
	}
	for id := range inOrder(v.groups) {
		n := v.principal(id)
		v.worthy[n] = v.worthy[n] || slices.ContainsFunc(v.groupsOf(id), func(group string) bool { return v.rights[group] })
	}
	for id, s := range inOrder(v.subjects) {
		if s.Resource != "" {
			v.identities[s.Resource] = v.principal(id)
			v.register(azureIdentity, &azureThing{node: v.principal(id), scope: s.Resource})
		}
	}
	pools := map[string]bool{} // resource groups with a scale set
	for id, r := range inOrder(load[azureRunner](v.Collector, kindAzureRunner)) {
		shown := cmp.Or(azureShown[r.Kind][0], "resource")
		t := &azureThing{
			node:   v.node(node{id: azureSubjectID(id), provider: Azure, kind: shown, name: cmp.Or(r.Name, path.Base(id)), place: azurePlace(id), start: startWorkload}),
			scope:  id,
			runner: r,
		}
		identities := []int32{v.principal(r.Principal)}
		for _, identity := range r.Identities {
			identities = append(identities, v.identity(identity))
		}
		v.runs(t.node, identities, v.ground("identities of the "+shown+" "+id))
		v.register(r.Kind, t)
		if scopes := azureScopes(id); r.Kind == azureScaleSet && len(scopes) > 2 {
			pools[scopes[2]] = true
		}
	}
	for id, c := range inOrder(load[azureCluster](v.Collector, kindAzureCluster)) {
		t := &azureThing{
			node:  v.node(node{id: azureSubjectID(id), provider: Azure, kind: azureShown[azureAKS][0], name: cmp.Or(c.Name, path.Base(id)), place: azurePlace(id)}),
			scope: id, cluster: &c,
		}
		v.target(t.node)
		v.worthy[t.node] = true
		v.register(azureAKS, t)
		v.clusters[id] = t
		by := v.ground("identities of the nodes of the AKS cluster " + id)
		identities := []int32{v.principal(c.Kubelet)}
		for _, one := range c.AddOns {
			identities = append(identities, v.principal(one))
		}
		for _, n := range identities {
			v.edge(t.node, n, &azureNodeRole, false, by)
		}
		// Rights on the resource group of the nodes reach their identities, too.
		if group := "/subscriptions/" + azurePlace(id) + "/resourcegroups/" + c.NodeGroup; c.NodeGroup != "" && !pools[group] {
			nodes := &azureThing{
				node:  v.node(node{id: azureSubjectID(id) + ":nodes", provider: Azure, kind: azureShown[azureScaleSet][0], name: "nodes of " + cmp.Or(c.Name, path.Base(id)), place: azurePlace(id), start: startWorkload}),
				scope: group + "/providers/" + azureScaleSet + "/nodes",
			}
			v.register(azureScaleSet, nodes)
			v.runs(nodes.node, identities, by)
		}
		if c.Entra {
			for _, group := range c.Admins {
				v.edge(v.principal(group), t.node, &azureAdminList, false, v.ground("administrator group in the settings of the AKS cluster "+id))
			}
		}
		if !c.NoLocal {
			v.expose(&azureLocalAdmin, id)
		}
	}
}

// runs adds the identities that code on a resource can use.
func (v *azureView) runs(resource int32, identities []int32, by int32) {
	for _, n := range identities {
		v.edge(resource, n, &azureRunsAs, false, by)
		v.worthy[resource] = v.worthy[resource] || v.worthy[n]
	}
}

// identity gives the node of a user-assigned identity by its resource ID. The exports may
// know the identity only from the resource that uses it.
func (v *azureView) identity(resource string) int32 {
	n, ok := v.identities[resource]
	if !ok {
		n = v.node(node{id: azureSubjectID(resource), provider: Azure, kind: azureShown[azureIdentity][0], name: path.Base(resource), place: azurePlace(resource), start: startRobot})
		v.identities[resource] = n
		v.register(azureIdentity, &azureThing{node: n, scope: resource})
	}
	return n
}

// register makes a resource known under every scope above it.
func (v *azureView) register(kind string, t *azureThing) {
	ways := azureWays[kind]
	if t.node < 0 || ways == nil {
		return
	}
	if v.things[kind] == nil {
		v.things[kind] = map[string][]*azureThing{}
	}
	const cost = 32 // for the memory
	for at, sure := range v.over(t.scope) {
		if !v.spend(cost) {
			return
		}
		v.things[kind][at] = append(v.things[kind][at], t)
		if sure == yes {
			for _, d := range v.bans[at] {
				if (!d.OnlyHere || at == t.scope) && v.touches(d, ways) {
					t.bans = append(t.bans, d)
				}
			}
		}
	}
	if place := azurePlace(t.scope); place != "" {
		v.control("/subscriptions/" + place)
	}
}

// touches tells whether a deny assignment has to do with one of the ways.
func (v *azureView) touches(d *azureBan, ways []*azureWay) bool {
	return v.spend(1) && slices.ContainsFunc(ways, func(w *azureWay) bool { return v.forbids(d, w) != no })
}

// control gives the node that stands for the control of everything in a scope.
func (v *azureView) control(scope string) int32 {
	n, ok := v.controlled[scope]
	if !ok {
		level := azureLevel(scope)
		name := level
		if scope != azureRoot {
			name += " " + path.Base(scope)
		}
		n = v.node(node{id: azureControlID(scope), provider: Azure, kind: level, name: name, place: azurePlace(scope)})
		if azureWide(scope) {
			v.target(n)
		}
		v.controlled[scope], v.worthy[n] = n, true
	}
	return n
}

// assignments adds what the role assignments give.
func (v *azureView) assignments(held []*azureHeld) {
	for _, h := range held {
		if place := azurePlace(h.Scope); place != "" {
			v.control("/subscriptions/" + place)
		} else if azureLevel(h.Scope) != "" {
			v.control(h.Scope)
		}
		for _, w := range azureMakers {
			a, _ := v.allows(h, w)
			makes := func(who string) (ban answer) {
				if a > v.makers[who].answer {
					ban, _ = v.denied(who, w, h.Scope, true)
					if a := min(a, ban.not()); a > v.makers[who].answer {
						v.makers[who] = azureMaker{a, v.addGround(ground{w.kind.name + " through the " + h.text, a == unknown})}
					}
				}
				return ban
			}
			if makes(h.Principal) != no { // a member can be left out
				for _, one := range v.spared(h.Principal, h.Scope) {
					makes(one)
				}
			}
		}
	}
	for _, h := range held {
		if azureLevel(h.Scope) != "" {
			v.administers(h)
		}
	}
	v.definitions(held)
	doubts := map[string][]string{} // management groups with a deny assignment, by the type that it matters for
	for _, group := range v.managed {
		for _, kind := range azureTypes {
			if slices.ContainsFunc(v.bans[group], func(d *azureBan) bool { return !d.OnlyHere && v.touches(d, azureWays[kind]) }) {
				doubts[kind] = append(doubts[kind], group)
			}
		}
	}
	scopes := maps.Clone(v.grants)
	for scope := range v.controlled {
		scopes[scope] = v.grants[scope]
	}
	for scope, grants := range inOrder(scopes) {
		for _, kind := range azureTypes {
			var open int32
			if slices.ContainsFunc(doubts[kind], func(group string) bool { return group != scope }) {
				open = v.open("Check whether a deny assignment on a management group applies.")
			}
			v.reach(kind, scope, grants, open)
		}
	}
}

// administers adds the control of a whole scope.
func (v *azureView) administers(h *azureHeld) {
	who, subject := v.principal(h.Principal), v.subjects[h.Principal]
	robot := subject.Kind == azureServicePrincipal || subject.Kind == azureManagedIdentity
	for _, w := range azureControls {
		if a, _ := v.allows(h, w); a == no {
			continue
		}
		a := v.give(h, h.Principal, w, h.Scope, true, v.control(h.Scope))
		if a == no {
			continue
		}
		h.admin = a == yes
		if !h.admin || !azureWide(h.Scope) {
			return
		}
		if w == azureControls[0] || h.Role == azureAccessAdmin || h.Role == azureRBACAdmin {
			v.target(who)
		}
		if robot {
			v.expose(&azureRobotAdmin, h.text)
		}
		if subject.Assignable != nil && !*subject.Assignable {
			v.expose(&azureOrdinaryAdmin, h.text)
		}
		return
	}
	if a, _ := v.allows(h, azureEverything); a != no && robot && azureWide(h.Scope) {
		v.expose(&azureWideMaker, h.text)
	}
}

// reach adds the ways from the assignments at a scope to the resources of one type below it.
// Those that are alike have one node for all, so that many principals and many resources do
// not make an edge for each pair. A resource with a deny assignment of its own is looked at
// alone.
func (v *azureView) reach(kind, scope string, grants []*azureHeld, doubt int32) {
	things := v.things[kind][scope]
	if len(things) == 0 {
		return
	}
	var below int32
	if strings.HasPrefix(scope, azureManaged) && scope != v.top {
		below = v.open(azureBelow(scope))
	}
	denied := v.open("Check whether a deny assignment on the resource or above it applies.")
	control, controlled := v.controlled[scope]
	controlled = controlled && azurePlace(scope) != "" // the wider ones control the subscriptions
	var alike []*azureThing
	for _, t := range things {
		here := t.scope == scope
		if !here && !v.apart(t, scope) {
			alike = append(alike, t)
			continue
		}
		ways := azureWays[kind]
		if here {
			ways = slices.Concat(ways, azureControls)
		}
		for _, h := range grants {
			v.take(h, ways, t.scope, false, func(w *azureWay) (int32, answer) { return t.node, w.fit(t) }, below)
		}
		if controlled && !here {
			v.edge(control, t.node, &azureContains, false, denied)
		}
	}
	wide := doubt
	if azurePlace(scope) != "" {
		wide = 0 // here each assignment is compared with what is denied
	}
	all := map[string]int32{}
	class := func(w *azureWay) (int32, answer) {
		n, ok := all[w.set]
		if ok {
			return n, answerOf(n >= 0)
		}
		n = -1
		for _, t := range alike {
			fit := w.fit(t)
			if fit == no {
				continue
			}
			if n < 0 {
				n = v.node(node{
					id: "azure:all:" + kind + ":" + w.set + ":" + scope, provider: Azure, kind: "group of resources",
					name: strings.TrimSuffix(azureShown[kind][1]+" "+w.set, " ") + " in " + cmp.Or(azureLevel(scope), "resource") + " " + path.Base(scope), place: azurePlace(scope),
				})
			}
			v.edge(n, t.node, &azureContains, false, v.unsure(fit, w.unsure), below, wide)
			v.worthy[n] = v.worthy[n] || v.worthy[t.node]
		}
		all[w.set] = n
		return n, answerOf(n >= 0)
	}
	for _, h := range grants {
		if !h.admin {
			v.take(h, azureWays[kind], scope, true, class, 0)
		}
	}
	if controlled && len(alike) > 0 {
		n, _ := class(&azureWay{})
		if len(alike[0].bans) == 0 { // they all have the same ones
			denied = doubt
		}
		v.edge(control, n, &azureContains, false, denied)
	}
}

// apart tells whether a deny assignment between a scope and a resource makes the resource
// differ from the others below the scope.
func (v *azureView) apart(t *azureThing, scope string) bool {
	if len(t.bans) == 0 {
		return false
	}
	above := v.upward(scope)
	return slices.ContainsFunc(t.bans, func(d *azureBan) bool {
		return v.spend(1) && (d.OnlyHere || !slices.Contains(above, d.Scope))
	})
}

// take adds the surest way that an assignment gives. One is enough to show, so those that work
// for some of the resources only, or with another right, count when no way is certain.
func (v *azureView) take(h *azureHeld, ways []*azureWay, scope string, below bool, to func(w *azureWay) (int32, answer), more int32) {
	if !v.spend(len(ways)) {
		return
	}
	var plain, others []*azureWay
	for _, w := range ways {
		if a, _ := v.allows(h, w); a == no {
			continue
		}
		if w.set != "" || w.assign {
			others = append(others, w)
		} else {
			plain = append(plain, w)
		}
	}
	surest := func(who string) (pick *azureWay, sure answer) {
		for _, w := range plain {
			a, _ := v.allows(h, w)
			ban, _ := v.denied(who, w, scope, below)
			if a = min(a, ban.not()); pick == nil || a > sure {
				pick, sure = w, a
			}
			if sure == yes {
				break
			}
		}
		return pick, sure
	}
	pick, sure := surest(h.Principal)
	if pick != nil {
		n, _ := to(pick)
		v.give(h, h.Principal, pick, scope, below, n, more)
	}
	if sure == yes {
		return
	}
	if pick != nil && len(v.bans) > 0 { // a deny can leave a member another way than the others
		for _, who := range v.spared(h.Principal, scope) {
			if !v.spend(len(ways)) {
				return
			}
			if one, a := surest(who); a > sure {
				n, _ := to(one)
				v.give(h, who, one, scope, below, n, more)
			}
		}
	}
	for _, w := range others {
		n, fit := to(w)
		switch {
		case fit == no:
		case w.assign:
			for _, who := range v.partners(h.Principal) {
				v.share(h, who, w, scope, below, n, func(who string) int32 { return v.maker(who).ground }, more)
			}
		default:
			v.give(h, h.Principal, w, scope, below, n, v.unsure(fit, w.unsure), more)
		}
	}
}

// give adds the edge of one assignment and one way, or says what takes it away. It answers
// for the principal; members that a deny assignment leaves out get an edge of their own.
func (v *azureView) give(h *azureHeld, who string, w *azureWay, scope string, below bool, to int32, more ...int32) answer {
	return v.share(h, who, w, scope, below, to, func(string) int32 { return 0 }, more...)
}

// share is give with a ground that is not the same for everybody who gets an edge.
func (v *azureView) share(h *azureHeld, who string, w *azureWay, scope string, below bool, to int32, own func(who string) int32, more ...int32) answer {
	const cost = 128 // for the texts and the nodes
	a, open := v.allows(h, w)
	if a == no || to < 0 || !v.spend(cost) {
		return no
	}
	add := func(who string, by int32) {
		v.edge(v.principal(who), to, &w.kind, false, append([]int32{v.ground(h.text), open, by, own(who)}, more...)...)
	}
	ban, by := v.denied(who, w, scope, below)
	if ban == no {
		add(who, by)
		return a
	}
	if ban == yes {
		v.taken(who, w, to, by)
	} else {
		add(who, by)
	}
	for _, one := range v.spared(who, scope) {
		if rest, by := v.denied(one, w, scope, below); rest < ban {
			add(one, by)
		}
	}
	return min(a, ban.not())
}

// taken says once that a deny assignment takes a way away.
func (v *azureView) taken(who string, w *azureWay, to, by int32) {
	if pair := [2]int32{v.principal(who), to}; v.worthy[to] && !v.noted[pair] && len(v.noted) < maxBlocked {
		v.noted[pair] = true
		v.block(pair[0], to, &w.kind, by)
	}
}

// spared gives the members of a group that a deny assignment leaves out.
func (v *azureView) spared(who, scope string) []string {
	found := map[string]bool{}
	for at := range v.over(scope) {
		for _, d := range v.bans[at] {
			for _, one := range d.Except {
				for _, member := range v.members(one) {
					if !v.spend(1) {
						return nil
					}
					if member != who && v.within(member, who) {
						found[member] = true
					}
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// maker tells whether a principal can create or change a resource somewhere.
func (v *azureView) maker(who string) azureMaker {
	var out azureMaker
	for _, id := range v.groupsOf(who) {
		if m := v.makers[id]; v.spend(1) && m.answer > out.answer {
			out = m
		}
	}
	return out
}

// partners gives who has a right and can create resources as well: the principal, and the
// members of the group that can more surely.
func (v *azureView) partners(who string) []string {
	if out, ok := v.both[who]; ok {
		return out
	}
	var out []string
	sure := v.maker(who).answer
	if sure != no {
		out = append(out, who)
	}
	if sure != yes {
		for _, member := range v.members(who) {
			if v.maker(member).answer > sure {
				out = append(out, member)
			}
		}
	}
	v.both[who] = out
	return out
}

func (w *azureWay) fit(t *azureThing) answer {
	if w.fits == nil {
		return yes
	}
	return w.fits(t)
}

// unsure gives the open point of an answer that is unknown.
func (v *azureView) unsure(a answer, text string) int32 {
	if a != unknown {
		return 0
	}
	return v.open(text)
}

// definitions adds the principals that can change a custom role which they hold themselves.
func (v *azureView) definitions(held []*azureHeld) {
	writers, custom := map[string][]*azureHeld{}, map[string][]*azureHeld{}
	for _, h := range held {
		if h.admin {
			continue
		}
		if a, _ := v.allows(h, azureDefine); a != no {
			writers[h.Principal] = append(writers[h.Principal], h)
		}
		if h.role != nil && h.role.Custom && azureLevel(h.Scope) != "" {
			custom[h.Principal] = append(custom[h.Principal], h)
		}
	}
	// placed gives the scopes that cover every one where a custom role can be assigned, and those of
	// the role where a deny assignment is about changing roles.
	type place struct {
		cover  map[string]answer
		denied []string
	}
	places, ways := map[*azureRole]place{}, []*azureWay{azureDefine}
	placed := func(role *azureRole) place {
		if out, done := places[role]; done {
			return out
		}
		var out place
		for i, scope := range role.Scopes {
			next, denied := map[string]answer{}, false
			for at, sure := range v.over(scope) {
				if !v.spend(1) {
					return place{}
				}
				denied = denied || slices.ContainsFunc(v.bans[at], func(d *azureBan) bool { return v.touches(d, ways) })
				if i > 0 {
					sure = min(sure, out.cover[at])
				}
				next[at] = sure
			}
			out.cover = next
			if denied {
				out.denied = append(out.denied, scope)
			}
		}
		places[role] = out
		return out
	}
	// locked gives the scope of a custom role where a deny assignment takes the right to change it
	// away most surely, and what is open when another one does so on a second scope.
	locked := func(who string, role *azureRole) (ban answer, at string, more int32) {
		const cost = 16
		first := int32(0)
		for _, scope := range placed(role).denied {
			if !v.spend(cost) {
				break
			}
			one, by := v.denied(who, azureDefine, scope, true)
			if one != no && ban != no && by != first {
				more = v.open("Check whether each deny assignment on a scope of the custom role leaves the principal out.")
			}
			if one > ban {
				ban, at, first = one, scope, by
			}
		}
		return ban, at, more
	}
	// left tells whether an assignment gives the control of its scope once its role allows
	// everything: its condition stays, and so do the deny assignments there.
	owner := &azureRole{Blocks: []azureBlock{{Actions: []string{"*"}}}}
	left := func(who string, h *azureHeld) answer {
		out, full := no, &azureHeld{azureGrant: h.azureGrant, role: owner}
		for _, w := range azureControls {
			a, _ := v.allows(full, w)
			ban, _ := v.denied(who, w, h.Scope, true)
			out = max(out, min(a, ban.not()))
		}
		if ban, _ := v.denied(who, azureEverything, h.Scope, true); out == no && ban != yes {
			return unknown // it cannot give roles there, but do other things
		}
		return out
	}
	// change adds what a principal can do with the rights in writing to the roles in list. A role
	// is often assigned on many scopes, so the rights are compared once for each role, and only
	// the surest one is used.
	change := func(who string, writing, list []*azureHeld) {
		if len(writing) == 0 {
			return
		}
		type choice struct {
			use  []*azureHeld
			at   string // where to look for a deny, when it is not the scope of the right
			more int32
		}
		picked := map[*azureRole]choice{}
		for _, h := range list {
			reach := func(writer *azureHeld) answer {
				if len(h.role.Scopes) == 0 {
					return unknown
				}
				return placed(h.role).cover[writer.Scope]
			}
			pick, done := picked[h.role]
			if !done {
				var best *azureHeld
				var ban answer
				sure := no
				ban, pick.at, pick.more = locked(who, h.role)
				for _, writer := range writing {
					if !v.spend(1) {
						return
					}
					a := reach(writer)
					if a == no {
						continue
					}
					if len(h.role.Scopes) == 0 {
						ban, _ = v.denied(who, azureDefine, writer.Scope, true)
					}
					if ban == yes { // a member can be left out
						pick.use = append(pick.use, writer)
						continue
					}
					can, _ := v.allows(writer, azureDefine)
					if a = min(a, can, ban.not()); a > sure {
						best, sure = writer, a
					}
					if sure == yes {
						pick.use = nil
						break
					}
				}
				if best != nil {
					pick.use = append(pick.use, best)
				}
				picked[h.role] = pick
			}
			if len(pick.use) == 0 {
				continue
			}
			to := v.control(h.Scope)
			for _, writer := range pick.use {
				if !v.spend(1) {
					return
				}
				var open int32
				can, when := v.allows(writer, azureDefine)
				if can = min(can, reach(writer)); reach(writer) == unknown {
					open = v.open("Check whether the right covers every scope where the custom role can be assigned.")
				}
				// add asks for one principal by itself. A member gets an edge only when it is surer than
				// what the group has.
				add := func(one, at string, more int32, group answer) (sure answer, by int32) {
					const cost = 128 // for the texts and the nodes
					ban, by := v.denied(one, azureDefine, cmp.Or(at, writer.Scope), true)
					rest := left(one, h)
					if rest == no {
						_, by = v.denied(one, azureEverything, h.Scope, true)
					}
					if sure = min(can, rest, ban.not()); sure > group && v.spend(cost) {
						limit := v.unsure(rest, "Check what the condition of the assignment and the deny assignments on its scope leave of a role that allows everything.")
						v.edge(v.principal(one), to, &azureDefine.kind, false, v.ground(writer.text), when, by, v.ground(h.text), open, more, limit)
					}
					return sure, by
				}
				sure, by := add(who, pick.at, pick.more, no)
				if sure == yes {
					continue
				}
				if sure == no {
					const cost = 512 // for the texts and the lists of members
					if !v.spend(cost) {
						return
					}
					v.taken(who, azureDefine, to, by)
				}
				for _, one := range slices.Concat(v.spared(who, cmp.Or(pick.at, writer.Scope)), v.spared(who, h.Scope)) {
					_, at, more := locked(one, h.role)
					add(one, at, more, sure)
				}
			}
		}
	}
	for id, list := range inOrder(writers) {
		for _, group := range v.groupsOf(id) {
			if !v.spend(1) {
				return
			}
			change(id, list, custom[group])
		}
	}
	for id, list := range inOrder(custom) {
		for _, group := range v.groupsOf(id)[1:] {
			if !v.spend(1) {
				return
			}
			change(id, writers[group], list)
		}
	}
}

// credentials tells whether a service principal takes credentials that administrators and
// owners of applications add, and what is open about it.
func (v *azureView) credentials(object string) (bool, int32) {
	s := v.subjects[object]
	_, here := v.apps[s.App]
	switch {
	case s.Kind != azureServicePrincipal || s.Disabled:
		return false, 0
	case here || v.home[s.Tenant]:
		return true, 0
	case s.Tenant == "":
		return true, v.open("Check whether the service principal is an application of this tenant; a managed identity takes no credentials.")
	}
	return true, v.open("Check whether the application is registered in another tenant and locks its credentials.")
}

// ownership adds what the owners of groups, service principals and applications can do.
func (v *azureView) ownership() {
	const cost = 4
	for of, owners := range inOrder(v.owners) {
		var from []int32
		for _, owner := range owners {
			from = append(from, v.principal(owner))
		}
		own := func(object string, k *kind, what string, open int32) {
			to, by := v.principal(object), v.ground("owner of the "+what)
			for _, n := range from {
				if !v.spend(cost) {
					return
				}
				v.edge(n, to, k, false, by, open)
			}
		}
		switch s := v.subjects[of]; s.Kind {
		case azureGroup:
			own(of, &azureGroupOwn, "group "+cmp.Or(s.Name, of), 0)
		case azureServicePrincipal:
			if ok, open := v.credentials(of); ok {
				own(of, &azureAppOwn, "service principal "+cmp.Or(s.Name, of), open)
			}
		case azureManagedIdentity: // it takes no credentials
		default:
			client := cmp.Or(v.registered[of], of)
			for _, object := range v.applications(client) {
				own(object, &azureAppOwn, "application "+cmp.Or(v.apps[client].Name, client), 0)
			}
		}
	}
}

// applications gives the service principals through which an application of this tenant acts.
func (v *azureView) applications(client string) []string {
	if len(v.bots[client]) == 0 {
		v.note(azureNoBot)
	}
	const cost = 16 // to look something up
	var out []string
	for _, object := range v.bots[client] {
		if v.spend(cost) && !v.subjects[object].Disabled {
			out = append(out, object)
		}
	}
	return out
}

// azureIssuer writes an issuer so that a slash at its end makes no difference.
func azureIssuer(issuer string) string { return strings.TrimRight(issuer, "/") }

// self gives the object ID that a federated credential for a managed identity names. Its
// issuer is the tenant itself, so the subject is a principal of the exports or of their tenant.
func (v *azureView) self(issuer, subject string) string {
	tenant, ours := strings.CutPrefix(strings.ToLower(issuer), "login.microsoftonline.com/")
	tenant, _, _ = strings.Cut(tenant, "/")
	object := strings.ToLower(subject)
	if _, known := v.subjects[object]; ours && (known || v.home[tenant]) {
		return object
	}
	return ""
}

// federation adds the subjects of other token issuers that an identity trusts.
func (v *azureView) federation() {
	issuers := map[string]string{}
	for _, t := range v.clusters {
		issuers[azureIssuer(t.cluster.Issuer)] = t.cluster.Issuer
	}
	for key, t := range inOrder(load[azureTrust](v.Collector, kindAzureTrust)) {
		if t.Issuer == "" || t.Owner == "" {
			continue
		}
		var identities []int32
		if strings.Contains(t.Owner, "/") {
			identities = append(identities, v.identity(t.Owner))
		} else {
			for _, object := range v.applications(cmp.Or(v.registered[t.Owner], t.Owner)) {
				identities = append(identities, v.principal(object))
			}
		}
		subject := cmp.Or(t.Subject, t.Matching)
		by := v.ground("federated credential " + cmp.Or(t.Name, key) + " of " + t.Owner + ": issuer " + t.Issuer + ", subject " + subject)
		if strings.Contains(t.Matching, "*") || strings.HasSuffix(t.Subject, ":pull_request") {
			v.expose(&azureBroadTrust, cmp.Or(t.Name, key)+" of "+t.Owner)
		}
		issuer, outside, open := azureIssuer(t.Issuer), int32(-1), int32(0)
		if object := v.self(issuer, t.Subject); object != "" {
			outside = v.principal(object)
			if v.subjects[object].Kind != azureManagedIdentity {
				open = v.open("Check whether the subject is a managed identity: of its own tokens Entra ID takes no others here.")
			}
		} else if of, known := issuers[issuer]; !known {
			outside = v.node(node{id: "azure:outside:" + issuer + " " + subject, provider: Azure, kind: "external identity", name: cmp.Or(subject, "a subject that the export does not name"), place: issuer, start: startOutside})
		} else if of != t.Issuer {
			v.note(azureSlash)
		}
		if subject == "" {
			open = v.open("Check which subject the federated credential accepts.")
		}
		for _, n := range identities {
			v.edge(outside, n, &azureFederated, false, by, open)
			v.trusts[issuer] = append(v.trusts[issuer], azureTrusts{azureTrust: t, identity: n, outside: outside, ground: by})
		}
	}
}

// azureDirectory has what decides who controls the objects of the tenant.
type azureDirectory struct {
	*azureView
	tenant    int32
	allApps   int32                   // stands for the applications
	allGroups int32                   // for the groups that directory roles cannot be given to
	allUsers  int32                   // for the users that no directory role protects
	resets    map[string]int32        // for the users that one role can reset, by the role
	holds     map[string][]azureEntra // directory roles by principal
	guards    map[string]bool         // owners of groups that directory roles can be given to
}

// directory adds what directory roles and application permissions give.
func (v *azureView) directory(entra map[string]azureEntra) {
	if len(entra) == 0 {
		return
	}
	d := &azureDirectory{
		azureView: v, tenant: v.node(node{id: azureControlID(azureTenant), provider: Azure, kind: "tenant", name: "Entra ID tenant"}),
		allApps:   v.objects("applications", "applications of the tenant"),
		allGroups: v.objects("groups", "groups that directory roles cannot be given to"),
		allUsers:  v.objects("users", "users without a protected directory role"),
		resets:    map[string]int32{}, holds: map[string][]azureEntra{}, guards: map[string]bool{},
	}
	var held []azureEntra
	for _, e := range inOrder(entra) {
		if !e.Permission {
			e.Role = cmp.Or(v.template[e.Role], e.Role)
			d.holds[e.Principal] = append(d.holds[e.Principal], e)
		}
		held = append(held, e)
	}
	for id, owners := range v.owners {
		if v.subjects[id].Kind == azureGroup && d.ordinary(id) == no {
			for _, owner := range owners {
				d.guards[owner] = true
			}
		}
	}
	v.target(d.tenant)
	v.edge(d.tenant, v.control(azureRoot), &azureElevate, false)
	for _, n := range []int32{d.allApps, d.allGroups, d.allUsers} {
		v.edge(d.tenant, n, &azureContains, false)
	}
	// Only an administrator of the tenant controls what is protected.
	part := func(whole int32, id string, a answer, open string) {
		if a == no {
			whole = d.tenant
		}
		v.edge(whole, v.principal(id), &azureContains, false, v.unsure(a, open))
	}
	for id, s := range inOrder(v.subjects) {
		if ok, open := v.credentials(id); ok {
			v.edge(d.allApps, v.principal(id), &azureContains, false, open)
		}
		switch s.Kind {
		case azureGroup:
			part(d.allGroups, id, d.ordinary(id), azureOpenGroup)
		case azureUser:
			part(d.allUsers, id, d.resettable(id, nil), azureOpenReset)
		}
	}
	for _, e := range held {
		d.assignment(e)
	}
}

// objects adds a node that stands for many objects of the tenant.
func (v *azureView) objects(id, name string) int32 {
	return v.node(node{id: "azure:all:" + id, provider: Azure, kind: "group of objects", name: name})
}

const (
	azureOpenReset = "Check whether the user has a directory role that protects against a reset."
	azureOpenGroup = "Check whether directory roles can be given to the group, which protects its members."
)

// ordinary tells whether directory roles cannot be given to a group, so that more than the
// few who manage these roles can change its members.
func (d *azureDirectory) ordinary(group string) answer {
	switch a := d.subjects[group].Assignable; {
	case a == nil && len(d.holds[group]) == 0:
		return unknown
	case a == nil || *a:
		return no
	}
	return yes
}

// resettable tells whether those who reset passwords can do it for this user. Directory
// roles protect a user, except for a few weak ones and those in also. So does a group that
// directory roles can be given to. A role in Azure does not.
func (d *azureDirectory) resettable(user string, also []string) answer {
	out := yes
	if len(d.holds) == 0 {
		out = unknown
	}
	if d.guards[user] || d.subjects[user].Disabled {
		return no
	}
	for _, id := range d.groupsOf(user) {
		if a := d.subjects[id].Assignable; a != nil && *a {
			return no
		}
		for _, e := range d.holds[id] {
			switch {
			case !d.spend(4):
				return unknown
			case azureUnprotected[e.Role] || slices.Contains(also, e.Role):
			case e.Eligible:
				out = min(out, unknown)
			default:
				return no
			}
		}
	}
	return out
}

// usersFor gives the node of the users that a role can reset. Most users have no directory
// role, and they are the same for all of these roles.
func (d *azureDirectory) usersFor(role string, p *azurePower) int32 {
	if len(p.resets) == 0 {
		return d.allUsers
	}
	n, ok := d.resets[role]
	if !ok {
		n = d.objects("users:"+role, "users that a "+p.kind.name+" can reset")
		d.resets[role] = n
		d.edge(n, d.allUsers, &azureContains, false)
		for id, s := range inOrder(d.subjects) {
			if a := d.resettable(id, p.resets); s.Kind == azureUser && a != no && d.resettable(id, nil) == no {
				d.edge(n, d.principal(id), &azureContains, false, d.unsure(a, azureOpenReset))
			}
		}
	}
	return n
}

// assignment adds what one directory role or permission gives. Of a role that the table does
// not have, the definition decides.
func (d *azureDirectory) assignment(e azureEntra) {
	who := " for " + cmp.Or(d.subjects[e.Principal].Name, e.Principal)
	if e.Permission {
		if p := azurePermissions[e.Role]; p != nil && (e.Scope == "" || strings.EqualFold(e.Scope, azureGraphResource)) {
			d.lead(e, p, yes, "application permission: "+p.kind.name+who)
		}
		return
	}
	if e.Scope != "" && e.Scope != azureRoot {
		who += " on " + e.Scope
	}
	role := d.roles[e.Role]
	if p := azureRoles[e.Role]; p != nil {
		d.lead(e, p, yes, "directory role assignment: "+p.kind.name+who)
	} else if role != nil {
		for i := range azureActions {
			p, a := &azureActions[i], no
			for _, action := range p.actions {
				a = max(a, d.allowed(role, "", action, false))
			}
			if a != no {
				d.lead(e, p, a, "directory role assignment: "+cmp.Or(role.Name, e.Role)+who)
			}
		}
	} else if _, weak := azureUnprotected[e.Role]; !weak {
		d.note(azureNoPower)
	}
}

// lead adds the edges of one power that an assignment gives.
func (d *azureDirectory) lead(e azureEntra, p *azurePower, sure answer, text string) {
	if p.weaken {
		d.expose(&azureWeakens, text)
		if !p.groups {
			return
		}
	}
	var limits []int32
	limit := func(is bool, text string) {
		if is {
			limits = append(limits, d.open(text))
		}
	}
	limit(e.Eligible, "Check who approves the activation of the role; the principal is only eligible for it.")
	limit(e.Condition || sure == unknown, "Check the condition of the role.")
	limit(e.Permission && e.Scope == "", "Check whether it is a permission of Microsoft Graph.")
	limit(!e.Permission && e.Scope == "", "Check whether the role is limited to a part of the tenant.")
	from := d.principal(e.Principal)
	if (p.counts || p.tenant && p.open == "") && len(limits) == 0 && (e.Permission || e.Scope == azureRoot) {
		d.target(from)
		if e.Permission {
			d.expose(&azureRobotAdmin, text)
		}
	}
	limit(!p.openTenant && p.open != "", p.open)
	unit := strings.HasPrefix(e.Scope, "/administrativeunits/")
	limit(unit, "Check who is in the administrative unit: the role is limited to it.")
	give := func(to, open int32) {
		d.edge(from, to, &p.kind, false, append([]int32{d.ground(text), open}, limits...)...)
	}
	switch {
	case unit:
		if p.groups {
			give(d.allGroups, 0)
		}
		if p.users || p.tenant && !p.openTenant {
			give(d.usersFor(e.Role, p), 0)
		}
	case !e.Permission && e.Scope != "" && e.Scope != azureRoot:
		d.single(strings.TrimPrefix(e.Scope, "/"), p, give)
	default:
		if p.tenant {
			var open int32
			if p.openTenant {
				open = d.open(p.open)
			}
			give(d.tenant, open)
		}
		if p.apps {
			give(d.allApps, 0)
		}
		if p.groups {
			give(d.allGroups, 0)
		}
		if p.users {
			give(d.usersFor(e.Role, p), 0)
		}
	}
}

// single adds what a directory role gives that is limited to one object.
func (d *azureDirectory) single(object string, p *azurePower, give func(to, open int32)) {
	objects := []string{object}
	if client := d.registered[object]; client != "" {
		objects = d.applications(client)
	}
	for _, id := range objects {
		if ok, open := d.credentials(id); p.apps && ok {
			give(d.principal(id), open)
		}
		kind := d.subjects[id].Kind
		if a := d.ordinary(id); p.groups && kind == azureGroup && a != no {
			give(d.principal(id), d.unsure(a, azureOpenGroup))
		}
		if a := d.resettable(id, p.resets); p.users && kind == azureUser && a != no {
			give(d.principal(id), d.unsure(a, azureOpenReset))
		}
	}
}

// tree joins the control of the wide scopes with that of what is below them.
func (v *azureView) tree() {
	root, rooted := v.controlled[azureRoot]
	top, topped := v.controlled[v.top]
	const cost = 4
	var others, open []int32 // the control of the management groups that nobody can place
	for _, group := range v.managed {
		if n, ok := v.controlled[group]; ok {
			others, open = append(others, n), append(open, v.open(azureBelow(group)))
		}
	}
	for scope, n := range inOrder(v.controlled) {
		if !azureWide(scope) || scope == azureRoot {
			continue
		}
		if rooted {
			v.edge(root, n, &azureContains, false)
		}
		if topped {
			v.edge(top, n, &azureContains, false)
		}
		if azurePlace(scope) == "" {
			continue
		}
		for i, group := range others {
			if !v.spend(cost) {
				return
			}
			v.edge(group, n, &azureContains, false, open[i])
		}
	}
}

// remarks says what the exports do not have.
func (v *azureView) remarks(held []*azureHeld, entra int) {
	when := func(b bool, text string) {
		if b {
			v.note(text)
		}
	}
	when(slices.ContainsFunc(held, func(h *azureHeld) bool { return h.role == nil }), azureNoRole)
	when(len(v.managed) > 0, azureNoGroups)
	wide := func(h *azureHeld) bool { return azureWide(h.Scope) && azurePlace(h.Scope) == "" }
	when(len(held) > 0 && !slices.ContainsFunc(held, wide), azureNoWide)
	when(len(held) > 0 && len(v.bans) == 0, azureNoDenies)
	when(entra == 0, azureNoEntra)
	for id := range v.rights {
		when(v.subjects[id].Kind == azureGroup && len(v.inside[id]) == 0, azureNoMembers)
	}
}
