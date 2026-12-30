package cloudgraph

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// awsView is what the exports say about AWS, prepared for questions. The ways between
// providers use it too.
type awsView struct {
	b        *builder
	subjects map[string]*awsSubject // by ARN
	names    map[string]*awsSubject // by account, kind and name
	order    []*awsSubject          // whose rights are evaluated
	accounts map[string]*awsAccount
	policies map[string]awsPolicy
	managed  map[string]awsManaged    // the same, prepared
	holders  map[string][]*awsSubject // who has a managed policy
	units    map[string]awsUnit
	guards   map[string]awsGuard
	profiles map[string]string // the role of an instance profile, by its ARN and by account and name
	profiled map[string]bool   // the roles that are in one, by ARN
	issuers  map[string]awsIssuer
	clusters map[string]awsCluster
	direct   map[string][]*awsSubject // the roles whose trust policy names an identity, by its ARN
	limited  []*awsSubject            // roles that everyone may assume whom a condition admits
	tokens   map[string][]*awsSubject // the roles that accept tokens of an issuer
	classes  map[string]int32
	masks    map[string]awsMask
	guarded  map[string][]*awsRule // the statements of organization policies, by ID
	texts    map[awsReason]int32
	fresh    map[string]awsNames // names for new resources, by the patterns that they have to pass
	widening map[awsChange]awsVerdict

	// clusterRights are the principals that can make themselves administrators of an EKS cluster.
	clusterRights []awsClusterRight
}

type awsClusterRight struct {
	from     int32
	cluster  string // ARN
	verified bool
	grounds  []int32
}

// awsSubject is an identity whose rights are evaluated: a user, a role, a group, or the
// administrator of an account, which stands for all that can be made there.
type awsSubject struct {
	arn, partition, account, kind, name, id string
	node                                    int32
	own                                     awsIdentity
	groups                                  []*awsSubject

	inline, attached, shared []*awsRule // of its own policies, and of its groups
	rules                    []*awsRule // all of them
	holds                    awsMask    // the actions that they allow for something
	denies                   bool       // one of them takes something away
	limit                    *awsLimit
	levels                   []awsLevel
	decided                  map[int][]awsDecision // answers of the policy simulator, by action
	gone                     []string              // the managed policies that a change has detached
	trust                    []*awsRule

	wide    bool // has every right that the organization leaves to the account
	literal bool // has every right
	strong  bool // can get them
	service bool // a service-linked role, which only its service can use
	locked  bool // a role of IAM Identity Center, which only AWS can change
}

// awsManaged are the statements of a managed policy. Without a readable document they are not
// all known.
type awsManaged struct {
	rules []*awsRule
	known bool
}

// awsLimit is a permissions boundary.
type awsLimit struct {
	name, arn string
	rules     []*awsRule
	missing   bool
}

// open tells whether the boundary allows everything, so that it limits nothing.
func (l *awsLimit) open(v *awsView, s *awsSubject) bool {
	return !l.missing && v.everything(l.rules, s).answer == yes
}

// awsLevel is what the organization attaches to the account or to a unit above it.
type awsLevel struct {
	name     string
	rules    []*awsRule // of service control policies
	resource []*awsRule // of resource control policies
	complete bool       // all service control policies of this level are known
}

type awsAccount struct {
	id, partition         string
	control               *awsSubject
	users, groups, roles  *awsFamily
	open                  *awsFamily // the roles that a permission in the account can change
	policies, saml        *awsFamily
	clusters              []string
	things                map[string]*awsFamily   // what runs with a role, by service and type
	served                map[string][]*awsFamily // the roles that a service may assume
	trusting              []*awsFamily            // the roles anywhere that trust the whole account
	chosen                *awsFamily              // the same when the trust depends on who asks
	levels                []awsLevel
	admins                []*awsSubject          // the users and roles that have every right which the organization leaves
	led                   map[string][]awsMember // of the things, those that run with the role of such an administrator
	management, populated bool
}

// awsFamily is a set of things that a permission can name with one pattern.
type awsFamily struct {
	name, pattern string
	members       []awsMember // by ARN
	open          []awsReason // what the trust of all of them demands and nobody knows
	unprofiled    bool        // roles without a known instance profile
	account       string      // of the members
}

type awsMember struct {
	arn  string
	node int32
	who  *awsSubject // the identity, or the one that it runs with
	also []awsReason // what the edge to it rests on as well
}

var (
	awsDoAssume = awsAction("sts:AssumeRole")
	awsDoTag    = awsAction("sts:TagSession")
	awsDoToken  = awsAction("sts:AssumeRoleWithWebIdentity")
	awsDoSAML   = awsAction("sts:AssumeRoleWithSAML")
	awsDoPass   = awsPassRole[0][0].action
	awsDoWrite  = awsSelfPolicy.steps[0][0].action
	awsDoErase  = awsAction("iam:DeletePolicyVersion")

	awsAssumeSteps = awsSteps("sts:AssumeRole")
)

const awsAdminPolicy = ":iam::aws:policy/AdministratorAccess"

func awsAllowAll() *awsDocument {
	return &awsDocument{Statements: []awsStatement{{Actions: []string{"*"}, Resources: []string{"*"}}}}
}

// aws adds the nodes and edges of AWS.
func (b *builder) aws() {
	v := &awsView{
		b: b, subjects: map[string]*awsSubject{}, names: map[string]*awsSubject{}, accounts: map[string]*awsAccount{},
		policies: load[awsPolicy](b.Collector, kindAWSPolicy), managed: map[string]awsManaged{}, holders: map[string][]*awsSubject{},
		units: load[awsUnit](b.Collector, kindAWSUnit), guards: load[awsGuard](b.Collector, kindAWSGuard),
		profiles: map[string]string{}, issuers: load[awsIssuer](b.Collector, kindAWSIssuer),
		clusters: load[awsCluster](b.Collector, kindAWSCluster), direct: map[string][]*awsSubject{}, tokens: map[string][]*awsSubject{},
		profiled: map[string]bool{}, classes: map[string]int32{}, masks: map[string]awsMask{}, guarded: map[string][]*awsRule{}, texts: map[awsReason]int32{},
		fresh: map[string]awsNames{}, widening: map[awsChange]awsVerdict{},
	}
	b.awsView = v
	for arn, p := range inOrder(load[awsProfile](b.Collector, kindAWSProfile)) {
		parts, _ := awsParts(arn)
		v.profiles[arn], v.profiles[awsName(parts[4], "instance-profile", parts[5])] = p.Role, p.Role
		v.profiled[p.Role] = true
	}
	v.identities()
	v.resources()
	if len(v.subjects) == 0 {
		return
	}
	for _, s := range v.order {
		if s.kind == "role" && s.trust != nil {
			v.trusted(s)
		}
	}
	for _, a := range v.accounts {
		slices.SortStableFunc(a.saml.members, func(x, y awsMember) int { return cmp.Compare(x.arn, y.arn) })
	}
	for _, s := range v.order {
		if !b.spend(1) {
			return
		}
		v.rise(s)
	}
	for _, s := range v.order {
		if !b.spend(1) {
			return
		}
		v.ways(s)
	}
	for _, a := range inOrder(v.accounts) {
		for _, f := range []*awsFamily{a.users, a.roles} {
			v.spread(a.control.node, &awsHolds, f, awsVerdict{})
		}
		v.leave(a.control)
	}
	v.metadata()
	b.note(noteAWSSessions)
	for _, a := range v.accounts {
		if a.populated && !a.management && len(a.levels) == 0 && len(v.guards) > 0 {
			b.note(noteAWSLevels)
		}
	}
	if len(v.guards) == 0 {
		b.note(noteAWSGuards)
	}
}

func awsName(account, kind, name string) string {
	return account + " " + kind + " " + strings.ToLower(lastPart(name))
}

// identities makes the users, groups and roles and collects their statements.
func (v *awsView) identities() {
	for arn, own := range inOrder(load[awsIdentity](v.b.Collector, kindAWSIdentity)) {
		if s := v.identity(arn, own); s != nil {
			v.accounts[s.account].populated = true
		}
	}
	for _, d := range inOrder(load[awsDecision](v.b.Collector, kindAWSDecision)) {
		action, ok := awsActionNum[strings.ToLower(d.Action)]
		if !ok {
			continue
		}
		s := v.find(d.Principal)
		if s == nil {
			s = v.identity(d.Principal, awsIdentity{})
		}
		if s != nil {
			if s.decided == nil {
				s.decided = map[int][]awsDecision{}
			}
			s.decided[action] = append(s.decided[action], d)
			s.holds.set(action)
		}
	}
	slices.SortStableFunc(v.order, func(x, y *awsSubject) int { return cmp.Compare(x.arn, y.arn) })
	for _, s := range v.order {
		if s.kind == "group" {
			v.collect(s)
		}
	}
	for _, s := range v.order {
		if s.kind != "group" {
			v.collect(s)
		}
	}
	for _, s := range v.order {
		a := v.accounts[s.account]
		f := map[string]*awsFamily{"user": a.users, "group": a.groups, "role": a.roles}[s.kind]
		f.members = append(f.members, awsMember{arn: s.arn, node: s.node, who: s})
		if s.locked && a.open == a.roles {
			open := *a.roles
			open.name, open.members = "every role of account "+a.id+" that is not reserved for AWS", slices.Clone(f.members[:len(f.members)-1])
			a.open = &open
		} else if s.kind == "role" && !s.locked && a.open != a.roles {
			a.open.members = append(a.open.members, f.members[len(f.members)-1])
		}
		if s.wide = v.unlimited(s).answer == yes; s.wide && s.kind != "group" {
			a.admins = append(a.admins, s)
		}
		if admin := v.administrator(s); admin.answer == yes {
			s.literal, s.strong = true, true
			if s.kind != "group" {
				v.b.target(s.node)
			}
			v.b.edge(s.node, a.control.node, &awsLiteral, admin.verified, v.grounds(admin.by...)...)
		}
	}
	for arn := range inOrder(v.holders) {
		if parts, ok := awsParts(arn); ok && v.accounts[parts[4]] != nil {
			f := v.accounts[parts[4]].policies
			f.members = append(f.members, awsMember{arn: arn})
		}
	}
	for arn, c := range inOrder(v.clusters) {
		c.Issuer = strings.TrimPrefix(c.Issuer, "https://")
		v.clusters[arn] = c
		if parts, ok := awsParts(arn); ok {
			a := v.account(parts[4], parts[1])
			a.clusters = append(a.clusters, arn)
		}
	}
	v.callers()
}

// identity makes the node of a user, a group or a role. It gives nil when the ARN names none.
func (v *awsView) identity(arn string, own awsIdentity) *awsSubject {
	p, ok := awsParts(arn)
	kind, name, _ := strings.Cut(p[5], "/")
	if !ok || p[2] != "iam" || p[4] == "" || name == "" || kind != "user" && kind != "group" && kind != "role" {
		return nil
	}
	s := &awsSubject{arn: arn, partition: p[1], account: p[4], kind: kind, name: lastPart(name), id: own.ID, own: own}
	s.service = kind == "role" && strings.HasPrefix(name, "aws-service-role/")
	s.locked = kind == "role" && strings.HasPrefix(name, "aws-reserved/")
	begin := startNone // the members of a group begin, not the group
	switch {
	case kind == "user":
		begin = startPerson
	case kind == "role" && !s.service:
		begin = startRobot
	}
	s.node = v.b.node(node{id: arn, provider: AWS, kind: kind, name: s.name, place: s.account, start: begin})
	s.levels = v.account(s.account, s.partition).levels
	v.subjects[arn], v.names[awsName(s.account, kind, s.name)] = s, s
	if !s.service {
		v.order = append(v.order, s)
	}
	return s
}

// find gives the identity that an ARN names, also when it is the ARN of a session, or one of a
// role without its path, as Kubernetes knows it. It gives nil when there is none.
func (v *awsView) find(arn string) *awsSubject {
	if s := v.subjects[arn]; s != nil {
		return s
	}
	p, ok := awsParts(arn)
	if !ok {
		return nil
	}
	parts := strings.Split(p[5], "/")
	if len(parts) == 2 && parts[0] == "role" || len(parts) == 3 && parts[0] == "assumed-role" {
		return v.names[awsName(p[4], "role", parts[1])]
	}
	return nil
}

func (v *awsView) account(id, partition string) *awsAccount {
	if a := v.accounts[id]; a != nil {
		return a
	}
	family := func(name, pattern string) *awsFamily {
		return &awsFamily{name: "every " + name + " of account " + id, pattern: "arn:" + partition + ":iam::" + id + ":" + pattern, account: id}
	}
	a := &awsAccount{
		id: id, partition: partition, management: v.units[id].Management,
		users: family("user", "user/*"), groups: family("group", "group/*"), roles: family("role", "role/*"),
		policies: family("policy", "policy/*"), saml: family("role that trusts an identity provider", "saml-provider/*"),
		chosen: family("role that chooses among the identities", "role/*"),
		things: map[string]*awsFamily{}, led: map[string][]awsMember{}, served: map[string][]*awsFamily{},
	}
	a.open = a.roles
	a.chosen.pattern = "arn:" + partition + ":iam::*:role/*"
	if !a.management {
		a.levels = v.levels(id)
	}
	n := v.b.node(node{id: awsAdminID(id), provider: AWS, kind: "account", name: "administrator of account " + id, place: id})
	v.b.target(n)
	a.control = &awsSubject{partition: partition, account: id, kind: "account", name: id, node: n, levels: a.levels, literal: true}
	a.control.hold(v.compile(awsAllowAll(), awsRule{source: "administrator of account " + id}))
	v.accounts[id] = a
	return a
}

// awsKept is the cost of a statement that one more identity or account has, for the memory that
// the lists take.
const awsKept = 32

// levels gives what the organization attaches to an account and to everything above it.
func (v *awsView) levels(id string) []awsLevel {
	var out []awsLevel
	listed, root, complete := false, false, true
	compiled := func(guard string, g awsGuard) []*awsRule {
		rules, done := v.guarded[guard]
		if !done {
			rules = v.compile(g.Document, awsRule{source: "organization policy " + cmp.Or(g.Name, guard)})
			v.guarded[guard] = rules
		}
		if !v.b.spend(awsKept * len(rules)) {
			return nil
		}
		return rules
	}
	const maxLevels = 10 // an organization has a root, five levels of units and the accounts
	for unit, known := v.units[id]; known && len(out) < maxLevels; unit, known = v.units[id] {
		level := awsLevel{name: strings.TrimSpace(map[string]string{"ou": "organizational unit"}[unit.Kind] + " " + id)}
		listed, root = unit.Listed, unit.Kind == "root"
		for _, guard := range unit.Guards {
			if guard == "p-RCPFullAWSAccess" {
				continue // it is on every level and takes nothing away
			}
			g := v.guards[guard]
			if g.Document == nil && guard == "p-FullAWSAccess" {
				g = awsGuard{Name: "FullAWSAccess", Document: awsAllowAll()}
			}
			if g.Document == nil || g.Document.Unreadable {
				listed = listed && g.Resource
			}
			rules := compiled(guard, g)
			if g.Resource {
				level.resource = append(level.resource, rules...)
				continue
			}
			// Where these policies are switched on, every level has at least one.
			level.rules, level.complete = append(level.rules, rules...), listed
		}
		level.complete = level.complete && listed
		complete = complete && listed
		out = append(out, level)
		id = unit.Parent
	}
	if len(out) > 0 && !(complete && root) {
		v.b.note(noteAWSLevels)
	}
	return out
}

// collect gathers the statements of an identity.
func (v *awsView) collect(s *awsSubject) {
	for i := range s.own.Inline {
		doc := &s.own.Inline[i]
		s.inline = append(s.inline, v.compile(doc, awsRule{source: "inline policy " + doc.Name + " of " + s.kind + " " + s.name})...)
	}
	for _, arn := range s.own.Attached {
		p := v.policy(arn)
		if !p.known {
			v.b.note(noteAWSDocument)
		}
		if !v.b.spend(awsKept * len(p.rules)) {
			return
		}
		s.attached = append(s.attached, p.rules...)
		v.holders[arn] = append(v.holders[arn], s)
	}
	for _, name := range s.own.Groups {
		g := v.names[awsName(s.account, "group", name)]
		if g == nil {
			v.b.note(noteAWSDocument)
			continue
		}
		if !v.b.spend(awsKept * len(g.rules)) {
			return
		}
		s.groups = append(s.groups, g)
		s.shared = append(s.shared, g.rules...)
	}
	s.hold(s.inline, s.attached, s.shared)
	if s.kind == "group" {
		s.groups = []*awsSubject{s} // a way of a group is one of its members
	}
	if s.own.Boundary != "" {
		p := v.policy(s.own.Boundary)
		s.limit = &awsLimit{name: "permissions boundary " + s.own.Boundary, arn: s.own.Boundary, rules: p.rules, missing: !p.known}
	}
	if s.own.Trust != nil && !s.service {
		doc := *s.own.Trust
		doc.Statements = slices.Clone(doc.Statements)
		for i := range doc.Statements {
			doc.Statements[i].Resources = []string{"*"} // the resource is the role itself
		}
		s.trust = v.compile(&doc, awsRule{source: "trust policy of role " + s.name})
	}
}

func (s *awsSubject) hold(lists ...[]*awsRule) {
	s.rules, s.denies = slices.Concat(lists...), false
	for _, r := range s.rules {
		if r.Deny {
			s.denies = true
		} else {
			s.holds.add(r.about)
		}
	}
}

// policy gives a managed policy. The only one that needs no document is the one of AWS that
// allows everything.
func (v *awsView) policy(arn string) awsManaged {
	p, done := v.managed[arn]
	if done {
		return p
	}
	doc := v.policies[arn].Current
	if doc == nil && strings.HasSuffix(arn, awsAdminPolicy) {
		doc = awsAllowAll()
	}
	if doc != nil {
		p.rules, p.known = v.compile(doc, awsRule{source: awsPolicyName(arn, doc), policy: arn}), !doc.Unreadable
	}
	v.managed[arn] = p
	return p
}

func awsPolicyName(arn string, doc *awsDocument) string {
	if doc.Name == "" {
		return "policy " + lastPart(arn)
	}
	return "policy " + lastPart(arn) + " (" + doc.Name + ")"
}

// callers marks the identities that made the exports.
func (v *awsView) callers() {
	for key := range inOrder(load[struct{}](v.b.Collector, kindCaller)) {
		parts := split(key, 2)
		p, ok := awsParts(parts[1])
		if Provider(parts[0]) != AWS || !ok {
			continue
		}
		s := v.find(parts[1])
		switch {
		case s != nil:
			v.b.caller(s.node)
		case p[5] == "root":
			n := v.b.node(node{id: parts[1], provider: AWS, kind: "root user", name: "root", place: p[4], start: startPerson})
			v.b.target(n)
			v.b.caller(n)
			v.b.edge(n, v.account(p[4], p[1]).control.node, &awsLiteral, false, v.b.ground("the root user of an account has all rights in it"))
		default:
			v.b.caller(v.b.node(node{id: parts[1], provider: AWS, kind: "identity", name: p[5], place: p[4], start: startPerson}))
		}
	}
}

// awsGone are the states in which nothing runs and nothing can be started any more, some only
// for one kind of resource: a function of Lambda that is inactive wakes up when it is called.
var awsGone = map[string]bool{
	"terminated": true, "terminating": true, "shutting-down": true, "deleted": true, "deleting": true, "delete_complete": true, "delete_in_progress": true,
	"ecs:task-definition inactive": true, "batch:job-definition inactive": true,
	"sagemaker:training-job completed": true, "sagemaker:training-job failed": true, "sagemaker:training-job stopped": true,
	"sagemaker:processing-job completed": true, "sagemaker:processing-job failed": true, "sagemaker:processing-job stopped": true,
}

// awsNoCode act with a role but run no program that somebody could break into.
var awsNoCode = map[string]bool{"cloudformation:stack": true, "states:stateMachine": true}

// resources makes the nodes of what runs with a role.
func (v *awsView) resources() {
	for arn, r := range inOrder(load[awsResource](v.b.Collector, kindAWSResource)) {
		what := awsType(arn)
		p, _ := awsParts(arn)
		if what == "" || p[4] == "" || awsGone[r.State] || awsGone[what+" "+r.State] {
			continue
		}
		begin := startWorkload
		if awsNoCode[what] {
			begin = startNone
		}
		one := awsMember{arn: arn, node: v.b.node(node{id: arn, provider: AWS, kind: what, name: r.Name, place: p[4], start: begin})}
		for _, name := range r.Roles {
			s := v.runsWith(name, p[4])
			if s == nil {
				v.b.note(noteAWSRoles)
			}
			if s == nil || s.service {
				continue
			}
			if one.who == nil || s.wide {
				one.who = s
			}
			if r.NoIMDS {
				if s.literal {
					v.b.block(one.node, s.node, &awsRuns, v.b.ground("the metadata service of the instance is switched off"))
				}
				continue
			}
			v.b.edge(one.node, s.node, &awsRuns, false, v.b.ground(what+" "+r.Name+" has the role "+s.arn))
		}
		a := v.account(p[4], p[1])
		add := func(key string, m awsMember) {
			f := a.things[key]
			if f == nil {
				f = &awsFamily{name: "every " + key + " of account " + p[4], account: p[4],
					pattern: "arn:" + p[1] + ":" + p[2] + ":*:" + p[4] + ":" + p[5][:len(what)-len(p[2])] + "*"}
				a.things[key] = f
			}
			if len(f.members) == 0 || f.members[len(f.members)-1].arn != arn {
				f.members = append(f.members, m)
				if m.who != nil && m.who.wide && !r.NoIMDS {
					a.led[key] = append(a.led[key], m)
				}
			}
		}
		add(what, one)
		if r.State != "" {
			add(what+" "+r.State, one)
			continue
		}
		one.also = awsOpen("the exports do not have the state of " + what + " " + r.Name).by
		for _, w := range awsRunWays {
			if strings.HasPrefix(w.thing, what+" ") {
				add(w.thing, one)
			}
		}
	}
}

// runsWith finds a role that a resource names by its ARN, its name or an instance profile.
func (v *awsView) runsWith(name, account string) *awsSubject {
	if strings.Contains(name, ":instance-profile/") {
		name = v.profiles[name]
	} else if strings.HasPrefix(name, "instance-profile/") {
		name = v.profiles[awsName(account, "instance-profile", name)]
	}
	if s := v.find(name); s != nil || name == "" || strings.HasPrefix(name, "arn:") {
		return s
	}
	return v.names[awsName(account, "role", name)]
}

// metadata reports instances whose credentials are easy to get by a mistake of a program.
func (v *awsView) metadata() {
	for arn, r := range inOrder(load[awsResource](v.b.Collector, kindAWSResource)) {
		if awsType(arn) != "ec2:instance" || r.NoIMDS || r.Tokens != "optional" && r.Hops <= 1 || v.b.find(arn) < 0 {
			continue
		}
		p, _ := awsParts(arn)
		if slices.ContainsFunc(r.Roles, func(name string) bool { s := v.runsWith(name, p[4]); return s != nil && s.strong }) {
			v.b.expose(&exposedAWSMetadata, cmp.Or(r.Name, arn))
		}
	}
}

// can tells quickly whether an identity has something of each step at all.
func (s *awsSubject) can(steps []awsStep) bool {
	for _, step := range steps {
		if !slices.ContainsFunc(step, func(act awsAct) bool { return s.holds.has(act.action) }) {
			return false
		}
	}
	return true
}

// hold evaluates the steps of a way for one target, or for a pattern that stands for many.
func (v *awsView) hold(s *awsSubject, steps []awsStep, target string, context map[string][]string) awsVerdict {
	out := v.holdNamed(s, steps, target, context, "", "")
	if out.answer == no || !out.part {
		return out
	}
	on := awsRepeated(steps)
	if on == "" {
		return out
	}
	// Several permissions are about the same new thing, so one name has to do for all of them.
	return v.oneName(s, steps, on, s.typeARN(on), context, out.answer, func(name string) awsVerdict {
		return v.holdNamed(s, steps, target, context, on, name)
	})
}

// holdNamed is hold with the name that what the caller creates has, for one type.
func (v *awsView) holdNamed(s *awsSubject, steps []awsStep, target string, context map[string][]string, on, name string) awsVerdict {
	out := awsVerdict{answer: yes, verified: true}
	for _, step := range steps {
		var best awsVerdict
		for _, act := range step {
			q := awsAsk{action: act.action, resource: target, context: context}
			switch act.on {
			case "":
			case "*":
				q.resource = "*"
			case on:
				q.resource = name
			default:
				q.resource, q.some = s.typeARN(act.on), true
			}
			one := v.ask(s, q)
			if act.action == awsDoWrite && len(v.policies[target].Older) >= 4 { // there is no room for a sixth version
				q.action = awsDoErase
				one = one.and(v.ask(s, q))
			}
			if best = best.or(one); best.answer == yes {
				break
			}
		}
		if out = out.and(best); out.answer == no {
			break
		}
	}
	return out
}

// typeARN stands for all resources of a type in the account of the identity.
func (s *awsSubject) typeARN(on string) string {
	return "arn:" + s.partition + ":" + strings.Replace(awsTypes[on], "ACCOUNT", s.account, 1)
}

func (step awsStep) isOn(on string) bool {
	return slices.ContainsFunc(step, func(act awsAct) bool { return act.on == on })
}

// awsRepeated gives the type of a new resource that more than one step is about, or "".
func awsRepeated(steps []awsStep) string {
	for i, step := range steps {
		for _, act := range step {
			if act.on != "" && act.on != "*" && slices.ContainsFunc(steps[i+1:], func(other awsStep) bool { return other.isOn(act.on) }) {
				return act.on
			}
		}
	}
	return ""
}

// candidates gives the members of a family that a policy of the identity can mean with the
// first step about the target.
func (v *awsView) candidates(s *awsSubject, steps []awsStep, f *awsFamily) []int {
	everyone := func() []int {
		out := make([]int, len(f.members))
		for i := range out {
			out[i] = i
		}
		return out
	}
	i := slices.IndexFunc(steps, func(step awsStep) bool { return step[0].on == "" })
	if i < 0 {
		return everyone()
	}
	var out []int
	for _, act := range steps[i] {
		if len(s.decided[act.action]) > 0 {
			return everyone()
		}
		for _, r := range s.rules {
			if r.Deny || !r.about.has(act.action) || !v.b.spend(1) {
				continue
			}
			if len(r.NotResources) > 0 {
				return everyone()
			}
			for _, pattern := range r.Resources {
				if r.variables {
					var state answer
					if pattern, state = v.expand(pattern, s, &awsAsk{action: act.action}); state == no {
						continue
					}
				}
				if pattern == "*" || pattern == f.pattern {
					return everyone()
				}
				prefix := pattern
				if end := strings.IndexAny(pattern, "*?"); end >= 0 {
					prefix = pattern[:end]
				}
				from, _ := slices.BinarySearchFunc(f.members, prefix, func(m awsMember, prefix string) int { return cmp.Compare(m.arn, prefix) })
				for i := from; i < len(f.members) && strings.HasPrefix(f.members[i].arn, prefix); i++ {
					if v.b.like(pattern, f.members[i].arn) {
						out = append(out, i)
					}
				}
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// maxAWSDirect is how many targets get an edge each. Above it, the edge goes to a node that
// stands for all of them.
const maxAWSDirect = 12

// link adds the edges of a way from an identity to those of a family that it can reach. more is
// what the way needs besides the steps.
func (v *awsView) link(s *awsSubject, k *kind, steps []awsStep, f *awsFamily, context map[string][]string, more awsVerdict) {
	if f == nil || len(f.members) == 0 || !s.can(steps) {
		return
	}
	// Why the strongest of the family are out of reach is worth a few lines, not more.
	const most = 5
	explained := 0
	explain := func(m *awsMember, by *awsReason) {
		if by != nil && m.who != nil && m.who.strong && m.who != s && explained < most {
			v.b.block(s.node, m.node, k, v.grounds(*by)[0])
			explained++
		}
	}
	whole := v.hold(s, steps, f.pattern, context).and(more)
	if !whole.mixed {
		if whole.answer != no {
			v.spread(s.node, k, f, whole)
			return
		}
		for i := range f.members {
			explain(&f.members[i], whole.blocked)
		}
		return
	}
	type group struct {
		awsVerdict
		members []int
	}
	groups := map[string]*group{}
	var order []*group
	for _, i := range v.candidates(s, steps, f) {
		one := v.hold(s, steps, f.members[i].arn, context).and(more)
		if one.answer == no {
			explain(&f.members[i], one.blocked)
			continue
		}
		key := fmt.Sprint(one.verified, v.grounds(one.by...))
		g := groups[key]
		if g == nil {
			g = &group{awsVerdict: one}
			groups[key] = g
			order = append(order, g)
		}
		g.members = append(g.members, i)
	}
	for _, g := range order {
		some := *f
		some.members = make([]awsMember, len(g.members))
		for i, n := range g.members {
			some.members[i] = f.members[n]
		}
		if len(some.members) < len(f.members) {
			some.name = strconv.Itoa(len(some.members)) + " of: " + f.name
		}
		v.spread(s.node, k, &some, g.awsVerdict)
	}
}

// spread adds one edge to each member of a family, or a single one to a node for all.
func (v *awsView) spread(from int32, k *kind, f *awsFamily, verdict awsVerdict) {
	reasons := slices.Concat(verdict.by, f.open)
	if len(f.members) > maxAWSDirect {
		v.b.edge(from, v.class(f), k, verdict.verified, v.grounds(reasons...)...)
		return
	}
	for _, m := range f.members {
		v.b.edge(from, m.node, k, verdict.verified, v.grounds(slices.Concat(reasons, m.also)...)...)
	}
}

// class gives the node that stands for the members of a family. What the edge to one of them
// rests on is said there.
func (v *awsView) class(f *awsFamily) int32 {
	key := append(make([]byte, 0, len(f.name)+4*len(f.members)), f.name...)
	for _, m := range f.members {
		key = strconv.AppendInt(append(key, ' '), int64(m.node), 36)
	}
	n, ok := v.classes[string(key)]
	if !ok {
		n = v.b.node(node{id: "aws:" + f.account + ":class:" + strconv.Itoa(len(v.classes)+1), provider: AWS, kind: "class", name: f.name, place: f.account})
		v.classes[string(key)] = n
		for _, m := range f.members {
			v.b.edge(n, m.node, &awsOneOf, false, v.grounds(m.also...)...)
		}
	}
	return n
}

// awsGain is a way to every right in the account.
type awsGain struct {
	way *awsWay
	awsVerdict
}

// awsChange is a change of the policies of another identity: its action and what it is about.
type awsChange struct {
	who    *awsSubject
	action int
	target string
}

// widen gives the ways on which an identity can give itself every right. With deep it may also
// take away afterwards what stays and limits it.
func (v *awsView) widen(s *awsSubject, deep bool) (out []awsGain) {
	v.selfWays(s, func(w *awsWay, target string) {
		one := v.hold(s, w.steps, target, s.capped(target))
		if one.answer != no {
			one = one.and(v.gains(s, w.steps[0][0].action, target, deep))
		}
		if one.answer != no || one.blocked != nil {
			out = append(out, awsGain{w, one})
		}
	})
	return out
}

// capped gives the context of a change by the identity itself. A request names the boundary of the
// one whose policies change, and nothing for a group or a policy.
func (s *awsSubject) capped(target string) map[string][]string {
	if s.limit == nil || target != s.arn {
		return nil
	}
	return map[string][]string{"iam:permissionsboundary": {s.limit.arn}}
}

// gains tells whether an identity has every right after a change that puts a statement into its
// policies that allows everything.
func (v *awsView) gains(x *awsSubject, action int, target string, deep bool) awsVerdict {
	if x.limit == nil && !x.denies {
		return awsVerdict{answer: yes, verified: true}
	}
	return v.keeps(v.widened(x, action, target), deep)
}

// widened gives the identity as it is after such a change of itself, of one of its groups or of a
// managed policy. An inline policy can be written over each other one, and a new version takes the
// place of the old one, but what is attached is only added.
func (v *awsView) widened(x *awsSubject, action int, target string) *awsSubject {
	all := v.compile(awsAllowAll(), awsRule{source: "the new policy", policy: target})
	put := strings.HasPrefix(awsActions[action], "iam:Put")
	rules := slices.DeleteFunc(slices.Clone(x.rules), func(r *awsRule) bool { return r.policy == target })
	change := func(o *awsSubject) *awsSubject {
		after := *o
		switch {
		case o.arn == target && put:
			rules = slices.DeleteFunc(rules, func(r *awsRule) bool { return slices.Contains(o.inline, r) })
			after.inline = all
		case o.arn == target:
			after.attached = slices.Concat(o.attached, all)
		case slices.Contains(o.own.Attached, target):
			after.attached = slices.Concat(slices.DeleteFunc(slices.Clone(o.attached), func(r *awsRule) bool { return r.policy == target }), all)
		default:
			return o
		}
		after.rules = slices.Concat(after.inline, after.attached) // of a group; the others follow below
		return &after
	}
	after := *change(x)
	after.groups, after.shared = nil, nil
	for _, g := range x.groups {
		if g.arn == x.arn {
			after.groups = append(after.groups, &after)
			continue
		}
		g = change(g)
		after.groups, after.shared = append(after.groups, g), append(after.shared, g.rules...)
	}
	if x.limit != nil && x.limit.arn == target {
		after.limit = &awsLimit{name: x.limit.name, arn: target, rules: all}
	}
	after.decided, after.holds = nil, awsMask{}
	after.hold(rules, all)
	return &after
}

// keeps tells whether an identity that got a statement which allows everything can use every right
// in spite of its denies and its boundary. That is so when what they leave is enough to get another
// identity that has every right, or with deep to take them away. The policies of the organization
// hold for each identity of the account, so they are no reason by themselves.
func (v *awsView) keeps(x *awsSubject, deep bool) awsVerdict {
	// A boundary without its document is an open point of every step of the identity already.
	capped := x.limit != nil && !x.limit.missing && !x.limit.open(v, x)
	if !capped && v.everything(x.rules, x).answer == yes { // who leaves a group has lost its new statement
		return awsVerdict{answer: yes, verified: true}
	}
	var best awsVerdict
	try := func(with string, one awsVerdict) {
		if one.answer != no {
			one = awsVerdict{answer: one.answer, by: slices.DeleteFunc(slices.Clone(one.by), func(r awsReason) bool { return !r.open })}
			one.by = append(one.by, awsReason{text: "a deny or a boundary stays, and " + with + " gets around it"})
		}
		best = best.or(one)
	}
	for _, w := range awsNew {
		if best.answer != yes {
			try(w.name, v.hold(x, w.steps, "", nil))
		}
	}
	a := v.accounts[x.account]
	take, seize, assume := v.most(x, awsTakeUser, a.users, nil), v.most(x, awsRoleWays[0].steps, a.open, nil), yes
	if x.limit == nil { // it holds for a user in another way when the role names him
		assume = v.most(x, awsAssumeSteps, a.roles, nil)
	}
	for _, y := range a.admins {
		if best.answer >= max(take, seize, assume) || !v.b.spend(1) {
			break
		}
		with := "the use of " + y.kind + " " + y.name
		if y.kind == "user" {
			try(with, v.hold(x, awsTakeUser, y.arn, nil))
			continue
		}
		if try(with, v.assume(x, y)); !y.locked && best.answer != yes {
			try(with, v.hold(x, awsRoleWays[0].steps, y.arn, nil))
		}
	}
	if best.answer != yes && deep {
		v.lead(x, &best, try)
		again := func(w *awsWay, target string, after func() *awsSubject) {
			if best.answer == yes || !v.b.spend(1) {
				return
			}
			one := v.hold(x, w.steps, target, x.capped(target))
			if one.answer != no {
				one = one.and(v.keeps(after(), false))
			}
			try(w.name, one)
		}
		v.changes(x, func(w *awsWay, target string, after *awsSubject) {
			again(w, target, func() *awsSubject { return after })
		})
		v.selfWays(x, func(w *awsWay, target string) {
			again(w, target, func() *awsSubject { return v.widened(x, w.steps[0][0].action, target) })
		})
	}
	if best.answer == no && capped {
		return awsVerdict{blocked: &awsReason{text: x.limit.name + " stays and does not allow everything"}}
	}
	return best
}

// most gives the best answer that these steps can get for any of a family.
func (v *awsView) most(s *awsSubject, steps []awsStep, f *awsFamily, context map[string][]string) answer {
	if whole := v.hold(s, steps, f.pattern, context); !whole.mixed {
		return whole.answer
	}
	return yes
}

// lead tries more ways of an identity to every right that can be better than the best so far: over a
// role of an administrator that a service takes or something runs with, and over the policies of
// another identity.
func (v *awsView) lead(x *awsSubject, best *awsVerdict, try func(with string, one awsVerdict)) {
	a := v.accounts[x.account]
	v.services(x, a, func(k *kind, f *awsFamily, context map[string][]string, more awsVerdict) bool {
		if len(f.open) > 0 {
			more = more.and(awsVerdict{answer: unknown, by: f.open})
		}
		top := min(more.answer, v.most(x, awsPassRole, f, context))
		for _, y := range a.admins {
			if best.answer >= top || !v.b.spend(1) {
				break
			}
			if f.has(y.arn) {
				try(k.name, v.hold(x, awsPassRole, y.arn, context).and(more))
			}
		}
		return best.answer != yes
	})
	for _, w := range awsRunWays {
		if len(a.led[w.thing]) == 0 || best.answer == yes {
			continue
		}
		top := v.most(x, w.steps, a.things[w.thing], nil)
		for _, m := range a.led[w.thing] {
			if best.answer >= top || !v.b.spend(1) {
				break
			}
			one := v.hold(x, w.steps, m.arn, nil).and(w.condition())
			if len(m.also) > 0 {
				one = one.and(awsVerdict{answer: unknown, by: m.also})
			}
			try(w.name, one)
		}
	}
	v.raise(x, best, func(w *awsWay, one awsVerdict) { try(w.name, one) })
}

// selfWays gives the ways to write into the policies of an identity, with what they change.
func (v *awsView) selfWays(s *awsSubject, use func(w *awsWay, target string)) {
	try := func(w *awsWay, target string) {
		if s.can(w.steps) {
			use(w, target)
		}
	}
	switch {
	case s.kind == "user":
		for _, w := range awsSelfUser {
			try(w, s.arn)
		}
	case s.kind == "role" && !s.locked:
		for _, w := range awsSelfRole {
			try(w, s.arn)
		}
	}
	for _, g := range s.groups {
		for _, w := range awsSelfGroup {
			try(w, g.arn)
		}
		for _, arn := range g.own.Attached {
			if editable(arn) && !slices.Contains(s.gone, arn) {
				try(awsSelfPolicy, arn)
			}
		}
	}
	if s.kind != "group" {
		for _, arn := range s.own.Attached {
			if editable(arn) && !slices.Contains(s.gone, arn) {
				try(awsSelfPolicy, arn)
			}
		}
	}
}

// editable tells whether a policy belongs to the account and not to AWS.
func editable(arn string) bool {
	p, ok := awsParts(arn)
	return ok && p[4] != "aws"
}

// best gives the best way of an identity to every right, or that it has them.
func (v *awsView) best(s *awsSubject) awsVerdict {
	out := v.administrator(s)
	for _, g := range v.widen(s, false) {
		out = out.or(g.awsVerdict)
	}
	return out
}

// rise adds the edges from an identity to the administrator of its account.
func (v *awsView) rise(s *awsSubject) {
	if s.literal {
		return
	}
	control, sure := v.accounts[s.account].control.node, false
	add := func(w *awsWay, one awsVerdict) {
		switch {
		case one.answer != no:
			s.strong, sure = true, sure || one.answer == yes
			v.b.edge(s.node, control, &w.kind, one.verified, v.grounds(one.by...)...)
		case one.blocked != nil:
			v.b.block(s.node, control, &w.kind, v.grounds(*one.blocked)[0])
		}
	}
	gains := v.widen(s, false)
	sure = slices.ContainsFunc(gains, func(g awsGain) bool { return g.answer == yes })
	if !sure || s.limit != nil && !s.limit.open(v, s) { // that somebody can lift a boundary is worth an edge as well
		v.changes(s, func(w *awsWay, target string, after *awsSubject) {
			if !s.can(w.steps) {
				return
			}
			if one := v.hold(s, w.steps, target, s.capped(target)); one.answer != no || one.blocked != nil {
				if then := v.best(after); then.answer != no {
					add(w, one.and(then))
				}
			}
		})
	}
	if !sure {
		gains = v.widen(s, true)
	}
	for _, g := range gains {
		add(g.way, g.awsVerdict)
	}
	if sure {
		return
	}
	for _, w := range awsNew {
		if s.can(w.steps) {
			add(w, v.hold(s, w.steps, "", nil))
		}
	}
	v.raise(s, nil, add)
}

// changes gives the ways to take away what limits an identity, and the identity as it is
// afterwards.
func (v *awsView) changes(s *awsSubject, try func(w *awsWay, target string, after *awsSubject)) {
	variant := func(limit *awsLimit, lists ...[]*awsRule) *awsSubject {
		after := *s
		after.limit, after.decided, after.holds = limit, nil, awsMask{}
		after.hold(lists...)
		return &after
	}
	lift := awsLiftUser
	if s.kind == "role" {
		lift = awsLiftRole
	}
	if s.limit != nil && (s.limit.missing || !s.limit.open(v, s)) {
		after := variant(nil, s.rules)
		if !s.locked {
			try(lift, s.arn, after)
		}
		if editable(s.limit.arn) {
			try(awsLiftPolicy, s.limit.arn, after)
		}
	}
	v.dropDenies(s, func(w *awsWay, target string, groups []*awsSubject, rules ...[]*awsRule) {
		after := variant(s.limit, rules...)
		after.groups = groups
		kept := map[string]bool{}
		for _, r := range after.rules {
			kept[r.policy] = true
		}
		for _, r := range s.rules {
			if !kept[r.policy] {
				after.gone = append(after.gone, r.policy)
			}
		}
		try(w, target, after)
	})
	if !s.can(awsOlder.steps) {
		return
	}
	held := slices.Clone(s.own.Attached)
	for _, g := range s.groups {
		held = append(held, g.own.Attached...)
	}
	policies := slices.Clone(held)
	if s.limit != nil {
		policies = append(policies, s.limit.arn)
	}
	slices.Sort(policies)
	for _, arn := range slices.Compact(policies) {
		older := v.policies[arn].Older
		if !editable(arn) {
			continue
		}
		others := slices.DeleteFunc(slices.Clone(s.rules), func(r *awsRule) bool { return r.policy == arn })
		for i := range older {
			if !v.b.spend(1 + 16*len(older[i].Statements)) {
				return
			}
			rules := v.compile(&older[i], awsRule{source: "old version of " + awsPolicyName(arn, &older[i]), policy: arn})
			limit, own := s.limit, s.rules
			if limit != nil && limit.arn == arn {
				limit = &awsLimit{name: limit.name, arn: arn, rules: rules, missing: older[i].Unreadable}
			}
			if slices.Contains(held, arn) {
				own = slices.Concat(others, rules)
			}
			try(awsOlder, arn, variant(limit, own))
		}
	}
}

func denies(list []*awsRule) bool {
	return slices.ContainsFunc(list, func(r *awsRule) bool { return r.Deny })
}

// dropDenies gives the ways to remove a policy that denies something, with the groups and the
// statements that the identity has afterwards. What the policy allows is gone with it.
func (v *awsView) dropDenies(s *awsSubject, try func(w *awsWay, target string, groups []*awsSubject, rules ...[]*awsRule)) {
	// each tries every policy of a list by itself, and all that deny something together.
	each := func(w *awsWay, target string, list []*awsRule, rest ...[]*awsRule) {
		if !s.can(w.steps) || !denies(list) {
			return
		}
		var free []*awsRule // the policies without a deny
		count := 0
		for from := 0; from < len(list); {
			to := from + 1
			for to < len(list) && list[to].source == list[from].source && list[to].policy == list[from].policy {
				to++
			}
			if !denies(list[from:to]) {
				free = append(free, list[from:to]...)
			} else if count++; v.b.spend(len(s.rules)) {
				try(w, target, s.groups, append(rest, list[:from], list[to:])...)
			}
			from = to
		}
		if count > 1 {
			try(w, target, s.groups, append(rest, free)...)
		}
	}
	var own [][]*awsRule
	if s.kind != "group" && !s.locked { // the policies of a group come below
		drop := awsDropUser
		if s.kind == "role" {
			drop = awsDropRole
		}
		each(drop[0], s.arn, s.inline, s.attached, s.shared)
		each(drop[1], s.arn, s.attached, s.inline, s.shared)
		own = [][]*awsRule{s.inline, s.attached}
	}
	for i, g := range s.groups {
		rest := slices.Clone(own)
		others := slices.Concat(s.groups[:i], s.groups[i+1:])
		for _, other := range others {
			rest = append(rest, other.rules)
		}
		each(awsDropGroup[0], g.arn, g.inline, append(slices.Clip(rest), g.attached)...)
		each(awsDropGroup[1], g.arn, g.attached, append(slices.Clip(rest), g.inline)...)
		if s.kind == "user" && s.can(awsLeaveGroup.steps) && denies(g.rules) {
			try(awsLeaveGroup, g.arn, others, rest...)
		}
	}
}

// raise finds another identity whose rights the caller can change and that it can use. One is
// enough. The ways to change them leave different things behind, so each is looked at by itself.
// With best, which is the best way so far, only better ones are of interest, and only over an
// identity that nothing of its own limits.
func (v *awsView) raise(s *awsSubject, best *awsVerdict, add func(w *awsWay, one awsVerdict)) {
	a := v.accounts[s.account]
	limited := func(x *awsSubject) bool { return x.limit != nil || best != nil && x.denies }
	gains := func(x *awsSubject, action int, target string) awsVerdict {
		if best != nil {
			return awsVerdict{answer: answerOf(!x.denies), verified: true}
		}
		change := awsChange{x, action, target}
		out, done := v.widening[change]
		if !done {
			out = v.gains(x, action, target, true)
			v.widening[change] = out
		}
		return out
	}
	// over is the same when the caller can take away as well what denies the other identity the rest.
	drops := map[*awsSubject][2]awsVerdict{}
	over := func(x *awsSubject, action int, target string) awsVerdict {
		out := gains(x, action, target)
		drop := awsDropUser
		if x.kind == "role" {
			drop = awsDropRole
		}
		if best != nil || out.answer == yes || x.kind == "group" || x.locked {
			return out
		}
		can, done := drops[x]
		if !done {
			for i, list := range [][]*awsRule{x.inline, x.attached} {
				if s.can(drop[i].steps) && denies(list) {
					can[i] = v.hold(s, drop[i].steps, x.arn, nil)
				}
			}
			drops[x] = can
		}
		if max(can[0].answer, can[1].answer) <= out.answer {
			return out
		}
		after, one, with := v.widened(x, action, target), awsVerdict{answer: yes}, ""
		for i, list := range []*[]*awsRule{&after.inline, &after.attached} {
			if can[i].answer != no && denies(*list) {
				*list = slices.DeleteFunc(slices.Clone(*list), func(r *awsRule) bool { return r.Deny })
				one, with = one.and(can[i]), drop[i].name
			}
		}
		if with == "" {
			return out
		}
		after.hold(after.inline, after.attached, after.shared)
		one.by = append(slices.Clip(one.by), awsReason{text: "a deny stays, and " + with + " gets around it"})
		if after.denies {
			one = one.and(v.keeps(after, true))
		}
		return out.or(one)
	}
	itself := func(m *awsMember, action int) awsVerdict { return over(m.who, action, m.arn) }
	most := func(w *awsWay, f *awsFamily) answer { // no: there is no use in a look at each of the family
		if !s.can(w.steps) {
			return no
		}
		if best != nil {
			if top := v.most(s, w.steps, f, nil); top > best.answer {
				return top
			}
			return no
		}
		return yes
	}
	first := func(w *awsWay, f *awsFamily, also func(m *awsMember, action int) awsVerdict) {
		top := most(w, f)
		if top == no {
			return
		}
		var found awsVerdict
		for _, i := range v.candidates(s, w.steps, f) {
			if !v.b.spend(1) {
				break
			}
			m := &f.members[i]
			if m.arn == s.arn || m.who != nil && limited(m.who) { // s can be a copy
				continue
			}
			for _, act := range w.steps[0] {
				one := v.hold(s, slices.Concat([]awsStep{{act}}, w.steps[1:]), m.arn, nil)
				if one.answer != no {
					one = one.and(also(m, act.action))
				}
				if found = found.or(one); found.answer >= top {
					break
				}
			}
			if found.answer >= top {
				break
			}
		}
		add(w, found)
	}
	first(awsRaiseUser, a.users, itself)
	first(awsRaiseTrust, a.open, itself)
	first(awsRaiseGroup, a.groups, func(m *awsMember, action int) awsVerdict {
		if s.kind == "role" || s.limit != nil { // it takes a user that the exports do not name
			return itself(m, action).and(s.joins())
		}
		member := *s // who joins has the statements of both
		if !slices.Contains(s.groups, m.who) {
			member.groups = append(slices.Clip(s.groups), m.who)
			member.rules, member.denies = slices.Concat(s.rules, m.who.rules), s.denies || m.who.denies
		}
		if best != nil {
			return gains(&member, action, m.arn)
		}
		return v.gains(&member, action, m.arn, true)
	})
	first(awsRaiseRole, a.open, func(m *awsMember, action int) awsVerdict { return v.assume(s, m.who).and(itself(m, action)) })
	type service struct { // that runs what the caller wants with one of these roles
		roles   *awsFamily
		context map[string][]string
		more    awsVerdict
	}
	var services []service
	top := most(awsRaisePassed, a.open)
	if top != no || most(awsRaisePolicy, a.policies) != no {
		v.services(s, a, func(_ *kind, f *awsFamily, context map[string][]string, more awsVerdict) bool {
			if len(f.open) > 0 {
				more = more.and(awsVerdict{answer: unknown, by: f.open})
			}
			if more.answer != no {
				services = append(services, service{f, context, more})
			}
			return true
		})
	}
	var passed awsVerdict
	for _, x := range services {
		if passed.answer >= top || v.b.work < 0 {
			break
		}
		if passed.answer == unknown && x.more.answer == unknown {
			continue // it cannot be surer
		}
		for _, i := range v.candidates(s, awsRaisePassed.steps, x.roles) {
			if !v.b.spend(1) {
				break
			}
			m := &x.roles.members[i]
			if m.who.locked || limited(m.who) {
				continue
			}
			for _, act := range awsRaisePassed.steps[0] {
				one := v.hold(s, []awsStep{{act}}, m.arn, nil)
				if one.answer != no {
					if one = one.and(v.hold(s, awsPassRole, m.arn, x.context)).and(x.more); one.answer != no {
						one = one.and(itself(m, act.action))
					}
				}
				if passed = passed.or(one); passed.answer >= top {
					break
				}
			}
			if passed.answer >= top {
				break
			}
		}
	}
	add(awsRaisePassed, passed)
	first(awsRaisePolicy, a.policies, func(m *awsMember, action int) (best awsVerdict) {
		for _, x := range v.holders[m.arn] {
			if x.arn == s.arn || x.limit != nil || x.service || x.kind == "group" {
				continue
			}
			then := over(x, action, m.arn)
			switch x.kind {
			case "user":
				best = best.or(v.hold(s, awsTakeUser, x.arn, nil).and(then))
			case "role":
				if best = best.or(v.assume(s, x).and(then)); !x.locked {
					best = best.or(v.hold(s, awsRoleWays[0].steps, x.arn, nil).and(then))
				}
				for _, by := range services {
					if best.answer == yes || !v.b.spend(1) {
						break
					}
					if by.roles.has(x.arn) {
						best = best.or(v.hold(s, awsPassRole, x.arn, by.context).and(by.more).and(then))
					}
				}
			}
			if best.answer == yes {
				break
			}
		}
		return best
	})
}

// ways adds the edges from an identity to others.
func (v *awsView) ways(s *awsSubject) {
	v.linkAssume(s, v.direct[s.arn])
	if s.kind != "group" {
		v.linkAssume(s, v.limited)
	}
	if s.literal {
		return // the administrator of the account does the rest
	}
	a, fine := v.accounts[s.account], awsVerdict{answer: yes, verified: true}
	if s.kind == "user" {
		for _, g := range s.groups {
			// Otherwise the user has less than the group, and its own edges say what.
			if s.limit == nil && !s.denies {
				v.b.edge(s.node, g.node, &awsBelongs, false, v.b.ground("user "+s.name+" is a member of group "+g.name))
			}
		}
	}
	for _, w := range awsUserWays {
		v.link(s, &w.kind, w.steps, a.users, nil, fine)
	}
	for _, w := range awsGroupWays {
		v.link(s, &w.kind, w.steps, a.groups, nil, s.joins())
	}
	for _, w := range awsRoleWays {
		v.link(s, &w.kind, w.steps, a.open, nil, fine)
	}
	v.link(s, &awsSAMLWay.kind, awsSAMLWay.steps, a.saml, nil, fine)
	for _, w := range awsRunWays {
		v.link(s, &w.kind, w.steps, a.things[w.thing], nil, w.condition())
	}
	v.pass(s, a)
	v.leave(s)
}

// joins tells whether the identity can itself be a member of a group and has all its rights then.
func (s *awsSubject) joins() awsVerdict {
	if s.kind != "role" && s.limit == nil {
		if s.denies {
			return awsOpen("what the policies of the caller deny leaves the rights of the group that matter")
		}
		return awsVerdict{answer: yes, verified: true}
	}
	return awsOpen("the caller controls a user without a permissions boundary")
}

// condition is what the exports leave open about a way.
func (w *awsWay) condition() awsVerdict {
	if w.open == "" {
		return awsVerdict{answer: yes, verified: true}
	}
	return awsOpen(w.open)
}

// awsOpen is the answer when something has to be checked that no export shows.
func awsOpen(text string) awsVerdict {
	return awsVerdict{answer: unknown, by: []awsReason{{text: text, open: true}}}
}

// pass adds the ways that hand a role to a service.
func (v *awsView) pass(s *awsSubject, a *awsAccount) {
	if !s.holds.has(awsDoPass) {
		return
	}
	if every := v.hold(s, awsPassRole, a.roles.pattern, nil); every.answer == yes && !s.strong { // an administrator can do more than that
		v.b.expose(&exposedAWSPass, s.kind+" "+s.name+" of account "+a.id)
	}
	v.services(s, a, func(k *kind, f *awsFamily, context map[string][]string, more awsVerdict) bool {
		v.link(s, k, awsPassRole, f, context, more)
		return true
	})
}

// has tells whether something is in the family.
func (f *awsFamily) has(arn string) bool {
	_, ok := slices.BinarySearchFunc(f.members, arn, func(m awsMember, arn string) int { return cmp.Compare(m.arn, arn) })
	return ok
}

// services gives the ways to use a service with a role of a family that it may assume: with the
// context in which the caller passes the role, and with what the way needs besides that right.
// It ends when use gives false.
func (v *awsView) services(s *awsSubject, a *awsAccount, use func(k *kind, f *awsFamily, context map[string][]string, more awsVerdict) bool) {
	if !s.holds.has(awsDoPass) {
		return
	}
	for _, w := range awsPassWays {
		if len(a.served[w.service]) == 0 || !s.can(w.steps) {
			continue
		}
		side := v.hold(s, w.steps, "", nil).and(w.condition())
		if side.answer == no && side.blocked == nil {
			continue
		}
		context := map[string][]string{"iam:passedtoservice": {w.service}}
		for _, f := range a.served[w.service] {
			more := side
			if f.unprofiled {
				profile := v.hold(s, awsMakeProfile, "", nil)
				if profile.answer == no {
					profile = awsOpen("the role is in an instance profile, which the exports do not show")
				}
				more = more.and(profile)
			}
			if !use(&w.kind, f, context, more) {
				return
			}
		}
	}
}

// leave adds the ways that can lead out of the account.
func (v *awsView) leave(s *awsSubject) {
	a, fine := v.accounts[s.account], awsVerdict{answer: yes, verified: true}
	for _, f := range a.trusting {
		if !s.literal || f.account != a.id {
			v.link(s, &awsAssume, awsAssumeSteps, f, nil, fine)
		}
	}
	if len(a.chosen.members) > 0 && s.holds.has(awsDoAssume) {
		var roles []*awsSubject
		for _, i := range v.candidates(s, awsAssumeSteps, a.chosen) {
			roles = append(roles, a.chosen.members[i].who)
		}
		v.linkAssume(s, roles)
	}
	for _, arn := range a.clusters {
		if s.can(awsClusterSteps) && s.can(awsClusterEntry) {
			one := v.hold(s, awsClusterSteps, arn, nil)
			one = one.and(v.ask(s, awsAsk{action: awsClusterEntry[0][0].action, resource: strings.Replace(arn, ":cluster/", ":access-entry/", 1) + "/*", some: true}))
			if v.clusters[arn].Mode == "CONFIG_MAP" {
				one = one.and(awsOpen("the cluster accepts access entries, which its authentication mode does not allow now"))
			}
			if one.answer != no {
				v.clusterRights = append(v.clusterRights, awsClusterRight{s.node, arn, one.verified, v.grounds(one.by...)})
			}
		}
	}
	if a.management {
		v.organization(s, a)
	}
}

// organization adds the ways of the management account to the others.
func (v *awsView) organization(s *awsSubject, a *awsAccount) {
	members := &awsFamily{name: "every account of the organization", pattern: "arn:" + a.partition + ":iam::*:root", account: a.id}
	for id, unit := range inOrder(v.units) {
		if unit.Kind == "account" && id != a.id {
			members.members = append(members.members, awsMember{arn: "arn:" + a.partition + ":iam::" + id + ":root", node: v.account(id, a.partition).control.node})
		}
	}
	v.link(s, &awsRoot.kind, awsRoot.steps, members, nil, awsRoot.condition())
	for _, w := range awsOrgWays {
		if !s.can(w.steps) {
			continue
		}
		if one := v.hold(s, w.steps, "", nil).and(w.condition()); one.answer != no {
			n := v.b.node(node{id: "aws:organization:" + a.id, provider: AWS, kind: "organization", name: "administrator of the organization", place: a.id})
			v.b.target(n)
			v.spread(n, &awsOrgHolds, members, awsVerdict{})
			v.b.edge(s.node, n, &w.kind, one.verified, v.grounds(one.by...)...)
		}
	}
	if !s.literal && s.can(awsGuardSteps) && v.hold(s, awsGuardSteps, "arn:"+a.partition+":organizations::"+a.id+":policy/*", nil).answer != no {
		v.b.expose(&exposedAWSGuards, s.kind+" "+s.name)
	}
}

// awsCaller is who asks for a role: an identity or a whole account, a service, or the holder
// of a token. All are empty for somebody who is not known.
type awsCaller struct {
	who     *awsSubject // without an ARN: any identity of the account
	service string
	issuer  string // of a token, or the ARN of a SAML provider
}

// How a statement of a trust policy names a caller.
const (
	awsNotNamed = iota
	awsAccountNamed
	awsSessionNamed
	awsNamed
)

var awsServiceRegion = regexp.MustCompile(`\.[a-z]{2}(-[a-z]+)+-\d\.`)

// awsService removes the region and the country from the name of a service.
func awsService(name string) string {
	return awsServiceRegion.ReplaceAllString(strings.TrimSuffix(name, ".cn"), ".")
}

// awsIssuerOf gives the issuer that a federated principal names, or the principal itself.
func awsIssuerOf(principal string) string {
	if _, url, ok := strings.Cut(principal, ":oidc-provider/"); ok {
		return url
	}
	return principal
}

// awsAccountOf gives the account that a principal stands for as a whole, or nothing.
func awsAccountOf(principal string) string {
	if isAccount(principal) {
		return principal
	}
	if p, ok := awsParts(principal); ok && p[2] == "iam" && p[5] == "root" {
		return p[4]
	}
	return ""
}

func (c *awsCaller) namedBy(p awsPrincipal) int {
	named := false
	switch {
	case p.Type == "Service":
		named = c.service != "" && awsService(p.Value) == awsService(c.service)
	case p.Type == "Federated":
		named = c.issuer != "" && awsIssuerOf(p.Value) == c.issuer
	case p.Type != "AWS":
	case p.Value == "*":
		named = true
	case c.who == nil:
	case awsAccountOf(p.Value) != "":
		if awsAccountOf(p.Value) == c.who.account {
			return awsAccountNamed
		}
	case p.Value == c.who.arn:
		named = true
	default:
		role, ok := strings.CutPrefix(p.Value, "arn:"+c.who.partition+":sts::"+c.who.account+":assumed-role/")
		if name, _, _ := strings.Cut(role, "/"); ok && c.who.kind == "role" && strings.EqualFold(name, c.who.name) {
			return awsSessionNamed
		}
	}
	if named {
		return awsNamed
	}
	return awsNotNamed
}

// named tells how a statement names the caller.
func (v *awsView) named(c *awsCaller, r *awsRule) int {
	best := awsNotNamed
	if !v.b.spend(1 + 8*(len(r.Principals)+len(r.NotPrincipals))) {
		return best
	}
	for _, list := range [][]awsPrincipal{r.Principals, r.NotPrincipals} {
		for _, p := range list {
			best = max(best, c.namedBy(p))
		}
	}
	if len(r.NotPrincipals) == 0 {
		return best
	}
	if best == awsNotNamed {
		return awsNamed
	}
	return awsNotNamed
}

// trusts evaluates the trust policy of a role and the resource control policies above it. The
// first answer is about a statement that names the caller or everybody, the second about one
// that names the account of the caller and leaves the decision to it.
func (v *awsView) trusts(x *awsSubject, c awsCaller, action int, context map[string][]string) (named, account awsVerdict) {
	q := &awsAsk{action: action, resource: x.arn, context: context}
	open := func(r *awsRule, text string) (answer, []awsReason) {
		a, list := v.conditions(r, c.who, q)
		for i := range list {
			list[i] = awsReason{text: text + list[i].cond.text(), open: true} // the same for all roles with this condition
		}
		return a, list
	}
	for _, r := range x.trust {
		if r.Deny || !r.about.has(action) {
			continue
		}
		how := v.named(&c, r)
		if how == awsNotNamed {
			continue
		}
		a, list := open(r, "the trust policy demands ")
		if a == no {
			continue
		}
		one := awsVerdict{answer: a, verified: true, by: append([]awsReason{{rule: r, action: action}}, list...)}
		if how == awsSessionNamed {
			one.answer = unknown
			one.by = append(one.by, awsReason{text: "the trust policy names a single session of the role", open: true})
		}
		if how == awsAccountNamed {
			account = account.or(one)
		} else {
			named = named.or(one)
		}
	}
	deny := func(r *awsRule, text string, about answer, at string) {
		a, list := open(r, text)
		if a != no && about == unknown {
			a, list = unknown, append(list, awsReason{rule: r, action: action, resource: at, open: true})
		}
		switch a {
		case yes:
			named = awsVerdict{blocked: &awsReason{rule: r, action: action}}
			account = named
		case unknown:
			limit := awsVerdict{answer: unknown, by: list}
			named, account = named.and(limit), account.and(limit)
		}
	}
	for _, r := range x.trust {
		if !r.Deny || !r.about.has(action) {
			continue
		}
		how := v.named(&c, r)
		// NotPrincipal denies everybody who has a boundary, also when it names the caller.
		capped := len(r.NotPrincipals) > 0 && c.who != nil && c.who.limit != nil
		if capped || how == awsNamed || how == awsAccountNamed { // a session can get another name
			deny(r, "the trust policy denies it with ", yes, "")
		}
	}
	for _, level := range x.levels {
		for _, r := range level.resource {
			if !r.Deny || !r.about.has(action) {
				continue
			}
			if some, _, at := v.covers(r, r.Resources, c.who, q, x.arn); some != no {
				deny(r, "a resource control policy denies it with ", some, at)
			}
		}
	}
	return named, account
}

// assume evaluates both sides of sts:AssumeRole. A caller that is named in the same
// account needs no permission of its own; in all other cases it does.
func (v *awsView) assume(s, x *awsSubject) awsVerdict {
	if s.partition != x.partition || s == x {
		return awsVerdict{}
	}
	named, account := v.trusts(x, awsCaller{who: s}, awsDoAssume, nil)
	q := awsAsk{action: awsDoAssume, resource: x.arn}
	var out awsVerdict
	if named.answer != no && s.account == x.account {
		q.given, q.user = true, s.kind == "user"
		if out = named.and(v.ask(s, q)); out.answer == yes || out.blocked != nil {
			return out
		}
		q.given, q.user = false, false
	}
	trust := named.or(account)
	if trust.answer == no {
		return out.or(trust)
	}
	return out.or(v.ask(s, q).and(trust))
}

// linkAssume adds the edges to the roles of a list that an identity can assume. Many for
// which the same decides get one edge together.
func (v *awsView) linkAssume(s *awsSubject, roles []*awsSubject) {
	type group struct {
		awsVerdict
		awsFamily
	}
	groups := map[string]*group{}
	var order []*group
	for _, x := range roles {
		if s.literal && x.account == s.account { // the administrator of the account has it already
			continue
		}
		if !v.b.spend(1) {
			return
		}
		one := v.assume(s, x)
		if one.answer == no {
			if one.blocked != nil && x.strong {
				v.b.block(s.node, x.node, &awsAssume, v.grounds(*one.blocked)[0])
			}
			continue
		}
		var own, shared []awsReason
		for _, r := range one.by {
			if r.rule != nil && slices.Contains(x.trust, r.rule) {
				own = append(own, r)
			} else {
				shared = append(shared, r)
			}
		}
		key := fmt.Sprint(one.verified, v.grounds(shared...))
		g := groups[key]
		if g == nil {
			g = &group{awsVerdict{verified: one.verified, by: shared}, awsFamily{account: s.account}}
			groups[key] = g
			order = append(order, g)
		}
		g.members = append(g.members, awsMember{arn: x.arn, node: x.node, who: x, also: own})
	}
	for _, g := range order {
		if len(order) == 1 && len(g.members) > maxAWSDirect && slices.Contains(roles, s) {
			// With itself among them, a role shares the node with all others that are in the list.
			named, account := v.trusts(s, awsCaller{who: s}, awsDoAssume, nil)
			own := named.or(account).by
			g.members = append(g.members, awsMember{arn: s.arn, node: s.node, who: s, also: own[:min(1, len(own))]})
			slices.SortStableFunc(g.members, func(x, y awsMember) int { return cmp.Compare(x.arn, y.arn) })
		}
		g.name = strconv.Itoa(len(g.members)) + " roles whose trust policies admit the caller"
		v.spread(s.node, &awsAssume, &g.awsFamily, g.awsVerdict)
	}
}

// awsPersonal are condition keys whose value differs between the identities of an account.
func awsPersonal(key string) bool {
	switch key {
	case "aws:principalarn", "aws:userid", "aws:username", "aws:principaltype":
		return true
	}
	return strings.HasPrefix(key, "aws:principaltag/")
}

// personal tells whether the trust of a role depends on which identity of an account asks.
func (x *awsSubject) personal() bool {
	depends := func(rules []*awsRule, principals bool) bool {
		return slices.ContainsFunc(rules, func(r *awsRule) bool {
			if !r.about.has(awsDoAssume) {
				return false
			}
			return slices.ContainsFunc(r.tests, func(t awsTest) bool { return awsPersonal(t.key) }) ||
				principals && (r.Deny || len(r.NotPrincipals) > 0)
		})
	}
	return depends(x.trust, true) || slices.ContainsFunc(x.levels, func(l awsLevel) bool { return depends(l.resource, false) })
}

// trusted looks at who may assume a role. It adds the edges of those from outside and keeps
// the rest for the identities that are evaluated later.
func (v *awsView) trusted(x *awsSubject) {
	seen := map[awsPrincipal]bool{}
	for _, r := range x.trust {
		if r.Deny {
			continue
		}
		if len(r.NotPrincipals) > 0 {
			v.everyone(x, seen)
		}
		for _, p := range r.Principals {
			if p.Type == "Federated" {
				if v.b.spend(1 + len(v.clusters) + 4*len(r.tests)) {
					v.federated(x, r, p)
				}
				continue
			}
			if seen[p] || !r.about.has(awsDoAssume) || !v.b.spend(1) {
				continue
			}
			account := awsAccountOf(p.Value)
			switch {
			case p.Type == "Service":
				v.serves(x, awsService(p.Value))
			case p.Type != "AWS":
			case p.Value == "*":
				v.everyone(x, seen)
			case account != "":
				v.delegates(x, account, r)
			case strings.HasPrefix(p.Value, "arn:"):
				v.single(x, p.Value)
			case strings.HasPrefix(p.Value, "AIDA"), strings.HasPrefix(p.Value, "AROA"):
				v.b.expose(&exposedAWSStale, "role "+x.name+" of account "+x.account)
			}
			seen[p] = true
		}
	}
}

// serves notes that a service may assume the role, for the ways that pass it.
func (v *awsView) serves(x *awsSubject, service string) {
	context := map[string][]string{"aws:sourceaccount": {x.account}, "aws:principalisawsservice": {"true"}}
	one, _ := v.trusts(x, awsCaller{service: service}, awsDoAssume, context)
	if service == awsPods {
		tag, _ := v.trusts(x, awsCaller{service: service}, awsDoTag, context)
		one = one.and(tag)
	}
	if one.answer == no {
		return
	}
	a := v.accounts[x.account]
	unprofiled := service == awsEC2 && !v.profiled[x.arn]
	list := a.served[service]
	v.join(&list, x, one, "every role of account "+a.id+" that trusts "+service, "arn:"+x.partition+":iam::"+a.id+":role/*", unprofiled)
	a.served[service] = list
}

// join puts a role into the family of those whose trust leaves the same open.
func (v *awsView) join(list *[]*awsFamily, x *awsSubject, one awsVerdict, name, pattern string, unprofiled bool) {
	var open, also []awsReason
	for _, r := range one.by {
		if r.open {
			open = append(open, r)
		} else {
			also = append(also, r)
		}
	}
	i := slices.IndexFunc(*list, func(f *awsFamily) bool {
		return v.b.spend(1) && f.account == x.account && f.unprofiled == unprofiled && slices.Equal(f.open, open)
	})
	if i < 0 {
		i = len(*list)
		*list = append(*list, &awsFamily{name: name, pattern: pattern, open: open, unprofiled: unprofiled, account: x.account})
	}
	f := (*list)[i]
	f.members = append(f.members, awsMember{arn: x.arn, node: x.node, who: x, also: also})
}

// delegates handles a trust policy that names a whole account.
func (v *awsView) delegates(x *awsSubject, account string, r *awsRule) {
	a := v.accounts[account]
	if a == nil || !a.populated || a.partition != x.partition {
		c := awsCaller{who: &awsSubject{account: account, partition: x.partition}}
		if _, one := v.trusts(x, c, awsDoAssume, nil); one.answer != no {
			n := v.b.node(node{id: "arn:" + x.partition + ":iam::" + account + ":root", provider: AWS, kind: "account", name: "any identity of account " + account, place: account, start: startOutside})
			v.b.edge(n, x.node, &awsAssume, false, v.grounds(one.by...)...)
			if v.units[account].Kind == "" && !slices.ContainsFunc(r.tests, func(t awsTest) bool { return t.key == "sts:externalid" }) {
				v.b.expose(&exposedAWSThird, "role "+x.name+" of account "+x.account+" trusts account "+account)
			}
		}
		if a == nil || a.partition != x.partition {
			return
		}
	}
	if x.personal() {
		a.chosen.members = append(a.chosen.members, awsMember{arn: x.arn, node: x.node, who: x})
		return
	}
	if _, one := v.trusts(x, awsCaller{who: &awsSubject{account: account, partition: x.partition}}, awsDoAssume, nil); one.answer != no {
		v.join(&a.trusting, x, one, "every role of account "+x.account+" that trusts account "+account, "arn:"+x.partition+":iam::"+x.account+":role/*", false)
	}
}

// addRole adds a role to a list once. The roles come one after the other.
func addRole(to map[string][]*awsSubject, key string, x *awsSubject) {
	if list := to[key]; len(list) == 0 || list[len(list)-1] != x {
		to[key] = append(list, x)
	}
}

// single handles a trust policy that names one identity or one session.
func (v *awsView) single(x *awsSubject, arn string) {
	p, ok := awsParts(arn)
	if !ok {
		return
	}
	s := v.subjects[arn]
	if p[2] == "sts" {
		s = v.find(arn)
	}
	if s != nil {
		addRole(v.direct, s.arn, x)
		return
	}
	kind, name, _ := strings.Cut(p[5], "/")
	who := &awsSubject{arn: arn, partition: p[1], account: p[4], kind: kind, name: lastPart(name)}
	if one, _ := v.trusts(x, awsCaller{who: who}, awsDoAssume, nil); one.answer != no {
		n := v.b.node(node{id: arn, provider: AWS, kind: kind, name: name, place: p[4], start: startOutside})
		v.b.edge(n, x.node, &awsAssume, false, v.grounds(one.by...)...)
	}
}

// everyone handles a trust policy that names everybody. A condition on who asks makes a
// statement a trust in those whom it admits.
func (v *awsView) everyone(x *awsSubject, seen map[awsPrincipal]bool) {
	all := awsPrincipal{Type: "AWS", Value: "*"}
	if seen[all] {
		return
	}
	seen[all] = true
	nobody := awsCaller{}
	one, _ := v.trusts(x, nobody, awsDoAssume, nil)
	if one.answer == no {
		return
	}
	add := func(from int32) { v.b.edge(from, x.node, &awsAssume, false, v.grounds(one.by...)...) }
	open, asks := one.answer == yes, false
	for _, r := range x.trust {
		if r.Deny || !r.about.has(awsDoAssume) || v.named(&nobody, r) == awsNotNamed {
			continue
		}
		if c, _ := v.conditions(r, nil, &awsAsk{action: awsDoAssume, resource: x.arn}); c == no {
			continue
		}
		if slices.ContainsFunc(r.tests, func(t awsTest) bool { return strings.HasPrefix(t.key, "aws:principal") || t.key == "aws:userid" }) {
			asks = true
		} else {
			open = true
		}
	}
	if open {
		add(v.public())
		v.b.expose(&exposedAWSTrust, "role "+x.name+" of account "+x.account)
	} else {
		add(v.b.node(node{id: "aws:outside", provider: AWS, kind: "identity", name: "identities outside of the exports that a trust policy admits", start: startOutside}))
	}
	if asks {
		v.limited = append(v.limited, x)
	}
}

func (v *awsView) public() int32 {
	return v.b.node(node{id: "aws:public", provider: AWS, kind: "everyone", name: "anyone, also without an identity of a known account", start: startPublic})
}

// federated handles a trust in tokens or in a SAML provider. The service accounts of a known
// cluster are left to the ways between the providers.
func (v *awsView) federated(x *awsSubject, r *awsRule, p awsPrincipal) {
	issuer := awsIssuerOf(p.Value)
	if strings.Contains(issuer, ":saml-provider/") {
		context := map[string][]string{"saml:aud": {"https://signin.aws.amazon.com/saml"}}
		if claims, _ := awsClaims(r, "saml:aud"); len(claims) > 0 {
			context["saml:aud"] = []string{claims[0].value}
		}
		if one, _ := v.trusts(x, awsCaller{issuer: issuer}, awsDoSAML, context); one.answer != no {
			n := v.b.node(node{id: "aws:saml:" + issuer, provider: AWS, kind: "identity provider", name: "users of identity provider " + lastPart(issuer), place: x.account, start: startOutside})
			v.b.edge(n, x.node, &awsSAML, false, v.grounds(one.by...)...)
			if a := v.accounts[x.account]; strings.HasPrefix(issuer, strings.TrimSuffix(a.saml.pattern, "*")) {
				a.saml.members = append(a.saml.members, awsMember{arn: issuer, node: x.node, who: x, also: one.by})
			}
		}
		return
	}
	if !r.about.has(awsDoToken) {
		return
	}
	addRole(v.tokens, issuer, x)
	for _, c := range v.clusters {
		if c.Issuer == issuer {
			return
		}
	}
	prefix := strings.ToLower(issuer) + ":"
	context := map[string][]string{prefix + "aud": {"sts.amazonaws.com"}}
	if list, _ := awsClaims(r, prefix+"aud"); len(list) > 0 {
		context[prefix+"aud"] = []string{list[0].value}
	}
	claim, public := awsPublicIssuers[issuer]
	key := prefix + "sub"
	claims, limited := awsClaims(r, key)
	if !limited && claim != "" {
		key = prefix + claim
		claims, limited = awsClaims(r, key)
	}
	add := func(from int32, one awsVerdict) {
		v.b.edge(from, x.node, &awsToken, false, v.grounds(one.by...)...)
	}
	loose := func() {
		v.b.expose(&exposedAWSToken, "role "+x.name+" of account "+x.account+" trusts "+issuer)
	}
	if !limited {
		context[key] = nil
		one, _ := v.trusts(x, awsCaller{issuer: issuer}, awsDoToken, context)
		switch {
		case one.answer == no:
		case public && one.answer == yes:
			loose()
			add(v.public(), one)
		default: // the only customer of the issuer, or one that another condition names
			add(v.b.node(node{id: "aws:token:" + issuer, provider: AWS, kind: "token issuer", name: "any token of " + issuer, start: startOutside}), one)
		}
		return
	}
	for _, c := range claims {
		context[key] = []string{c.value}
		one, _ := v.trusts(x, awsCaller{issuer: issuer}, awsDoToken, context)
		if one.answer == no || !v.b.spend(1) {
			continue
		}
		_, tenant, _ := strings.Cut(c.value, ":")
		tenant, _, _ = strings.Cut(tenant, ":")
		anyone := public && (strings.HasPrefix(c.value, "*") || strings.HasPrefix(tenant, "*"))
		if public && (anyone || c.weak || strings.Contains(tenant, "*")) {
			loose()
		}
		if anyone {
			add(v.public(), one)
		} else {
			add(v.b.node(node{id: "aws:token:" + issuer + ":" + c.value, provider: AWS, kind: "token subject", name: c.value + " (" + issuer + ")", start: startOutside}), one)
		}
	}
}

// awsClaim is a value, or a pattern, that a trust policy demands of a token.
type awsClaim struct {
	value string
	weak  bool // the condition holds as well for a token without the claim
}

// awsClaims gives the values that a statement admits for a claim, and whether it limits the
// claim at all.
func awsClaims(r *awsRule, key string) (out []awsClaim, limited bool) {
	for _, t := range r.tests {
		if t.key != key || t.not || t.base != "stringequals" && t.base != "stringlike" && t.base != "stringequalsignorecase" {
			continue
		}
		limited = true
		for _, value := range t.Values {
			if t.base == "stringlike" || !strings.Contains(value, "*") { // elsewhere it is only a character, which no token has
				out = append(out, awsClaim{value, t.ifExists || t.set == awsForAll})
			}
		}
	}
	return out, limited
}

// acceptsToken tells whether a role accepts a token with this issuer, subject and audience,
// and what that rests on. The issuer has no https:// in front. When neither the trust policy nor
// the exports of the provider say something about the audience, that stays open.
func (v *awsView) acceptsToken(role, issuer, subject, audience string) (answer, []int32) {
	x := v.subjects[role]
	if x == nil {
		return no, nil
	}
	listed := false
	for arn, i := range v.issuers {
		if p, ok := awsParts(arn); ok && p[4] == x.account && strings.TrimPrefix(i.URL, "https://") == issuer && len(i.Audiences) > 0 {
			if !slices.Contains(i.Audiences, audience) {
				return no, nil
			}
			listed = true
		}
	}
	key := strings.ToLower(issuer)
	with := func(audience string) awsVerdict {
		one, _ := v.trusts(x, awsCaller{issuer: issuer}, awsDoToken, map[string][]string{key + ":sub": {subject}, key + ":aud": {audience}})
		return one
	}
	one := with(audience)
	if one.answer != no && !listed && with("an audience that nobody uses").answer == one.answer {
		one = one.and(awsOpen("the identity provider " + issuer + " in account " + x.account + " lists the audience " + audience))
	}
	return one.answer, v.grounds(one.by...)
}

// acceptsPod tells whether a role can be used with an association of EKS Pod Identity in the
// cluster with this ARN.
func (v *awsView) acceptsPod(p awsPodRole, cluster string) (answer, []int32) {
	x := v.subjects[p.Role]
	if x == nil {
		return no, nil
	}
	context := map[string][]string{
		"aws:principalisawsservice": {"true"}, "aws:sourceaccount": {x.account}, "aws:requesttag/eks-cluster-name": {p.Cluster},
		"aws:sourcearn": {cluster}, "aws:requesttag/eks-cluster-arn": {cluster},
		"aws:requesttag/kubernetes-namespace": {p.Namespace}, "aws:requesttag/kubernetes-service-account": {p.Account},
	}
	one, _ := v.trusts(x, awsCaller{service: awsPods}, awsDoAssume, context)
	tag, _ := v.trusts(x, awsCaller{service: awsPods}, awsDoTag, context)
	one = one.and(tag)
	return one.answer, v.grounds(one.by...)
}
