package cloudgraph

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	azSub   = "/subscriptions/11111111-0000-4000-8000-000000000001"
	azOther = "/subscriptions/11111111-0000-4000-8000-000000000002"
	azApp   = azSub + "/resourcegroups/app"
	azIDs   = azSub + "/resourcegroups/ids"
	azWeb   = azApp + "/providers/" + azureVM + "/web1"
	azGroup = azureManaged + "platform"

	azTenant = "99999999-0000-4000-8000-000000000001"

	azOwner       = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	azReader      = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
	azMachines    = "9980e02c-c2be-4d73-94e8-173b1dc7cf3c"
	azOperator    = "f1a07417-d97a-45cb-824c-7a7467783830" // of managed identities
	azLogs        = "92aaf0da-9dab-42b6-94a3-d43ce8d16293"
	azContributor = "b24988ac-6180-42a0-ab88-20f7382dd24c"

	azRun   = azureVM + "/runcommand/action"
	azWrite = azureGrantAction
)

// azureTest builds a collector with records of the model.
type azureTest struct {
	*Collector
	n int
}

func azureNew() *azureTest { return &azureTest{Collector: NewCollector(Limits{})} }

func (a *azureTest) grant(who, role, scope string, condition ...string) *azureTest {
	a.n++
	a.put(kindAzureGrant, fmt.Sprintf("grant-%05d", a.n), azureGrant{Scope: scope, Role: role, Principal: who, Condition: strings.Join(condition, "")})
	return a
}

func (a *azureTest) role(guid string, blocks ...azureBlock) *azureTest {
	a.put(kindAzureRole, guid, azureRole{Name: "Role " + guid, Custom: true, Scopes: []string{azSub}, Blocks: blocks})
	return a
}

func (a *azureTest) deny(d azureDeny) *azureTest {
	a.n++
	a.put(kindAzureDeny, fmt.Sprintf("deny-%05d", a.n), d)
	return a
}

func (a *azureTest) subject(id, kind string, change ...func(s *azureSubject)) *azureTest {
	s := azureSubject{Kind: kind, Name: id}
	if kind == azureServicePrincipal {
		s.App, s.Tenant = "app-of-"+id, azTenant
	}
	for _, f := range change {
		f(&s)
	}
	a.put(kindAzureSubject, id, s)
	return a
}

func (a *azureTest) group(id string, members ...string) *azureTest {
	a.subject(id, azureGroup)
	for _, member := range members {
		a.link(azureLink{Of: id, Who: member})
	}
	return a
}

func (a *azureTest) link(l azureLink) *azureTest {
	a.put(kindAzureLink, fmt.Sprintf("%t %s %s", l.Owner, l.Of, l.Who), l)
	return a
}

func (a *azureTest) owner(who string, of ...string) *azureTest {
	for _, one := range of {
		a.link(azureLink{Of: one, Who: who, Owner: true})
	}
	return a
}

// identity adds a user-assigned identity and gives its resource ID.
func (a *azureTest) identity(id, name string) string {
	resource := azIDs + "/providers/" + azureIdentity + "/" + name
	a.subject(id, azureManagedIdentity, func(s *azureSubject) { s.Resource, s.Tenant = resource, azTenant })
	return resource
}

func (a *azureTest) runs(resource string, r azureRunner) *azureTest {
	parts := strings.Split(resource, "/")
	r.Kind, r.Name = strings.Join(parts[len(parts)-3:len(parts)-1], "/"), parts[len(parts)-1]
	a.put(kindAzureRunner, resource, r)
	return a
}

func (a *azureTest) entra(who, role string, change ...func(e *azureEntra)) *azureTest {
	e := azureEntra{Principal: who, Role: role, Scope: "/"}
	for _, f := range change {
		f(&e)
	}
	a.n++
	a.put(kindAzureEntra, fmt.Sprintf("entra-%05d", a.n), e)
	return a
}

func azurePermit(e *azureEntra) { e.Permission, e.Scope = true, "Microsoft Graph" }

// view gives the indexes that the graph is made with.
func (a *azureTest) view(t testing.TB) *azureView {
	t.Helper()
	b := newBuilder(context.Background(), a.Collector)
	b.azure()
	return b.azureView
}

func azureOne(action string, data bool) *azureWay {
	return &azureWay{need: [][]string{{action}}, data: data}
}

// Conditions as the portal writes them.
func azureOnlyRoles(roles ...string) string {
	return "(\n (\n  !(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})\n )\n OR\n (\n  @Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {" +
		strings.Join(roles, ", ") + "}\n )\n)\nAND\n(\n (\n  !(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})\n )\n OR\n (\n  @Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {" +
		strings.Join(roles, ", ") + "}\n )\n)"
}

func TestAzureQuestion(t *testing.T) {
	const custom, second = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	assign := azureWays[azureIdentity][1]
	identity := azIDs + "/providers/" + azureIdentity + "/deployer"
	allow := func(actions ...string) azureBlock { return azureBlock{Actions: actions} }
	everyone := azureDeny{Scope: azApp, Principals: []string{azureEveryone}, Blocks: []azureBlock{allow(azureVM + "/*")}}
	banned := func(change func(d *azureDeny)) azureDeny { d := everyone; change(&d); return d }

	for _, c := range []struct {
		name  string
		given func(a *azureTest)
		way   *azureWay
		scope string
		want  answer
	}{
		// Scopes.
		{"at the scope", func(a *azureTest) { a.grant("dev", azMachines, azWeb) }, azureOne(azRun, false), azWeb, yes},
		{"from the group", func(a *azureTest) { a.grant("dev", azMachines, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"from the subscription", func(a *azureTest) { a.grant("dev", azMachines, azSub) }, azureOne(azRun, false), azWeb, yes},
		{"from the root", func(a *azureTest) { a.grant("dev", azMachines, "/") }, azureOne(azRun, false), azWeb, yes},
		{"another subscription", func(a *azureTest) { a.grant("dev", azMachines, azOther) }, azureOne(azRun, false), azWeb, no},
		{"another group", func(a *azureTest) { a.grant("dev", azMachines, azIDs) }, azureOne(azRun, false), azWeb, no},
		{"a part of the name is no parent", func(a *azureTest) { a.grant("dev", azMachines, azApp) }, azureOne(azRun, false), azApp + "-prod/providers/" + azureVM + "/web1", no},
		{"nor of a resource", func(a *azureTest) { a.grant("dev", azMachines, azWeb) }, azureOne(azRun, false), azWeb + "0", no},
		{"a child does not give the parent", func(a *azureTest) { a.grant("dev", azMachines, azWeb) }, azureOne(azRun, false), azApp, no},
		{"a namespace below a cluster", func(a *azureTest) { a.grant("dev", "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b", azApp) }, azureOne(azureAKS+"/secrets/read", true), azApp + "/providers/" + azureAKS + "/aks1/namespaces/prod", yes},
		{"management group", func(a *azureTest) { a.grant("dev", azMachines, azGroup) }, azureOne(azRun, false), azWeb, unknown},
		{"the management group itself", func(a *azureTest) { a.grant("dev", azOwner, azGroup) }, azureOne(azRun, false), azGroup, yes},
		{"the management group of the whole tenant", func(a *azureTest) {
			a.identity("deployer", "deployer")
			a.grant("dev", azMachines, azureManaged+azTenant)
		}, azureOne(azRun, false), azWeb, yes},
		{"the one of the tenant is above the others", func(a *azureTest) {
			a.identity("deployer", "deployer")
			a.grant("dev", azOwner, azureManaged+azTenant)
		}, azureOne(azRun, false), azGroup, yes},
		{"the one of another tenant", func(a *azureTest) { a.grant("dev", azMachines, azureManaged+azTenant) }, azureOne(azRun, false), azWeb, unknown},
		{"one of two tenants", func(a *azureTest) {
			a.identity("deployer", "deployer")
			a.subject("x", azureManagedIdentity, func(s *azureSubject) { s.Tenant = "another" }).grant("dev", azMachines, azureManaged+azTenant).grant("dev", azMachines, azureManaged+"another")
		}, azureOne(azRun, false), azWeb, unknown},
		{"another management group", func(a *azureTest) { a.grant("dev", azOwner, azGroup) }, azureOne(azRun, false), azGroup + "2", no},
		{"the surer one of two", func(a *azureTest) { a.grant("dev", azMachines, azGroup).grant("dev", azMachines, azSub) }, azureOne(azRun, false), azWeb, yes},

		// Roles.
		{"another principal", func(a *azureTest) { a.grant("ops", azMachines, azApp) }, azureOne(azRun, false), azWeb, no},
		{"built in and not in the exports", func(a *azureTest) { a.grant("dev", azOwner, azSub) }, azureOne(azWrite, false), azSub, yes},
		{"an export comes before the built-in one", func(a *azureTest) { a.role(azOwner, allow("*/read")).grant("dev", azOwner, azSub) }, azureOne(azWrite, false), azSub, no},
		{"an export with the name only", func(a *azureTest) { a.role(azOwner).grant("dev", azOwner, azSub) }, azureOne(azWrite, false), azSub, yes},
		{"a role that nobody knows", func(a *azureTest) { a.grant("dev", custom, azSub) }, azureOne(azRun, false), azSub, no},
		{"without regard to the case", func(a *azureTest) {
			a.role(custom, allow("Microsoft.Compute/virtualMachines/runCommand/Action")).grant("dev", custom, azApp)
		}, azureOne(azRun, false), azWeb, yes},
		{"star for everything", func(a *azureTest) { a.role(custom, allow("*")).grant("dev", custom, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"star over a slash", func(a *azureTest) { a.role(custom, allow("Microsoft.Compute/*")).grant("dev", custom, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"star in the middle", func(a *azureTest) { a.role(custom, allow("Microsoft.Compute/*/action")).grant("dev", custom, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"star at the start", func(a *azureTest) { a.role(custom, allow("*/read")).grant("dev", custom, azApp) }, azureOne(azRun, false), azWeb, no},
		{"excluded in the block", func(a *azureTest) {
			a.role(custom, azureBlock{Actions: []string{"*"}, NotActions: []string{"Microsoft.Compute/virtualMachines/runCommand/*"}}).grant("dev", custom, azApp)
		}, azureOne(azRun, false), azWeb, no},
		{"excluded in one block, allowed in another", func(a *azureTest) {
			a.role(custom, azureBlock{Actions: []string{"*"}, NotActions: []string{azRun}}, allow(azRun)).grant("dev", custom, azApp)
		}, azureOne(azRun, false), azWeb, yes},
		{"excluded in one role, allowed in another", func(a *azureTest) {
			a.role(custom, azureBlock{Actions: []string{"*"}, NotActions: []string{azRun}}).role(second, allow(azRun)).grant("dev", custom, azApp).grant("dev", second, azSub)
		}, azureOne(azRun, false), azWeb, yes},
		{"contributor does not give roles", func(a *azureTest) { a.grant("dev", azContributor, azSub) }, azureOne(azWrite, false), azSub, no},
		{"contributor makes an identity trust an issuer", func(a *azureTest) { a.grant("dev", azContributor, azSub) }, azureWays[azureIdentity][0], identity, yes},

		// Data actions.
		{"star has no data actions", func(a *azureTest) { a.grant("dev", azOwner, azSub) }, azureOne(azureVM+"/login/action", true), azWeb, no},
		{"a data action", func(a *azureTest) { a.grant("dev", "fb879df8-f326-4884-b1cf-06f3ad86be52", azSub) }, azureOne(azureVM+"/login/action", true), azWeb, yes},
		{"a data action is no action", func(a *azureTest) { a.grant("dev", "fb879df8-f326-4884-b1cf-06f3ad86be52", azSub) }, azureOne(azureVM+"/login/action", false), azWeb, no},
		{"an excluded data action", func(a *azureTest) {
			a.role(custom, azureBlock{DataActions: []string{"*"}, NotDataActions: []string{azureVM + "/*"}}).grant("dev", custom, azApp)
		}, azureOne(azureVM+"/login/action", true), azWeb, no},

		// Both ways to write the right to attach an identity.
		{"assign as the built-in role has it", func(a *azureTest) { a.grant("dev", azOperator, azIDs) }, assign, identity, yes},
		{"assign as it is published", func(a *azureTest) { a.role(custom, allow(azureAssignName)).grant("dev", custom, azIDs) }, assign, identity, yes},
		{"no assign", func(a *azureTest) { a.grant("dev", "e40ec5ca-96e0-45a2-b4ff-59039f2c2b59", azIDs) }, assign, identity, no},

		// Groups.
		{"through a group", func(a *azureTest) { a.group("devs", "dev").grant("devs", azMachines, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"through a group in a group", func(a *azureTest) { a.group("devs", "dev").group("staff", "devs").grant("staff", azMachines, azApp) }, azureOne(azRun, false), azWeb, yes},
		{"through groups in a circle", func(a *azureTest) {
			a.group("a", "b", "dev").group("b", "a").group("c", "b").grant("c", azMachines, azApp)
		}, azureOne(azRun, false), azWeb, yes},
		{"not in the group", func(a *azureTest) { a.group("devs", "ops").grant("devs", azMachines, azApp) }, azureOne(azRun, false), azWeb, no},

		// Deny assignments.
		{"denied to everyone", func(a *azureTest) { a.grant("dev", azOwner, azSub).deny(everyone) }, azureOne(azRun, false), azWeb, no},
		{"denied elsewhere", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Scope = azIDs }))
		}, azureOne(azRun, false), azWeb, yes},
		{"denied to nobody knows whom", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Principals = nil }))
		}, azureOne(azRun, false), azWeb, unknown},
		{"another action denied", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Blocks = []azureBlock{allow("*/delete")} }))
		}, azureOne(azRun, false), azWeb, yes},
		{"excluded from what is denied", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Blocks = []azureBlock{{Actions: []string{"*"}, NotActions: []string{azRun}}} }))
		}, azureOne(azRun, false), azWeb, yes},
		{"left out", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Except = []string{"dev"} }))
		}, azureOne(azRun, false), azWeb, yes},
		{"left out through a group", func(a *azureTest) {
			a.group("devs", "dev").grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Except = []string{"devs"} }))
		}, azureOne(azRun, false), azWeb, yes},
		{"denied to another", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Principals = []string{"ops"} }))
		}, azureOne(azRun, false), azWeb, yes},
		{"denied to the group", func(a *azureTest) {
			a.group("devs", "dev").grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Principals = []string{"devs"} }))
		}, azureOne(azRun, false), azWeb, no},
		{"only here, above", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.OnlyHere = true }))
		}, azureOne(azRun, false), azWeb, yes},
		{"only here, at the scope", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.OnlyHere, d.Scope = true, azWeb }))
		}, azureOne(azRun, false), azWeb, no},
		{"denied with a condition", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Condition = "x" }))
		}, azureOne(azRun, false), azWeb, unknown},
		{"denied by a block with a condition", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Blocks = []azureBlock{{Actions: []string{"*"}, Condition: "x"}} }))
		}, azureOne(azRun, false), azWeb, unknown},
		{"denied on a management group", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(banned(func(d *azureDeny) { d.Scope = azGroup }))
		}, azureOne(azRun, false), azWeb, unknown},
		{"one spelling denied", func(a *azureTest) {
			a.grant("dev", azOwner, azSub).deny(azureDeny{Scope: azSub, Principals: []string{"dev"}, Blocks: []azureBlock{allow(azureAssignName)}})
		}, assign, identity, unknown},

		// Conditions.
		{"a condition", func(a *azureTest) { a.grant("dev", azMachines, azApp, "@Resource[x] StringEquals 'y'") }, azureOne(azRun, false), azWeb, unknown},
		{"a condition of a block", func(a *azureTest) {
			a.role(custom, azureBlock{Actions: []string{"*"}, Condition: "@Resource[x] StringEquals 'y'"}).grant("dev", custom, azApp)
		}, azureOne(azRun, false), azWeb, unknown},
		{"a condition about something else", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(azReader)) }, azureOne(azRun, false), azWeb, yes},
		{"only weak roles", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(azReader, azMachines)) }, azureOne(azWrite, false), azSub, no},
		{"also a strong role", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(azReader, azOwner)) }, azureOne(azWrite, false), azSub, unknown},
		{"contributor is strong enough", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(azContributor)) }, azureOne(azWrite, false), azSub, unknown},
		{"a role that nobody knows in the list", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(custom)) }, azureOne(azWrite, false), azSub, unknown},
		{"all but some roles", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, strings.ReplaceAll(azureOnlyRoles(azOwner), "ForAnyOfAnyValues:GuidEquals", "ForAnyOfAllValues:GuidNotEquals"))
		}, azureOne(azWrite, false), azSub, unknown},
		{"only a kind of principal", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'User'))")
		}, azureOne(azWrite, false), azSub, unknown},
		{"weak roles and a kind of principal", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] GuidEquals {"+azReader+"} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase 'User'))")
		}, azureOne(azWrite, false), azSub, no},
		{"weak roles or something else", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] GuidEquals {"+azReader+"} OR @Request[x] StringEquals 'y'))")
		}, azureOne(azWrite, false), azSub, unknown},
		{"weak roles, through Privileged Identity Management", func(a *azureTest) { a.grant("dev", azOwner, azSub, azureOnlyRoles(azReader)) }, azureControls[3], azSub, unknown},
		{"a limit on taking roles away only", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] GuidEquals {"+azReader+"}))")
		}, azureControls[2], azSub, yes},
		{"no brackets", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "@Request[x] StringEquals 'y' OR @Request[z] StringEquals 'y' AND @Request[a:RoleDefinitionId] GuidEquals {"+azReader+"}")
		}, azureOne(azWrite, false), azSub, unknown},
		{"brackets in a text", func(a *azureTest) {
			a.grant("dev", azOwner, azSub, "@Request[x] StringEquals ')(' OR (@Request[a:RoleDefinitionId] GuidEquals {"+azReader+"})")
		}, azureOne(azWrite, false), azSub, unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := azureNew()
			c.given(a)
			v := a.view(t)
			got, grounds := v.may("dev", c.way, c.scope)
			if got != c.want {
				t.Errorf("got %d, want %d", got, c.want)
			}
			open := slices.ContainsFunc(grounds, func(g int32) bool { return v.grounds[g].open })
			if open != (got == unknown) {
				t.Errorf("answer %d with an open ground: %t", got, open)
			}
		})
	}
}

// may answers one question: whether a principal, through itself or its groups, can do
// something at a scope.
func (v *azureView) may(who string, w *azureWay, scope string) (answer, []int32) {
	groups := v.groupsOf(who)
	out, grounds := no, []int32(nil)
	for at, sure := range v.over(scope) {
		for _, h := range v.grants[at] {
			if !v.spend(1) || !slices.Contains(groups, h.Principal) {
				continue
			}
			a, open := v.allows(h, w)
			if a = min(a, sure); a > out {
				if sure == unknown {
					open = v.open(azureBelow(at))
				}
				out, grounds = a, []int32{v.ground(h.text), open}
			}
		}
	}
	if ban, by := v.denied(who, w, scope, false); out != no && ban != no {
		return min(out, ban.not()), append(grounds, by)
	}
	return out, grounds
}

func azS(object string) string { return azureSubjectID(object) }

// azAll is the node for all resources of a type below a scope.
func azAll(kind, set, scope string) string { return "azure:all:" + kind + ":" + set + ":" + scope }

func azureIs(g *Graph, id string) (target bool, begin start) {
	i, ok := g.index[id]
	if !ok {
		return false, startNone
	}
	return g.nodes[i].target, g.nodes[i].start
}

func azureExposed(g *Graph, e *exposure) int {
	for _, x := range g.exposed {
		if x.title == e.title {
			return x.count
		}
	}
	return 0
}

const (
	azStatic      = "static_snapshot"
	azConditional = "conditional"
)

type azureWant struct{ from, name, to, status string }

func azureCheck(t *testing.T, g *Graph, wants ...azureWant) {
	t.Helper()
	for _, w := range wants {
		if got := related(g, w.from, w.name, w.to); got != w.status {
			t.Errorf("%s [%s] %s: got %q, want %q", w.from, w.name, w.to, got, w.status)
		}
	}
	if t.Failed() {
		t.Log(strings.Join(edgeList(g), "\n"))
	}
}

// A role on one resource group reaches the owner of the subscription over the identity of a machine.
func TestAzureMachineWithStrongIdentity(t *testing.T) {
	a := azureNew()
	deployer := a.identity("deployer", "deployer")
	a.subject("dev", azureUser).subject("web1", azureManagedIdentity).subject("lead", azureUser)
	a.grant("dev", azMachines, azApp).grant("lead", azMachines, azApp+"-prod").grant("deployer", azOwner, azSub)
	a.runs(azWeb, azureRunner{Principal: "web1", Identities: []string{deployer}})
	g := graphOf(t, a.Collector)

	all := azAll(azureVM, "", azApp)
	azureCheck(t, g,
		azureWant{azS("dev"), "Microsoft.Compute/virtualMachines/runCommand/action", all, azStatic},
		azureWant{azS("dev"), "Microsoft.Compute/virtualMachines/write", all, ""}, // one way is enough
		azureWant{all, "contains", azS(azWeb), azStatic},
		azureWant{azS(azWeb), "managed identity", azS("web1"), azStatic},
		azureWant{azS(azWeb), "managed identity", azS("deployer"), azStatic},
		azureWant{azS("deployer"), azureControls[0].kind.name, azureControlID(azSub), azStatic},
		azureWant{azureControlID(azSub), "contains", azAll(azureVM, "", azSub), azStatic},
		azureWant{azS("deployer"), "Microsoft.Compute/virtualMachines/runCommand/action", azAll(azureVM, "", azSub), ""},
	)
	if !reaches(g, azS("dev"), azS("deployer")) || reaches(g, azS("lead"), azS(azWeb)) {
		t.Error("app and app-prod are mixed up")
	}
	for id, want := range map[string]bool{azS("deployer"): true, azureControlID(azSub): true, azS("dev"): false, azS(azWeb): false} {
		if got, _ := azureIs(g, id); got != want {
			t.Errorf("%s: target is %t", id, got)
		}
	}
	for id, want := range map[string]start{azS("dev"): startPerson, azS("web1"): startRobot, azS(azWeb): startWorkload, all: startNone} {
		if _, got := azureIs(g, id); got != want {
			t.Errorf("%s: start is %d", id, got)
		}
	}
	text := "role assignment: Virtual Machine Contributor for dev on " + azApp
	if !slices.ContainsFunc(edgeList(g), func(s string) bool { return strings.HasSuffix(s, text) }) {
		t.Error("the assignment is not named")
	}
}

// Each way works alone with exactly the actions that it needs, and with nothing less.
func TestAzureEachWay(t *testing.T) {
	const role = "dddddddd-0000-4000-8000-000000000001"
	for _, kind := range azureTypes {
		resource := azApp + "/providers/" + kind + "/x"
		for _, w := range azureWays[kind] {
			build := func(actions []string, data bool) *Graph {
				a := azureNew()
				a.subject("dev", azureUser).grant("dev", role, azApp)
				block := azureBlock{Actions: actions}
				if data {
					block = azureBlock{DataActions: actions}
				}
				a.role(role, block)
				switch kind {
				case azureAKS:
					a.put(kindAzureCluster, resource, azureCluster{Name: "x", AzureRBAC: true})
				case azureIdentity:
					a.subject("x", azureManagedIdentity, func(s *azureSubject) { s.Resource = resource })
				default:
					a.runs(resource, azureRunner{Principal: "x"})
				}
				return graphOf(t, a.Collector)
			}
			var actions []string
			for _, one := range w.need {
				actions = append(actions, one[len(one)-1])
			}
			if w.assign {
				actions = append(actions, "microsoft.containerinstance/containergroups/write")
			}
			to := azAll(kind, w.set, azApp)
			azureCheck(t, build(actions, w.data), azureWant{azS("dev"), w.kind.name, to, azStatic})
			if g := build(actions, !w.data); reaches(g, azS("dev"), to) {
				t.Errorf("%s: data actions and actions are the same", w.kind.name)
			}
			for i := range actions {
				if g := build(slices.Delete(slices.Clone(actions), i, i+1), w.data); related(g, azS("dev"), w.kind.name, to) != "" {
					t.Errorf("%s: works without %s", w.kind.name, actions[i])
				}
			}
		}
	}
}

func TestAzureSettingsOfResources(t *testing.T) {
	a := azureNew()
	a.subject("logs", azureUser).grant("logs", azLogs, azApp)
	a.runs(azWeb, azureRunner{Principal: "web1", NoExtensions: true}).runs(azWeb+"2", azureRunner{Principal: "web2"})
	aks := azApp + "/providers/" + azureAKS + "/"
	for name, c := range map[string]azureCluster{
		"plain": {}, "nolocal": {NoLocal: true, Entra: true, Admins: []string{"admins"}}, "rbac": {NoLocal: true, Entra: true, AzureRBAC: true}, "old": {NoLocal: true, Admins: []string{"admins"}},
	} {
		c.Name = name
		a.put(kindAzureCluster, aks+name, c)
	}
	a.grant("admin", "0ab0b1a8-8aac-4efd-b8c2-3ee1fb270be8", azApp).grant("user", "4abbcc35-e782-43d8-92c5-2d3f1bd2253f", azApp).grant("data", "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b", azApp)
	g := graphOf(t, a.Collector)
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"logs", azWeb, false}, {"logs", azWeb + "2", true},
		{"admin", aks + "plain", true}, {"admin", aks + "nolocal", true}, // commands through Azure, conditional
		{"user", aks + "plain", true}, {"user", aks + "old", true}, {"user", aks + "nolocal", false},
		{"data", aks + "rbac", true}, {"data", aks + "nolocal", false}, {"data", aks + "plain", true}, // reads the user credential, too
	} {
		if got := reaches(g, azS(c.from), azS(c.to)); got != c.want {
			t.Errorf("%s to %s: %t", c.from, c.to, got)
		}
	}
	run := azAll(azureAKS, "that run commands", azApp)
	azureCheck(t, g,
		azureWant{run, "contains", azS(aks + "plain"), azStatic}, azureWant{run, "contains", azS(aks + "nolocal"), azConditional},
		azureWant{azAll(azureAKS, "with local accounts", azApp), "contains", azS(aks + "nolocal"), ""},
		azureWant{azS("admins"), azureAdminList.name, azS(aks + "nolocal"), azStatic}, azureWant{azS("admins"), azureAdminList.name, azS(aks + "old"), ""},
	)
	if azureExposed(g, &azureLocalAdmin) != 1 {
		t.Error("the local accounts are not shown")
	}
}

// What the built-in roles allow on clusters and machines, by the public list of these roles.
func TestAzureBuiltinRoles(t *testing.T) {
	const manage, cluster, admin, desktop = "ed7f3fbd-7b88-4dd4-9017-9adb7ce333f8", "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b", "3498e952-d568-435e-9b2c-8d77e338d7f7", "a959dbd1-f747-45e3-8ba6-dd80f235f97c"
	for _, c := range []struct {
		role, action string
		data         bool
		want         answer
	}{
		{manage, azureAKS + "/listclusteradmincredential/action", false, yes}, {manage, azureAKS + "/listclusterusercredential/action", false, yes},
		{manage, azureAKS + "/runcommand/action", false, yes}, {manage, azureAKS + "/write", false, yes}, {manage, azureAKS + "/secrets/read", true, no},
		{cluster, azureAKS + "/listclusterusercredential/action", false, yes}, {cluster, azureAKS + "/listclusteradmincredential/action", false, no},
		{cluster, azureAKS + "/namespaces/write", true, yes},
		{admin, azureAKS + "/listclusterusercredential/action", false, yes}, {admin, azureAKS + "/namespaces/write", true, no},
		{admin, azureAKS + "/rbac.authorization.k8s.io/clusterrolebindings/write", true, yes},
		{desktop, azureVM + "/runcommands/write", false, yes},
	} {
		if got, _ := azureNew().grant("dev", c.role, azApp).view(t).may("dev", azureOne(c.action, c.data), azApp); got != c.want {
			t.Errorf("%s %s: got %d, want %d", azureBuiltin[c.role].Name, c.action, got, c.want)
		}
	}
}

func TestAzureNodesOfClusters(t *testing.T) {
	a := azureNew()
	cluster := azureCluster{Name: "aks1", Kubelet: "kubelet", AddOns: []string{"monitor"}, NodeGroup: "mc_app", NoLocal: true}
	resource, nodes := azApp+"/providers/"+azureAKS+"/aks1", azSub+"/resourcegroups/mc_app"
	a.put(kindAzureCluster, resource, cluster)
	a.grant("ops", azMachines, nodes)
	g := graphOf(t, a.Collector)
	azureCheck(t, g, azureWant{azS(resource), azureNodeRole.name, azS("kubelet"), azStatic}, azureWant{azS(resource), azureNodeRole.name, azS("monitor"), azStatic})
	if !reaches(g, azS("ops"), azS("kubelet")) || !reaches(g, azS("ops"), azS("monitor")) || reaches(g, azS("ops"), azS(resource)) {
		t.Error("the resource group of the nodes is not followed")
	}
	if len(a.view(t).clusters) != 1 {
		t.Error("the cluster is not in the view")
	}
	// A scale set that the exports have takes the place of the one that is assumed.
	a.runs(nodes+"/providers/"+azureScaleSet+"/pool", azureRunner{Identities: []string{nodes + "/providers/" + azureIdentity + "/aks1-agentpool"}})
	if g = graphOf(t, a.Collector); g.index[azS(resource)+":nodes"] != 0 {
		t.Error("the nodes are there twice")
	}
	if !reaches(g, azS("ops"), azS(nodes+"/providers/"+azureIdentity+"/aks1-agentpool")) {
		t.Error("an identity that only a scale set names is lost")
	}
}

func TestAzureAttachIdentity(t *testing.T) {
	name := azureAssignName + " + write on a resource"
	a := azureNew()
	a.identity("deployer", "deployer")
	a.grant("one", azOperator, azIDs)                                 // nothing to attach it to
	a.grant("two", azOperator, azIDs).grant("two", azMachines, azApp) // from different roles and scopes
	a.group("ops", "three", "four").grant("ops", azOperator, azIDs).grant("three", azMachines, azOther)
	a.grant("five", azContributor, azIDs) // does it directly
	a.grant("six", azOperator, azIDs).grant("six", azMachines, azApp, "@Resource[x] StringEquals 'y'")
	a.grant("seven", azOperator, azIDs).grant("seven", azMachines, azApp)
	a.deny(azureDeny{Scope: azApp, Principals: []string{"seven"}, Blocks: []azureBlock{{Actions: []string{"*/write"}}}})
	to := azAll(azureIdentity, "", azIDs)
	g := graphOf(t, a.Collector)
	azureCheck(t, g,
		azureWant{azS("one"), name, to, ""}, azureWant{azS("two"), name, to, azStatic},
		azureWant{azS("three"), name, to, azStatic}, azureWant{azS("four"), name, to, ""}, azureWant{azS("ops"), name, to, ""},
		azureWant{azS("five"), name, to, ""}, azureWant{azS("five"), azureWays[azureIdentity][0].kind.name, to, azStatic},
		azureWant{azS("six"), name, to, azConditional}, azureWant{azS("seven"), name, to, ""},
	)
}

func TestAzureControlOfScopes(t *testing.T) {
	const giver, planner = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	owner, write, plan := azureControls[0].kind.name, azureControls[1].kind.name, azureControls[2].kind.name
	a := azureNew()
	a.role(giver, azureBlock{Actions: []string{"Microsoft.Authorization/roleAssignments/*"}}).role(planner, azureBlock{Actions: []string{"Microsoft.Authorization/roleAssignmentScheduleRequests/write"}})
	a.subject("bot", azureServicePrincipal).subject("robot", azureManagedIdentity)
	protected := true
	a.subject("team", azureGroup, func(s *azureSubject) { s.Assignable = new(bool) }).subject("few", azureGroup, func(s *azureSubject) { s.Assignable = &protected })
	a.grant("few", azOwner, azSub).grant("owner", azOwner, azSub).grant("access", azureAccessAdmin, azSub).grant("rbac", azureRBACAdmin, azSub).grant("team", azOwner, azSub)
	a.grant("giver", giver, azSub).grant("planner", planner, azSub).grant("local", azOwner, azApp).grant("limited", azureRBACAdmin, azSub, azureOnlyRoles(azReader))
	a.grant("maybe", azOwner, azSub, "x").grant("bot", azOwner, azSub).grant("robot", azContributor, azSub).grant("one", azOwner, azWeb)
	a.runs(azWeb, azureRunner{Principal: "web1"})
	g := graphOf(t, a.Collector)
	sub := azureControlID(azSub)
	azureCheck(t, g,
		azureWant{azS("owner"), owner, sub, azStatic}, azureWant{azS("access"), write, sub, azStatic}, azureWant{azS("rbac"), write, sub, azStatic},
		azureWant{azS("giver"), write, sub, azStatic}, azureWant{azS("planner"), plan, sub, azStatic}, azureWant{azS("limited"), write, sub, ""},
		azureWant{azS("maybe"), owner, sub, azConditional}, azureWant{azS("local"), owner, azureControlID(azApp), azStatic},
		azureWant{azureControlID(azApp), "contains", azAll(azureVM, "", azApp), azStatic},
		azureWant{azS("one"), "Microsoft.Compute/virtualMachines/runCommand/action", azS(azWeb), azStatic},
	)
	for id, want := range map[string]bool{"owner": true, "access": true, "rbac": true, "team": true, "bot": true, "giver": false, "planner": false, "limited": false, "maybe": false, "local": false, "robot": false, "one": false} {
		if got, _ := azureIs(g, azS(id)); got != want {
			t.Errorf("%s: target is %t", id, got)
		}
	}
	if got, _ := azureIs(g, azureControlID(azApp)); got {
		t.Error("a resource group counts as an administrator")
	}
	if azureExposed(g, &azureRobotAdmin) != 1 || azureExposed(g, &azureWideMaker) != 1 || azureExposed(g, &azureOrdinaryAdmin) != 1 {
		t.Errorf("exposures: %+v", g.exposed)
	}

	// A condition that lists weak roles names only the right to give roles. Nothing says that it
	// holds for Privileged Identity Management too, so this is open and not certain.
	a = azureNew().subject("bot", azureServicePrincipal)
	a.grant("owner", azOwner, azSub, azureOnlyRoles(azReader)).grant("access", azureAccessAdmin, azSub, azureOnlyRoles(azReader)).grant("bot", azOwner, azSub, azureOnlyRoles(azReader))
	g = graphOf(t, a.Collector)
	for _, id := range []string{"owner", "access", "bot"} {
		azureCheck(t, g, azureWant{azS(id), write, sub, ""}, azureWant{azS(id), plan, sub, azConditional})
		if got, _ := azureIs(g, azS(id)); got {
			t.Errorf("%s counts as an administrator", id)
		}
	}
	if azureExposed(g, &azureRobotAdmin) != 0 {
		t.Error("a limited service principal is shown as an administrator")
	}

	// The right to give roles on one resource is the control of this resource.
	a = azureNew().role(giver, azureBlock{Actions: []string{azWrite}}).grant("one", giver, azWeb)
	a.runs(azWeb, azureRunner{Principal: "web1"})
	azureCheck(t, graphOf(t, a.Collector), azureWant{azS("one"), write, azS(azWeb), azStatic})
}

func TestAzureManagementGroups(t *testing.T) {
	a := azureNew()
	a.grant("top", azOwner, "/").grant("wide", azOwner, azGroup).grant("vm", azMachines, azGroup)
	a.runs(azWeb, azureRunner{Principal: "web1"})
	g := graphOf(t, a.Collector)
	group, sub := azureControlID(azGroup), azureControlID(azSub)
	azureCheck(t, g,
		azureWant{azureControlID("/"), "contains", group, azStatic}, azureWant{azureControlID("/"), "contains", sub, azStatic}, azureWant{group, "contains", sub, azConditional},
		azureWant{azS("vm"), "Microsoft.Compute/virtualMachines/runCommand/action", azAll(azureVM, "", azGroup), azStatic},
		azureWant{azAll(azureVM, "", azGroup), "contains", azS(azWeb), azConditional},
	)
	if got, _ := azureIs(g, azS("wide")); !got {
		t.Error("the owner of a management group is no target")
	}
	if !slices.Contains(g.notes, azureNoGroups) || slices.Contains(g.notes, azureNoWide) {
		t.Error(g.notes)
	}
}

// The management group with the ID of the tenant has every subscription.
func TestAzureRootManagementGroup(t *testing.T) {
	top := azureManaged + azTenant
	a := azureNew()
	a.identity("deployer", "deployer")
	a.grant("wide", azOwner, top).grant("vm", azMachines, top).grant("some", azOwner, azGroup).grant("root", azOwner, "/").grant("local", azMachines, azSub).grant("web1", azReader, azSub)
	a.runs(azWeb, azureRunner{Principal: "web1"})
	g := graphOf(t, a.Collector)
	sub, all := azureControlID(azSub), azAll(azureVM, "", top)
	azureCheck(t, g,
		azureWant{azureControlID(top), "contains", sub, azStatic}, azureWant{azureControlID(top), "contains", azureControlID(azGroup), azStatic},
		azureWant{azureControlID("/"), "contains", azureControlID(top), azStatic}, azureWant{azureControlID(azGroup), "contains", sub, azConditional},
		azureWant{azureControlID(azGroup), "contains", azureControlID(top), ""}, azureWant{all, "contains", azS(azWeb), azStatic},
	)
	// What is denied there is denied for all, and does not make one machine differ from another.
	a.deny(azureDeny{Scope: top, Principals: []string{azureEveryone}, Blocks: []azureBlock{{Actions: []string{azureVM + "/*"}}}})
	g = graphOf(t, a.Collector)
	run, below := azureWays[azureVM][0].kind.name, azAll(azureVM, "", azSub)
	azureCheck(t, g, azureWant{azS("local"), run, below, ""}, azureWant{below, "contains", azS(azWeb), azStatic})
	if blockedBy(g, azS("local"), run, below) == "" {
		t.Error("it is not said what is blocked")
	}
}

func TestAzureDenyAssignments(t *testing.T) {
	run := azureWays[azureVM][0].kind.name
	build := func(d azureDeny) *Graph {
		a := azureNew()
		a.group("devs", "dev", "lead", "ops").group("spared", "ops").group("staff", "devs")
		a.grant("staff", azMachines, azSub).grant("web1", azReader, azSub).grant("up", azMachines, "/")
		a.runs(azWeb, azureRunner{Principal: "web1"}).runs(azWeb+"2", azureRunner{Principal: "web1"})
		d.Name, d.Blocks = "lock", []azureBlock{{Actions: []string{"Microsoft.Compute/*"}}}
		return graphOf(t, a.deny(d).Collector)
	}
	all := azAll(azureVM, "", azSub)

	g := build(azureDeny{Scope: azSub, Principals: []string{azureEveryone}, Except: []string{"lead", "spared"}})
	azureCheck(t, g, azureWant{azS("staff"), run, all, ""}, azureWant{azS("dev"), run, all, ""}, azureWant{azS("lead"), run, all, azStatic}, azureWant{azS("ops"), run, all, azStatic})
	if by := blockedBy(g, azS("staff"), run, all); by != "deny assignment lock on "+azSub {
		t.Errorf("blocked by %q", by)
	}

	// It names one member only: it depends on who uses the role.
	g = build(azureDeny{Scope: azSub, Principals: []string{"dev"}})
	azureCheck(t, g, azureWant{azS("staff"), run, all, azConditional})

	// On one of the machines.
	g = build(azureDeny{Scope: azWeb, Principals: []string{"staff"}, Except: []string{"lead"}, OnlyHere: true})
	azureCheck(t, g, azureWant{azS("staff"), run, all, azStatic}, azureWant{all, "contains", azS(azWeb), ""}, azureWant{all, "contains", azS(azWeb + "2"), azStatic},
		azureWant{azS("staff"), run, azS(azWeb), ""}, azureWant{azS("lead"), run, azS(azWeb), azStatic}, azureWant{azureControlID(azSub), "contains", azS(azWeb), azConditional})
	if blockedBy(g, azS("staff"), run, azS(azWeb)) == "" {
		t.Error("it is not said what is blocked")
	}

	// The control of a scope says nothing about who is left out there.
	g = build(azureDeny{Scope: azSub, Principals: []string{azureEveryone}})
	azureCheck(t, g, azureWant{azureControlID(azSub), "contains", all, azConditional})
	g = build(azureDeny{Scope: azGroup, Principals: []string{"staff"}})
	azureCheck(t, g, azureWant{azureControlID(azSub), "contains", all, azConditional})

	// It takes away the first of several ways only.
	a := azureNew().grant("staff", azMachines, azSub).grant("web1", azReader, azSub).runs(azWeb, azureRunner{Principal: "web1"})
	a.deny(azureDeny{Scope: azSub, Principals: []string{"staff"}, Blocks: []azureBlock{{Actions: []string{azRun}}}})
	g = graphOf(t, a.Collector)
	azureCheck(t, g, azureWant{azS("staff"), run, all, ""}, azureWant{azS("staff"), azureWays[azureVM][1].kind.name, all, azStatic})
	if len(g.blocked) != 0 {
		t.Error("a way is called blocked although another one is open")
	}

	// On the subscription, but not on what is in it.
	g = build(azureDeny{Scope: azSub, Principals: []string{"staff"}, OnlyHere: true})
	azureCheck(t, g, azureWant{azS("staff"), run, all, azStatic})

	// Below the resource group, but only on the group itself.
	g = build(azureDeny{Scope: azApp, Principals: []string{"staff"}, OnlyHere: true})
	azureCheck(t, g, azureWant{all, "contains", azS(azWeb), azStatic}, azureWant{azureControlID(azSub), "contains", all, azStatic})

	// On a management group that the subscription may be in.
	g = build(azureDeny{Scope: azGroup, Principals: []string{"staff"}})
	azureCheck(t, g, azureWant{azS("staff"), run, all, azConditional}, azureWant{all, "contains", azS(azWeb), azStatic})
	azureCheck(t, g, azureWant{azS("up"), run, azAll(azureVM, "", "/"), azStatic}, azureWant{azAll(azureVM, "", "/"), "contains", azS(azWeb), azConditional})
	if slices.Contains(g.notes, azureNoDenies) {
		t.Error("a deny assignment is overlooked")
	}
}

func TestAzureChangeOfOwnRole(t *testing.T) {
	const own, writer = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	a := azureNew()
	a.role(own, azureBlock{Actions: []string{"*/read"}}).role(writer, azureBlock{Actions: []string{azureDefine.need[0][0]}})
	a.grant("both", own, azApp).grant("both", writer, azSub)
	a.grant("narrow", own, azApp).grant("narrow", writer, azApp) // the role can be assigned in the whole subscription
	a.grant("reads", own, azApp).grant("writes", writer, azSub)
	a.group("devs", "member", "second").grant("devs", own, azIDs).grant("member", writer, azSub)
	a.group("admins", "second").grant("admins", writer, azSub).grant("second", own, azApp)
	a.grant("wide", own, azApp).grant("wide", writer, azGroup)
	a.runs(azWeb, azureRunner{Principal: "web1"})
	name, app := azureDefine.kind.name, azureControlID(azApp)
	g := graphOf(t, a.Collector)
	if !reaches(g, azS("both"), azS("web1")) || reaches(g, azS("reads"), azS("web1")) {
		t.Error("the control of the resource group does not lead to its resources")
	}
	azureCheck(t, g,
		azureWant{azS("both"), name, app, azStatic}, azureWant{azS("narrow"), name, app, ""}, azureWant{azS("reads"), name, app, ""}, azureWant{azS("writes"), name, app, ""},
		azureWant{azS("member"), name, azureControlID(azIDs), azStatic}, azureWant{azS("second"), name, app, azStatic}, azureWant{azS("wide"), name, app, azConditional},
	)
	a.put(kindAzureRole, own, azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}})
	azureCheck(t, graphOf(t, a.Collector), azureWant{azS("both"), name, app, azConditional})
}

// Many assignments of one principal make no work for each pair of them, and the surest right to
// change a role counts, wherever it stands.
func TestAzureChangeOfOwnRoles(t *testing.T) {
	const own, writer = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	const many = 2000
	group := func(i int) string { return fmt.Sprintf("%s/resourcegroups/rg%d", azSub, i) }
	name := azureDefine.kind.name
	build := func() *azureTest {
		return azureNew().role(own, azureBlock{Actions: []string{"*/read"}}).role(writer, azureBlock{Actions: []string{azureDefine.need[0][0]}})
	}
	a := build()
	a.lim.Work = 2_000_000
	for i := range many {
		a.grant("ana", own, group(i)).grant("ana", writer, group(i))
	}
	g := graphOf(t, a.grant("ana", writer, azSub).Collector) // only this one covers the role
	if len(g.full) > 0 {
		t.Errorf("cut: %q", g.full)
	}
	for _, i := range []int{0, many / 2, many - 1} {
		azureCheck(t, g, azureWant{azS("ana"), name, azureControlID(group(i)), azStatic})
	}

	app, condition := azureControlID(azApp), "@Request[x] StringEquals 'y'"
	for _, tt := range []struct {
		name string
		fill func(a *azureTest)
		want string
	}{
		{"a condition", func(a *azureTest) { a.grant("ana", writer, azSub, condition) }, azConditional},
		{"a condition, and one without", func(a *azureTest) { a.grant("ana", writer, azSub, condition).grant("ana", writer, azSub) }, azStatic},
		{"a management group, and the subscription", func(a *azureTest) { a.grant("ana", writer, azGroup).grant("ana", writer, azSub) }, azStatic},
		{"a management group", func(a *azureTest) { a.grant("ana", writer, azGroup) }, azConditional},
		{"through the group that has the right", func(a *azureTest) {
			a.group("devs", "ana").grant("devs", writer, azSub, condition).grant("devs", writer, azSub)
		}, azStatic},
	} {
		a := build().grant("ana", own, azApp)
		tt.fill(a)
		if got := related(graphOf(t, a.Collector), azS("ana"), name, app); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}

	// The right has to cover every scope of the role.
	two := azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}, Scopes: []string{azApp, azIDs}}
	for scope, want := range map[string]string{azApp: "", azIDs: "", azSub: azStatic} {
		a := build().grant("ana", own, azApp).grant("ana", writer, scope)
		a.put(kindAzureRole, own, two)
		g := graphOf(t, a.Collector)
		azureCheck(t, g, azureWant{azS("ana"), name, app, want})
		if _, shown := g.index[app]; shown != (want != "") {
			t.Errorf("the right on %s: the control of the resource group is there: %t", scope, shown)
		}
	}
	// Different roles are compared with every right, and that has its cost.
	a = build()
	a.lim.Work = many * many / 8
	for i := range many / 2 {
		role := fmt.Sprintf("dddddddd-0000-4000-8000-%012d", 100+i)
		a.put(kindAzureRole, role, azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}, Scopes: []string{group(i)}})
		a.grant("ana", role, group(i)).grant("ana", writer, azWeb+fmt.Sprint(i))
	}
	if g := graphOf(t, a.Collector); !slices.Contains(g.full, fullWork) {
		t.Errorf("not cut: %q", g.full)
	}

	// A role without its scopes: every right to write roles may do, the one that no deny takes away as well.
	a = build().grant("devs", own, azApp).grant("devs", writer, azIDs).grant("devs", writer, azSub).group("devs", "ana", "lead")
	a.put(kindAzureRole, own, azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}})
	a.deny(azureDeny{Scope: azIDs, Principals: []string{azureEveryone}, Except: []string{"lead"}, Blocks: []azureBlock{{Actions: []string{"*"}}}})
	g = graphOf(t, a.Collector)
	azureCheck(t, g, azureWant{azS("devs"), name, app, azConditional}, azureWant{azS("lead"), name, app, azConditional}, azureWant{azS("ana"), name, app, ""})
}

// Who changes a role needs the right on every scope where it can be assigned. A deny assignment
// there counts too when the right was given further up.
func TestAzureDeniedChangeOfOwnRole(t *testing.T) {
	const own, writer = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	lock := func(scope string, except ...string) azureDeny {
		return azureDeny{Scope: scope, Principals: []string{azureEveryone}, Except: except, Blocks: []azureBlock{{Actions: []string{"*"}}}}
	}
	only := func(scope, who string) azureDeny {
		d := lock(scope)
		d.Principals = []string{who}
		return d
	}
	reads, roles := lock(azApp), lock(azApp)
	reads.Blocks = []azureBlock{{Actions: []string{"*/read"}}}
	roles.Blocks = []azureBlock{{Actions: []string{"microsoft.authorization/*"}}}
	defines := lock(azGroup, "lead")
	defines.Blocks = []azureBlock{{Actions: []string{"microsoft.authorization/roledefinitions/*"}}}
	both := []string{azApp, azIDs}
	for _, tt := range []struct {
		name       string
		at         string // of the right to change roles; the role itself is held on a resource group
		scopes     []string
		denies     []azureDeny
		devs, lead string // a group and a member of it
		ana        string // and another one
	}{
		{"none", azSub, both, nil, azStatic, "", ""},
		{"on the scope", azSub, []string{azApp}, []azureDeny{lock(azApp)}, "", "", ""},
		{"on one of two scopes", azSub, both, []azureDeny{lock(azIDs)}, "", "", ""},
		{"on a scope that the role has not", azSub, []string{azApp}, []azureDeny{lock(azIDs)}, azStatic, "", ""},
		{"of something else", azSub, []string{azApp}, []azureDeny{reads}, azStatic, "", ""},
		{"on a management group", azSub, both, []azureDeny{lock(azGroup)}, azConditional, "", ""},
		{"between the right and the scope", azGroup, []string{azApp}, []azureDeny{lock(azSub)}, "", "", ""},
		{"for all but one", azSub, []string{azApp}, []azureDeny{lock(azApp, "lead")}, "", azStatic, ""},
		{"for all but one, above both scopes", azSub, both, []azureDeny{lock(azSub, "lead")}, "", azStatic, ""},
		{"for all but one, and on the other scope for all", azSub, both, []azureDeny{lock(azApp, "lead"), lock(azIDs)}, "", "", ""},
		{"for two, and on the other scope for one of them", azSub, both, []azureDeny{lock(azApp, "lead", "ana"), only(azIDs, "lead")}, "", "", azStatic},
		{"for two, and maybe for one of them", azSub, both, []azureDeny{lock(azApp, "lead", "ana"), only(azGroup, "lead")}, "", azConditional, azStatic},
		{"on a management group, for all but one", azSub, both, []azureDeny{lock(azGroup, "lead")}, azConditional, azStatic, ""},
		{"of definitions only, on a management group, for all but one", azSub, both, []azureDeny{defines}, azConditional, azStatic, ""},
		{"maybe for all but one, who is denied it on the other scope", azSub, both, []azureDeny{lock(azGroup, "lead"), only(azIDs, "lead")}, azConditional, "", ""},
		{"for two, and where the role is held maybe for one of them", azSub, []string{azSub}, []azureDeny{lock(azSub, "lead", "ana"), only(azGroup, "lead")}, "", azConditional, azStatic},
		{"where the role is held", azSub, []string{azSub}, []azureDeny{lock(azApp)}, "", "", ""},
		{"where the role is held, for all but one", azSub, []string{azSub}, []azureDeny{lock(azApp, "lead")}, "", azStatic, ""},
		{"where the role is held, and above for the one", azSub, []string{azSub}, []azureDeny{lock(azApp, "lead"), lock(azSub, "ana")}, "", "", ""},
		{"of something else where the role is held", azSub, []string{azSub}, []azureDeny{reads}, azStatic, "", ""},
		{"of roles only where the role is held", azSub, []string{azSub}, []azureDeny{roles}, azConditional, "", ""},
	} {
		a := azureNew().role(writer, azureBlock{Actions: []string{azureDefine.need[0][0]}}).group("devs", "ana", "lead")
		a.put(kindAzureRole, own, azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}, Scopes: tt.scopes})
		a.grant("devs", own, azApp).grant("devs", writer, tt.at)
		for _, d := range tt.denies {
			a.deny(d)
		}
		g := graphOf(t, a.Collector)
		for who, want := range map[string]string{"devs": tt.devs, "lead": tt.lead, "ana": tt.ana} {
			if got := related(g, azS(who), azureDefine.kind.name, azureControlID(azApp)); got != want {
				t.Errorf("%s: %s: got %q, want %q", tt.name, who, got, want)
			}
		}
		if by := blockedBy(g, azS("devs"), azureDefine.kind.name, azureControlID(azApp)); (by != "") != (tt.devs == "") {
			t.Errorf("%s: blocked by %q", tt.name, by)
		}
	}
}

// A member that a deny leaves out has its own surest way, also when that is another one than the
// one of the group.
func TestAzureOtherWayOfMember(t *testing.T) {
	run, write, all := azureWays[azureVM][0].kind.name, azureWays[azureVM][1].kind.name, azAll(azureVM, "", azSub)
	lock := func(scope, action string, except ...string) azureDeny {
		return azureDeny{Scope: scope, Principals: []string{azureEveryone}, Except: except, Blocks: []azureBlock{{Actions: []string{action}}}}
	}
	for _, tt := range []struct {
		name        string
		denies      []azureDeny
		team, teamW string // the first way and the second one
		lead, leadW string
	}{
		{"all but one member", []azureDeny{lock(azSub, "*", "lead")}, "", "", azStatic, ""},
		{"the first way for all, the rest but for one", []azureDeny{lock(azSub, azRun), lock(azSub, "*", "lead")}, "", "", "", azStatic},
		{"the first way maybe, the second but for one", []azureDeny{lock(azGroup, azRun), lock(azSub, "*/write", "lead")}, azConditional, "", "", azStatic},
		{"maybe all but one member", []azureDeny{lock(azGroup, "*", "lead")}, azConditional, "", azStatic, ""},
		{"all", []azureDeny{lock(azSub, "*")}, "", "", "", ""},
	} {
		a := azureNew().group("team", "lead", "ana").grant("team", azMachines, azSub).grant("web1", azReader, azSub).runs(azWeb, azureRunner{Principal: "web1"})
		for _, d := range tt.denies {
			a.deny(d)
		}
		t.Run(tt.name, func(t *testing.T) {
			azureCheck(t, graphOf(t, a.Collector), azureWant{azS("team"), run, all, tt.team}, azureWant{azS("team"), write, all, tt.teamW}, azureWant{azS("lead"), run, all, tt.lead}, azureWant{azS("lead"), write, all, tt.leadW},
				azureWant{azS("ana"), run, all, ""}, azureWant{azS("ana"), write, all, ""})
		})
	}
}

// Whether somebody can also create a resource is asked for each one who can attach the identity.
func TestAzureAttachIdentityAsMember(t *testing.T) {
	name, to := azureAssignName+" + write on a resource", azAll(azureIdentity, "", azIDs)
	const condition = "@Resource[x] StringEquals 'y'"
	lock := func(scope, action string, except ...string) azureDeny {
		return azureDeny{Scope: scope, Principals: []string{azureEveryone}, Except: except, Blocks: []azureBlock{{Actions: []string{action}}}}
	}
	for _, tt := range []struct {
		name       string
		change     func(a *azureTest)
		team, lead string
	}{
		{"the member creates", func(a *azureTest) { a.grant("lead", azMachines, azApp) }, "", azStatic},
		{"the member creates, the group maybe", func(a *azureTest) { a.grant("lead", azMachines, azApp).grant("team", azMachines, azApp, condition) }, azConditional, azStatic},
		{"the group creates", func(a *azureTest) { a.grant("lead", azMachines, azApp).grant("team", azMachines, azApp) }, azStatic, ""},
		{"creating is denied but to the member", func(a *azureTest) { a.grant("team", azMachines, azApp).deny(lock(azApp, "*/write", "lead")) }, "", azStatic},
		{"creating may be denied but to the member", func(a *azureTest) {
			a.grant("team", azMachines, azApp).deny(lock(azGroup, "microsoft.compute/*", "lead"))
		}, azConditional, azStatic},
		{"creating is denied", func(a *azureTest) { a.grant("team", azMachines, azApp).deny(lock(azApp, "*/write")) }, "", ""},
		{"attaching is denied but to the member, the group creates maybe", func(a *azureTest) {
			a.grant("lead", azMachines, azApp).grant("team", azMachines, azApp, condition).deny(lock(azIDs, "*", "lead"))
		}, "", azStatic},
	} {
		a := azureNew().group("team", "lead", "ana").grant("team", azOperator, azIDs)
		a.identity("deployer", "deployer")
		tt.change(a)
		t.Run(tt.name, func(t *testing.T) {
			azureCheck(t, graphOf(t, a.Collector), azureWant{azS("team"), name, to, tt.team}, azureWant{azS("lead"), name, to, tt.lead}, azureWant{azS("ana"), name, to, ""})
		})
	}
}

// The condition of an assignment stays when its role is changed.
func TestAzureChangeOfOwnRoleWithCondition(t *testing.T) {
	const own, writer = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	a := azureNew().role(own, azureBlock{Actions: []string{"*/read"}}).role(writer, azureBlock{Actions: []string{azureDefine.need[0][0]}})
	a.grant("ana", own, azApp, "@Request[x] StringEquals 'y'").grant("ana", own, azIDs).grant("ana", writer, azSub)
	name := azureDefine.kind.name
	azureCheck(t, graphOf(t, a.Collector), azureWant{azS("ana"), name, azureControlID(azApp), azConditional}, azureWant{azS("ana"), name, azureControlID(azIDs), azStatic})
}

// Without budget nothing goes through the pairs that are left. What is counted is the memory that
// each of them would take, not the time.
func TestAzureStopsWithoutBudget(t *testing.T) {
	const own, writer = "dddddddd-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000002"
	const many = 1000
	a := azureNew().group("devs", "ana")
	for i := range many {
		a.link(azureLink{Of: fmt.Sprint("g", i), Who: fmt.Sprint("m", i)}).link(azureLink{Of: "devs", Who: fmt.Sprint("m", i)})
	}
	v := a.view(t)
	members := make([]string, many)
	for i := range members {
		members[i] = fmt.Sprint("m", i)
	}
	v.bans = map[string][]*azureBan{azSub: {{azureDeny: azureDeny{Except: members}}}}
	v.above, v.work = map[string][]string{}, -1 // nothing is known yet, and there is no budget to find out
	if n := testing.AllocsPerRun(1, func() { v.spared("devs", azSub) }); n > many {
		t.Errorf("members that a deny leaves out: %.0f times memory was taken", n)
	}
	for name, fill := range map[string]func(a *azureTest, i int){
		"rights to change roles": func(a *azureTest, i int) {
			a.grant("ana", own, fmt.Sprint(azApp, i)).grant("ana", writer, fmt.Sprint(azApp, i))
		},
		"rights to change roles of a group": func(a *azureTest, i int) {
			a.grant("ana", own, fmt.Sprint(azApp, i)).grant("devs", writer, fmt.Sprint(azApp, i))
		},
		"rights to change roles that a deny takes": func(a *azureTest, i int) {
			a.grant("ana", own, fmt.Sprint(azApp, i)).grant("ana", writer, fmt.Sprint(azApp, i))
			if i == 0 {
				a.put(kindAzureRole, own, azureRole{Custom: true, Blocks: []azureBlock{{Actions: []string{"*/read"}}}}) // each right may cover it
				a.deny(azureDeny{Scope: azSub, Principals: []string{azureEveryone}, Except: []string{"lead"}, Blocks: []azureBlock{{Actions: []string{"*"}}}})
			}
		},
	} {
		a := azureNew()
		a.role(own, azureBlock{Actions: []string{"*/read"}}).role(writer, azureBlock{Actions: []string{azureDefine.need[0][0]}})
		a.group("devs", "ana")
		for i := range many {
			fill(a, i)
		}
		// The most that is taken with any budget, from none to one that is enough for much of it.
		var most float64
		at := 0
		for work := 1 << 14; work <= 1<<22; work *= 2 {
			a.lim.Work = work
			b := newBuilder(context.Background(), a.Collector)
			if n := testing.AllocsPerRun(1, func() { b = newBuilder(context.Background(), a.Collector); b.azure() }); b.cut[fullWork] && n > most {
				most, at = n, work
			}
		}
		t.Logf("%s: %.0f with a budget of %d", name, most, at)
		if most > 400*many {
			t.Errorf("%s: %.0f times memory was taken with a budget of %d", name, most, at)
		}
	}
}

func TestAzureApplications(t *testing.T) {
	const admin, all = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", "azure:all:applications"
	a := azureNew()
	a.subject("bot", azureServicePrincipal).subject("off", azureServicePrincipal, func(s *azureSubject) { s.Disabled = true })
	a.subject("foreign", azureServicePrincipal, func(s *azureSubject) { s.Tenant = "another" }).subject("bare", azureServicePrincipal, func(s *azureSubject) { s.Tenant = "" })
	a.subject("mi", azureManagedIdentity, func(s *azureSubject) { s.Tenant = azTenant }).subject("own", azureServicePrincipal)
	a.subject("named", azureServicePrincipal, func(s *azureSubject) { s.Tenant = "" })
	a.put(kindAzureApp, "app-of-named", azureApp{Name: "named"}) // only an application has a registration
	a.owner("owner", "mi", "own", "foreign", "app-of-bot", "registration-of-off", "app-of-lost")
	for _, id := range []string{"bot", "off", "lost"} {
		a.put(kindAzureApp, "app-of-"+id, azureApp{ID: "registration-of-" + id, Name: id})
	}
	a.entra("admin", admin).entra("one", admin, func(e *azureEntra) { e.Scope = "/registration-of-bot" }).entra("two", admin, func(e *azureEntra) { e.Scope = "/own" })
	g := graphOf(t, a.Collector)
	own := azureAppOwn.name
	azureCheck(t, g,
		azureWant{azS("owner"), own, azS("bot"), azStatic}, azureWant{azS("owner"), own, azS("own"), azStatic}, azureWant{azS("owner"), own, azS("foreign"), azConditional},
		azureWant{azS("owner"), own, azS("off"), ""}, azureWant{azS("owner"), own, azS("mi"), ""},
		azureWant{azS("admin"), "Application Administrator", all, azStatic}, azureWant{all, "contains", azS("bot"), azStatic}, azureWant{all, "contains", azS("bare"), azConditional},
		azureWant{all, "contains", azS("off"), ""}, azureWant{all, "contains", azS("mi"), ""}, azureWant{all, "contains", azS("named"), azStatic}, azureWant{all, "contains", azS("foreign"), azConditional},
		azureWant{azS("one"), "Application Administrator", azS("bot"), azStatic}, azureWant{azS("one"), "Application Administrator", all, ""},
		azureWant{azS("two"), "Application Administrator", azS("own"), azStatic},
	)
	if !slices.Contains(g.notes, azureNoBot) {
		t.Error("an application without a service principal is not mentioned")
	}
	if g := graphOf(t, azureNew().subject("mi", azureManagedIdentity).owner("owner", "mi").Collector); slices.Contains(g.notes, azureNoBot) {
		t.Error("a managed identity is taken for an application")
	}
	// Without a sign of the tenant that the exports are of, nobody is known to be from another one.
	if _, got := azureIs(graphOf(t, azureNew().subject("x", azureServicePrincipal, func(s *azureSubject) { s.Tenant = "another" }).Collector), azS("x")); got != startRobot {
		t.Errorf("start is %d", got)
	}
	for id, want := range map[string]start{"bot": startRobot, "off": startNone, "foreign": startOutside} {
		if _, got := azureIs(g, azS(id)); got != want {
			t.Errorf("%s: start is %d", id, got)
		}
	}
}

func TestAzureFederatedCredentials(t *testing.T) {
	a := azureNew()
	deployer := a.identity("deployer", "deployer")
	a.subject("bot", azureServicePrincipal).subject("off", azureServicePrincipal, func(s *azureSubject) { s.Disabled = true })
	a.put(kindAzureApp, "app-of-bot", azureApp{ID: "registration"})
	a.put(kindAzureCluster, azApp+"/providers/"+azureAKS+"/aks1", azureCluster{Name: "aks1", Issuer: "oidc.example.invalid/aks1/"})
	const ci = "ci.example.invalid"
	for i, trust := range []azureTrust{
		{Owner: deployer, Issuer: ci, Subject: "repo:corp-example/app:environment:prod"},
		{Owner: "app-of-bot", Issuer: ci, Subject: "repo:corp-example/app:pull_request"},
		{Owner: "registration", Issuer: ci, Matching: "claims['sub'] matches 'repo:corp-example/*'"},
		{Owner: "app-of-off", Issuer: ci, Subject: "off"},
		{Owner: "app-of-lost", Issuer: ci, Subject: "lost"},
		{Owner: deployer, Issuer: "oidc.example.invalid/aks1", Subject: "system:serviceaccount:prod:app"},
		{Owner: deployer, Issuer: "oidc.example.invalid/other", Subject: "system:serviceaccount:prod:app"},
		{Owner: deployer, Issuer: "oidc.example.invalid/aks1/", Subject: "system:serviceaccount:prod:exact"},
		{Owner: "", Issuer: ci}, {Owner: deployer}, {Owner: deployer, Issuer: "bare.example.invalid"},
	} {
		a.put(kindAzureTrust, fmt.Sprint("trust-", i), trust)
	}
	g := graphOf(t, a.Collector)
	outside, name := "azure:outside:"+ci+" ", azureFederated.name
	azureCheck(t, g,
		azureWant{outside + "repo:corp-example/app:environment:prod", name, azS("deployer"), azStatic}, azureWant{outside + "repo:corp-example/app:pull_request", name, azS("bot"), azStatic},
		azureWant{outside + "claims['sub'] matches 'repo:corp-example/*'", name, azS("bot"), azStatic}, azureWant{outside + "off", name, azS("off"), ""},
		azureWant{"azure:outside:oidc.example.invalid/other system:serviceaccount:prod:app", name, azS("deployer"), azStatic},
		azureWant{"azure:outside:bare.example.invalid ", name, azS("deployer"), azConditional},
		azureWant{"azure:outside:oidc.example.invalid/aks1 system:serviceaccount:prod:app", name, azS("deployer"), ""},
	)
	if _, begin := azureIs(g, outside+"repo:corp-example/app:pull_request"); begin != startOutside {
		t.Error("an external subject does not start outside")
	}
	if azureExposed(g, &azureBroadTrust) != 2 || !slices.Contains(g.notes, azureNoBot) || !slices.Contains(g.notes, azureSlash) {
		t.Errorf("exposed %+v, notes %q", g.exposed, g.notes)
	}
	trusts := a.view(t).trusts
	if of := trusts["oidc.example.invalid/aks1"]; len(of) != 2 || of[0].outside != -1 || of[0].identity < 0 || of[0].ground == 0 {
		t.Errorf("the credential of the cluster is not in the view: %+v", trusts)
	}
}

// An application can trust a managed identity of its tenant, which is nobody from outside.
func TestAzureIdentityAsCredential(t *testing.T) {
	const self = "login.microsoftonline.com/"
	a := azureNew()
	a.identity("deployer", "deployer")
	a.subject("bot", azureServicePrincipal).subject("other", azureServicePrincipal)
	a.put(kindAzureApp, "app-of-bot", azureApp{ID: "registration"})
	for i, trust := range []azureTrust{
		{Issuer: self + azTenant + "/v2.0", Subject: "DEPLOYER"}, {Issuer: self + azTenant + "/v2.0", Subject: "not-exported"}, {Issuer: self + azTenant + "/v2.0", Subject: "other"},
		{Issuer: self + "another/v2.0", Subject: "foreign"}, {Issuer: self + azTenant + "/v2.0"},
		{Issuer: "ci.example.invalid", Subject: "deployer"}, // the same name, but not in the tenant
	} {
		trust.Owner = "registration"
		a.put(kindAzureTrust, fmt.Sprint("trust-", i), trust)
	}
	g := graphOf(t, a.Collector)
	azureCheck(t, g,
		azureWant{azS("deployer"), azureFederated.name, azS("bot"), azStatic}, azureWant{azS("not-exported"), azureFederated.name, azS("bot"), azConditional},
		azureWant{azS("other"), azureFederated.name, azS("bot"), azConditional},
		azureWant{"azure:outside:" + self + azTenant + "/v2.0 DEPLOYER", azureFederated.name, azS("bot"), ""},
		azureWant{"azure:outside:" + self + "another/v2.0 foreign", azureFederated.name, azS("bot"), azStatic},
		azureWant{"azure:outside:ci.example.invalid deployer", azureFederated.name, azS("bot"), azStatic},
		azureWant{"azure:outside:" + self + azTenant + "/v2.0 ", azureFederated.name, azS("bot"), azConditional},
	)
	// The exports do not say which tenant they are of, but they have the identity.
	a = azureNew().subject("mi", azureManagedIdentity).subject("bot", azureServicePrincipal, func(s *azureSubject) { s.Tenant = "" })
	a.put(kindAzureApp, "app-of-bot", azureApp{ID: "registration"})
	a.put(kindAzureTrust, "trust", azureTrust{Owner: "registration", Issuer: self + azTenant + "/v2.0", Subject: "mi"})
	azureCheck(t, graphOf(t, a.Collector), azureWant{azS("mi"), azureFederated.name, azS("bot"), azStatic})
	if _, begin := azureIs(g, azS("not-exported")); begin != startRobot {
		t.Errorf("an identity of the tenant starts as %d", begin)
	}
}

func TestAzureDirectory(t *testing.T) {
	const (
		global, helpdesk, writers = "62e90394-69f5-4237-9190-012177145e10", azureHelpdesk, "9360feb5-f418-4baa-8175-e2a00bac4301"
		reader, passwords         = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", azurePasswords
		users, groups             = "azure:all:users", "azure:all:groups"
		tenant                    = "azure:control:tenant"
	)
	a := azureNew()
	for _, id := range []string{"root", "eligible", "plain", "reads", "help", "help2", "member", "owner", "weak", "scoped", "user-admin", "global-scoped"} {
		a.subject(id, azureUser)
	}
	a.subject("gone", azureUser, func(s *azureSubject) { s.Disabled = true })
	a.subject("open", azureGroup, func(s *azureSubject) { s.Assignable = new(bool) })
	protected := true
	a.group("closed", "member").subject("closed", azureGroup, func(s *azureSubject) { s.Assignable = &protected }).owner("owner", "closed")
	a.subject("unknown", azureGroup).group("roles", "root")
	a.entra("root", global).entra("eligible", global, func(e *azureEntra) { e.Eligible = true }).entra("reads", reader).entra("help", helpdesk).entra("help2", helpdesk)
	a.entra("weak", passwords).entra("user-admin", azureUserAdmin).entra("writer", writers).entra("roles", writers).entra("cond", global, func(e *azureEntra) { e.Condition = true })
	a.entra("scoped", helpdesk, func(e *azureEntra) { e.Scope = "/administrativeunits/u1" }).entra("one", azureGroupsAdmin, func(e *azureEntra) { e.Scope = "/open" })
	a.entra("one-user", passwords, func(e *azureEntra) { e.Scope = "/plain" }).entra("policy", "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9").entra("nobody", "00000000-0000-4000-8000-000000000009")
	a.entra("unit-groups", azureGroupsAdmin, func(e *azureEntra) { e.Scope = "/administrativeunits/u1" })
	a.entra("one-closed", azureGroupsAdmin, func(e *azureEntra) { e.Scope = "/closed" }).entra("one-root", passwords, func(e *azureEntra) { e.Scope = "/root" })
	a.entra("unit-users", "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", func(e *azureEntra) { e.Scope = "/administrativeunits/u1" })
	a.grant("plain", azOwner, azSub)
	g := graphOf(t, a.Collector)
	azureCheck(t, g,
		azureWant{azS("root"), "Global Administrator", tenant, azStatic}, azureWant{azS("eligible"), "Global Administrator", tenant, azConditional}, azureWant{azS("cond"), "Global Administrator", tenant, azConditional},
		azureWant{tenant, azureElevate.name, azureControlID("/"), azStatic}, azureWant{azureControlID("/"), "contains", azureControlID(azSub), azStatic},
		azureWant{tenant, "contains", azS("closed"), azStatic}, azureWant{tenant, "contains", azS("root"), azStatic},
		// Who can be reset.
		azureWant{azS("weak"), "Password Administrator", users, azStatic}, azureWant{users, "contains", azS("plain"), azStatic}, azureWant{users, "contains", azS("reads"), azStatic},
		azureWant{users, "contains", azS("weak"), azStatic}, azureWant{users, "contains", azS("help"), ""}, azureWant{users, "contains", azS("root"), ""},
		azureWant{users, "contains", azS("gone"), ""}, azureWant{users, "contains", azS("member"), ""}, azureWant{users, "contains", azS("owner"), ""}, azureWant{users, "contains", azS("eligible"), azConditional},
		azureWant{azS("help"), "Helpdesk Administrator", users + ":" + helpdesk, azStatic}, azureWant{users + ":" + helpdesk, "contains", azS("help2"), azStatic},
		azureWant{users + ":" + helpdesk, "contains", users, azStatic}, azureWant{users + ":" + helpdesk, "contains", azS("root"), ""}, azureWant{users + ":" + helpdesk, "contains", azS("user-admin"), ""},
		azureWant{users + ":" + azureUserAdmin, "contains", azS("help"), azStatic},
		azureWant{azS("scoped"), "Helpdesk Administrator", users + ":" + helpdesk, azConditional}, azureWant{azS("one-user"), "Password Administrator", azS("plain"), azStatic}, azureWant{azS("one-user"), "Password Administrator", users, ""},
		azureWant{azS("one-root"), "Password Administrator", azS("root"), ""}, azureWant{azS("one-closed"), "Groups Administrator", azS("closed"), ""},
		azureWant{azS("unit-users"), "Privileged Authentication Administrator", users, azConditional}, azureWant{azS("unit-users"), "Privileged Authentication Administrator", tenant, ""},
		// Who can change a group.
		azureWant{azS("writer"), "Directory Writers", groups, azStatic}, azureWant{azS("writer"), "Directory Writers", tenant, azConditional},
		azureWant{groups, "contains", azS("open"), azStatic}, azureWant{groups, "contains", azS("unknown"), azConditional}, azureWant{groups, "contains", azS("closed"), ""}, azureWant{groups, "contains", azS("roles"), ""},
		azureWant{azS("one"), "Groups Administrator", azS("open"), azStatic}, azureWant{azS("one"), "Groups Administrator", groups, ""}, azureWant{azS("unit-groups"), "Groups Administrator", groups, azConditional},
		azureWant{azS("owner"), azureGroupOwn.name, azS("closed"), azStatic}, azureWant{azS("member"), azureMember.name, azS("closed"), azStatic},
	)
	for id, want := range map[string]bool{azS("root"): true, tenant: true, azS("eligible"): false, azS("cond"): false, azS("writer"): false, azS("help"): false} {
		if got, _ := azureIs(g, id); got != want {
			t.Errorf("%s: target is %t", id, got)
		}
	}
	if !reaches(g, azS("help"), azureControlID(azSub)) {
		t.Error("the owner of a subscription without a directory role is not protected, but not reached")
	}
	if azureExposed(g, &azureWeakens) != 1 {
		t.Error("a role that weakens the protection is not shown")
	}
}

// Who can reset whom, by the public table "Who can reset passwords".
func TestAzureResets(t *testing.T) {
	holders := map[string]string{
		"reader": "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", "inviter": "95e79109-95c0-4d8e-aee3-d01accf2d47b", "passwords": azurePasswords,
		"messages": "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b", "reports": "4a5d8f65-41da-4de4-8968-e035b65339cf",
		"success": "27460883-1df1-4691-b032-3b79643e5e63", "usage": "75934031-6c7e-415a-99d7-48dbd49e875e",
		"groups": azureGroupsAdmin, "helpdesk": azureHelpdesk, "methods": azureAuthenticator, "users": azureUserAdmin, "security": "194ae4cb-b126-40b2-bd5b-6091b380977d",
	}
	a := azureNew().subject("plain", azureUser)
	for id, role := range holders {
		a.subject(id, azureUser).entra(id, role)
	}
	g := graphOf(t, a.Collector)
	all := []string{"plain", "reader", "inviter", "passwords"}
	more := append(slices.Clone(all), "messages", "reports", "success", "usage")
	for from, want := range map[string][]string{
		"passwords": all, "helpdesk": append(slices.Clone(more), "helpdesk"), "methods": append(slices.Clone(more), "methods"),
		"users": append(slices.Clone(more), "users", "groups", "helpdesk"),
	} {
		node := "azure:all:users"
		if from != "passwords" {
			node += ":" + holders[from]
		}
		for _, to := range append(slices.Sorted(maps.Keys(holders)), "plain") {
			got := related(g, node, azureContains.name, azS(to)) != "" || node != "azure:all:users" && related(g, "azure:all:users", azureContains.name, azS(to)) != ""
			if got != slices.Contains(want, to) {
				t.Errorf("%s resets %s: %t", from, to, got)
			}
		}
	}
	if slices.Contains(g.notes, azureNoPower) {
		t.Error("a role that leads nowhere is called unknown")
	}
}

// Roles for a product that also change the members of security groups.
func TestAzureGroupsOfProducts(t *testing.T) {
	const intune = "3a2c62db-5318-420d-8d74-23affee5d9d5"
	a := azureNew().subject("open", azureGroup, func(s *azureSubject) { s.Assignable = new(bool) })
	protected := true
	a.subject("closed", azureGroup, func(s *azureSubject) { s.Assignable = &protected })
	roles := map[string]string{
		"Intune Administrator": intune, "Windows 365 Administrator": "11451d60-acb2-45eb-a7d6-43d0f0125c13",
		"Knowledge Administrator": "b5a8dcf3-09d5-43a9-a639-8e29ef291470", "Knowledge Manager": "744ec460-397e-42ad-a462-8b3f9747a02c",
	}
	for name, role := range roles {
		a.entra(name, role)
	}
	a.entra("one", intune, func(e *azureEntra) { e.Scope = "/open" })
	g := graphOf(t, a.Collector)
	const groups = "azure:all:groups"
	for name := range roles {
		azureCheck(t, g, azureWant{azS(name), name, groups, azStatic})
	}
	azureCheck(t, g, azureWant{groups, "contains", azS("open"), azStatic}, azureWant{groups, "contains", azS("closed"), ""}, azureWant{azS("one"), "Intune Administrator", azS("open"), azStatic})
	if azureExposed(g, &azureWeakens) != 2 {
		t.Error("what Intune changes on devices is not shown any more")
	}
}

// A role that the tenant has made itself does what its definition says.
func TestAzureOwnDirectoryRoles(t *testing.T) {
	const apps, groups, users, tenant = "azure:all:applications", "azure:all:groups", "azure:all:users", "azure:control:tenant"
	a := azureNew().subject("bot", azureServicePrincipal).group("open")
	a.identity("deployer", "deployer")
	for name, block := range map[string]azureBlock{
		"secrets": {Actions: []string{"microsoft.directory/servicePrincipals/credentials/update"}}, "own": {Actions: []string{"microsoft.directory/applications/credentials/update"}, Condition: "$SubjectIsOwner"},
		"members": {Actions: []string{"microsoft.directory/groups/members/update", "microsoft.directory/users/password/update"}}, "reads": {Actions: []string{"microsoft.directory/applications/standard/read"}}, "off": {},
	} {
		a.put(kindAzureRole, "role-"+name, azureRole{Name: name, Custom: true, Blocks: []azureBlock{block}})
		a.entra(name, "role-"+name)
	}
	a.entra("one", "role-secrets", func(e *azureEntra) { e.Scope = "/bot" }).entra("nowhere", "role-secrets", func(e *azureEntra) { e.Scope = "" })
	a.put(kindAzureRole, "tenant-id", azureRole{Template: "62e90394-69f5-4237-9190-012177145e10"})
	a.entra("root", "tenant-id")
	g := graphOf(t, a.Collector)
	credentials, members, passwords := azureActions[0].kind.name, azureActions[1].kind.name, azureActions[2].kind.name
	azureCheck(t, g,
		azureWant{azS("secrets"), credentials, apps, azStatic}, azureWant{azS("own"), credentials, apps, azConditional}, azureWant{azS("one"), credentials, azS("bot"), azStatic},
		azureWant{azS("one"), credentials, apps, ""}, azureWant{azS("nowhere"), credentials, apps, azConditional}, azureWant{azS("members"), members, groups, azStatic},
		azureWant{azS("members"), passwords, users, azStatic}, azureWant{azS("members"), credentials, apps, ""}, azureWant{azS("root"), "Global Administrator", tenant, azStatic},
	)
	if reaches(g, azS("reads"), apps) || reaches(g, azS("off"), apps) || slices.Contains(g.notes, azureNoPower) {
		t.Errorf("a role gives more than its definition says, or is called unknown: %q", g.notes)
	}
	if g = graphOf(t, a.entra("x", "a role that nobody knows").Collector); !slices.Contains(g.notes, azureNoPower) {
		t.Error("a role that was not evaluated is not mentioned")
	}
}

// The keys of a function host are of use only where there is one.
func TestAzureFunctionApps(t *testing.T) {
	const role = "dddddddd-0000-4000-8000-000000000001"
	a := azureNew().role(role, azureBlock{Actions: []string{"microsoft.web/sites/host/listkeys/action"}}).grant("dev", role, azApp)
	site := azApp + "/providers/" + azureSite + "/"
	a.runs(site+"jobs", azureRunner{Principal: "p1", App: "functionapp,linux"}).runs(site+"shop", azureRunner{Principal: "p2", App: "app"}).runs(site+"old", azureRunner{Principal: "p3"})
	all := azAll(azureSite, "with functions", azApp)
	azureCheck(t, graphOf(t, a.Collector), azureWant{all, "contains", azS(site + "jobs"), azStatic}, azureWant{all, "contains", azS(site + "shop"), ""}, azureWant{all, "contains", azS(site + "old"), azConditional})
}

func TestAzureApplicationPermissions(t *testing.T) {
	const directory, consent, apps, groups = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8", "a402ca1c-2696-4531-972d-6e5ee4aa11ea", "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9", "62a82d76-70ea-41e2-9197-370581804d09"
	a := azureNew()
	a.subject("bot", azureServicePrincipal).subject("user", azureUser)
	a.entra("bot", directory, azurePermit).entra("rules", consent, azurePermit).entra("apps", apps, azurePermit).entra("groups", groups, azurePermit)
	a.entra("other", directory, func(e *azureEntra) { e.Permission, e.Scope = true, "Another API" }).entra("silent", directory, func(e *azureEntra) { e.Permission, e.Scope = true, "" })
	a.entra("mixed", directory) // the ID of a permission is no directory role
	g := graphOf(t, a.Collector)
	const tenant, name = "azure:control:tenant", "RoleManagement.ReadWrite.Directory"
	azureCheck(t, g,
		azureWant{azS("bot"), name, tenant, azStatic}, azureWant{azS("silent"), name, tenant, azConditional}, azureWant{azS("other"), name, tenant, ""}, azureWant{azS("mixed"), name, tenant, ""},
		azureWant{azS("rules"), "Policy.ReadWrite.PermissionGrant", tenant, azConditional}, azureWant{azS("apps"), "Application.ReadWrite.All", "azure:all:applications", azStatic},
		azureWant{azS("groups"), "Group.ReadWrite.All", "azure:all:groups", azStatic},
	)
	for id, want := range map[string]bool{"bot": true, "apps": true, "rules": false, "groups": false} {
		if got, _ := azureIs(g, azS(id)); got != want {
			t.Errorf("%s: target is %t", id, got)
		}
	}
	if !reaches(g, azS("apps"), tenant) {
		t.Error("the credentials of another application do not lead to its permissions")
	}
	// Without the directory roles nobody knows who is protected.
	a = azureNew().subject("user", azureUser).entra("bot", "19dbc75e-c2e2-444c-a770-ec69d8559fc7", azurePermit).entra("bot", "cc117bb9-00cf-4eb8-b580-ea2a878fe8f7", azurePermit)
	azureCheck(t, graphOf(t, a.Collector), azureWant{"azure:all:users", "contains", azS("user"), azConditional}, azureWant{azS("bot"), "User-PasswordProfile.ReadWrite.All", "azure:all:users", azConditional})
}

func TestAzureNotes(t *testing.T) {
	if g := graphOf(t, azureNew().Collector); len(g.nodes) != 0 || len(g.notes) != 0 {
		t.Errorf("something from nothing: %q", g.notes)
	}
	a := azureNew().group("devs").grant("devs", "dddddddd-0000-4000-8000-000000000001", azSub).grant("", azOwner, azSub).grant("dev", azOwner, "")
	a.deny(azureDeny{})
	g := graphOf(t, a.Collector)
	if want := slices.Sorted(slices.Values([]string{azureNoDenies, azureNoRole, azureNoWide, azureNoEntra, azureNoMembers})); !slices.Equal(g.notes, want) {
		t.Errorf("got %q", g.notes)
	}
}

// Roles that somebody may give but that are no administrators are not followed, and the answer
// says so.
func TestAzureWeakRolesNote(t *testing.T) {
	for _, tt := range []struct {
		condition string
		want      bool
	}{{azureOnlyRoles(azReader, azMachines), true}, {azureOnlyRoles(azReader, azOwner), false}, {"@Resource[x] StringEquals 'y'", false}, {"", false}} {
		g := graphOf(t, azureNew().subject("dev", azureUser).grant("dev", azOwner, azSub, tt.condition).Collector)
		if slices.Contains(g.notes, azureNoWeak) != tt.want {
			t.Errorf("%q: %q", tt.condition, g.notes)
		}
	}
}

// azureLarge has many assignments, resources and groups.
func azureLarge(grants, resources int) *Collector {
	a := azureNew()
	for i := range resources {
		app := fmt.Sprintf("%s/resourcegroups/rg%d", azSub, i%100)
		id := fmt.Sprintf("identity%d", i)
		resource := app + "/providers/" + azureIdentity + "/" + id
		a.subject(id, azureManagedIdentity, func(s *azureSubject) { s.Resource = resource })
		a.runs(fmt.Sprintf("%s/providers/%s/vm%d", app, azureVM, i), azureRunner{Principal: fmt.Sprint("system", i), Identities: []string{resource}})
	}
	roles := []string{azMachines, azOperator, azContributor, azReader, azLogs}
	for i := range grants {
		who := fmt.Sprint("user", i)
		a.group(fmt.Sprint("group", i/10), fmt.Sprint("user", i), fmt.Sprint("group", i/10+1))
		if i%3 == 0 {
			who = fmt.Sprint("group", i/10)
		}
		scope := azSub
		if i%2 == 0 {
			scope = fmt.Sprintf("%s/resourcegroups/rg%d", azSub, i%100)
		}
		a.grant(who, roles[i%len(roles)], scope)
	}
	for i := range 100 {
		a.deny(azureDeny{Name: "lock", Scope: fmt.Sprintf("%s/resourcegroups/rg%d", azSub, i), Principals: []string{azureEveryone}, Except: []string{"user1"}, Blocks: []azureBlock{{Actions: []string{"*/delete"}}}})
	}
	return a.Collector
}

func TestAzureLargeAndHostile(t *testing.T) {
	inTime := func(name string, c *Collector) *Graph {
		t.Helper()
		begin := time.Now()
		g, err := c.Graph(context.Background())
		if took := time.Since(begin); err != nil || took > 40*time.Second {
			t.Errorf("%s: %v after %v", name, err, took)
		} else {
			t.Logf("%s: %v", name, took)
		}
		return g
	}
	if g := inTime("large", azureLarge(2000, 400)); len(g.edges) > 30_000 || len(g.full) > 0 {
		t.Errorf("%d edges, cut: %q", len(g.edges), g.full)
	}

	// A chain of groups, each with a role, and each denied something on each resource.
	a := azureNew()
	a.lim.Work = 20_000_000
	for i := range 3000 {
		a.group(fmt.Sprint("g", i), fmt.Sprint("g", i+1), "g0").grant(fmt.Sprint("g", i), azMachines, azSub)
		a.deny(azureDeny{Scope: azSub, Principals: []string{fmt.Sprint("g", i)}, Except: []string{fmt.Sprint("g", i+1)}, Blocks: []azureBlock{{Actions: []string{"*a*a*a*a*b"}}, {Actions: []string{azRun}}}})
	}
	a.runs(azWeb, azureRunner{Principal: "web1"})
	if g := inTime("chain", a.Collector); !slices.Contains(g.full, fullWork) {
		t.Errorf("the budget is not used up: %q", g.full)
	}

	// Many of one kind for each of many of another, which gives no end of pairs.
	for name, fill := range map[string]func(a *azureTest, i int){
		"owners of an application": func(a *azureTest, i int) {
			a.owner(fmt.Sprint("u", i), "app").subject(fmt.Sprint("s", i), azureServicePrincipal, func(s *azureSubject) { s.App = "app" })
		},
		"management groups and subscriptions": func(a *azureTest, i int) {
			a.grant("u", azReader, fmt.Sprint("/subscriptions/", i)).grant("u", azReader, fmt.Sprint(azureManaged, i))
		},
		"assignments and denied machines": func(a *azureTest, i int) {
			a.deny(azureDeny{Scope: fmt.Sprint(azWeb, i), Principals: []string{azureEveryone}, Blocks: []azureBlock{{Actions: []string{azRun}}}})
			a.grant(fmt.Sprint("u", i), azMachines, azSub).runs(fmt.Sprint(azWeb, i), azureRunner{Principal: "web1"})
		},
		"eligible members": func(a *azureTest, i int) {
			a.link(azureLink{Of: "g", Who: fmt.Sprint("m", i)}).subject(fmt.Sprint("m", i), azureUser)
			a.entra("g", azureUserAdmin, func(e *azureEntra) { e.Eligible = true })
		},
	} {
		a := azureNew()
		a.lim.Work = 500_000
		for i := range 1000 {
			fill(a, i)
		}
		if g := inTime(name, a.Collector); !slices.Contains(g.full, fullWork) {
			t.Errorf("%s: the budget is not used up: %q", name, g.full)
		}
	}

	// Management groups that nobody can place, each with assignments and denials.
	a = azureNew()
	for i := range 700 {
		scope := fmt.Sprint(azGroup, i)
		a.grant(fmt.Sprint("u", i), azMachines, scope).grant(fmt.Sprint("u", i), azMachines, azSub)
		a.deny(azureDeny{Scope: scope, Principals: []string{fmt.Sprint("u", i)}, Blocks: []azureBlock{{Actions: []string{azRun}}}})
	}
	a.runs(azWeb, azureRunner{Principal: "web1"})
	inTime("management groups", a.Collector)

	// Conditions and scopes that no tool would write.
	a = azureNew()
	for i, text := range []string{strings.Repeat("(", 60_000), strings.Repeat("(a) and ", 8000), strings.Repeat("a or ", 10_000), "'", "()", ")(", "!(actionmatches{'", "and", " or "} {
		a.grant(fmt.Sprint("u", i), azOwner, azSub, text)
	}
	a.grant("deep", azOwner, strings.Repeat("/a", 900)).grant("long", azOwner, strings.Repeat("/a", 90_000)).grant("odd", azOwner, "//").grant("odd", azOwner, "x")
	a.runs(strings.Repeat("/a", 900), azureRunner{Principal: "p"}).runs("///", azureRunner{})
	g := inTime("conditions", a.Collector)
	for i := range 9 {
		if got := related(g, azS(fmt.Sprint("u", i)), azureControls[0].kind.name, azureControlID(azSub)); got != azConditional {
			t.Errorf("condition %d: %q", i, got)
		}
	}
}

func BenchmarkAzureGraph(b *testing.B) {
	c := azureLarge(10_000, 2000)
	b.ReportAllocs()
	for b.Loop() {
		g, err := c.Graph(context.Background())
		if err != nil || len(g.full) > 0 {
			b.Fatal(err, g.full)
		}
		b.ReportMetric(float64(len(g.edges)), "edges")
	}
}
