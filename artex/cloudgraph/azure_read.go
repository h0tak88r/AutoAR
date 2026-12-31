package cloudgraph

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
)

// azurePrincipalTypes has the types of principals as role assignments and Graph name them. A
// group of another tenant is none of them, because nobody here can change it.
var azurePrincipalTypes = map[string]string{"user": azureUser, "group": azureGroup, "serviceprincipal": azureServicePrincipal}

const (
	hintAzureOwner = "the federated credentials do not say whose they are: name the client ID of the application as the subject"
	hintAzureSite  = "the identity does not say which resource runs with it: name the resource ID as the subject"
	hintAzureList  = "the list does not say whose members or owners it has: name that as the subject, such as " +
		"directoryRoles/ID/members, groups/ID/members, groups/ID/owners, servicePrincipals/ID/owners or applications/ID/owners"
	hintAzureRoles   = "the directory roles come without their members: export them with the members expanded, or export the role assignments of the directory"
	hintAzureHundred = "it has exactly 100 entries, which is where the Azure CLI stops by default: export the complete list"
)

func azureShapes() []shape {
	shapes := []shape{
		azureShape("azure role assignment", "microsoft.authorization/roleassignments", readAzureGrant, "roleDefinitionId", "principalId", "scope"),
		azureShape("azure role definition", "microsoft.authorization/roledefinitions", readAzureRole, "roleName", "permissions"),
		{kind: "azure role definition", has: []string{"Actions", "NotActions", "IsCustom"}, read: readAzureShellRole},
		azureShape("azure deny assignment", "microsoft.authorization/denyassignments", readAzureDeny, "denyAssignmentName", "principals"),
		azureShape("azure managed identity", azureIdentity, readAzureIdentity),
		azureShape("azure federated credential", azureIdentity+azureCredentialPart, readAzureCredential),
		azureShape("azure kubernetes cluster", azureAKS, readAzureCluster),
		{kind: "azure identity of a resource", has: []string{"type"}, when: isAzureIdentityOnly, read: readAzureIdentityOnly},

		{kind: "entra federated credential", has: []string{"issuer", "audiences"}, when: hasNoType, read: readEntraCredential},
		{kind: "entra role assignment", has: []string{"roleDefinitionId", "principalId"}, when: isEntraGrant, read: readEntraGrant},
		{kind: "entra application permission", has: []string{"appRoleId", "principalId", "resourceId"}, read: readEntraPermission},
		{kind: "entra directory role", has: []string{"roleTemplateId"}, read: readEntraDirectoryRole},
		{kind: "entra role definition", has: []string{"id", "rolePermissions"}, read: readEntraRole},
		{kind: "entra member or owner", has: []string{"id"}, when: isEntraRelated, read: readEntraRelated},
		{kind: "entra service principal", has: []string{"id", "servicePrincipalType"}, read: readEntraServicePrincipal},
		{kind: "entra application", has: []string{"id", "appId", "signInAudience"}, read: readEntraApp},
		{kind: "entra user", has: []string{"id", "userPrincipalName"}, read: readEntraSubject(azureUser)},
		{kind: "entra group", has: []string{"id", "groupTypes"}, read: readEntraSubject(azureGroup)},
		{kind: "entra group", has: []string{"id", "isAssignableToRole"}, read: readEntraSubject(azureGroup)},

		{kind: "azure app settings", has: []string{"name", "slotSetting"},
			refuse: "it is a list of app settings, which can hold secrets and says nothing about permissions: export the list of the apps instead"},
		{kind: "azure resource graph result", has: []string{"count", "data"}, when: isAzureQuery,
			refuse: "it is a result of Azure Resource Graph: export the list in its data field alone"},
	}
	for _, kind := range []string{azureVM, azureScaleSet, azureSite, azureAutomation} {
		shapes = append(shapes, azureShape("azure resource "+kind, kind, readAzureRunner))
	}
	// The REST interfaces have the same records in a list with the name value.
	for _, s := range slices.Clone(shapes) {
		s.list = "value"
		shapes = append(shapes, s)
	}
	return shapes
}

const azureCredentialPart = "/federatedidentitycredentials"

// azureShape is for a record of Azure Resource Manager, which names its type. An export
// without the type can still be told by its keys, when there are some.
func azureShape(kind, resourceType string, read func(*Collector, *record) bool, keys ...string) shape {
	return shape{kind: kind, read: read, when: func(r *record) bool {
		if hasNoType(r) {
			return len(keys) > 0 && r.own.all(keys)
		}
		return strings.EqualFold(r.own.text("type"), resourceType)
	}}
}

func hasNoType(r *record) bool { return r.own.text("type") == "" }

// isAzureIdentityOnly knows the identity of a resource that was exported without the resource.
func isAzureIdentityOnly(r *record) bool {
	kind := strings.ToLower(r.own.text("type"))
	return r.own["id"] == nil && (strings.Contains(kind, "systemassigned") || strings.Contains(kind, "userassigned")) && !strings.Contains(kind, "/")
}

// isEntraGrant leaves out requests, which have an action: they are not a right yet.
func isEntraGrant(r *record) bool {
	return hasNoType(r) && r.own["action"] == nil && (r.own["directoryScopeId"] != nil || r.own["resourceScope"] != nil)
}

// isEntraRelated knows the objects of a list of members or owners. Only a list of several
// types says the type of each.
func isEntraRelated(r *record) bool {
	_, _, relation := entraWhose(r)
	return r.own["@odata.type"] != nil || strings.Contains(relation, "members") || relation == "owners"
}

func isAzureQuery(r *record) bool {
	return r.own["total_records"] != nil || r.own["totalRecords"] != nil
}

// azureFlat gives a record in the form of the CLI. The REST interface has most fields one
// level deeper, in properties.
func azureFlat(r *record) json.RawMessage {
	fields := readProps(r.own["properties"])
	if fields == nil {
		return r.raw
	}
	for key, value := range r.own {
		if key != "properties" && string(value) != "null" {
			fields[key] = value
		}
	}
	return fields.object()
}

// azureLow gives an ID, a scope or a GUID in the form in which two exports can be compared.
func azureLow(w word) string { return strings.ToLower(strings.TrimSpace(string(w))) }

func azureScope(w word) string {
	s := azureLow(w)
	if len(s) > 1 {
		s = strings.TrimSuffix(s, "/")
	}
	return s
}

func azureTrue(w word) bool { return strings.EqualFold(string(w), "true") }

// azureComplete lets fill add to what earlier exports said about an object.
func azureComplete[T any](c *Collector, kind, key string, fill func(v *T)) bool {
	if !c.again(entry{kind, key}) {
		return false
	}
	var v T
	c.get(kind, key, &v)
	fill(&v)
	return c.put(kind, key, v)
}

// azurePrincipal completes a principal. Role assignments call a managed identity a service
// principal, so that does not replace the better kind.
func (c *Collector) azurePrincipal(id, kind string, fill func(s *azureSubject)) bool {
	return azureComplete(c, kindAzureSubject, id, func(s *azureSubject) {
		if kind != "" && (kind != azureServicePrincipal || s.Kind != azureManagedIdentity) {
			s.Kind = kind
		}
		fill(s)
	})
}

// azureMention keeps what a record says in passing about a principal. That does not replace
// what the record of the principal itself says.
func (c *Collector) azureMention(id, kind string, name word) {
	c.azurePrincipal(id, kind, func(s *azureSubject) { s.Name = cmp.Or(s.Name, string(name)) })
}

func (c *Collector) putAzureLink(l azureLink) bool {
	relation := "member"
	if l.Owner {
		relation = "owner"
	}
	return l.Of != "" && l.Who != "" && c.put(kindAzureLink, join(relation, l.Of, l.Who), l)
}

func readAzureGrant(c *Collector, r *record) bool {
	var v struct {
		ID, Scope, RoleDefinitionID, RoleDefinitionName, Condition word
		PrincipalID, PrincipalType, PrincipalName                  word
	}
	c.into(azureFlat(r), &v)
	g := azureGrant{
		Scope: azureScope(v.Scope), Role: lastPart(azureLow(v.RoleDefinitionID)), RoleName: string(v.RoleDefinitionName),
		Principal: azureLow(v.PrincipalID), Condition: string(v.Condition),
	}
	if g.Scope == "" || g.Principal == "" || !c.put(kindAzureGrant, azureLow(v.ID), g) {
		return false
	}
	kind := azurePrincipalTypes[azureLow(v.PrincipalType)]
	guid, _ := like("????????-????-????-????-????????????", string(v.PrincipalName))
	if kind == azureServicePrincipal && guid { // the CLI gives the client ID as the name
		c.azurePrincipal(g.Principal, kind, func(s *azureSubject) { s.App = cmp.Or(s.App, azureLow(v.PrincipalName)) })
	} else {
		c.azureMention(g.Principal, kind, v.PrincipalName)
	}
	return true
}

// azurePermission is one element of permissions, and in PowerShell the role itself.
type azurePermission struct {
	Actions, NotActions, DataActions, NotDataActions words
	Condition                                        word
}

func azureBlocks(permissions []azurePermission) []azureBlock {
	var blocks []azureBlock
	for _, p := range permissions {
		blocks = append(blocks, azureBlock{p.Actions, p.NotActions, p.DataActions, p.NotDataActions, string(p.Condition)})
	}
	return blocks
}

func azureScopeList(list words) []string {
	var scopes []string
	for _, one := range list {
		scopes = append(scopes, azureScope(word(one)))
	}
	return scopes
}

// putAzureRole keeps a role. An export without the permissions does not replace them.
func (c *Collector) putAzureRole(id string, role azureRole) bool {
	return azureComplete(c, kindAzureRole, id, func(old *azureRole) {
		if role.Blocks == nil {
			role.Blocks = old.Blocks
		}
		*old = role
	})
}

func readAzureRole(c *Collector, r *record) bool {
	var v struct {
		ID, RoleName, RoleType word
		AssignableScopes       words
		Permissions            []azurePermission
	}
	var rest struct {
		Properties struct{ Type word } // the REST interface has the type of the role here
	}
	c.into(azureFlat(r), &v)
	c.into(r.raw, &rest)
	return c.putAzureRole(lastPart(azureLow(v.ID)), azureRole{
		Name: string(v.RoleName), Custom: strings.EqualFold(string(cmp.Or(v.RoleType, rest.Properties.Type)), "CustomRole"),
		Scopes: azureScopeList(v.AssignableScopes), Blocks: azureBlocks(v.Permissions),
	})
}

// readAzureShellRole reads the form of PowerShell, where the name is what the CLI calls
// roleName and there is one block only.
func readAzureShellRole(c *Collector, r *record) bool {
	var v struct {
		ID, Name, IsCustom word
		AssignableScopes   words
		azurePermission
	}
	c.into(r.raw, &v)
	return c.putAzureRole(lastPart(azureLow(v.ID)), azureRole{
		Name: string(v.Name), Custom: azureTrue(v.IsCustom), Scopes: azureScopeList(v.AssignableScopes),
		Blocks: azureBlocks([]azurePermission{v.azurePermission}),
	})
}

// azureRef is a principal inside of another record.
type azureRef struct {
	ID, DisplayName, UserPrincipalName, ServicePrincipalType word
	Type                                                     word `json:"@odata.type"`
}

func (p azureRef) kind() string {
	switch {
	case strings.EqualFold(string(p.ServicePrincipalType), "ManagedIdentity"):
		return azureManagedIdentity
	case p.ServicePrincipalType != "":
		return azureServicePrincipal
	case p.UserPrincipalName != "":
		return azureUser
	}
	return azurePrincipalTypes[strings.TrimPrefix(azureLow(p.Type), "#microsoft.graph.")]
}

func (p azureRef) name() word { return cmp.Or(p.UserPrincipalName, p.DisplayName) }

func azureIDs(list []azureRef) []string {
	var ids []string
	for _, one := range list {
		if id := azureLow(one.ID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func readAzureDeny(c *Collector, r *record) bool {
	var v struct {
		ID, DenyAssignmentName, DenyAssignmentEffect word
		Scope, DoNotApplyToChildScopes, Condition    word
		Principals, ExcludePrincipals                []azureRef
		Permissions                                  []azurePermission
	}
	c.into(azureFlat(r), &v)
	// One that only audits takes nothing away.
	if v.Scope == "" || strings.EqualFold(string(v.DenyAssignmentEffect), "audit") {
		return false
	}
	return c.put(kindAzureDeny, azureLow(v.ID), azureDeny{
		Name: string(v.DenyAssignmentName), Scope: azureScope(v.Scope), OnlyHere: azureTrue(v.DoNotApplyToChildScopes),
		Principals: azureIDs(v.Principals), Except: azureIDs(v.ExcludePrincipals),
		Blocks: azureBlocks(v.Permissions), Condition: string(v.Condition),
	})
}

func readAzureIdentity(c *Collector, r *record) bool {
	var v struct{ ID, ClientID, PrincipalID, TenantID word }
	c.into(azureFlat(r), &v)
	return c.azureAssigned(v.ID, v.TenantID, azureAccount{ClientID: v.ClientID, PrincipalID: v.PrincipalID})
}

// azureAccount has the IDs of a managed identity. Clusters call the object ID so, all others
// the principal ID.
type azureAccount struct{ ResourceID, ClientID, PrincipalID, ObjectID word }

func (a azureAccount) id() string { return azureLow(cmp.Or(a.PrincipalID, a.ObjectID)) }

// azureAssigned keeps a user-assigned managed identity. Its name is the end of its resource ID.
func (c *Collector) azureAssigned(resource, tenant word, a azureAccount) bool {
	if a.id() == "" || len(tenant) > maxKey { // it is written for each identity of a resource
		return false
	}
	return c.azurePrincipal(a.id(), azureManagedIdentity, func(s *azureSubject) {
		s.Name = cmp.Or(lastPart(string(resource)), s.Name)
		s.App = cmp.Or(azureLow(a.ClientID), s.App)
		s.Tenant = cmp.Or(azureLow(tenant), s.Tenant)
		s.Resource = cmp.Or(azureScope(resource), s.Resource)
	})
}

// azureRunsWith says with which managed identities a resource runs.
type azureRunsWith struct {
	Type, PrincipalID, TenantID word
	UserAssignedIdentities      map[string]azureAccount
}

// has tells whether there can be identities of this kind. The type can name two kinds.
func (i azureRunsWith) has(kind string) bool {
	return i.Type == "" || strings.Contains(azureLow(i.Type), kind)
}

// read keeps the identities and gives their IDs: the object ID of the one that belongs to the
// resource, the resource IDs of the others.
func (i azureRunsWith) read(c *Collector, name string) (own string, others []string) {
	if own = azureLow(i.PrincipalID); own != "" && i.has("systemassigned") {
		c.azurePrincipal(own, azureManagedIdentity, func(s *azureSubject) {
			s.Name, s.Tenant = cmp.Or(name, s.Name), cmp.Or(azureLow(i.TenantID), s.Tenant)
		})
	} else {
		own = ""
	}
	if !i.has("userassigned") {
		return own, nil
	}
	for key, account := range inOrder(i.UserAssignedIdentities) {
		id := azureScope(word(key))
		if id != "" {
			others = append(others, id)
			c.azureAssigned(word(key), i.TenantID, account)
		}
	}
	return own, others
}

func readAzureRunner(c *Collector, r *record) bool {
	type system struct{ AllowExtensionOperations word }
	var v struct {
		ID, Name, Kind        word
		Identity              azureRunsWith
		OSProfile             system
		VirtualMachineProfile struct{ OSProfile system }
	}
	c.into(azureFlat(r), &v)
	return c.putAzureRunner(azureScope(v.ID), string(v.Name), v.Identity, func(x *azureRunner) {
		if x.Kind == azureSite {
			x.App = cmp.Or(azureLow(v.Kind), x.App)
		}
		if allow := cmp.Or(v.OSProfile, v.VirtualMachineProfile.OSProfile).AllowExtensionOperations; allow != "" {
			x.NoExtensions = !azureTrue(allow)
		}
	})
}

// putAzureRunner keeps a resource. An export that says nothing about its identities does not
// replace what another one said.
func (c *Collector) putAzureRunner(id, name string, identity azureRunsWith, fill func(x *azureRunner)) bool {
	name = cmp.Or(name, lastPart(id))
	own, others := identity.read(c, name)
	return azureComplete(c, kindAzureRunner, id, func(x *azureRunner) {
		x.Kind, x.Name = azureTypeOf(id), name
		if identity.Type != "" || own != "" || others != nil {
			x.Principal, x.Identities = own, others
		}
		fill(x)
	})
}

// azureTypeOf gives the type of a resource, which is in its ID between the names. It is empty
// for what is no resource.
func azureTypeOf(id string) string {
	i := strings.LastIndex(id, "/providers/")
	if i < 0 || len(id) > maxKey {
		return ""
	}
	parts := strings.Split(id[i+len("/providers/"):], "/")
	if len(parts) < 3 {
		return ""
	}
	kind := parts[0]
	for i := 1; i < len(parts); i += 2 {
		kind += "/" + parts[i]
	}
	return kind
}

func readAzureIdentityOnly(c *Collector, r *record) bool {
	id := azureScope(word(r.origin.Subject))
	if azureTypeOf(id) == "" {
		r.src.Hint = hintAzureSite
		return false
	}
	var identity azureRunsWith
	c.into(r.raw, &identity)
	return c.putAzureRunner(id, "", identity, func(*azureRunner) {})
}

func readAzureCredential(c *Collector, r *record) bool {
	id := azureLow(word(r.own.text("id")))
	i := strings.LastIndex(id, azureCredentialPart+"/")
	return i > 0 && c.putAzureTrust(id[:i], azureFlat(r))
}

func readEntraCredential(c *Collector, r *record) bool {
	kind, owner, _ := entraWhose(r)
	if kind == "" && !strings.Contains(r.origin.Subject, "/") {
		kind, owner = entraApps, azureLow(word(r.origin.Subject))
	}
	if kind != entraApps || owner == "" {
		r.src.Hint = hintAzureOwner
		return false
	}
	return c.putAzureTrust(owner, r.raw)
}

func (c *Collector) putAzureTrust(owner string, raw json.RawMessage) bool {
	var v struct {
		Name, Issuer, Subject    word
		Audiences                words
		ClaimsMatchingExpression struct{ Value word }
	}
	c.into(raw, &v)
	t := azureTrust{
		Owner: owner, Name: string(v.Name), Issuer: strings.TrimPrefix(string(v.Issuer), "https://"), Subject: string(v.Subject),
		Audiences: v.Audiences, Matching: string(v.ClaimsMatchingExpression.Value),
	}
	if t.Issuer == "" {
		return false
	}
	// The name of an environment is part of a subject and can have blanks.
	noBlank := func(s string) string { return strings.ReplaceAll(s, " ", "%20") }
	return c.put(kindAzureTrust, join(owner, noBlank(t.Issuer), noBlank(cmp.Or(t.Subject, t.Matching, t.Name))), t)
}

func readAzureCluster(c *Collector, r *record) bool {
	var v struct {
		ID, Name, NodeResourceGroup, DisableLocalAccounts word
		Identity                                          azureRunsWith
		IdentityProfile                                   struct{ KubeletIdentity azureAccount }
		AddonProfiles                                     map[string]struct {
			Enabled  word
			Identity azureAccount
		}
		OIDCIssuerProfile struct{ IssuerURL word }
		AADProfile        struct {
			Managed, TenantID, ServerAppID, EnableAzureRBAC word
			AdminGroupObjectIDs                             words
		}
		NetworkProfile struct{ PodLinkLocalAccess word }
	}
	c.into(azureFlat(r), &v)
	v.Identity.read(c, string(v.Name)) // of the control plane, which runs no code of others
	tenant, kubelet := v.Identity.TenantID, v.IdentityProfile.KubeletIdentity
	c.azureAssigned(kubelet.ResourceID, tenant, kubelet)
	var addOns []string
	for _, addOn := range inOrder(v.AddonProfiles) {
		if !strings.EqualFold(string(addOn.Enabled), "false") && c.azureAssigned(addOn.Identity.ResourceID, tenant, addOn.Identity) {
			addOns = append(addOns, addOn.Identity.id())
		}
	}
	aad := v.AADProfile
	id := azureScope(v.ID)
	return azureComplete(c, kindAzureCluster, id, func(x *azureCluster) {
		x.Name = cmp.Or(string(v.Name), x.Name, lastPart(id))
		x.Issuer = cmp.Or(strings.TrimPrefix(string(v.OIDCIssuerProfile.IssuerURL), "https://"), x.Issuer)
		x.Kubelet = cmp.Or(kubelet.id(), x.Kubelet)
		x.NodeGroup = cmp.Or(azureLow(v.NodeResourceGroup), x.NodeGroup)
		if addOns != nil {
			x.AddOns = addOns
		}
		if aad.AdminGroupObjectIDs != nil {
			x.Admins = azureScopeList(aad.AdminGroupObjectIDs)
		}
		x.Entra = x.Entra || azureTrue(aad.Managed) || aad.TenantID != "" || aad.ServerAppID != ""
		if aad.EnableAzureRBAC != "" {
			x.AzureRBAC = azureTrue(aad.EnableAzureRBAC)
		}
		if v.DisableLocalAccounts != "" {
			x.NoLocal = azureTrue(v.DisableLocalAccounts)
		}
		if access := v.NetworkProfile.PodLinkLocalAccess; access != "" {
			x.NoPodIMDS = strings.EqualFold(string(access), "None")
		}
	})
}

// putEntraGrant keeps a directory role or a permission. One that has to be activated first is
// another entry than one that is active.
func (c *Collector) putEntraGrant(where string, e azureEntra) bool {
	if e.Principal == "" || e.Role == "" {
		return false
	}
	parts := []string{e.Principal, e.Role, where}
	if e.Eligible {
		parts = append(parts, "eligible")
	}
	return c.put(kindAzureEntra, join(parts...), e)
}

func readEntraGrant(c *Collector, r *record) bool {
	var v struct {
		PrincipalID, RoleDefinitionID, Condition    word
		DirectoryScopeID, AppScopeID, ResourceScope word
		MemberType, AssignmentType                  word
		Principal                                   azureRef
	}
	c.into(r.raw, &v)
	scope := azureScope(cmp.Or(v.DirectoryScopeID, v.ResourceScope, v.AppScopeID))
	// Schedules of eligible and of active assignments differ only in the type of the latter.
	eligible := v.AssignmentType == "" && (v.MemberType != "" || strings.Contains(entraContext(r), "roleeligibility"))
	e := azureEntra{
		Principal: azureLow(v.PrincipalID), Role: azureLow(v.RoleDefinitionID), Scope: scope, Eligible: eligible, Condition: v.Condition != "",
	}
	if !c.putEntraGrant(scope, e) {
		return false
	}
	c.azureMention(e.Principal, v.Principal.kind(), v.Principal.name())
	return true
}

func readEntraPermission(c *Collector, r *record) bool {
	var v struct{ AppRoleID, PrincipalID, PrincipalType, PrincipalDisplayName, ResourceID, ResourceDisplayName word }
	c.into(r.raw, &v)
	e := azureEntra{Principal: azureLow(v.PrincipalID), Role: azureLow(v.AppRoleID), Permission: true, Scope: string(v.ResourceDisplayName)}
	if !c.putEntraGrant(azureLow(v.ResourceID), e) {
		return false
	}
	c.azureMention(e.Principal, azurePrincipalTypes[azureLow(v.PrincipalType)], v.PrincipalDisplayName)
	return true
}

// readEntraDirectoryRole takes the template ID, because the ID of the role itself is another
// one in each tenant. A list of members can name the role by that one, so it is kept too. The
// members of such a role have it in the whole tenant.
func readEntraDirectoryRole(c *Collector, r *record) bool {
	var v struct {
		ID, RoleTemplateID word
		Members            []azureRef
	}
	c.into(r.raw, &v)
	role := azureLow(v.RoleTemplateID)
	if len(role) > maxKey { // no member can have it in its key
		c.leave(leftName)
		return false
	}
	if r.own["members"] == nil {
		r.src.Hint = hintAzureRoles
	}
	for _, m := range v.Members {
		if id := azureLow(m.ID); c.putEntraGrant("/", azureEntra{Principal: id, Role: role, Scope: "/"}) {
			c.azureMention(id, m.kind(), m.name())
		}
	}
	return azureComplete(c, kindAzureRole, azureLow(v.ID), func(x *azureRole) { x.Template = role })
}

func readEntraRole(c *Collector, r *record) bool {
	var v struct {
		ID, DisplayName, IsBuiltIn, IsEnabled word
		RolePermissions                       []struct {
			AllowedResourceActions, ExcludedResourceActions words
			Condition                                       word
		}
	}
	c.into(r.raw, &v)
	role := azureRole{Name: string(v.DisplayName), Custom: strings.EqualFold(string(v.IsBuiltIn), "false")}
	if strings.EqualFold(string(v.IsEnabled), "false") {
		role.Blocks = []azureBlock{{}} // it is known to give nothing
		return c.putAzureRole(azureLow(v.ID), role)
	}
	for _, p := range v.RolePermissions {
		role.Blocks = append(role.Blocks, azureBlock{Actions: p.AllowedResourceActions, NotActions: p.ExcludedResourceActions, Condition: string(p.Condition)})
	}
	return c.putAzureRole(azureLow(v.ID), role)
}

// entraObject is a user, a group, a service principal or an application of the directory.
type entraObject struct {
	azureRef
	AppID, AppOwnerOrganizationID, AccountEnabled, IsAssignableToRole word
	AlternativeNames                                                  words
	Owners, Members                                                   []azureRef // only when they were expanded
}

// putLinks keeps the members and owners of an object.
func (v *entraObject) putLinks(c *Collector) {
	of := azureLow(v.ID)
	if len(of) > maxKey { // no link can have it in its key
		return
	}
	for _, id := range azureIDs(v.Members) {
		c.putAzureLink(azureLink{Of: of, Who: id})
	}
	for _, id := range azureIDs(v.Owners) {
		c.putAzureLink(azureLink{Of: of, Who: id, Owner: true})
	}
}

// putEntraObject keeps a principal that has a record of its own.
func (c *Collector) putEntraObject(kind string, v entraObject) bool {
	v.putLinks(c)
	return c.azurePrincipal(azureLow(v.ID), kind, func(s *azureSubject) {
		s.Name = cmp.Or(string(v.name()), s.Name)
		s.App = cmp.Or(azureLow(v.AppID), s.App)
		s.Tenant = cmp.Or(azureLow(v.AppOwnerOrganizationID), s.Tenant)
		for _, name := range v.AlternativeNames {
			if id := azureScope(word(name)); azureTypeOf(id) == azureIdentity {
				s.Resource = id
			}
		}
		if v.AccountEnabled != "" {
			s.Disabled = !azureTrue(v.AccountEnabled)
		}
		if v.IsAssignableToRole != "" {
			assignable := azureTrue(v.IsAssignableToRole)
			s.Assignable = &assignable
		}
	})
}

func readEntraSubject(kind string) func(c *Collector, r *record) bool {
	return func(c *Collector, r *record) bool {
		var v entraObject
		c.into(r.raw, &v)
		if string(r.own["isAssignableToRole"]) == "null" { // so Graph writes a group that was made without it
			v.IsAssignableToRole = "false"
		}
		return c.putEntraObject(kind, v)
	}
}

func readEntraServicePrincipal(c *Collector, r *record) bool {
	var v entraObject
	c.into(r.raw, &v)
	entraHundred(r)
	return c.putEntraObject(cmp.Or(v.kind(), azureServicePrincipal), v)
}

func readEntraApp(c *Collector, r *record) bool {
	var v entraObject
	c.into(r.raw, &v)
	entraHundred(r)
	v.putLinks(c)
	return azureComplete(c, kindAzureApp, azureLow(v.AppID), func(a *azureApp) {
		a.ID = cmp.Or(azureLow(v.ID), a.ID)
		a.Name = cmp.Or(string(v.DisplayName), a.Name)
	})
}

// entraHundred gives a hint when a list ends at the number where the CLI stops. The CLI says
// so on the screen only and not in the export.
func entraHundred(r *record) {
	switch n := r.src.Records + r.src.Skipped + 1; {
	case r.list == "" && n == 100:
		r.src.Hint = hintAzureHundred
	case n > 100 && r.src.Hint == hintAzureHundred:
		r.src.Hint = ""
	}
}

// The objects that have members or owners, as the paths of Graph name them.
const (
	entraRoles  = "directoryroles"
	entraGroups = "groups"
	entraApps   = "applications"
	entraRobots = "serviceprincipals"
)

// entraKeys writes the forms that a path of Graph can have as one.
var entraKeys = strings.NewReplacer("#", "/", "applications(appid='", "applications/", "(roletemplateid='", "/", "roletemplateid=", "", "('", "/", "')", "")

// entraContext is where Graph says what a list holds.
func entraContext(r *record) string {
	if len(r.doc["@odata.context"]) > maxKey {
		return ""
	}
	return strings.ToLower(r.doc.text("@odata.context"))
}

// entraWhose tells to what a list of members, owners or credentials belongs. The caller names
// it by the path of the request, and some lists of Graph have it themselves.
func entraWhose(r *record) (kind, id, relation string) {
	for _, path := range []string{strings.ToLower(r.origin.Subject), entraContext(r)} {
		path, _, _ = strings.Cut(entraKeys.Replace(path), "?")
		parts := append(strings.Split(strings.TrimSpace(path), "/"), "")
		for i := range len(parts) - 2 {
			switch parts[i] {
			case entraRoles, entraGroups, entraApps, entraRobots:
				return parts[i], parts[i+1], parts[i+2]
			}
		}
	}
	return "", "", ""
}

// readEntraRelated reads one member or owner of something that the list does not name.
func readEntraRelated(c *Collector, r *record) bool {
	var v entraObject
	c.into(r.raw, &v)
	id := azureLow(v.ID)
	if id == "" {
		return false
	}
	kind, of, relation := entraWhose(r)
	known := false
	switch kind + " " + relation {
	case entraRoles + " members":
		known = c.putEntraGrant("/", azureEntra{Principal: id, Role: of, Scope: "/"})
	case entraGroups + " members", entraGroups + " transitivemembers":
		c.azureMention(of, azureGroup, "")
		known = c.putAzureLink(azureLink{Of: of, Who: id})
	case entraGroups + " owners":
		c.azureMention(of, azureGroup, "")
		known = c.putAzureLink(azureLink{Of: of, Who: id, Owner: true})
	case entraRobots + " owners":
		c.azureMention(of, azureServicePrincipal, "")
		known = c.putAzureLink(azureLink{Of: of, Who: id, Owner: true})
	case entraApps + " owners":
		known = c.putAzureLink(azureLink{Of: of, Who: id, Owner: true})
	}
	if !known {
		r.src.Hint = hintAzureList
		return false
	}
	if v.kind() != "" {
		c.putEntraObject(v.kind(), v)
	}
	return true
}
