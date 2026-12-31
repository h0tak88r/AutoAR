package cloudgraph

import (
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// The names of what the exports of Google Cloud are about. "*" stands for one part.
const (
	gcpRoleName     = "projects/*/roles/*"
	gcpOrgRoleName  = "organizations/*/roles/*"
	gcpAccountName  = "projects/*/serviceAccounts/*"
	gcpPoolName     = "projects/*/locations/global/workloadIdentityPools/*"
	gcpProviderName = gcpPoolName + "/providers/*"
	gcpDenyName     = "policies/*/denypolicies/*"
	gcpInstanceName = "projects/*/zones/*/instances/*"
	gcpFunctionName = "projects/*/locations/*/functions/*"
	gcpServiceName  = "projects/*/locations/*/services/*"
	gcpClusterName  = "projects/*/locations/*/clusters/*"
)

const (
	gcpPolicyHint   = "an IAM policy does not name its resource: give it as the subject, as projects/ID, folders/NUMBER, organizations/NUMBER, the email address of a service account, or a full resource name that starts with //"
	gcpAssetHint    = "it has assets without their policies: export the assets with the content type iam-policy"
	gcpBoundaryHint = "it has " + leftBoundary
	gcpKeyRefusal   = "it is a credential of Google Cloud and no configuration export: supply the IAM policies and the list of service accounts instead"
)

const (
	leftBoundary = "principal access boundary policies, which are not evaluated"
	leftFolders  = "folders above a policy, because a policy search does not say their order"
	leftPieces   = "additions to a record that one export repeats too often"
)

// gcpDefaultAccount stands for the default service account of Compute Engine in the project of
// a workload when the export has only the ID of the project: the address has its number.
const gcpDefaultAccount = "default"

// gcpLostCondition stands for a condition that a binding has and the export does not show.
const gcpLostCondition = "a condition holds that is not in the export"

// gcpReader remembers what the records of one export need of those before them.
type gcpReader struct {
	src   *Source
	below string // the resource before this one in a list of ancestors
	again int64  // bytes that were read again
}

func (g *gcpReader) enter(r *record) {
	if g.src != r.src {
		*g = gcpReader{src: r.src}
	}
}

func gcpShapes() []shape {
	g := &gcpReader{}
	return []shape{
		{kind: "gcp credential", has: []string{"type"}, when: isGCPCredential, refuse: gcpKeyRefusal},
		{kind: "gcp iam policy", when: isGCPPolicy, read: readGCPPolicy},
		{kind: "gcp ancestor policy", has: []string{"id", "type", "policy"}, when: isGCPAncestor, read: g.ancestor},
		{kind: "gcp policy search", has: []string{"resource", "policy"}, when: isGCPSearch, read: g.search},
		{kind: "gcp policy analysis", has: []string{"mainAnalysis"}, read: g.analysis},
		{kind: "gcp policy analysis", has: []string{"ACLs", "policy"}, read: g.analysisRow},
		{kind: "gcp asset", has: []string{"name"}, when: isGCPAsset, read: readGCPAsset},
		{kind: "gcp asset", list: "assets", has: []string{"name"}, when: isGCPAsset, read: readGCPAsset},
		{kind: "gcp deny policy", when: isGCPDeny, read: g.deny},
		{kind: "gcp principal access boundary", when: isGCPBoundary, read: noteGCPBoundary},
		{kind: "gcp service account", has: []string{"email", "uniqueId"}, when: gcpNames(gcpAccountName), read: readGCPAccount},
		{kind: "gcp role", when: gcpNames("roles/*", gcpRoleName, gcpOrgRoleName), read: g.role},
		{kind: "gcp workload identity provider", when: gcpNames(gcpProviderName), read: readGCPProvider},
		{kind: "gcp workload identity pool", when: gcpNames(gcpPoolName), read: readGCPPool},
		{kind: "gcp compute instance", has: []string{"kind"}, when: isGCPInstance, read: readGCPInstance},
		{kind: "gcp function", when: gcpNames(gcpFunctionName), read: readGCPFunction},
		{kind: "gcp run service", has: []string{"template"}, when: gcpNames(gcpServiceName), read: readGCPService},
		{kind: "gcp run service", has: []string{"apiVersion", "kind", "metadata"}, when: isGCPKnative, read: readGCPKnative},
		{kind: "gcp cluster", has: []string{"name"}, when: isGCPCluster, read: readGCPCluster},
		{kind: "gcp project", has: []string{"projectId"}, when: isGCPProject, read: readGCPProject},
		{kind: "gcp folder or organization", when: gcpNames("folders/*", "organizations/*"), read: readGCPFolder},
	}
}

// Names.

// gcpNamed tells whether name has exactly the parts of pattern.
func gcpNamed(pattern, name string) bool {
	want := strings.Split(pattern, "/")
	have := strings.SplitN(name, "/", len(want)+1)
	return slices.EqualFunc(want, have, func(w, h string) bool { return w == h || w == "*" && h != "" })
}

func gcpNames(patterns ...string) func(r *record) bool {
	return func(r *record) bool {
		name := r.own.text("name")
		return slices.ContainsFunc(patterns, func(p string) bool { return gcpNamed(p, name) })
	}
}

// gcpScope gives the key of a project, a folder or an organization, or "".
func gcpScope(name string) string {
	name = strings.TrimPrefix(name, "//cloudresourcemanager.googleapis.com/")
	if len(name) <= maxLabel && (gcpNamed("projects/*", name) || gcpNamed("folders/*", name) || gcpNamed("organizations/*", name)) {
		return name
	}
	return ""
}

// gcpPolicyKey gives the key of the policy of a resource, or "".
func gcpPolicyKey(name string) string {
	if scope := gcpScope(name); scope != "" {
		return scope
	}
	path := strings.TrimPrefix(name, "//iam.googleapis.com/")
	switch {
	case gcpNamed(gcpAccountName, path), gcpNamed("serviceAccounts/*", path):
		return "serviceAccounts/" + gcpEmail(path)
	case gcpNamed(gcpPoolName, path):
		return path
	case strings.HasPrefix(name, "//"):
		return name
	}
	return ""
}

// gcpEmail gives the address of a service account, also when it comes as a resource name.
func gcpEmail(name string) string {
	return strings.ToLower(name[strings.LastIndex(name, "/")+1:])
}

// gcpPath cuts a link to a resource down to its name.
func gcpPath(link string) string {
	if _, path, ok := strings.Cut(link, "/projects/"); ok {
		return "projects/" + path
	}
	return ""
}

func gcpPart(name string, i int) string {
	if parts := strings.SplitN(name, "/", i+2); i < len(parts) {
		return parts[i]
	}
	return ""
}

func gcpIsNumber(s string) bool {
	return s != "" && len(s) <= maxLabel && strings.Trim(s, "0123456789") == ""
}

func isJSON(raw json.RawMessage, open byte) bool { return len(raw) > 0 && raw[0] == open }

// What tells the records apart.

func isGCPCredential(r *record) bool {
	switch r.own.text("type") {
	case "service_account", "authorized_user", "external_account", "external_account_authorized_user", "impersonated_service_account":
		return true
	}
	return false
}

// isGCPPolicy takes only a record that has nothing else: many other records have an etag.
func isGCPPolicy(r *record) bool {
	for key := range r.own {
		switch key {
		case "bindings", "etag", "version", "auditConfigs", "kind", "resourceId":
		default:
			return false
		}
	}
	return r.own.all([]string{"etag"}) || r.own.all([]string{"bindings"})
}

func isGCPAncestor(r *record) bool {
	t := r.own.text("type")
	return t == "project" || t == "folder" || t == "organization"
}

func isGCPSearch(r *record) bool { return strings.HasPrefix(r.own.text("resource"), "//") }

func isGCPAsset(r *record) bool {
	return strings.HasPrefix(r.own.text("name"), "//") && (r.own.text("asset_type") != "" || r.own.text("assetType") != "")
}

func isGCPDeny(r *record) bool {
	return r.own.text("kind") == "DenyPolicy" || gcpNamed(gcpDenyName, r.own.text("name"))
}

func isGCPBoundary(r *record) bool {
	return r.own.text("policyKind") == "PRINCIPAL_ACCESS_BOUNDARY" || strings.Contains(r.own.text("name"), "/principalAccessBoundaryPolicies/")
}

func isGCPInstance(r *record) bool { return r.own.text("kind") == "compute#instance" }

// gcpKnative is a Cloud Run service in the form of Knative.
type gcpKnative struct {
	Metadata struct {
		Name      word `json:"name"`
		Namespace word `json:"namespace"` // the number or the ID of the project
		Labels    struct {
			Location word `json:"cloud.googleapis.com/location"`
		} `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				ServiceAccountName word `json:"serviceAccountName"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
}

// isGCPKnative needs the location, because Knative in a cluster has the same kind of record.
func isGCPKnative(r *record) bool {
	if r.own.text("kind") != "Service" || !strings.HasPrefix(r.own.text("apiVersion"), "serving.knative.dev/") {
		return false
	}
	return readProps(readProps(r.own["metadata"])["labels"]).text("cloud.googleapis.com/location") != ""
}

func isGCPCluster(r *record) bool {
	return r.own.all([]string{"nodePools"}) || r.own.all([]string{"currentMasterVersion"}) || r.own.all([]string{"workloadIdentityConfig"})
}

func isGCPProject(r *record) bool {
	return r.own.text("projectNumber") != "" || gcpNamed("projects/*", r.own.text("name"))
}

// Policies.

// gcpExpression is the expression of a condition. A condition without a readable one is not
// the same as none.
type gcpExpression string

func (e *gcpExpression) UnmarshalJSON(raw []byte) error {
	*e = ""
	if string(raw) != "null" {
		*e = gcpExpression(cmp.Or(readProps(raw).text("expression"), gcpLostCondition))
	}
	return nil
}

// gcpBindingIn has the same keys in all exports.
type gcpBindingIn struct {
	Role      word          `json:"role"`
	Members   words         `json:"members"`
	Condition gcpExpression `json:"condition"`
}

func gcpBindings(c *Collector, in ...gcpBindingIn) []gcpBinding {
	var out []gcpBinding
	for _, one := range in {
		// A policy that was asked for in version 1 has the hash of the condition in the role.
		role, _, cut := strings.Cut(string(one.Role), "_withcond_")
		if role == "" {
			c.leave(leftName)
			continue
		}
		if cut && one.Condition == "" {
			one.Condition = gcpLostCondition
		}
		out = append(out, gcpBinding{Role: role, Members: one.Members, Condition: string(one.Condition)})
	}
	return out
}

func readGCPBindings(c *Collector, raw json.RawMessage) []gcpBinding {
	var in struct {
		Bindings []gcpBindingIn `json:"bindings"`
	}
	c.into(raw, &in)
	return gcpBindings(c, in.Bindings...)
}

func readGCPPolicy(c *Collector, r *record) bool {
	subject := strings.TrimPrefix(strings.TrimSpace(r.origin.Subject), "serviceAccount:")
	key := gcpPolicyKey(subject)
	if key == "" && strings.HasSuffix(strings.ToLower(subject), ".gserviceaccount.com") {
		key = "serviceAccounts/" + gcpEmail(subject)
	}
	if key == "" {
		r.src.Hint = gcpPolicyHint
		return false
	}
	return c.put(kindGCPPolicy, key, gcpPolicy{Bindings: readGCPBindings(c, r.raw)})
}

// earlier reads again what is kept under a key, to complete it. It is not ok when the export
// asks for several times all that may be kept: that can only be meant to cost time.
func (g *gcpReader) earlier(c *Collector, r *record, kind, key string, v any) (known, ok bool) {
	g.enter(r)
	if g.again += int64(len(c.entries[entry{kind, key}])); g.again > 4*c.lim.KeptBytes {
		c.leave(leftPieces)
		return false, false
	}
	return c.get(kind, key, v), true
}

// addBindings keeps bindings from an export that may not have all of the policy.
func (g *gcpReader) addBindings(c *Collector, r *record, key string, more []gcpBinding) bool {
	var p gcpPolicy
	known, ok := g.earlier(c, r, kindGCPPolicy, key, &p)
	if !ok || known && !p.Partial {
		return ok
	}
	name := func(b gcpBinding) string {
		return strings.Join(append([]string{b.Role, b.Condition}, b.Members...), "\x00")
	}
	have := map[string]bool{}
	for _, b := range p.Bindings {
		have[name(b)] = true
	}
	before := len(p.Bindings)
	for _, b := range more {
		if n := name(b); !have[n] {
			have[n] = true
			p.Bindings = append(p.Bindings, b)
		}
	}
	if known && len(p.Bindings) == before {
		return true
	}
	p.Partial = true
	return c.put(kindGCPPolicy, key, p)
}

// maxGCPMembers is how many members of a group an analysis lists at most.
const maxGCPMembers = 1000

// addMembers keeps members of a group. When one analysis had all, others do not add doubt.
func (g *gcpReader) addMembers(c *Collector, r *record, key string, more gcpGroup) bool {
	var old gcpGroup
	known, ok := g.earlier(c, r, kindGCPGroup, key, &old)
	if !ok {
		return false
	}
	unique := func(list []string) []string { return slices.Compact(slices.Sorted(slices.Values(list))) }
	more.Members = unique(more.Members) // each binding of the group lists them again
	partial := (more.Partial || len(more.Members) >= maxGCPMembers) && (!known || old.Partial)
	members := unique(slices.Concat(old.Members, more.Members))
	if known && len(members) == len(old.Members) && partial == old.Partial {
		return true
	}
	return c.put(kindGCPGroup, key, gcpGroup{Members: members, Partial: partial})
}

// ancestor reads one level of a project and what is above it. The levels follow each other,
// and a deny policy has an element of its own with the same level.
func (g *gcpReader) ancestor(c *Collector, r *record) bool {
	g.enter(r)
	key := gcpScope(r.own.text("type") + "s/" + r.own.text("id"))
	if !putGCPResource(c, key, gcpResource{}) {
		return false
	}
	if g.below != "" && g.below != key && !strings.HasPrefix(g.below, "organizations/") && !strings.HasPrefix(key, "projects/") {
		putGCPResource(c, g.below, gcpResource{Parent: key})
	}
	g.below = key
	policy := &record{own: readProps(r.own["policy"]), raw: r.own["policy"], src: r.src}
	switch {
	case policy.own == nil:
		return true
	case isGCPDeny(policy):
		return g.deny(c, policy)
	}
	return c.put(kindGCPPolicy, key, gcpPolicy{Bindings: readGCPBindings(c, policy.raw)})
}

// search reads a result of a policy search. It has only the bindings that the query asked for,
// and does not say whether there was a query.
func (g *gcpReader) search(c *Collector, r *record) bool {
	var in struct {
		Project      word  `json:"project"`
		Folders      words `json:"folders"`
		Organization word  `json:"organization"`
	}
	c.into(r.raw, &in)
	above := []string{string(in.Project)}
	if len(in.Folders) > 1 {
		c.leave(leftFolders)
	} else {
		above = append(append(above, in.Folders...), string(in.Organization))
	}
	resource := r.own.text("resource")
	putGCPAncestors(c, resource, above)
	if !isJSON(r.own["policy"], '{') {
		return false
	}
	return g.addBindings(c, r, gcpPolicyKey(resource), readGCPBindings(c, r.own["policy"]))
}

func (g *gcpReader) analysis(c *Collector, r *record) bool {
	type analysis struct {
		Query struct {
			Identity props `json:"identitySelector"`
		} `json:"analysisQuery"`
		Results []struct {
			Resource   word         `json:"attachedResourceFullName"`
			Binding    gcpBindingIn `json:"iamBinding"`
			Identities struct {
				GroupEdges []struct {
					Source word `json:"sourceNode"`
					Target word `json:"targetNode"`
				} `json:"groupEdges"`
			} `json:"identityList"`
		} `json:"analysisResults"`
	}
	var in struct {
		Main     analysis   `json:"mainAnalysis"`
		Accounts []analysis `json:"serviceAccountImpersonationAnalysis"`
		Complete word       `json:"fullyExplored"`
	}
	c.into(r.raw, &in)
	partial := in.Complete != "true"
	r.src.Partial = r.src.Partial || partial
	policies, groups := map[string][]gcpBindingIn{}, map[string]gcpGroup{}
	for _, a := range append(in.Accounts, in.Main) {
		for _, result := range a.Results {
			key := gcpPolicyKey(string(result.Resource))
			policies[key] = append(policies[key], result.Binding)
			for _, e := range result.Identities.GroupEdges {
				if group, ok := strings.CutPrefix(string(e.Source), "group:"); ok && e.Target != "" {
					group = strings.ToLower(group)
					// When it was asked about one identity, it has only the groups of that one.
					groups[group] = gcpGroup{Members: append(groups[group].Members, string(e.Target)), Partial: partial || a.Query.Identity.text("identity") != ""}
				}
			}
		}
	}
	some := false
	for key, bindings := range inOrder(policies) {
		some = g.addBindings(c, r, key, gcpBindings(c, bindings...)) || some
	}
	for key, group := range inOrder(groups) {
		some = g.addMembers(c, r, key, group) || some
	}
	return some
}

// analysisRow reads an element of the shorter form of an analysis, which has no groups.
func (g *gcpReader) analysisRow(c *Collector, r *record) bool {
	var in struct {
		Policy struct {
			Resource word         `json:"attachedResource"`
			Binding  gcpBindingIn `json:"binding"`
		} `json:"policy"`
	}
	c.into(r.raw, &in)
	bindings := gcpBindings(c, in.Policy.Binding)
	return bindings != nil && g.addBindings(c, r, gcpPolicyKey(string(in.Policy.Resource)), bindings)
}

// readGCPAsset reads an asset of an export or a list. The two write the keys differently.
func readGCPAsset(c *Collector, r *record) bool {
	var in struct {
		Ancestors words `json:"ancestors"`
	}
	c.into(r.raw, &in)
	name := r.own.text("name")
	placed := putGCPAncestors(c, name, in.Ancestors)
	for _, key := range []string{"iam_policy", "iamPolicy"} {
		if isJSON(r.own[key], '{') {
			return c.put(kindGCPPolicy, gcpPolicyKey(name), gcpPolicy{Bindings: readGCPBindings(c, r.own[key])})
		}
	}
	r.src.Hint = gcpAssetHint
	return placed
}

func (g *gcpReader) deny(c *Collector, r *record) bool {
	var in struct {
		Name    word `json:"name"`
		Deleted word `json:"deleteTime"`
		Rules   []struct {
			Deny struct {
				Principals        words         `json:"deniedPrincipals"`
				ExceptPrincipals  words         `json:"exceptionPrincipals"`
				Permissions       words         `json:"deniedPermissions"`
				ExceptPermissions words         `json:"exceptionPermissions"`
				Condition         gcpExpression `json:"denialCondition"`
			} `json:"denyRule"`
		} `json:"rules"`
	}
	c.into(r.raw, &in)
	name := string(in.Name)
	place, err := url.PathUnescape(gcpPart(name, 1))
	if err != nil || !gcpNamed(gcpDenyName, name) || gcpScope("//"+place) == "" {
		c.leave(leftName)
		return false
	}
	p := gcpDeny{Resource: gcpScope("//" + place), Unread: !isJSON(r.own["rules"], '[')}
	switch {
	case in.Deleted != "": // it denies nothing any more, also when an earlier export had it
		p.Unread = false
	case p.Unread:
		var old gcpDeny
		if known, ok := g.earlier(c, r, kindGCPDeny, name, &old); !ok || known && !old.Unread {
			return ok
		}
	default:
		for _, rule := range in.Rules {
			p.Rules = append(p.Rules, gcpDenyRule{
				Principals: rule.Deny.Principals, ExceptPrincipals: rule.Deny.ExceptPrincipals,
				Permissions: rule.Deny.Permissions, ExceptPermissions: rule.Deny.ExceptPermissions,
				Condition: string(rule.Deny.Condition),
			})
		}
	}
	return c.put(kindGCPDeny, name, p)
}

func noteGCPBoundary(c *Collector, r *record) bool {
	c.leave(leftBoundary)
	r.src.Hint = gcpBoundaryHint
	return false
}

// role reads a role. A list of roles does not have the permissions, which must not hide those
// that another export has.
func (g *gcpReader) role(c *Collector, r *record) bool {
	var in struct {
		Name        word  `json:"name"`
		Stage       word  `json:"stage"`
		Deleted     word  `json:"deleted"`
		Permissions words `json:"includedPermissions"`
	}
	c.into(r.raw, &in)
	role := gcpRole{
		Permissions: in.Permissions, Listed: isJSON(r.own["includedPermissions"], '['),
		Disabled: in.Deleted == "true" || in.Stage == "DISABLED",
	}
	if !role.Listed {
		var old gcpRole
		if _, ok := g.earlier(c, r, kindGCPRole, string(in.Name), &old); !ok {
			return false
		}
		role.Permissions, role.Listed = old.Permissions, old.Listed
	}
	return c.put(kindGCPRole, string(in.Name), role)
}

// Hierarchy.

func putGCPResource(c *Collector, key string, more gcpResource) bool {
	var old gcpResource
	known := c.get(kindGCPResource, key, &old)
	now := gcpResource{Name: cmp.Or(more.Name, old.Name), Number: cmp.Or(more.Number, old.Number), Parent: cmp.Or(more.Parent, old.Parent)}
	return known && now == old || c.put(kindGCPResource, key, now)
}

// putGCPAncestors keeps what is above a resource, the nearest first. The first is its project
// by number, and the name of the resource can have the ID of the same project.
func putGCPAncestors(c *Collector, resource string, above []string) bool {
	some, below := false, ""
	for _, name := range above[:min(len(above), maxGCPLevels)] {
		if name == "" {
			continue
		}
		key := gcpScope(name)
		if key == "" {
			break
		}
		number, isProject := strings.CutPrefix(key, "projects/")
		if below != "" {
			putGCPResource(c, below, gcpResource{Parent: key})
		}
		more := gcpResource{}
		if id := gcpPart(gcpPath(resource), 1); isProject && gcpIsNumber(number) && strings.Trim(id, "_-") != "" && !gcpIsNumber(id) {
			key, more.Number = "projects/"+id, number
		}
		some = putGCPResource(c, key, more) || some
		below = key
	}
	return some
}

// gcpParent is a parent as "folders/N", or as an object with the type and the number.
type gcpParent string

func (p *gcpParent) UnmarshalJSON(raw []byte) error {
	var name word
	_ = name.UnmarshalJSON(raw)
	if parent := readProps(raw); parent != nil {
		name = word(parent.text("type") + "s/" + parent.text("id"))
	}
	*p = gcpParent(gcpScope(string(name)))
	return nil
}

// gcpPlace has the keys of projects, folders and organizations in all versions of the API.
type gcpPlace struct {
	Name          word      `json:"name"` // shown in version 1 of a project, else the resource
	DisplayName   word      `json:"displayName"`
	ProjectID     word      `json:"projectId"`
	ProjectNumber word      `json:"projectNumber"`
	Parent        gcpParent `json:"parent"`
}

func readGCPProject(c *Collector, r *record) bool {
	var in gcpPlace
	c.into(r.raw, &in)
	name, number := string(in.Name), string(in.ProjectNumber)
	if last, ok := strings.CutPrefix(name, "projects/"); ok {
		name, number = "", cmp.Or(number, last)
	}
	if !gcpIsNumber(number) {
		number = ""
	}
	name = clean(cmp.Or(string(in.DisplayName), name), maxLabel)
	return putGCPResource(c, gcpScope("projects/"+string(in.ProjectID)), gcpResource{Name: name, Number: number, Parent: string(in.Parent)})
}

func readGCPFolder(c *Collector, r *record) bool {
	var in gcpPlace
	c.into(r.raw, &in)
	return putGCPResource(c, gcpScope(string(in.Name)), gcpResource{Name: clean(string(in.DisplayName), maxLabel), Parent: string(in.Parent)})
}

// Identities.

func readGCPAccount(c *Collector, r *record) bool {
	var in struct {
		Name      word `json:"name"`
		Email     word `json:"email"`
		ProjectID word `json:"projectId"`
		UniqueID  word `json:"uniqueId"`
		Disabled  word `json:"disabled"`
	}
	c.into(r.raw, &in)
	return c.put(kindGCPAccount, gcpEmail(string(in.Email)), gcpAccount{
		Project: cmp.Or(string(in.ProjectID), gcpPart(string(in.Name), 1)), UniqueID: string(in.UniqueID), Disabled: in.Disabled == "true",
	})
}

func readGCPPool(c *Collector, r *record) bool {
	return c.put(kindGCPPool, r.own.text("name"), gcpPool{Disabled: gcpIsOff(r)})
}

func gcpIsOff(r *record) bool {
	return r.own.text("disabled") == "true" || r.own.text("state") == "DELETED"
}

func readGCPProvider(c *Collector, r *record) bool {
	var in struct {
		Mapping   map[string]word `json:"attributeMapping"`
		Condition word            `json:"attributeCondition"`
		OIDC      struct {
			Issuer    word  `json:"issuerUri"`
			Audiences words `json:"allowedAudiences"`
		} `json:"oidc"`
		AWS struct {
			Account word `json:"accountId"`
		} `json:"aws"`
	}
	c.into(r.raw, &in)
	p := gcpProvider{
		Issuer: strings.TrimPrefix(string(in.OIDC.Issuer), "https://"), Audiences: in.OIDC.Audiences,
		Mapping: map[string]string{}, Condition: string(in.Condition), Disabled: gcpIsOff(r),
	}
	if in.AWS.Account != "" {
		p.Issuer = "aws:" + string(in.AWS.Account)
	}
	for key, value := range in.Mapping {
		p.Mapping[key] = string(value)
	}
	if raw := r.own["attributeCondition"]; isJSON(raw, '{') || isJSON(raw, '[') {
		p.Condition = gcpLostCondition
	}
	return c.put(kindGCPProvider, r.own.text("name"), p)
}

// Workloads.

// putGCPWorkload keeps something that runs. Its key is a resource name, which has the project.
func putGCPWorkload(c *Collector, pattern, key string, w gcpWorkload) bool {
	if !gcpNamed(pattern, key) {
		c.leave(leftName)
		return false
	}
	if w.Account == "" && pattern != gcpInstanceName { // only an instance can have none
		w.Account, w.Assumed = gcpDefaultAccount, true
	}
	w.Account, w.State = gcpEmail(w.Account), strings.ToLower(w.State)
	if project := gcpPart(key, 1); w.Account == gcpDefaultAccount && gcpIsNumber(project) {
		w.Account = project + gcpComputeDefault
	}
	return c.put(kindGCPWorkload, key, w)
}

func readGCPInstance(c *Collector, r *record) bool {
	var in struct {
		Name     word `json:"name"`
		Status   word `json:"status"`
		Zone     word `json:"zone"`
		SelfLink word `json:"selfLink"`
		Accounts []struct {
			Email  word  `json:"email"`
			Scopes words `json:"scopes"`
		} `json:"serviceAccounts"`
	}
	c.into(r.raw, &in)
	w := gcpWorkload{Kind: "compute instance", Name: string(in.Name), State: string(in.Status)}
	if len(in.Accounts) > 0 { // there is one at most
		w.Account, w.Scopes = string(in.Accounts[0].Email), in.Accounts[0].Scopes
	}
	key := cmp.Or(gcpPath(string(in.SelfLink)), gcpPath(string(in.Zone))+"/instances/"+w.Name)
	return putGCPWorkload(c, gcpInstanceName, key, w)
}

// readGCPFunction reads a function of either generation: one list has both.
func readGCPFunction(c *Collector, r *record) bool {
	var in struct {
		Name        word `json:"name"`
		Environment word `json:"environment"`
		State       word `json:"state"`
		Status      word `json:"status"`
		Account     word `json:"serviceAccountEmail"`
		Service     struct {
			Account word `json:"serviceAccountEmail"`
		} `json:"serviceConfig"`
	}
	c.into(r.raw, &in)
	key := string(in.Name)
	fallback := gcpDefaultAccount
	if in.Environment == "GEN_1" || in.Environment == "" && !r.own.all([]string{"serviceConfig"}) {
		fallback = gcpPart(key, 1) + gcpAppDefault
	}
	return putGCPWorkload(c, gcpFunctionName, key, gcpWorkload{
		Kind: "function", Name: gcpPart(key, 5), State: string(cmp.Or(in.State, in.Status)),
		Account: cmp.Or(string(in.Service.Account), string(in.Account), fallback),
	})
}

// readGCPService reads a Cloud Run service in the form of its own API.
func readGCPService(c *Collector, r *record) bool {
	var in struct {
		Template struct {
			Account word `json:"serviceAccount"`
		} `json:"template"`
	}
	c.into(r.raw, &in)
	key := r.own.text("name")
	return putGCPWorkload(c, gcpServiceName, key, gcpWorkload{
		Kind: "run service", Name: gcpPart(key, 5), Account: string(in.Template.Account),
	})
}

func readGCPKnative(c *Collector, r *record) bool {
	var in gcpKnative
	c.into(r.raw, &in)
	name := string(in.Metadata.Name)
	key := "projects/" + string(in.Metadata.Namespace) + "/locations/" + string(in.Metadata.Labels.Location) + "/services/" + name
	return putGCPWorkload(c, gcpServiceName, key, gcpWorkload{
		Kind: "run service", Name: name, Account: string(in.Spec.Template.Spec.ServiceAccountName),
	})
}

// readGCPCluster reads a cluster and its node pools, whose nodes run with a service account.
func readGCPCluster(c *Collector, r *record) bool {
	var in struct {
		SelfLink word `json:"selfLink"`
		Identity struct {
			Pool word `json:"workloadPool"`
		} `json:"workloadIdentityConfig"`
		Autopilot struct {
			Enabled word `json:"enabled"`
		} `json:"autopilot"`
		ABAC struct {
			Enabled word `json:"enabled"`
		} `json:"legacyAbac"`
		NodePools []struct {
			Name   word `json:"name"`
			Status word `json:"status"`
			Config struct {
				Account  word  `json:"serviceAccount"`
				Scopes   words `json:"oauthScopes"`
				Metadata struct {
					Mode word `json:"mode"`
				} `json:"workloadMetadataConfig"`
			} `json:"config"`
		} `json:"nodePools"`
	}
	c.into(r.raw, &in)
	key := strings.Replace(gcpPath(string(in.SelfLink)), "/zones/", "/locations/", 1) // of a cluster in one zone
	if !gcpNamed(gcpClusterName, key) || len(key) > maxKey {
		c.leave(leftName)
		return false
	}
	cluster := gcpCluster{
		Name: gcpPart(key, 5), Project: gcpPart(key, 1),
		Pool: string(in.Identity.Pool), ABAC: in.ABAC.Enabled == "true",
	}
	if cluster.Pool == "" && in.Autopilot.Enabled == "true" { // there it is always on
		cluster.Pool = cluster.Project + gcpPodPool
	}
	for _, pool := range in.NodePools {
		putGCPWorkload(c, gcpClusterName+"/nodePools/*", key+"/nodePools/"+string(pool.Name), gcpWorkload{
			Kind: "node pool", Name: cluster.Name + "/" + string(pool.Name), State: string(pool.Status), Cluster: key,
			Account: string(pool.Config.Account), Scopes: pool.Config.Scopes, Metadata: strings.ToLower(string(pool.Config.Metadata.Mode)),
		})
	}
	return c.put(kindGCPCluster, key, cluster)
}
