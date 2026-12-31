package cloudgraph

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// awsReader reads the exports of AWS for one collector.
type awsReader struct {
	again int64 // bytes of kept records that were read again to complete them
}

// awsShapes knows the output of the AWS command line and of the API. The elements of most
// lists say what they are, so they are also known without the list around them.
func awsShapes() []shape {
	a := &awsReader{}
	lists := []shape{
		{kind: "aws iam user", list: "UserDetailList", has: []string{"UserName", "Arn"}, read: a.identity},
		{kind: "aws iam group", list: "GroupDetailList", has: []string{"GroupName", "Arn"}, read: a.identity},
		{kind: "aws iam role", list: "RoleDetailList", has: []string{"RoleName", "Arn"}, read: a.identity},
		{kind: "aws iam policy", list: "Policies", has: []string{"PolicyVersionList", "Arn"}, read: a.policy},
		{kind: "aws organization policy", list: "Policies", has: []string{"Id", "Type", "AwsManaged"}, when: isLast, read: a.attachedGuard},
		{kind: "aws iam policy", list: "Policies", has: []string{"PolicyName", "DefaultVersionId"}, refuse: refuseNoDocument},
		{kind: "aws instance profile", list: "InstanceProfiles", has: []string{"InstanceProfileName", "Arn"}, read: a.profile},
		{kind: "aws oidc provider", list: "OpenIDConnectProviderList", has: []string{"Arn"}, when: isIssuer, read: a.listedIssuer},
		{kind: "aws organization policy target", list: "Targets", has: []string{"TargetId"}, read: a.guardTarget},
		{kind: "aws account", list: "Accounts", has: []string{"Id", "Arn"}, when: isUnit, read: a.unit},
		{kind: "aws organization root", list: "Roots", has: []string{"Id", "Arn"}, when: isUnit, read: a.unit},
		{kind: "aws organizational unit", list: "OrganizationalUnits", has: []string{"Id", "Arn"}, when: isUnit, read: a.unit},
		{kind: "aws policy simulation", list: "EvaluationResults", has: []string{"EvalActionName"}, read: a.simulation},
		{kind: "aws ec2 instance", list: "Reservations", has: []string{"Instances"}, read: a.reservation},
		{kind: "aws glue job", list: "Jobs", has: []string{"Name", "Role"}, read: a.glueJob},
		{kind: "aws glue devEndpoint", list: "DevEndpoints", has: []string{"EndpointName", "RoleArn"}, read: a.glueEndpoint},
		{kind: "aws batch job-definition", list: "jobDefinitions", has: []string{"jobDefinitionArn", "jobDefinitionName"}, read: a.batchJob},
		{kind: "aws eks pod identity", list: "associations", has: []string{"associationArn", "serviceAccount"}, read: a.podRole},
	}
	out := []shape{
		{kind: "aws organization parent", list: "Parents", has: []string{"Id", "Type"}, read: a.parent},
		{kind: "aws caller identity", has: []string{"UserId", "Account", "Arn"}, read: a.callerIdentity},
		{kind: "aws policy document", has: []string{"Statement"}, read: a.bareDocument},
		{kind: "aws iam inline policy", has: []string{"PolicyName", "PolicyDocument"}, read: a.inlinePolicy},
		{kind: "aws iam attached policies", has: []string{"AttachedPolicies"}, read: a.attachedPolicies},
		{kind: "aws iam policy entities", has: []string{"PolicyUsers", "PolicyRoles", "PolicyGroups"}, read: a.policyEntities},
		{kind: "aws oidc provider", has: []string{"Url", "ThumbprintList"}, read: a.issuer},
		{kind: "aws oidc provider", has: []string{"Url", "ClientIDList"}, read: a.issuer},
		{kind: "aws datapipeline pipeline", has: []string{"objects"}, when: isPipeline, read: a.pipeline},
		{kind: "aws datapipeline pipeline", has: []string{"pipelineObjects"}, read: a.pipeline},
		{kind: "aws eks access entries", has: []string{"accessEntries"}, read: a.accessEntries},
		{kind: "aws eks access policies", has: []string{"associatedAccessPolicies"}, read: a.accessPolicies},
		{kind: "aws notebook instances", has: []string{"NotebookInstances"}, refuse: "the list of notebook instances does not name their roles: export the description of each instance instead"},
		{kind: "aws pipelines", has: []string{"pipelineDescriptionList"}, refuse: "the list of pipelines does not name their roles: export the definition of each pipeline instead"},
		{kind: "aws instance profile associations", has: []string{"IamInstanceProfileAssociations"},
			refuse: "the list of profile associations does not name the region of the instances: export the description of the instances instead, which has their profiles"},
		within("Policy", shape{kind: "aws iam policy", has: []string{"DefaultVersionId"}, refuse: refuseNoDocument}),
		within("Policy", shape{kind: "aws organization policy", has: []string{"PolicySummary", "Content"}, read: a.guard}),
		within("PolicyVersion", shape{kind: "aws iam policy", has: []string{"VersionId", "Document"}, read: a.policyVersion}),
		within("Role", shape{kind: "aws iam role", has: []string{"RoleName", "Arn"}, read: a.identity}),
		within("User", shape{kind: "aws iam user", has: []string{"UserName", "Arn"}, read: a.identity}),
		within("InstanceProfile", shape{kind: "aws instance profile", has: []string{"InstanceProfileName", "Arn"}, read: a.profile}),
		within("Organization", shape{kind: "aws organization", has: []string{"MasterAccountId"}, read: a.organization}),
		within("cluster", shape{kind: "aws eks cluster", has: []string{"name", "arn"}, read: a.cluster}),
		within("association", shape{kind: "aws eks pod identity", has: []string{"associationArn", "serviceAccount"}, read: a.podRole}),
		within("accessEntry", shape{kind: "aws eks access entry", has: []string{"clusterName", "principalArn"}, read: a.accessEntry}),
	}
	for _, w := range awsWorkloads {
		s := shape{kind: "aws " + strings.Replace(w.what, ":", " ", 1), list: w.list, has: append([]string{w.arn, w.name}, w.has...), read: w.read}
		if w.within != "" {
			out = append(out, within(w.within, s))
		}
		lists = append(lists, s)
	}
	for _, s := range lists {
		out = append(out, s)
		if s.list != "" {
			s.list = ""
			out = append(out, s)
		}
	}
	return out
}

// within is the shape of a document that has one object under this key.
func within(key string, s shape) shape {
	inner, read := s.has, s.read
	s.list, s.has = "", []string{key}
	s.when = func(r *record) bool { return readProps(r.own[key]).all(inner) }
	if read != nil {
		s.read = func(c *Collector, r *record) bool {
			one := *r
			one.raw, one.own = r.own[key], readProps(r.own[key])
			return read(c, &one)
		}
	}
	return s
}

const refuseNoDocument = "the description of an IAM policy does not say what the policy allows: export the authorization details of the account instead"

// Hints say what a caller has to name because the export does not.
const (
	hintIdentity  = "it does not name the user, group or role that it is about: name its ARN as the subject"
	hintDocument  = "a policy document does not say where it belongs: name the ARN of the user, group or role, or the ID of the account, organizational unit or root, as the subject"
	hintPolicy    = "it does not name the managed policy that it is about: name its ARN as the subject"
	hintEntities  = "it names identities without their path: read the authorization details of the account first"
	hintTarget    = "if these are the policies of one target, name the ID of that account, organizational unit or root as the subject"
	hintGuard     = "it does not name the organization policy that is attached to these targets: name its ID as the subject"
	hintGuardType = "of the organization policies only service control policies and resource control policies limit permissions"
	hintChild     = "it does not name whose parent this is: name the ID of the account or organizational unit as the subject"
	hintIssuer    = "it does not name the provider: name the ARN of the OIDC provider as the subject"
	hintCluster   = "it does not name the cluster: name the EKS cluster as the subject"
	hintPipeline  = "it does not name the pipeline: name the ARN of the pipeline as the subject"
	hintGlue      = "it does not name the account and region: name the ARN of any Glue resource there as the subject"
)

// leftAgain keeps an export that has the same object over and over from taking forever.
const leftAgain = "records that repeat the same objects too often"

const maxAgain = 8 // times what may be kept

// changeAWS completes a record that an earlier export may have begun.
func changeAWS[T any](a *awsReader, c *Collector, kind, key string, set func(v *T)) bool {
	if !a.spend(c, len(c.entries[entry{kind, key}])) {
		return false
	}
	var v T
	c.get(kind, key, &v)
	set(&v)
	return c.put(kind, key, v)
}

func (a *awsReader) spend(c *Collector, n int) bool {
	if a.again += int64(n); a.again > maxAgain*c.lim.KeptBytes {
		c.leave(leftAgain)
		return false
	}
	return true
}

// awsParts gives the six fields of an ARN: arn, partition, service, region, account, resource.
// They are empty when it is none.
func awsParts(arn string) (p [6]string, ok bool) {
	fields := strings.SplitN(arn, ":", 6)
	if len(fields) != 6 || fields[0] != "arn" || fields[1] == "" || fields[2] == "" || fields[5] == "" {
		return p, false
	}
	return [6]string(fields), true
}

// awsType gives the service and type of an ARN, such as lambda:function, or "".
func awsType(arn string) string {
	p, _ := awsParts(arn)
	end := strings.IndexAny(p[5], "/:")
	if end <= 0 {
		return ""
	}
	return p[2] + ":" + p[5][:end]
}

// identityKind gives user, group or role for the ARN of one, or "".
func identityKind(arn string) string {
	switch kind := awsType(arn); kind {
	case "iam:user", "iam:group", "iam:role":
		return strings.TrimPrefix(kind, "iam:")
	}
	return ""
}

// lastPart gives the name in an ARN with a path. A plain name stays.
func lastPart(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

func isAccount(id string) bool {
	return len(id) == 12 && strings.Trim(id, "0123456789") == ""
}

// unitKind tells accounts, organizational units and roots by their ID.
func unitKind(id string) string {
	switch {
	case isAccount(id):
		return "account"
	case strings.HasPrefix(id, "ou-"):
		return "ou"
	case strings.HasPrefix(id, "r-"):
		return "root"
	}
	return ""
}

// union gives all values once, in order.
func union(a []string, b ...string) []string {
	all := slices.Concat(a, b)
	slices.Sort(all)
	return slices.Compact(slices.DeleteFunc(all, func(s string) bool { return s == "" }))
}

// awsIdentity gives the ARN of the identity that an export is about, when a caller named it.
func (r *record) awsIdentity() string {
	if identityKind(r.origin.Subject) == "" {
		r.src.Hint = hintIdentity
		return ""
	}
	return r.origin.Subject
}

// awsAttached is an element of the lists of attached managed policies.
type awsAttached struct{ PolicyArn word }

func attachedARNs(list []awsAttached) []string {
	arns := make([]string, 0, len(list))
	for _, one := range list {
		arns = append(arns, string(one.PolicyArn))
	}
	return arns
}

// identity reads a user, a group or a role with what the export has of it. A list that is
// not there is unknown and keeps what another export said.
func (a *awsReader) identity(c *Collector, r *record) bool {
	type inline []struct {
		PolicyName     word
		PolicyDocument json.RawMessage
	}
	var v struct {
		Arn, UserId, GroupId, RoleId                    word
		UserPolicyList, GroupPolicyList, RolePolicyList inline
		GroupList                                       *words
		AttachedManagedPolicies                         []awsAttached
		PermissionsBoundary                             struct{ PermissionsBoundaryArn word }
		AssumeRolePolicyDocument                        json.RawMessage
		InstanceProfileList                             []struct{ Arn word }
	}
	c.into(r.raw, &v)
	arn := string(v.Arn)
	if identityKind(arn) == "" || len(arn) > maxKey {
		c.leave(leftName)
		return false
	}
	for _, profile := range v.InstanceProfileList {
		a.putProfile(c, string(profile.Arn), arn)
	}
	return changeAWS(a, c, kindAWSIdentity, arn, func(id *awsIdentity) {
		id.ID = cmp.Or(string(v.UserId), string(v.GroupId), string(v.RoleId), id.ID)
		id.Boundary = cmp.Or(string(v.PermissionsBoundary.PermissionsBoundaryArn), id.Boundary)
		id.Trust = cmp.Or(policyDocument("", v.AssumeRolePolicyDocument), id.Trust)
		if v.GroupList != nil {
			id.Groups = union(*v.GroupList)
		}
		if v.AttachedManagedPolicies != nil {
			id.Attached = union(attachedARNs(v.AttachedManagedPolicies))
		}
		for _, list := range []inline{v.UserPolicyList, v.GroupPolicyList, v.RolePolicyList} {
			if list != nil {
				id.Inline = nil
			}
			for _, one := range list {
				id.Inline = append(id.Inline, inlineDocument(string(one.PolicyName), one.PolicyDocument))
			}
		}
	})
}

// inlineDocument is a policy that exists, so one without its text is not the same as none.
func inlineDocument(name string, raw json.RawMessage) awsDocument {
	if doc := policyDocument(name, raw); doc != nil {
		return *doc
	}
	return awsDocument{Name: name, Unreadable: true}
}

func (a *awsReader) putInline(c *Collector, arn string, doc awsDocument) bool {
	return changeAWS(a, c, kindAWSIdentity, arn, func(id *awsIdentity) {
		id.Inline = append(slices.DeleteFunc(id.Inline, func(old awsDocument) bool { return old.Name == doc.Name }), doc)
	})
}

func (a *awsReader) inlinePolicy(c *Collector, r *record) bool {
	arn := r.awsIdentity()
	return arn != "" && a.putInline(c, arn, inlineDocument(r.own.text("PolicyName"), r.own["PolicyDocument"]))
}

// bareDocument reads a policy document without anything around it. What it is follows from
// the subject, and for a role also from Principal, which only the trust policy has.
func (a *awsReader) bareDocument(c *Collector, r *record) bool {
	name := cmp.Or(r.src.Name, "policy document")
	if n := r.src.Records; n > 0 {
		name += " #" + strconv.Itoa(n+1)
	}
	subject := r.origin.Subject
	doc := inlineDocument(name, r.raw)
	if kind := identityKind(subject); kind == "role" && slices.ContainsFunc(doc.Statements, func(s awsStatement) bool {
		return s.Principals != nil || s.NotPrincipals != nil
	}) {
		doc.Name = ""
		return changeAWS(a, c, kindAWSIdentity, subject, func(id *awsIdentity) { id.Trust = &doc })
	} else if kind != "" {
		return a.putInline(c, subject, doc)
	}
	unit := lastPart(subject)
	if unitKind(unit) == "" {
		r.src.Hint = hintDocument
		return false
	}
	id := unit + "/" + name // the document does not have the ID of the policy
	doc.Name = ""
	return c.put(kindAWSGuard, id, awsGuard{Name: name, Document: &doc}) && a.attachGuard(c, unit, id, false)
}

func (a *awsReader) attachedPolicies(c *Collector, r *record) bool {
	arn := r.awsIdentity()
	if arn == "" {
		return false
	}
	var v struct{ AttachedPolicies []awsAttached }
	c.into(r.raw, &v)
	return changeAWS(a, c, kindAWSIdentity, arn, func(id *awsIdentity) {
		id.Attached = union(id.Attached, attachedARNs(v.AttachedPolicies)...)
	})
}

// policyEntities reads who has a managed policy. The export has names without the path, so
// only identities that are known already can be found.
func (a *awsReader) policyEntities(c *Collector, r *record) bool {
	policy := r.origin.Subject
	if awsType(policy) != "iam:policy" {
		r.src.Hint = hintPolicy
		return false
	}
	var v struct {
		PolicyUsers  []struct{ UserName, UserId word }
		PolicyGroups []struct{ GroupName, GroupId word }
		PolicyRoles  []struct{ RoleName, RoleId word }
	}
	c.into(r.raw, &v)
	ids := map[string]word{} // by kind and name
	for _, one := range v.PolicyUsers {
		ids["user/"+string(one.UserName)] = one.UserId
	}
	for _, one := range v.PolicyGroups {
		ids["group/"+string(one.GroupName)] = one.GroupId
	}
	for _, one := range v.PolicyRoles {
		ids["role/"+string(one.RoleName)] = one.RoleId
	}
	if !a.spend(c, 64*len(c.entries)) {
		return false
	}
	var found []string
	for e := range c.entries {
		if e.kind != kindAWSIdentity {
			continue
		}
		if _, ok := ids[identityKind(e.key)+"/"+lastPart(e.key)]; ok {
			found = append(found, e.key)
		}
	}
	slices.Sort(found)
	of, _ := awsParts(policy)
	done := 0
	for _, arn := range found {
		p, _ := awsParts(arn)
		want := string(ids[identityKind(arn)+"/"+lastPart(arn)])
		changeAWS(a, c, kindAWSIdentity, arn, func(id *awsIdentity) {
			// A policy of AWS does not tell the account, then only the unique ID does.
			if p[4] == of[4] || want != "" && want == id.ID {
				id.Attached = union(id.Attached, policy)
				done++
			}
		})
	}
	if done < len(ids) {
		r.src.Hint = hintEntities
	}
	return done > 0 || len(ids) == 0
}

func (a *awsReader) policy(c *Collector, r *record) bool {
	var v struct {
		Arn, DefaultVersionId word
		PolicyVersionList     []struct {
			VersionId, IsDefaultVersion word
			Document                    json.RawMessage
		}
	}
	c.into(r.raw, &v)
	arn := string(v.Arn)
	if awsType(arn) != "iam:policy" {
		c.leave(leftName)
		return false
	}
	var current *awsDocument
	var older []awsDocument
	for _, version := range v.PolicyVersionList {
		doc := policyDocument(string(version.VersionId), version.Document)
		switch {
		case doc == nil:
		case v.DefaultVersionId != "" && version.VersionId == v.DefaultVersionId, v.DefaultVersionId == "" && version.IsDefaultVersion == "true":
			current = doc
		default:
			older = append(older, *doc)
		}
	}
	return changeAWS(a, c, kindAWSPolicy, arn, func(p *awsPolicy) {
		p.Current = cmp.Or(current, p.Current)
		if older != nil {
			p.Older = older
		}
	})
}

func (a *awsReader) policyVersion(c *Collector, r *record) bool {
	arn := r.origin.Subject
	if awsType(arn) != "iam:policy" {
		r.src.Hint = hintPolicy
		return false
	}
	doc := policyDocument(r.own.text("VersionId"), r.own["Document"])
	if doc == nil {
		return false
	}
	return changeAWS(a, c, kindAWSPolicy, arn, func(p *awsPolicy) {
		p.Older = slices.DeleteFunc(p.Older, func(old awsDocument) bool { return old.Name == doc.Name })
		if r.own.text("IsDefaultVersion") != "true" {
			p.Older = append(p.Older, *doc)
			return
		}
		if p.Current != nil && p.Current.Name != doc.Name {
			p.Older = append(p.Older, *p.Current)
		}
		p.Current = doc
	})
}

func (a *awsReader) profile(c *Collector, r *record) bool {
	var v struct {
		Arn   word
		Roles []struct{ Arn word }
	}
	c.into(r.raw, &v)
	role := ""
	if len(v.Roles) > 0 { // there is never more than one
		role = string(v.Roles[0].Arn)
	}
	return a.putProfile(c, string(v.Arn), role)
}

func (a *awsReader) putProfile(c *Collector, arn, role string) bool {
	if awsType(arn) != "iam:instance-profile" {
		c.leave(leftName)
		return false
	}
	return changeAWS(a, c, kindAWSProfile, arn, func(p *awsProfile) { p.Role = cmp.Or(role, p.Role) })
}

func (a *awsReader) callerIdentity(c *Collector, r *record) bool {
	arn := r.own.text("Arn")
	if _, ok := awsParts(arn); !ok {
		return false
	}
	return c.put(kindCaller, join(string(AWS), arn), struct{}{})
}

const oidcProvider = ":oidc-provider/"

func isIssuer(r *record) bool { return strings.Contains(r.own.text("Arn"), oidcProvider) }

func (a *awsReader) listedIssuer(c *Collector, r *record) bool {
	return a.putIssuer(c, r.own.text("Arn"), "", nil)
}

func (a *awsReader) issuer(c *Collector, r *record) bool {
	if !strings.Contains(r.origin.Subject, oidcProvider) {
		r.src.Hint = hintIssuer
		return false
	}
	var v struct {
		Url          word
		ClientIDList words
	}
	c.into(r.raw, &v)
	return a.putIssuer(c, r.origin.Subject, string(v.Url), v.ClientIDList)
}

// putIssuer keeps a provider. Its ARN ends with the URL.
func (a *awsReader) putIssuer(c *Collector, arn, address string, audiences []string) bool {
	_, fromARN, _ := strings.Cut(arn, oidcProvider)
	return changeAWS(a, c, kindAWSIssuer, arn, func(i *awsIssuer) {
		i.URL = strings.TrimPrefix(cmp.Or(address, fromARN), "https://")
		if audiences != nil {
			i.Audiences = union(audiences)
		}
	})
}

// guardTypes are the organization policies that limit permissions; the value tells whether
// it is one for resources. All others, also new ones, have nothing to do with permissions.
var guardTypes = map[string]bool{"SERVICE_CONTROL_POLICY": false, "RESOURCE_CONTROL_POLICY": true}

func (a *awsReader) putGuard(c *Collector, r *record, summary props, doc *awsDocument) bool {
	id := summary.text("Id")
	resource, ok := guardTypes[summary.text("Type")]
	if !ok {
		r.src.Hint = hintGuardType
		return false
	}
	return changeAWS(a, c, kindAWSGuard, id, func(g *awsGuard) {
		g.Name, g.Resource = cmp.Or(summary.text("Name"), g.Name, id), resource
		g.Document = cmp.Or(doc, g.Document)
	})
}

func (a *awsReader) guard(c *Collector, r *record) bool {
	return a.putGuard(c, r, readProps(r.own["PolicySummary"]), policyDocument("", r.own["Content"]))
}

// isLast waits for what the document says behind its list: whether there is more.
func isLast(r *record) bool { return r.last }

// attachedGuard reads an element of the list of all policies or of those of one target. The
// two look the same, only the subject makes it the second.
func (a *awsReader) attachedGuard(c *Collector, r *record) bool {
	if !a.putGuard(c, r, r.own, nil) {
		return false
	}
	unit := lastPart(r.origin.Subject)
	if unitKind(unit) == "" {
		r.src.Hint = hintTarget
		return true
	}
	// There is a list for each type, and only service control policies have to allow.
	listed := !guardTypes[r.own.text("Type")] && !r.doc.partial()
	return a.attachGuard(c, unit, r.own.text("Id"), listed)
}

func (a *awsReader) attachGuard(c *Collector, unit, id string, listed bool) bool {
	return changeAWS(a, c, kindAWSUnit, unit, func(u *awsUnit) {
		u.Kind, u.Guards, u.Listed = unitKind(unit), union(u.Guards, id), u.Listed || listed
	})
}

func (a *awsReader) guardTarget(c *Collector, r *record) bool {
	id, unit := lastPart(r.origin.Subject), r.own.text("TargetId")
	if !strings.HasPrefix(id, "p-") {
		r.src.Hint = hintGuard
		return false
	}
	return unitKind(unit) != "" && a.attachGuard(c, unit, id, false)
}

func isUnit(r *record) bool { return unitKind(r.own.text("Id")) != "" }

// unit reads an account, an organizational unit or a root. The list of those below one unit
// looks the same as the list of all, only the subject tells.
func (a *awsReader) unit(c *Collector, r *record) bool {
	id, parent := r.own.text("Id"), lastPart(r.origin.Subject)
	if kind := unitKind(parent); kind != "ou" && kind != "root" || parent == id {
		parent = ""
	}
	arn, _ := awsParts(r.own.text("Arn"))
	var org string
	if path := strings.Split(arn[5], "/"); len(path) > 1 && strings.HasPrefix(path[1], "o-") {
		org = path[1]
	}
	return changeAWS(a, c, kindAWSUnit, id, func(u *awsUnit) {
		u.Kind, u.Parent, u.Org = unitKind(id), cmp.Or(parent, u.Parent), cmp.Or(org, u.Org)
		// The ARN of a member has the account that owns the organization.
		u.Management = u.Management || arn[4] == id
	})
}

func (a *awsReader) parent(c *Collector, r *record) bool {
	child, parent := lastPart(r.origin.Subject), r.own.text("Id")
	if kind := unitKind(child); kind != "account" && kind != "ou" {
		r.src.Hint = hintChild
		return false
	}
	if kind := unitKind(parent); kind != "ou" && kind != "root" || parent == child {
		return false
	}
	return changeAWS(a, c, kindAWSUnit, child, func(u *awsUnit) { u.Kind, u.Parent = unitKind(child), parent }) &&
		changeAWS(a, c, kindAWSUnit, parent, func(u *awsUnit) { u.Kind = unitKind(parent) })
}

func (a *awsReader) organization(c *Collector, r *record) bool {
	id := r.own.text("MasterAccountId")
	return isAccount(id) && changeAWS(a, c, kindAWSUnit, id, func(u *awsUnit) {
		u.Kind, u.Management, u.Org = "account", true, cmp.Or(r.own.text("Id"), u.Org)
	})
}

// simulation reads the answers for one action. When there are answers for single resources,
// the one above them is only their summary and says nothing about any of them.
func (a *awsReader) simulation(c *Collector, r *record) bool {
	principal := r.awsIdentity()
	if principal == "" {
		return false
	}
	type result struct {
		EvalResourceName, EvalDecision, EvalResourceDecision word
		MissingContextValues                                 words
		PermissionsBoundaryDecisionDetail                    struct{ AllowedByPermissionsBoundary word }
	}
	var v struct {
		EvalActionName word
		result
		OrganizationsDecisionDetail struct{ AllowedByOrganizations word }
		ResourceSpecificResults     []result
	}
	c.into(r.raw, &v)
	if len(v.EvalActionName) > maxKey { // it is part of the key of each answer
		c.leave(leftName)
		return false
	}
	results := v.ResourceSpecificResults
	single := len(results) > 0
	if !single {
		results = []result{v.result}
	}
	done := false
	for _, one := range results {
		d := awsDecision{
			Principal: principal, Action: string(v.EvalActionName), Resource: cmp.Or(string(one.EvalResourceName), "*"),
			Decision: string(cmp.Or(one.EvalResourceDecision, one.EvalDecision)), Missing: one.MissingContextValues,
		}
		if strings.Contains(d.Resource, "${") { // the form of the ARN, not one that was asked for
			d.Resource = "*"
		}
		if d.Decision == "allowed" && v.OrganizationsDecisionDetail.AllowedByOrganizations == "false" {
			if single {
				continue // it does not say for which of the resources
			}
			d.Decision = "implicitDeny"
		}
		if d.Decision == "allowed" && one.PermissionsBoundaryDecisionDetail.AllowedByPermissionsBoundary == "false" {
			d.Decision = "implicitDeny"
		}
		switch d.Decision {
		case "allowed", "explicitDeny", "implicitDeny":
			done = c.put(kindAWSDecision, join(principal, d.Action, d.Resource), d) || done
		}
	}
	return done
}

// putResource keeps something that runs with roles.
func putResource(c *Collector, arn string, v awsResource, roles ...string) bool {
	if awsType(arn) == "" {
		c.leave(leftName)
		return false
	}
	v.Name = cmp.Or(v.Name, lastPart(arn))
	v.State, v.Roles = strings.ToLower(v.State), union(roles)
	return c.put(kindAWSResource, arn, v)
}

// awsWorkload is where an export has the name, the state and the roles of something that
// runs. Nothing else of it is read, because environments, scripts and parameters are next to it.
type awsWorkload struct {
	what             string // as in the ARN
	list, within     string // around it
	arn, name, state string
	roles            []string
	has              []string // more keys, where others have the same ARN and a name
}

var awsWorkloads = []awsWorkload{
	{what: "lambda:function", list: "Functions", within: "Configuration", arn: "FunctionArn", name: "FunctionName", state: "State", roles: []string{"Role"}},
	{what: "cloudformation:stack", list: "Stacks", arn: "StackId", name: "StackName", state: "StackStatus", roles: []string{"RoleARN"}, has: []string{"StackStatus"}},
	{what: "codebuild:project", list: "projects", arn: "arn", name: "name", roles: []string{"serviceRole"}, has: []string{"serviceRole"}},
	// The execution role is left out: the agent of ECS uses it, the containers do not get it.
	{what: "ecs:task-definition", within: "taskDefinition", arn: "taskDefinitionArn", name: "family", state: "status", roles: []string{"taskRoleArn"}},
	{what: "apprunner:service", within: "Service", arn: "ServiceArn", name: "ServiceName", state: "Status", roles: []string{"InstanceConfiguration.InstanceRoleArn"}},
	{what: "states:stateMachine", arn: "stateMachineArn", name: "name", state: "status", roles: []string{"roleArn"}, has: []string{"roleArn"}},
	{what: "sagemaker:notebook-instance", arn: "NotebookInstanceArn", name: "NotebookInstanceName", state: "NotebookInstanceStatus", roles: []string{"RoleArn"}, has: []string{"RoleArn"}},
	{what: "sagemaker:training-job", arn: "TrainingJobArn", name: "TrainingJobName", state: "TrainingJobStatus", roles: []string{"RoleArn"}, has: []string{"RoleArn"}},
	{what: "sagemaker:processing-job", arn: "ProcessingJobArn", name: "ProcessingJobName", state: "ProcessingJobStatus", roles: []string{"RoleArn"}, has: []string{"RoleArn"}},
	{what: "sagemaker:model", arn: "ModelArn", name: "ModelName", roles: []string{"ExecutionRoleArn"}, has: []string{"ExecutionRoleArn"}},
	{what: "sagemaker:domain", arn: "DomainArn", name: "DomainName", state: "Status",
		roles: []string{"DefaultUserSettings.ExecutionRole", "DefaultSpaceSettings.ExecutionRole"}, has: []string{"DefaultUserSettings"}},
	{what: "sagemaker:user-profile", arn: "UserProfileArn", name: "UserProfileName", state: "Status", roles: []string{"UserSettings.ExecutionRole"}},
}

func (w awsWorkload) read(c *Collector, r *record) bool {
	arn := r.own.text(w.arn)
	if awsType(arn) != w.what {
		c.leave(leftName)
		return false
	}
	var roles []string
	for _, path := range w.roles {
		from, key, nested := strings.Cut(path, ".")
		if nested {
			roles = append(roles, readProps(r.own[from]).text(key))
		} else {
			roles = append(roles, r.own.text(from))
		}
	}
	return putResource(c, arn, awsResource{Name: r.own.text(w.name), State: r.own.text(w.state)}, roles...)
}

// regionOf cuts what follows the number of the region: the letter of a zone, or the name of
// a local zone.
func regionOf(zone string) string {
	const digits = "0123456789"
	start := strings.IndexAny(zone, digits)
	if start < 0 {
		return ""
	}
	return zone[:len(zone)-len(strings.TrimLeft(zone[start:], digits))]
}

func partitionOf(region string) string {
	for _, p := range [][2]string{{"cn-", "aws-cn"}, {"us-gov-", "aws-us-gov"}, {"eusc-", "aws-eusc"}} {
		if strings.HasPrefix(region, p[0]) {
			return p[1]
		}
	}
	return "aws"
}

func (a *awsReader) reservation(c *Collector, r *record) bool {
	var v struct {
		OwnerId   word
		Instances []struct {
			InstanceId         word
			State              struct{ Name word }
			IamInstanceProfile struct{ Arn word }
			Placement          struct{ AvailabilityZone word }
			MetadataOptions    struct{ HttpTokens, HttpEndpoint, HttpPutResponseHopLimit word }
		}
	}
	c.into(r.raw, &v)
	if len(v.OwnerId) > maxKey { // it is part of the ARN of each instance
		c.leave(leftName)
		return false
	}
	done := false
	for _, one := range v.Instances {
		region, profile := regionOf(string(one.Placement.AvailabilityZone)), string(one.IamInstanceProfile.Arn)
		partition, owner := partitionOf(region), string(v.OwnerId)
		if p, ok := awsParts(profile); ok {
			partition, owner = p[1], cmp.Or(owner, p[4])
		}
		if one.InstanceId == "" || owner == "" {
			c.leave(leftName)
			continue
		}
		options := one.MetadataOptions
		i := awsResource{State: string(one.State.Name), NoIMDS: options.HttpEndpoint == "disabled"}
		if options.HttpTokens == "required" || options.HttpTokens == "optional" {
			i.Tokens = string(options.HttpTokens)
		}
		if hops, err := strconv.Atoi(string(options.HttpPutResponseHopLimit)); err == nil && hops > 0 {
			i.Hops = hops
		}
		arn := strings.Join([]string{"arn", partition, "ec2", region, owner, "instance/" + string(one.InstanceId)}, ":")
		done = putResource(c, arn, i, profile) || done
	}
	return done
}

func (a *awsReader) glueJob(c *Collector, r *record) bool {
	return putGlue(c, r, "job/", r.own.text("Name"), "", r.own.text("Role"))
}

func (a *awsReader) glueEndpoint(c *Collector, r *record) bool {
	return putGlue(c, r, "devEndpoint/", r.own.text("EndpointName"), r.own.text("Status"), r.own.text("RoleArn"))
}

// putGlue makes the ARN that these exports do not have. The ARN of the role has the account
// but no region.
func putGlue(c *Collector, r *record, what, name, state, role string) bool {
	at, ok := awsParts(r.origin.Subject)
	if at[3] == "" {
		r.src.Hint = hintGlue
		if at, ok = awsParts(role); !ok {
			return false
		}
	}
	if name == "" {
		c.leave(leftName)
		return false
	}
	arn := strings.Join([]string{"arn", at[1], "glue", at[3], at[4], what + name}, ":")
	return putResource(c, arn, awsResource{Name: name, State: state}, role)
}

func (a *awsReader) batchJob(c *Collector, r *record) bool {
	type container struct{ JobRoleArn word }
	var v struct {
		JobDefinitionArn, JobDefinitionName, Status word
		ContainerProperties                         container
		NodeProperties                              struct {
			NodeRangeProperties []struct{ Container container }
		}
		EcsProperties struct {
			TaskProperties []struct{ TaskRoleArn word }
		}
	}
	c.into(r.raw, &v)
	roles := []string{string(v.ContainerProperties.JobRoleArn)}
	for _, one := range v.NodeProperties.NodeRangeProperties {
		roles = append(roles, string(one.Container.JobRoleArn))
	}
	for _, one := range v.EcsProperties.TaskProperties {
		roles = append(roles, string(one.TaskRoleArn))
	}
	return putResource(c, string(v.JobDefinitionArn), awsResource{Name: string(v.JobDefinitionName), State: string(v.Status)}, roles...)
}

// awsPipelineObject is an object of a pipeline definition. The command line has the fields as
// keys, the API as a list. Only the two roles are read, because passwords are fields too.
type awsPipelineObject struct {
	Role, ResourceRole word
	Fields             []awsPipelineField
}

// awsPipelineField has its value only when it is one of the two.
type awsPipelineField struct{ key, value string }

func (f *awsPipelineField) UnmarshalJSON(raw []byte) error {
	*f = awsPipelineField{}
	field := readProps(raw)
	if key := field.text("key"); key == "role" || key == "resourceRole" {
		*f = awsPipelineField{key, field.text("stringValue")}
	}
	return nil
}

// profileName marks a name as that of an instance profile, which can differ from its role.
func profileName(name string) string {
	if name == "" || strings.HasPrefix(name, "arn:") {
		return name
	}
	return "instance-profile/" + name
}

// isPipeline looks for the object that every pipeline has, because "objects" alone says little.
func isPipeline(r *record) bool {
	var objects []struct{ ID word }
	_ = json.Unmarshal(r.own["objects"], &objects) // what does not fit has no ID
	return slices.ContainsFunc(objects, func(o struct{ ID word }) bool { return o.ID == "Default" })
}

func (a *awsReader) pipeline(c *Collector, r *record) bool {
	arn := r.origin.Subject
	if awsType(arn) != "datapipeline:pipeline" {
		r.src.Hint = hintPipeline
		return false
	}
	var v struct{ Objects, PipelineObjects []awsPipelineObject }
	c.into(r.raw, &v)
	var roles []string
	for _, o := range slices.Concat(v.Objects, v.PipelineObjects) {
		roles = append(roles, string(o.Role), profileName(string(o.ResourceRole)))
		for _, f := range o.Fields {
			if f.key == "resourceRole" {
				f.value = profileName(f.value)
			}
			roles = append(roles, f.value)
		}
	}
	return putResource(c, arn, awsResource{}, roles...)
}

func (a *awsReader) cluster(c *Collector, r *record) bool {
	var v struct {
		Name, Arn    word
		Identity     struct{ Oidc struct{ Issuer word } }
		AccessConfig struct{ AuthenticationMode word }
	}
	c.into(r.raw, &v)
	arn := string(v.Arn)
	if awsType(arn) != "eks:cluster" {
		c.leave(leftName)
		return false
	}
	return changeAWS(a, c, kindAWSCluster, arn, func(k *awsCluster) {
		k.Name = cmp.Or(string(v.Name), k.Name, lastPart(arn))
		k.Issuer = cmp.Or(strings.TrimPrefix(string(v.Identity.Oidc.Issuer), "https://"), k.Issuer)
		k.Mode = cmp.Or(string(v.AccessConfig.AuthenticationMode), k.Mode)
	})
}

// podRole reads an association. The one in a list does not have the role.
func (a *awsReader) podRole(c *Collector, r *record) bool {
	arn := r.own.text("associationArn")
	if awsType(arn) != "eks:podidentityassociation" {
		c.leave(leftName)
		return false
	}
	return changeAWS(a, c, kindAWSPodRole, arn, func(p *awsPodRole) {
		p.Cluster = cmp.Or(r.own.text("clusterName"), p.Cluster)
		p.Namespace = cmp.Or(r.own.text("namespace"), p.Namespace)
		p.Account = cmp.Or(r.own.text("serviceAccount"), p.Account)
		if role := r.own.text("roleArn"); role != "" {
			p.Role, p.Target = role, r.own.text("targetRoleArn")
		}
	})
}

func (a *awsReader) putEntry(c *Collector, cluster, principal string, set func(e *awsEntry)) bool {
	if _, ok := awsParts(principal); !ok || cluster == "" {
		c.leave(leftName)
		return false
	}
	return changeAWS(a, c, kindAWSEntry, join(cluster, principal), func(e *awsEntry) {
		e.Cluster, e.Principal = cluster, principal
		set(e)
	})
}

func (a *awsReader) accessEntries(c *Collector, r *record) bool {
	cluster := lastPart(r.origin.Subject)
	if cluster == "" {
		r.src.Hint = hintCluster
		return false
	}
	var v struct{ AccessEntries words }
	c.into(r.raw, &v)
	done := len(v.AccessEntries) == 0
	for _, principal := range v.AccessEntries {
		done = a.putEntry(c, cluster, principal, func(*awsEntry) {}) || done
	}
	return done
}

func (a *awsReader) accessEntry(c *Collector, r *record) bool {
	var v struct {
		ClusterName, PrincipalArn, AccessEntryArn, Type, Username word
		KubernetesGroups                                          *words
	}
	c.into(r.raw, &v)
	return a.putEntry(c, string(v.ClusterName), string(v.PrincipalArn), func(e *awsEntry) {
		if e.ARN != "" && v.AccessEntryArn != "" {
			old, _ := awsParts(e.ARN)
			now, _ := awsParts(string(v.AccessEntryArn))
			e.Several = e.Several || old[3] != now[3] || old[4] != now[4] // region and account
		}
		e.ARN, e.Type, e.User = cmp.Or(string(v.AccessEntryArn), e.ARN), cmp.Or(string(v.Type), e.Type), cmp.Or(string(v.Username), e.User)
		if v.KubernetesGroups != nil {
			e.Groups = union(*v.KubernetesGroups)
		}
	})
}

func (a *awsReader) accessPolicies(c *Collector, r *record) bool {
	var v struct {
		ClusterName, PrincipalArn word
		AssociatedAccessPolicies  []struct {
			PolicyArn   word
			AccessScope struct {
				Type       word
				Namespaces words
			}
		}
	}
	c.into(r.raw, &v)
	var grants []awsEntryGrant
	for _, one := range v.AssociatedAccessPolicies {
		grant := awsEntryGrant{Policy: string(one.PolicyArn)}
		if one.AccessScope.Type != "cluster" {
			grant.Namespaces = union(one.AccessScope.Namespaces)
			if len(grant.Namespaces) == 0 { // that would stand for the whole cluster
				c.leave(leftType)
				continue
			}
		}
		grants = append(grants, grant)
	}
	return a.putEntry(c, string(v.ClusterName), string(v.PrincipalArn), func(e *awsEntry) {
		if v.AssociatedAccessPolicies != nil {
			e.Policies = grants
		}
	})
}

// policyDocument reads a policy document: an object, or a string that holds one, with
// percent signs when it comes from the API of IAM. It is nil when there is none. A statement
// that breaks the grammar is left out and makes the document unreadable, because nobody
// knows what it takes away or gives.
func policyDocument(name string, raw json.RawMessage) *awsDocument {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if plain, err := url.PathUnescape(text); err == nil && !strings.HasPrefix(strings.TrimSpace(text), "{") {
			text = plain
		}
		raw = json.RawMessage(text)
	}
	top := readProps(raw)
	var list []json.RawMessage
	if json.Unmarshal(top["Statement"], &list) != nil {
		list = []json.RawMessage{top["Statement"]} // one statement needs no list
	}
	doc := &awsDocument{Name: name, Variables: top.text("Version") == "2012-10-17", Unreadable: list == nil}
	for _, one := range list {
		if s, ok := policyStatement(readProps(one)); ok {
			doc.Statements = append(doc.Statements, s)
		} else {
			doc.Unreadable = true
		}
	}
	return doc
}

func policyStatement(p props) (s awsStatement, ok bool) {
	s.Sid, s.Deny = p.text("Sid"), p.text("Effect") == "Deny"
	ok = s.Deny || p.text("Effect") == "Allow"
	for key, to := range map[string]*[]string{
		"Action": &s.Actions, "NotAction": &s.NotActions, "Resource": &s.Resources, "NotResource": &s.NotResources,
	} {
		*to = textList(p[key])
		ok = ok && (p[key] == nil || *to != nil)
	}
	for key, to := range map[string]*[]awsPrincipal{"Principal": &s.Principals, "NotPrincipal": &s.NotPrincipals} {
		*to = policyPrincipals(p[key])
		ok = ok && (p[key] == nil || *to != nil)
	}
	if p["Condition"] != nil {
		var known bool
		s.Conditions, known = policyConditions(p["Condition"])
		ok = ok && known
	}
	return s, ok
}

func textList(raw json.RawMessage) []string {
	var w words
	_ = w.UnmarshalJSON(raw)
	return w
}

// maxOperator is longer than every operator of a condition and every type of a principal. Both
// are kept for each of their values.
const maxOperator = 64

func policyPrincipals(raw json.RawMessage) []awsPrincipal {
	if list := textList(raw); len(list) == 1 && list[0] == "*" {
		return []awsPrincipal{{Type: "AWS", Value: "*"}}
	}
	var out []awsPrincipal
	for kind, values := range inOrder(readProps(raw)) {
		if len(kind) > maxOperator {
			return nil
		}
		for _, value := range textList(values) {
			out = append(out, awsPrincipal{Type: kind, Value: value})
		}
	}
	return out
}

// awsShared are the condition keys whose values are often a secret between two parties.
var awsShared = []string{"sts:externalid", "aws:referer", "aws:useragent"}

func policyConditions(raw json.RawMessage) (out []awsCondition, ok bool) {
	operators := readProps(raw)
	ok = operators != nil
	for operator, keys := range inOrder(operators) {
		if len(operator) > maxOperator {
			return nil, false
		}
		tests := readProps(keys)
		ok = ok && tests != nil
		for key, values := range inOrder(tests) {
			one := awsCondition{Operator: operator, Key: key, Values: textList(values)}
			if slices.Contains(awsShared, strings.ToLower(key)) {
				one.Values, one.Hidden = nil, true
			} else if one.Values == nil {
				ok = false
			}
			out = append(out, one)
		}
	}
	return out, ok
}
