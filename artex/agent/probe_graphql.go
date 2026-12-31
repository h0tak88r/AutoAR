package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	verifyGraphQLTool = "verify_graphql"

	graphqlMaxRequests = 25   // the last one is kept for settle
	graphqlFieldBytes  = 5000 // root fields shown per type
	graphqlMaxNames    = 20   // suggested names shown
	graphqlMaxShown    = 15   // response paths shown per identity
	graphqlMaxTypes    = 3    // types read to find a way to nest

	// A field that no schema has: the control for a misspelled one.
	graphqlNoField = "zqkvxwjqpzk"
	graphqlBroken  = "{__typename"
	graphqlSchema  = "{__schema{queryType{name}mutationType{name}subscriptionType{name}types{name}}}"
	graphqlTypeRef = "{kind name ofType{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}"
)

const verifyGraphQLNote = "Only the actors check compares identities. same_as_owner: this account got every identifying value of the owner; some_fields_same: at the listed paths only. Both are leads for a missing check: establish who owns the data and who should see it, then cite the exchange ids of the owner and of the row. " +
	"public: the anonymous request gets it too. denied with like_anonymous: the session may have expired. Open introspection or suggested names alone are information, not a vulnerability. " +
	"not_limited_up_to is an observation about resource use: the documents cost the server next to nothing, the tool did not try to load it, and a cost analysis or a time limit may exist behind it. " +
	"stopped=host_lease_or_baseline_missing: send one plain GET to this host, or wait for its lease, and call again. "

var graphqlChecks = []string{"introspection", "suggestions", "actors", "limits"}

type verifyGraphQLInput struct {
	probeRequest
	Checks    []string              `json:"checks"`
	Actors    []authMatrixPrincipal `json:"actors"`
	Query     string                `json:"query"`
	Variables json.RawMessage       `json:"variables"`
}

// graphqlSent is one request of a check, as evidence.
type graphqlSent struct {
	Sent string `json:"sent"`
	authMatrixAnswer
}

type graphqlEndpoint struct {
	GraphQL string        `json:"graphql"` // yes, no or unclear
	Reason  string        `json:"reason"`
	Said    string        `json:"said,omitempty"`
	Answers []graphqlSent `json:"answers"`
}

type graphqlRoot struct {
	Type   string   `json:"type"`
	Total  int      `json:"total"`
	Fields []string `json:"fields,omitempty"`
}

type graphqlIntrospection struct {
	As           string        `json:"as"`
	Verdict      string        `json:"verdict"`
	Reason       string        `json:"reason,omitempty"`
	Said         string        `json:"said,omitempty"`
	Types        int           `json:"types,omitempty"`
	Subscription string        `json:"subscription,omitempty"`
	Query        *graphqlRoot  `json:"query,omitempty"`
	Mutation     *graphqlRoot  `json:"mutation,omitempty"`
	Answers      []graphqlSent `json:"answers"`

	queryFields []graphqlField
}

type graphqlSuggestions struct {
	Verdict string        `json:"verdict"`
	Reason  string        `json:"reason"`
	Names   []string      `json:"names,omitempty"`
	Said    string        `json:"said,omitempty"`
	Answers []graphqlSent `json:"answers"`
}

type graphqlLimit struct {
	Kind    string        `json:"kind"`
	Verdict string        `json:"verdict"`
	At      int           `json:"at,omitempty"`
	Reason  string        `json:"reason,omitempty"`
	Said    string        `json:"said,omitempty"`
	Answers []graphqlSent `json:"answers,omitempty"`
}

type graphqlActor struct {
	Actor   string            `json:"actor"`
	Verdict string            `json:"verdict"`
	Reasons []string          `json:"reasons"`
	Paths   map[string]int    `json:"paths,omitempty"` // how many are the same, null and so on
	Same    []string          `json:"same_paths,omitempty"`
	Codes   []string          `json:"error_codes,omitempty"`
	Answer  *authMatrixAnswer `json:"answer,omitempty"`

	same map[string]bool
}

type graphqlActors struct {
	Reason    string          `json:"reason,omitempty"` // why nothing was compared
	Owner     []graphqlSent   `json:"owner"`
	Compared  int             `json:"compared_paths"`
	Changing  int             `json:"changing_paths,omitempty"`
	Truncated bool            `json:"truncated,omitempty"`
	Rows      []*graphqlActor `json:"rows"`
}

type graphqlOutput struct {
	Endpoint      graphqlEndpoint         `json:"endpoint"`
	Introspection []*graphqlIntrospection `json:"introspection,omitempty"`
	Suggestions   *graphqlSuggestions     `json:"suggestions,omitempty"`
	Actors        *graphqlActors          `json:"actors,omitempty"`
	Limits        []*graphqlLimit         `json:"limits,omitempty"`
	Controls      []graphqlSent           `json:"controls,omitempty"`
	NotChecked    []string                `json:"not_checked,omitempty"`
	RequestsSent  int                     `json:"requests_sent"`
	Stopped       string                  `json:"stopped,omitempty"`
}

func (t *ToolSet) verifyGraphQLTool() actool.CoreTool {
	checks := make([]any, 0, len(graphqlChecks))
	for _, c := range graphqlChecks {
		checks = append(checks, c)
	}
	schema := probeSchema(map[string]any{
		"checks": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": checks}, "description": "default: all that apply"},
		"actors": map[string]any{"type": "array", "maxItems": authMatrixMaxIdentities, "items": authMatrixPrincipalSchema("another account", "label"),
			"description": "accounts to compare with the session of the request; anonymous is always tested"},
		"query":     map[string]any{"type": "string", "description": "query document for the actors check; default: the one of the request"},
		"variables": map[string]any{"type": "object", "description": "its variables"},
	})
	props := schema["properties"].(map[string]any)
	delete(props, "param")
	delete(props, "in")
	props["allow_mutations"] = map[string]any{"type": "boolean", "description": "needed for routes that look changing, or when neither the path nor the document shows GraphQL"}
	props["request"].(map[string]any)["properties"].(map[string]any)["method"] = map[string]any{"type": "string", "description": "default POST"}
	schema["required"] = []any{}
	return probeTool(verifyGraphQLTool,
		"Check a GraphQL endpoint in code: does it describe itself (introspection), does it suggest names, does it limit aliases, batches and nesting, "+
			"and which fields of a query does each account get next to the owner of the request (actors). Read-only: mutations and subscriptions are never sent, and the limits are tested with documents that cost the server next to nothing. "+
			fmt.Sprintf("At most %d small requests, one at a time, all recorded; what did not fit is in not_checked. ", graphqlMaxRequests)+
			"Give exchange_id of a recorded GraphQL query of the owner, and an exchange_id or browser session of each other account in actors.",
		schema, verifyGraphQLNote, runVerifyGraphQL)
}

// graphqlProbe is one run of the tool.
type graphqlProbe struct {
	*prober
	endpoint    string // the URL without the parameters of a GraphQL request
	get         bool   // the documents of the tool are sent as GET
	carried     []traffic.HARHeader
	owner, anon authMatrixIdentity
	secrets     []string
	request     graphqlRequest
	document    *graphqlDocument // for the actors check
	missing     string           // why there is none
	base        traffic.AccessAnswer
	queryType   string // the answer to {__typename}
	good        int    // number of the last request of the session that worked
	refusals    []graphqlRefusal
	out         *graphqlOutput
}

// graphqlRefusal is a verdict that rests on a refused request of the session.
type graphqlRefusal struct {
	number   int
	withdraw func(verdict, reason string)
}

// Parameters of a GraphQL request over GET.
var graphqlURLParams = []string{"query", "variables", "operationName", "extensions"}

func isGraphQLURLParam(rawName string) bool {
	isParam := func(s string) bool {
		s = strings.TrimSpace(s)
		return slices.ContainsFunc(graphqlURLParams, func(p string) bool { return strings.EqualFold(p, s) })
	}
	if isParam(rawName) {
		return true
	}
	decoded, err := url.QueryUnescape(rawName)
	if err != nil {
		return true // fail closed on malformed percent-encoding in parameter names
	}
	if isParam(decoded) {
		return true
	}
	if strings.ContainsAny(decoded, "%+") {
		if again, err := url.QueryUnescape(decoded); err == nil && isParam(again) {
			return true
		}
	}
	return false
}

func stripGraphQLURLParams(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	var kept []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		if strings.ContainsRune(pair, ';') {
			var sub []string
			for _, part := range strings.Split(pair, ";") {
				if part == "" {
					continue
				}
				name, _, _ := strings.Cut(part, "=")
				if !isGraphQLURLParam(name) {
					sub = append(sub, part)
				}
			}
			if len(sub) > 0 {
				kept = append(kept, strings.Join(sub, ";"))
			}
			continue
		}
		name, _, _ := strings.Cut(pair, "=")
		if !isGraphQLURLParam(name) {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "&")
}

func runVerifyGraphQL(ctx context.Context, in verifyGraphQLInput) (any, error) {
	for _, c := range in.Checks {
		if !slices.Contains(graphqlChecks, c) {
			return nil, fmt.Errorf("unknown check: use %s", strings.Join(graphqlChecks, ", "))
		}
	}
	wants := func(check string) bool { return len(in.Checks) == 0 || slices.Contains(in.Checks, check) }
	if !wants("actors") && (len(in.Actors) > 0 || in.Query != "") {
		return nil, errors.New("actors and query belong to the actors check: add it to checks")
	}
	if len(in.Actors) > authMatrixMaxIdentities {
		return nil, fmt.Errorf("give at most %d actors, got %d", authMatrixMaxIdentities, len(in.Actors))
	}
	if in.Request != nil && strings.TrimSpace(in.Request.Method) == "" {
		in.Request.Method = http.MethodPost
	}
	// A query over POST changes nothing on a non-mutating route, so no consent is
	// asked for once the request is known to go to GraphQL. Changing routes still
	// require allow_mutations, and the host baseline and lease stay.
	consent := in.AllowMutations
	in.AllowMutations = true
	p, err := newProber(ctx, verifyGraphQLTool, in.probeRequest)
	if err != nil {
		return nil, err
	}
	if p.x.Method != http.MethodGet && p.x.Method != http.MethodPost {
		return nil, errors.New("a GraphQL request is a GET or a POST")
	}
	u, err := url.Parse(p.x.URL)
	if err != nil {
		return nil, errors.New("the URL cannot be read")
	}
	g := &graphqlProbe{prober: p, request: readGraphQLRequest(p.x), out: &graphqlOutput{}}
	g.get = p.x.Method == http.MethodGet && (in.Request != nil || g.request.Query != "" && p.x.Answer.Status >= 200 && p.x.Answer.Status < 300)
	u.RawQuery = stripGraphQLURLParams(u.RawQuery)
	u.ForceQuery, u.Fragment = false, ""
	g.endpoint = u.String()
	routeCheck := p.x
	routeCheck.Method, routeCheck.URL = http.MethodGet, g.endpoint
	_, routeMutates := traffic.AccessReplayRefusal(routeCheck, nil)
	if !consent {
		if routeMutates {
			return nil, errors.New("this route may change the target: set allow_mutations if repeating requests to it is acceptable")
		}
		if (p.mutation || !g.get) && !graphqlPathRe.MatchString(u.Path) && !graphqlDocumentRe.MatchString(g.request.Query) {
			return nil, errors.New("nothing shows that this URL is a GraphQL endpoint, and a request there may change the target: set allow_mutations if sending {__typename} to it is acceptable")
		}
	}
	g.owner.label, g.anon.label = "session", "anon"
	if g.owner.credentials, g.carried = traffic.SplitAccessHeaders(p.x.Headers); len(g.owner.credentials) == 0 {
		g.owner.label = g.anon.label
	}
	g.carried = slices.DeleteFunc(g.carried, func(h traffic.HARHeader) bool {
		return !g.get && strings.EqualFold(h.Name, "Content-Type") || strings.EqualFold(h.Name, "Content-Encoding")
	})
	if err := g.chooseDocument(in); err != nil {
		return nil, err
	}
	actors, release, err := g.resolveActors(ctx, in.Actors)
	defer release()
	if err != nil {
		return nil, err
	}
	g.secrets = traffic.ProbeBodySecrets(p.x.Body)
	if g.document != nil {
		g.secrets = append(g.secrets, g.document.secrets...)
	}
	for _, id := range append(actors, g.owner) {
		g.secrets = append(g.secrets, graphqlSessionSecrets(id.credentials)...)
	}
	// The longest first: one can be a part of another.
	slices.SortStableFunc(g.secrets, func(a, b string) int { return len(b) - len(a) })

	g.checkEndpoint()
	usable := g.queryType != ""
	left := func(check string) {
		if wants(check) {
			g.out.NotChecked = append(g.out.NotChecked, check+": the endpoint gave no data for {__typename}")
		}
	}
	var schema *graphqlIntrospection
	known := ""
	if g.document != nil {
		known = g.document.root
	}
	if usable && (wants("introspection") || wants("limits") || wants("suggestions") && (known == "" || strings.HasPrefix(known, "__"))) {
		schema = g.introspect(g.owner)
	}
	if !usable {
		left("introspection")
		left("suggestions")
	} else {
		if wants("introspection") {
			g.out.Introspection = append(g.out.Introspection, schema)
			if len(g.owner.credentials) > 0 {
				g.out.Introspection = append(g.out.Introspection, g.introspect(g.anon))
			}
		}
		if wants("suggestions") {
			if schema != nil && len(schema.queryFields) > 0 {
				known = schema.queryFields[0].Name
			}
			g.out.Suggestions = g.checkSuggestions(known)
		}
	}
	if wants("actors") {
		// A server that only answers known documents refuses {__typename}.
		if g.out.Endpoint.GraphQL == "no" {
			left("actors")
		} else {
			g.checkActors(actors)
		}
	}
	if !usable {
		left("limits")
	} else if wants("limits") {
		g.out.Limits = []*graphqlLimit{g.limitAliases(), g.limitBatch(), g.limitDepth(schema)}
	}
	g.settle()
	g.out.RequestsSent, g.out.Stopped = p.sender.sent, p.sender.stopped
	return g.out, nil
}

// refusal marks a verdict of the last request, which the session got refused.
func (g *graphqlProbe) refusal(withdraw func(verdict, reason string)) {
	g.refusals = append(g.refusals, graphqlRefusal{g.sender.sent, withdraw})
}

// settle asks once more for {__typename} when the last answers were refusals. A
// refusal decides nothing when the session gets no data afterwards: it may have
// ended.
func (g *graphqlProbe) settle() {
	if n := len(g.refusals); n > 0 && g.refusals[n-1].number > g.good {
		reply, _ := g.ask(graphqlLastControl, g.owner, "{__typename}")
		g.out.Controls = append(g.out.Controls, graphqlEvidence(reply)...)
	}
	for _, r := range g.refusals {
		if r.number > g.good {
			r.withdraw("inconclusive", "the_session_got_no_data_afterwards")
		}
	}
}

// chooseDocument reads the document of the actors check. One from the worker has
// to be usable; a recorded one that is not only leaves the check out.
func (g *graphqlProbe) chooseDocument(in verifyGraphQLInput) error {
	r := g.request
	if in.Query != "" {
		r = graphqlRequest{Query: in.Query, form: r.form}
	}
	if len(in.Variables) > 0 {
		r.Variables = in.Variables
	}
	g.request, g.missing = r, r.missing
	if g.missing != "" {
		return nil
	}
	d, err := readGraphQLDocument(r.Query, r.OperationName, r.Variables)
	if err != nil {
		if in.Query != "" || len(in.Variables) > 0 {
			return err
		}
		g.missing = err.Error()
		return nil
	}
	g.document = d
	return nil
}

// resolveActors takes the credentials of the other accounts from where AuthMatrix takes
// them. release lets go of those of a browser session.
func (g *graphqlProbe) resolveActors(ctx context.Context, actors []authMatrixPrincipal) (out []authMatrixIdentity, release func(), err error) {
	store, _ := WireRecorderFrom(ctx).(accessExchangeReader) // newProber checked it
	taskID, _ := strconv.ParseInt(wireTaskID(ctx), 10, 64)
	endpoint := []*authMatrixRow{{source: traffic.AccessExchange{URL: g.endpoint}}}
	var pinned []func()
	release = func() {
		for _, unpin := range pinned {
			unpin()
		}
	}
	for _, a := range actors {
		id, unpin, err := resolveAuthMatrixIdentity(ctx, store, taskID, traffic.AccessOrigin(g.endpoint), endpoint, a)
		if unpin != nil {
			pinned = append(pinned, unpin)
		}
		if err != nil {
			return nil, release, err
		}
		if slices.ContainsFunc(out, func(o authMatrixIdentity) bool { return o.label == id.label }) {
			return nil, release, fmt.Errorf("the label %s is used twice", id.label)
		}
		out = append(out, id)
	}
	return out, release, nil
}

func (g *graphqlProbe) transport() string {
	if g.get {
		return "get"
	}
	return "json"
}

// exchange builds the request for a document. transport is get, form or json.
func (g *graphqlProbe) exchange(transport, query, operation string, variables json.RawMessage) traffic.AccessExchange {
	x := traffic.AccessExchange{Method: http.MethodPost, URL: g.endpoint, Headers: slices.Clone(g.carried)}
	if transport == "json" {
		body := map[string]any{"query": query}
		if operation != "" {
			body["operationName"] = operation
		}
		if len(variables) > 0 {
			body["variables"] = variables
		}
		x.Body, _ = json.Marshal(body) // variables were read as JSON before
		x.Headers = append(x.Headers, traffic.HARHeader{Name: "Content-Type", Value: "application/json"})
		return x
	}
	values := url.Values{"query": {query}}
	if operation != "" {
		values.Set("operationName", operation)
	}
	if len(variables) > 0 {
		values.Set("variables", string(variables))
	}
	if transport == "get" {
		join := "?"
		if strings.Contains(x.URL, "?") {
			join = "&"
		}
		x.Method, x.URL = http.MethodGet, x.URL+join+values.Encode()
		return x
	}
	x.Body = []byte(values.Encode())
	x.Headers = append(x.Headers, traffic.HARHeader{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
	return x
}

const graphqlLastControl = "last control: {__typename}"

// ask sends one of the documents of the tool.
func (g *graphqlProbe) ask(what string, as authMatrixIdentity, query string) (graphqlReply, bool) {
	return g.send(what, as, g.exchange(g.transport(), query, "", nil))
}

// send sends one request as one identity. ok is false when there is no whole answer,
// and not_checked says why.
func (g *graphqlProbe) send(what string, as authMatrixIdentity, x traffic.AccessExchange) (reply graphqlReply, ok bool) {
	reply.Sent = what
	why := ""
	refusal := ""
	if as.label != g.owner.label {
		refusal, _ = traffic.AccessReplayRefusal(x, g.owner.credentials)
	}
	x.Headers = append(x.Headers, as.credentials...)
	g.blind = as.fromSession
	switch {
	case g.sender.stopped != "":
		why = "stopped"
	case g.sender.sent >= graphqlMaxRequests-1 && what != graphqlLastControl:
		why = "request budget"
	case refusal != "":
		why = refusal
	default:
		answer, step, err := g.prober.deliver(what, "", x)
		reply.answer, reply.authMatrixAnswer = answer, step.authMatrixAnswer
		switch {
		case err != nil:
			why = "refused by the request checks"
		case step.Error != "":
			why = step.Error
		case !answer.Whole:
			why = "incomplete_answer"
		default:
			reply.read(g.secrets)
			if reply.data != nil && as.label == g.owner.label {
				g.good = g.sender.sent
			}
			return reply, true
		}
	}
	g.out.NotChecked = append(g.out.NotChecked, what+": "+why)
	return reply, false
}

// graphqlEvidence keeps the requests that went out.
func graphqlEvidence(replies ...graphqlReply) []graphqlSent {
	out := []graphqlSent{}
	for _, r := range replies {
		if r.Status != 0 || r.Error == "transport_error" {
			out = append(out, r.graphqlSent)
		}
	}
	return out
}

// checkEndpoint decides whether GraphQL answers here at all.
func (g *graphqlProbe) checkEndpoint() {
	e := &g.out.Endpoint
	first, ok := g.ask("endpoint: {__typename}", g.owner, "{__typename}")
	second, again := g.ask("endpoint: {__typename} again", g.owner, "{__typename}")
	broken, control := g.ask("endpoint: broken document", g.owner, graphqlBroken)
	e.Answers, e.Said = graphqlEvidence(first, second), first.said()
	g.out.Controls = append(g.out.Controls, graphqlEvidence(broken)...)
	g.base = first.answer
	name := first.typename()
	e.GraphQL = "unclear"
	switch {
	case !ok || !again || !control:
		e.Reason = "no_complete_answer"
	case name != "" && name == second.typename() && broken.typename() == "":
		e.GraphQL, e.Reason = "yes", "typename_answered"
		g.queryType = name
	case name != "" || second.typename() != "":
		e.Reason = "same_answer_for_any_document"
		if name != second.typename() {
			e.Reason = "the_answer_changes_by_itself"
		}
	case len(first.faults) > 0 && graphqlSyntaxRe.MatchString(broken.said()) && !graphqlSyntaxRe.MatchString(first.said()):
		e.GraphQL, e.Reason = "yes", "it_parses_documents_and_refuses_this_one"
	case first.denied():
		e.Reason = "access_refused"
	case len(first.faults) > 0:
		e.Reason = "same_error_for_any_document"
	case first.Status >= 500 || first.Status >= 300 && first.Status < 400:
		e.Reason = "status_" + strconv.Itoa(first.Status)
	default:
		e.GraphQL, e.Reason = "no", "no_graphql_answer"
	}
}

func (r *graphqlReply) denied() bool {
	return r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden ||
		slices.ContainsFunc(r.faults, func(f graphqlFault) bool {
			return graphqlDeniedRe.MatchString(f.code) || graphqlDeniedRe.MatchString(f.text)
		})
}

// refused reports whether the server answered that it does not serve a document. A
// server error or another kind of page says nothing.
func (r *graphqlReply) refused() bool {
	switch r.Status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusRequestURITooLong, http.StatusUnprocessableEntity:
		return true
	}
	return r.Status < 500 && r.graphql()
}

// ---- introspection ----

type graphqlType struct {
	Kind   string       `json:"kind"`
	Name   string       `json:"name"`
	OfType *graphqlType `json:"ofType"`
}

type graphqlField struct {
	Name         string `json:"name"`
	IsDeprecated bool   `json:"isDeprecated"`
	Args         []struct {
		Name         string      `json:"name"`
		DefaultValue *string     `json:"defaultValue"`
		Type         graphqlType `json:"type"`
	} `json:"args"`
	Type graphqlType `json:"type"`
}

// named returns the type inside lists and non-null marks, and the whole as the
// schema language writes it.
func (t *graphqlType) named() (inner *graphqlType, text string) {
	before, after := "", ""
	for range 6 {
		switch {
		case t.Kind == "LIST" && t.OfType != nil:
			before, after = before+"[", "]"+after
		case t.Kind == "NON_NULL" && t.OfType != nil:
			after = "!" + after
		case graphqlNameRe.MatchString(t.Name):
			return t, before + t.Name + after
		default:
			return t, before + "?" + after
		}
		t = t.OfType
	}
	return t, before + "?" + after
}

func (f *graphqlField) needsArgument() bool {
	for _, a := range f.Args {
		if a.Type.Kind == "NON_NULL" && a.DefaultValue == nil {
			return true
		}
	}
	return false
}

// signature is one line such as "order(id: ID!): Order", cut to a fixed length.
func (f *graphqlField) signature(secrets []string) string {
	_, result := f.Type.named()
	var args []string
	for _, a := range f.Args {
		if len(args) == 10 {
			args = append(args, "...")
			break
		}
		if _, t := a.Type.named(); graphqlNameRe.MatchString(a.Name) {
			args = append(args, a.Name+": "+t)
		}
	}
	line := f.Name
	if len(args) > 0 {
		line += "(" + strings.Join(args, ", ") + ")"
	}
	line = graphqlHide(line+": "+result, secrets)
	if len(line) > 110 {
		line = line[:107] + "..."
	}
	if f.IsDeprecated {
		line += " deprecated"
	}
	return line
}

// readType asks for the fields of one type, nil when the server does not tell them.
func (g *graphqlProbe) readType(what string, as authMatrixIdentity, name string) ([]graphqlField, graphqlReply, bool) {
	reply, ok := g.ask(what, as, `{__type(name:"`+name+`"){name fields(includeDeprecated:true){name isDeprecated args{name defaultValue type`+graphqlTypeRef+`}type`+graphqlTypeRef+`}}}`)
	var body struct {
		Data struct {
			Type *struct {
				Fields []graphqlField `json:"fields"`
			} `json:"__type"`
		} `json:"data"`
	}
	if !ok || json.Unmarshal(reply.answer.Body, &body) != nil || body.Data.Type == nil {
		return nil, reply, ok
	}
	return slices.DeleteFunc(body.Data.Type.Fields, func(f graphqlField) bool { return !graphqlNameRe.MatchString(f.Name) }), reply, ok
}

// introspect asks the server to describe itself, as one identity. The fields are
// listed for the session of the request only.
func (g *graphqlProbe) introspect(as authMatrixIdentity) *graphqlIntrospection {
	what := "introspection as " + as.label + ": "
	row := &graphqlIntrospection{As: as.label}
	schema, whole := g.ask(what+"__schema", as, graphqlSchema)
	row.Said = schema.said()
	type named struct {
		Name string `json:"name"`
	}
	var body struct {
		Data struct {
			Schema *struct {
				QueryType        named   `json:"queryType"`
				MutationType     named   `json:"mutationType"`
				SubscriptionType named   `json:"subscriptionType"`
				Types            []named `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	open := whole && json.Unmarshal(schema.answer.Body, &body) == nil && body.Data.Schema != nil && len(body.Data.Schema.Types) > 0
	query, mutation := g.queryType, "Mutation"
	if open {
		row.Types = len(body.Data.Schema.Types)
		mutation = body.Data.Schema.MutationType.Name
		if s := body.Data.Schema.SubscriptionType.Name; graphqlNameRe.MatchString(s) {
			row.Subscription = graphqlHide(s, g.secrets)
		}
	}
	show := func(name string, fields []graphqlField) *graphqlRoot {
		root := &graphqlRoot{Type: graphqlHide(name, g.secrets), Total: len(fields)}
		if as.label == g.owner.label {
			for room, i := graphqlFieldBytes, 0; i < len(fields); i++ {
				line := fields[i].signature(g.secrets)
				if room -= len(line) + 3; room < 0 { // with its quotes and comma
					break
				}
				root.Fields = append(root.Fields, line)
			}
		}
		return root
	}
	fields, asked, wholeType := g.readType(what+"query type", as, query)
	replies := []graphqlReply{schema, asked}
	if row.Said == "" {
		row.Said = asked.said()
	}
	if len(fields) > 0 {
		row.queryFields, row.Query = fields, show(query, fields)
	}
	if as.label == g.owner.label && (open || len(fields) > 0) && graphqlNameRe.MatchString(mutation) {
		more, reply, _ := g.readType(what+"mutation type", as, mutation)
		replies = append(replies, reply)
		if len(more) > 0 {
			row.Mutation = show(mutation, more)
		}
	}
	row.Answers = graphqlEvidence(replies...)
	switch {
	case open:
		row.Verdict = "open"
	case len(fields) > 0:
		row.Verdict = "partial"
	case whole && wholeType && schema.refused() && asked.refused():
		if row.Verdict = "refused"; as.label == g.owner.label {
			g.refusal(func(verdict, reason string) { row.Verdict, row.Reason = verdict, reason })
		}
	default:
		row.Verdict = "inconclusive"
	}
	return row
}

// ---- suggestions ----

// checkSuggestions misspells a field that exists and compares with a random one.
func (g *graphqlProbe) checkSuggestions(known string) *graphqlSuggestions {
	exists := known != "" && !strings.HasPrefix(known, "__")
	if !exists {
		known = "__typename"
	}
	misspelled := known + "x"
	s := &graphqlSuggestions{Verdict: "inconclusive"}
	near, ok := g.ask("suggestions: misspelled field", g.owner, "{"+misspelled+"}")
	random, control := g.ask("suggestions: random field", g.owner, "{"+graphqlNoField+"}")
	s.Answers, s.Said = graphqlEvidence(near), near.said()
	g.out.Controls = append(g.out.Controls, graphqlEvidence(random)...)
	names := func(r graphqlReply) []string {
		var out []string
		for _, f := range r.faults {
			out = append(out, f.suggests...)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	always := names(random)
	found := slices.DeleteFunc(names(near), func(n string) bool { return n == misspelled || slices.Contains(always, n) })
	named := slices.ContainsFunc(near.faults, func(f graphqlFault) bool { return strings.Contains(f.text, misspelled) })
	looked := named || slices.ContainsFunc(near.faults, func(f graphqlFault) bool { return strings.Contains(strings.ToLower(f.code), "valid") })
	switch {
	case !ok || !control:
		s.Reason = "no_complete_answer"
	case len(found) > 0:
		s.Verdict, s.Reason = "suggests_names", "the_error_for_a_misspelled_field_names_others"
		s.Names = found[:min(len(found), graphqlMaxNames)]
	case len(always) > 0:
		s.Reason = "a_random_field_gets_the_same_names"
	case !looked:
		s.Reason = "the_error_does_not_come_from_the_field"
	case !exists:
		s.Reason = "no_known_field_to_misspell"
	default:
		s.Verdict, s.Reason = "no_suggestions", "the_error_names_no_other_field"
		if !named { // INVALID_TOKEN reads like a validation error
			g.refusal(func(verdict, reason string) { s.Verdict, s.Reason = verdict, reason })
		}
	}
	return s
}

// ---- limits ----

// measure sends growing documents. works reads an answer. With control, the first
// size has to work before a refusal means anything.
func (g *graphqlProbe) measure(kind string, control bool, sizes []int, exchange func(n int) traffic.AccessExchange, works func(r graphqlReply, n int) bool) *graphqlLimit {
	l := &graphqlLimit{Kind: kind, Verdict: "not_checked"}
	for i, n := range sizes {
		reply, ok := g.send(fmt.Sprintf("%s: %d", kind, n), g.owner, exchange(n))
		l.Answers = append(l.Answers, graphqlEvidence(reply)...)
		if !ok {
			l.Reason = "no_complete_answer"
			return l
		}
		if works(reply, n) {
			g.good = g.sender.sent
			if i > 0 || !control {
				l.Verdict, l.At = "not_limited_up_to", n
			}
			continue
		}
		l.Said = reply.said()
		switch {
		case !reply.graphql() && traffic.ProbeBlocked(g.base, reply.answer):
			l.Verdict, l.At, l.Reason = "inconclusive", 0, "a_filter_answered"
		case i == 0 && control:
			l.Verdict, l.Reason = "inconclusive", "the_smallest_document_fails_too"
		case kind == "batch" && reply.data != nil:
			l.Verdict, l.At, l.Reason = "limited", n, "one_answer_for_the_batch"
		case reply.data == nil && reply.refused():
			l.Verdict, l.At, l.Reason = "limited", n, "refused"
			g.refusal(func(verdict, reason string) { l.Verdict, l.At, l.Reason = verdict, 0, reason })
		default:
			l.Verdict, l.At, l.Reason = "inconclusive", 0, "unexpected_answer"
		}
		return l
	}
	return l
}

func (g *graphqlProbe) limitAliases() *graphqlLimit {
	return g.measure("aliases", true, []int{1, 20, 100}, func(n int) traffic.AccessExchange {
		var b strings.Builder
		b.WriteString("{")
		for i := range n {
			fmt.Fprintf(&b, "a%d:__typename ", i)
		}
		return g.exchange(g.transport(), b.String()+"}", "", nil)
	}, func(r graphqlReply, n int) bool { return len(r.faults) == 0 && len(r.data) == n })
}

func (g *graphqlProbe) limitBatch() *graphqlLimit {
	if g.get {
		return &graphqlLimit{Kind: "batch", Verdict: "not_checked", Reason: "a_batch_needs_POST"}
	}
	return g.measure("batch", false, []int{2, 10}, func(n int) traffic.AccessExchange {
		x := g.exchange("json", "{__typename}", "", nil)
		x.Body = []byte("[" + strings.TrimSuffix(strings.Repeat(string(x.Body)+",", n), ",") + "]")
		return x
	}, func(r graphqlReply, n int) bool {
		var answers []struct {
			Data struct {
				Name string `json:"__typename"`
			} `json:"data"`
		}
		if json.Unmarshal(r.answer.Body, &answers) != nil || len(answers) != n {
			return false
		}
		for _, a := range answers {
			if a.Data.Name != g.queryType {
				return false
			}
		}
		return true
	})
}

// limitDepth nests object fields under a root field that the document switches off:
// the server parses and validates the document and resolves none of them.
func (g *graphqlProbe) limitDepth(schema *graphqlIntrospection) *graphqlLimit {
	if len(schema.queryFields) == 0 {
		return &graphqlLimit{Kind: "depth", Verdict: "not_checked", Reason: "it_needs_introspection"}
	}
	first, loop, reason := g.findLoop(schema.queryFields)
	if reason != "" {
		return &graphqlLimit{Kind: "depth", Verdict: "not_checked", Reason: reason}
	}
	root := append(slices.Clone(first), loop...)[0]
	resolved := false
	l := g.measure("depth", true, []int{3, 15, 40}, func(n int) traffic.AccessExchange {
		fields := slices.Clone(first)
		for len(fields) < n {
			fields = append(fields, loop...)
		}
		query := "{__typename " + root + "@include(if:false){" + strings.Join(fields[1:n], "{") + "{__typename" + strings.Repeat("}", n+1)
		return g.exchange(g.transport(), query, "", nil)
	}, func(r graphqlReply, _ int) bool {
		_, there := r.data[root]
		resolved = resolved || there
		return !there && r.typename() != "" && len(r.faults) == 0
	})
	if resolved {
		l.Verdict, l.At, l.Reason = "inconclusive", 0, "the_server_ignores_include"
	}
	return l
}

type graphqlEdge struct{ field, to string }

// findLoop looks for object fields that lead back to a type on the way, reading at
// most graphqlMaxTypes types besides the query type.
func (g *graphqlProbe) findLoop(query []graphqlField) (first, loop []string, reason string) {
	edges := func(fields []graphqlField) []graphqlEdge {
		var out []graphqlEdge
		seen := map[string]bool{}
		for _, f := range fields {
			t, _ := f.Type.named()
			if (t.Kind == "OBJECT" || t.Kind == "INTERFACE") && graphqlNameRe.MatchString(t.Name) && !seen[t.Name] && !f.needsArgument() {
				seen[t.Name] = true
				out = append(out, graphqlEdge{f.Name, t.Name})
			}
		}
		return out
	}
	known := map[string][]graphqlEdge{g.queryType: edges(query)}
	order := []string{g.queryType}
	for read := 0; ; read++ {
		if first, loop = graphqlLoop(known, []string{g.queryType}, nil); loop != nil {
			return first, loop, ""
		}
		next := ""
		for _, t := range slices.Backward(order) { // the type read last leads on
			for _, e := range known[t] {
				if _, ok := known[e.to]; !ok && next == "" {
					next = e.to
				}
			}
		}
		if next == "" || read == graphqlMaxTypes {
			return nil, nil, "no_loop_of_object_fields_found"
		}
		fields, _, ok := g.readType("depth: type "+strconv.Itoa(read+1), g.owner, next)
		if !ok {
			return nil, nil, "no_complete_answer"
		}
		known[next] = edges(fields)
		order = append(order, next)
	}
}

// graphqlLoop follows the known types from the last one in types. Each type is
// entered once per way, and a call knows graphqlMaxTypes+1 of them.
func graphqlLoop(known map[string][]graphqlEdge, types, fields []string) (first, loop []string) {
	for _, e := range known[types[len(types)-1]] {
		way := append(slices.Clone(fields), e.field)
		if i := slices.Index(types, e.to); i >= 0 {
			return way[:i], way[i:]
		}
		if first, loop = graphqlLoop(known, append(slices.Clone(types), e.to), way); loop != nil {
			return first, loop
		}
	}
	return nil, nil
}

// ---- actors ----

// checkActors sends one document as the owner, twice, then without credentials and
// as each account, and compares what stands at each path.
func (g *graphqlProbe) checkActors(actors []authMatrixIdentity) {
	d := g.document
	switch {
	case d == nil:
		g.out.NotChecked = append(g.out.NotChecked, "actors: "+g.missing+": give query")
		return
	case len(g.owner.credentials) == 0:
		g.out.NotChecked = append(g.out.NotChecked, "actors: the request carries no credential header, so it has no owner")
		return
	case d.credential:
		g.out.NotChecked = append(g.out.NotChecked, "actors: the document or its variables hold a credential")
		return
	}
	out := &graphqlActors{Rows: []*graphqlActor{}}
	g.out.Actors = out
	send := func(as authMatrixIdentity, what string) (graphqlReply, bool) {
		transport := g.transport()
		if g.request.form {
			transport = "form"
		}
		return g.send("actors: "+what, as, g.exchange(transport, d.query, d.operation, d.variables))
	}
	one, ok := send(g.owner, "owner")
	two, again := send(g.owner, "owner again")
	out.Owner = graphqlEvidence(one, two)
	if !ok || !again {
		out.Reason = "the_owner_got_no_complete_answer"
		return
	}
	if one.data == nil || two.data == nil {
		out.Reason = "the_owner_got_no_data"
		return
	}
	before, now := readGraphQLPaths(one.data), readGraphQLPaths(two.data)
	out.Truncated = before.truncated || now.truncated
	mine := map[string]map[string]bool{}
	for path, values := range now.values {
		id := d.identifying(path, values)
		if len(id) == 0 {
			continue
		}
		if graphqlShared(id, before.values[path]) < len(id) || len(d.identifying(path, before.values[path])) != len(id) {
			out.Changing++
			continue
		}
		mine[path] = id
	}
	if out.Compared = len(mine); out.Compared == 0 {
		out.Reason = "the_owner_got_no_value_that_tells_objects_apart"
		return
	}
	var public *graphqlActor
	for _, as := range append([]authMatrixIdentity{g.anon}, actors...) {
		row := &graphqlActor{Actor: as.label, Verdict: "inconclusive"}
		out.Rows = append(out.Rows, row)
		if traffic.SameAccessAccount(as.credentials, g.owner.credentials) {
			row.Reasons = []string{"same_account_as_owner"}
			continue
		}
		reply, ok := send(as, as.label)
		if sent := graphqlEvidence(reply); len(sent) > 0 {
			row.Answer = &sent[0].authMatrixAnswer
		}
		if !ok {
			row.Reasons = []string{"no_complete_answer"}
		} else {
			g.compare(row, mine, reply, public)
		}
		if public == nil {
			public = row
		}
	}
}

func graphqlShared(mine, theirs map[string]bool) int {
	n := 0
	for v := range mine {
		if theirs[v] {
			n++
		}
	}
	return n
}

// compare fills the row of one identity. anon is the row of the anonymous request,
// nil for that one. A path that everyone gets proves nothing about an account.
func (g *graphqlProbe) compare(row *graphqlActor, mine map[string]map[string]bool, reply graphqlReply, anon *graphqlActor) {
	row.Codes = reply.codes()
	unknown := slices.ContainsFunc(reply.faults, func(f graphqlFault) bool {
		return graphqlUnknownRe.MatchString(f.code) || graphqlUnknownRe.MatchString(f.text)
	})
	refusal := ""
	switch {
	case len(reply.faults) > 0 && reply.denied():
		refusal = "error_says_denied"
	case len(reply.faults) > 0 && unknown:
		refusal = "error_says_not_found"
	case !reply.graphql() && (reply.denied() || reply.Status == http.StatusNotFound || reply.Status >= 300 && reply.Status < 400):
		refusal = "status_" + strconv.Itoa(reply.Status)
	}
	if reply.data == nil {
		if row.Reasons = []string{"no_data"}; refusal != "" {
			row.Verdict, row.Reasons = "denied", []string{refusal}
		}
		g.likeAnonymous(row, anon)
		return
	}
	got := readGraphQLPaths(reply.data)
	g.out.Actors.Truncated = g.out.Actors.Truncated || got.truncated
	row.Paths, row.same = map[string]int{}, map[string]bool{}
	shown := map[string]bool{}
	judged, same, other := 0, 0, 0
	// How many more paths below a root field have values of the owner than others.
	// Two accounts can share a city or a price by chance.
	shares := map[string]int{}
	open := anon != nil && len(anon.same) == len(mine)
	for path, id := range mine {
		if anon != nil && anon.same[path] && !open {
			row.Paths["public"]++
			continue
		}
		shared := graphqlShared(id, got.values[path])
		root, _, _ := strings.Cut(path, ".")
		state := "missing"
		switch {
		case shared == len(id):
			state = "same"
			same++
			shares[root]++
			row.same[path] = true
			shown[g.document.shownPath(path)] = true
		case shared > 0:
			state = "partly_same"
			shares[root]++
			shown[g.document.shownPath(path)] = true
		case len(got.values[path]) > 0:
			state = "other"
			other++
			shares[root]--
		case graphqlAbove(path, func(p string) bool {
			return slices.ContainsFunc(reply.faults, func(f graphqlFault) bool { return f.path != "" && f.path == p })
		}):
			state = "error"
		case graphqlAbove(path, func(p string) bool { return got.nulls[p] }):
			state = "null"
		}
		row.Paths[state]++
		judged++
	}
	for i, path := range slices.Sorted(maps.Keys(shown)) {
		if i == graphqlMaxShown {
			row.Same = append(row.Same, fmt.Sprintf("... %d more", len(shown)-i))
			break
		}
		row.Same = append(row.Same, clipRunes(path, 100))
	}
	lead := slices.ContainsFunc(slices.Collect(maps.Values(shares)), func(n int) bool { return n > 0 })
	switch {
	case same == judged && (anon == nil || open):
		row.Verdict, row.Reasons = "public", []string{"the_anonymous_request_gets_it"}
	case lead && anon != nil && anon.Verdict == "inconclusive":
		row.Reasons = []string{"same_values", "the_anonymous_answer_is_unclear"}
	case same == judged:
		row.Verdict, row.Reasons = "same_as_owner", []string{"every_compared_path_is_the_same"}
	case lead:
		row.Verdict, row.Reasons = "some_fields_same", []string{"see_same_paths"}
	case other > 0:
		row.Verdict, row.Reasons = "own_data", []string{"other_values_than_the_owner"}
	case refusal != "":
		row.Verdict, row.Reasons = "denied", []string{refusal}
	case len(reply.faults) > 0:
		row.Reasons = []string{"another_error"}
	case row.Paths["null"] > 0:
		row.Verdict, row.Reasons = "denied", []string{"null_instead_of_the_data"}
	default:
		row.Reasons = []string{"none_of_the_paths_in_the_answer"}
	}
	g.likeAnonymous(row, anon)
}

// likeAnonymous marks a refusal that reads as the anonymous one: the session of the
// account may be dead, which looks like working access control.
func (g *graphqlProbe) likeAnonymous(row, anon *graphqlActor) {
	if anon != nil && row.Verdict == "denied" && anon.Verdict == "denied" && slices.Equal(row.Reasons, anon.Reasons) && slices.Equal(row.Codes, anon.Codes) {
		row.Reasons = append(slices.Clone(row.Reasons), "like_anonymous")
	}
}

// graphqlAbove reports whether a path or one that holds it has a property.
func graphqlAbove(path string, has func(string) bool) bool {
	for path != "" {
		if has(path) {
			return true
		}
		if strings.HasSuffix(path, "[]") {
			path = path[:len(path)-2]
		} else {
			path = path[:max(strings.LastIndexByte(path, '.'), 0)]
		}
	}
	return false
}
