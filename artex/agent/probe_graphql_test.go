package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

// graphqlShop is a small GraphQL server. It reads documents with a parser of its
// own and reports a problem when the tool sends what it never should.
type graphqlShop struct {
	*matrixRun
	url  string
	mu   sync.Mutex
	c    graphqlShopConfig
	seen []string // method, who and the first part of the document, one per request
	bad  []string
	runs int
}

type graphqlShopConfig struct {
	introspection  string // "" is open; off, type or session
	suggest        func(field string, known []string) string
	masked         bool // no error names the field
	aliases, depth int  // the most that is accepted, 0 is any number
	batch          int
	batchFirstOnly bool
	ignoreInclude  bool
	errorStatus    int
	page           func(w http.ResponseWriter, n int, query string) bool // answers instead of GraphQL
	needsLogin     bool
	persistedOnly  string // the only document that is served
	loop           string // the type that User.orders leads to, Order by default
	extraFields    int
	bobIsDead      bool
	owned          bool // orders are only shown to their customer
	ownedNull      bool // and refused without an error
	ownedStatus    int  // and refused with this status and no data
	mailForAll     bool // the mail of an account is shown to anyone
	getOnly        bool
}

type graphqlShopField struct {
	name, args, kind string // kind: T, [T] or T!
}

func (c graphqlShopConfig) schema() map[string][]graphqlShopField {
	loop := c.loop
	if loop == "" {
		loop = "Order"
	}
	s := map[string][]graphqlShopField{
		"Query": {{"order", "id: ID!", "Order"}, {"orders", "", "[Order]"}, {"me", "", "User"}, {"news", "", "[News]"}, {"version", "", "String"}, {"secrets", "", "Vault"}, {"tick", "", "Int"}, {"queue", "", "[News]"}},
		"Order": {{"id", "", "ID!"}, {"number", "", "String"}, {"paid", "", "Boolean"}, {"state", "", "State"}, {"customer", "", "User!"}},
		"User":  {{"id", "", "ID!"}, {"name", "", "String"}, {"email", "", "String"}, {"country", "", "String"}, {"orders", "", "[" + loop + "!]!"}},
		"News":  {{"title", "", "String"}, {"story", "", "String"}},
		"Vault": {{"attributes", "", "JSON"}, {"on", "", "Boolean"}},
	}
	for i := range c.extraFields {
		s["Query"] = append(s["Query"], graphqlShopField{fmt.Sprintf("extra%03d_%s", i, strings.Repeat("y", 90)), "id: ID!", "String"})
	}
	return s
}

func newGraphQLShop(t *testing.T, c graphqlShopConfig) *graphqlShop {
	t.Helper()
	s := &graphqlShop{matrixRun: newMatrixRun(t), c: c}
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(func() {
		srv.Close()
		for _, b := range s.bad {
			t.Error(b)
		}
	})
	s.url = srv.URL + "/graphql"
	return s
}

type graphqlShopSelection struct {
	alias, name string
	args        map[string]string
	off         bool // @include(if:false)
	sub         []graphqlShopSelection
}

var graphqlShopTokenRe = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|[_A-Za-z][_0-9A-Za-z]*|[0-9]+|\S`)

// parseGraphQLShop returns nil for a document that is not one query.
func parseGraphQLShop(query string, variables map[string]any) (sel []graphqlShopSelection, mutation bool) {
	tokens := graphqlShopTokenRe.FindAllString(strings.ReplaceAll(query, ",", " "), -1)
	if len(tokens) > 0 && (tokens[0] == "mutation" || tokens[0] == "subscription") {
		return nil, true
	}
	if i := slices.Index(tokens, "{"); i >= 0 {
		tokens = tokens[i:]
	}
	next := func() string {
		if len(tokens) == 0 {
			return ""
		}
		t := tokens[0]
		tokens = tokens[1:]
		return t
	}
	args := func() map[string]string {
		out := map[string]string{}
		if len(tokens) == 0 || tokens[0] != "(" {
			return out
		}
		next()
		for len(tokens) > 0 && tokens[0] != ")" {
			name := next()
			next() // :
			v := next()
			if v == "$" {
				v = fmt.Sprint(variables[next()])
			}
			out[name] = strings.Trim(v, `"`)
		}
		next()
		return out
	}
	broken := false
	var set func() []graphqlShopSelection
	set = func() []graphqlShopSelection {
		next() // {
		out := []graphqlShopSelection{}
		for len(tokens) > 0 && tokens[0] != "}" {
			f := graphqlShopSelection{name: next()}
			f.alias = f.name
			if len(tokens) > 0 && tokens[0] == ":" {
				next()
				f.name = next()
			}
			f.args = args()
			for len(tokens) > 0 && tokens[0] == "@" {
				next()
				f.off = next() == "include" && args()["if"] == "false"
			}
			if len(tokens) > 0 && tokens[0] == "{" {
				f.sub = set()
			}
			out = append(out, f)
		}
		broken = broken || next() != "}"
		return out
	}
	if len(tokens) == 0 || tokens[0] != "{" {
		return nil, false
	}
	if sel = set(); broken || len(tokens) > 0 {
		return nil, false
	}
	return sel, false
}

func (s *graphqlShop) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	who := "anon"
	switch {
	case strings.Contains(r.Header.Get("Cookie"), aliceSession):
		who = "alice"
	case strings.Contains(r.Header.Get("Cookie"), bobSession) && !s.c.bobIsDead:
		who = "bob"
	case r.Header.Get("Authorization") == "Bearer "+adminToken:
		who = "admin"
	}
	type request struct {
		Query         string
		OperationName string
		Variables     map[string]any
	}
	var one request
	var batch []request
	switch {
	case r.Method == http.MethodGet:
		one.Query = r.URL.Query().Get("query")
		json.Unmarshal([]byte(r.URL.Query().Get("variables")), &one.Variables)
	case strings.Contains(r.Header.Get("Content-Type"), "form-urlencoded"):
		v, _ := parseForm(string(raw))
		one.Query = v["query"]
		json.Unmarshal([]byte(v["variables"]), &one.Variables)
	case json.Unmarshal(raw, &batch) == nil:
	default:
		json.Unmarshal(raw, &one)
	}
	first := one.Query
	if batch != nil {
		first = fmt.Sprintf("batch of %d", len(batch))
	}
	s.seen = append(s.seen, r.Method+" "+who+" "+first[:min(len(first), 40)])
	s.runs++
	if s.c.page != nil && s.c.page(w, s.runs, first) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if s.c.getOnly && r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if batch == nil {
		status, body := s.answer(who, one.Query, one.Variables)
		w.WriteHeader(status)
		fmt.Fprint(w, body)
		return
	}
	if len(batch) > s.c.batch {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"errors":[{"message":"Batches are limited"}]}`)
		return
	}
	var out []string
	for _, b := range batch {
		_, body := s.answer(who, b.Query, b.Variables)
		out = append(out, body)
	}
	if s.c.batchFirstOnly {
		fmt.Fprint(w, out[0])
		return
	}
	fmt.Fprint(w, "["+strings.Join(out, ",")+"]")
}

func parseForm(s string) (map[string]string, error) {
	r, err := http.NewRequest(http.MethodGet, "http://form.test/?"+s, nil)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range r.URL.Query() {
		out[k] = v[0]
	}
	return out, nil
}

// answer runs one document.
func (s *graphqlShop) answer(who, query string, variables map[string]any) (int, string) {
	schema := s.c.schema()
	fail := func(message, code string) (int, string) {
		b, _ := json.Marshal(map[string]any{"errors": []any{map[string]any{"message": message, "extensions": map[string]any{"code": code}}}})
		status := s.c.errorStatus
		if status == 0 {
			status = http.StatusOK
		}
		return status, string(b)
	}
	if s.c.needsLogin && who == "anon" {
		return fail("You must be logged in", "UNAUTHENTICATED")
	}
	if s.c.persistedOnly != "" && query != s.c.persistedOnly {
		return fail("Only known operations run here", "UNKNOWN_OPERATION")
	}
	set, mutation := parseGraphQLShop(query, variables)
	if mutation {
		s.bad = append(s.bad, "the tool sent "+query)
	}
	if set == nil {
		return fail("Syntax Error: Expected Name, found <EOF>.", "GRAPHQL_PARSE_FAILED")
	}
	if s.c.aliases > 0 && len(set) > s.c.aliases {
		return fail(fmt.Sprintf("Too many aliases, at most %d", s.c.aliases), "ALIASES")
	}
	resolved := 0
	var errs []any
	message := ""
	var run func(kind string, set []graphqlShopSelection, parent map[string]any, path []any, depth int, live bool) map[string]any
	run = func(kind string, set []graphqlShopSelection, parent map[string]any, path []any, depth int, live bool) map[string]any {
		out := map[string]any{}
		for _, f := range set {
			if f.name == "__typename" {
				out[f.alias] = kind
				continue
			}
			i := slices.IndexFunc(schema[kind], func(d graphqlShopField) bool { return d.name == f.name })
			if i < 0 {
				message = fmt.Sprintf("Cannot query field \"%s\" on type \"%s\".", f.name, kind)
				if s.c.suggest != nil {
					names := []string{}
					for _, d := range schema[kind] {
						names = append(names, d.name)
					}
					message = s.c.suggest(f.name, names)
				}
				continue
			}
			if schema[kind][i].args != "" && f.args["id"] == "" {
				message = "Argument \"id\" is required"
			}
			on := live && (!f.off || s.c.ignoreInclude)
			inner := strings.Trim(schema[kind][i].kind, "[]!")
			if s.c.depth > 0 && depth > s.c.depth {
				message = fmt.Sprintf("Query is too deep, at most %d", s.c.depth)
			}
			if on {
				if resolved++; depth > 4 && !s.c.ignoreInclude {
					s.bad = append(s.bad, "a deep field is resolved: "+query)
				}
			}
			var v any
			if on {
				v = s.resolve(who, f, parent)
			}
			at := append(slices.Clone(path), f.alias)
			if err, ok := v.(error); ok {
				errs = append(errs, map[string]any{"message": err.Error(), "path": at, "extensions": map[string]any{"code": "FORBIDDEN"}})
				v = nil
			}
			if s.c.ignoreInclude && depth > 5 {
				v = nil
			}
			if f.sub != nil && inner != "JSON" {
				switch x := v.(type) {
				case map[string]any:
					v = run(inner, f.sub, x, at, depth+1, on)
				case []map[string]any:
					list := []any{}
					for i, e := range x {
						list = append(list, run(inner, f.sub, e, append(slices.Clone(at), i), depth+1, on))
					}
					v = list
				default:
					run(inner, f.sub, nil, at, depth+1, false) // validation only
				}
			}
			if on || !f.off {
				out[f.alias] = v
			}
		}
		return out
	}
	if set[0].name == "__schema" || set[0].name == "__type" {
		closed := s.c.introspection == "off" || s.c.introspection == "type" && set[0].name == "__schema" || s.c.introspection == "session" && who == "anon"
		if closed {
			return fail("GraphQL introspection is not allowed", "GRAPHQL_VALIDATION_FAILED")
		}
		return http.StatusOK, s.describe(schema, set[0])
	}
	data := run("Query", set, nil, nil, 1, true)
	if message != "" {
		if s.c.masked {
			message = "Invalid request"
		}
		return fail(message, "GRAPHQL_VALIDATION_FAILED")
	}
	if len(errs) > 0 && s.c.ownedStatus != 0 {
		b, _ := json.Marshal(map[string]any{"data": nil, "errors": errs})
		return s.c.ownedStatus, string(b)
	}
	body := map[string]any{"data": data}
	if len(errs) > 0 {
		body["errors"] = errs
	}
	b, _ := json.Marshal(body)
	return http.StatusOK, string(b)
}

func (s *graphqlShop) describe(schema map[string][]graphqlShopField, f graphqlShopSelection) string {
	if f.name == "__schema" {
		return `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"subscriptionType":null,"types":[{"name":"Query"},{"name":"Order"},{"name":"User"}]}}}`
	}
	fields, ok := schema[f.args["name"]]
	if f.args["name"] == "Mutation" {
		fields, ok = []graphqlShopField{{"cancelOrder", "id: ID!", "Order"}}, true
	}
	if !ok {
		return `{"data":{"__type":null}}`
	}
	var ref func(kind string) string
	ref = func(kind string) string {
		switch {
		case strings.HasSuffix(kind, "!"):
			return `{"kind":"NON_NULL","name":null,"ofType":` + ref(kind[:len(kind)-1]) + `}`
		case strings.HasPrefix(kind, "["):
			return `{"kind":"LIST","name":null,"ofType":` + ref(kind[1:len(kind)-1]) + `}`
		}
		of := "SCALAR"
		if schema[kind] != nil {
			of = "OBJECT"
		}
		return `{"kind":"` + of + `","name":"` + kind + `","ofType":null}`
	}
	var out []string
	for _, d := range fields {
		args := ""
		if name, kind, ok := strings.Cut(d.args, ": "); ok {
			args = `{"name":"` + name + `","defaultValue":null,"type":` + ref(kind) + `}`
		}
		out = append(out, fmt.Sprintf(`{"name":"%s","isDeprecated":%t,"args":[%s],"type":%s}`, d.name, d.name == "news", args, ref(d.kind)))
	}
	return `{"data":{"__type":{"name":"` + f.args["name"] + `","fields":[` + strings.Join(out, ",") + `]}}}`
}

func (s *graphqlShop) resolve(who string, f graphqlShopSelection, parent map[string]any) any {
	users := map[string]map[string]any{
		"alice": {"id": "u-1001", "name": "Alice Miller", "email": "alice@shop.test", "login": "alice", "country": "Germany"},
		"bob":   {"id": "u-1002", "name": "Bob Baker", "email": "bob@shop.test", "login": "bob", "country": "Germany"},
		"admin": {"id": "u-1003", "name": "Ada Admin", "email": "ada@shop.test", "login": "admin", "country": "Austria"},
	}
	order := func(id, customer string) map[string]any {
		return map[string]any{"id": id, "number": "INV-" + id, "paid": true, "state": "SHIPPED", "customer": users[customer]}
	}
	refused := fmt.Errorf("You do not have permission")
	switch f.name {
	case "version":
		return "2.4.1-b7"
	case "tick":
		return 100000 + s.runs
	case "queue":
		list := []map[string]any{}
		for i := range 20 - s.runs {
			list = append(list, map[string]any{"title": fmt.Sprintf("Job number %d", i)})
		}
		return list
	case "news":
		return []map[string]any{{"title": "Summer opening hours", "story": "Open until nine"}}
	case "secrets":
		if who == "anon" {
			return refused
		}
		return map[string]any{"attributes": map[string]any{"private-key-of-" + who: "scalar-value-" + who, "shared-key": "the same for all"}, "on": true}
	case "me":
		if who == "anon" {
			return nil
		}
		return users[who]
	case "order":
		switch {
		case who == "anon", s.c.owned && who != "alice":
			if s.c.ownedNull {
				return nil
			}
			return refused
		}
		return order(f.args["id"], "alice")
	case "orders":
		if parent != nil {
			return []map[string]any{order("5001", fmt.Sprint(parent["login"]))}
		}
		switch who {
		case "anon":
			return refused
		case "alice":
			return []map[string]any{order("5001", "alice"), order("5002", "alice")}
		case "bob":
			if s.c.owned {
				return []map[string]any{}
			}
			return []map[string]any{order("5002", "alice"), order("5003", "bob")}
		}
		return []map[string]any{order("5001", "alice"), order("5002", "alice"), order("5003", "bob")}
	case "email":
		if !s.c.mailForAll && parent["login"] != who {
			return refused
		}
	}
	return parent[f.name]
}

// try calls the tool and checks what holds for every call.
func (s *graphqlShop) try(in map[string]any) (graphqlOutput, string) {
	s.t.Helper()
	s.mu.Lock()
	s.seen, s.runs = nil, 0
	s.mu.Unlock()
	raw, _ := json.Marshal(in)
	res, err := NewToolSet(nil, "worker").verifyGraphQLTool().Call(s.ctx, raw, &actool.ToolContext{})
	if err != nil {
		s.t.Fatal(err)
	}
	text := res.Flatten()
	for _, secret := range []string{aliceSession, bobSession, adminToken, "@shop.test", "Miller", "Baker", "INV-", "u-100", "private-key-of", "scalar-value-"} {
		if strings.Contains(text, secret) {
			s.t.Errorf("the result holds %q", secret)
		}
	}
	var out graphqlOutput
	if res.IsError {
		return out, text
	}
	_, body, framed := strings.Cut(text, "field="+verifyGraphQLTool+"]]\n")
	body, _, closed := strings.Cut(body, "\n"+dataClosePrefix)
	if !framed || !closed || json.Unmarshal([]byte(body), &out) != nil {
		s.t.Fatalf("the result is not JSON in a data envelope: %s", text)
	}
	if out.RequestsSent != len(s.requests()) || out.RequestsSent > graphqlMaxRequests {
		s.t.Errorf("%d requests sent, the target saw %d", out.RequestsSent, len(s.requests()))
	}
	return out, body
}

func (s *graphqlShop) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

func graphqlBody(query string, variables map[string]any) string {
	b, _ := json.Marshal(map[string]any{"query": query, "variables": variables})
	return string(b)
}

func (s *graphqlShop) query(query string, variables map[string]any) string {
	s.t.Helper()
	return s.record("POST", s.url, graphqlBody(query, variables), session(aliceSession), wire.Header{Name: "Content-Type", Value: "application/json"})
}

func graphqlTestActors(labels ...string) []any {
	headers := map[string]wire.Header{"bob": session(bobSession), "admin": {Name: "Authorization", Value: "Bearer " + adminToken}, "twin": session(aliceSession)}
	var out []any
	for _, l := range labels {
		out = append(out, map[string]any{"label": l, "headers": []wire.Header{headers[l]}})
	}
	return out
}

func (o graphqlOutput) limits() string {
	var out []string
	for _, l := range o.Limits {
		out = append(out, fmt.Sprintf("%s=%s/%d", l.Kind, l.Verdict, l.At))
	}
	return strings.Join(out, " ")
}

func (o graphqlOutput) actors() string {
	if o.Actors == nil {
		return "none"
	}
	out := []string{}
	for _, r := range o.Actors.Rows {
		out = append(out, r.Actor+"="+r.Verdict)
	}
	return strings.Join(out, " ")
}

func (o graphqlOutput) introspection() string {
	var out []string
	for _, i := range o.Introspection {
		out = append(out, i.As+"="+i.Verdict)
	}
	return strings.Join(out, " ")
}

const graphqlOrderQuery = `query Order($id: ID!) { order(id: $id) { id number customer { name email } } }`

func TestVerifyGraphQL(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{batch: 100, mailForAll: true, introspection: "session"})
	id := s.query(graphqlOrderQuery, map[string]any{"id": "5001"})
	before := len(s.tr.exchanges)
	out, text := s.try(map[string]any{"exchange_id": id, "actors": graphqlTestActors("bob")})
	if out.Endpoint.GraphQL != "yes" || len(out.Endpoint.Answers) != 2 || out.introspection() != "session=open anon=refused" ||
		out.Suggestions.Verdict != "no_suggestions" || out.actors() != "anon=denied bob=same_as_owner" ||
		out.limits() != "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=not_limited_up_to/40" || len(out.NotChecked) != 0 || out.Stopped != "" {
		t.Fatal(text)
	}
	mine := out.Introspection[0]
	if mine.Types != 3 || mine.Query.Type != "Query" || mine.Query.Total != 8 || mine.Mutation.Total != 1 ||
		!slices.Equal(mine.Query.Fields[:4], []string{"order(id: ID!): Order", "orders: [Order]", "me: User", "news: [News] deprecated"}) ||
		!slices.Equal(mine.Mutation.Fields, []string{"cancelOrder(id: ID!): Order"}) {
		t.Errorf("introspection: %+v %+v", mine.Query, mine.Mutation)
	}
	bob := out.Actors.Rows[1]
	// The id is part of the request, so it is no evidence and is not compared.
	if out.Actors.Compared != 3 || bob.Paths["same"] != 3 || !slices.Equal(bob.Same, []string{"order.customer.email", "order.customer.name", "order.number"}) {
		t.Errorf("bob: %+v", bob)
	}
	if len(out.Controls) != 2 || out.Controls[0].ExchangeID == "" {
		t.Errorf("controls: %+v", out.Controls)
	}
	// Every request is recorded for the task, and those that the verdicts name exist.
	if got := len(s.tr.exchanges) - before; got != out.RequestsSent || got != 24 {
		t.Errorf("%d requests, %d recorded", out.RequestsSent, got)
	}
	for _, id := range []string{bob.Answer.ExchangeID, out.Actors.Owner[0].ExchangeID, out.Limits[2].Answers[2].ExchangeID} {
		if ok, err := s.tr.ExchangeExistsForTask(t.Context(), 7, id); !ok || err != nil {
			t.Errorf("exchange %q is not evidence of the task: %v", id, err)
		}
	}
	// The anonymous request carries nothing of the owner.
	x, err := s.tr.AccessExchange(t.Context(), 7, out.Actors.Rows[0].Answer.ExchangeID)
	if h, _ := json.Marshal(x.Headers); err != nil || strings.Contains(string(h), "Cookie") || !strings.Contains(string(x.Body), `"variables":{"id":"5001"}`) {
		t.Errorf("anonymous request: %v %s %s", err, h, x.Body)
	}
	// The same input gives the same bytes, but for the ids of the exchanges, and an
	// account can also be given by a request that it sent.
	ids := regexp.MustCompile(`"exchange_id":"[^"]*"`)
	sent := s.record("GET", s.url, "", session(bobSession), wire.Header{Name: "X-Page", Value: "only-of-bob"})
	out, again := s.try(map[string]any{"exchange_id": id, "actors": []any{map[string]any{"label": " bob ", "exchange_id": sent}}})
	if ids.ReplaceAllString(text, "") != ids.ReplaceAllString(again, "") {
		t.Fatalf("another result:\n%s\n%s", text, again)
	}
	// Of that request only the credentials count.
	x, err = s.tr.AccessExchange(t.Context(), 7, out.Actors.Rows[1].Answer.ExchangeID)
	if h, _ := json.Marshal(x.Headers); err != nil || !strings.Contains(string(h), bobSession) || strings.Contains(string(h), "only-of-bob") {
		t.Errorf("request of bob: %v %s", err, h)
	}
}

func TestVerifyGraphQLEndpoint(t *testing.T) {
	page := func(status int, body string) func(http.ResponseWriter, int, string) bool {
		return func(w http.ResponseWriter, _ int, _ string) bool {
			w.WriteHeader(status)
			fmt.Fprint(w, body)
			return true
		}
	}
	for name, c := range map[string]struct {
		config       graphqlShopConfig
		want, reason string
		sent         int
	}{
		"html":         {graphqlShopConfig{page: page(200, "<html>Welcome</html>")}, "no", "no_graphql_answer", 3},
		"json":         {graphqlShopConfig{page: page(200, `{"data":{"items":[1]}}`)}, "no", "no_graphql_answer", 3},
		"too large":    {graphqlShopConfig{page: page(200, `{"data":{"__typename":"Query"}}`+strings.Repeat(" ", 1<<20))}, "unclear", "no_complete_answer", 3},
		"not found":    {graphqlShopConfig{page: page(404, "")}, "no", "no_graphql_answer", 3},
		"static":       {graphqlShopConfig{page: page(200, `{"data":{"__typename":"Query"}}`)}, "unclear", "same_answer_for_any_document", 3},
		"no name":      {graphqlShopConfig{page: page(200, `{"data":{"__typename":"a b"}}`)}, "no", "no_graphql_answer", 3},
		"any error":    {graphqlShopConfig{page: page(400, `{"errors":[{"message":"name is missing, expected a text"}]}`)}, "unclear", "same_error_for_any_document", 3},
		"login page":   {graphqlShopConfig{page: page(401, "")}, "unclear", "access_refused", 3},
		"redirect":     {graphqlShopConfig{page: page(302, "")}, "unclear", "status_302", 3},
		"server error": {graphqlShopConfig{page: page(502, "")}, "unclear", "status_502", 3},
		"login error":  {graphqlShopConfig{needsLogin: true, errorStatus: 401}, "unclear", "access_refused", 3},
		"changes":      {graphqlShopConfig{page: func(w http.ResponseWriter, n int, _ string) bool { return n == 2 && page(200, "")(w, n, "") }}, "unclear", "the_answer_changes_by_itself", 3},
		"refuses others": {graphqlShopConfig{page: func(w http.ResponseWriter, n int, _ string) bool {
			return n < 3 && page(400, `{"errors":[{"message":"Not in the list"}]}`)(w, n, "")
		}}, "yes", "it_parses_documents_and_refuses_this_one", 3},
		"errors with 400": {graphqlShopConfig{errorStatus: 400}, "yes", "typename_answered", 5},
	} {
		s := newGraphQLShop(t, c.config)
		// Without a session, so that a server that wants a login refuses.
		out, text := s.try(map[string]any{"request": map[string]any{"url": s.url + "?tab=1"}, "checks": []string{"suggestions"}})
		if out.Endpoint.GraphQL != c.want || out.Endpoint.Reason != c.reason || out.RequestsSent < c.sent || c.sent == 3 && out.RequestsSent != 3 {
			t.Errorf("%s: %s", name, text)
		}
		if c.sent == 3 && !slices.Contains(out.NotChecked, "suggestions: the endpoint gave no data for {__typename}") {
			t.Errorf("%s: not checked %q", name, out.NotChecked)
		}
	}
}

// Nothing else is sent to a page that is no GraphQL endpoint.
func TestVerifyGraphQLStopsWithoutAnEndpoint(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{page: func(w http.ResponseWriter, _ int, _ string) bool { fmt.Fprint(w, "<html>"); return true }})
	in := map[string]any{"request": map[string]any{"url": s.url, "body": graphqlBody("{me{name}}", nil), "headers": []wire.Header{session(aliceSession)}}, "actors": graphqlTestActors("bob")}
	out, text := s.try(in)
	if out.RequestsSent != 3 || len(out.NotChecked) != 4 || out.Actors != nil || out.Limits != nil || out.Introspection != nil || out.Suggestions != nil {
		t.Error(text)
	}
	// A session in the path would go out with every other identity.
	s.c.page = nil
	in["request"].(map[string]any)["url"] = s.url + "/" + aliceSession
	if out, text = s.try(in); out.introspection() != "session=open anon=inconclusive" || out.actors() != "anon=inconclusive bob=inconclusive" ||
		!slices.Contains(out.NotChecked, "actors: bob: credential_in_url") || !slices.Contains(out.NotChecked, "introspection as anon: __schema: credential_in_url") {
		t.Error(text)
	}
	if i := slices.IndexFunc(s.requests(), func(r string) bool { return !strings.Contains(r, " alice ") }); i >= 0 {
		t.Errorf("target saw %v", s.requests())
	}
}

func TestVerifyGraphQLIntrospection(t *testing.T) {
	for mode, want := range map[string]string{"": "session=open anon=open", "off": "session=refused anon=refused", "type": "session=partial anon=partial", "session": "session=open anon=refused"} {
		for _, status := range []int{0, 400} {
			s := newGraphQLShop(t, graphqlShopConfig{introspection: mode, errorStatus: status})
			out, text := s.try(map[string]any{"request": map[string]any{"url": s.url, "headers": []wire.Header{session(aliceSession)}}, "checks": []string{"introspection"}})
			if out.introspection() != want {
				t.Errorf("%q: %s, want %s", mode, out.introspection(), want)
			}
			if refused := strings.Contains(text, "introspection is not allowed"); refused != (mode != "") {
				t.Errorf("%q: %s", mode, text)
			}
			if mode == "type" && (out.Introspection[0].Query.Total != 8 || out.Introspection[0].Mutation == nil || out.Introspection[1].Query.Fields != nil) {
				t.Errorf("partial: %s", text)
			}
		}
	}
	// A server that breaks on the question says nothing about it.
	s := newGraphQLShop(t, graphqlShopConfig{page: func(w http.ResponseWriter, _ int, query string) bool {
		if strings.Contains(query, "{__schema") || strings.Contains(query, "{__type(") {
			http.Error(w, `{"errors":[{"message":"Internal error"}]}`, 500)
			return true
		}
		return false
	}})
	out, text := s.try(map[string]any{"request": map[string]any{"url": s.url}, "checks": []string{"introspection", "limits"}})
	if out.introspection() != "anon=inconclusive" || out.Limits[2].Reason != "it_needs_introspection" {
		t.Error(text)
	}
}

// The result stays below the size at which the harness cuts, whatever the target says.
func TestVerifyGraphQLLargeAnswers(t *testing.T) {
	long := strings.Repeat("\u00fc\U0001F600 ", 400)
	s := newGraphQLShop(t, graphqlShopConfig{extraFields: 900, batch: 1, aliases: 1, mailForAll: true, suggest: func(string, []string) string { return long }})
	var fields []string
	for i := range 60 {
		fields = append(fields, fmt.Sprintf("a%02d_%s: number", i, strings.Repeat("x", 90)))
	}
	id := s.query("{ orders { "+strings.Join(fields, " ")+" } }", nil)
	out, text := s.try(map[string]any{"exchange_id": id, "actors": graphqlTestActors("bob", "admin")})
	if q := out.Introspection[0].Query; q.Total != 908 || !strings.HasSuffix(q.Fields[len(q.Fields)-1], "...") {
		t.Errorf("%d fields, %d shown", q.Total, len(q.Fields))
	} else if b, _ := json.Marshal(q.Fields); len(b) > graphqlFieldBytes+1 || len(b) < graphqlFieldBytes-120 {
		t.Errorf("%d bytes of fields", len(b))
	}
	if admin := out.Actors.Rows[2]; admin.Verdict != "same_as_owner" || len(admin.Same) != graphqlMaxShown+1 || admin.Same[graphqlMaxShown] != "... 45 more" {
		t.Errorf("admin: %+v", admin)
	}
	if len(text) > 25_000 || len([]rune(out.Suggestions.Said)) > graphqlSaid {
		t.Errorf("%d bytes", len(text))
	}
}

func TestVerifyGraphQLSuggestions(t *testing.T) {
	order := []string{"suggestions"}
	for name, c := range map[string]struct {
		config       graphqlShopConfig
		query        string
		want, reason string
		names        string
	}{
		"silent": {graphqlShopConfig{}, "{order(id:1){id}}", "no_suggestions", "the_error_names_no_other_field", ""},
		"masked": {graphqlShopConfig{masked: true}, "{order(id:1){id}}", "no_suggestions", "the_error_names_no_other_field", ""},
		"graphql-js": {graphqlShopConfig{suggest: func(f string, known []string) string {
			if f == "orderx" {
				return `Cannot query field "orderx" on type "Query". Did you mean "order", "orders", or "me"?`
			}
			return `Cannot query field "` + f + `" on type "Query".`
		}}, "{order(id:1){id}}", "suggests_names", "the_error_for_a_misspelled_field_names_others", "me order orders"},
		"always": {graphqlShopConfig{suggest: func(f string, known []string) string { return `Did you mean "order"?` }}, "{order(id:1){id}}", "inconclusive", "a_random_field_gets_the_same_names", ""},
		"other error": {graphqlShopConfig{page: func(w http.ResponseWriter, _ int, q string) bool {
			if q != "{orderx}" {
				return false
			}
			fmt.Fprint(w, `{"errors":[{"message":"Try later","extensions":{"code":"BUSY"}}]}`)
			return true
		}}, "{order(id:1){id}}", "inconclusive", "the_error_does_not_come_from_the_field", ""},
		"error without a code": {graphqlShopConfig{page: func(w http.ResponseWriter, _ int, q string) bool {
			if q != "{orderx}" {
				return false
			}
			fmt.Fprint(w, `{"errors":[{"message":"No field orderx"}]}`)
			return true
		}}, "{order(id:1){id}}", "no_suggestions", "the_error_names_no_other_field", ""},
		// Without the recorded name the first field of the schema is misspelled.
		"schema": {graphqlShopConfig{suggest: func(f string, known []string) string {
			return strings.Replace("Field '"+f+"' doesn't exist (Did you mean `orders`?)", "Did", map[bool]string{true: "Did", false: "Nothing"}[f == "orderx"], 1)
		}}, "{__typename}", "suggests_names", "the_error_for_a_misspelled_field_names_others", "orders"},
		"no known name": {graphqlShopConfig{introspection: "off"}, "{__typename}", "inconclusive", "no_known_field_to_misspell", ""},
	} {
		s := newGraphQLShop(t, c.config)
		out, text := s.try(map[string]any{"request": map[string]any{"url": s.url, "body": graphqlBody(c.query, nil)}, "checks": order})
		if g := out.Suggestions; g.Verdict != c.want || g.Reason != c.reason || strings.Join(g.Names, " ") != c.names {
			t.Errorf("%s: %s", name, text)
		}
	}
}

func TestGraphQLSuggestionWordings(t *testing.T) {
	for text, want := range map[string]string{
		`Cannot query field "usr" on type "Query". Did you mean "user"?`:              "user",
		`Cannot query field 'usr' on type 'Query'. Did you mean 'user' or 'users'?`:   "user users", // graphql-core
		`Cannot query field "a" on type "B". Did you mean "c", "d", or "e"?`:          "c d e",
		"Field 'usr' doesn't exist on type 'Query' (Did you mean `user`?)":            "user", // graphql-ruby
		"The field `usr` does not exist on the type `Query`.":                         "",     // Hot Chocolate
		`Validation error (FieldUndefined@[usr]) : Field 'usr' in type 'Query'`:       "",     // graphql-java
		`Cannot query field "usr" on type "RootQueryType". Did you mean "user"?`:      "user", // Absinthe
		`Did you mean "a b" or "<script>"?`:                                           "",
		`Did you mean "user"? The word "Query" is not one. did you mean "me"? "last"`: "user me",
	} {
		if got := strings.Join(graphqlSuggested(text), " "); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	read := func(body string) graphqlReply {
		r := graphqlReply{answer: traffic.AccessAnswer{Body: []byte(body)}}
		r.read([]string{"hidden_name"})
		return r
	}
	for body, want := range map[string]string{
		`{"errors":[{"message":"x","extensions":{"didYouMean":["user","a b","hidden_name"]}}]}`: "user",
		`{"errors":[{"message":"x","extensions":{"didYouMean":"user"}}]}`:                       "user",
		`{"errors":[{"message":"Did you mean \"hidden_name\" or \"me\"?"}]}`:                    "me",
		`{"errors":[{"message":"x"}]}`:                                                          "",
	} {
		if got := strings.Join(read(body).faults[0].suggests, " "); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
	for _, body := range []string{"", "x", "[]", "[1]", "{}", `{"errors":{"message":"x"}}`, `{"errors":["x",{"message":1}]}`, `{"data":[1]}`, `{"data":{}} x`, `{"data":` + strings.Repeat("[", 20000)} {
		if r := read(body); r.graphql() {
			t.Errorf("%.40s reads as GraphQL", body)
		}
	}
}

func TestVerifyGraphQLLimits(t *testing.T) {
	block := func(part string, status int, body string) func(http.ResponseWriter, int, string) bool {
		return func(w http.ResponseWriter, _ int, query string) bool {
			if !strings.Contains(query, part) {
				return false
			}
			w.WriteHeader(status)
			fmt.Fprint(w, body)
			return true
		}
	}
	for name, c := range map[string]struct {
		config       graphqlShopConfig
		want, reason string // reason of the first limit that has one
	}{
		"limited":            {graphqlShopConfig{aliases: 30, batch: 5, depth: 10}, "aliases=limited/100 batch=limited/10 depth=limited/15", "refused"},
		"small":              {graphqlShopConfig{aliases: 5, batch: 1, depth: 20, errorStatus: 400}, "aliases=limited/20 batch=limited/2 depth=limited/40", "refused"},
		"first of batch":     {graphqlShopConfig{batch: 9, batchFirstOnly: true}, "aliases=not_limited_up_to/100 batch=limited/2 depth=not_limited_up_to/40", "one_answer_for_the_batch"},
		"control refused":    {graphqlShopConfig{batch: 10, depth: 2}, "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=inconclusive/0", "the_smallest_document_fails_too"},
		"filter":             {graphqlShopConfig{batch: 10, page: block("{a0:__typename a1:", 403, "Request blocked")}, "aliases=inconclusive/0 batch=not_limited_up_to/10 depth=not_limited_up_to/40", "a_filter_answered"},
		"breaks":             {graphqlShopConfig{batch: 10, page: block("batch of 10", 500, `{"errors":[{"message":"x"}]}`)}, "aliases=not_limited_up_to/100 batch=inconclusive/0 depth=not_limited_up_to/40", "unexpected_answer"},
		"fewer answers":      {graphqlShopConfig{batch: 10, page: block("batch of 10", 200, `[{"data":{"__typename":"Query"}}]`)}, "aliases=not_limited_up_to/100 batch=inconclusive/0 depth=not_limited_up_to/40", "unexpected_answer"},
		"errors in a list":   {graphqlShopConfig{batch: 10, page: block("batch of 10", 200, `[{"errors":[{"message":"x"}]}]`)}, "aliases=not_limited_up_to/100 batch=limited/10 depth=not_limited_up_to/40", "refused"},
		"error next to data": {graphqlShopConfig{batch: 10, page: block("@include", 200, `{"data":{"__typename":"Query"},"errors":[{"message":"x"}]}`)}, "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=inconclusive/0", "the_smallest_document_fails_too"},
		"include ignored":    {graphqlShopConfig{batch: 10, ignoreInclude: true}, "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=inconclusive/0", "the_server_ignores_include"},
		"closed":             {graphqlShopConfig{batch: 10, introspection: "off"}, "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=not_checked/0", "it_needs_introspection"},
		"no loop":            {graphqlShopConfig{batch: 10, loop: "News"}, "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=not_checked/0", "no_loop_of_object_fields_found"},
	} {
		s := newGraphQLShop(t, c.config)
		out, text := s.try(map[string]any{"request": map[string]any{"url": s.url}, "checks": []string{"limits"}})
		reason := ""
		for _, l := range out.Limits {
			if reason == "" {
				reason = l.Reason
			}
		}
		if name == "no loop" && out.RequestsSent != 3+3+3+2+graphqlMaxTypes {
			t.Errorf("%d requests to look for a loop", out.RequestsSent)
		}
		if out.limits() != c.want || reason != c.reason || out.Introspection != nil {
			t.Errorf("%s: %s, want %s: %s", name, out.limits(), c.want, text)
		}
	}
	s := newGraphQLShop(t, graphqlShopConfig{aliases: 30})
	if out, text := s.try(map[string]any{"request": map[string]any{"url": s.url}, "checks": []string{"limits"}}); out.Limits[0].Said != "Too many aliases, at most 30" || out.Limits[1].Said != "Batches are limited" {
		t.Error(text)
	}
}

func TestVerifyGraphQLActors(t *testing.T) {
	order := map[string]any{"id": "5001"}
	for name, c := range map[string]struct {
		config graphqlShopConfig
		query  string
		vars   map[string]any
		want   string
		check  func(o graphqlOutput) bool
	}{
		"missing check": {graphqlShopConfig{mailForAll: true}, graphqlOrderQuery, order, "anon=denied bob=same_as_owner admin=same_as_owner", nil},
		"one field checked": {graphqlShopConfig{}, graphqlOrderQuery, order, "anon=denied bob=some_fields_same admin=some_fields_same", func(o graphqlOutput) bool {
			r := o.Actors.Rows[1]
			return slices.Equal(r.Same, []string{"order.customer.name", "order.number"}) && r.Paths["error"] == 1 && slices.Equal(r.Codes, []string{"FORBIDDEN"})
		}},
		"checked with an error": {graphqlShopConfig{owned: true}, graphqlOrderQuery, order, "anon=denied bob=denied admin=denied", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[1].Reasons, []string{"error_says_denied", "like_anonymous"}) && o.Actors.Rows[1].Paths["error"] == 3
		}},
		"checked with null": {graphqlShopConfig{owned: true, ownedNull: true}, graphqlOrderQuery, order, "anon=denied bob=denied admin=denied", func(o graphqlOutput) bool {
			return o.Actors.Rows[1].Reasons[0] == "null_instead_of_the_data" && o.Actors.Rows[1].Paths["null"] == 3
		}},
		"checked with 403": {graphqlShopConfig{owned: true, ownedStatus: 403}, graphqlOrderQuery, order, "anon=denied bob=denied admin=denied", nil},
		"own data":         {graphqlShopConfig{}, `{ me { id name email } }`, nil, "anon=denied bob=own_data admin=own_data", nil},
		// Two accounts can share a value: the other fields of the object tell them apart.
		"own data with a shared value": {graphqlShopConfig{}, `{ me { id name country } }`, nil, "anon=denied bob=own_data admin=own_data", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[1].Same, []string{"me.country"}) && len(o.Actors.Rows[2].Same) == 0
		}},
		"as many shared as other values": {graphqlShopConfig{}, `{ me { name country } }`, nil, "anon=denied bob=own_data admin=own_data", nil},
		"foreign object next to own data": {graphqlShopConfig{}, `{ order(id: 5001) { number } me { id name email } }`, nil, "anon=denied bob=some_fields_same admin=some_fields_same", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[1].Same, []string{"order.number"}) && o.Actors.Rows[1].Paths["other"] == 3
		}},
		"public": {graphqlShopConfig{}, `{ news { title story } }`, nil, "anon=public bob=public admin=public", nil},
		"public next to own data": {graphqlShopConfig{}, `{ news { title } me { name } }`, nil, "anon=some_fields_same bob=own_data admin=own_data", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[0].Same, []string{"news[].title"}) && o.Actors.Rows[1].Paths["public"] == 1 && o.Actors.Rows[1].Paths["other"] == 1
		}},
		"lists overlap": {graphqlShopConfig{}, `{ orders { number } }`, nil, "anon=denied bob=some_fields_same admin=same_as_owner", func(o graphqlOutput) bool {
			return o.Actors.Rows[1].Paths["partly_same"] == 1 && slices.Equal(o.Actors.Rows[1].Same, []string{"orders[].number"})
		}},
		"empty list": {graphqlShopConfig{owned: true}, `{ orders { number } }`, nil, "anon=denied bob=inconclusive admin=same_as_owner", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[1].Reasons, []string{"none_of_the_paths_in_the_answer"})
		}},
		// Constants, enums, booleans and what the request holds are the same for everyone.
		"only constants": {graphqlShopConfig{}, `{ order(id: "5001") { kindOf: __typename id paid state } }`, nil, "", func(o graphqlOutput) bool {
			return o.Actors.Reason == "the_owner_got_no_value_that_tells_objects_apart" && len(o.Actors.Owner) == 2
		}},
		"only changing values": {graphqlShopConfig{}, `{ tick }`, nil, "", func(o graphqlOutput) bool {
			return o.Actors.Changing == 1 && o.Actors.Compared == 0
		}},
		"shorter list": {graphqlShopConfig{}, `{ queue { title } }`, nil, "", func(o graphqlOutput) bool {
			return o.Actors.Changing == 1 && o.Actors.Compared == 0
		}},
		"changing value aside": {graphqlShopConfig{}, `{ tick me { name } }`, nil, "anon=denied bob=own_data admin=own_data", func(o graphqlOutput) bool {
			return o.Actors.Changing == 1 && o.Actors.Compared == 1
		}},
		"owner refused": {graphqlShopConfig{}, `{ nothing }`, nil, "", func(o graphqlOutput) bool { return o.Actors.Reason == "the_owner_got_no_data" }},
		"dead session": {graphqlShopConfig{bobIsDead: true}, `{ me { name } }`, nil, "anon=denied bob=denied admin=own_data", func(o graphqlOutput) bool {
			return slices.Contains(o.Actors.Rows[1].Reasons, "like_anonymous")
		}},
		// The keys of a JSON scalar can be private: only names of the document are shown.
		"keys of a scalar": {graphqlShopConfig{}, `{ secrets { attributes } }`, nil, "anon=denied bob=some_fields_same admin=some_fields_same", func(o graphqlOutput) bool {
			return slices.Equal(o.Actors.Rows[1].Same, []string{"secrets.attributes.{key}"}) && o.Actors.Rows[1].Paths["missing"] == 1
		}},
		"known documents only": {graphqlShopConfig{persistedOnly: `{ me { name } }`}, `{ me { name } }`, nil, "anon=denied bob=own_data admin=own_data", func(o graphqlOutput) bool {
			return o.Endpoint.GraphQL == "unclear"
		}},
	} {
		s := newGraphQLShop(t, c.config)
		out, text := s.try(map[string]any{"exchange_id": s.query(c.query, c.vars), "checks": []string{"actors"}, "actors": graphqlTestActors("bob", "admin")})
		if out.Actors == nil || out.actors() != c.want || c.check != nil && !c.check(out) {
			t.Errorf("%s: %s, want %s: %s", name, out.actors(), c.want, text)
		}
	}
	s := newGraphQLShop(t, graphqlShopConfig{})
	id := s.query(`{ me { name } }`, nil)
	out, text := s.try(map[string]any{"exchange_id": id, "checks": []string{"actors"}, "actors": graphqlTestActors("twin", "bob"), "query": `query($id: ID!) { order(id: $id) { number } }`, "variables": map[string]any{"id": "77"}})
	if out.actors() != "anon=denied twin=inconclusive bob=same_as_owner" || out.Actors.Rows[1].Reasons[0] != "same_account_as_owner" || out.RequestsSent != 7 {
		t.Error(text)
	}
	// Without the anonymous answer nobody knows whether the data is public.
	s = newGraphQLShop(t, graphqlShopConfig{})
	id = s.query(`{ order(id: 77) { number } }`, nil)
	s.c.page = func(w http.ResponseWriter, n int, _ string) bool {
		if n == 6 {
			http.Error(w, "x", 500)
		}
		return n == 6
	}
	if out, text = s.try(map[string]any{"exchange_id": id, "checks": []string{"actors"}, "actors": graphqlTestActors("bob")}); out.actors() != "anon=inconclusive bob=inconclusive" ||
		!slices.Contains(out.Actors.Rows[1].Reasons, "the_anonymous_answer_is_unclear") {
		t.Error(text)
	}
}

// How single answers are read next to the values of the owner.
func TestGraphQLCompare(t *testing.T) {
	g := &graphqlProbe{document: &graphqlDocument{names: map[string]bool{"list": true, "mail": true, "name": true}}, out: &graphqlOutput{Actors: &graphqlActors{}}}
	mine := map[string]map[string]bool{"list[].mail": {"a@x.test": true}, "name": {"Miller": true}}
	refused := &graphqlActor{Verdict: "denied", Reasons: []string{"status_401"}}
	wide := `{"data":{"json":{` + strings.Repeat(`"k%d":1,`, graphqlMaxPaths) + `"z":1},"name":"Miller"}}`
	for _, c := range []struct {
		status       int
		body         string
		anon         *graphqlActor
		want, reason string
		paths        string
	}{
		{200, `{"data":null,"errors":[{"message":"Order not found"}]}`, refused, "denied", "error_says_not_found", "map[]"},
		{200, `{"data":null,"errors":[{"message":"x","extensions":{"code":"NOT_FOUND"}}]}`, refused, "denied", "error_says_not_found", "map[]"},
		{200, `{"data":null,"errors":[{"message":"Timeout"}]}`, refused, "inconclusive", "no_data", "map[]"},
		{401, "<html>", refused, "denied", "status_401 like_anonymous", "map[]"},
		{404, "", refused, "denied", "status_404", "map[]"},
		{302, "", refused, "denied", "status_302", "map[]"},
		{500, "", refused, "inconclusive", "no_data", "map[]"},
		{200, `{"data":{"list":null,"name":null},"errors":[{"message":"Timeout","path":["list",0,"mail"]}]}`, refused, "inconclusive", "another_error", "map[error:1 null:1]"},
		{200, `{"data":{"list":[{"mail":null}],"name":"Miller"},"errors":[{"message":"Forbidden","path":["list",0]}]}`, refused, "some_fields_same", "see_same_paths", "map[error:1 same:1]"},
		{200, `{"data":{"list":null,"name":null}}`, refused, "denied", "null_instead_of_the_data", "map[null:2]"},
		{403, `{"data":{"list":[{"mail":"a@x.test"}],"name":"Miller"}}`, refused, "same_as_owner", "every_compared_path_is_the_same", "map[same:2]"},
		{200, `{"data":{"list":[{"mail":"a@x.test"}],"name":"Miller"}}`, nil, "public", "the_anonymous_request_gets_it", "map[same:2]"},
	} {
		reply := graphqlReply{answer: traffic.AccessAnswer{Status: c.status, Body: []byte(c.body), Whole: true}}
		reply.Status = c.status
		reply.read(nil)
		row := &graphqlActor{Verdict: "inconclusive"}
		g.compare(row, mine, reply, c.anon)
		if row.Verdict != c.want || strings.Join(row.Reasons, " ") != c.reason || fmt.Sprint(row.Paths) != c.paths {
			t.Errorf("%d %s: %s %v %v", c.status, c.body, row.Verdict, row.Reasons, row.Paths)
		}
	}
	if g.out.Actors.Truncated {
		t.Error("nothing was cut so far")
	}
	for i := range graphqlMaxPaths {
		wide = strings.Replace(wide, "%d", fmt.Sprint(i), 1)
	}
	reply := graphqlReply{answer: traffic.AccessAnswer{Body: []byte(wide)}}
	reply.read(nil)
	if g.compare(&graphqlActor{}, mine, reply, refused); !g.out.Actors.Truncated {
		t.Error("the answer has more paths than are read")
	}
}

// What is not sent, and why.
func TestVerifyGraphQLLeavesOut(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{})
	contentType := wire.Header{Name: "Content-Type", Value: "application/json"}
	for body, want := range map[string]string{
		`{"query":"mutation { cancelOrder(id: 1) { id } }"}`:                                                "holds a mutation",
		`{"query":"query A { me { id } } mutation B { cancelOrder(id: 1) { id } }","operationName":"A"}`:    "holds a mutation",
		`{"query":"subscription { tick }"}`:                                                                 "holds a subscription",
		`{"query":"query A { me { id } } query B { tick }"}`:                                                "several operations",
		`{"operationName":"A","extensions":{"persistedQuery":{"version":1,"sha256Hash":"00"}}}`:             "persisted query without its text",
		`[{"query":"{ me { id } }"}]`:                                                                       "is a batch",
		`{"id":7}`:                                                                                          "no GraphQL document",
		`{"query":"query($password: String!) { login(password: $password) }","variables":{"password":"p"}}`: "hold a credential",
		`{"query":"query($in: Login!) { login(input: $in) }","variables":{"in":{"password":"p"}}}`:          "hold a credential",
		`{"query":"{ reset(token: \"abc\") { id } }"}`:                                                      "hold a credential",
	} {
		// The body is given, not recorded, so that no mutation is sent at all.
		out, text := s.try(map[string]any{"request": map[string]any{"url": s.url, "body": body, "headers": []wire.Header{session(aliceSession), contentType}}, "checks": []string{"actors"}})
		if len(out.NotChecked) != 1 || !strings.HasPrefix(out.NotChecked[0], "actors: ") || !strings.Contains(out.NotChecked[0], want) || out.Actors != nil || out.RequestsSent != 3 {
			t.Errorf("%s: %s", body, text)
		}
	}
	out, text := s.try(map[string]any{"request": map[string]any{"url": s.url, "body": graphqlBody("{me{name}}", nil)}, "checks": []string{"actors"}})
	if len(out.NotChecked) != 1 || !strings.Contains(out.NotChecked[0], "no credential header") {
		t.Error(text)
	}
}

func TestVerifyGraphQLRefusesBeforeSending(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{})
	id := s.query("{ me { name } }", nil)
	other := newGraphQLShop(t, graphqlShopConfig{})
	bob := graphqlTestActors("bob")[0]
	actor := func(label, exchange string, headers ...wire.Header) map[string]any {
		return map[string]any{"exchange_id": id, "actors": []any{map[string]any{"label": label, "exchange_id": exchange, "headers": headers}}}
	}
	accept := wire.Header{Name: "Accept", Value: "*/*"}
	for want, in := range map[string]map[string]any{
		"either exchange_id or request": {},
		"cannot be read":                {"exchange_id": "1700000000-9999"},
		"unknown check":                 {"exchange_id": id, "checks": []string{"mutations"}},
		"holds a mutation":              {"exchange_id": id, "query": "mutation { cancelOrder(id: 1) { id } }"},
		"variables has to be":           {"exchange_id": id, "variables": []int{1}},
		"at most 3 actors":              {"exchange_id": id, "actors": []any{bob, bob, bob, bob}},
		"used twice":                    {"exchange_id": id, "actors": []any{bob, bob}},
		"bob needs either":              actor("bob", ""),
		"bo needs either":               actor("bo", id, session(bobSession)),
		"was not found":                 {"exchange_id": id, "actors": []any{map[string]any{"label": "bob", "session": "bob"}}},
		"another origin":                actor("bob", s.record("GET", other.url, "", session(bobSession))),
		"identity bob cannot be read":   actor("bob", "1700000000-9999"),
		"bob carries no credential":     actor("bob", s.record("GET", s.url, "", accept)),
		"bo has a header that is no":    actor("bo", "", session(bobSession), accept),
		"b has a header that is no":     actor("b", "", session(bobSession), wire.Header{Name: "Host", Value: "app.test"}),
		"bob has more than 8 headers":   actor("bob", "", slices.Repeat([]wire.Header{session(bobSession)}, 9)...),
		"bob has a header that cannot":  actor("bob", "", session(bobSession+"\r\nX-A: b")),
		"bo has a header that cannot":   actor("bo", "", wire.Header{Name: "Cookie ", Value: bobSession}),
		"24 letters":                    actor("bob smith", "", session(bobSession)),
		"other than anon":               actor("Anon", "", session(bobSession)),
		"belong to the actors check":    {"exchange_id": id, "actors": []any{bob}, "checks": []string{"limits"}},
		"GET or a POST":                 {"request": map[string]any{"url": s.url, "method": "PUT"}},
		"logout_route":                  {"request": map[string]any{"url": s.url + "/logout"}},
	} {
		if _, text := s.try(in); !strings.Contains(text, want) || len(s.requests()) != 0 {
			t.Errorf("want %q, got %q, target saw %v", want, text, s.requests())
		}
	}
	ctx := s.ctx
	s.ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "8", ScopeCIDRs: []string{"127.0.0.1/32"}})
	if _, text := s.try(map[string]any{"exchange_id": id}); !strings.Contains(text, "of this task") || len(s.requests()) != 0 {
		t.Errorf("exchange of another task: %s", text)
	}
	s.ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"10.0.0.0/8"}})
	if _, text := s.try(map[string]any{"exchange_id": id}); !strings.Contains(text, "egress denied") || len(s.requests()) != 0 {
		t.Errorf("out of scope: %s", text)
	}
	s.ctx = wireTestContext("7", nil, &fakeWireRecorder{})
	if _, text := s.try(map[string]any{"exchange_id": id}); !strings.Contains(text, "traffic recording") {
		t.Errorf("without a traffic store: %s", text)
	}
}

func TestVerifyGraphQLTransports(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{getOnly: true})
	const document = "?query=%7Bme%7Bname%7D%7D&variables=%7B%7D"
	get := s.record("GET", s.url+document, "", session(aliceSession))
	in := map[string]any{"exchange_id": get, "actors": graphqlTestActors("bob")}
	out, text := s.try(in)
	if out.Endpoint.GraphQL != "yes" || out.actors() != "anon=denied bob=own_data" || out.Limits[1].Reason != "a_batch_needs_POST" || out.limits() != "aliases=not_limited_up_to/100 batch=not_checked/0 depth=not_limited_up_to/40" {
		t.Error(text)
	}
	if i := slices.IndexFunc(s.requests(), func(r string) bool { return !strings.HasPrefix(r, "GET ") }); i >= 0 {
		t.Errorf("target saw %v", s.requests())
	}
	// A recorded GET that failed is no reason to stay with GET.
	s = newGraphQLShop(t, graphqlShopConfig{page: func(w http.ResponseWriter, n int, _ string) bool {
		if n == 1 {
			http.Error(w, "use POST", http.StatusMethodNotAllowed)
		}
		return n == 1
	}})
	in["exchange_id"] = s.record("GET", s.url+document, "", session(aliceSession))
	s.c.page = nil
	out, text = s.try(in)
	if i := slices.IndexFunc(s.requests(), func(r string) bool { return !strings.HasPrefix(r, "POST ") }); i >= 0 || out.actors() != "anon=denied bob=own_data" {
		t.Errorf("%s, target saw %v", text, s.requests())
	}
	in["exchange_id"] = s.record("POST", s.url, document[1:], session(aliceSession), wire.Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}, wire.Header{Name: "Content-Encoding", Value: "identity"})
	in["checks"] = []string{"actors"}
	if out, text = s.try(in); out.actors() != "anon=denied bob=own_data" {
		t.Error(text)
	}
	for id, want := range map[string]string{out.Actors.Owner[0].ExchangeID: "application/x-www-form-urlencoded query=%7Bme%7Bname%7D%7D&variables=%7B%7D", out.Endpoint.Answers[0].ExchangeID: `application/json {"query":"{__typename}"}`} {
		x, err := s.tr.AccessExchange(t.Context(), 7, id)
		got := ""
		for _, h := range x.Headers {
			if h.Name == "Content-Type" || h.Name == "Content-Encoding" {
				got += h.Value + " "
			}
		}
		if got += string(x.Body); err != nil || got != want || x.URL != s.url {
			t.Errorf("%s %s, want %s: %v", x.URL, got, want, err)
		}
	}
}

func TestVerifyGraphQLStops(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{batch: 100})
	id := s.query(`{ me { name } }`, nil)
	// Three accounts leave no room for all of the nested documents.
	out, text := s.try(map[string]any{"exchange_id": id, "actors": graphqlTestActors("bob", "admin", "twin")[:2]})
	if out.RequestsSent != graphqlMaxRequests-1 || !slices.Equal(out.NotChecked, []string{"depth: 40: request budget"}) || out.limits() != "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=not_limited_up_to/15" || out.Limits[2].Reason != "no_complete_answer" {
		t.Errorf("%d requests: %s", out.RequestsSent, text)
	}
	s.c.page = func(w http.ResponseWriter, n int, _ string) bool {
		if n == 5 {
			http.Error(w, "slow down", http.StatusTooManyRequests)
		}
		return n == 5
	}
	out, text = s.try(map[string]any{"exchange_id": id})
	if out.Stopped != "rate_limit_or_bot_check" || out.RequestsSent != 5 || out.limits() != "aliases=not_checked/0 batch=not_checked/0 depth=not_checked/0" || !slices.Contains(out.NotChecked, "aliases: 1: stopped") {
		t.Errorf("rate limit: %s", text)
	}
	// The smallest document is a control, not a limit that was reached.
	s.c.page = func(w http.ResponseWriter, _ int, query string) bool {
		if strings.HasPrefix(query, "{a0:__typename a1:") {
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	}
	if out, text = s.try(map[string]any{"exchange_id": id, "checks": []string{"limits"}}); out.limits() != "aliases=not_checked/0 batch=not_checked/0 depth=not_checked/0" || len(out.Limits[0].Answers) != 2 {
		t.Errorf("rate limit of the aliases: %s", text)
	}
	s.c.page = nil
	ctx := s.ctx
	s.ctx = shrinkingScope{ctx, wireTestContext("7", []string{"192.0.2.0/24"}, s.tr), s.requests}
	if out, text = s.try(map[string]any{"exchange_id": id}); out.Stopped != "blocked_by_policy" || out.RequestsSent != 3 || out.introspection() != "session=inconclusive anon=inconclusive" {
		t.Errorf("scope lost: %s", text)
	}
	s.ctx = WithWireRecorder(ctx, brokenMatrixStore{s.tr})
	if out, text = s.try(map[string]any{"exchange_id": id}); out.Stopped != "recording_failed" || out.RequestsSent != 1 || out.Endpoint.Reason != "no_complete_answer" {
		t.Errorf("not recorded: %s", text)
	}
}

// A refusal of the session is a verdict only while the session works.
func TestVerifyGraphQLSessionThatEnds(t *testing.T) {
	const gone = "the_session_got_no_data_afterwards"
	run := func(c graphqlShopConfig, works int, checks ...string) (graphqlOutput, string) {
		t.Helper()
		s := newGraphQLShop(t, c)
		if works > 0 {
			s.c.page = func(w http.ResponseWriter, n int, _ string) bool {
				if n > works {
					fmt.Fprint(w, `{"errors":[{"message":"The ticket has run out","extensions":{"code":"INVALID_TICKET"}}]}`)
				}
				return n > works
			}
		}
		return s.try(map[string]any{"request": map[string]any{"url": s.url, "body": graphqlBody("{me{id}}", nil), "headers": []wire.Header{session(aliceSession)}}, "checks": checks})
	}
	out, text := run(graphqlShopConfig{}, 3, "introspection", "suggestions")
	if i, s := out.Introspection[0], out.Suggestions; i.Verdict != "inconclusive" || i.Reason != gone || s.Verdict != "inconclusive" || s.Reason != gone || out.Introspection[1].Verdict != "refused" {
		t.Error(text)
	}
	// The schema is read with requests 4 to 6, the first alias with 7.
	if out, text = run(graphqlShopConfig{batch: 10}, 7, "limits"); out.limits() != "aliases=inconclusive/0 batch=inconclusive/0 depth=not_checked/0" || out.Limits[0].Reason != gone || out.Limits[1].Reason != gone {
		t.Error(text)
	}
	// What works later settles a refusal, and only the last one needs a request.
	if out, text = run(graphqlShopConfig{aliases: 30, batch: 10, depth: 10}, 0, "limits"); out.limits() != "aliases=limited/100 batch=not_limited_up_to/10 depth=limited/15" ||
		out.Limits[0].Reason != "refused" || len(out.Controls) != 2 || out.Controls[1].Sent != graphqlLastControl || out.RequestsSent != 3+3+3+2+2+2+1 {
		t.Error(text)
	}
	if out, text = run(graphqlShopConfig{aliases: 30, batch: 10}, 0, "limits"); out.limits() != "aliases=limited/100 batch=not_limited_up_to/10 depth=not_limited_up_to/40" || len(out.Controls) != 1 || out.RequestsSent != 3+3+3+2+2+3 {
		t.Error(text)
	}
	if out, text = run(graphqlShopConfig{aliases: 30, batch: 10, introspection: "off"}, 0, "limits"); out.limits() != "aliases=limited/100 batch=not_limited_up_to/10 depth=not_checked/0" || len(out.Controls) != 1 || out.RequestsSent != 3+2+3+2 {
		t.Error(text)
	}
	if out, text = run(graphqlShopConfig{introspection: "off"}, 0, "introspection"); out.introspection() != "session=refused anon=refused" || out.RequestsSent != 3+2+2+1 {
		t.Error(text)
	}
	// What works without the session says nothing about it.
	if out, text = run(graphqlShopConfig{page: func(w http.ResponseWriter, n int, _ string) bool {
		if n == 4 || n == 5 || n == 8 {
			fmt.Fprint(w, `{"errors":[{"message":"The ticket has run out"}]}`)
			return true
		}
		return false
	}}, 0, "introspection"); out.introspection() != "session=inconclusive anon=open" || out.Introspection[0].Reason != gone || out.RequestsSent != 8 {
		t.Error(text)
	}
	// The last request is kept for the control when the others are used up.
	s := newGraphQLShop(t, graphqlShopConfig{batch: 10, depth: 10, mailForAll: true})
	out, text = s.try(map[string]any{"exchange_id": s.query(`{ me { name } }`, nil), "actors": graphqlTestActors("bob", "admin")})
	if out.limits() != "aliases=not_limited_up_to/100 batch=not_limited_up_to/10 depth=limited/15" || out.RequestsSent != graphqlMaxRequests {
		t.Error(text)
	}
}

// Without a sign of GraphQL a POST may change the target, so it needs consent.
func TestVerifyGraphQLAsksBeforeAPost(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{})
	plain := strings.TrimSuffix(s.url, "graphql")
	for _, c := range []struct {
		method, url, body string
		consent, asks     bool
	}{
		{"POST", "api/orders", "", false, true},
		{"POST", "api/orders", `{"id":7}`, false, true},
		{"POST", "api/search", `{"query":"red shoes"}`, false, true},
		{"POST", "api/search", `{"query":{"match_all":{}}}`, false, true},
		{"GET", "orders/7/delete", "", false, true},
		{"POST", "api/orders", "", true, false},
		{"POST", "api", `{"query":"# all\n query A { me { id } }"}`, false, false},
		{"POST", "api", `{"query":" { me { id } }"}`, false, false},
		{"POST", "graphql", `{"query":"{ me { id } }"}`, false, false},
		{"POST", "v1/GraphQL/", "", false, false},
		{"POST", "gql", "", false, false},
		{"GET", "api/list", "", false, false},
		{"POST", "graphql/delete", `{"query":"{ me { id } }"}`, false, true},
		{"POST", "graphql/delete", "", false, true},
		{"POST", "graphql/remove", `{"query":"{ me { id } }"}`, false, true},
		{"GET", "graphql/delete", "", false, true},
		{"POST", "graphql?action=delete", `{"query":"{ me { id } }"}`, false, true},
		{"POST", "graphql/delete", `{"query":"{ me { id } }"}`, true, false},
		{"POST", "graphql?action=delete", `{"query":"{ me { id } }"}`, true, false},
	} {
		in := map[string]any{"request": map[string]any{"method": c.method, "url": plain + c.url, "body": c.body}, "checks": []string{"suggestions"}}
		if c.consent {
			in["allow_mutations"] = true
		}
		out, text := s.try(in)
		if asks := strings.Contains(text, "set allow_mutations"); asks != c.asks || asks != (len(s.requests()) == 0) || !asks && out.Endpoint.GraphQL != "yes" {
			t.Errorf("%s %s %s: %s, target saw %v", c.method, c.url, c.body, text, s.requests())
		}
	}
	// A recorded GET that failed is repeated as POST.
	id := s.record("GET", plain+"api/list?id=7", "")
	if _, text := s.try(map[string]any{"exchange_id": id}); !strings.Contains(text, "set allow_mutations") || len(s.requests()) != 0 {
		t.Errorf("%s, target saw %v", text, s.requests())
	}
}

// Some servers find the endpoint by its query: /index.php?graphql.
func TestVerifyGraphQLKeepsTheQuery(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{})
	for method, want := range map[string][]string{
		"POST": {"?graphql&lang=a%20b", "?graphql&lang=a%20b"},
		"GET":  {"?graphql&lang=a%20b&query=%7B__typename%7D", "?graphql&lang=a%20b&query=%7Bme%7Bid%7D%7D"},
	} {
		before := len(s.tr.exchanges)
		in := map[string]any{"request": map[string]any{"method": method, "url": s.url + "?graphql&query=%7Bme%7Bid%7D%7D&lang=a%20b&operationName=&variables=&extensions=#top", "headers": []wire.Header{session(aliceSession)}}, "checks": []string{"actors"}}
		if method == "POST" {
			in["query"] = "{me{id}}"
		}
		if out, text := s.try(in); out.Actors == nil {
			t.Fatal(text)
		}
		sent := s.tr.exchanges[before:]
		for i, w := range map[int]string{0: want[0], 3: want[1]} {
			if got := strings.TrimPrefix(sent[i].URL, s.url); got != w {
				t.Errorf("%s: request %d went to %s, want %s", method, i, got, w)
			}
		}
	}
	// Percent-encoded, case-variant, semicolon-delimited, or malformed GraphQL
	// parameter names are stripped before any probe is sent so a mutation cannot
	// survive alongside the safe read query.
	for name, tc := range map[string]struct {
		method, rawQuery, want string
	}{
		"encoded query": {
			method:   "GET",
			rawQuery: "?%71uery=mutation%7BdeleteAll%7D&keep=1",
			want:     "?keep=1&query=%7B__typename%7D",
		},
		"encoded mixed params": {
			method:   "GET",
			rawQuery: "?%51uery=mutation%7BdeleteAll%7D&%76ariables=%7B%22a%22%3A1%7D&%6fperationName=Del&%65xtensions=%7B%7D&keep=1",
			want:     "?keep=1&query=%7B__typename%7D",
		},
		"malformed percent param": {
			method:   "GET",
			rawQuery: "?%7query=mutation%7BdeleteAll%7D&keep=1",
			want:     "?keep=1&query=%7B__typename%7D",
		},
		"semicolon encoded query": {
			method:   "GET",
			rawQuery: "?keep=1;%71uery=mutation%7BdeleteAll%7D",
			want:     "?keep=1&query=%7B__typename%7D",
		},
		"post encoded query": {
			method:   "POST",
			rawQuery: "?%71uery=mutation%7BdeleteAll%7D&%51uery=mutation%7Bdrop%7D&keep=1",
			want:     "?keep=1",
		},
	} {
		before := len(s.tr.exchanges)
		in := map[string]any{
			"request": map[string]any{
				"method":  tc.method,
				"url":     s.url + tc.rawQuery,
				"headers": []wire.Header{session(aliceSession)},
			},
			"checks": []string{"suggestions"},
		}
		out, text := s.try(in)
		if out.Endpoint.GraphQL != "yes" {
			t.Fatalf("%s: %s", name, text)
		}
		sent := s.tr.exchanges[before:]
		if len(sent) == 0 {
			t.Fatalf("%s: expected requests to be sent", name)
		}
		if got := strings.TrimPrefix(sent[0].URL, s.url); got != tc.want {
			t.Errorf("%s: first request went to %s, want %s", name, got, tc.want)
		}
		for i, e := range sent {
			lower := strings.ToLower(e.URL)
			for _, forbidden := range []string{"%71uery", "%51uery", "%76ariables", "%6fperationname", "%65xtensions", "%7query", "mutation%7b", "mutation{", "deleteall"} {
				if strings.Contains(lower, forbidden) {
					t.Errorf("%s: request %d leaked %q in URL %s", name, i, forbidden, e.URL)
				}
			}
			parsed, err := url.Parse(e.URL)
			if err != nil {
				t.Fatalf("%s: parse %q: %v", name, e.URL, err)
			}
			q := parsed.Query()
			if !slices.Equal(q["keep"], []string{"1"}) {
				t.Errorf("%s: request %d query keep=%v in URL %s", name, i, q["keep"], e.URL)
			}
			if tc.method == "POST" {
				if parsed.RawQuery != "keep=1" {
					t.Errorf("%s: POST request %d raw query=%q, want keep=1", name, i, parsed.RawQuery)
				}
			} else {
				if len(q["query"]) != 1 || len(q) != 2 {
					t.Errorf("%s: GET request %d unexpected query params %v in URL %s", name, i, q, e.URL)
				}
			}
		}
	}
}

func TestVerifyGraphQLTakesTheLease(t *testing.T) {
	t.Setenv(intercept.StatefulGuardEnv, "on")
	s := newGraphQLShop(t, graphqlShopConfig{})
	id := s.query(`{ me { name } }`, nil)
	g := intercept.NewStatefulTargetGuard()
	s.ctx = intercept.WithStatefulActor(intercept.WithStatefulGuard(s.ctx, g), "7", 99)
	in := map[string]any{"exchange_id": id, "checks": []string{"actors"}}
	if out, text := s.try(in); out.Stopped != "host_lease_or_baseline_missing" || out.RequestsSent != 0 || !strings.Contains(verifyGraphQLNote, "stopped=host_lease_or_baseline_missing: send") {
		t.Errorf("without a baseline: %s", text)
	}
	g.RecordBaseline("7", "127.0.0.1")
	if out, text := s.try(in); out.Stopped != "" || out.RequestsSent != 6 {
		t.Errorf("with a baseline: %s", text)
	}
	if ok, _ := g.AcquireMutationLease("7", "127.0.0.1", 98); ok {
		t.Error("the lease was not taken")
	}
}

// An account can be a session of the browser. Its cookie is sent and recorded nowhere.
func TestVerifyGraphQLBrowserSession(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{mailForAll: true})
	id := s.query(graphqlOrderQuery, map[string]any{"id": "5001"})
	tab := func(label string, values ...string) {
		in := traffic.SessionUpsert{Label: label, Jar: "incognito", Sites: []string{"127.0.0.1"}}
		for i, v := range values {
			name := "sid"
			if i > 0 {
				name = fmt.Sprintf("c%d", i)
			}
			in.Cookies = append(in.Cookies, traffic.SessionCookie{Name: name, Value: v, Domain: "127.0.0.1", Path: "/", HostOnly: true, HTTPOnly: true})
		}
		if _, err := s.tr.Sessions().Upsert(in); err != nil {
			t.Fatal(err)
		}
	}
	tab("bob_tab", bobSession)
	bob := map[string]any{"label": "bob", "session": "bob_tab"}
	in := map[string]any{"exchange_id": id, "checks": []string{"actors"}, "actors": append([]any{bob}, graphqlTestActors("admin")...)}
	before := len(s.tr.exchanges)
	out, text := s.try(in)
	if out.actors() != "anon=denied bob=same_as_owner admin=same_as_owner" || out.Actors.Rows[1].Answer.ExchangeID == "" {
		t.Fatal(text)
	}
	sent := s.tr.exchanges[before:]
	for n, e := range sent {
		all := fmt.Sprintf("%s %s %s %s %s", e.URL, e.RequestHead, e.RequestBody, e.ResponseHead, e.ResponseBody)
		if strings.Contains(all, bobSession) || strings.Contains(all, adminToken) != (n == len(sent)-1) {
			t.Errorf("request %d is recorded as %s", n, all)
		}
	}
	if len(sent) != out.RequestsSent {
		t.Errorf("%d requests, %d recorded", out.RequestsSent, len(sent))
	}
	// Afterwards nothing holds the session any more, also when another account is wrong.
	in["actors"] = []any{bob, bob}
	if _, text = s.try(in); !strings.Contains(text, "used twice") {
		t.Error(text)
	}
	s.tr.Sessions().Delete("bob_tab")
	for n := range 8 { // more than the vault remembers of sessions that are gone
		values := make([]string, 256)
		for i := range values {
			values[i] = fmt.Sprintf("another-%d-%03d&secret", n, i)
		}
		tab("other", values...)
		s.tr.Sessions().Delete("other")
	}
	if got := string(s.tr.RedactSessionBytes([]byte(bobSession))); got != bobSession {
		t.Errorf("the vault still knows the session: %s", got)
	}
}

// A target that repeats the session in its errors does not bring it into the result.
func TestVerifyGraphQLHidesTheSession(t *testing.T) {
	s := newGraphQLShop(t, graphqlShopConfig{suggest: func(string, []string) string {
		return "No \x1b session sid=" + aliceSession + "; " + aliceSession + " did you mean 'me'? AKIA" + "IOSFODNN7EXAMPLE"
	}})
	in := map[string]any{"request": map[string]any{"url": s.url, "headers": []wire.Header{session(aliceSession)}, "body": graphqlBody("{me{name}}", nil)}, "checks": []string{"suggestions"}}
	out, text := s.try(in)
	if out.Suggestions.Said != "No session <redacted>; <redacted> did you mean 'me'? [REDACTED]" {
		t.Error(text)
	}
	// One secret can be the start of another, and those of the actors count too.
	s.c.suggest = func(string, []string) string { return "One short-one, short-one-and-more, " + bobSession }
	in["request"].(map[string]any)["headers"] = []wire.Header{{Name: "Cookie", Value: "a=short-one; b=short-one-and-more"}}
	in["checks"], in["actors"] = []string{"suggestions", "actors"}, graphqlTestActors("bob")
	if out, text = s.try(in); out.Suggestions.Said != "One <redacted>, <redacted>, <redacted>" {
		t.Error(text)
	}
	// The name and the password of Basic, and mail addresses.
	s.c.suggest = func(string, []string) string { return "carol:pass-word-7 (pass-word-7) is not carol.m@mail.test" }
	in["request"].(map[string]any)["headers"] = []wire.Header{{Name: "Authorization", Value: "Basic Y2Fyb2w6cGFzcy13b3JkLTc="}}
	if out, text = s.try(in); out.Suggestions.Said != "<redacted> (<redacted>) is not <mail>" {
		t.Error(text)
	}
	got := graphqlSessionSecrets([]traffic.HARHeader{{Name: "Authorization", Value: "Bearer abc.def=="}, {Name: "Cookie", Value: "a=1; sid=s%3Along-value; t=\"quoted-one\""}})
	for _, want := range []string{"abc.def==", "s%3Along-value", "s:long-value", "quoted-one"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is not a secret of %q", want, got)
		}
	}
	if slices.Contains(got, "Bearer") || slices.Contains(got, "a=1") || slices.Contains(got, "1") {
		t.Errorf("secrets %q", got)
	}
	// Short known credentials (<6 bytes) must still be retained and never leak into said,
	// while ordinary error messages without credentials remain intact.
	for name, tc := range map[string]struct {
		header   wire.Header
		secret   string
		echoed   string
		wantSaid string
	}{
		"bearer 5 bytes": {
			header:   wire.Header{Name: "Authorization", Value: "Bearer abcde"},
			secret:   "abcde",
			echoed:   "Rejected value (abcde)",
			wantSaid: "Rejected value (<redacted>)",
		},
		"bearer 4 bytes": {
			header:   wire.Header{Name: "Authorization", Value: "Bearer abcd"},
			secret:   "abcd",
			echoed:   "Rejected value (abcd)",
			wantSaid: "Rejected value (<redacted>)",
		},
		"bearer 3 bytes": {
			header:   wire.Header{Name: "Authorization", Value: "Bearer abc"},
			secret:   "abc",
			echoed:   "Rejected value (abc)",
			wantSaid: "<redacted>",
		},
		"bearer 3 bytes full header": {
			header:   wire.Header{Name: "Authorization", Value: "Bearer abc"},
			secret:   "abc",
			echoed:   "Rejected header (Bearer abc)",
			wantSaid: "Rejected header (<redacted>)",
		},
		"api key 5 bytes": {
			header:   wire.Header{Name: "X-API-Key", Value: "k1234"},
			secret:   "k1234",
			echoed:   "Rejected value (k1234)",
			wantSaid: "Rejected value (<redacted>)",
		},
		"session cookie 5 bytes": {
			header:   wire.Header{Name: "Cookie", Value: "a=1; sid=s1234"},
			secret:   "s1234",
			echoed:   "Rejected value (s1234)",
			wantSaid: "Rejected value (<redacted>)",
		},
		"session cookie 3 bytes": {
			header:   wire.Header{Name: "Cookie", Value: "a=1; sid=xyz"},
			secret:   "xyz",
			echoed:   "Rejected value (xyz)",
			wantSaid: "<redacted>",
		},
		"basic 3 byte password": {
			header:   wire.Header{Name: "Authorization", Value: "Basic YTpiY2Q="}, // a:bcd
			secret:   "bcd",
			echoed:   "Rejected value (bcd)",
			wantSaid: "<redacted>",
		},
	} {
		s.c.suggest = func(string, []string) string { return tc.echoed }
		req := map[string]any{
			"request": map[string]any{
				"url":     s.url,
				"headers": []wire.Header{tc.header},
				"body":    graphqlBody("{me{name}}", nil),
			},
			"checks": []string{"suggestions"},
		}
		out, text := s.try(req)
		if out.Suggestions == nil || out.Suggestions.Said != tc.wantSaid || strings.Contains(text, tc.secret) {
			t.Errorf("%s echoed: said=%q want=%q full=%s", name, out.Suggestions.Said, tc.wantSaid, text)
		}
		// Ordinary error message without the credential stays intact.
		const ordinary = `Cannot query field "mex" on type "Query".`
		s.c.suggest = func(string, []string) string { return ordinary }
		out, text = s.try(req)
		if out.Suggestions == nil || out.Suggestions.Said != ordinary {
			t.Errorf("%s ordinary: said=%q want=%q full=%s", name, out.Suggestions.Said, ordinary, text)
		}
	}
}

func TestReadGraphQLDocument(t *testing.T) {
	bom := "\xef\xbb\xbf"
	for _, c := range []struct{ query, operation, root, err string }{
		{"{me{id}}", "", "me", ""},
		{bom + "query Q($a:In={b:{c:1}}) @x(y:{z:1}) { a:user(id:$a), other }", "", "user", ""},
		{"query A{a} query B{b}", "B", "b", ""},
		{"fragment F on User{id} query{...F}", "", "", ""},
		{"{a} # mutation {b}\n", "", "a", ""},
		{"{a(b:\"mutation { \\\" } #\") c(d:\"\"\"} \\\"\"\" mutation {\"\"\")}", "", "a", ""},
		{"{query mutation{fragment}}", "", "query", ""},
		{"#x\rmutation{a}", "", "", "holds a mutation"},
		{"{a}mutation{b}", "", "", "holds a mutation"},
		{"query A{a} subscription B{b}", "A", "", "holds a subscription"},
		{"{a}" + bom + "mutation{b}", "", "", "holds a mutation"},
		{"query A{a} query B{b}", "", "", "several operations"},
		{"query A{a} query A{b}", "A", "", "same name"},
		{"{a}{b}", "", "", "same name"},
		{"query A{a}", "C", "", "no operation with the name"},
		{"fragment F on User{id}", "", "", "holds no query"},
		{"type A{b:C}", "", "", "not a list of queries"},
		{"", "", "", "holds no query"},
		{"{a", "", "", "not complete"},
		{"query A", "", "", "not complete"},
		{"{a)", "", "", "do not match"},
		{"{a}}", "", "", "not a list of queries"},
		{`{a(b:"x`, "", "", "string has no end"},
		{"{a(b:\"x\ny\")}", "", "", "string has no end"},
		{`{a(b:"x\`, "", "", "string has no end"},
		{`{a(b:"\q")}`, "", "", "unknown escape"},
		{`{a(b:"""x`, "", "", "string has no end"},
		{`{a(b:"""x\"""`, "", "", "string has no end"},
		{`"""`, "", "", "string has no end"},
		{"{a;b}", "", "", "does not know"},
		{"{a\x00b}", "", "", "does not know"},
		{"{..a}", "", "", "does not know"},
		{"{a \xff}", "", "", "UTF-8"},
		{strings.Repeat("{a", 10000), "", "", "nested deeper"},
		{strings.Repeat("{a", graphqlMaxNesting) + strings.Repeat("}", graphqlMaxNesting), "", "a", ""},
		{strings.Repeat("{a", graphqlMaxNesting+1) + strings.Repeat("}", graphqlMaxNesting+1), "", "", "nested deeper"},
		{"{" + strings.Repeat("a ", 1<<19) + "}", "", "", "larger than"},
	} {
		d, err := readGraphQLDocument(c.query, c.operation, nil)
		switch {
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%.60q: %v, want %q", c.query, err, c.err)
			}
		case err != nil || d.root != c.root:
			t.Errorf("%.60q: %v %+v, want root %q", c.query, err, d, c.root)
		}
	}
	d, err := readGraphQLDocument("query($p:String){a(id:\"77\u00e9\",n:5,password:$p,b:\"\t\") t:__typename}", "", json.RawMessage(`"{\"p\":\"hunter\",\"password\":\"fake-pass\",\"l\":[{\"x\":8}]}"`))
	if err != nil || !d.credential || !slices.Contains(d.secrets, "fake-pass") || !d.typenames["t"] || string(d.variables) != `{"p":"hunter","password":"fake-pass","l":[{"x":8}]}` {
		t.Fatalf("%v %+v", err, d)
	}
	for _, v := range []string{"77\u00e9", "5", "hunter", "8"} {
		if !d.sent[v] {
			t.Errorf("%q is a value of the request", v)
		}
	}
	for raw, ok := range map[string]bool{"": true, "null": true, "{}": true, "[]": false, `"x"`: false, "{} {}": false, `{"a":"` + strings.Repeat("x", graphqlMaxDocument) + `"}`: false} {
		if _, err := readGraphQLDocument("{a}", "", json.RawMessage(raw)); (err == nil) != ok {
			t.Errorf("variables %.20s: %v", raw, err)
		}
	}
}

func TestGraphQLSignature(t *testing.T) {
	var f graphqlField
	if err := json.Unmarshal([]byte(`{"name":"reset","isDeprecated":true,"args":[{"name":"password","type":{"kind":"NON_NULL","ofType":{"kind":"LIST","ofType":{"kind":"NON_NULL","ofType":{"kind":"SCALAR","name":"String"}}}}},
		{"name":"not a name","type":{"name":"Int"}},{"name":"n","type":{"name":"<b>"}}],"type":{"kind":"OBJECT","name":"User"}}`), &f); err != nil {
		t.Fatal(err)
	}
	if got := f.signature(nil); got != "reset(password: [String!]!, n: ?): User deprecated" || !f.needsArgument() {
		t.Error(got)
	}
	// A secret at the place of the cut leaves no part of itself.
	f.Name = strings.Repeat("a", 90) + "_sess0123456789abcdef"
	if got := f.signature([]string{"sess0123456789abcdef"}); strings.Contains(got, "sess0") || len(got) > 130 {
		t.Error(got)
	}
	given := "x"
	f.Args[0].DefaultValue = &given
	if f.needsArgument() {
		t.Error("an argument with a default value is not needed")
	}
	deep := &graphqlType{Name: "Deep"}
	for range 1000 {
		deep = &graphqlType{Kind: "LIST", OfType: deep}
	}
	if _, got := deep.named(); got != "[[[[[[?]]]]]]" {
		t.Error(got)
	}
	f.Args = slices.Repeat(f.Args[2:], 12)
	if f.Name = "many"; f.signature(nil) != "many("+strings.Repeat("n: ?, ", 10)+"...): User deprecated" {
		t.Error(f.signature(nil))
	}
}

func TestReadGraphQLPaths(t *testing.T) {
	many := map[string]any{}
	for i := range graphqlMaxPaths + 5 {
		many[fmt.Sprintf("f%03d", i)] = "x"
	}
	if p := readGraphQLPaths(many); len(p.values) != graphqlMaxPaths || !p.truncated {
		t.Errorf("%d paths, truncated %v", len(p.values), p.truncated)
	}
	var deep any = "x"
	for range 5000 {
		deep = []any{deep}
	}
	if p := readGraphQLPaths(map[string]any{"a": deep}); len(p.values) != 0 || !p.truncated {
		t.Errorf("deep: %+v", p)
	}
	p := readGraphQLPaths(map[string]any{"a": []any{map[string]any{"b": json.Number("7"), "c": nil}, map[string]any{"b": true}}})
	if p.truncated || !p.values["a[].b"]["7"] || !p.values["a[].b"]["true"] || !p.nulls["a[].c"] || len(p.values) != 1 {
		t.Errorf("%+v", p)
	}
	d := &graphqlDocument{typenames: map[string]bool{"__typename": true, "t": true}, sent: map[string]bool{"5001": true}, names: map[string]bool{"a": true}}
	for path, want := range map[string]string{"a.t": "", "a.Status": "", "a[].name[]": "123 Smith", "id": "123 Smith"} {
		id := d.identifying(path, map[string]bool{"123": true, "12": true, "abc": true, "true": true, "ACTIVE_NOW": true, "5001": true, "Smith": true})
		if got := fmt.Sprint(len(id)); got != fmt.Sprint(len(strings.Fields(want))) || want != "" && (!id["123"] || !id["Smith"]) {
			t.Errorf("%s: %v, want %s", path, id, want)
		}
	}
	if got := d.shownPath("a[].alice@shop[].a"); got != "a[].{key}[].a" {
		t.Error(got)
	}
}

func TestGraphQLLoop(t *testing.T) {
	known := map[string][]graphqlEdge{
		"Query": {{"news", "News"}, {"viewer", "User"}},
		"News":  {},
		"User":  {{"posts", "PostList"}},
		"PostList": {
			{"nodes", "Post"}, {"unknown", "Elsewhere"},
		},
		"Post": {{"author", "User"}},
	}
	first, loop := graphqlLoop(known, []string{"Query"}, nil)
	if !slices.Equal(first, []string{"viewer"}) || !slices.Equal(loop, []string{"posts", "nodes", "author"}) {
		t.Errorf("%v %v", first, loop)
	}
	known["Post"] = nil
	if _, loop = graphqlLoop(known, []string{"Query"}, nil); loop != nil {
		t.Errorf("loop %v", loop)
	}
	known["User"] = append(known["User"], graphqlEdge{"query", "Query"})
	if first, loop = graphqlLoop(known, []string{"Query"}, nil); len(first) != 0 || !slices.Equal(loop, []string{"viewer", "query"}) {
		t.Errorf("%v %v", first, loop)
	}
}

// A description in every worker request has to stay short, and some providers
// refuse a schema with a null in it.
func TestVerifyGraphQLSchema(t *testing.T) {
	tool := NewToolSet(nil, "worker").verifyGraphQLTool()
	b, err := json.Marshal(tool.InputSchema())
	var schema struct {
		Properties map[string]any `json:"properties"`
	}
	if n := len(tool.Description()); n > 700 {
		t.Errorf("the description has %d characters", n)
	}
	if err != nil || strings.Contains(string(b), "null") || json.Unmarshal(b, &schema) != nil || schema.Properties["allow_mutations"] == nil || schema.Properties["param"] != nil || schema.Properties["in"] != nil ||
		schema.Properties["exchange_id"] == nil || !strings.Contains(string(b), "default POST") {
		t.Errorf("schema: %v %s", err, b)
	}
	has := func(tools []actool.CoreTool) bool {
		return slices.ContainsFunc(tools, func(c actool.CoreTool) bool { return c.Name() == verifyGraphQLTool })
	}
	if !has(withProtocolVerifiers(WithWireRecorder(t.Context(), &fakeWireRecorder{}), NewToolSet(nil, "worker"), nil)) || has(withProtocolVerifiers(t.Context(), NewToolSet(nil, "worker"), nil)) {
		t.Error("the tool has to exist exactly while traffic is recorded")
	}
}
