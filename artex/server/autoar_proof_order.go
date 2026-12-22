package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// A script that changes a role through one endpoint and then sends the same change
// to an endpoint that ignores it reads the new role back both times. The capture
// has every request of the hunt in order, so a proof is checked against what the
// same session changed around it.

// proofOrderAsk is how many changes a writer is asked about.
const proofOrderAsk = 5

// proofOrder is what stands between the state before and the proof.
type proofOrder struct {
	refuse []string // explains the proof without the bug: the report is not saved as proven
	ask    []string // the writer says once what it was, then the report is saved
	note   string   // the ones asked about, for the person who reads the finding
	undone undoing
}

// undoing is a change after the proof that explains why its answer differs today.
type undoing struct {
	by    string // the change, "" without one
	whole bool   // it explains a refusal too: it took back a step of the evidence or removed the object
	given string // instead, it took back this earlier change, which no step of the evidence names
}

// orderStep is one request of the hunt, in capture order.
type orderStep struct {
	id, method, path string
	mutation         string // of a GraphQL request
	status           int
	session          map[string]string
	fields           map[string][]string
	body             string
	role             string // how it is bound to the finding, or ""
	change           bool   // changed something, as far as method and status tell
}

var (
	mutationName  = regexp.MustCompile(`(?s)mutation[^{]*\{\s*(?:\w+\s*:\s*)?(\w+)`)
	sessionCookie = regexp.MustCompile(`(?i)sess|sid\b|auth|token|jwt|login`)
	otherCookie   = regexp.MustCompile(`(?i)csrf|xsrf`)
	accessSegment = regexp.MustCompile(`(?i)^(?:un)?(?:shar(?:e|es|ing)|members?|memberships?|users?|collaborators?|permissions?|access|grants?|invit\w*|roles?|acls?|guests?|participants?|viewers?|editors?|publish|visibility)$`)
	accessField   = regexp.MustCompile(`(?i)^(?:shared?(?:_?with)?|visibility|(?:is_?)?(?:public|private|shared)|access(?:_?level)?|permissions?|collaborators?|viewers?|editors?)$`)
	accessHolder  = regexp.MustCompile(`(?i)^(?:orgs?|organi[sz]ations?|teams?|workspaces?|projects?|accounts?|compan(?:y|ies)|tenants?|groups?|spaces?)$`)
	removeSegment = regexp.MustCompile(`(?i)^(?:delete|remove|destroy|archive|trash|cancel|close|deactivate)$`)
	apiRoot       = regexp.MustCompile(`(?i)^(?:api|rest|v[0-9.]+|internal|public|web|app)?$`)
	secretValue   = regexp.MustCompile(`(?i)([\w.-]*(?:passw|passphrase|pwd|secret|token|otp|api[_-]?key)[\w.\]\[-]*\\?"?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|\\"[^"]*"|[^\s&,})]+)`)
)

// checkProofOrder compares the bound evidence of a finding with the capture. It
// says nothing when the capture no longer has the requests.
func (s *Server) checkProofOrder(ctx context.Context, tr *db.FindingTraffic, quotes, secrets []string) proofOrder {
	roles, ids, proof := map[string]string{}, []string{}, ""
	for _, b := range tr.Bindings {
		roles[b.Snapshot.SourceTrafficID] = b.Role
		ids = append(ids, b.Snapshot.SourceTrafficID)
		if b.Role == "proof" {
			proof = b.Snapshot.SourceTrafficID
		}
	}
	if proof == "" {
		return proofOrder{}
	}
	list, err := s.m.Traffic().HuntRequests(ctx, proof, ids)
	if err != nil {
		log.Printf("[autoar] finding %d: requests around its proof: %v", tr.FindingID, err)
		return proofOrder{}
	}
	steps := make([]orderStep, len(list))
	for i, r := range list {
		steps[i] = newOrderStep(r, roles[r.ID])
	}
	out := judgeProofOrder(steps, quotes)
	out.undone = changedSince(steps)
	for _, l := range [][]string{out.refuse, out.ask} {
		for i := range l {
			l[i] = maskReportSecrets(l[i], secrets)
		}
	}
	out.note, out.undone.by, out.undone.given = maskReportSecrets(out.note, secrets), maskReportSecrets(out.undone.by, secrets), maskReportSecrets(out.undone.given, secrets)
	return out
}

func newOrderStep(r traffic.HuntRequest, role string) orderStep {
	st := orderStep{id: r.ID, method: strings.ToUpper(r.Method), status: r.Status, body: strings.TrimSpace(r.Body), role: role,
		session: map[string]string{}, fields: map[string][]string{}}
	if u, err := url.Parse(r.URL); err == nil {
		st.path = u.EscapedPath()
		for k, v := range u.Query() {
			if st.method != http.MethodGet {
				st.fields[k] = append(st.fields[k], v...)
			}
		}
	}
	if m := mutationName.FindStringSubmatch(st.body); m != nil {
		st.mutation = m[1]
	}
	st.change = r.Status < 400 && intercept.Changes(st.method, st.path, st.body)
	st.readBody()
	for line := range strings.SplitSeq(r.ReqHead, "\n") {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch name = strings.ToLower(strings.TrimSpace(name)); name {
		case "authorization", "x-api-key", "api-key", "x-auth-token", "x-access-token":
			st.session[name] = value
		case "cookie":
			for c := range strings.SplitSeq(value, ";") {
				if n, v, _ := strings.Cut(strings.TrimSpace(c), "="); len(v) >= 8 && !otherCookie.MatchString(n) {
					st.session["cookie "+n] = v
				}
			}
		}
	}
	return st
}

// readBody collects the fields a request sends: JSON at any depth, or a form.
func (st *orderStep) readBody() {
	var v any
	if json.Unmarshal([]byte(st.body), &v) == nil {
		st.walk("", v, 0)
		return
	}
	if form, err := url.ParseQuery(st.body); err == nil && !strings.ContainsAny(st.body, "\n<{") {
		for k, vs := range form {
			st.fields[k] = append(st.fields[k], vs...)
		}
	}
}

func (st *orderStep) walk(key string, v any, depth int) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, sub := range x {
			st.walk(k, sub, depth+1)
		}
	case []any:
		for _, sub := range x {
			st.walk(key, sub, depth+1)
		}
	case nil:
		if key != "" {
			st.fields[key] = append(st.fields[key], "null")
		}
	default:
		if raw, _ := json.Marshal(x); key != "" && key != "query" {
			st.fields[key] = append(st.fields[key], strings.Trim(string(raw), `"`))
		}
	}
}

// sameSession: the same token, or the same session cookie while others change.
func (st orderStep) sameSession(o orderStep) bool {
	same, cookies, sameCookie := false, false, false
	for k, v := range st.session {
		w, ok := o.session[k]
		if !ok {
			continue
		}
		cookie := strings.HasPrefix(k, "cookie ")
		if v != w && (!cookie || sessionCookie.MatchString(k)) {
			return false
		}
		same, cookies, sameCookie = same || v == w, cookies || cookie, sameCookie || cookie && v == w
	}
	return same && cookies == sameCookie // an API key alone can be the same for every account
}

// sameRoute: the same endpoint, also with another object or another version of it.
func (st orderStep) sameRoute(o orderStep) bool {
	a, b := strings.Split(db.TemplatePath(st.path), "/"), strings.Split(db.TemplatePath(o.path), "/")
	if st.method != o.method || st.mutation != o.mutation || len(a) != len(b) {
		return false
	}
	other := 0
	for i := range a {
		if a[i] != b[i] {
			if other++; i == len(a)-1 {
				return false
			}
		}
	}
	return other <= 1
}

// otherObject: both paths name an object, and not the same one.
func (st orderStep) otherObject(o orderStep) bool {
	_, a := st.object()
	_, b := o.object()
	return a != "" && b != "" && a != b
}

// sets returns the first field=value of st that the quoted proof shows. With
// other, only one that other sends too.
func (st orderStep) sets(quotes []string, other *orderStep) string {
	names := make([]string, 0, len(st.fields))
	for k := range st.fields {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		for _, v := range st.fields[k] {
			if v == "" || len(v) > 200 || other != nil && !slices.Contains(other.fields[k], v) {
				continue
			}
			re, err := regexp.Compile(`(?i)(?:^|\W)` + regexp.QuoteMeta(k) + `[\s"'\\:=>]{1,8}` + regexp.QuoteMeta(v) + `(?:\W|$)`)
			if err == nil && slices.ContainsFunc(quotes, re.MatchString) {
				return k + "=" + v
			}
		}
	}
	return ""
}

// undoneBy: later put another value where st put its own, or deleted what st made.
func (st orderStep) undoneBy(later orderStep) bool {
	if !later.change {
		return false
	}
	if later.method == http.MethodDelete {
		made, below := strings.CutPrefix(later.path, strings.TrimRight(st.path, "/")+"/")
		return later.path == st.path || st.method == http.MethodPost && below && strings.Count(made, "/") < 2
	}
	if later.path != st.path || later.mutation != st.mutation {
		return false
	}
	for k, v := range st.fields {
		if w, ok := later.fields[k]; ok && !slices.Equal(v, w) {
			return true
		}
	}
	return false
}

// object is the last id in the path and the segment before it, or "".
func (st orderStep) object() (kind, id string) {
	t, segs := strings.Split(db.TemplatePath(st.path), "/"), strings.Split(st.path, "/")
	for i, seg := range segs {
		if i > 0 && i < len(t) && seg != t[i] {
			kind, id = segs[i-1], seg
		}
	}
	return kind, id
}

// names reports whether st is about that object: in its path, or in its body with a
// word for its kind ("ticket_id": 20, ticket(id: 20)). A number alone says nothing.
func (st orderStep) names(kind, id string) bool {
	if kind == "" || id == "" {
		return false
	}
	if strings.Contains(st.path+"/", "/"+kind+"/"+id+"/") {
		return true
	}
	word := strings.ToLower(kind)
	if w := strings.TrimRight(strings.TrimSuffix(word, "s"), "ei"); len(w) >= 3 {
		word = w
	}
	return strings.Contains(strings.ToLower(st.body), word) &&
		regexp.MustCompile(`(?:^|\W)`+regexp.QuoteMeta(id)+`(?:\W|$)`).MatchString(st.body)
}

// removes: st deleted the object its path ends with.
func (st orderStep) removes() bool {
	kind, id := st.object()
	path := strings.TrimRight(st.path, "/")
	if i := strings.LastIndex(path, "/"); st.method == http.MethodPost && i > 0 && removeSegment.MatchString(path[i+1:]) {
		return strings.HasSuffix(path[:i], "/"+kind+"/"+id)
	}
	return id != "" && st.method == http.MethodDelete && strings.HasSuffix(path, "/"+kind+"/"+id)
}

// within: o is about path or something below it.
func (st orderStep) within(path string) bool {
	return st.path == path || strings.HasPrefix(st.path, path+"/")
}

// accessOf is what the change st decides who may open: /orders/7 for
// /orders/7/share and for PATCH /orders/7 {"public": true}, or "".
func (st orderStep) accessOf() string {
	segs := strings.Split(st.path, "/")
	for i, seg := range segs {
		if i > 1 && accessSegment.MatchString(seg) && !apiRoot.MatchString(segs[i-1]) {
			return strings.Join(segs[:i], "/")
		}
	}
	for k := range st.fields {
		if accessField.MatchString(k) {
			return strings.TrimRight(st.path, "/")
		}
	}
	return ""
}

// changedSince looks for a change after the proof that touched what the evidence is
// about. A hunt puts back what it changed, so the same request then has another
// answer, which says nothing against the proof. That holds when the change took back
// a bound step, a membership a bound step won, or removed the object. When it took
// back a change nobody bound, that one may have given the right to the answer: the
// other account shared the object and stopped sharing it.
func changedSince(steps []orderStep) (out undoing) {
	proof := -1
	var bound []orderStep
	changed := false // a bound step before the proof changed something
	for i, st := range steps {
		if st.role == "proof" {
			proof = i
		}
		if st.role != "" {
			bound = append(bound, st)
		}
	}
	if proof < 0 {
		return out
	}
	for _, st := range steps[:proof] {
		changed = changed || st.role != "" && st.change
	}
	for _, later := range steps[proof+1:] {
		if !later.change || later.role != "" {
			continue
		}
		by := later.method + " " + later.path
		if slices.ContainsFunc(bound, func(b orderStep) bool { return b.change && b.undoneBy(later) }) {
			return undoing{by: by, whole: true}
		}
		kind, id := later.object()
		access := later.accessOf()
		ofAccess := access != "" && slices.ContainsFunc(bound, func(b orderStep) bool { return b.within(access) })
		if !ofAccess && !slices.ContainsFunc(bound, func(b orderStep) bool { return b.names(kind, id) }) {
			continue
		}
		found, gone := undoing{by: by}, later.removes() && !accessSegment.MatchString(kind)
		for i := proof - 1; i >= 0 && found.given == "" && !gone; i-- {
			if st := steps[i]; st.role == "" && st.change && st.undoneBy(later) {
				found.given = st.text()
			}
		}
		found.whole = found.given == "" && (gone || ofAccess && changed)
		if out.by == "" || found.given != "" && out.given == "" || found.whole && !out.whole && out.given == "" {
			out = found
		}
	}
	return out
}

// opens: st decides who may open the object o is about. Who belongs to a team or an
// organization is the usual preparation of a test, so it does not count.
func (st orderStep) opens(o orderStep) bool {
	access := orderStep{path: st.accessOf()}
	kind, id := access.object()
	return id != "" && strings.HasSuffix(access.path, "/"+id) && !accessHolder.MatchString(kind) && o.names(kind, id)
}

// creates: a POST that made a new object. Its values live in that object, so the
// same ones in another request say little.
func (st orderStep) creates() bool {
	return st.method == http.MethodPost && st.status == http.StatusCreated
}

// refused: for want of a right, not because the request was wrong or too early.
func (st orderStep) refused() bool {
	return st.status == http.StatusUnauthorized || st.status == http.StatusForbidden || st.status == http.StatusNotFound
}

func (st orderStep) text() string {
	s := st.method + " " + st.path
	if st.body != "" {
		s += " " + strings.Join(strings.Fields(clipReportText(secretValue.ReplaceAllString(st.body, "$1<HIDDEN>"), 160)), " ")
	}
	return fmt.Sprintf("%s (traffic_id %s, HTTP %d)", s, st.id, st.status)
}

func judgeProofOrder(steps []orderStep, quotes []string) (out proofOrder) {
	proof, action := -1, -1
	for i, st := range steps {
		if st.role == "proof" {
			proof = i
			if st.change {
				action = i
			}
		}
	}
	if proof < 0 {
		return out
	}
	// The change may be bound as something else, with the answer after it as proof.
	for i := proof - 1; i >= 0 && action < 0 && !steps[proof].change; i-- {
		if steps[i].role != "" && steps[i].change && steps[i].sameSession(steps[proof]) {
			action = i
		}
	}
	subject, end := steps[proof], proof
	if action >= 0 {
		subject = steps[action]
	}
	if len(subject.session) == 0 {
		return out
	}
	if steps[proof].change { // the read that shows the new state belongs to the proof
		for i := proof + 1; i < len(steps); i++ {
			if st := steps[i]; (st.role == "verification" || st.role == "supporting") && !st.change && st.status < 400 && len(st.session) > 0 {
				end = i
				break
			}
		}
	}
	at := max(action, 0)
	if action < 0 {
		at = proof
	}
	// The state before: the last bound baseline, or for a read the last time the
	// same session was refused the same request.
	start, refused := -1, false
	for i := at - 1; i >= 0 && start < 0; i-- {
		st := steps[i]
		same := st.sameSession(subject)
		switch {
		case action < 0 && same && st.method == subject.method && st.path == subject.path && st.body == subject.body && st.refused():
			start, refused = i, true
		case st.role == "baseline" && (action >= 0 || same):
			start = i
		}
	}

	var asked []string
	more := 0
	ask := func(st orderStep, text string) {
		if len(asked) == proofOrderAsk {
			more++
			return
		}
		out.ask, asked = append(out.ask, text), append(asked, st.method+" "+st.path)
	}
	what := subject.method + " " + subject.path
	for i, st := range steps[:end+1] {
		if i <= start || i == action || i == proof || !st.change || action >= 0 && st.sameRoute(subject) {
			continue
		}
		limit := end
		if i < at {
			limit = at
		}
		if slices.ContainsFunc(steps[i+1:limit+1], st.undoneBy) {
			continue
		}
		both, shown := "", st.sets(quotes, nil)
		if action >= 0 && !st.otherObject(subject) {
			both = st.sets(quotes, &subject)
		}
		if !st.sameSession(subject) {
			// Another account can have caused it too, but most often it works on its own.
			switch {
			case both != "" && start >= 0 && !st.creates():
				ask(st, fmt.Sprintf("another session sent %s, which sets the %s the proof shows", st.text(), both))
			case st.role != "" || !st.opens(subject):
			case refused:
				out.refuse = append(out.refuse, fmt.Sprintf("the same session was refused this request before (traffic_id %s, HTTP %d), then another session sent %s, which is not in the evidence and decides who may open this object. "+
					"If it gave the account the right to this answer, it is not a bug: use verdict reject. If it is a step of the attack, bind it as supporting and write it into the steps", steps[start].id, steps[start].status, st.text()))
			default:
				ask(st, "another session sent "+st.text()+", which decides who may open this object. If it gave the account of the proof the right to it, this is not a bug")
			}
			continue
		}
		switch {
		case both != "" && !st.creates() && !subject.creates():
			fix := "If a captured read between the two shows the old value, bind it as baseline"
			if i > at {
				fix = "If a captured read right after " + what + " shows the new value, bind it as verification"
			}
			out.refuse = append(out.refuse, fmt.Sprintf("the proof does not show that %s did it: the same session also sent %s, which sets the same %s, and nothing put it back. "+
				"%s. If the evidence shows that %s changes nothing on its own, use verdict reject. Otherwise use verdict lead with this next test: put the value back, read it, send %s alone, read it again",
				what, st.text(), both, fix, what, what))
		case st.role != "":
		case shown != "" && start >= 0 && !st.creates():
			out.refuse = append(out.refuse, fmt.Sprintf("the %s the proof shows was set by a request that is not in the evidence: the same session sent %s. "+
				"If it is a step of the attack, bind it as supporting and write it into the steps. If it alone explains the answer, use verdict lead (next test: undo it and repeat the check alone) or reject", shown, st.text()))
		case refused:
			out.refuse = append(out.refuse, fmt.Sprintf("the same session was refused this request before (traffic_id %s, HTTP %d) and then sent %s, which is not in the evidence. "+
				"If that is a step of the attack, bind it as supporting and write it into the steps. If it gave the account the right to this answer, it is not a bug of this route: use verdict lead (next test: undo it and repeat the check alone) or reject", steps[start].id, steps[start].status, st.text()))
		case start >= 0:
			ask(st, "the same session sent "+st.text())
		}
	}
	if more > 0 {
		out.ask = append(out.ask, fmt.Sprintf("and %d more changes: bind a later baseline when there is one", more))
	}
	if len(asked) > 0 {
		out.note = clipReportText("Between the state before and the proof the hunt also sent "+strings.Join(slices.Compact(asked), ", ")+".", 400)
	}
	return out
}
