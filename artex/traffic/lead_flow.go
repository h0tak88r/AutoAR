package traffic

import (
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unique"
)

// The leads that only the planner reads from the recorded traffic. An agent that
// calls a traffic tool has traffic_object_flow and traffic_ai_surface for them.
const (
	flowLeadMax  = 32 // object flows per task
	aiLeadMax    = 16 // AI routes per task
	speedLeadMax = 8  // routes with two speeds per task

	flowMaxIDs     = 256 // object ids kept of what one answer gives
	flowDetailHead = 51  // characters for the field and the route, before the advice
	speedWindow    = 64  // newest answers of a route that are compared
	speedMinTurns  = 3
)

// rowLeads is what one exchange contributes to these leads.
type rowLeads struct {
	route unique.Handle[string] // the template as the leads show it
	given []objectID            // that the answer handed to its sender
	// The answer held more ids than were kept, or was cut: what its sender knows is
	// not known in full.
	incomplete bool
	named      []objectID // that the request asked for
	own        []uint64   // the sender's own id: the subject of a token it sent
	denied     bool       // a 2xx answer that refuses in its text
	aiCats     unique.Handle[string]
	aiSigns    unique.Handle[string]
	status     int
	durationMS int64
}

// objectID is a hashed object id. A plain number names an object only together with
// what it counts, so noun is part of it; any other id is unique on its own.
type objectID struct {
	val, noun uint64
	field     unique.Handle[string] // where it stood; "" for a link in a page
}

func newRowLeads(x signalExchange, method, mime, tmpl string, reqHeaders, respHeaders []HARHeader, decodedResp []byte, respText string) rowLeads {
	route := leadRoute(tmpl)
	l := rowLeads{route: unique.Make(route), status: x.status, durationMS: x.durationMS}
	ok := x.status >= 200 && x.status < 300
	rawPath := ""
	if u, err := url.Parse(x.url); err == nil {
		rawPath = u.EscapedPath()
	}
	// The items of a list share their field names. A name is of the target's choosing.
	fields := map[string]unique.Handle[string]{}
	id := func(val, kind, field, noun string) (objectID, bool) {
		if kind == "numeric" && noun == "" {
			return objectID{}, false
		}
		name, known := fields[field]
		if !known {
			name = unique.Make(cleanSignalDetail(redactSignalText(field)))
			fields[field] = name
		}
		o := objectID{val: rowHash(val), field: name}
		if kind == "numeric" {
			o.noun = rowHash(noun)
		}
		return o, true
	}
	asked := map[uint64]bool{}
	if method != http.MethodHead && method != http.MethodOptions {
		pcWalkRequestIDs(x.url, x.reqBody, func(val, kind, location string) {
			asked[rowHash(val)] = true
			noun := pathNounBefore(rawPath, val)
			where := strings.IndexByte(location, ':') + 1
			if location != "path" {
				noun = fieldNoun(location[where:], route)
			}
			if o, fine := id(val, kind, location[:where]+lastName(location[where:]), noun); fine {
				l.named = append(l.named, o)
			}
		})
	}
	if ok {
		seen := map[objectID]bool{}
		give := func(val, kind, field, noun string) {
			// First, because a hostile answer can have a new name for every id.
			if len(l.given) == flowMaxIDs {
				l.incomplete = true
				return
			}
			o, fine := id(val, kind, field, noun)
			if !fine || asked[o.val] || seen[o] {
				return
			}
			seen[o] = true
			l.given = append(l.given, o)
		}
		// Every item of a list counts: an object that the other account was shown too
		// is no lead.
		pcWalkResponseIDs(respHeaders, decodedResp, signalMaxBodyParse, func(val, kind, field string) {
			give(val, kind, givenField(field), fieldNoun(field, route))
		})
		if strings.Contains(mime, "html") {
			walkLinkIDs(respText, func(val, kind, noun string) { give(val, kind, "", noun) })
		}
		l.incomplete = l.incomplete || len(decodedResp) >= signalMaxBodyParse
		l.denied = len(l.named) > 0 && (accessDeniedRe.MatchString(respText) || accessPasswordInputRe.MatchString(respText))
	}
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization", "cookie", "x-api-key":
			for _, tok := range strings.FieldsFunc(h.Value, func(r rune) bool { return strings.ContainsRune(" ;=", r) }) {
				if sub := jwtSubject(tok); sub != "" {
					l.own = append(l.own, rowHash(sub))
				}
			}
		}
	}

	marks := classifyAIExchange(rawPath, mime, reqHeaders, respHeaders, x.reqBody, decodedResp, map[string]bool{}, map[string]bool{})
	signs := sortedStrings(marks.indicators)
	// A path alone is a guess of ours until the server takes it.
	sure := slices.ContainsFunc(signs, func(s string) bool { return !strings.HasPrefix(s, "path:") })
	refused := slices.Contains([]int{400, 401, 403, 405, 422, 429}, x.status)
	if len(marks.cats) > 0 && mime != "text/html" && (ok || refused && sure) {
		l.aiCats, l.aiSigns = unique.Make(strings.Join(sortedStrings(marks.cats), ",")), unique.Make(strings.Join(signs, "\n"))
	} else {
		l.aiCats, l.aiSigns = unique.Make(""), unique.Make("")
	}
	return l
}

// routeWordRe matches words with a number, which a route can have as well: login_oauth2,
// sign_sha256, orders_2024.
var routeWordRe = regexp.MustCompile(`_[a-z]*([0-9]{1,3}|(19|20)[0-9]{2})$`)

// leadRoute is a template without the ids that it still has: one that names its kind,
// like ord_81726, is no placeholder there. A lead would show it, and each object would
// be a route of its own.
func leadRoute(tmpl string) string {
	segs := strings.Split(tmpl, "/")
	for i, seg := range segs {
		seg, _ = url.PathUnescape(seg) // empty for a broken escape, which is no id
		if _, _, ok := pcClassifyIDValue(seg, true); ok && !routeWordRe.MatchString(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// lastName is the field at the end of a JSON path. The names before it can be data
// of the target: an answer can have its objects under their ids or their owners.
func lastName(path string) string { return path[strings.LastIndexByte(path, '.')+1:] }

// givenField names the field of an answer that gave an id. A name that does not say
// id can be data as well: {"alice": "<uuid>"}.
func givenField(path string) string {
	if name := lastName(path); isIDWord(pcLastWord(name)) {
		return name
	}
	return "id"
}

func isIDWord(word string) bool {
	return word == "id" || word == "ids" || word == "uuid" || word == "guid" || word == "ref"
}

// walkLinkIDs emits the object ids of a page, with the word in front of them: any uuid,
// and what stands in a link as a path segment or a parameter.
func walkLinkIDs(page string, emit func(val, kind, noun string)) {
	word := func(c byte) bool { return deceptionPathChar(c) && c != '.' }
	prev := ""
	for i := 0; i < len(page); {
		if !word(page[i]) {
			i++
			continue
		}
		start := i
		for i < len(page) && word(page[i]) {
			i++
		}
		tok := page[start:i]
		if start > 0 && strings.ContainsAny(tok, "0123456789") {
			linked := page[start-1] == '/' || page[start-1] == '='
			if val, kind, ok := pcClassifyIDValue(tok, true); ok && (linked || kind == "uuid") {
				noun := singular(prev)
				if page[start-1] == '=' {
					noun = fieldNoun(prev, "")
				}
				emit(val, kind, noun)
			}
		}
		prev = tok
	}
}

// fieldNoun returns what an id field counts: "order" for order_id, orderId,
// orders.id and, when the field does not say, for a route that ends in /orders.
func fieldNoun(field, tmpl string) string {
	parts := strings.Split(field, ".")
	if field == "header.Location" {
		parts = nil
	}
	for _, name := range slices.Backward(parts) {
		if c := name[:min(1, len(name))]; c >= "0" && c <= "9" {
			continue // the objects stand under their ids
		}
		if w := pcLastWord(name); isIDWord(w) {
			name = strings.TrimRight(name[:len(name)-len(w)], "_-.")
		} else {
			name = strings.TrimSuffix(name, "id")
		}
		switch w := pcLastWord(name); w {
		case "", "data", "item", "items", "result", "results", "list", "rows", "content":
		default:
			return singular(w)
		}
	}
	for _, seg := range slices.Backward(strings.Split(tmpl, "/")) {
		if seg != "" && seg[0] != '{' {
			return singular(seg)
		}
	}
	return ""
}

// pathNounBefore returns the word in front of an id in a path.
func pathNounBefore(path, val string) string {
	segs := strings.Split(path, "/")
	if i := slices.IndexFunc(segs, func(s string) bool { return strings.EqualFold(s, val) }); i > 0 {
		return singular(segs[i-1])
	}
	return ""
}

func singular(word string) string {
	word = strings.ToLower(word)
	if s, ok := strings.CutSuffix(word, "ies"); ok {
		return s + "y"
	}
	return strings.TrimSuffix(word, "s")
}

// objectFlowLeads finds the objects that one account was given and another account
// read: a list of orders, then one of them asked for with other credentials. Who
// sent a request is what the access replay found, so a renewed token or a
// tracking cookie does not make a second account. Nothing here knows who may read an
// object, so what looks shared is left out: an object that its reader or an
// anonymous caller was given too, and a route that answers without credentials.
func objectFlowLeads(rows []*signalRow, access *accessObserver) []PassiveSignal {
	type sender struct{ host, ident string }
	type object struct {
		host      string
		val, noun uint64
	}
	type owner struct {
		ident  string
		shared bool
		first  int    // the oldest answer that gave it
		from   string // the field and the route of that answer
	}
	wanted := map[object]*owner{}
	open := map[string]bool{}
	unsure := map[sender]bool{}
	own := map[sender]map[uint64]bool{}
	route := func(i int) string {
		return access.exchanges[i].host + "|" + rows[i].method + "|" + rows[i].leads.route.Value()
	}
	reads := func(i int) bool {
		x := access.exchanges[i]
		return x.status >= 200 && x.status < 300 && !x.static && !rows[i].leads.denied
	}
	for i, row := range rows {
		who := sender{access.exchanges[i].host, access.idents[i]}
		if reads(i) {
			if who.ident == "anon" {
				open[route(i)] = true
			}
			if isAccount(who.ident) {
				for _, id := range row.leads.named {
					wanted[object{who.host, id.val, id.noun}] = &owner{}
				}
			}
		}
		if row.leads.incomplete || row.blobMissing {
			unsure[who] = true
		}
		for _, sub := range row.leads.own {
			if own[who] == nil {
				own[who] = map[uint64]bool{}
			}
			own[who][sub] = true
		}
	}
	for i, row := range rows { // newest first
		host, ident := access.exchanges[i].host, access.idents[i]
		for _, id := range row.leads.given {
			o := wanted[object{host, id.val, id.noun}]
			if o == nil || ident == "" {
				continue
			}
			o.shared = o.shared || !isAccount(ident) || o.ident != "" && o.ident != ident
			o.ident = ident
			if field := id.field.Value(); field != "" {
				o.first, o.from = i, field+" of "+row.method+" "+row.leads.route.Value()
			}
		}
	}
	byKey := map[string]*PassiveSignal{}
	for i, row := range rows {
		who := sender{access.exchanges[i].host, access.idents[i]}
		if !reads(i) || !isAccount(who.ident) || unsure[who] || open[route(i)] {
			continue
		}
		for _, id := range row.leads.named {
			o := wanted[object{who.host, id.val, id.noun}]
			if o.shared || o.from == "" || o.ident == who.ident || o.first <= i || own[who][id.val] {
				continue
			}
			where, param, _ := strings.Cut(id.field.Value(), ":")
			key := "OBJECT_CROSS_ACCOUNT|" + route(i) + "|" + param + "|" + where
			if lead := byKey[key]; lead != nil {
				lead.Count++
				continue
			}
			from := cleanSignalDetail(redactSignalText(o.from))
			if len(from) > flowDetailHead {
				from = truncateUTF8([]byte(from), flowDetailHead-3) + "..."
			}
			byKey[key] = &PassiveSignal{
				Key: key, Kind: "OBJECT_CROSS_ACCOUNT", Severity: "medium", Host: who.host, Method: row.method, Template: row.leads.route.Value(),
				Param: param, Context: where, Count: 1, SampleID: row.id,
				Detail: from + ": given to one account only, another account got 2xx with it; confirm with diff_identity, traffic_object_flow",
			}
		}
	}
	return sortedLeads(byKey)
}

// isAccount is isAccountIdentity for an exchange that may have no sender on file.
func isAccount(ident string) bool { return ident != "" && isAccountIdentity(ident) }

// aiSurfaceLeads names the routes that showed a sure sign of a language model, a
// retrieval store, agent tools or an MCP server.
func aiSurfaceLeads(rows []*signalRow, access *accessObserver) []PassiveSignal {
	type route struct{ cats, signs map[string]bool }
	routes := map[string]*route{}
	byKey := map[string]*PassiveSignal{}
	for i, row := range rows {
		cats := row.leads.aiCats.Value()
		if cats == "" {
			continue
		}
		host, tmpl := access.exchanges[i].host, row.leads.route.Value()
		key := "AI_SURFACE|" + host + "|" + row.method + "|" + tmpl
		if byKey[key] == nil {
			byKey[key] = &PassiveSignal{Key: key, Kind: "AI_SURFACE", Severity: "medium", Host: host, Method: row.method, Template: tmpl, SampleID: row.id}
			routes[key] = &route{map[string]bool{}, map[string]bool{}}
		}
		byKey[key].Count++
		for _, c := range strings.Split(cats, ",") {
			routes[key].cats[c] = true
		}
		for _, s := range strings.Split(row.leads.aiSigns.Value(), "\n") {
			routes[key].signs[s] = true
		}
	}
	for key, r := range routes {
		signs := sortedStrings(r.signs)
		// What was sent and answered says more than the path, which the lead has.
		slices.SortStableFunc(signs, func(a, b string) int {
			return strings.Count(a, "path:") - strings.Count(b, "path:")
		})
		byKey[key].Context = strings.Join(sortedStrings(r.cats), ",")
		byKey[key].Detail = "signs: " + strings.Join(signs[:min(3, len(signs))], ", ") + "; use traffic_ai_surface"
	}
	return sortedLeads(byKey)
}

// twoSpeedLeads names the routes that answer at two speeds and go back and forth
// between them. Only answers of one status are compared: a refusal is faster than a
// page.
func twoSpeedLeads(rows []*signalRow, access *accessObserver) []PassiveSignal {
	type series struct {
		newest    int
		durations []int64
	}
	byRoute := map[string]*series{}
	for i, row := range rows {
		if row.leads.durationMS <= 0 {
			continue
		}
		key := "TIMING_ANOMALY|two_speeds|" + access.exchanges[i].host + "|" + row.method + "|" + row.leads.route.Value() + "\n" + strconv.Itoa(row.leads.status)
		s := byRoute[key]
		if s == nil {
			s = &series{newest: i}
			byRoute[key] = s
		}
		if len(s.durations) < speedWindow {
			s.durations = append(s.durations, row.leads.durationMS)
		}
	}
	byKey := map[string]*PassiveSignal{}
	for _, k := range slices.Sorted(maps.Keys(byRoute)) {
		s := byRoute[k]
		key, _, _ := strings.Cut(k, "\n")
		for _, middle := range latencySplits(s.durations) {
			turns := 0
			for i := 1; i < len(s.durations); i++ {
				if (s.durations[i] > middle) != (s.durations[i-1] > middle) {
					turns++
				}
			}
			if turns < speedMinTurns || byKey[key] != nil && byKey[key].Count >= len(s.durations) {
				continue
			}
			row := rows[s.newest]
			byKey[key] = &PassiveSignal{
				Key: key, Kind: "TIMING_ANOMALY", Severity: "medium", Host: access.exchanges[s.newest].host, Method: row.method, Template: row.leads.route.Value(),
				Context: "two_speeds", Count: len(s.durations), SampleID: row.id,
				Detail: "answers at two speeds, split at " + strconv.FormatInt(middle, 10) + " ms, " + strconv.Itoa(turns) +
					" switches in " + strconv.Itoa(len(s.durations)) + " answers; a cache or a second backend can explain it: repeat one request to tell",
			}
		}
	}
	return sortedLeads(byKey)
}

// sortedLeads puts the leads seen most often first, for the cut per task.
func sortedLeads(byKey map[string]*PassiveSignal) []PassiveSignal {
	out := make([]PassiveSignal, 0, len(byKey))
	for _, sig := range byKey {
		out = append(out, *sig)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}
