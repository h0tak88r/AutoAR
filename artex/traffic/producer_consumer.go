package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	pcDefaultLimit  = 30
	pcMaxLimit      = 100
	pcScanLimit     = 2000
	pcBodyReadCap   = 128 << 10
	pcMaxIDsPerRow  = 24
	pcMaxTrackedIDs = 4000
	pcMaxJSONDepth  = 6
)

// ObjectFlowCandidate describes a Producer -> Consumer (P-API -> C-API) object
// identifier flow observed in recorded traffic: an identifier produced by one
// actor on a P-API and consumed on a C-API yields concrete BOLA/IDOR test targets
// without emitting any raw session tokens, cookies, or secrets.
//
// The producer/consumer split is BOLAZ's (arXiv:2507.02309), which derives it
// from source code by static taint tracking; here it is read from recorded
// traffic. The cross-identity replay a candidate leads to is what black-box
// scanners such as AuthProbe (arXiv:2607.20574) run from an API specification.
// A candidate is a lead, not a finding: nothing here knows who owns an object.
type ObjectFlowCandidate struct {
	Kind             string   `json:"kind"` // cross_actor_2xx_overlap | cross_actor_untested | producer_consumer_same_actor
	ProducerRoute    string   `json:"producer_route"`
	ConsumerRoute    string   `json:"consumer_route"`
	IDField          string   `json:"id_field"`
	IDKind           string   `json:"id_kind"` // uuid | prefixed | numeric
	ConsumerLocation string   `json:"consumer_location"`
	ProducerActor    string   `json:"producer_actor"`
	ConsumerActors   []string `json:"consumer_actors,omitempty"`
	UntestedActors   []string `json:"untested_actors,omitempty"`
	ObservedStatuses []int    `json:"observed_statuses,omitempty"`
	ProducerSampleID string   `json:"producer_sample_id"`
	ConsumerSampleID string   `json:"consumer_sample_id"`
	NextStep         string   `json:"next_step"`
}

// ObjectFlowReport is the bounded, read-only output of Traffic.ObjectFlow.
type ObjectFlowReport struct {
	Host             string                `json:"host"`
	Scanned          int                   `json:"scanned"`
	ScanTruncated    bool                  `json:"scan_truncated,omitempty"`
	ObservedActors   []string              `json:"observed_actors,omitempty"`
	TrackedObjectIDs int                   `json:"tracked_object_ids"`
	CandidateCount   int                   `json:"candidate_count"`
	Truncated        bool                  `json:"truncated,omitempty"`
	Candidates       []ObjectFlowCandidate `json:"candidates"`
}

var (
	pcUUIDRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	pcPrefixedRe = regexp.MustCompile(`^[a-zA-Z]{2,12}_[0-9a-zA-Z]{4,36}$`)
	pcNumericRe  = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)
	pcHexIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{24}$`) // MongoDB ObjectID
)

// pcSecretKeyFragments excludes credential-like JSON/form keys so secrets or
// tokens are never tracked or surfaced as object identifiers.
var pcSecretKeyFragments = []string{
	"pass", "secret", "token", "jwt", "auth", "cookie", "session",
	"apikey", "api_key", "key", "csrf", "xsrf", "nonce", "signature", "hash",
}

// pcIDKeyNames / suffixes identify structured object-identifier fields in JSON
// responses and request bodies.
var pcIDKeyExact = map[string]bool{
	"id": true, "uuid": true, "guid": true, "uid": true, "oid": true,
	"slug": true, "order": true, "invoice": true, "account": true, "record": true,
}

func pcIsSecretKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	// author_id names an object: the "auth" of "author" is not a credential,
	// the one of "authorization" is.
	if !strings.Contains(lk, "authoriz") {
		lk = strings.ReplaceAll(lk, "author", "")
	}
	for _, frag := range pcSecretKeyFragments {
		if strings.Contains(lk, frag) {
			return true
		}
	}
	return false
}

func pcIsIDKey(k string) bool {
	k = strings.TrimSpace(k)
	lk := strings.ToLower(k)
	if lk == "" || pcIsSecretKey(lk) {
		return false
	}
	if pcIDKeyExact[lk] {
		return true
	}
	word := pcLastWord(k)
	return !pcNotIDWords[word] && (strings.HasSuffix(word, "id") || word == "ref")
}

// pcLastWord returns the last word of a key, lower case: "order_id" and
// "orderId" give "id", "is_valid" gives "valid", "amountPaid" gives "paid",
// "userid" stays "userid".
func pcLastWord(k string) string {
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	i := len(k)
	for i > 0 {
		c := k[i-1]
		if c == '_' || c == '-' || c == '.' {
			break
		}
		i--
		if upper(c) && (i == 0 || !upper(k[i-1])) {
			break
		}
	}
	return strings.ToLower(k[i:])
}

// pcNotIDWords are common words that end in "id" and name no object:
// {"paid": 100} or {"is_valid": 42} must not make 100 or 42 an object ID.
var pcNotIDWords = map[string]bool{
	"valid": true, "invalid": true, "paid": true, "unpaid": true, "prepaid": true, "void": true, "avoid": true,
	"android": true, "grid": true, "liquid": true, "solid": true, "rapid": true, "hybrid": true, "fluid": true,
	"acid": true, "aid": true, "bid": true, "mid": true, "said": true, "kid": true, "raid": true, "laid": true,
}

func pcClassifyIDValue(raw string, fromIDKey bool) (string, string, bool) {
	val := strings.TrimSpace(raw)
	if len(val) == 0 || len(val) > 64 {
		return "", "", false
	}
	// Reject JWT-like dotted tokens or strings containing spaces/newlines.
	if strings.ContainsAny(val, " \t\r\n.") {
		return "", "", false
	}
	switch {
	case pcUUIDRe.MatchString(val):
		return strings.ToLower(val), "uuid", true
	case pcHexIDRe.MatchString(val):
		return strings.ToLower(val), "uuid", true
	case pcPrefixedRe.MatchString(val):
		// Skip common non-ID snake_case constants unless explicitly under an ID key.
		if !fromIDKey && strings.Count(val, "_") > 1 {
			return "", "", false
		}
		// Require at least one digit in prefixed IDs to avoid plain snake_case words like "user_profile".
		if !strings.ContainsAny(val, "0123456789") {
			return "", "", false
		}
		return val, "prefixed", true
	case fromIDKey && pcNumericRe.MatchString(val):
		// Skip tiny boolean-like 0/1 unless length >= 2 or explicitly > 1.
		if val == "1" {
			return "", "", false
		}
		return val, "numeric", true
	default:
		return "", "", false
	}
}

// pcActorFingerprint returns an opaque actor identifier derived from request
// auth headers ("anon" when no auth headers exist, or "actor:<8-hex>").
// Raw cookie/JWT/API-key values are never stored or returned.
//
// An actor is one distinct set of Authorization, X-Api-Key and Cookie values,
// not an account: a session whose token was refreshed, or whose Cookie header
// gained or lost any cookie, shows up as a new actor. Two actors can be the
// same user.
func pcActorFingerprint(reqHead string) string {
	_, headers := parseStoredRequestHead(reqHead)
	var parts []string
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		val := strings.TrimSpace(h.Value)
		if val == "" {
			continue
		}
		switch name {
		case "authorization", "x-api-key", "cookie":
			parts = append(parts, name+"="+val)
		}
	}
	if len(parts) == 0 {
		return "anon"
	}
	slices.Sort(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return "actor:" + hex.EncodeToString(sum[:4])
}

type pcProduced struct {
	idVal    string
	idKind   string
	idField  string
	route    string
	actor    string
	sampleID string
}

type pcConsumed struct {
	idVal    string
	route    string
	location string // path | query:<name> | body:<name>
	actor    string
	status   int
	sampleID string
}

// ObjectFlow correlates object identifiers produced in 2xx responses (P-APIs)
// with identifiers consumed in requests (C-APIs) across observed actors on host.
// Read-only: sends no network requests and emits no credentials or secrets.
func (t *Traffic) ObjectFlow(ctx context.Context, host string, limit int) (ObjectFlowReport, error) {
	return t.objectFlow(ctx, host, limit, nil)
}

// ObjectFlowForTasks is ObjectFlow restricted to exchanges captured by taskIDs.
func (t *Traffic) ObjectFlowForTasks(ctx context.Context, host string, limit int, taskIDs []int64) (ObjectFlowReport, error) {
	return t.objectFlow(ctx, host, limit, taskIDs)
}

func (t *Traffic) objectFlow(ctx context.Context, host string, limit int, taskIDs []int64) (ObjectFlowReport, error) {
	if strings.TrimSpace(host) == "" {
		return ObjectFlowReport{}, errors.New("host is required: pass a bare host, host:port, or URL")
	}
	if t == nil || t.db == nil {
		return ObjectFlowReport{}, errors.New("traffic store is not initialized")
	}
	hostName, port, err := normalizeSearchHost(host)
	if err != nil {
		return ObjectFlowReport{}, err
	}
	if limit <= 0 {
		limit = pcDefaultLimit
	}
	if limit > pcMaxLimit {
		limit = pcMaxLimit
	}

	// Match exact host and subdomains for bare DNS hosts; constrain exact
	// host and authority-anchored port when a port is given (matching Signals).
	includeSub := net.ParseIP(hostName) == nil && port == ""
	whereSQL, whereArgs := buildSignalWhere(hostName, port, includeSub)
	if cond, taskArgs := taskFilterSQL("e.task_id", taskIDs); cond != "" {
		whereSQL += cond
		whereArgs = append(whereArgs, taskArgs...)
	}
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	q := `SELECT e.id, e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY e.ts ASC, e.rowid ASC LIMIT ?`
	args := make([]any, 0, 2+len(whereArgs)+1)
	args = append(args, pcBodyReadCap, pcBodyReadCap)
	args = append(args, whereArgs...)
	args = append(args, pcScanLimit+1)

	rows, err := t.db.QueryContext(ctx, q, args...)
	if err != nil {
		return ObjectFlowReport{}, err
	}
	defer rows.Close()

	type rowSnap struct {
		id, method, route, rawURL, ctype string
		status                           int
		reqHead, respHead                string
		reqBody, respBody                []byte
		actor                            string
	}
	var snaps []rowSnap
	actorSet := map[string]bool{}
	scanTruncated := false
	for rows.Next() {
		if len(snaps) == pcScanLimit {
			scanTruncated = true
			break
		}
		var r rowSnap
		var tmpl string
		if err := rows.Scan(&r.id, &r.method, &tmpl, &r.rawURL, &r.status, &r.ctype, &r.reqHead, &r.reqBody, &r.respHead, &r.respBody); err != nil {
			return ObjectFlowReport{}, err
		}
		r.method = strings.ToUpper(strings.TrimSpace(r.method))
		if r.method == "" {
			r.method = "GET"
		}
		tmpl = strings.TrimSpace(tmpl)
		if tmpl == "" {
			if u, perr := url.Parse(r.rawURL); perr == nil {
				tmpl = db.TemplatePath(u.EscapedPath())
			}
		}
		r.route = r.method + " " + tmpl
		r.actor = pcActorFingerprint(r.reqHead)
		actorSet[r.actor] = true
		snaps = append(snaps, r)
	}
	if err := rows.Err(); err != nil {
		return ObjectFlowReport{}, err
	}

	// Pass 1: collect produced object IDs from 2xx responses (JSON + Location headers).
	producedByVal := map[string][]pcProduced{}
	for _, r := range snaps {
		if r.status < 200 || r.status >= 300 {
			continue
		}
		if len(producedByVal) >= pcMaxTrackedIDs {
			break
		}
		seenInRow := 0
		recordProd := func(val, kind, field string) {
			if seenInRow >= pcMaxIDsPerRow || len(producedByVal) >= pcMaxTrackedIDs {
				return
			}
			// Avoid duplicating same (val, producer_route, actor).
			for _, existing := range producedByVal[val] {
				if existing.route == r.route && existing.actor == r.actor {
					return
				}
			}
			producedByVal[val] = append(producedByVal[val], pcProduced{
				idVal:    val,
				idKind:   kind,
				idField:  field,
				route:    r.route,
				actor:    r.actor,
				sampleID: r.id,
			})
			seenInRow++
		}

		// Check Location header (common for 201 Created POST producers).
		_, _, respHeaders := parseStoredResponseHead(r.respHead)
		if loc := findHeaderValue(respHeaders, "Location"); loc != "" {
			if u, perr := url.Parse(loc); perr == nil {
				for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
					if val, kind, ok := pcClassifyIDValue(seg, true); ok {
						recordProd(val, kind, "header.Location")
					}
				}
			}
		}

		// Decode compressed response if needed, bounded to pcBodyReadCap.
		body := r.respBody
		if enc := findHeaderValue(respHeaders, "Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			if dec, derr := identityResponseBody(bytes.NewReader(body), enc); derr == nil {
				body = dec
			}
		}
		if parsed, ok := identityJSON(body); ok {
			pcWalkJSONIDs(parsed, "", 0, recordProd)
		}
	}

	// Pass 2: collect consumer observations where any request uses a tracked object ID.
	var consumed []pcConsumed
	for _, r := range snaps {
		u, perr := url.Parse(r.rawURL)
		if perr == nil {
			// Path segments.
			for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
				if val, _, ok := pcClassifyIDValue(seg, true); ok {
					if _, tracked := producedByVal[val]; tracked {
						consumed = append(consumed, pcConsumed{
							idVal: val, route: r.route, location: "path",
							actor: r.actor, status: r.status, sampleID: r.id,
						})
					}
				}
			}
			// Query params.
			qvals := u.Query()
			qkeys := make([]string, 0, len(qvals))
			for k := range qvals {
				qkeys = append(qkeys, k)
			}
			slices.Sort(qkeys)
			for _, k := range qkeys {
				if pcIsSecretKey(k) {
					continue
				}
				for _, v := range qvals[k] {
					if val, _, ok := pcClassifyIDValue(v, pcIsIDKey(k)); ok {
						if _, tracked := producedByVal[val]; tracked {
							consumed = append(consumed, pcConsumed{
								idVal: val, route: r.route, location: "query:" + k,
								actor: r.actor, status: r.status, sampleID: r.id,
							})
						}
					}
				}
			}
		}

		// Request body (JSON or urlencoded form).
		if len(r.reqBody) > 0 {
			if parsed, ok := identityJSON(r.reqBody); ok {
				pcWalkJSONIDs(parsed, "", 0, func(val, _ string, field string) {
					if _, tracked := producedByVal[val]; tracked {
						consumed = append(consumed, pcConsumed{
							idVal: val, route: r.route, location: "body:" + field,
							actor: r.actor, status: r.status, sampleID: r.id,
						})
					}
				})
			} else if form, ferr := url.ParseQuery(string(r.reqBody)); ferr == nil && len(form) > 0 {
				fkeys := make([]string, 0, len(form))
				for k := range form {
					fkeys = append(fkeys, k)
				}
				slices.Sort(fkeys)
				for _, k := range fkeys {
					if pcIsSecretKey(k) {
						continue
					}
					for _, v := range form[k] {
						if val, _, ok := pcClassifyIDValue(v, pcIsIDKey(k)); ok {
							if _, tracked := producedByVal[val]; tracked {
								consumed = append(consumed, pcConsumed{
									idVal: val, route: r.route, location: "body:" + k,
									actor: r.actor, status: r.status, sampleID: r.id,
								})
							}
						}
					}
				}
			}
		}
	}

	allActors := sortedStrings(actorSet)

	// Pass 3: aggregate into deduplicated (producer_route, consumer_route, id_field, producer_actor) candidates.
	type candKey struct {
		prodRoute string
		consRoute string
		idField   string
		location  string
		prodActor string
	}
	type candAcc struct {
		key            candKey
		idKind         string
		prodSampleID   string
		consSampleID   string
		cross2xxSample string
		consumerActors map[string]bool
		statuses       map[int]bool
		crossActor2xx  bool
		sameActor2xx   bool
	}
	accMap := map[candKey]*candAcc{}
	for _, c := range consumed {
		prods := producedByVal[c.idVal]
		for _, p := range prods {
			// Skip self-loop where identical exchange produced and consumed the same ID.
			if p.sampleID == c.sampleID {
				continue
			}
			k := candKey{
				prodRoute: p.route,
				consRoute: c.route,
				idField:   p.idField,
				location:  c.location,
				prodActor: p.actor,
			}
			a, ok := accMap[k]
			if !ok {
				a = &candAcc{
					key:            k,
					idKind:         p.idKind,
					prodSampleID:   p.sampleID,
					consSampleID:   c.sampleID,
					consumerActors: map[string]bool{},
					statuses:       map[int]bool{},
				}
				accMap[k] = a
			}
			a.consumerActors[c.actor] = true
			a.statuses[c.status] = true
			if c.status >= 200 && c.status < 300 {
				if c.actor != p.actor {
					a.crossActor2xx = true
					if a.cross2xxSample == "" {
						a.cross2xxSample = c.sampleID
					}
				} else {
					a.sameActor2xx = true
				}
			}
		}
	}

	candidates := make([]ObjectFlowCandidate, 0, len(accMap))
	for _, a := range accMap {
		consActors := sortedStrings(a.consumerActors)
		var untested []string
		for _, act := range allActors {
			if act == a.key.prodActor {
				continue
			}
			if !a.consumerActors[act] {
				untested = append(untested, act)
			}
		}
		var kind, nextStep string
		consSample := a.consSampleID
		switch {
		case a.crossActor2xx:
			kind = "cross_actor_2xx_overlap"
			if a.cross2xxSample != "" {
				consSample = a.cross2xxSample
			}
			nextStep = "verify resource ownership and run diff_identity between producer-actor and cross-actor consumer exchanges"
		case len(untested) > 0 && a.sameActor2xx:
			kind = "cross_actor_untested"
			nextStep = "replay consumer route with an object ID from producer_sample_id using an untested actor session, then verify with diff_identity"
		default:
			kind = "producer_consumer_same_actor"
			nextStep = "register or authenticate a second actor and test consumer route with producer_sample_id's object identifier"
		}
		if kind != "cross_actor_2xx_overlap" && pcMutates(a.key.consRoute) {
			nextStep += "; this route changes state: replay it only on an object created for this test"
		}
		candidates = append(candidates, ObjectFlowCandidate{
			Kind:             kind,
			ProducerRoute:    a.key.prodRoute,
			ConsumerRoute:    a.key.consRoute,
			IDField:          a.key.idField,
			IDKind:           a.idKind,
			ConsumerLocation: a.key.location,
			ProducerActor:    a.key.prodActor,
			ConsumerActors:   consActors,
			UntestedActors:   untested,
			ObservedStatuses: sortedInts(a.statuses),
			ProducerSampleID: a.prodSampleID,
			ConsumerSampleID: consSample,
			NextStep:         nextStep,
		})
	}

	rankKind := func(k string) int {
		switch k {
		case "cross_actor_2xx_overlap":
			return 0
		case "cross_actor_untested":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		ri, rj := rankKind(candidates[i].Kind), rankKind(candidates[j].Kind)
		if ri != rj {
			return ri < rj
		}
		if candidates[i].ConsumerRoute != candidates[j].ConsumerRoute {
			return candidates[i].ConsumerRoute < candidates[j].ConsumerRoute
		}
		if candidates[i].ProducerRoute != candidates[j].ProducerRoute {
			return candidates[i].ProducerRoute < candidates[j].ProducerRoute
		}
		if candidates[i].IDField != candidates[j].IDField {
			return candidates[i].IDField < candidates[j].IDField
		}
		return candidates[i].ProducerActor < candidates[j].ProducerActor
	})

	totalCandidates := len(candidates)
	truncated := false
	if len(candidates) > limit {
		candidates = candidates[:limit]
		truncated = true
	}

	return ObjectFlowReport{
		Host:             displayHost,
		Scanned:          len(snaps),
		ScanTruncated:    scanTruncated,
		ObservedActors:   allActors,
		TrackedObjectIDs: len(producedByVal),
		CandidateCount:   totalCandidates,
		Truncated:        truncated,
		Candidates:       candidates,
	}, nil
}

// pcMutates reports whether a "METHOD /template" route changes state.
func pcMutates(route string) bool {
	method, _, _ := strings.Cut(route, " ")
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return false
	}
	return true
}

func pcWalkJSONIDs(v any, prefix string, depth int, emit func(val, kind, field string)) {
	if depth > pcMaxJSONDepth || v == nil {
		return
	}
	switch node := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(node))
		for k := range node {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if pcIsSecretKey(k) {
				continue
			}
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			isID := pcIsIDKey(k)
			switch child := node[k].(type) {
			case string:
				if val, kind, ok := pcClassifyIDValue(child, isID); ok {
					emit(val, kind, path)
				}
			case json.Number:
				if val, kind, ok := pcClassifyIDValue(child.String(), isID); ok {
					emit(val, kind, path)
				}
			default:
				pcWalkJSONIDs(child, path, depth+1, emit)
			}
		}
	case []any:
		lim := min(len(node), 20)
		for i := range lim {
			pcWalkJSONIDs(node[i], prefix, depth+1, emit)
		}
	}
}

func sortedStrings(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (t *Traffic) objectFlowTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_object_flow",
		Description: "Analyze recorded HTTP traffic for Producer -> Consumer (P-API -> C-API) object identifier flows " +
			"to surface concrete BOLA/IDOR candidates. Tracks object IDs (UUIDs, prefixed IDs, numeric IDs) returned in 2xx responses " +
			"and correlates them with routes consuming those IDs in path segments, query parameters, or request bodies across actors. " +
			"Flags cross_actor_2xx_overlap (another actor received 2xx for an ID produced by a different actor) and cross_actor_untested " +
			"(an actor consumed its own object ID, but other observed actors have not been tested yet). " +
			"An actor is one distinct set of Authorization, X-Api-Key and Cookie values, not an account: a refreshed token or a changed cookie " +
			"shows up as a new actor, and an object may be public. Confirm which account each actor is and who owns the object before reporting. " +
			"Read-only: sends no network requests and emits no passwords, cookies, JWTs, or secret values.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Target host (required; bare host, host:port, or URL; includes subdomains)"},
				"limit": map[string]any{"type": "integer", "description": "Maximum number of candidates to return (default 30, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			report, err := t.ObjectFlowForTasks(ctx, args.Host, args.Limit, taskIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(report.Candidates) == 0 {
				return actool.Text(fmt.Sprintf("No producer->consumer object ID flows observed for %s (scanned %d exchanges, tracked %d object IDs).",
					report.Host, report.Scanned, report.TrackedObjectIDs)), nil
			}
			raw, _ := json.Marshal(report)
			return actool.Text(string(raw)), nil
		},
	})
}
