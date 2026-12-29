package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	authMatrixTool          = "AuthMatrix"
	authMatrixMaxEndpoints  = 24
	authMatrixMaxIdentities = 3 // besides anon and the owner
	authMatrixMaxRequests   = 64
	authMatrixMaxMutations  = 4
	authMatrixMaxHeaders    = 8
	authMatrixMaxFailures   = 2 // transport failures in a row
	authMatrixTimeoutMS     = 10_000
	authMatrixMaxRun        = 4 * time.Minute
)

// authMatrixRule is code-owned and sent only while traffic is recorded, when
// AuthMatrix exists.
const authMatrixRule = "\n- Access control (IDOR, BOLA, privilege escalation): once authenticated requests are recorded, use AuthMatrix instead of curl loops. Give it exchange ids of the owner's requests and an exchange id, headers, or live browser session label (check browser_sessions) for each other account: it replays them without credentials and as each account, compares every answer with the owner's, and records each request (blindly redacting live browser session credentials). Its access_gap rows are leads: confirm who owns the object and who should have access before report_finding, and cite the exchange ids of the row."

const authMatrixNote = "Every class is a lead, never a finding. access_gap: this identity got the owner's content, or its mutation was accepted. public_identical: the anonymous request got the same content. denied: refused. inconclusive: see reasons. " +
	"Before report_finding, read the exchanges with traffic_get and establish who owns the object and what each account should be allowed to do: content that every logged-in user may read is not a vulnerability, and an administrator may be entitled to it. Cite owner.exchange_id and the exchange_id of the row."

// accessExchangeReader is the part of the traffic store that AuthMatrix reads.
type accessExchangeReader interface {
	AccessExchange(ctx context.Context, taskID int64, id string) (traffic.AccessExchange, error)
}

type authMatrixPrincipal struct {
	Label      string        `json:"label"`
	ExchangeID string        `json:"exchange_id"`
	Headers    []wire.Header `json:"headers"`
	Session    string        `json:"session"`
}

type authMatrixInput struct {
	Endpoints      []string              `json:"endpoints"`
	Identities     []authMatrixPrincipal `json:"identities"`
	Owner          *authMatrixPrincipal  `json:"owner"`
	AllowMutations bool                  `json:"allow_mutations"`
}

// authMatrixIdentity is one resolved principal. Its credentials never leave Go.
type authMatrixIdentity struct {
	label, principal string
	credentials      []traffic.HARHeader
	fromSession      bool
	credsByURL       map[string][]traffic.HARHeader
}

type authMatrixAnswer struct {
	Status     int    `json:"status,omitempty"`
	Bytes      int    `json:"bytes"`
	ExchangeID string `json:"exchange_id,omitempty"`
	Error      string `json:"error,omitempty"`

	ms int64 // from the first byte of the connection to the end of the answer
}

type authMatrixCell struct {
	Identity string   `json:"identity"`
	Class    string   `json:"class"`
	Reasons  []string `json:"reasons"`
	authMatrixAnswer
	SamePercent   int      `json:"same_percent,omitempty"`
	ChangedFields []string `json:"changed_fields,omitempty"`
	Location      string   `json:"location,omitempty"`
}

type authMatrixRow struct {
	Endpoint         string            `json:"endpoint,omitempty"`
	SourceExchangeID string            `json:"source_exchange_id"`
	Mutation         bool              `json:"mutation,omitempty"`
	NotSent          string            `json:"not_sent,omitempty"`
	OwnerPrincipal   string            `json:"owner_principal,omitempty"`
	Owner            *authMatrixAnswer `json:"owner,omitempty"`
	Results          []authMatrixCell  `json:"results,omitempty"`

	source          traffic.AccessExchange
	carried         []traffic.HARHeader
	csrf            traffic.AccessCookieCSRF
	owner           authMatrixIdentity
	ownerOverridden bool
	object          bool
	usesSession     bool
}

func authMatrixPrincipalSchema(description string, required ...any) map[string]any {
	schema := map[string]any{
		"type": "object", "description": description,
		"properties": map[string]any{
			"label":       map[string]any{"type": "string", "description": "short name shown in the result, such as user_b or admin: letters, digits, _ and -, at most 24"},
			"exchange_id": map[string]any{"type": "string", "description": "a recorded exchange of this task whose request carries this account's credentials; preferred, they are reused without being shown"},
			"session":     map[string]any{"type": "string", "description": "label of a live RAM-only browser session from browser_sessions; credentials are matched per endpoint URL in Go and redacted from recorded traffic"},
			"headers": map[string]any{
				"type": "array", "maxItems": authMatrixMaxHeaders,
				"description": "credential headers of this account, only when no recorded exchange carries them",
				"items": map[string]any{"type": "object", "properties": map[string]any{
					"name": map[string]any{"type": "string"}, "value": map[string]any{"type": "string"},
				}, "required": []any{"name", "value"}},
			},
		},
	}
	if len(required) > 0 { // some providers refuse a null list
		schema["required"] = required
	}
	return schema
}

func (t *ToolSet) authMatrixTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: authMatrixTool,
		Description: "Replay recorded authenticated requests under other identities and compare the answers, to find missing access control (IDOR, BOLA, privilege escalation). " +
			"For each endpoint it sends the request again as its owner, then without credentials (anon), then as each given account, and classes every answer as access_gap, denied, public_identical or inconclusive, with the recorded exchange_id of each request as evidence. " +
			"Endpoints are exchange ids of this task on one origin, not URLs; to test another object, first record the owner's request for it. " +
			fmt.Sprintf("Bounded: at most %d endpoints and %d requests per call, one at a time, no redirect followed; it stops on a rate limit or a bot check. ", authMatrixMaxEndpoints, authMatrixMaxRequests) +
			fmt.Sprintf("Only reads are sent by default. allow_mutations also sends POST, PUT, PATCH, DELETE and state-changing GET routes, at most %d of them, each up to the first identity that is accepted: use it only on objects of your own test accounts. ", authMatrixMaxMutations) +
			"Requests that hold a credential in their URL or body and logout routes are never sent. Credentials are never shown. " +
			"An owner or identity may use exchange_id, explicit credential headers, or a live browser session label from browser_sessions (whose credentials stay RAM-only and are blindly redacted from recorded traffic). Creates no finding.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"endpoints": map[string]any{
					"type": "array", "minItems": 1, "maxItems": authMatrixMaxEndpoints, "items": map[string]any{"type": "string"},
					"description": "exchange ids of recorded requests, each sent by the account that owns the resource",
				},
				"identities": map[string]any{
					"type": "array", "maxItems": authMatrixMaxIdentities,
					"items":       authMatrixPrincipalSchema("another account", "label"),
					"description": "accounts to compare with the owner; anon is always tested",
				},
				"owner":           authMatrixPrincipalSchema("fresh credentials of the owner, when the session in the endpoint exchanges has expired"),
				"allow_mutations": map[string]any{"type": "boolean", "description": "default false"},
			},
			"required": []any{"endpoints"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in authMatrixInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("AuthMatrix: invalid input"), nil
			}
			out, err := runAuthMatrix(ctx, in)
			if err != nil {
				return actool.Errorf("AuthMatrix: " + err.Error()), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return actool.Errorf("AuthMatrix: the result could not be encoded"), nil
			}
			env := newDataEnvelope()
			return actool.Text(authMatrixNote + env.intro() + "\n\n" + env.wrap("auth_matrix", string(b))), nil
		},
	})
}

type authMatrixOutput struct {
	Origin       string            `json:"origin"`
	Identities   map[string]string `json:"identities"`
	RequestsSent int               `json:"requests_sent"`
	Classes      map[string]int    `json:"classes"`
	Stopped      string            `json:"stopped,omitempty"`
	Endpoints    []*authMatrixRow  `json:"endpoints"`
}

// runAuthMatrix checks the whole call before it sends the first request.
func runAuthMatrix(ctx context.Context, in authMatrixInput) (*authMatrixOutput, error) {
	store, ok := WireRecorderFrom(ctx).(accessExchangeReader)
	taskID, _ := strconv.ParseInt(wireTaskID(ctx), 10, 64)
	if !ok || taskID <= 0 {
		return nil, errors.New("it needs a task with traffic recording")
	}
	if len(in.Endpoints) == 0 || len(in.Endpoints) > authMatrixMaxEndpoints {
		return nil, fmt.Errorf("give 1 to %d endpoints, got %d", authMatrixMaxEndpoints, len(in.Endpoints))
	}
	if len(in.Identities) > authMatrixMaxIdentities {
		return nil, fmt.Errorf("give at most %d identities besides anon, got %d", authMatrixMaxIdentities, len(in.Identities))
	}
	out := &authMatrixOutput{Identities: map[string]string{"anon": "anon"}, Classes: map[string]int{}}
	seen := map[string]bool{}
	for i, id := range in.Endpoints {
		if id = strings.TrimSpace(id); seen[id] {
			continue
		}
		seen[id] = true
		x, err := store.AccessExchange(ctx, taskID, id)
		if err != nil {
			return nil, fmt.Errorf("endpoint %d cannot be read: it has to be the id of a complete exchange of this task", i)
		}
		origin := traffic.AccessOrigin(x.URL)
		if origin == "" || out.Origin != "" && origin != out.Origin {
			return nil, fmt.Errorf("endpoint %d is on another origin: credentials are only sent to one scheme, host and port per call", i)
		}
		out.Origin = origin
		out.Endpoints = append(out.Endpoints, &authMatrixRow{SourceExchangeID: id, source: x})
	}
	var releases []func()
	defer func() {
		for _, release := range releases {
			release()
		}
	}()
	resolve := func(p authMatrixPrincipal) (authMatrixIdentity, error) {
		id, release, err := resolveAuthMatrixIdentity(ctx, store, taskID, out.Origin, out.Endpoints, p)
		if release != nil {
			releases = append(releases, release)
		}
		return id, err
	}
	var owner *authMatrixIdentity
	if in.Owner != nil && (in.Owner.ExchangeID != "" || len(in.Owner.Headers) > 0 || strings.TrimSpace(in.Owner.Session) != "") {
		in.Owner.Label = cmp.Or(in.Owner.Label, "owner")
		o, err := resolve(*in.Owner)
		if err != nil {
			return nil, err
		}
		owner = &o
	}
	// anon is first: what the others get only means something next to it.
	identities := []authMatrixIdentity{{label: "anon", principal: "anon"}}
	for _, p := range in.Identities {
		id, err := resolve(p)
		if err != nil {
			return nil, err
		}
		if out.Identities[id.label] != "" {
			return nil, fmt.Errorf("the label %s is used twice", id.label)
		}
		out.Identities[id.label] = id.principal
		identities = append(identities, id)
	}
	if err := planAuthMatrix(ctx, out, owner, identities, in.AllowMutations); err != nil {
		return nil, err
	}
	sendAuthMatrix(ctx, out, identities)
	for _, row := range out.Endpoints {
		for _, c := range row.Results {
			out.Classes[c.Class]++
		}
	}
	return out, nil
}

var (
	authMatrixLabelRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)
	authMatrixHeaderRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
)

func resolveAuthMatrixIdentity(ctx context.Context, store accessExchangeReader, taskID int64, origin string, endpoints []*authMatrixRow, p authMatrixPrincipal) (authMatrixIdentity, func(), error) {
	id := authMatrixIdentity{label: strings.TrimSpace(p.Label)}
	if !authMatrixLabelRe.MatchString(id.label) || strings.EqualFold(id.label, "anon") {
		return id, nil, errors.New("an identity needs a label of 1 to 24 letters, digits, _ or -, other than anon")
	}
	sources := 0
	if p.ExchangeID != "" {
		sources++
	}
	if len(p.Headers) > 0 {
		sources++
	}
	if strings.TrimSpace(p.Session) != "" {
		sources++
	}
	if sources != 1 {
		return id, nil, fmt.Errorf("identity %s needs either exchange_id, headers, or session", id.label)
	}
	if strings.TrimSpace(p.Session) != "" {
		return resolveAuthMatrixSessionIdentity(ctx, endpoints, id, p.Session)
	}
	if p.ExchangeID != "" {
		x, err := store.AccessExchange(ctx, taskID, p.ExchangeID)
		if err != nil {
			return id, nil, fmt.Errorf("the exchange of identity %s cannot be read: it has to be a complete exchange of this task", id.label)
		}
		if traffic.AccessOrigin(x.URL) != origin {
			return id, nil, fmt.Errorf("the exchange of identity %s is on another origin than the endpoints", id.label)
		}
		if id.credentials, _ = traffic.SplitAccessHeaders(x.Headers); len(id.credentials) == 0 {
			return id, nil, fmt.Errorf("the exchange of identity %s carries no credential header", id.label)
		}
	}
	if len(p.Headers) > authMatrixMaxHeaders {
		return id, nil, fmt.Errorf("identity %s has more than %d headers", id.label, authMatrixMaxHeaders)
	}
	for _, h := range p.Headers {
		if !authMatrixHeaderRe.MatchString(h.Name) || strings.ContainsAny(h.Value, "\r\n\x00") {
			return id, nil, fmt.Errorf("identity %s has a header that cannot be sent", id.label)
		}
		credential, _ := traffic.SplitAccessHeaders([]traffic.HARHeader{traffic.HARHeader(h)})
		if len(credential) == 0 {
			return id, nil, fmt.Errorf("identity %s has a header that is no credential: give headers such as Cookie, Authorization or X-Api-Key only", id.label)
		}
		id.credentials = append(id.credentials, credential...)
	}
	id.principal = authMatrixPrincipalOf(id.credentials)
	return id, nil, nil
}

// authMatrixPrincipalOf labels credentials as the verified scopes of a fact do.
func authMatrixPrincipalOf(credentials []traffic.HARHeader) string {
	headers := make([]wireCoverageHeader, 0, len(credentials))
	all := make([]string, 0, len(credentials))
	for _, h := range credentials {
		headers = append(headers, wireCoverageHeader{Name: h.Name, Value: h.Value})
		all = append(all, strings.ToLower(h.Name)+"="+normalizeAuthHeaderValue(h.Name, h.Value))
	}
	if materials := authMaterialsFromHeaders(headers); len(materials) > 0 {
		return principalFromMaterials(materials)
	}
	return principalFromMaterials(all)
}

// planAuthMatrix decides what is sent, and refuses the call when that is out of
// scope or over the caps.
func planAuthMatrix(ctx context.Context, out *authMatrixOutput, owner *authMatrixIdentity, identities []authMatrixIdentity, allowMutations bool) error {
	requests, mutations := 0, 0
	var probes []wire.RawHTTPRequest
	for _, row := range out.Endpoints {
		route, object := traffic.AccessRoute(row.source.URL)
		row.Endpoint, row.object = row.source.Method+" "+route, object
		credentials, carried := traffic.SplitAccessHeaders(row.source.Headers)
		row.carried = carried
		row.owner = authMatrixIdentity{label: "owner", credentials: credentials}
		allOwner := credentials
		if owner != nil {
			row.owner = owner.forURL(row.source.URL)
			row.ownerOverridden = true
			row.usesSession = owner.fromSession
			allOwner = slices.Concat(credentials, row.owner.credentials)
		}
		refusal, mutates := traffic.AccessReplayRefusal(row.source, allOwner)
		row.Mutation = mutates
		switch {
		case refusal != "":
			row.NotSent = refusal
		case len(row.owner.credentials) == 0:
			row.NotSent = "no_owner_credentials"
		case mutates && !allowMutations:
			row.NotSent = "needs_allow_mutations"
		case mutates && (row.source.Answer.Status < 200 || row.source.Answer.Status > 399):
			row.NotSent = "owner_was_refused"
		}
		if row.NotSent != "" {
			continue
		}
		row.csrf = traffic.AnalyzeAccessCookieCSRF(row.source, allOwner)
		ownerReq, reason := row.requestFor(row.owner, true)
		if reason != "" {
			row.NotSent = reason
			continue
		}
		row.OwnerPrincipal = authMatrixPrincipalOf(row.owner.credentials)
		for _, as := range identities {
			if as.fromSession && len(as.forURL(row.source.URL).credentials) == 0 {
				continue
			}
			requests++
		}
		if mutates {
			mutations++
		} else {
			requests++
		}
		probes = append(probes, ownerReq)
	}
	if mutations > authMatrixMaxMutations {
		return fmt.Errorf("%d endpoints may change the target, at most %d per call", mutations, authMatrixMaxMutations)
	}
	if requests > authMatrixMaxRequests {
		return fmt.Errorf("this call needs %d requests, at most %d per call: give fewer endpoints or identities", requests, authMatrixMaxRequests)
	}
	return validateWireRequests(ctx, authMatrixTool, probes)
}

func (row *authMatrixRow) request(as authMatrixIdentity) wire.RawHTTPRequest {
	req, _ := row.requestFor(as, true)
	return req
}

func (row *authMatrixRow) requestFor(as authMatrixIdentity, owner bool) (wire.RawHTTPRequest, string) {
	req := wire.RawHTTPRequest{Method: row.source.Method, URL: row.source.URL, Body: row.source.Body, TimeoutMS: authMatrixTimeoutMS}
	carried := row.carried
	var extra []traffic.HARHeader
	if row.csrf.HasCSRF() && !(owner && !row.ownerOverridden) {
		carried = row.csrf.StripCarried(carried)
		var reason string
		extra, req.Body, reason = traffic.ApplyAccessCookieCSRFWithReason(row.csrf, carried, as.credentials, row.source.Body)
		if reason != "" {
			return req, reason
		}
	}
	for _, headers := range [][]traffic.HARHeader{carried, as.credentials, extra} {
		for _, h := range headers {
			req.Headers = append(req.Headers, wire.Header(h))
		}
	}
	// The recorded framing was dropped, and the wire client adds none.
	if n := len(req.Body); n > 0 || req.Method == http.MethodPost || req.Method == http.MethodPut || req.Method == http.MethodPatch {
		req.Headers = append(req.Headers, wire.Header{Name: "Content-Length", Value: strconv.Itoa(n)})
	}
	return req, ""
}

// authMatrixSender sends one request at a time, for AuthMatrix and for the probe
// tools. Once stopped is set, nothing more goes out.
type authMatrixSender struct {
	ctx            context.Context
	tool           string
	sent, failures int
	stopped        string
}

func sendAuthMatrix(ctx context.Context, out *authMatrixOutput, identities []authMatrixIdentity) {
	ctx, cancel := context.WithTimeout(ctx, authMatrixMaxRun)
	defer cancel()
	defer intercept.StartStatefulHeartbeat(ctx)()
	s := &authMatrixSender{ctx: ctx, tool: authMatrixTool}
	for _, row := range out.Endpoints {
		if row.NotSent != "" {
			continue
		}
		if s.stopped != "" {
			row.NotSent = "stopped"
			continue
		}
		s.row(row, identities)
	}
	out.RequestsSent, out.Stopped = s.sent, s.stopped
}

func (s *authMatrixSender) row(row *authMatrixRow, identities []authMatrixIdentity) {
	baseline := row.source.Answer
	var ownerAdapted []string
	if row.Mutation {
		// The owner's request is not repeated: the recorded answer stands for it.
		row.Owner = &authMatrixAnswer{Status: baseline.Status, Bytes: len(baseline.Body), ExchangeID: row.SourceExchangeID}
	} else {
		answer, shown, adapted, reason := s.send(row, row.owner, true, nil)
		if reason != "" {
			row.Owner = &authMatrixAnswer{Error: reason}
			return
		}
		ownerAdapted = adapted
		row.Owner = &shown
		baseline = answer
		if s.stopped != "" || shown.Error != "" {
			return
		}
		if problem := traffic.AccessBaselineProblem(baseline); problem != "" {
			row.Owner.Error = problem
			return
		}
	}
	anon := &traffic.AccessDelta{Outcome: "unclear"} // until it is known
	for i, as := range identities {
		as = as.forURL(row.source.URL)
		cell := authMatrixCell{Identity: as.label, Class: "inconclusive"}
		if as.fromSession && len(as.credentials) == 0 {
			cell.Reasons = []string{"no_session_credentials_for_url"}
			row.Results = append(row.Results, cell)
			continue
		}
		if traffic.SameAccessAccount(as.credentials, row.owner.credentials) {
			cell.Reasons = []string{"same_account_as_owner"}
			row.Results = append(row.Results, cell)
			continue
		}
		got, shown, adapted, reason := s.send(row, as, false, ownerAdapted)
		if reason != "" {
			cell.Reasons = []string{reason}
			row.Results = append(row.Results, cell)
			continue
		}
		cell.authMatrixAnswer = shown
		if shown.Error != "" {
			cell.Reasons = []string{shown.Error}
			row.Results = append(row.Results, cell)
			if s.stopped != "" || (row.Mutation && shown.Error != "login_held") {
				return // a mutation without an answer may have been applied
			}
			continue
		}
		var d traffic.AccessDelta
		if row.Mutation {
			d = traffic.CompareMutation(row.source.URL, baseline, got)
		} else {
			d = traffic.CompareAccess(row.source.Method, row.object, row.source.Answer, baseline, got)
		}
		if i == 0 {
			cell.Class, cell.Reasons = traffic.ClassifyAccess(d, nil, row.object)
			anon = &d
		} else {
			cell.Class, cell.Reasons = traffic.ClassifyAccess(d, anon, row.object)
		}
		cell.SamePercent, cell.ChangedFields = d.SamePercent, d.ChangedFields
		cell.Location = traffic.AccessRedirect(row.source.URL, got)
		if row.usesSession || as.fromSession {
			redactAuthMatrixCellAdapted(&cell, adapted)
			redactAuthMatrixCell(s.ctx, &cell)
		}
		row.Results = append(row.Results, cell)
		if s.stopped != "" || row.Mutation && authMatrixMayHaveApplied(d, got) {
			return
		}
	}
}

// authMatrixMayHaveApplied reports whether a mutation may have changed the
// target, so that no other identity repeats it.
func authMatrixMayHaveApplied(d traffic.AccessDelta, got traffic.AccessAnswer) bool {
	rejected := got.Whole && got.Status >= 400 && got.Status < 500
	return d.Outcome == "accepted" || d.Outcome == "unclear" && !rejected
}

func redactAuthMatrixCellAdapted(cell *authMatrixCell, adapted []string) {
	if cell == nil || len(adapted) == 0 {
		return
	}
	if cell.Location != "" {
		cell.Location = traffic.RedactBlindAdaptedText(cell.Location, adapted)
	}
	if len(cell.ChangedFields) > 0 {
		redacted := make([]string, len(cell.ChangedFields))
		for i, field := range cell.ChangedFields {
			redacted[i] = traffic.RedactBlindAdaptedText(field, adapted)
		}
		cell.ChangedFields = redacted
	}
}

// send sends the request of a row as one identity. reason is non-empty when
// double-submit CSRF adaptation cannot build the request.
func (s *authMatrixSender) send(row *authMatrixRow, as authMatrixIdentity, owner bool, extraAdapted []string) (traffic.AccessAnswer, authMatrixAnswer, []string, string) {
	req, reason := row.requestFor(as, owner)
	if reason != "" {
		return traffic.AccessAnswer{}, authMatrixAnswer{}, nil, reason
	}
	blind := row.usesSession || as.fromSession
	var blindCSRF traffic.AccessCookieCSRFBlindRecord
	if blind && len(as.credentials) > 0 && row.csrf.HasCSRF() && !(owner && !row.ownerOverridden) {
		var blindReason string
		carried := row.csrf.StripCarried(row.carried)
		blindCSRF, blindReason = traffic.ApplyAccessCookieCSRFForBlindRecord(row.csrf, carried, as.credentials, row.source.Body)
		if blindReason != "" {
			return traffic.AccessAnswer{}, authMatrixAnswer{}, nil, blindReason
		}
	}
	if blind && len(extraAdapted) > 0 {
		blindCSRF.AdaptedSecrets = traffic.MergeBlindAdaptedSecrets(blindCSRF.AdaptedSecrets, extraAdapted)
	}
	answer, shown := s.deliverExchange(req, row.Mutation, blind, blindCSRF)
	return answer, shown, blindCSRF.AdaptedSecrets, ""
}

// deliver sends one request and records it. Errors are fixed words: the text of
// a transport error can hold a part of the request.
func (s *authMatrixSender) deliver(req wire.RawHTTPRequest, mutation bool) (traffic.AccessAnswer, authMatrixAnswer) {
	return s.deliverExchange(req, mutation, false, traffic.AccessCookieCSRFBlindRecord{})
}

func (s *authMatrixSender) deliverExchange(req wire.RawHTTPRequest, mutation, blind bool, blindCSRF traffic.AccessCookieCSRFBlindRecord) (traffic.AccessAnswer, authMatrixAnswer) {
	if s.stopped != "" {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: "not_sent"}
	}
	releaseLogins, err := reserveWireLogins(s.ctx, s.tool, 1, req)
	if err != nil {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: "login_held"}
	}
	defer releaseLogins()
	method := req.Method
	if mutation && (method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions) {
		method = http.MethodPost // for the lease: the route changes something
	}
	var news error // AutoAR: who else had the host. It holds no part of the request, and is said once.
	lease := func() error {
		err := intercept.CheckStatefulTool(s.ctx, s.tool, nil, req.URL, method)
		if intercept.LeaseNews(err) != "" {
			news = err
		}
		return err
	}
	if lease() != nil {
		s.stopped = intercept.LeaseStop("host_lease_or_baseline_missing", news)
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: "not_sent"}
	}
	if refused := s.askGuard(&req); refused.Error != "" {
		return traffic.AccessAnswer{}, refused
	}
	req.SendCheck = lease
	s.sent++
	policyStart := captureWirePolicyStart(s.ctx)
	res, err := wire.DoRawHTTP(s.ctx, req, wirePolicyDial(s.ctx, s.tool))
	if res.TransportError {
		notifyWireTransportError(s.ctx, req)
	}
	shown := authMatrixAnswer{Status: res.StatusCode, Bytes: len(res.ResponseBody), ms: res.DurationMS}
	if len(res.ResponseHead) > 0 && res.StatusCode > 0 {
		var recErr error
		if blind {
			shown.ExchangeID, recErr = recordBlindAuthMatrixExchange(s.ctx, req, res, wireErrString(err), blindCSRF, policyStart)
		} else {
			shown.ExchangeID, recErr = recordWireExchange(s.ctx, req, res, wireErrString(err), policyStart)
		}
		if recErr != nil {
			s.stopped = "recording_failed"
			shown.Error = "not_recorded"
			return traffic.AccessAnswer{}, shown
		}
	}
	if err != nil || res.StatusCode == 0 {
		shown.Error = "transport_error"
		if s.failures++; s.failures >= authMatrixMaxFailures {
			s.stopped = "transport_failures"
		}
		switch {
		case s.ctx.Err() != nil:
			s.stopped = "time_or_cancel"
		case wire.IsLocalError(err):
			shown.Error, s.stopped = "blocked_by_policy", intercept.LeaseStop("blocked_by_policy", news)
		}
		return traffic.AccessAnswer{}, shown
	}
	s.failures = 0
	headers, names := make([]traffic.HARHeader, 0, len(res.Headers)), http.Header{}
	for _, h := range res.Headers {
		headers = append(headers, traffic.HARHeader(h))
		names.Add(h.Name, h.Value)
	}
	answer := traffic.NewAccessAnswer(res.StatusCode, headers, res.ResponseBody, !res.Truncated)
	if egress.RateLimited(res.StatusCode, names, answer.Body) {
		s.stopped = "rate_limit_or_bot_check"
		shown.Error = "rate_limit_or_bot_check"
	}
	return answer, shown
}

func recordBlindAuthMatrixExchange(ctx context.Context, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string, blindCSRF traffic.AccessCookieCSRFBlindRecord, policyStart ...*db.ConstraintPolicySnapshot) (string, error) {
	if !blindCSRF.HasRedactions() {
		return recordBlindWireExchange(ctx, req, res, failure, policyStart...)
	}
	vault, ok := WireRecorderFrom(ctx).(sessionVaultReader)
	if !ok {
		return "", errors.New("session redactor unavailable; refusing unredacted recording")
	}
	reqHead, reqBody := res.RequestHead, res.RequestBody
	if len(reqHead) == 0 {
		h, b, _, err := req.BuildRequest()
		if err != nil {
			return "", err
		}
		reqHead, reqBody = h, b
	}

	redactedReq := req
	redactedReq.URL = redactBlindURL(vault, traffic.RedactBlindAdaptedURL(req.URL, blindCSRF.AdaptedSecrets))
	redactedReq.Headers = nil
	redactedReq.Body = nil
	redactedReq.RawWire = nil

	redactedRes := res
	redactedRes.Body = nil

	adaptedReqHead := traffic.RedactBlindAdaptedHead(reqHead, blindCSRF.RedactedHeaders, blindCSRF.AdaptedSecrets)
	redactedRes.RequestHead = vault.RedactSessionHead(adaptedReqHead)

	adaptedReqBody := reqBody
	if blindCSRF.Body != nil {
		adaptedReqBody = blindCSRF.Body
	}
	adaptedReqBody = traffic.RedactBlindAdaptedBytes(adaptedReqBody, blindCSRF.AdaptedSecrets)
	redactedRes.RequestBody = vault.RedactSessionBytes(adaptedReqBody)
	if len(redactedRes.RequestBody) != len(reqBody) {
		redactedRes.RequestHead = rewriteHeadHeaders(redactedRes.RequestHead, false, len(redactedRes.RequestBody))
	}

	adaptedRespHead := traffic.RedactBlindAdaptedHead(res.ResponseHead, nil, blindCSRF.AdaptedSecrets)
	redactedRes.ResponseHead = vault.RedactSessionHead(adaptedRespHead)

	adaptedFailure := traffic.RedactBlindAdaptedText(failure, blindCSRF.AdaptedSecrets)
	redactedFailure := string(vault.RedactSessionBytes([]byte(adaptedFailure)))
	redactedRes.Error = string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(res.Error, blindCSRF.AdaptedSecrets))))
	redactedRes.FramingAnomaly = string(vault.RedactSessionBytes([]byte(traffic.RedactBlindAdaptedText(res.FramingAnomaly, blindCSRF.AdaptedSecrets))))

	var bodyOmitted bool
	redactedRes.ResponseBody, bodyOmitted = redactBlindAuthMatrixResponseBody(vault, res, blindCSRF.AdaptedSecrets, &redactedRes.ResponseHead)
	if bodyOmitted {
		redactedRes.Truncated = true
		if strings.TrimSpace(redactedRes.Error) == "" && strings.TrimSpace(redactedFailure) == "" {
			redactedFailure = "encoded response body omitted: could not be decoded for redaction"
		}
	}

	return recordWireExchange(ctx, redactedReq, redactedRes, redactedFailure, policyStart...)
}

func redactBlindAuthMatrixResponseBody(vault sessionVaultReader, res wire.RawHTTPResult, adapted []string, redactedHead *[]byte) ([]byte, bool) {
	if len(res.ResponseBody) == 0 {
		return nil, false
	}
	hdrs := responseHeadersForRedaction(res)
	needsDecode, hasChunked, unsupportedTE := responseEncodingState(hdrs)
	if needsDecode {
		failClosed := func() ([]byte, bool) {
			omitted := []byte(blindOmittedEncodedBodyMarker)
			*redactedHead = rewriteHeadHeaders(*redactedHead, true, len(omitted))
			return omitted, true
		}
		if res.Truncated || unsupportedTE {
			return failClosed()
		}
		bodyForDecode := res.ResponseBody
		if hasChunked {
			dechunked, ok := decodeChunkedStrict(res.ResponseBody, blindDecodeBodyLimit)
			if !ok {
				return failClosed()
			}
			bodyForDecode = dechunked
		}
		harHeaders := make([]traffic.HARHeader, 0, len(hdrs))
		for _, h := range hdrs {
			if hasChunked && strings.EqualFold(strings.TrimSpace(h.Name), "transfer-encoding") {
				continue
			}
			harHeaders = append(harHeaders, traffic.HARHeader(h))
		}
		ans := traffic.NewAccessAnswer(res.StatusCode, harHeaders, bodyForDecode, true)
		if !ans.Whole {
			return failClosed()
		}
		scrubbed := traffic.RedactBlindAdaptedBytes(ans.Body, adapted)
		scrubbed = vault.RedactSessionBytes(scrubbed)
		*redactedHead = rewriteHeadHeaders(*redactedHead, true, len(scrubbed))
		return scrubbed, false
	}
	scrubbed := traffic.RedactBlindAdaptedBytes(res.ResponseBody, adapted)
	scrubbed = vault.RedactSessionBytes(scrubbed)
	if len(scrubbed) != len(res.ResponseBody) {
		*redactedHead = rewriteHeadHeaders(*redactedHead, false, len(scrubbed))
	}
	return scrubbed, false
}
