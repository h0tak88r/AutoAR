package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	verifySQLiTool   = "verify_sqli"
	verifyTimingTool = "verify_timing"
	batchProbeTool   = "batch_probe"

	batchProbeMaxProbes = 25
	batchProbeNewText   = 160 // bytes of new text shown per different answer
	batchProbeSlowMS    = 1000

	timingDefaultDelay = 2 // seconds
	timingMaxDelay     = 5
	timingTimeoutMS    = 40_000

	redactedProbeValue = "<redacted>"
)

// withProtocolVerifiers adds the verifiers for GraphQL and JWT while the tools of withWireTools exist.
func withProtocolVerifiers(ctx context.Context, tsx *ToolSet, tools []actool.CoreTool) []actool.CoreTool {
	if WireRecorderFrom(ctx) == nil {
		return tools
	}
	return append(tools, guardedProbe{tsx.verifyGraphQLTool()}, guardedProbe{tsx.verifyJWTTool()}) // AutoAR: guarded
}

// probeToolsRule is code-owned and sent only while traffic is recorded, when
// the probe tools exist.
const probeToolsRule = "\n- Injection checks: use batch_probe to try many values or parameters of one request in one call, verify_sqli to decide on a possible SQL injection and verify_timing to decide on a delay payload, instead of curl loops and single slow answers. They compare in code, record every request, and cost one call. Only a verdict of confirmed is evidence, with the exchange ids of its steps." +
	"\n- API checks of the same kind: verify_graphql on a recorded GraphQL query (introspection, name suggestions, limits, and with an exchange_id of each other account in actors which fields that account gets), verify_jwt_oidc on a recorded request that needs its JWT (whether the signature is verified, and what the OpenID provider announces)." +
	"\n- Hidden parameters: prefer param_mine (SearchExtraTools) when available before ffuf."

// probeRequest names the request that is probed and the place of the value.
type probeRequest struct {
	ExchangeID string `json:"exchange_id"`
	Request    *struct {
		Method  string        `json:"method"`
		URL     string        `json:"url"`
		Headers []wire.Header `json:"headers"`
		Body    string        `json:"body"`
	} `json:"request"`
	Param          string `json:"param"`
	In             string `json:"in"`
	AllowMutations bool   `json:"allow_mutations"`
}

func probeSchema(extra map[string]any, required ...any) map[string]any {
	places := make([]any, 0, len(traffic.ProbePlaces))
	for _, p := range traffic.ProbePlaces {
		places = append(places, p)
	}
	props := map[string]any{
		"exchange_id": map[string]any{"type": "string", "description": "recorded exchange of this task to probe; its session is reused. Preferred over request"},
		"request": map[string]any{
			"type": "object", "description": "the request to probe, with normal values, when none is recorded",
			"properties": map[string]any{
				"method": map[string]any{"type": "string", "description": "default GET"},
				"url":    map[string]any{"type": "string"},
				"headers": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
					"name": map[string]any{"type": "string"}, "value": map[string]any{"type": "string"},
				}, "required": []any{"name", "value"}}},
				"body": map[string]any{"type": "string"},
			},
			"required": []any{"url"},
		},
		"param":           map[string]any{"type": "string", "description": "parameter name; a dotted path such as user.id for JSON; the segment as it is now for in=path"},
		"in":              map[string]any{"type": "string", "enum": places, "description": "default: query, then form body, then JSON body"},
		"allow_mutations": map[string]any{"type": "boolean", "description": "needed for POST, PUT, PATCH, DELETE and GET routes that change something: every probe is one more such request"},
	}
	for k, v := range extra {
		props[k] = v
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

// probeTool builds one of the probe tools. run gets the checked request.
func probeTool[In any](name, description string, schema map[string]any, note string, run func(context.Context, In) (any, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: description, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in In
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf(name + ": invalid input"), nil
			}
			ctx, cancel := context.WithTimeout(ctx, authMatrixMaxRun)
			defer cancel()
			defer intercept.StartStatefulHeartbeat(ctx)()
			out, err := run(ctx, in)
			if err != nil {
				return actool.Errorf(name + ": " + err.Error()), nil
			}
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false) // payloads stay readable
			if err := enc.Encode(out); err != nil {
				return actool.Errorf(name + ": the result could not be encoded"), nil
			}
			env := newDataEnvelope()
			return actool.Text(note + env.intro() + "\n\n" + env.wrap(name, strings.TrimSpace(b.String()))), nil
		},
	})
}

// prober sends one request with different values in one place.
type prober struct {
	sender         *authMatrixSender
	x              traffic.AccessExchange
	mutation       bool
	allowMutations bool
	blind          bool // it carries a browser session, which is not recorded
	timeoutMS      int
}

// probeSafetyCheck enforces request-safety rules on a rendered request after
// normalizing header names the same way the wire client does.
func probeSafetyCheck(x traffic.AccessExchange, allowMutations bool) (mutation bool, err error) {
	checked := x
	if len(x.Headers) > 0 {
		checked.Headers = make([]traffic.HARHeader, len(x.Headers))
		for i, h := range x.Headers {
			h.Name = strings.TrimSpace(h.Name)
			checked.Headers[i] = h
		}
	}
	refusal, mutation := traffic.AccessReplayRefusal(checked, nil)
	switch refusal {
	case "", "credential_in_url", "credential_in_body": // the same account sends it again
	default:
		return false, fmt.Errorf("this request is not probed (%s): use RawHTTP", refusal)
	}
	if mutation && !allowMutations {
		return false, errors.New("this request may change the target: set allow_mutations if repeating it is acceptable")
	}
	return mutation, nil
}

// newProber checks the request before anything is sent. It is sent as the model
// or the recording has it, with the session it carries.
func newProber(ctx context.Context, tool string, in probeRequest) (*prober, error) {
	store, ok := WireRecorderFrom(ctx).(accessExchangeReader)
	taskID, _ := strconv.ParseInt(wireTaskID(ctx), 10, 64)
	if !ok || taskID <= 0 {
		return nil, errors.New("it needs a task with traffic recording")
	}
	var x traffic.AccessExchange
	switch {
	case (in.ExchangeID == "") == (in.Request == nil):
		return nil, errors.New("give either exchange_id or request")
	case in.Request != nil:
		x = traffic.AccessExchange{Method: strings.ToUpper(strings.TrimSpace(in.Request.Method)), URL: strings.TrimSpace(in.Request.URL), Body: []byte(in.Request.Body)}
		if x.Method == "" {
			x.Method = http.MethodGet
		}
		for _, h := range in.Request.Headers {
			x.Headers = append(x.Headers, traffic.HARHeader{Name: strings.TrimSpace(h.Name), Value: h.Value})
		}
	default:
		var err error
		if x, err = store.AccessExchange(ctx, taskID, in.ExchangeID); err != nil {
			return nil, errors.New("exchange_id cannot be read: it has to be the id of a complete exchange of this task")
		}
	}
	if traffic.AccessOrigin(x.URL) == "" {
		return nil, errors.New("the URL has to be absolute, with http or https")
	}
	mutation, err := probeSafetyCheck(x, in.AllowMutations)
	if err != nil {
		return nil, err
	}
	credentials, carried := traffic.SplitAccessHeaders(x.Headers)
	x.Headers = append(carried, credentials...)
	p := &prober{sender: &authMatrixSender{ctx: ctx, tool: tool}, x: x, mutation: mutation, allowMutations: in.AllowMutations, timeoutMS: authMatrixTimeoutMS}
	return p, validateWireRequests(ctx, tool, []wire.RawHTTPRequest{p.request(x)})
}

func (p *prober) request(x traffic.AccessExchange) wire.RawHTTPRequest {
	row := authMatrixRow{source: x, carried: x.Headers}
	req := row.request(authMatrixIdentity{})
	req.TimeoutMS = p.timeoutMS
	return req
}

// displayValue formats a probe value for tool output, replacing any recorded
// session or credential value (including derived forms) with a placeholder.
func (p *prober) displayValue(in, name, value string) string {
	if _, orig, err := traffic.FindProbeValue(p.x, in, name); err == nil && traffic.IsSensitiveProbeParam(in, name, orig) {
		if orig != "" && strings.HasPrefix(value, orig) {
			return clipRunes(redactedProbeValue+value[len(orig):], 200)
		}
		if orig != "" {
			return clipRunes(traffic.RedactProbeSecret(value, orig, redactedProbeValue), 200)
		}
		return redactedProbeValue
	}
	return clipRunes(value, 200)
}

// probeStep is one request of a verdict, as evidence.
type probeStep struct {
	Step  string `json:"step"`
	Value string `json:"value"`
	authMatrixAnswer
	MS       int64  `json:"ms"`
	SQLError string `json:"sql_error,omitempty"`
}

func (p *prober) send(step, in, name, value string) (traffic.AccessAnswer, probeStep, error) {
	shownVal := p.displayValue(in, name, value)
	x, err := traffic.WithProbeValue(p.x, in, name, value)
	if err != nil {
		return traffic.AccessAnswer{}, probeStep{}, err
	}
	return p.deliver(step, shownVal, x)
}

// deliver sends a request made from the checked one. It is checked again.
func (p *prober) deliver(step, shownVal string, x traffic.AccessExchange) (traffic.AccessAnswer, probeStep, error) {
	if p.sender.stopped != "" {
		return traffic.AccessAnswer{}, probeStep{Step: step, Value: shownVal, authMatrixAnswer: authMatrixAnswer{Error: "not_sent"}}, nil
	}
	mutation, err := probeSafetyCheck(x, p.allowMutations)
	if err != nil {
		return traffic.AccessAnswer{}, probeStep{}, err
	}
	req := p.request(x)
	if validateWireRequests(p.sender.ctx, p.sender.tool, []wire.RawHTTPRequest{req}) != nil {
		// Every value makes another request, so each one is checked.
		p.sender.stopped = "blocked_by_policy"
		return traffic.AccessAnswer{}, probeStep{Step: step, Value: shownVal, authMatrixAnswer: authMatrixAnswer{Error: "not_sent"}}, nil
	}
	answer, shown := p.sender.deliverExchange(req, mutation, p.blind, traffic.AccessCookieCSRFBlindRecord{})
	return answer, probeStep{Step: step, Value: shownVal, authMatrixAnswer: shown, MS: shown.ms, SQLError: traffic.SQLErrorIn(answer.Body)}, nil
}

type probeVerdict struct {
	Verdict      string      `json:"verdict"`
	Technique    string      `json:"technique,omitempty"`
	Reason       string      `json:"reason"`
	Param        string      `json:"param"`
	In           string      `json:"in"`
	RequestsSent int         `json:"requests_sent"`
	Stopped      string      `json:"stopped,omitempty"`
	Steps        []probeStep `json:"steps"`

	// verify_timing: the smallest delay that would have stood out of the jitter.
	DetectableDelayMS int64 `json:"detectable_delay_ms,omitempty"`
}

// ---- verify_sqli ----

const verifySQLiNote = "confirmed: a quote breaks the statement with a database error and a balanced value repairs it, twice. " +
	"likely: the target evaluated a balanced expression to the original value and failed on the unbalanced one, twice, without showing a database error. " +
	"filtered: a filter answered the quote, nothing is known about the parameter. not_detected does not rule out a blind injection: try verify_timing or a true and a false condition with batch_probe. "

func (t *ToolSet) verifySQLiTool() actool.CoreTool {
	return probeTool(verifySQLiTool,
		"Decide whether one parameter is open to SQL injection, in code. Sends the request as it is, with an unbalanced quote and with a balanced one, then the same with arithmetic for a number and with a double quote, "+
			"and compares the answers without the echoed value; a positive result is repeated. Nothing in the values reads or changes data. At most 16 small requests, all recorded. "+
			"A block page is reported as filtered, never as an injection.",
		probeSchema(nil, "param"), verifySQLiNote,
		func(ctx context.Context, in probeRequest) (any, error) {
			p, err := newProber(ctx, verifySQLiTool, in)
			if err != nil {
				return nil, err
			}
			place, value, err := traffic.FindProbeValue(p.x, in.In, in.Param)
			if err != nil {
				return nil, err
			}
			v := &sqliCheck{
				prober:   p,
				original: value,
				redact:   traffic.IsSensitiveProbeParam(place, in.Param, value),
				out:      probeVerdict{Param: in.Param, In: place},
			}
			v.out.Verdict, v.out.Technique, v.out.Reason = v.decide()
			v.out.RequestsSent, v.out.Stopped = p.sender.sent, p.sender.stopped
			return v.out, nil
		})
}

// sqliFamily is one way to break a statement and the values that repair it. A
// preserving value is an expression whose result is the original value.
type sqliFamily struct {
	name, breaks string
	repairs      []sqliRepair
}

type sqliRepair struct {
	value      string
	preserving bool
}

func sqliFamilies(v string) []sqliFamily {
	families := []sqliFamily{{"single_quote", v + "'", []sqliRepair{
		{v + "''", false}, {v + "'||'", true}, {v + "' '", true}, {v + "'+'", true},
	}}}
	if _, err := strconv.ParseInt(v, 10, 64); err == nil {
		families = append(families, sqliFamily{"arithmetic", v + "-", []sqliRepair{{v + "-0", true}}})
	}
	return append(families, sqliFamily{"double_quote", v + `"`, []sqliRepair{{v + `""`, false}}})
}

type sqliCheck struct {
	*prober
	original string
	redact   bool
	out      probeVerdict
	first    traffic.AccessAnswer
	baseline traffic.ProbeBaseline
	second   bool
	lost     bool // an answer did not arrive or cannot be used
}

func (v *sqliCheck) showValue(value string) string {
	if !v.redact {
		return clipRunes(value, 200)
	}
	if v.original != "" && strings.HasPrefix(value, v.original) {
		return clipRunes(redactedProbeValue+value[len(v.original):], 200)
	}
	return redactedProbeValue
}

func (v *sqliCheck) send(step, value string) (traffic.AccessAnswer, probeStep) {
	a, s, err := v.prober.send(step, v.out.In, v.out.Param, value)
	if err != nil {
		s = probeStep{Step: step, Value: v.showValue(value), authMatrixAnswer: authMatrixAnswer{Error: "not_sent"}}
	} else if v.redact {
		s.Value = v.showValue(value)
	}
	v.lost = v.lost || s.Error != "" || !a.Whole
	v.out.Steps = append(v.out.Steps, s)
	return a, s
}

// same reports whether an answer is the page of the original value. The second
// baseline is sent the first time that something differs.
func (v *sqliCheck) same(a traffic.AccessAnswer, sent string) bool {
	page := traffic.NewProbePage(a, sent, v.original)
	if page.Unusable {
		v.lost = true
		return false
	}
	if v.baseline.Same(page) {
		return true
	}
	if !v.second {
		v.second = true
		again, _ := v.send("baseline", v.original)
		if v.lost {
			return false
		}
		againPage := traffic.NewProbePage(again, "", "")
		if againPage.Unusable {
			v.lost = true
			return false
		}
		first := traffic.NewProbePage(v.first, "", "")
		v.baseline = traffic.NewProbeBaseline(first, againPage)
	}
	return v.baseline.Same(page)
}

func (v *sqliCheck) decide() (verdict, technique, reason string) {
	inconclusive := func(reason string) (string, string, string) { return "inconclusive", "", reason }
	first, step := v.send("baseline", v.original)
	switch {
	case v.lost:
		return inconclusive("the request itself got no complete answer")
	case step.SQLError != "":
		return inconclusive("the normal request already shows a database error")
	case first.Status >= 500:
		return inconclusive("the normal request already fails with status " + strconv.Itoa(first.Status))
	}
	page := traffic.NewProbePage(first, "", "")
	if page.Unusable {
		return inconclusive("the response structure is too large to compare")
	}
	v.first, v.baseline = first, traffic.NewProbeBaseline(page, page)

	filtered, lead := false, ""
	for _, f := range sqliFamilies(v.original) {
		broken, b := v.send(f.name+"_unbalanced", f.breaks)
		if v.lost {
			return inconclusive("an answer was lost")
		}
		if traffic.ProbeBlocked(first, broken) {
			filtered = true
			continue
		}
		same := b.SQLError == "" && v.same(broken, f.breaks)
		if v.lost {
			return inconclusive("an answer was lost")
		}
		if same {
			continue
		}
		if b.SQLError != "" && lead == "" {
			lead = "a quote shows a database error (" + b.SQLError + ") but no balanced value repaired it: look at the error for the context of the value"
		}
		// repaired says what a balanced value shows: the error is gone, or the
		// expression was evaluated.
		repaired := func(r sqliRepair) string {
			a, s := v.send(f.name+"_balanced", r.value)
			switch {
			case v.lost || s.SQLError != "" || traffic.ProbeBlocked(first, a):
				return ""
			case b.SQLError != "" && a.Status < 500 && a.Status == first.Status:
				return "error_based"
			case r.preserving && v.same(a, r.value) && v.baseline.Stable:
				return "evaluated_expression"
			}
			return ""
		}
		for _, r := range f.repairs {
			how := repaired(r)
			if v.lost {
				return inconclusive("an answer was lost")
			}
			if how == "" {
				continue
			}
			again, s := v.send(f.name+"_unbalanced", f.breaks)
			if v.lost {
				return inconclusive("an answer was lost")
			}
			if s.SQLError != b.SQLError || b.SQLError == "" && (traffic.ProbeBlocked(first, again) || v.same(again, f.breaks)) || v.lost || repaired(r) != how || v.lost {
				return inconclusive("the difference did not repeat")
			}
			if how == "error_based" {
				return "confirmed", how, "the unbalanced value causes a database error (" + b.SQLError + "), the balanced value " + v.showValue(r.value) + " does not, twice"
			}
			return "likely", how, "the target answers " + v.showValue(r.value) + " like the original value and fails on " + v.showValue(f.breaks) + ", twice: it evaluates the value"
		}
	}
	switch {
	case lead != "":
		return inconclusive(lead)
	case filtered:
		return "filtered", "", "a filter answered the unbalanced value"
	case v.second && !v.baseline.Stable:
		return inconclusive("the page changes by itself too much to compare")
	}
	return "not_detected", "", "no unbalanced value broke the request in a way that a balanced one repairs"
}

// ---- verify_timing ----

const verifyTimingNote = "confirmed: every answer to the delay came late next to the controls around it, and twice the delay took twice as long. not_delayed: the payload did not run as sent, which says nothing about another payload. " +
	"noisy: the target is too uneven for this delay, so nothing was decided; detectable_delay_ms is the smallest delay that would show: raise delay_s above it or try again later. " +
	"Cite the exchange ids of the steps. "

type verifyTimingInput struct {
	probeRequest
	Payload string `json:"payload"`
	DelayS  int    `json:"delay_s"`
}

func (t *ToolSet) verifyTimingTool() actool.CoreTool {
	return probeTool(verifyTimingTool,
		"Decide whether a delay payload runs on the target (blind SQL, command, code or template injection), in code. payload is the whole value of the parameter with {delay} (seconds) or {delay_ms} in it, "+
			"such as 1' AND SLEEP({delay})-- - or $(sleep {delay}). After a warm-up it alternates delay 0 with the delay, then with twice the delay, and asks that the time grows with the delay: a slow, uneven or slowing server is not taken for an injection. "+
			"4 to 18 requests, one at a time, all recorded.",
		probeSchema(map[string]any{
			"payload": map[string]any{"type": "string", "description": "value with {delay} or {delay_ms}"},
			"delay_s": map[string]any{"type": "integer", "minimum": 1, "maximum": timingMaxDelay, "description": "default 2; the second round uses twice this"},
		}, "param", "payload"), verifyTimingNote,
		func(ctx context.Context, in verifyTimingInput) (any, error) {
			if !strings.Contains(in.Payload, "{delay}") && !strings.Contains(in.Payload, "{delay_ms}") {
				return nil, errors.New("payload needs {delay} or {delay_ms} where the delay goes")
			}
			if in.DelayS == 0 {
				in.DelayS = timingDefaultDelay
			}
			if in.DelayS < 1 || in.DelayS > timingMaxDelay {
				return nil, fmt.Errorf("delay_s has to be 1 to %d", timingMaxDelay)
			}
			p, err := newProber(ctx, verifyTimingTool, in.probeRequest)
			if err != nil {
				return nil, err
			}
			p.timeoutMS = timingTimeoutMS
			place := in.In
			if found, _, err := traffic.FindProbeValue(p.x, in.In, in.Param); err == nil {
				place = found
			} else if in.In == "" || in.In == traffic.ProbeInPath {
				return nil, err
			}
			renderDelay := func(delayMS int64) string {
				return strings.NewReplacer("{delay_ms}", strconv.FormatInt(delayMS, 10), "{delay}", strconv.FormatInt(delayMS/1000, 10)).Replace(in.Payload)
			}
			for _, delayMS := range []int64{0, int64(in.DelayS) * 1000, int64(in.DelayS) * 2000} {
				mutated, err := traffic.WithProbeValue(p.x, place, in.Param, renderDelay(delayMS))
				if err != nil {
					return nil, err
				}
				if _, err := probeSafetyCheck(mutated, p.allowMutations); err != nil {
					return nil, err
				}
			}
			var (
				haveControl bool
				controlAns  traffic.AccessAnswer
				filtered    bool
			)
			out := probeVerdict{Param: in.Param, In: place}
			res := verifyTiming(int64(in.DelayS)*1000, func(step string, delayMS int64) (int64, string) {
				value := renderDelay(delayMS)
				a, s, err := p.send(step, place, in.Param, value)
				if err != nil {
					return 0, err.Error()
				}
				out.Steps = append(out.Steps, s)
				if s.Error != "" {
					return s.MS, s.Error
				}
				if !a.Whole {
					return 0, "the answer was cut short"
				}
				if p.x.Answer.Status > 0 && traffic.ProbeBlocked(p.x.Answer, a) ||
					delayMS > 0 && haveControl && traffic.ProbeBlocked(controlAns, a) {
					filtered = true
					return 0, "a filter answered the delayed value"
				}
				if delayMS == 0 && !haveControl {
					controlAns, haveControl = a, true
				}
				return s.MS, ""
			})
			out.Verdict, out.Reason, out.DetectableDelayMS = res.verdict, res.reason, res.detectable
			if filtered {
				out.Verdict, out.Reason = "filtered", "a filter answered the delayed value"
			}
			out.RequestsSent, out.Stopped = p.sender.sent, p.sender.stopped
			return out, nil
		})
}

// timingMinDetectable is the least delay in ms that a verdict claims to tell from
// the network, however quiet the target was.
const timingMinDetectable = 20

const timingMaxRequests = 18

// timingResult is a decision and what the target allowed to measure.
type timingResult struct {
	verdict, reason string
	// detectable is the smallest delay in ms that stands out of the jitter of the
	// controls, 0 when there were too few of them to tell.
	detectable int64
}

// verifyTiming measures and decides. Every delayed answer is compared with the
// controls sent just before and after it and not with those of the whole run: a
// target that becomes slower or faster on the way moves both alike.
func verifyTiming(delay int64, send func(step string, delayMS int64) (ms int64, problem string)) timingResult {
	var controls, delayed []int64 // delayed[i] was sent between controls[i] and controls[i+1]
	problem := ""
	measure := func(step string, delayMS int64) int64 {
		if problem != "" {
			return 0
		}
		ms, failed := send(step, delayMS)
		if failed != "" {
			problem = step + ": " + failed
		}
		return ms
	}
	last := measure("warm_up", 0)
	again := timingMaxRequests - 12 // 12 without a repeated control
	control := func() {
		ms := measure("control", 0)
		for ; ms > last+delay/2 && again > 0 && problem == ""; again-- {
			ms = min(ms, measure("control", 0)) // one slow answer happens
		}
		last = ms
		controls = append(controls, ms)
	}
	result := func(verdict, reason string) timingResult {
		if problem != "" {
			verdict, reason = "inconclusive", problem
		}
		return timingResult{verdict, reason, timingDetectable(controls)}
	}
	control()
	fast, tooSoon := 0, 0
	for range 3 {
		ms := measure("delay", delay)
		delayed = append(delayed, ms)
		early := ms < delay*8/10 // too soon for a payload that waits, whatever the target did
		if early {
			fast++
			tooSoon++
		}
		if fast < 2 {
			control()
		}
		if problem == "" && !early && timingGain(controls, delayed, len(delayed)-1) < delay*8/10 {
			fast++
		}
		if problem != "" || fast >= 2 {
			break
		}
	}
	if problem != "" {
		return result("", "")
	}
	if fast >= 2 {
		// Two answers that came before the delay was over settle it. Two that were
		// only not late enough do not on a target whose jitter hides the delay.
		out := result("not_delayed", fmt.Sprintf("two answers to a delay of %d ms were not late: they came after %v ms, the controls after %v ms", delay, delayed, controls))
		if out.detectable >= delay*8/10 && tooSoon < 2 {
			out.verdict = "noisy"
			out.reason = fmt.Sprintf("the controls vary by more than this delay: only %d ms and more would show. ", out.detectable) + out.reason
		}
		return out
	}
	for range 2 {
		delayed = append(delayed, measure("double_delay", 2*delay))
		control()
	}
	if problem != "" {
		return result("", "")
	}
	gainOnce, gainTwice := timingGain(controls, delayed, 0), timingGain(controls, delayed, 3)
	for i := range delayed {
		if gain := timingGain(controls, delayed, i); i < 3 {
			gainOnce = min(gainOnce, gain)
		} else {
			gainTwice = min(gainTwice, gain)
		}
	}
	numbers := fmt.Sprintf("control %d ms, delay of %d ms +%d ms, twice the delay +%d ms", median(controls), delay, gainOnce, gainTwice)
	out := result("confirmed", numbers)
	switch {
	case out.detectable >= delay*8/10:
		out.verdict, out.reason = "noisy", fmt.Sprintf("the controls are too uneven for this delay, only %d ms and more would show: ", out.detectable)+numbers
	case gainOnce < delay*8/10:
		out.verdict, out.reason = "inconclusive", "not every delayed answer was late: "+numbers
	case gainTwice*10 < gainOnce*16 || gainTwice*10 > gainOnce*25:
		out.verdict, out.reason = "inconclusive", "the time does not grow with the delay: "+numbers
	}
	return out
}

// timingGain is what the i-th delayed answer took beyond the median of the controls
// around it: up to two on each side, as many before as after, so that a steady
// drift cancels out.
func timingGain(controls, delayed []int64, i int) int64 {
	side := min(2, i+1, len(controls)-1-i)
	return delayed[i] - median(controls[i+1-side:i+1+side])
}

// timingDetectable measures the noise of the target on the controls: how far one of
// them strays from the median of its neighbours, which a steady drift does not
// change. Twice the worst case has to be exceeded to show.
func timingDetectable(controls []int64) int64 {
	if len(controls) < 3 {
		return 0
	}
	var noise int64
	for i := 1; i < len(controls)-1; i++ {
		off := controls[i] - median([]int64{controls[i-1], controls[i+1]})
		noise = max(noise, off, -off)
	}
	return max(2*noise, timingMinDetectable)
}

// median of an even number of values is the mean of the two in the middle.
func median(values []int64) int64 {
	v := slices.Sorted(slices.Values(values))
	if len(v) == 0 {
		return 0
	}
	return (v[(len(v)-1)/2] + v[len(v)/2]) / 2
}

// ---- batch_probe ----

const batchProbeNote = "Leads, never findings. same: probes answered like the normal request, once the value itself is taken out. different: one row per distinct answer; also lists probes with the same answer. " +
	"new_text is target text that the normal answer does not have. reflected raw means that the value came back unencoded. "

type batchProbeInput struct {
	probeRequest
	Probes []struct {
		Value string `json:"value"`
		Param string `json:"param"`
		In    string `json:"in"`
	} `json:"probes"`
}

type batchProbeRow struct {
	Probe int    `json:"probe"`
	Param string `json:"param,omitempty"`
	Value string `json:"value"`
	authMatrixAnswer
	MS        int64  `json:"ms"`
	Slow      bool   `json:"slow,omitempty"`
	Filtered  bool   `json:"filtered,omitempty"`
	Reflected string `json:"reflected,omitempty"`
	SQLError  string `json:"sql_error,omitempty"`
	Location  string `json:"location,omitempty"`
	NewText   string `json:"new_text,omitempty"`
	Also      []int  `json:"also,omitempty"`

	page traffic.ProbePage
}

type batchProbeOutput struct {
	Baseline     []authMatrixAnswer `json:"baseline"`
	Unstable     bool               `json:"baseline_changes_by_itself,omitempty"`
	RequestsSent int                `json:"requests_sent"`
	Stopped      string             `json:"stopped,omitempty"`
	NotSent      []int              `json:"not_sent,omitempty"`
	Same         []int              `json:"same"`
	Different    []*batchProbeRow   `json:"different"`
}

func (t *ToolSet) batchProbeTool() actool.CoreTool {
	return probeTool(batchProbeTool,
		fmt.Sprintf("Send one request with up to %d different values, in one parameter or in several, and get only what differs from the normal answer: status, redirect, new text, database error, unencoded reflection, slow answer. ", batchProbeMaxProbes)+
			"Use it instead of a curl loop. The request is first sent twice unchanged, to learn what changes by itself; the echoed value is taken out before the comparison. One request at a time, no redirect followed, all recorded; it stops on a rate limit or a bot check.",
		probeSchema(map[string]any{
			"probes": map[string]any{
				"type": "array", "minItems": 1, "maxItems": batchProbeMaxProbes,
				"items": map[string]any{"type": "object", "properties": map[string]any{
					"value": map[string]any{"type": "string", "description": "plain value; it is encoded for its place"},
					"param": map[string]any{"type": "string", "description": "default: param of the call; one that the request does not have is added"},
					"in":    map[string]any{"type": "string"},
				}, "required": []any{"value"}},
			},
		}, "probes"), batchProbeNote, runBatchProbe)
}

func runBatchProbe(ctx context.Context, in batchProbeInput) (any, error) {
	if len(in.Probes) == 0 || len(in.Probes) > batchProbeMaxProbes {
		return nil, fmt.Errorf("give 1 to %d probes, got %d", batchProbeMaxProbes, len(in.Probes))
	}
	p, err := newProber(ctx, batchProbeTool, in.probeRequest)
	if err != nil {
		return nil, err
	}
	// Every probe is checked before the first request is sent.
	originals := make([]string, len(in.Probes))
	for i := range in.Probes {
		probe := &in.Probes[i]
		if probe.Param == "" {
			probe.Param = in.Param
		}
		if probe.In == "" {
			probe.In = in.In
		}
		place, original, err := traffic.FindProbeValue(p.x, probe.In, probe.Param)
		if err == nil {
			probe.In, originals[i] = place, original
		} else if probe.Param == "" {
			return nil, fmt.Errorf("probe %d has no param", i)
		} else if probe.In == "" {
			probe.In = traffic.ProbeInQuery
		}
		mutated, err := traffic.WithProbeValue(p.x, probe.In, probe.Param, probe.Value)
		if err != nil {
			return nil, fmt.Errorf("probe %d: %w", i, err)
		}
		if _, err := probeSafetyCheck(mutated, p.allowMutations); err != nil {
			return nil, fmt.Errorf("probe %d: %w", i, err)
		}
	}
	out := &batchProbeOutput{Same: []int{}, Different: []*batchProbeRow{}}
	var normal [2]traffic.AccessAnswer
	for i := range normal {
		answer, shown := p.sender.deliver(p.request(p.x), p.mutation)
		out.Baseline = append(out.Baseline, shown)
		if shown.Error != "" || !answer.Whole {
			reason := shown.Error
			if reason == "" {
				reason = "incomplete_answer"
			}
			return nil, errors.New("the unchanged request got no complete answer: " + reason)
		}
		normal[i] = answer
	}
	baseline := traffic.NewProbeBaseline(traffic.NewProbePage(normal[0], "", ""), traffic.NewProbePage(normal[1], "", ""))
	if baseline.Unusable {
		return nil, errors.New("the unchanged request is too complex to compare")
	}
	out.Unstable = !baseline.Stable
	usual := max(out.Baseline[0].ms, out.Baseline[1].ms)
	baseError := traffic.SQLErrorIn(normal[0].Body)
	for i, probe := range in.Probes {
		if p.sender.stopped != "" {
			out.NotSent = append(out.NotSent, i)
			continue
		}
		answer, step, err := p.send("", probe.In, probe.Param, probe.Value)
		if err != nil {
			return nil, err
		}
		row := &batchProbeRow{
			Probe: i, Value: clipRunes(step.Value, 80), authMatrixAnswer: step.authMatrixAnswer, MS: step.MS,
		}
		if probe.Param != in.Param {
			row.Param = probe.Param
		}
		if row.Error == "" && !answer.Whole {
			row.Error = "incomplete_answer"
		}
		row.Slow = step.MS > usual*3 && step.MS > usual+batchProbeSlowMS
		if row.Error == "" {
			row.page = traffic.NewProbePage(answer, probe.Value, originals[i])
			if row.page.Unusable {
				row.Error = "unusable_comparison"
			} else {
				row.Filtered = traffic.ProbeBlocked(normal[0], answer)
				row.Reflected = traffic.ProbeReflection(answer, probe.Value)
				if step.SQLError != baseError {
					row.SQLError = step.SQLError
				}
				if baseline.Same(row.page) && !row.Slow && row.Reflected != "raw" && row.SQLError == "" {
					out.Same = append(out.Same, i)
					continue
				}
			}
		}
		if at := slices.IndexFunc(out.Different, func(o *batchProbeRow) bool {
			return row.Error == "" && o.Error == "" && o.Slow == row.Slow && o.Filtered == row.Filtered && o.Reflected == row.Reflected &&
				o.SQLError == row.SQLError && baseline.Alike(o.page, row.page)
		}); at >= 0 {
			out.Different[at].Also = append(out.Different[at].Also, i)
			continue
		}
		if row.Error == "" {
			preview := row.page
			if originals[i] != "" && traffic.IsSensitiveProbeParam(probe.In, probe.Param, originals[i]) {
				// Build the public preview from sanitized raw content so whitespace
				// normalization and truncation never expose a recorded credential.
				sanitized := answer
				sanitized.Body = []byte(traffic.RedactProbeSecret(string(answer.Body), originals[i], redactedProbeValue))
				sanitized.Headers = slices.Clone(answer.Headers)
				for j, h := range sanitized.Headers {
					if strings.EqualFold(h.Name, "Location") {
						sanitized.Headers[j].Value = traffic.RedactProbeSecret(h.Value, originals[i], redactedProbeValue)
					}
				}
				preview = traffic.NewProbePage(sanitized, probe.Value, redactedProbeValue).Redact(originals[i], redactedProbeValue)
			}
			row.Location = clipRunes(preview.Location, 120)
			row.NewText = baseline.NewText(preview, batchProbeNewText)
		}
		out.Different = append(out.Different, row)
	}
	out.RequestsSent, out.Stopped = p.sender.sent, p.sender.stopped
	return out, nil
}
