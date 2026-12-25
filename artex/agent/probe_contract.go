package agent

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	probeBodyContractTool = "probe_body_contract"

	contractMaxRequests   = 60
	contractMaxCandidates = 15
	contractSaid          = 200 // characters of an answer shown per request
)

const probeBodyContractNote = "Leads, never findings. REQUIRED: the target refuses the request without the field. NOT_REQUIRED: it accepts it. TYPE_VALIDATED: it refuses every other JSON type that was sent; a type with the result accepted or server_error is worth a look. " +
	"RECOGNIZED: a candidate is answered differently from a random name, twice, so the target knows it. IGNORED: like a random name; the target may still store it, so read the object back. REJECTED: refused as an unknown name. " +
	"said is what the answer adds to the normal one, with {name}, {value} and {n} for the name, the value and any number. "

type probeBodyContractInput struct {
	probeRequest
	Object     string   `json:"object"`
	Fields     []string `json:"fields"`
	Candidates []string `json:"candidates"`
}

// contractAnswer is one request about a field and what its answer decided.
type contractAnswer struct {
	Sent   string `json:"sent"` // removed, or the JSON type of the value
	Result string `json:"result"`
	authMatrixAnswer
	Said string `json:"said,omitempty"`
}

type contractRow struct {
	Field   string           `json:"field"`
	Type    string           `json:"type,omitempty"`
	Labels  []string         `json:"labels"`
	Answers []contractAnswer `json:"answers"`
}

type contractOutput struct {
	Baseline     []authMatrixAnswer `json:"baseline"`
	Controls     []authMatrixAnswer `json:"controls,omitempty"` // random names
	BaseChanged  bool               `json:"baseline_changed,omitempty"`
	Fields       []*contractRow     `json:"fields"`
	Candidates   []*contractRow     `json:"candidates"`
	NotChecked   []string           `json:"not_checked,omitempty"`
	RequestsSent int                `json:"requests_sent"`
	Stopped      string             `json:"stopped,omitempty"`
}

func (t *ToolSet) probeBodyContractTool() actool.CoreTool {
	list := func(description string, most int) map[string]any {
		return map[string]any{"type": "array", "maxItems": most, "items": map[string]any{"type": "string"}, "description": description}
	}
	schema := probeSchema(map[string]any{
		"object":     map[string]any{"type": "string", "description": "dotted path of the object to look at, such as user or items.0; default: the whole body"},
		"fields":     list("fields of the object to check; default: all", 50),
		"candidates": list("names that the object does not have and the target may know, such as role, is_admin or owner_id", contractMaxCandidates),
	})
	props := schema["properties"].(map[string]any)
	delete(props, "param")
	delete(props, "in")
	schema["required"] = []any{}
	return probeTool(probeBodyContractTool,
		"Learn what a JSON endpoint checks in its body, in code, from its own error answers: which fields it requires, which types it refuses, and which of the names in candidates it knows. "+
			"It repeats the request without each field, with other JSON types and with each candidate holding a fresh value, and compares every answer with the normal one and with a random name. "+
			fmt.Sprintf("At most %d small requests, one at a time, all recorded; what did not fit is listed in not_checked. A target that accepts them acts on them: use an object of your own.", contractMaxRequests),
		schema, probeBodyContractNote, runProbeBodyContract)
}

// contractProbe is one run of the tool.
type contractProbe struct {
	*prober
	object   string
	secrets  []string
	base     traffic.AccessAnswer
	volatile map[string]bool
	out      *contractOutput
}

func runProbeBodyContract(ctx context.Context, in probeBodyContractInput) (any, error) {
	if len(in.Candidates) > contractMaxCandidates {
		return nil, fmt.Errorf("give at most %d candidates, got %d", contractMaxCandidates, len(in.Candidates))
	}
	p, err := newProber(ctx, probeBodyContractTool, in.probeRequest)
	if err != nil {
		return nil, err
	}
	if p.x.Method == http.MethodDelete {
		return nil, errors.New("a DELETE without one of its fields may delete more than it should: use RawHTTP")
	}
	fields, err := traffic.ProbeFields(p.x, in.Object)
	if err != nil {
		return nil, err
	}
	has := func(name string) bool {
		return slices.ContainsFunc(fields, func(f traffic.ProbeField) bool { return f.Name == name })
	}
	for i, name := range in.Candidates {
		switch {
		case strings.TrimSpace(name) == "" || len(name) > 100:
			return nil, fmt.Errorf("candidate %d has to be a name of 1 to 100 bytes", i)
		case has(name):
			return nil, fmt.Errorf("candidate %q is a field of the request already", name)
		case slices.Contains(in.Candidates[:i], name):
			return nil, fmt.Errorf("candidate %q is given twice", name)
		}
	}
	for _, name := range in.Fields {
		if !has(name) {
			return nil, fmt.Errorf("the object has no field %q: put names that it does not have in candidates", name)
		}
	}
	if len(in.Fields) > 0 {
		fields = slices.DeleteFunc(fields, func(f traffic.ProbeField) bool { return !slices.Contains(in.Fields, f.Name) })
	}
	if len(fields)+len(in.Candidates) == 0 {
		return nil, errors.New("the object has no field: give candidates")
	}
	c := &contractProbe{prober: p, object: in.Object, secrets: traffic.ProbeBodySecrets(p.x.Body),
		out: &contractOutput{Fields: []*contractRow{}, Candidates: []*contractRow{}}}
	if err := c.baseline(); err != nil {
		return nil, err
	}
	for _, f := range fields {
		c.out.Fields = append(c.out.Fields, &contractRow{Field: f.Name, Type: f.Type, Labels: []string{}, Answers: []contractAnswer{}})
	}
	for _, row := range c.out.Fields {
		c.checkRequired(row)
	}
	if len(in.Candidates) > 0 {
		c.checkCandidates(in.Candidates)
	}
	for _, row := range c.out.Fields {
		c.checkTypes(row)
	}
	c.out.BaseChanged = c.baseChanged()
	c.out.RequestsSent, c.out.Stopped = p.sender.sent, p.sender.stopped
	return c.out, nil
}

// baseline sends the unchanged request twice. A request that creates something can
// be answered 201 and then 409: the third answer has to be like the second.
func (c *contractProbe) baseline() error {
	var before traffic.AccessAnswer
	for i := 0; ; i++ {
		answer, step, err := c.prober.deliver("baseline", "", c.x)
		if err != nil {
			return err
		}
		c.out.Baseline = append(c.out.Baseline, step.authMatrixAnswer)
		switch {
		case step.Error != "":
			return errors.New("the unchanged request got no complete answer: " + step.Error)
		case !answer.Whole:
			return errors.New("the unchanged request got no complete answer: incomplete_answer")
		case answer.Status >= 500:
			return fmt.Errorf("the unchanged request already fails with status %d", answer.Status)
		}
		if c.read(answer).Unusable {
			return errors.New("the unchanged request got an unusable answer: unusable_comparison")
		}
		before, c.base = c.base, answer
		if i > 0 && before.Status == answer.Status {
			c.volatile = traffic.ProbeVolatile(c.read(before), c.read(answer))
			return nil
		}
		if i == 2 {
			return errors.New("the unchanged request is answered differently every time")
		}
	}
}

// baseChanged sends the unchanged request once more: a target whose normal answer
// changed on the way, a full quota for one, makes the labels doubtful.
func (c *contractProbe) baseChanged() bool {
	if c.sender.stopped != "" {
		return false // stopped says why
	}
	answer, step, err := c.prober.deliver("baseline", "", c.x)
	if err != nil {
		c.out.NotChecked = append(c.out.NotChecked, "baseline: final check")
		return false
	}
	if step.Error == "" && !answer.Whole {
		step.Error = "incomplete_answer"
	}
	var got traffic.ProbeSays
	if step.Error == "" {
		if got = c.read(answer); got.Unusable {
			step.Error = "unusable_comparison"
		}
	}
	c.out.Baseline = append(c.out.Baseline, step.authMatrixAnswer)
	if step.Error != "" {
		c.out.NotChecked = append(c.out.NotChecked, "baseline: final check")
		return false
	}
	return !got.Same(c.read(c.base), c.volatile)
}

func (c *contractProbe) read(a traffic.AccessAnswer, masks ...traffic.ProbeMask) traffic.ProbeSays {
	return traffic.NewProbeSays(a, c.secrets, masks...)
}

// canSend reports whether another changed request can be sent within budget
// and without stopping or cancellation.
func (c *contractProbe) canSend() bool {
	if c.sender.sent >= contractMaxRequests-1 || c.sender.stopped != "" {
		return false
	}
	if c.sender.ctx != nil && c.sender.ctx.Err() != nil {
		c.sender.stopped = "time_or_cancel"
		return false
	}
	return true
}

// send sends one changed request. what names it in not_checked when it was not
// sent or got no usable answer. One request is kept back for baseChanged.
func (c *contractProbe) send(what string, x traffic.AccessExchange) (traffic.AccessAnswer, authMatrixAnswer, bool) {
	if c.canSend() {
		answer, step, err := c.prober.deliver(what, "", x)
		if err == nil && step.Error == "" && answer.Whole && !c.read(answer).Unusable {
			return answer, step.authMatrixAnswer, true
		}
	}
	c.out.NotChecked = append(c.out.NotChecked, what)
	return traffic.AccessAnswer{}, authMatrixAnswer{}, false
}

// judge reads the answer to a request with one field removed or of another type.
func (c *contractProbe) judge(answer traffic.AccessAnswer, field string, masks ...traffic.ProbeMask) (result, said string) {
	base, got := c.read(c.base, masks...), c.read(answer, masks...)
	added := got.New(base, c.volatile)
	named := ""
	if i := slices.IndexFunc(added, func(s string) bool { return traffic.ProbeNames(s, field) && traffic.ProbeRefuses(s) }); i >= 0 {
		named = added[i]
	} else if i := slices.IndexFunc(added, func(s string) bool { return traffic.ProbeNames(s, field) }); i >= 0 {
		named = added[i]
	}
	if said = named; said == "" && len(added) > 0 {
		said = added[0]
	}
	said = clipRunes(said, contractSaid)
	refused := answer.Status == http.StatusBadRequest || answer.Status == http.StatusUnprocessableEntity
	switch {
	case answer.Status >= 500 && answer.Status != http.StatusNotImplemented:
		return "server_error", said
	case answer.Status >= 400 && named != "", refused && answer.Status != c.base.Status:
		return "rejected", said
	case answer.Status < 400 && named != "" && traffic.ProbeRefuses(named):
		return "rejected", said // an error in an answer with status 200
	case answer.Status < 400 && slices.ContainsFunc(added, traffic.ProbeRefuses):
		return "unclear", said
	case traffic.ProbeBlocked(c.base, answer):
		return "filtered", said
	case answer.Status < 400:
		return "accepted", said
	}
	return "unclear", said
}

func (c *contractProbe) checkRequired(row *contractRow) {
	what := row.Field + ": removed"
	if !c.canSend() {
		c.out.NotChecked = append(c.out.NotChecked, what)
		return
	}
	x, err := traffic.WithoutProbeField(c.x, c.object, row.Field)
	if err != nil {
		return
	}
	answer, shown, ok := c.send(what, x)
	if !ok {
		return
	}
	result, said := c.judge(answer, row.Field)
	row.Answers = append(row.Answers, contractAnswer{"removed", result, shown, said})
	switch result {
	case "rejected":
		row.Labels = append(row.Labels, "REQUIRED")
	case "accepted":
		row.Labels = append(row.Labels, "NOT_REQUIRED")
	default:
		row.Labels = append(row.Labels, "UNCLEAR")
	}
}

// contractValue is a fresh value of a JSON type. No two requests send the same.
func contractValue(kind string) (value any, word string) {
	if kind == "number" {
		return 100000 + rand.IntN(900000), ""
	}
	word = contractWord()
	switch kind {
	case "array":
		return []any{word}, word
	case "object":
		return map[string]any{word: word}, word
	}
	return word, word
}

func contractWord() string {
	b := []byte("zq")
	for range 10 {
		b = append(b, byte('a'+rand.IntN(26)))
	}
	return string(b)
}

func (c *contractProbe) checkTypes(row *contractRow) {
	kinds := []string{"string", "object"}
	switch row.Type {
	case "string":
		kinds = []string{"number", "object"}
	case "object":
		kinds = []string{"string", "array"}
	case "null": // any type can be the right one
		return
	}
	refused, sent := 0, 0
	for _, kind := range kinds {
		what := row.Field + ": " + kind
		if !c.canSend() {
			c.out.NotChecked = append(c.out.NotChecked, what)
			continue
		}
		value, word := contractValue(kind)
		x, err := traffic.WithProbeField(c.x, c.object, row.Field, value)
		if err != nil {
			return
		}
		answer, shown, ok := c.send(what, x)
		if !ok {
			continue
		}
		var masks []traffic.ProbeMask
		if word != "" {
			masks = []traffic.ProbeMask{{Word: word, Mask: "{value}"}}
		}
		result, said := c.judge(answer, row.Field, masks...)
		row.Answers = append(row.Answers, contractAnswer{kind, result, shown, said})
		sent++
		if result == "rejected" {
			refused++
		}
	}
	if sent == len(kinds) && refused == sent {
		row.Labels = append(row.Labels, "TYPE_VALIDATED")
	}
}

// contractSent is an answer to an added field, with what was added.
type contractSent struct {
	name, word string
	answer     traffic.AccessAnswer
	shown      authMatrixAnswer
}

func (c *contractProbe) add(name, kind string) (contractSent, bool) {
	what := name + ": " + kind
	if !c.canSend() {
		c.out.NotChecked = append(c.out.NotChecked, what)
		return contractSent{}, false
	}
	value, word := contractValue(kind)
	x, err := traffic.WithProbeField(c.x, c.object, name, value)
	if err != nil {
		return contractSent{}, false
	}
	answer, shown, ok := c.send(what, x)
	return contractSent{name, word, answer, shown}, ok
}

// readBoth reads two answers so that they can be compared: the names and values
// of both requests are masked in both.
func (c *contractProbe) readBoth(a, b contractSent) (traffic.ProbeSays, traffic.ProbeSays) {
	masks := []traffic.ProbeMask{{Word: a.word, Mask: "{value}"}, {Word: b.word, Mask: "{value}"}, {Word: a.name, Mask: "{name}"}, {Word: b.name, Mask: "{name}"}}
	return c.read(a.answer, masks...), c.read(b.answer, masks...)
}

func (c *contractProbe) checkCandidates(names []string) {
	controls := map[string]contractSent{}
	skip := func() { c.out.NotChecked = append(c.out.NotChecked, "candidates: no answer to compare with") }
	for _, kind := range []string{"string", "string", "object", "object"} {
		control, ok := c.add(contractWord(), kind)
		if !ok {
			skip()
			return
		}
		c.out.Controls = append(c.out.Controls, control.shown)
		if first, twice := controls[kind]; twice {
			a, b := c.readBoth(first, control)
			if a.Status != b.Status {
				skip()
				return
			}
			for path := range traffic.ProbeVolatile(a, b) {
				c.volatile[path] = true
			}
		}
		controls[kind] = control
	}
	for _, name := range names {
		row := &contractRow{Field: name, Answers: []contractAnswer{}}
		label := ""
		for _, kind := range []string{"string", "object"} {
			sent, ok := c.add(name, kind)
			if !ok {
				label = "UNCLEAR" // the string was ignored, and the object, which may be read, was not tried
				break
			}
			result, said := c.compare(sent, controls[kind])
			row.Answers = append(row.Answers, contractAnswer{kind, result, sent.shown, said})
			label = strings.ToUpper(result)
			if result == "recognized" {
				again, ok := c.add(name, kind)
				if !ok {
					label = "UNCLEAR"
					break
				}
				result, said = c.compare(again, controls[kind])
				row.Answers = append(row.Answers, contractAnswer{kind, result, again.shown, said})
				if result != "recognized" || again.answer.Status != sent.answer.Status {
					label = "UNCLEAR"
				}
			}
			if label != "IGNORED" {
				break
			}
		}
		if len(row.Answers) > 0 {
			row.Labels = []string{label}
			c.out.Candidates = append(c.out.Candidates, row)
		}
	}
}

// compare says how a candidate is answered next to a random name.
func (c *contractProbe) compare(sent, control contractSent) (result, said string) {
	got, random := c.readBoth(sent, control)
	added := got.New(random, c.volatile)
	if len(added) > 0 {
		said = added[0]
		if i := slices.IndexFunc(added, func(s string) bool { return strings.Contains(s, "{name}") }); i >= 0 {
			said = added[i]
		}
		said = clipRunes(said, contractSaid)
	}
	unknown := func(s traffic.ProbeSays) bool {
		return s.Status >= 400 && slices.ContainsFunc(s.New(c.read(c.base), c.volatile), traffic.ProbeUnknownField)
	}
	switch {
	case traffic.ProbeBlocked(control.answer, sent.answer) && !strings.Contains(said, "{name}"):
		return "filtered", said
	case !got.Same(random, c.volatile):
		if got.Status == random.Status && unknown(got) && unknown(random) {
			return "rejected", said // the same refusal in other words
		}
		return "recognized", said
	case random.Same(c.read(c.base), c.volatile) && random.Status >= 400:
		return "unclear", "" // the request is refused before the field is looked at
	case random.Status >= 400:
		return "rejected", ""
	}
	return "ignored", ""
}
