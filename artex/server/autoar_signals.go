package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Which signals of the traffic become leads for the planner. ARTEX makes one of every read
// that changed after a refused request, and of every slow answer. Nearly all of them had a
// plain reason that is in the recorded exchanges, and each still cost a check to find out.

const (
	signalDirty  = "DIRTY_STATE_MUTATION"
	signalTiming = "TIMING_ANOMALY"
)

var (
	signalMutatorRe = regexp.MustCompile(`^([A-Z]+) (\S+) \((\d+)\) -> `)
	signalSlowRe    = regexp.MustCompile(`^duration_ms=(\d+) exceeded median_ms=(\d+)`)

	// A word that a server makes up for one answer (an id, a nonce, a signature, a token), or
	// a time. madeUp looks closer at the first kind.
	signalWordRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9+_=-]{14,}[A-Za-z0-9=]`)
	signalTimeRe = regexp.MustCompile(`\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)?|\b[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT|\b1[5-9]\d{8}(?:\d{3})?\b`)
)

// aloneSlowMS is by how much a single answer has to be late for ARTEX to report it. A
// smaller delay is reported from the second time on.
const aloneSlowMS = 750

// leadsOf keeps the signals that are worth a check: one for each route of a host, the
// newest first, and none that a finished check has answered. Other kinds pass as they are.
func (s *Server) leadsOf(taskID int64, signals []traffic.PassiveSignal) []traffic.PassiveSignal {
	slices.SortStableFunc(signals, func(a, b traffic.PassiveSignal) int {
		if d := strings.Compare(a.Kind, b.Kind); d != 0 {
			return d
		}
		return strings.Compare(b.SampleID, a.SampleID)
	})
	answered, err := s.m.pg.AnsweredSignals(taskID)
	if err != nil {
		log.Printf("[passive-signals] task %d: its finished checks cannot be read, no lead is closed: %v", taskID, err)
	}
	for i := range answered {
		answered[i].Text = strings.ToLower(answered[i].Text)
	}
	ctx, cancel := context.WithTimeout(context.Background(), passiveSignalTotalBudget)
	defer cancel()
	taken := map[string]bool{}
	leads := make([]traffic.PassiveSignal, 0, len(signals))
	for _, sig := range signals {
		if sig.Kind != signalDirty && sig.Kind != signalTiming {
			leads = append(leads, sig)
			continue
		}
		route := normalizeCausalScopeHost(sig.Host) + " " + sig.Template
		if taken[route] || signalAnswered(sig, answered) || !s.soundSignal(ctx, taskID, sig) {
			continue
		}
		taken[route] = true
		sig.Key = sig.Kind + "|" + strconv.FormatInt(taskID, 10) + "|" + route // the planner sees a lead once
		leads = append(leads, sig)
	}
	return leads
}

// soundSignal reports whether the recorded exchanges leave the question of a signal open.
func (s *Server) soundSignal(ctx context.Context, taskID int64, sig traffic.PassiveSignal) bool {
	if sig.Kind == signalTiming {
		m := signalSlowRe.FindStringSubmatch(sig.Detail)
		if m == nil || sig.Count > 1 {
			return true
		}
		took, _ := strconv.Atoi(m[1])
		usual, _ := strconv.Atoi(m[2])
		return took-usual < aloneSlowMS
	}
	m := signalMutatorRe.FindStringSubmatch(sig.Detail)
	ids := strings.Split(sig.Key, "|")
	if m == nil || len(ids) < 3 {
		return true
	}
	status, _ := strconv.Atoi(m[3])
	if refusedWithoutEffect(m[1], status) {
		return false
	}
	ids = ids[len(ids)-3:]
	var x [3]traffic.AccessExchange // the read before, the refused request, the read after
	for i, id := range ids {
		var err error
		if x[i], err = s.m.traffic.AccessExchange(ctx, taskID, id); err != nil {
			return true // what cannot be compared stays a lead
		}
	}
	return !explainedChange(x[0], x[1], x[2])
}

// refusedWithoutEffect reports whether a request that a server refused can not have changed
// anything: it only reads, or it was turned away before it was worked on.
func refusedWithoutEffect(method string, status int) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	switch status {
	case 401, 403, 404, 405, 412, 415:
		return true
	}
	return false
}

// explainedChange reports whether two answers to one read differ for a reason that has
// nothing to do with the request between them.
func explainedChange(before, sent, after traffic.AccessExchange) bool {
	for _, status := range []int{before.Answer.Status, after.Answer.Status} {
		if status == 401 || status == 429 || status >= 500 {
			return true // the token is over, or the server did not answer the question
		}
	}
	if !slices.Equal(versionHeaders(before.Headers), versionHeaders(after.Headers)) {
		return true
	}
	if before.Answer.Status != after.Answer.Status || !before.Answer.Whole || !after.Answer.Whole {
		return false
	}
	// A value that was in the request between them is no chance.
	planted := func(word string) bool {
		return strings.Contains(sent.URL, word) || bytes.Contains(sent.Body, []byte(word))
	}
	return steadyText(before.Answer.Body, planted) == steadyText(after.Answer.Body, planted)
}

// versionHeaders are the headers of a request that choose between the versions of an API.
func versionHeaders(headers []traffic.HARHeader) []string {
	var out []string
	for _, h := range headers {
		name := strings.ToLower(h.Name)
		if strings.HasPrefix(name, "sec-") { // what a browser says about itself
			continue
		}
		if strings.Contains(name, "version") || name == "accept" && strings.Contains(h.Value, "vnd.") {
			out = append(out, name+": "+h.Value)
		}
	}
	slices.Sort(out)
	return out
}

// steadyText is a body without what differs from one answer to the next: made-up words and
// times are blanked, and the entries of a list are in one order.
func steadyText(body []byte, planted func(word string) bool) string {
	blank := func(text string) string {
		text = signalTimeRe.ReplaceAllStringFunc(text, func(w string) string {
			if planted(w) {
				return w
			}
			return "*"
		})
		return signalWordRe.ReplaceAllStringFunc(text, func(w string) string {
			if !madeUp(w) || planted(w) {
				return w
			}
			return "*"
		})
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil || dec.More() {
		return blank(string(body))
	}
	out, _ := json.Marshal(steadyJSON(v, blank))
	return string(out)
}

func steadyJSON(v any, blank func(string) string) any {
	switch x := v.(type) {
	case string:
		return blank(x)
	case json.Number:
		return blank(x.String())
	case map[string]any:
		for k := range x {
			x[k] = steadyJSON(x[k], blank)
		}
	case []any:
		texts := make([]string, len(x))
		for i := range x {
			raw, _ := json.Marshal(steadyJSON(x[i], blank))
			texts[i] = string(raw)
		}
		slices.Sort(texts)
		return texts
	}
	return v
}

// madeUp tells an id, a nonce or a token from an ordinary long word: letters and digits
// take turns in it, while a name with a number has the number at its end.
func madeUp(word string) bool {
	turns, last := 0, byte(0)
	for i := range len(word) {
		kind := byte('a')
		switch c := word[i]; {
		case c >= '0' && c <= '9':
			kind = '0'
		case c == '-' || c == '_' || c == '+' || c == '=':
			continue
		}
		if last != 0 && kind != last {
			turns++
		}
		last = kind
	}
	return turns >= 3
}

// signalAnswered reports whether a finished check has looked at this signal: it names one
// of its exchanges, or its route. A new refused request before the same read is a question
// of its own when it came after that check.
// The texts of the checks are in small letters.
func signalAnswered(sig traffic.PassiveSignal, checks []db.AnsweredSignal) bool {
	ids := []string{sig.SampleID}
	mutator, about := "", "timing"
	if sig.Kind == signalDirty {
		about = "causal"
		if parts := strings.Split(sig.Key, "|"); len(parts) >= 3 {
			ids = parts[len(parts)-3:]
		}
		if m := signalMutatorRe.FindStringSubmatch(sig.Detail); m != nil {
			mutator = m[2]
		}
	}
	host := normalizeCausalScopeHost(sig.Host)
	route := routePattern(sig.Template)
	for _, c := range checks {
		if slices.ContainsFunc(ids, func(id string) bool { return id != "" && strings.Contains(c.Text, id) }) {
			return true
		}
		if route == nil || !strings.Contains(c.Text, host) || !route.MatchString(c.Text) ||
			!strings.Contains(c.Text, about) && !strings.Contains(c.Text, strings.ToLower(sig.Kind)) {
			continue
		}
		if mutator == "" || recordedAt(sig.SampleID) <= c.Ended {
			return true
		}
		if m := routePattern(mutator); m != nil && m.MatchString(c.Text) {
			return true
		}
	}
	return false
}

// routePattern finds a route in the text of a check, which has {id} or a real id in it. The
// root is in every address and finds nothing.
func routePattern(template string) *regexp.Regexp {
	template = strings.TrimSuffix(template, "/")
	if template == "" {
		return nil
	}
	var b strings.Builder
	for i, part := range strings.Split(template, "/") {
		if i > 0 {
			b.WriteByte('/')
		}
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			b.WriteString(`[^/\s"'),;]+`)
		} else {
			b.WriteString(regexp.QuoteMeta(part))
		}
	}
	re, err := regexp.Compile(`(?i)` + b.String() + `/?(?:[^\w/{%~-]|$)`)
	if err != nil {
		return nil
	}
	return re
}

// recordedAt is the time in the id of an exchange, which begins with its second.
func recordedAt(id string) int64 {
	second, _, _ := strings.Cut(id, "-")
	at, err := strconv.ParseInt(second, 10, 64)
	if err != nil {
		return time.Now().Unix() // unknown: as new as it can be
	}
	return at
}
