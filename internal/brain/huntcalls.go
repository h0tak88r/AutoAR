package brain

// Entry points for the hunt engine's model gateway (internal/huntllm), which
// forwards whole chat-completions requests instead of building its own.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// WithEndpoint returns the provider with another chat endpoint (used by tests).
func (p Provider) WithEndpoint(url string) Provider {
	p.endpoint, p.moat = url, ""
	return p
}

// WithModel returns the provider asking for model instead of the one in Settings.
func (p Provider) WithModel(model string) Provider {
	p.model = model
	return p
}

// WithSession names the conversation of the next call, for a provider that asks for
// one: it keeps a conversation on the server that has its prompt cached.
func (p Provider) WithSession(id string) Provider {
	for _, name := range []string{sessionHeader, commandCodeSessionHeader} {
		if _, asks := p.headers[name]; asks && id != "" {
			p.headers = maps.Clone(p.headers)
			p.headers[name] = id
		}
	}
	return p
}

// TakesChat reports whether the provider answers OpenAI chat-completions requests (OpenChat).
func (p Provider) TakesChat() bool {
	return p.endpoint != "" && !p.gemini && !p.anthropic && !p.cli && !p.free
}

// OpenChat posts a ready OpenAI chat-completions body and returns the open
// response, whatever its status. The caller closes the body and reports the
// call with RecordUsage. Errors never contain the key.
func (p Provider) OpenChat(ctx context.Context, body []byte, stream bool) (*http.Response, error) {
	if !p.TakesChat() {
		return nil, fmt.Errorf("%s does not take chat-completions requests", p.Name)
	}
	key := p.Key()
	if key == "" {
		return nil, fmt.Errorf("%w: %s has no API key", errNotConfigured, p.Name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.chatURL(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	}
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, scrubKey(err, key)
	}
	return resp, nil
}

// keyLike matches API keys, whole or partly masked, that a provider may quote
// back in an error.
var keyLike = regexp.MustCompile(`(?i)\b(?:sk|ahe|hms|vck)[-_][A-Za-z0-9*._-]{6,}|\*{3,}[A-Za-z0-9]+|\b[A-Za-z0-9]{2,8}\*{3,}[A-Za-z0-9]*`)

// ReplyError turns a provider's error reply into a short error without secrets.
// billing reports that the account has no credit, whatever the status code.
func (p Provider) ReplyError(status int, raw []byte) (err error, billing bool) {
	if status == http.StatusUnauthorized && !isBillingRefusal(string(raw)) {
		raw = []byte(" ") // the text only ever quotes the key
	}
	err = statusError(status, raw)
	billing = errors.Is(err, errNotBilled)
	return errors.New(strings.Join(strings.Fields(p.Scrub(err.Error())), " ")), billing
}

// Scrub removes the provider's keys and anything that looks like one.
func (p Provider) Scrub(s string) string {
	for _, key := range append(p.Keys(), p.key) {
		if key != "" {
			s = strings.ReplaceAll(s, key, "[redacted]")
		}
	}
	return keyLike.ReplaceAllString(s, "[redacted]")
}

// ReadUsage fills u's token counts from a raw reply or stream chunk.
func (p Provider) ReadUsage(raw []byte, u *Usage) { p.usageFields(raw, u) }

// RecordUsage reports a call made with OpenChat to the usage log.
func RecordUsage(u Usage) { emitUsage(u) }

// StructuredOutput is the tool Claude answers with when a call has a schema.
const StructuredOutput = "StructuredOutput"

// ClaudeCall is one completion for the claude CLI. Blocks are the text blocks of
// a single user message, whole lines each. The last one ends the part the prompt
// cache keeps, so a conversation that only gains blocks at the end is read from it.
type ClaudeCall struct {
	Model   string
	System  string
	Blocks  []string
	Schema  string // JSON schema of StructuredOutput's input, "" for a plain text reply
	Timeout time.Duration
	Feature string
}

// ClaudeToolUse is a tool call Claude made itself, as the API returned it.
type ClaudeToolUse struct {
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// ClaudeReply is what the CLI answered. Model is the model that really did.
// With a schema, Text is only what Claude wrote next to its ToolUses.
type ClaudeReply struct {
	Text         string
	ToolUses     []ClaudeToolUse
	Model        string
	StopReason   string
	PromptTokens int
	CachedTokens int
	OutputTokens int
}

// ClaudeError is a failure the CLI itself reported.
type ClaudeError struct {
	Limited   bool      // the plan's usage limit is reached
	ResetsAt  time.Time // when it ends; zero when the CLI did not say
	ModelOnly bool      // the limit covers only the requested model
	Refused   bool      // Claude declined the request
	Auth      bool      // the token was not accepted
	msg       string
}

func (e *ClaudeError) Error() string { return "claude: " + e.msg }

// ClaudeCodeReady reports what is missing before Claude Code can answer: nil,
// an IsNotConfigured error (no token) or an IsNoCLI error.
func ClaudeCodeReady() error {
	_, _, err := claudeCodeProvider.ready()
	return err
}

// IsNoCLI reports whether err means the claude program is not installed.
func IsNoCLI(err error) bool { return errors.Is(err, errNoCLI) }

// claudeCacheTTL makes the CLI keep the system prompt for an hour, because hours
// can lie between two rounds of a hunt, and the conversation for five minutes,
// because its next call follows at once (a longer time costs more to write). The
// API refuses a mark that asks for another time than the CLI's own marks around it.
var claudeCacheTTL = []string{"CLAUDE_CODE_PROMPT_CACHE_TTL=1h", "CLAUDE_CODE_MESSAGES_PROMPT_CACHE_TTL=5m"}

// claudeNoMark is set once the API has refused our cache mark, for example because
// a new CLI version sets more marks itself and the total is over the limit of 4.
var claudeNoMark atomic.Bool

// RunClaudeCode runs one completion on the admin's plan. ctx must carry the
// WithAdmin mark.
func RunClaudeCode(ctx context.Context, call ClaudeCall) (ClaudeReply, error) {
	mark := !claudeNoMark.Load()
	r, err := runClaudeBlocks(ctx, call, mark)
	var ce *ClaudeError
	if mark && errors.As(err, &ce) && strings.Contains(ce.msg, "cache_control") {
		log.Printf("[claude] the prompt cache mark was refused, going on without it: %s", ce.msg)
		claudeNoMark.Store(true)
		r, err = runClaudeBlocks(ctx, call, false)
	}
	return r, err
}

// runClaudeBlocks is one run of the CLI. The CLI marks only the system prompt and
// a note it adds after our message, which moves with every call; with mark, our
// last block is marked as well, and the next call finds the conversation there.
func runClaudeBlocks(ctx context.Context, call ClaudeCall, mark bool) (ClaudeReply, error) {
	type cacheControl struct {
		Type string `json:"type"`
		TTL  string `json:"ttl"`
	}
	type block struct {
		Type  string        `json:"type"`
		Text  string        `json:"text"`
		Cache *cacheControl `json:"cache_control,omitempty"`
	}
	var msg struct {
		Type    string `json:"type"`
		Message struct {
			Role    string  `json:"role"`
			Content []block `json:"content"`
		} `json:"message"`
	}
	msg.Type, msg.Message.Role = "user", "user"
	for i, b := range call.Blocks {
		// The API cuts white space at the end of a message. A block that ended in a
		// line break would lose it only while it is the last one, and the next call
		// would not find it in the cache: the break goes to the block that follows.
		b = strings.TrimRight(b, "\n")
		if i > 0 {
			b = "\n" + b
		}
		msg.Message.Content = append(msg.Message.Content, block{Type: "text", Text: b})
	}
	var env []string
	if n := len(call.Blocks); mark && n > 0 {
		msg.Message.Content[n-1].Cache = &cacheControl{"ephemeral", "5m"}
		env = claudeCacheTTL
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(msg); err != nil {
		return ClaudeReply{}, err
	}
	p := claudeCodeProvider
	res, out, err := p.runCLI(ctx, cliCall{model: call.Model, system: call.System, stdin: in.String(),
		schema: call.Schema, feature: call.Feature, timeout: call.Timeout, env: env,
		// Content blocks need stream-json input, which needs the same output
		// format, which needs --verbose.
		format: []string{"--input-format", "stream-json", "--output-format", "stream-json", "--verbose"}})
	if err != nil {
		return ClaudeReply{}, err
	}
	if res.StopReason == "refusal" {
		return ClaudeReply{}, &ClaudeError{Refused: true, msg: "the request was declined"}
	}
	r := ClaudeReply{Text: strings.TrimSpace(res.Result), Model: call.Model, StopReason: res.StopReason,
		PromptTokens: res.Usage.InputTokens + res.Usage.CacheReadInputTokens + res.Usage.CacheCreationInputTokens,
		CachedTokens: res.Usage.CacheReadInputTokens, OutputTokens: res.Usage.OutputTokens}
	if m := cliAnsweredModel(out); m != "" {
		r.Model = m
	}
	if call.Schema != "" {
		r.Text, r.ToolUses = cliSaid(out)
	}
	return r, nil
}

// cliSaid returns the text and the tool calls of the model's own messages.
func cliSaid(out []byte) (text string, uses []ClaudeToolUse) {
	var texts []string
	cliEvents(out, func(kind string, line []byte) {
		if kind != "assistant" {
			return
		}
		var e struct {
			Message struct {
				Model   string `json:"model"`
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
					ClaudeToolUse
				} `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &e) != nil || !strings.HasPrefix(e.Message.Model, "claude") {
			return
		}
		for _, c := range e.Message.Content {
			switch c.Type {
			case "text":
				texts = append(texts, c.Text)
			case "tool_use":
				uses = append(uses, c.ClaudeToolUse)
			}
		}
	})
	return strings.TrimSpace(strings.Join(texts, "")), uses
}

// cliEvents calls fn with every JSON line of the CLI's stream-json output.
func cliEvents(out []byte, fn func(kind string, line []byte)) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) == 0 || line[0] != '{' {
			continue
		}
		var e struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(line, &e) == nil {
			fn(e.Type, line)
		}
	}
}

// cliAnsweredModel is the model named on the last assistant message ("" when the
// output has none, as with --output-format json).
func cliAnsweredModel(out []byte) string {
	model := ""
	cliEvents(out, func(kind string, line []byte) {
		if kind != "assistant" {
			return
		}
		var e struct {
			Message struct {
				Model string `json:"model"`
			} `json:"message"`
		}
		// The CLI writes its own error messages as model "<synthetic>".
		if json.Unmarshal(line, &e) == nil && strings.HasPrefix(e.Message.Model, "claude") {
			model = e.Message.Model
		}
	})
	return model
}

var (
	claudeLimitRE  = regexp.MustCompile(`(?i)hit your [^.\n]*\blimit\b|usage limit reached|out of (?:extra )?usage\b|out of usage credits`)
	claudeModelRE  = regexp.MustCompile(`(?i)\b(?:opus|sonnet|haiku|mythos|fable) (?:weekly )?limit`)
	claudeRefuseRE = regexp.MustCompile(`(?i)violates? our usage policy|unable to respond to this request`)
	claudeAuthRE   = regexp.MustCompile(`(?i)not logged in|run /login|oauth token|authentication[_ ](?:failed|error)|invalid (?:bearer|api key)`)
	claudeEpochRE  = regexp.MustCompile(`limit reached\|(\d{10})\b`)
	claudeResetRE  = regexp.MustCompile(`(?i)resets\s+(?:at\s+)?(?:([a-z]{3})[a-z]*\s+(\d{1,2})(?:,|\s+at)?\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)(?:\s*\(([^)]+)\))?`)
)

// classifyClaudeError reads why the CLI failed out of its result and, for a
// usage limit, the reset time out of its rate_limit_event or message.
func classifyClaudeError(res claudeCodeResult, out []byte, now time.Time) *ClaudeError {
	text := strings.TrimSpace(res.Result)
	e := &ClaudeError{msg: claudeCodeProvider.Scrub(truncate(firstNonEmpty(text, res.Subtype, "error"), maxErrorDetail))}
	e.Refused = res.StopReason == "refusal" || claudeRefuseRE.MatchString(text)
	e.Auth = res.APIStatus == http.StatusUnauthorized || claudeAuthRE.MatchString(text)
	e.Limited = claudeLimitRE.MatchString(text)
	e.ModelOnly = claudeModelRE.MatchString(text)
	cliEvents(out, func(kind string, line []byte) {
		if kind != "rate_limit_event" {
			return
		}
		var ev struct {
			Info struct {
				Status   string `json:"status"`
				ResetsAt int64  `json:"resetsAt"`
				Type     string `json:"rateLimitType"`
			} `json:"rate_limit_info"`
		}
		if json.Unmarshal(line, &ev) != nil || ev.Info.Status != "rejected" {
			return
		}
		e.Limited = true
		e.ModelOnly = e.ModelOnly || strings.HasPrefix(ev.Info.Type, "seven_day_")
		if ev.Info.ResetsAt > 0 {
			e.ResetsAt = time.Unix(ev.Info.ResetsAt, 0)
		}
	})
	if e.Limited && e.ResetsAt.IsZero() {
		e.ResetsAt = parseClaudeReset(text, now)
	}
	return e
}

// parseClaudeReset reads "resets 3:45pm (UTC)", "resets Dec 24 at 3pm" or the
// older "limit reached|<unix time>". Zero when there is no time to read.
func parseClaudeReset(text string, now time.Time) time.Time {
	if m := claudeEpochRE.FindStringSubmatch(text); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		return time.Unix(n, 0)
	}
	m := claudeResetRE.FindStringSubmatch(text)
	if m == nil {
		return time.Time{}
	}
	loc := time.Local
	if m[6] != "" {
		if l, err := time.LoadLocation(strings.TrimSpace(m[6])); err == nil {
			loc = l
		}
	}
	now = now.In(loc)
	hour, _ := strconv.Atoi(m[3])
	minute, _ := strconv.Atoi(m[4])
	hour %= 12
	if strings.EqualFold(m[5], "pm") {
		hour += 12
	}
	if m[1] == "" {
		t := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, loc)
		if !t.After(now) {
			t = t.AddDate(0, 0, 1)
		}
		return t
	}
	month, err := time.Parse("Jan", strings.ToUpper(m[1][:1])+strings.ToLower(m[1][1:]))
	if err != nil {
		return time.Time{}
	}
	day, _ := strconv.Atoi(m[2])
	t := time.Date(now.Year(), month.Month(), day, hour, minute, 0, 0, loc)
	if !t.After(now) {
		t = t.AddDate(1, 0, 0)
	}
	return t
}

// ToolModel is a model of a provider's list that an agent with tools can run on.
type ToolModel struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`    // for people, when the id says nothing
	Context int    `json:"context,omitempty"` // tokens it reads, 0 when the list does not say
}

// ToolModels lists the provider's models without those that, by the list, do not chat or take
// no tools.
func (p Provider) ToolModels(ctx context.Context) ([]ToolModel, error) {
	listed, err := p.models(ctx)
	if err != nil {
		return nil, err
	}
	out := []ToolModel{}
	for _, m := range listed {
		if m.chats() && m.takesTools() && !freeUnfit.MatchString(m.ID) {
			out = append(out, ToolModel{ID: m.ID, Context: m.reads()})
		}
	}
	slices.SortFunc(out, func(a, b ToolModel) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// takesTools is false only when the list says so.
func (m listedModel) takesTools() bool {
	var kind string
	if json.Unmarshal(m.Type, &kind) == nil && kind != "" && kind != "language" && kind != "chat" {
		return false
	}
	var takes []string
	if json.Unmarshal(m.Parameters, &takes) == nil && len(takes) > 0 {
		return slices.Contains(takes, "tools")
	}
	var can struct {
		Tools struct {
			Supported *bool `json:"supported"`
		} `json:"tools"`
	}
	_ = json.Unmarshal(m.Capabilities, &can)
	return can.Tools.Supported == nil || *can.Tools.Supported
}

// reads is how many tokens the model reads, 0 when the list does not say.
func (m listedModel) reads() int {
	var limit struct {
		Context float64 `json:"context"`
	}
	_ = json.Unmarshal(m.Limit, &limit)
	n := limit.Context
	var inputs []struct {
		Supported struct {
			Context struct {
				Value float64 `json:"value"`
			} `json:"max_context_length"`
		} `json:"supported_inputs"`
	}
	_ = json.Unmarshal(m.Inputs, &inputs) // others have words there
	for _, in := range inputs {
		n = max(n, in.Supported.Context.Value)
	}
	for _, raw := range []json.RawMessage{m.Length, m.Window} {
		var v float64
		if json.Unmarshal(raw, &v) == nil && v > 0 {
			n = v
		}
	}
	return int(n)
}
