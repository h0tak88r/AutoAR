package server

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/server/typedkey"
)

// Members read the skills and prompts, and the recordings of what agents did with them
// and with custom tools. A key an admin typed into one of these is hidden from them like
// the password of a test account: secretMasker does both. What ARTEX ships stays as it is.

const settingTypedKeys = "autoar_typed_keys"

// typedRoutes are the routes that store or try what an admin types.
var typedRoutes = regexp.MustCompile(`^(?:POST|PUT|PATCH) /api/(?:agents|triggers|tools|skills|mcp|intercept/(?:judge|rules)|asset-intercept|target-gate|traffic/(?:rewrite-rules|hooks))\b`)

// typing is called before a text of an admin is stored, and what it returns after that.
// A member can read the text in between: then its keys are looked for at once.
func (s *Server) typing() (stored func()) {
	s.typed.storing.Add(1)
	return func() {
		s.noteTypedKeys()
		s.typed.storing.Add(-1)
	}
}

// noteTypedKeys learns the keys of a text an admin just changed, and of tried: a tool
// that is not saved. Without AutoAR there are no members.
func (s *Server) noteTypedKeys(tried ...json.RawMessage) {
	if s.autoar == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	if _, err := s.typedKeys(true, tried...); err != nil {
		log.Printf("[autoar] the keys in tools, skills and prompts could not be read: %v", err)
	}
}

// typedKeys returns what hides the keys admins typed, nil when there are none. It reads
// the texts once, and again when one changed. The settings keep what it found: a recording
// outlives the tool or the prompt it was made with.
func (s *Server) typedKeys(changed bool, tried ...json.RawMessage) (*keyMask, error) {
	s.typed.Lock()
	defer s.typed.Unlock()
	if s.typed.known && !changed && s.typed.storing.Load() == 0 {
		return s.typed.mask, nil
	}
	s.typed.known = false
	if s.typed.texts == nil {
		s.typed.own, s.typed.texts = typedkey.NewOwn(s.shippedTexts()), map[[sha256.Size]byte][]typedkey.Key{}
	}
	found, err := s.findTypedKeys()
	if err != nil {
		return nil, err
	}
	for _, doc := range tried {
		found = append(found, s.typed.own.InTool(doc)...)
	}
	var keys []typedkey.Key
	raw, _, err := s.m.PG().GetSetting(settingTypedKeys)
	if err == nil && raw != "" {
		err = json.Unmarshal([]byte(raw), &keys)
	}
	if err != nil {
		return nil, err
	}
	kept, have := len(keys), map[typedkey.Key]bool{}
	for _, k := range keys {
		have[k] = true
	}
	for _, k := range found {
		if !have[k] {
			have[k], keys = true, append(keys, k)
		}
	}
	if len(keys) > kept {
		b, err := json.Marshal(keys)
		if err == nil {
			err = s.m.PG().SetSetting(settingTypedKeys, string(b))
		}
		if err != nil {
			return nil, err
		}
	}
	s.typed.mask, s.typed.known = newKeyMask(keys, s.typed.own), true
	return s.typed.mask, nil
}

// shippedTexts are the prompts, tools and skills ARTEX comes with.
func (s *Server) shippedTexts() []string {
	texts := []string{agent.DefaultAssistantPrompt, agent.ReporterDefaultPrompt, agent.RetesterDefaultPrompt, intercept.DefaultJudgePrompt, reporterToolCallMessage}
	for key, prompt := range agent.BuiltinPromptSeeds() {
		texts = append(texts, prompt, agent.WrapupDefault(key), agent.TaskTimeoutWrapupDefault(key))
	}
	tool := func(description string, schema any) {
		texts = append(texts, description)
		var v any
		b, _ := json.Marshal(schema)
		_ = json.Unmarshal(b, &v)
		typedkey.EachString(v, "", func(_, text string) { texts = append(texts, text) })
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		tool(seed.Desc, seed.Schema)
	}
	for _, t := range append(append(s.orchestrationTools(), s.platformTools()...), s.dnslogTool()) {
		tool(t.Description(), t.InputSchema())
	}
	if s.shippedSkills != s.skillDir {
		texts = append(texts, textsBelow(s.shippedSkills)...)
	}
	return texts
}

// findTypedKeys looks through all texts an admin can have typed.
func (s *Server) findTypedKeys() ([]typedkey.Key, error) {
	texts, err := s.m.PG().TypedTexts()
	if err != nil {
		return nil, err
	}
	if s.m.interceptor != nil {
		texts = append(texts, s.m.interceptor.GetJudgeConfig().Prompt)
	}
	var found []typedkey.Key
	for _, text := range append(texts, textsBelow(s.skillDir)...) {
		found = append(found, s.keysInText(text)...)
	}
	tools, err := s.m.PG().ListTools()
	if err != nil {
		return nil, err
	}
	for _, t := range tools {
		found = append(append(found, s.keysInText(t.Description)...), append(s.typed.own.InTool(t.Schema), s.typed.own.InTool(t.Exec)...)...)
	}
	servers, err := s.m.PG().ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range servers {
		var args []string
		_ = json.Unmarshal(m.Args, &args)
		found = append(append(found, s.keysInText(strings.Join(append(args, m.URL), " "))...), s.typed.own.InTool(m.Env)...)
	}
	rules, err := s.m.PG().TypedRules()
	if err != nil {
		return nil, err
	}
	for _, text := range rules {
		for _, k := range s.keysInText(text) {
			if k.Line == "" { // the patterns name passwords
				found = append(found, k)
			}
		}
	}
	rewrites, err := s.m.PG().ListTrafficRewriteRules()
	if err != nil {
		return nil, err
	}
	for _, r := range rewrites {
		found = append(append(found, s.typed.own.InTool(r.Matchers)...), s.typed.own.InTool(r.Actions)...)
	}
	hooks, err := s.m.PG().ListTrafficTamperHooks()
	if err != nil {
		return nil, err
	}
	for _, h := range hooks {
		found = append(append(found, s.keysInText(h.Source)...), s.typed.own.InTool(h.Matchers)...)
	}
	return found, nil
}

// keysInText looks through each text only once.
func (s *Server) keysInText(text string) []typedkey.Key {
	id := sha256.Sum256([]byte(text))
	keys, known := s.typed.texts[id]
	if !known {
		keys = s.typed.own.In(text)
		s.typed.texts[id] = keys
	}
	return keys
}

// textsBelow returns the files below dir that can be searched for keys.
func textsBelow(dir string) (texts []string) {
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxSearched {
			return nil
		}
		if b, err := os.ReadFile(path); err == nil && searchable(b) {
			texts = append(texts, string(b))
		}
		return nil
	})
	return texts
}

const maxSearched = 1 << 20

// searchable reports whether file is a text of a size that is searched for keys. Members
// do not read the others.
func searchable(file []byte) bool {
	return len(file) <= maxSearched && !bytes.Contains(file, []byte{0})
}

// keyMask hides typed keys.
type keyMask struct {
	own   typedkey.Own
	hides []string          // the keys in every form
	lines *strings.Replacer // the lines keys were typed in
	weak  *hider            // the keys of those lines, for the text behind nearKey
	words map[string]bool   // the words among them
	signs *hider            // and the rest: person does not hold the key per, x=a+b holds a+b
	keys  *hider            // the other keys, and long ones
}

// nearKey is what a key is expected behind: the name of one, or a sign-in.
var nearKey = regexp.MustCompile(`(?i)secret|token|pass|pwd|\bp[ws]\b|credential|key|auth|cookie|session|signature|log[ -]?in|sign[ -]?in|://[^\s/:@"'<>]*:|\s-[upa][ =]*["']?[^\s/:"']*:?`)

const (
	nearBy  = 20 // how far behind nearKey a weak key can start
	maxWeak = 40 // how long one can be
)

// aWord is a whole word, or what stands in front of one without a space: \nword, %22word,
// -pword, a colour of a terminal.
var aWord = regexp.MustCompile(`\\(?:[nrt]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|%(?:25)*[0-9A-Fa-f]{2}|\[\d[\d;]*m|\B-p|[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*`)

func newKeyMask(keys []typedkey.Key, own typedkey.Own) *keyMask {
	if len(keys) == 0 {
		return nil
	}
	var strong, weak, all []string
	shown := map[string]string{} // what a line up to and with a key becomes
	keys = slices.Clone(keys)
	slices.SortStableFunc(keys, func(a, b typedkey.Key) int { return cmp.Compare(len(a.Line), len(b.Line)) })
	for _, k := range keys {
		forms := secretForms("", k.Value)
		all = append(all, forms...)
		if k.Line == "" || len(k.Value) > maxWeak {
			strong = append(strong, forms...)
		} else if !own.Ordinary(k.Value) { // texts about keys are full of ARTEX's words
			weak = append(weak, forms...)
		}
		if _, ok := shown[k.Line]; ok || len(k.Line) < 6 {
			continue
		}
		head := strings.TrimSuffix(k.Line, k.Value)
		for i := len(head); i > 0; i-- { // the keys before it in the line
			if s, ok := shown[head[:i]]; ok {
				head = s + head[i:]
				break
			}
		}
		shown[k.Line] = strings.ReplaceAll(head, k.Value, secretMask) + secretMask
	}
	lines := map[string]string{}
	for line, becomes := range shown {
		masked := inJSON(becomes)
		for i, form := range inJSON(line) {
			lines[form] = masked[i]
		}
	}
	words := map[string]bool{}
	signs := slices.DeleteFunc(slices.Clone(weak), func(k string) bool {
		words[k] = aWord.FindString(k) == k
		return words[k]
	})
	return &keyMask{own: own, hides: all, lines: longestFirst(lines), weak: hiding(weak), words: words, signs: hiding(signs), keys: hiding(strong)}
}

// hider replaces secrets with secretMask, by their first letter. Secrets that run into each
// other become one: with a password of their own that ends in the first letter of another, a
// member would read the rest of it.
type hider [256][]string

func hiding(secrets []string) *hider {
	var h hider
	for _, s := range secrets {
		if s != "" && !slices.Contains(h[s[0]], s) {
			h[s[0]] = append(h[s[0]], s)
		}
	}
	for _, same := range h {
		slices.SortFunc(same, func(a, b string) int { return len(b) - len(a) })
	}
	return &h
}

func (h *hider) Replace(text string) string {
	var b strings.Builder
	end := 0 // of the last secret
	for i := range len(text) {
		for _, s := range h[text[i]] { // the longest first
			if !strings.HasPrefix(text[i:], s) {
				continue
			}
			if i >= end {
				b.WriteString(text[end:i] + secretMask)
			}
			end = max(end, i+len(s))
			break
		}
	}
	if end == 0 {
		return text
	}
	return b.String() + text[end:]
}

// longestFirst replaces the longest text first: one line can begin with another.
func longestFirst(becomes map[string]string) *strings.Replacer {
	texts := make([]string, 0, len(becomes))
	for text := range becomes {
		texts = append(texts, text)
	}
	slices.SortFunc(texts, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	var pairs []string
	for _, text := range texts {
		pairs = append(pairs, text, becomes[text])
	}
	return strings.NewReplacer(pairs...)
}

func (m *keyMask) Replace(text string) string {
	if m == nil {
		return text
	}
	return m.keepOwn(text, m.mask(text))
}

// value is Replace for a field of a JSON document: its name can say that it is a key.
func (m *keyMask) value(name, text string) string {
	if m == nil {
		return text
	}
	masked, ok := strings.CutPrefix(m.mask(name+": "+text), name+": ")
	if !ok {
		masked = m.mask(text)
	}
	return m.keepOwn(text, masked)
}

func (m *keyMask) mask(text string) string {
	text = m.lines.Replace(text)
	if m.weak.Replace(text) == text { // as nearly always, and nearKey is slow
		return m.keys.Replace(text)
	}
	var b strings.Builder
	done := 0
	for at := nearKey.FindAllStringIndex(text, -1); len(at) > 0; {
		from, to := at[0][0], at[0][1]+nearBy+maxWeak
		for at = at[1:]; len(at) > 0 && at[0][0] < to; at = at[1:] {
			to = at[0][1] + nearBy + maxWeak
		}
		to = min(to, len(text))
		b.WriteString(text[done:from])
		b.WriteString(aWord.ReplaceAllStringFunc(m.signs.Replace(text[from:to]), func(word string) string {
			if m.words[word] {
				return secretMask
			}
			return word
		}))
		done = to
	}
	return m.keys.Replace(b.String() + text[done:])
}

// keepOwn returns masked with ARTEX's own lines as they are in text.
func (m *keyMask) keepOwn(text, masked string) string {
	if masked == text {
		return text
	}
	was, is := strings.Split(text, "\n"), strings.Split(masked, "\n")
	for i, line := range was {
		if len(was) == len(is) && m.own.HasLine(line) {
			is[i] = line
		}
	}
	return strings.Join(is, "\n")
}
