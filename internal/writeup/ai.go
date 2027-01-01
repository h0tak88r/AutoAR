package writeup

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed skills
var skillFiles embed.FS

// Skill is the text of one of the built-in skills without its front matter: "triage".
func Skill(name string) string {
	path := "skills/" + name + "/SKILL.md"
	if strings.HasSuffix(name, ".md") {
		path = "skills/" + name
	}
	raw, err := skillFiles.ReadFile(path)
	if err != nil {
		return ""
	}
	text := string(raw)
	if rest, ok := strings.CutPrefix(text, "---\n"); ok {
		if _, body, ok := strings.Cut(rest, "\n---\n"); ok {
			text = body
		}
	}
	return strings.TrimSpace(text)
}

var gotchaWords = []struct{ heading, words string }{
	{"XSS", `xss|cross.site.scripting`}, {"SQLi", `sqli|sql.injection`}, {"SSRF", `ssrf`}, {"IDOR / BOLA", `idor|bola|object.level|access.control|authori[sz]ation|cross.tenant|bfla`},
	{"CSRF", `csrf`}, {"RCE", `rce|code.execution|command.injection`}, {"SSTI", `ssti|template.injection`}, {"XXE", `xxe`}, {"Open Redirect", `open.redirect`},
	{"Auth Bypass", `auth.bypass|authentication|jwt|missing.auth`}, {"Information Disclosure / Secret Leak", `disclosure|leak|exposure|secret`}, {"Race Condition", `race`},
	{"CORS Misconfiguration", `cors`}, {"Path Traversal / LFI", `traversal|lfi|file.inclusion`},
}

// Gotchas is the part of the gotchas skill for the class of a finding.
func Gotchas(class, title string) string {
	all := Skill("gotchas")
	for _, text := range []string{class, title} {
		for _, g := range gotchaWords {
			if !regexp.MustCompile(`(?i)` + g.words).MatchString(text) {
				continue
			}
			if _, rest, ok := strings.Cut(all, "\n## "+g.heading+"\n"); ok {
				rest, _, _ = strings.Cut(rest, "\n## ")
				return "## " + g.heading + "\n" + strings.TrimSpace(rest)
			}
		}
	}
	if _, rest, ok := strings.Cut(all, "\n## Class not listed?\n"); ok {
		return strings.TrimSpace(rest)
	}
	return ""
}

// Ask is one call of an AI.
type Ask func(ctx context.Context, system, user string) (string, error)

// Input is what is known about a finding. Every text has {{secret-1}} for a password.
type Input struct {
	ByHand   bool // the text is a person's or an agent's, not written by Make
	ID       int64
	Program  string // platform and handle, for the reader
	Title    string
	Class    string
	Severity string // as it was recorded
	CVSS     float64
	Notes    string // what the hunt, the scan or a person wrote
	Policy   string // the program's own text
	Scope    string // what AutoAR knows: in scope, out, unknown
	Material Material
	Dedup    Dedup
	Search   func(Draft) Dedup // looks for the same bug again when the title and the class are better known

	Hit       *Hit // what a scan found: its report is the short one of hit.go
	Unchecked bool // of a hit: write it, the check comes when somebody asks
}

// Issue is something the triage found.
type Issue struct {
	Issue string `json:"issue"`
	Fix   string `json:"fix,omitempty"`
	By    string `json:"by,omitempty"` // report or operator, as in Point
}

// The verdicts of the triage skill.
const (
	Ready    = "READY TO SUBMIT"
	NeedsFix = "NEEDS FIXES"
	DoNot    = "DO NOT SUBMIT"
)

// Result is a report with its triage.
type Result struct {
	Draft    Draft    `json:"draft"`
	Material Material `json:"-"`
	Report   string   `json:"-"`
	Verdict  string   `json:"verdict"`
	Critical []Issue  `json:"critical,omitempty"`
	Major    []Issue  `json:"major,omitempty"`
	Minor    []Issue  `json:"minor,omitempty"`
	Good     []string `json:"good,omitempty"`
	Points   []Point  `json:"points"`
	Dedup    Dedup    `json:"dedup"`
	Rounds   int      `json:"rounds,omitempty"`
	Changed  []string `json:"changed,omitempty"`   // what the report made different on the finding itself
	NoAI     string   `json:"no_ai,omitempty"`     // why no AI wrote or checked it
	NotShown string   `json:"not_shown,omitempty"` // of a scan's hit: why its answer is not the bug
	Looked   bool     `json:"-"`                   // of a scan's hit: an AI looked whether it is the bug
	Shown    bool     `json:"-"`                   // and says that the server's answer shows it
}

// Rounds is how often a report is corrected and checked again.
const Rounds = 3

// Make writes the report and checks it until it is ready, must not be sent, or needs
// something that only a person can do. Without an AI the result is the draft as it is.
func Make(ctx context.Context, ask Ask, in Input, base Draft) Result {
	in.Material.Exchanges = Order(in.Material.Exchanges)
	res := Result{Draft: base, Material: in.Material, Dedup: in.Dedup}
	if in.Hit != nil {
		return makeHit(ctx, ask, in, res)
	}
	if ask == nil {
		res.NoAI = "no AI is set up"
		return finish(in, res)
	}
	written, err := write(ctx, ask, in, res, nil)
	if err != nil {
		res.NoAI = err.Error()
		return finish(in, res)
	}
	return improve(ctx, ask, in, written)
}

// Triage checks a report that a person wrote, without changing it.
func Triage(ctx context.Context, ask Ask, in Input, d Draft, report string) Result {
	in.Material.Exchanges = Order(in.Material.Exchanges)
	kept, shown := in.Material, ReadExchanges(report)
	res := Result{Draft: d, Material: in.Material, Dedup: in.Dedup, Report: report}
	res.Material.Exchanges = shown // the gate goes by what the text has
	var err error
	if ask == nil {
		res.NoAI = "no AI is set up"
	} else if res, err = triage(ctx, ask, in, res); err != nil {
		res.NoAI = err.Error()
	}
	res = judge(in, res, err, shown...)
	res.Material = kept
	return res
}

func improve(ctx context.Context, ask Ask, in Input, res Result) Result {
	for res.Rounds = 1; ; res.Rounds++ {
		res.Report = Compose(res.Draft, res.Material)
		if in.Search != nil {
			in.Dedup = in.Search(res.Draft)
			res.Dedup = in.Dedup
		}
		checked, err := triage(ctx, ask, in, res)
		if err != nil {
			res.NoAI = err.Error()
			return judge(in, res, err)
		}
		res = judge(in, checked, nil)
		if res.Verdict != NeedsFix || res.Rounds >= Rounds || len(res.forReport()) == 0 {
			return res
		}
		better, err := write(ctx, ask, in, res, res.forReport())
		if err != nil {
			return res // the last one stays, with what was found about it
		}
		better.Rounds = res.Rounds
		res = better
	}
}

// forReport is what the triage found, when a new text can settle something that matters.
func (r Result) forReport() []Issue {
	for _, i := range slices.Concat(r.Critical, r.Major) {
		if i.By != "operator" {
			return slices.Concat(r.Critical, r.Major, r.Minor)
		}
	}
	return nil
}

func finish(in Input, res Result) Result {
	res.Report = Compose(res.Draft, res.Material)
	return judge(in, res, nil)
}

var (
	secretWord     = `(?:credential|password|token|cookie|secret|session|api key|jwt|authori[sz]ation header)s?`
	wantsRedaction = regexp.MustCompile(`(?i)\b(?:redact|mask|scrub|saniti[sz]e|anonymi[sz]e)\b.{0,80}\b` + secretWord + `\b` +
		`|\b` + secretWord + `\b.{0,60}\b(?:be|get) (?:redacted|masked|scrubbed|removed|hidden)\b` +
		`|\b(?:remove|strip|hide) (?:the |all |any |these |those )?(?:live |real |raw |valid |plain ?text )?` + secretWord + `\b(?: from (?:the )?(?:report|text|evidence|requests?|poc|captured)| before |[.;]|$)` +
		`|\{\{secret.{0,80}\bplaceholder|\bplaceholder.{0,80}\{\{secret`)
	wantsCleanup = regexp.MustCompile(`(?i)\bclean(?:ed|ing)?[ -]?up\b|\b(?:test )?objects? (?:were |are |is )?(?:still )?(?:left|remain)|\bdelete the (?:test|created)`)
)

// judge puts the gate and the triage together. The gate is not a matter of opinion: with a
// point missing, nothing is ready.
func judge(in Input, res Result, failed error, own ...Exchange) Result {
	wanted := func(list []Issue) []Issue { // the operator's rules, also when an AI forgets them
		return slices.DeleteFunc(slices.Clone(list), func(i Issue) bool {
			return strings.TrimSpace(i.Issue) == "" || wantsRedaction.MatchString(firstOf(i.Fix, i.Issue)) || wantsCleanup.MatchString(i.Issue)
		})
	}
	res.Critical, res.Major, res.Minor = wanted(res.Critical), wanted(res.Major), wanted(res.Minor)
	if in.Hit != nil {
		res.Points = checkHit(res)
	} else {
		res.Points = Check(res.Report, res.Draft, res.Material, res.Dedup, in.Policy, in.Material.Exchanges)
	}
	for _, p := range res.Points {
		if !p.OK {
			res.Major = append(res.Major, Issue{Issue: p.Fix, By: p.By})
		}
	}
	in.Material.Exchanges = append(slices.Clone(in.Material.Exchanges), own...) // the text's own requests are a source as well
	if made := invented(res, in); len(made) > 0 {
		all := strings.Join(made, ", ")
		if in.ByHand { // links to documentation, hosts of the attacker, names of files: the writer knows them
			res.Minor = append(res.Minor, Issue{Issue: "Not in the captured requests: " + all, Fix: "Look at it once: nothing AutoAR has shows it.", By: "operator"})
		} else {
			res.Critical = append(res.Critical, Issue{Issue: "Not in the captured requests or notes: " + all, Fix: "Correct it or take it out.", By: "report"})
		}
	}
	switch {
	case res.Dedup.Same != nil || res.NotShown != "":
		res.Verdict = DoNot
	case res.Verdict == DoNot && len(res.Critical) > 0:
	case len(res.Critical)+len(res.Major) > 0 || failed != nil:
		res.Verdict = NeedsFix
	default:
		res.Verdict = Ready
	}
	return res
}

const writeTask = `You write the sentences of a bug bounty report. AutoAR builds the report around them: the severity line,
the test accounts, and every captured request and response in full. Do not repeat those.

Work only from what is given to you. The captured requests are the truth; the notes say what the tester thought.
What the requests do not show, you do not claim. Write plainly, in short sentences, like a tester who did this
by hand. No "could", "may" or "might" for the impact. No introduction, no conclusion, no definition of the bug class.

To name a captured request write {{request-3}}: AutoAR puts its name there ("Proof 1"). {{secret-1}} is an exact
password or token: copy it as it is where a step needs it. Where the notes have [REDACTED], <TOKEN> or a variable
instead, the captured requests show the value: use its {{secret-1}}.

Answer with one json object and nothing else:
{
 "title": "[Vuln class] in [exact endpoint or feature] allows [attacker role] to [specific impact] [scope]",
 "class": "short class name",
 "cwe": "CWE-862",
 "severity": "low|medium|high|critical, as the program's own guide rates this impact",
 "severity_reason": "why, in one or two sentences; when the program's guide and the score differ, say which one you follow",
 "policy_quote": "the exact words of the policy that the severity follows, or empty",
 "cvss40": "CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_",
 "cvss31": "CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_",
 "affected": ["https://host/exact/path"],
 "description": "what is broken and the exact missing check, 1 to 3 sentences",
 "impact": "what an attacker reads, changes or triggers, and across which boundary",
 "not_shown": "what was not demonstrated, in one or two sentences",
 "setup": "how the test state was made, one line with the exact object ids, or empty",
 "left_in_place": [{"what": "kind of object and where", "id": "exact id", "cleanup": "how to remove it"}],
 "requests": [{"n": 1, "kind": "setup|login|before|exploit|readback|control|cleanup|other", "shows": "what it proves, one sentence", "skip": false}],
 "sessions": [{"secret": "{{secret-2}}", "account": 12}],
 "steps": ["one step each, from signing in to the effect; put a needed request into an http code block or name it with {{request-3}}"],
 "recommendation": "the specific check to add, and where",
 "why_changed": "why your title, severity or score is not the recorded one, in one or two sentences, or empty"
}
The recorded title, severity and score are the tester's: keep each of them as it is when it says what the requests
show. Change one only when it claims more or less than that, or when the title names no exact place or impact, and
say why in "why_changed". That sentence is for the tester only: no other field speaks of the recorded values.
"requests" has every request from the list. "exploit" is the bug itself, "readback" the owner or the attacker seeing the
effect, "control" a refusal that shows the boundary there should be. Set "skip" for repeats that prove nothing new,
they are left out of the report, so name none of them in your sentences: a report needs the setup, one or two proofs, the read-back and the controls. "sessions" says whose session a secret is,
where the list does not know it and the requests show it. The numbers of the accounts are only for "sessions":
in your sentences an account is the attacker, the victim, or its login.`

const triageTask = `You check a bug bounty report before the operator submits it. Follow the triage skill below, with the operator's
rules on top of it. The report was made from the captured requests that stand in it; long bodies are shortened for you
here, not in the report. The program's policy and scope are given: judge by them, and say so when one is missing.

Look at the other reports listed at the end. When one of them has the same root cause (the same missing check in the same
service or component, also behind another path or method), name its number in "same_as". A similar title alone is not enough.

Answer with one json object and nothing else:
{
 "verdict": "READY TO SUBMIT|NEEDS FIXES|DO NOT SUBMIT",
 "critical": [{"issue": "", "fix": "", "by": "report|operator"}],
 "major": [{"issue": "", "fix": "", "by": "report|operator"}],
 "minor": [{"issue": "", "fix": "", "by": "report|operator"}],
 "good": [""],
 "same_as": 0,
 "same_why": ""
}
"by" is "report" when better text settles it with what was already captured, and "operator" when somebody must send
another request, add an account or decide. An empty list is a good answer: do not look for something to say.`

func recordedScore(v float64) string {
	if v <= 0 {
		return "none"
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func write(ctx context.Context, ask Ask, in Input, res Result, issues []Issue) (Result, error) {
	var b strings.Builder
	facts(&b, in, res.Material)
	fmt.Fprintf(&b, "\n# Notes of the tester\n\nRecorded title: %s\nClass: %s\nRecorded severity: %s\nRecorded CVSS score: %s\n\n%s\n", in.Title, in.Class, in.Severity, recordedScore(in.CVSS), clipMiddle(NameRequests(in.Notes, res.Material.Exchanges), 24_000))
	if len(issues) > 0 {
		now, _ := json.Marshal(res.Draft)
		list, _ := json.MarshalIndent(issues, "", " ")
		fmt.Fprintf(&b, "\n# Your last version\n\n%s\n\n# What the triage found\n\n%s\n\nThe numbers of the captured requests above are the current ones, and your last version uses them already. Correct every point with \"by\": \"report\". One with \"by\": \"operator\" needs a request or a decision that you do not have: claim nothing that it doubts, and name it in \"not_shown\" when it matters. Answer with the whole json object again.\n", now, list)
	}
	system := strings.Join([]string{writeTask, Skill("operator.md"), "# Skill: report-writing\n\n" + Skill("report-writing")}, "\n\n")
	type answer struct {
		Draft
		Requests []struct {
			N     int    `json:"n"`
			Kind  string `json:"kind"`
			Shows string `json:"shows"`
			Skip  bool   `json:"skip"`
		} `json:"requests"`
		Sessions []struct {
			Secret  string `json:"secret"`
			Account int64  `json:"account"`
		} `json:"sessions"`
	}
	out, err := askJSON(ctx, ask, system, b.String(), func(a *answer) error {
		if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Description) == "" || len(a.Steps) == 0 {
			return errors.New("parts of the report are missing")
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	d := out.Draft
	d.StepsText, d.Severity = "", strings.ToLower(strings.TrimSpace(d.Severity))
	if d.PolicyQuote != "" && !Quoted(in.Policy, d.PolicyQuote) {
		d.PolicyQuote = ""
	}
	corpus := corpusOf(in)
	d.Left = slices.DeleteFunc(d.Left, func(l Left) bool { return l.ID == "" || !strings.Contains(corpus, l.ID) })

	list := slices.Clone(res.Material.Exchanges)
	for i := range list {
		list[i].Ref += " n:" + strconv.Itoa(i+1)
	}
	for _, r := range out.Requests {
		if r.N < 1 || r.N > len(list) {
			continue
		}
		e := &list[r.N-1]
		if slices.Contains(kinds, r.Kind) {
			e.Kind = r.Kind
		}
		if s := oneLine(r.Shows); s != "" {
			e.Shows = s
		}
		e.Skip = r.Skip
	}
	if !slices.ContainsFunc(list, func(e Exchange) bool { return e.Kind == KindExploit && !e.Skip }) {
		for i, e := range res.Material.Exchanges { // it may not leave out the proof
			if e.Kind == KindExploit && !e.Skip {
				list[i].Kind, list[i].Skip = e.Kind, false
			}
		}
	}
	list = Order(list)
	to := map[string]string{}
	for i := range list {
		ref, n, _ := strings.Cut(list[i].Ref, " n:")
		list[i].Ref = ref
		to["{{request-"+n+"}}"] = "{{request-" + strconv.Itoa(i+1) + "}}"
	}
	d.each(func(s string) string {
		return requestRef.ReplaceAllStringFunc(s, func(ref string) string { return to[ref] })
	})
	for i := range list {
		list[i].Shows = requestRef.ReplaceAllStringFunc(list[i].Shows, func(ref string) string { return to[ref] })
	}
	res.Material.Exchanges = list
	owners := map[string]int64{}
	for ref, id := range res.Material.Owners {
		owners[ref] = id
	}
	for _, s := range out.Sessions {
		ref := secretRef.FindString(s.Secret)
		if ref != "" && owners[ref] == 0 && slices.ContainsFunc(res.Material.Accounts, func(a Account) bool { return a.ID == s.Account }) {
			owners[ref] = s.Account
		}
	}
	res.Material.Owners = owners
	res.Draft = d
	return res, nil
}

// each changes every sentence of a draft.
func (d *Draft) each(fn func(string) string) {
	for _, s := range []*string{&d.Title, &d.SeverityReason, &d.Description, &d.Impact, &d.NotShown, &d.Setup, &d.Recommendation, &d.StepsText} {
		*s = fn(*s)
	}
	d.Steps = slices.Clone(d.Steps)
	for i := range d.Steps {
		d.Steps[i] = fn(d.Steps[i])
	}
	d.Left = slices.Clone(d.Left)
	for i := range d.Left {
		d.Left[i].What, d.Left[i].Cleanup = fn(d.Left[i].What), fn(d.Left[i].Cleanup)
	}
}

func triage(ctx context.Context, ask Ask, in Input, res Result) (Result, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# The program\n\n%s\nThe asset is %s.\n\n%s\n", firstOf(in.Program, "Unknown program"), firstOf(in.Scope, "not checked against a scope"), policyFor(in.Policy))
	fmt.Fprintf(&b, "\n# The report\n\n%s\n", shorter(res.Report))
	if b.WriteString("\n# Other reports\n\n"); len(in.Dedup.Near) == 0 {
		b.WriteString("None that is like this one.\n")
	} else {
		for i, o := range in.Dedup.Near {
			fmt.Fprintf(&b, "%d. %s: %s", i+1, o.From, o.Name())
			if o.State != "" {
				b.WriteString(", state " + o.State)
			}
			if t := oneLine(o.Text); t != "" {
				b.WriteString(". " + clip(t, 900))
			}
			b.WriteString("\n")
		}
	}
	class := firstOf(res.Draft.Class, in.Class)
	rules := Skill("operator.md")
	if in.Hit != nil {
		rules += hitRules
	}
	system := strings.Join([]string{triageTask, "# Skill: triage\n\n" + Skill("triage"), "# Its reference: references/ai-slop.md\n\n" + Skill("triage/references/ai-slop.md"),
		"# Skill: gotchas, the part for this class\n\n" + Gotchas(class, res.Draft.Title), "# Skill: triage-validation\n\n" + Skill("triage-validation"),
		rules}, "\n\n")
	type answer struct {
		Verdict  string   `json:"verdict"`
		Critical []Issue  `json:"critical"`
		Major    []Issue  `json:"major"`
		Minor    []Issue  `json:"minor"`
		Good     []string `json:"good"`
		SameAs   int      `json:"same_as"`
		SameWhy  string   `json:"same_why"`
	}
	out, err := askJSON(ctx, ask, system, b.String(), func(a *answer) error {
		switch a.Verdict = strings.ToUpper(strings.TrimSpace(a.Verdict)); {
		case a.Verdict == Ready:
		case a.Verdict != NeedsFix && a.Verdict != DoNot:
			return errors.New("it has no verdict")
		case len(a.Critical)+len(a.Major) == 0 && a.SameAs == 0:
			if a.Major, a.Minor = a.Minor, nil; len(a.Major) == 0 {
				return errors.New("it does not say what is wrong")
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.Verdict, res.Critical, res.Major, res.Minor, res.Good = out.Verdict, out.Critical, out.Major, out.Minor, out.Good
	res.Dedup = in.Dedup
	if n := out.SameAs; n >= 1 && n <= len(in.Dedup.Near) {
		near := slices.Clone(in.Dedup.Near)
		near[n-1].Why = oneLine(out.SameWhy)
		res.Dedup.Near = near
		// Of two findings nobody sent yet, the first one is the report for both.
		if same := near[n-1]; same.Filed || same.Finding > 0 && same.Finding < in.ID {
			res.Dedup.Same = &same
		}
	}
	return res, nil
}

// askJSON asks a second time when the answer is no json or good finds it incomplete.
func askJSON[T any](ctx context.Context, ask Ask, system, user string, good func(*T) error) (T, error) {
	var last error
	for range 2 {
		var out T
		reply, err := ask(ctx, system, user)
		if err != nil {
			return out, err
		}
		if from, to := strings.Index(reply, "{"), strings.LastIndex(reply, "}"); from < 0 || to < from {
			last = errors.New("no json in it")
		} else if last = json.Unmarshal([]byte(reply[from:to+1]), &out); last == nil {
			if last = good(&out); last == nil {
				return out, nil
			}
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
	}
	var none T
	return none, fmt.Errorf("the answer of the AI could not be used: %w", last)
}

// facts are the captured requests, the accounts and the policy for the AI that writes.
func facts(b *strings.Builder, in Input, m Material) {
	fmt.Fprintf(b, "# The program\n\n%s\nThe asset is %s.\n\n%s\n", firstOf(in.Program, "Unknown program"), firstOf(in.Scope, "not checked against a scope"), policyFor(in.Policy))
	b.WriteString("\n# Test accounts\n\n")
	for _, a := range m.Accounts {
		fmt.Fprintf(b, "- account %d: role %s, login %s, password %s, sign in at %s. %s\n", a.ID, a.Role, a.Login, firstOf(a.Password, "not saved"), firstOf(a.LoginURL, "not saved"), oneLine(a.Note))
		for ref, id := range m.Owners {
			if id == a.ID {
				fmt.Fprintf(b, "  its session: %s\n", ref)
			}
		}
	}
	if len(m.Accounts) == 0 {
		b.WriteString("None is saved for this host.\n")
	}
	b.WriteString("\n# Captured requests\n")
	room := max(1200, min(6000, 90_000/max(1, len(m.Exchanges))/2))
	for i, e := range m.Exchanges {
		fmt.Fprintf(b, "\n## {{request-%d}}: %s %s → %s\nKind so far: %s. The tester noted: %s\n%s%s", i+1, e.Method, e.URL, statusOf(e), e.Kind, firstOf(oneLine(e.Shows), "nothing"),
			httpBlock(e.ReqHead, e.ReqBody, e.ReqSize, e.ReqCut, room), httpBlock(e.RespHead, e.RespBody, e.RespSize, e.RespCut, room))
	}
}

// policyFor is the policy for an AI: all of it, or what matters most of a very long one.
func policyFor(policy string) string {
	policy = strings.TrimSpace(policy)
	if policy == "" {
		return "AutoAR has no policy text of this program."
	}
	const most = 30_000
	if len(policy) <= most {
		return policy
	}
	paras := strings.Split(policy, "\n\n")
	keep, room := make([]bool, len(paras)), most
	take := func(want func(i int) bool) {
		for i, para := range paras {
			if !keep[i] && len(para)+2 <= room && want(i) {
				keep[i] = true
				room -= len(para) + 2
			}
		}
	}
	// The guide for the severity with its examples: the words under such a heading do not say what they are.
	guide, level := make([]bool, len(paras)), 0
	for i, para := range paras {
		if h := policyHeading.FindStringSubmatch(para); h != nil {
			if n := len(h[1]); level == 0 || n <= level {
				if level = 0; policyGuide.MatchString(h[2]) {
					level = n
				}
			}
		}
		guide[i] = level > 0
	}
	take(func(i int) bool { return guide[i] })
	take(func(i int) bool { return policyMatters.MatchString(paras[i]) })
	take(func(int) bool { return true })
	var b strings.Builder
	for i, para := range paras {
		if keep[i] {
			b.WriteString(para + "\n\n")
		} else if i == 0 || keep[i-1] {
			b.WriteString("(…)\n\n")
		}
	}
	if room == most { // one paragraph, longer than all of the room
		return cutText(policy, most) + "\n\n(shortened)"
	}
	return b.String() + "(Parts of the policy that do not matter for this were left out.)"
}

var (
	policyHeading = regexp.MustCompile(`^\s*(#{1,6})\s+([^\n]+)`)
	policyGuide   = regexp.MustCompile(`(?i)severit|cvss|impact|rating|priorit|reward|bount`)
)

var policyMatters = regexp.MustCompile(`(?i)\b(?:severity|cvss|critical|high|medium|low|out of scope|exclu|not eligible|ineligible|duplicate|root cause|test account|credentials|automated)`)

// shorter cuts the long bodies of a report for an AI.
func shorter(report string) string {
	const most = 2500
	var b strings.Builder
	for i, part := range regexp.MustCompile("(?m)^`{3,}.*$").Split(report, -1) {
		if i%2 == 1 {
			if len(part) > most {
				part = cutText(part, most) + fmt.Sprintf("\n(shortened here; %d bytes in the report)", len(part))
			}
			part = "```" + part + "```"
		}
		b.WriteString(part)
	}
	return clipMiddle(b.String(), 120_000)
}

func clipMiddle(s string, n int) string {
	if len(s) <= n {
		return s
	}
	head := cutText(s, n*2/3)
	tail := s[len(s)-n/3:]
	for len(tail) > 0 && tail[0]&0xc0 == 0x80 {
		tail = tail[1:]
	}
	return head + "\n(…)\n" + tail
}

var (
	namedURL  = regexp.MustCompile("https?://(?:\\{[^\\s{}]*\\}|[^\\s\"'<>`)\\]{}|*])+")
	namedPath = regexp.MustCompile("(?:^|[\\s`(\"'])(/[A-Za-z0-9_.~{}<>:$-]+(?:/[A-Za-z0-9_.~{}<>:$*-]+)+)")
	namedID   = regexp.MustCompile(`\b(?:CVE-\d{4}-\d{4,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{20,}|[A-Za-z0-9_-]{20,})\b`)
	pathHole  = regexp.MustCompile(`\{\{[^}]*\}\}|\{[^}]*\}|<[^>]*>|\$[A-Za-z_]+|:[A-Za-z_]+|\*+`)
)

func corpusOf(in Input) string {
	var b strings.Builder
	for _, s := range []string{in.Title, in.Notes, in.Policy, in.Program} {
		b.WriteString(s + "\n")
	}
	for _, a := range in.Material.Accounts {
		b.WriteString(strings.Join([]string{a.Login, a.LoginURL, a.Note}, "\n") + "\n")
	}
	list := in.Material.Exchanges
	if in.Hit != nil && in.Hit.Control != nil {
		list = append(slices.Clone(list), *in.Hit.Control)
	}
	for _, e := range list {
		b.WriteString(strings.Join([]string{e.URL, e.ReqHead, e.ReqBody, e.RespHead, e.RespBody}, "\n") + "\n")
		if u, err := url.PathUnescape(e.URL); err == nil {
			b.WriteString(u + "\n")
		}
	}
	return b.String()
}

// invented finds addresses, paths and ids in the sentences of a report that stand in
// nothing it was made from.
func invented(res Result, in Input) []string {
	corpus := corpusOf(in)
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) && len(out) < 6 {
			out = append(out, s)
		}
	}
	known := func(s string) bool {
		for _, part := range pathHole.Split(s, -1) {
			if part = strings.Trim(part, "/.,;:"); len(part) > 3 && !strings.Contains(corpus, part) {
				return false
			}
		}
		return true
	}
	d := res.Draft
	d.Affected = slices.Clone(d.Affected)
	texts := append([]string{}, d.Affected...)
	d.each(func(s string) string { texts = append(texts, s); return s })
	for _, text := range texts {
		text = secretRef.ReplaceAllString(requestRef.ReplaceAllString(text, " "), " ")
		for _, u := range namedURL.FindAllString(text, -1) {
			base, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(strings.TrimRight(u, ".,;:"), "https://"), "http://"), "?")
			if host, path, _ := strings.Cut(base, "/"); !strings.Contains(corpus, host) || !known(path) {
				add(u)
			}
		}
		for _, p := range namedPath.FindAllStringSubmatch(namedURL.ReplaceAllString(text, " "), -1) {
			if !known(p[1]) {
				add(p[1])
			}
		}
		for _, id := range namedID.FindAllString(namedURL.ReplaceAllString(text, " "), -1) {
			if strings.ContainsAny(id, "0123456789") && !strings.Contains(corpus, id) && !strings.HasPrefix(id, "CWE-") {
				add(id)
			}
		}
	}
	return out
}
