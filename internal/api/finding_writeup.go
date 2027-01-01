package api

// The reports of findings (internal/writeup): reading what belongs to one, writing it in
// the background, and checking whether it is ready to submit. AutoAR never submits.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

const (
	writeupTurn       = 25 * time.Minute // writing, checking and correcting one report
	writeupCall       = 6 * time.Minute  // one answer of an AI
	writeupRequests   = 40               // captured requests read for one report
	writeupBodyMax    = 24 << 10         // bytes of a body; a report shows less
	writeupEnginePage = 8192             // the engine's own limit
	writeupNotesLine  = "Duplicate check "
)

// writeupBrain asks an AI. Tests replace it.
var writeupBrain = func(ctx context.Context, system, user string) (string, error) {
	opt := brain.Options{MaxTokens: 12000, Timeout: writeupCall, JSON: true, Feature: "report", Usable: brain.HasObject}
	if ctx.Value(noFallback{}) != nil {
		r, err := brain.Active().ChatReply(ctx, system, []brain.Message{{Role: "user", Content: user}}, opt)
		return r.Text, err
	}
	return brain.Complete(ctx, system, user, opt)
}

// noFallback marks the calls that only the active AI answers: the hits an unlimited plan
// looks at are too many for a fallback that is paid by the call.
type noFallback struct{}

// ── What belongs to a report ────────────────────────────────────────────

// writeupTraffic is a further captured request that somebody added to a report.
type writeupTraffic struct {
	ID    string `json:"id"` // the hunts' traffic id
	Kind  string `json:"kind,omitempty"`
	Shows string `json:"shows,omitempty"`
}

type engineBody struct {
	Content   string `json:"content"`
	Total     int64  `json:"total"`
	Next      int64  `json:"next_offset"`
	Truncated bool   `json:"truncated"`
	Binary    bool   `json:"binary"`
}

// engineExchanges reads every captured request of a hunt's finding, exactly as recorded.
func engineExchanges(ctx context.Context, cl *huntengine.Client, engineID int64) ([]writeup.Exchange, error) {
	get := func(path string, out any) error {
		return cl.JSONAs(ctx, "autoar", huntengine.RoleAdmin, http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(engineID, 10)+"/traffic"+path, nil, out)
	}
	type snapshot struct {
		Traffic  string     `json:"source_traffic_id"`
		At       engineTime `json:"captured_at"`
		URL      string     `json:"url"`
		Method   string     `json:"method"`
		Status   int        `json:"status"`
		ReqHead  string     `json:"req_head"`
		RespHead string     `json:"resp_head"`
	}
	var list struct {
		Bindings []struct {
			ID       string `json:"id"`
			Role     string `json:"role"`
			Note     string `json:"note"`
			Position int    `json:"position"`
		} `json:"bindings"`
	}
	if err := get("", &list); err != nil {
		return nil, err
	}
	slices.SortStableFunc(list.Bindings, func(a, b struct {
		ID       string `json:"id"`
		Role     string `json:"role"`
		Note     string `json:"note"`
		Position int    `json:"position"`
	}) int {
		return a.Position - b.Position
	})
	body := func(binding, side string, first engineBody) (text string, cut bool) {
		if first.Binary {
			return fmt.Sprintf("(binary, %d bytes)", first.Total), false
		}
		text = first.Content
		for more := first; more.Truncated && more.Next > 0 && len(text) < writeupBodyMax; {
			at := more.Next
			more = engineBody{}
			if err := get(fmt.Sprintf("/%s/body?side=%s&offset=%d&length=%d", url.PathEscape(binding), side, at, writeupEnginePage), &more); err != nil || more.Binary {
				break
			}
			text += more.Content
		}
		return text, int64(len(text)) < first.Total
	}
	var out []writeup.Exchange
	for _, b := range list.Bindings[:min(len(list.Bindings), writeupRequests)] {
		var one struct {
			Binding struct {
				Snapshot snapshot `json:"snapshot"`
			} `json:"binding"`
			Request  engineBody `json:"request"`
			Response engineBody `json:"response"`
		}
		if err := get("/"+url.PathEscape(b.ID), &one); err != nil {
			if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusUnprocessableEntity) {
				continue // not kept any more; the others still count
			}
			return nil, err
		}
		s := one.Binding.Snapshot
		e := writeup.Exchange{Kind: writeup.KindOf(b.Role, s.Method, b.Note, s.Status), Shows: strings.TrimSpace(b.Note), Method: s.Method, URL: s.URL, Status: s.Status,
			At: int64(s.At), ReqHead: headText(s.ReqHead), RespHead: headText(s.RespHead), ReqSize: one.Request.Total, RespSize: one.Response.Total, Ref: strings.TrimSpace("evidence:" + b.ID + " traffic:" + s.Traffic)}
		e.ReqBody, e.ReqCut = body(b.ID, "request", one.Request)
		e.RespBody, e.RespCut = body(b.ID, "response", one.Response)
		out = append(out, e)
	}
	return out, nil
}

// engineTime is a time in seconds. The engine counts in seconds or milliseconds.
type engineTime int64

func (t *engineTime) UnmarshalJSON(raw []byte) error {
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		if n > 1e11 {
			n /= 1000
		}
		*t = engineTime(n)
	} else if at, err := time.Parse(`"`+time.RFC3339Nano+`"`, string(raw)); err == nil {
		*t = engineTime(at.Unix())
	}
	return nil // a report without a time is still a report
}

func headText(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }

// addedExchanges reads the requests somebody added by their traffic id.
func addedExchanges(ctx context.Context, cl *huntengine.Client, added []writeupTraffic, have []writeup.Exchange) ([]writeup.Exchange, error) {
	var out []writeup.Exchange
	for _, a := range added {
		if slices.ContainsFunc(have, func(e writeup.Exchange) bool { return slices.Contains(strings.Fields(e.Ref), "traffic:"+a.ID) }) {
			continue
		}
		var x struct {
			Req  string     `json:"req"`
			Resp string     `json:"resp"`
			TS   engineTime `json:"ts"`
		}
		if err := cl.JSONAs(ctx, "autoar", huntengine.RoleAdmin, http.MethodGet, "/api/traffic/exchange?id="+url.QueryEscape(a.ID), nil, &x); err != nil {
			if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
				continue
			}
			return nil, err
		}
		if e, ok := rawExchange(x.Req, x.Resp, "https"); ok {
			e.Kind, e.Shows, e.Ref, e.At = a.Kind, a.Shows, "traffic:"+a.ID, int64(x.TS)
			out = append(out, e)
		}
	}
	return out, nil
}

var rawRequestLine = regexp.MustCompile(`^([A-Z]{3,10}) (\S+)(?: (HTTP/[\d.]+))?[ \t]*$`)

// rawExchange reads a request and its response as they went over the wire.
func rawExchange(request, response, scheme string) (e writeup.Exchange, ok bool) {
	split := func(s string) (head, body string) {
		s = strings.ReplaceAll(strings.TrimLeft(s, "\r\n \t"), "\r\n", "\n")
		head, body, _ = strings.Cut(s, "\n\n")
		return strings.TrimSpace(head), body
	}
	e.ReqHead, e.ReqBody = split(request)
	e.RespHead, e.RespBody = split(response)
	first, rest, _ := strings.Cut(e.ReqHead, "\n")
	m := rawRequestLine.FindStringSubmatch(strings.TrimSpace(first))
	if m == nil {
		return e, false
	}
	e.Method, e.URL = m[1], m[2]
	if strings.HasPrefix(e.URL, "/") {
		for _, line := range strings.Split(rest, "\n") {
			if name, value, _ := strings.Cut(line, ":"); strings.EqualFold(strings.TrimSpace(name), "host") {
				e.URL = scheme + "://" + strings.TrimSpace(value) + e.URL
				break
			}
		}
	}
	status, _, _ := strings.Cut(e.RespHead, "\n")
	if f := strings.Fields(status); len(f) > 1 && strings.HasPrefix(f[0], "HTTP") {
		e.Status, _ = strconv.Atoi(f[1])
	}
	e.ReqSize, e.RespSize = int64(len(e.ReqBody)), int64(len(e.RespBody))
	return e, true
}

// storedExchanges are the requests in the finding's own evidence: what a scan saw, or what
// an agent sent along. {"exchanges": [{kind, shows, request, response}]} holds several.
func storedExchanges(f *db.Finding) (list []writeup.Exchange, notes string) {
	type raw struct {
		Kind     string `json:"kind"`
		Shows    string `json:"shows"`
		Request  string `json:"request"`
		Response string `json:"response"`
	}
	var in struct {
		raw
		Exchanges   []raw  `json:"exchanges"`
		Description string `json:"description"`
		Worker      string `json:"worker_notes"`
		Note        string `json:"note"`
	}
	if json.Unmarshal([]byte(f.Evidence), &in) != nil {
		return nil, f.Evidence
	}
	scheme := "https"
	if strings.HasPrefix(strings.ToLower(f.MatchedAt), "http://") {
		scheme = "http"
	}
	for i, r := range append([]raw{in.raw}, in.Exchanges...) {
		e, ok := rawExchange(r.Request, r.Response, scheme)
		if !ok {
			continue
		}
		e.Kind, e.Shows = r.Kind, r.Shows
		if e.Kind == "" {
			e.Kind = writeup.KindExploit
			if i > 0 {
				e.Kind = writeup.KindOf("supporting", e.Method, e.Shows, e.Status)
			}
		}
		list = append(list, e)
	}
	return list, strings.TrimSpace(strings.Join([]string{in.Description, in.Worker, in.Note}, "\n\n"))
}

// withCaptured adds the recorded requests that were attached to a finding (captured_traffic
// action=attach). The evidence has only a copy of them without their secrets: the whole one
// takes its place.
func withCaptured(f *db.Finding, list []writeup.Exchange) ([]writeup.Exchange, error) {
	rows, _, err := db.ListCapturedTraffic(db.CapturedTrafficFilter{FindingID: f.ID, Limit: writeupRequests})
	if err != nil {
		return list, err
	}
	for _, r := range slices.Backward(rows) { // the oldest first
		u, err := url.Parse(r.URL)
		if err != nil || u.Host == "" {
			continue
		}
		_, request, _ := strings.Cut(rawRequestText(r, false), "\r\n")
		if !slices.ContainsFunc(slices.Collect(maps.Keys(r.ReqHeaders)), func(k string) bool { return strings.EqualFold(k, "Host") }) {
			request = "Host: " + u.Host + "\r\n" + request
		}
		e, ok := rawExchange(r.Method+" "+u.RequestURI()+" HTTP/1.1\r\n"+request, rawResponseText(r, false), u.Scheme)
		if !ok {
			continue
		}
		e.URL, e.Status, e.At, e.Ref = r.URL, r.Status, r.CreatedAt, "captured:"+strconv.FormatInt(r.ID, 10)
		e.Shows = strings.TrimSpace(r.Note)
		copied := slices.IndexFunc(list, func(x writeup.Exchange) bool {
			return x.Ref == "" && x.Method == e.Method && x.URL == e.URL && (x.Status == e.Status || x.Status == 0)
		})
		if copied < 0 {
			e.Kind = writeup.KindOf("supporting", e.Method, e.Shows, e.Status)
			if list = append(list, e); len(list) == 1 {
				list[0].Kind = writeup.KindExploit
			}
			continue
		}
		e.Kind, e.Shows = list[copied].Kind, firstNonEmptyStr(list[copied].Shows, e.Shows)
		list[copied] = e
	}
	return list, nil
}

// writeupParts is everything a report is made of.
type writeupParts struct {
	in      writeup.Input
	own     bool   // a person or an agent wrote the text there is now
	facts   string // the notes without that text
	base    writeup.Draft
	secrets *writeupSecrets
	later   bool                 // the hunt proved more, and the report gets that now
	hunt    db.HuntEngineFinding // the hunt's finding it was copied from, if any
}

// personWrote tells whether the text there is now is one that AutoAR must not write over.
// written is the hash of what AutoAR wrote last.
func personWrote(f *db.Finding, written string) (bool, error) {
	if strings.TrimSpace(f.ReportMD) == "" || written == db.WriteupHash(f.ReportMD) {
		return false, nil
	}
	link, hunted, err := db.HuntEngineFindingOf(f.ID)
	if err != nil || !hunted || link.Linked {
		return err == nil, err
	}
	_, untouched := huntWrittenStatus(f, link.Fields)
	return !untouched, nil // the sync put the hunt's own text there
}

// gatherWriteup reads what belongs to the report of a finding.
func gatherWriteup(ctx context.Context, f *db.Finding, w *db.FindingWriteup) (writeupParts, error) {
	var p writeupParts
	link, hunted, err := db.HuntEngineFindingOf(f.ID)
	if err != nil {
		return p, err
	}
	var added []writeupTraffic
	_ = json.Unmarshal([]byte(w.Traffic), &added)
	list, notes := storedExchanges(f)
	hit, curl := scanHitOf(f)
	if hunted {
		hit = nil
	}
	if hit != nil && len(list) == 0 {
		if e, ok := curlExchange(curl); ok {
			list = append(list, e)
		}
	}
	if list, err = withCaptured(f, list); err != nil {
		return p, err
	}
	later, requests, asked, err := reportProofs(f.ID)
	if err != nil {
		return p, err
	}
	p.later = asked
	for _, t := range requests {
		if !slices.ContainsFunc(added, func(a writeupTraffic) bool { return a.ID == t.ID }) {
			added = append(added, t)
		}
	}
	source, own := w.Source, ""
	if p.own, err = personWrote(f, w.Written); err != nil {
		return p, err
	}
	if p.own {
		own = strings.TrimSpace(f.ReportMD)
	}
	if hunted || len(added) > 0 {
		cl, err := huntengine.NewClient()
		if err != nil && !errors.Is(err, huntengine.ErrOff) {
			return p, err
		}
		if err == nil {
			var recorded []writeup.Exchange
			if hunted {
				if recorded, err = engineExchanges(ctx, cl, link.EngineID); err != nil {
					if ae := (*huntengine.APIError)(nil); !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
						return p, fmt.Errorf("the hunt's captured requests: %w", err)
					}
				}
				var one struct {
					Report  string `json:"report"`
					Summary string `json:"summary"`
				}
				if err := cl.JSONAs(ctx, "autoar", huntengine.RoleAdmin, http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(link.EngineID, 10), nil, &one); err == nil {
					source = firstNonEmptyStr(strings.TrimSpace(one.Report), source)
					notes = strings.TrimSpace(one.Summary + "\n\n" + notes)
				}
			}
			more, err := addedExchanges(ctx, cl, added, recorded)
			if err != nil {
				return p, fmt.Errorf("the added requests: %w", err)
			}
			for i, e := range more {
				if e.Kind == "" && slices.ContainsFunc(requests, func(t writeupTraffic) bool { return "traffic:"+t.ID == e.Ref }) {
					more[i].Kind = proofKind(e)
				}
			}
			recorded = append(recorded, more...)
			if hunted && !link.Linked {
				p.hunt = link
				missing, err := recordedProof(ctx, cl, link.TaskID, recorded)
				if err != nil { // the report is written all the same
					log.Printf("[reports] finding %d: looking for more proof in the hunt's traffic: %v", f.ID, err)
				}
				recorded = append(recorded, missing...)
			}
			if len(recorded) > 0 {
				if hunted && !link.Linked {
					list = nil // the finding's own copy of one of them, shortened
				}
				list = append(recorded, list...)
			}
		}
	}

	all, err := writeupAccounts(f)
	if err != nil {
		return p, err
	}
	var seen strings.Builder
	signedIn := false
	for _, e := range list {
		seen.WriteString(strings.Join([]string{e.URL, e.ReqHead, e.ReqBody, e.RespBody, ""}, "\n"))
		if signedIn = signedIn || e.SignedIn(); signedIn {
			claims, _ := writeupClaims(e.ReqHead)
			seen.WriteString(claims)
		}
	}
	accounts := pickAccounts(all, seen.String()+source, signedIn)
	// Any hunt's request can be added, and any finding looks like this one: the accounts of
	// other programs stay hidden too.
	everyone, err := savedTestAccounts()
	if err != nil {
		return p, err
	}
	p.secrets = newWriteupSecrets(w.Secrets, everyone)
	p.secrets.reserve(f.ReportMD)
	hide := p.secrets.hide
	for range 2 { // a token of one request's header can stand in another one's body
		for i := range list {
			for _, text := range []*string{&list[i].Shows, &list[i].URL, &list[i].ReqHead, &list[i].ReqBody, &list[i].RespHead, &list[i].RespBody} {
				*text = hide(*text)
			}
		}
		p.secrets.learn()
	}
	p.in = writeup.Input{ID: f.ID, Title: hide(f.Title), Class: firstNonEmptyStr(f.TemplateID, f.CVE), Severity: f.Severity, CVSS: f.CVSS,
		Notes: hide(strings.TrimSpace(strings.Join([]string{own, later, firstNonEmptyStr(source, writeupOwnNotes(f)), notes}, "\n\n")))}
	p.facts = hide(strings.TrimSpace(strings.Join([]string{later, firstNonEmptyStr(source, writeupOwnNotes(f)), notes}, "\n\n")))
	if f.Module != "hunt" {
		p.in.Class = "" // the name of a scan's template
	}
	if hit != nil {
		for _, text := range []*string{&hit.Name, &hit.URL, &hit.About, &hit.Impact, &hit.Record} {
			*text = hide(*text)
		}
		for i := range hit.Found {
			hit.Found[i] = hide(hit.Found[i])
		}
		p.in.Hit = hit
		p.in.Notes = strings.Join(append([]string{p.in.Notes, hit.Name, hit.CVE, hit.URL, hit.Host, hit.Impact, hit.Record}, hit.Found...), "\n")
	}
	l, _ := loadGmail()
	mailboxes := l.live()
	for _, a := range accounts {
		note := hide(writeup.AccountNote(a.Note))
		if noteNamesSecret(writeupRef.ReplaceAllString(note, "")) {
			note = p.secrets.put(writeup.AccountNote(a.Note))
		}
		acc := writeup.Account{ID: a.ID, Role: a.Role, Login: a.Login, LoginURL: a.LoginURL, Note: note,
			Mailbox: slices.ContainsFunc(mailboxes, func(m string) bool { return sameMailbox(m, a.Login) })}
		if a.Secret != "" {
			acc.Password = p.secrets.put(a.Secret)
		}
		p.in.Material.Accounts = append(p.in.Material.Accounts, acc)
	}
	writeup.Describe(p.in.Notes, list)
	p.in.Material.Exchanges = writeup.Order(writeup.Choose(list))
	p.in.Material.Owners, p.in.Material.Expires = sessionsOf(p.secrets.vault, accounts)

	if f.Program != "" {
		p.in.Program = strings.TrimSpace(f.Platform + " " + f.Program)
		p.in.Policy = programPolicyOf(f.Platform, f.Program).Text
	}
	switch sc := triageScopeFor(f.Host); sc.Status {
	case "in":
		p.in.Scope = "in scope of " + sc.Program
	case "out":
		p.in.Scope = "OUT OF SCOPE of " + sc.Program
	case "paused":
		p.in.Scope = "of a program that takes no reports now: " + sc.Program
	}
	p.base = writeup.FromNotes(p.in.Title, p.in.Class, f.Severity, hide(notes), hide(firstNonEmptyStr(own, source)), p.in.Material.Exchanges)
	if p.base.Description == "" {
		p.base.Description = p.in.Notes
	}
	return p, nil
}

// writeupOwnNotes are a finding's notes without what AutoAR wrote for itself.
func writeupOwnNotes(f *db.Finding) string {
	if f.Module == "hunt" {
		return ""
	}
	var out []string
	for _, line := range strings.Split(f.Notes, "\n") {
		if !strings.HasPrefix(line, writeupNotesLine) {
			out = append(out, line)
		}
	}
	return strings.TrimSpace(f.MatchedAt + "\n\n" + strings.Join(out, "\n"))
}

// sameMailbox tells whether mail to login arrives in that connected Gmail: dots and what is
// behind a plus sign do not count there.
func sameMailbox(mailbox, login string) bool {
	plain := func(s string) string {
		name, host, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "@")
		if !ok {
			return ""
		}
		name, _, _ = strings.Cut(name, "+")
		if host == "gmail.com" || host == "googlemail.com" {
			name, host = strings.ReplaceAll(name, ".", ""), "gmail.com"
		}
		return name + "@" + host
	}
	return mailbox != "" && plain(mailbox) == plain(login)
}

// writeupAccounts are the saved test accounts of the finding's program and domain.
func writeupAccounts(f *db.Finding) ([]*db.TargetTestAccount, error) {
	var out []*db.TargetTestAccount
	for _, filter := range []db.TestAccountFilter{{Program: f.Program, Limit: 1000}, {Target: utils.RootDomain(f.Host), Limit: 1000}} {
		if filter.Program == "" && filter.Target == "" {
			continue
		}
		list, _, err := db.ListTargetTestAccounts(filter)
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			if !slices.ContainsFunc(out, func(b *db.TargetTestAccount) bool { return a.ID == b.ID }) {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// ── Writing them ────────────────────────────────────────────────────────

// writeupsAtOnce is how many reports an unlimited plan writes side by side.
const writeupsAtOnce = 3

var (
	writeupOnce sync.Once
	writeupWake = make(chan struct{}, 1)
)

// StartFindingWriteups writes the reports in the queue.
func StartFindingWriteups() {
	writeupOnce.Do(func() {
		go func() {
			if err := db.RequeueFindingWriteups(); err != nil {
				log.Printf("[reports] queue: %v", err)
			}
			writeQueued(context.Background())
		}()
	})
}

// writeQueued writes one report after the other, and up to writeupsAtOnce side by side on an
// unlimited plan. A finding asked for again while it has its turn gets the next one after it.
func writeQueued(ctx context.Context) {
	running, done := map[int64]bool{}, make(chan int64, writeupsAtOnce)
	for {
		if len(running) == 0 || len(running) < writeupsAtOnce && unlimitedAI() {
			w, err := db.NextFindingWriteup(slices.Collect(maps.Keys(running))...)
			if err != nil {
				log.Printf("[reports] queue: %v", err)
			} else if w != nil {
				running[w.FindingID] = true
				go func() {
					defer func() { done <- w.FindingID }()
					runFindingWriteup(w)
				}()
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case id := <-done:
			delete(running, id)
		case <-writeupWake:
		case <-time.After(20 * time.Second):
		}
	}
}

// askWriteup queues a report.
func askWriteup(id int64, ask string, byAdmin bool) error {
	if err := db.QueueFindingWriteup(id, ask, byAdmin); err != nil {
		return err
	}
	wakeWriteups()
	return nil
}

// askHuntWriteup queues a report that nobody asked for.
func askHuntWriteup(id int64, ask string, adminHunt bool) error {
	if err := db.QueueHuntWriteup(id, ask, adminHunt); err != nil {
		return err
	}
	wakeWriteups()
	return nil
}

// checkWriteup has a text that somebody just wrote looked at.
func checkWriteup(id int64, byAdmin bool) error {
	if err := db.QueueFindingCheck(id, byAdmin); err != nil {
		return err
	}
	wakeWriteups()
	return nil
}

func wakeWriteups() {
	select {
	case writeupWake <- struct{}{}:
	default:
	}
}

func runFindingWriteup(w *db.FindingWriteup) { runWriteupWithin(context.Background(), w) }

// runWriteupWithin is one turn of a report. When parent ends first, the report goes back
// into the queue.
func runWriteupWithin(parent context.Context, w *db.FindingWriteup) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[reports] finding %d: %v", w.FindingID, r)
			_ = db.FinishFindingWriteup(w.FindingID, "AutoAR could not write this report.")
		}
	}()
	ctx, cancel := context.WithTimeout(parent, writeupTurn)
	defer cancel()
	if claudeMayWrite(w) {
		ctx = brain.WithAdmin(ctx)
	}
	err := writeFindingReport(ctx, w)
	switch {
	case err == nil:
		return
	case errors.Is(err, db.ErrFindingNotFound):
	case parent.Err() != nil:
		if err = askWriteup(w.FindingID, w.Ask, w.ByAdmin); err == nil {
			return
		}
	case errors.Is(err, db.ErrFindingReportChanged):
		if err = writeupAgain(w); err == nil {
			return
		}
	}
	log.Printf("[reports] finding %d: %v", w.FindingID, err)
	if err := db.FinishFindingWriteup(w.FindingID, clipRunes(err.Error(), 300)); err != nil {
		log.Printf("[reports] finding %d: %v", w.FindingID, err)
	}
}

// claudeMayWrite tells whether the admin's Claude plan may answer for this report. While the
// hunts' workers run on another plan it does so only for one the admin asked for.
func claudeMayWrite(w *db.FindingWriteup) bool {
	return w.ByAdmin && !(w.ForHunt && huntllm.OnPlan())
}

// writeupAgain repeats a turn whose text was changed while it ran: by a person, then theirs
// is only looked at, or by the sync of the hunts, then with the new facts.
func writeupAgain(w *db.FindingWriteup) error {
	f, err := db.GetFinding(w.FindingID)
	if err != nil {
		return err
	}
	own, err := personWrote(f, w.Written)
	if err != nil {
		return err
	}
	switch {
	case own:
	case w.ForHunt:
		return askHuntWriteup(w.FindingID, w.Ask, true)
	default:
		return askWriteup(w.FindingID, w.Ask, w.ByAdmin)
	}
	return checkWriteup(w.FindingID, w.ByAdmin)
}

// writeFindingReport does what was asked for one finding and stores it.
func writeFindingReport(ctx context.Context, w *db.FindingWriteup) error {
	f, err := db.GetFinding(w.FindingID)
	if err != nil {
		return err
	}
	if f.Module == "platform-report" {
		return errors.New("this report was sent to the platform already, so AutoAR does not change it")
	}
	before := f.ReportMD
	parts, err := gatherWriteup(ctx, f, w)
	if err != nil {
		return err
	}
	var last writeup.Result
	byAI := w.Checked != "" && json.Unmarshal([]byte(w.Checked), &last) == nil && last.NoAI == ""
	if w.Ask == db.WriteupDraft && byAI { // never a draft in place of a better text
		if f.BugStatus != "confirmed" {
			return db.FinishFindingWriteup(f.ID, "")
		}
		w.Ask = db.WriteupWrite
	}
	if w.Ask == db.WriteupWrite && parts.own {
		w.Ask = db.WriteupCheck
	}
	unlimited := unlimitedAI()
	if w.Ask == db.WriteupHit && (parts.own || byAI || parts.in.Hit == nil || !hitWanted(f, unlimited)) { // somebody was faster, or the AI is a paid one by now
		return db.FinishFindingWriteup(f.ID, "")
	}
	if w.Ask == db.WriteupHit && unlimited {
		ctx = context.WithValue(ctx, noFallback{}, true)
	}
	in, hide := parts.in, parts.secrets.hide
	ask := func(ctx context.Context, system, user string) (string, error) {
		reply, err := writeupBrain(ctx, system, user)
		return hide(reply), err
	}
	var res writeup.Result
	switch w.Ask {
	case db.WriteupDraft:
		res = writeup.Make(ctx, nil, in, parts.base)
		res.NoAI = ""
	case db.WriteupCheck:
		d := parts.base
		_ = json.Unmarshal([]byte(w.Draft), &d)
		if m := (writeup.Material{}); json.Unmarshal([]byte(w.Material), &m) == nil && len(m.Exchanges) >= len(in.Material.Exchanges) {
			in.Material.Exchanges = m.Exchanges // with the kinds the report goes by
		}
		text := hide(before)
		if d = writeup.ReadDraft(text, d); parts.own {
			in.Notes, in.ByHand = parts.facts, true // a text is no proof of itself
		}
		in.Dedup = findSimilar(ctx, f, in, hide)(d)
		res = writeup.Triage(ctx, ask, in, d, text)
	default:
		in.Unchecked = w.Ask == db.WriteupHit
		if in.Hit != nil && (!in.Unchecked || unlimited && severe(f, "medium")) {
			in.Material.Exchanges = withAnswer(ctx, f, in.Material.Exchanges)
			for i := range in.Material.Exchanges {
				e := &in.Material.Exchanges[i]
				e.RespHead, e.RespBody = hide(e.RespHead), hide(e.RespBody)
			}
		}
		if in.Hit != nil && severe(f, "medium") {
			withControl(ctx, f, in.Hit, in.Material.Exchanges)
			if c := in.Hit.Control; c != nil {
				c.RespHead, c.RespBody = hide(c.RespHead), hide(c.RespBody)
			}
		}
		if !in.Unchecked { // nobody reads that search of a report that is not checked
			in.Search = findSimilar(ctx, f, in, hide)
			in.Dedup = in.Search(parts.base)
		}
		res = writeup.Make(ctx, ask, in, parts.base)
	}
	if ctx.Err() != nil {
		return errors.New("writing took too long, try it again")
	}
	if res.NoAI != "" && (w.Ready || w.Ask == db.WriteupHit || w.Ask != db.WriteupCheck && (byAI || parts.own)) { // what there is stays
		return db.FinishFindingWriteup(f.ID, res.NoAI)
	}
	if parts.later && w.Ask == db.WriteupWrite && worseReport(w, f, res) {
		return db.FinishFindingWriteup(f.ID, "") // placeHuntProofs puts them beside it
	}
	if err := storeWriteup(w, f, res, parts, before); err != nil {
		return err
	}
	if w.Ask == db.WriteupHit && res.NotShown == "" {
		quickNoticeHit(f.ID)
	}
	if parts.hunt.EngineID > 0 && res.NoAI == "" && w.Ask != db.WriteupDraft {
		if err := askHuntForGaps(ctx, f, parts.hunt, res); err != nil {
			log.Printf("[reports] finding %d: asking its hunt: %v", f.ID, err)
		}
	}
	if parts.own && w.Ask == db.WriteupRewrite {
		return db.SetFindingWriteupSource(f.ID, hide(before)) // what it said stays
	}
	return nil
}

// writeupEdit is what a newly written report changes on its finding, so that both say the
// same. f is the finding the AI wrote about and now the one there is: what a person changed
// in between stays.
func writeupEdit(w *db.FindingWriteup, f, now *db.Finding, res writeup.Result) (e db.FindingEdit) {
	if w.Ask != db.WriteupWrite && w.Ask != db.WriteupRewrite || res.NoAI != "" || res.NotShown != "" {
		return e
	}
	if title := clipRunes(strings.TrimSpace(res.Draft.Title), 490); title != "" && title != f.Title && now.Title == f.Title {
		e.Title = &title
	}
	if sev := res.Draft.Severity; sev != "" && sev != f.Severity && now.Severity == f.Severity && db.CheckPoCGate(sev, now.Status, now.Evidence, now.PocRef) == nil {
		e.Severity = &sev
	}
	if score, err := writeup.ParseCVSS(res.Draft.CVSS31); err == nil && score.Score != f.CVSS && now.CVSS == f.CVSS {
		if v4, err := writeup.ParseCVSS(res.Draft.CVSS40); err != nil || v4.Score != f.CVSS { // recorded by the other version
			e.CVSS = &score.Score
		}
	}
	return e
}

// writeupChanges names the values of the finding that e replaces, so that nobody has to find
// out that a title or a score is another one now.
func writeupChanges(f *db.Finding, e db.FindingEdit, why string) []string {
	var out []string
	if e.Title != nil && f.Title != "" {
		out = append(out, fmt.Sprintf("title, before: %s", f.Title))
	}
	if e.Severity != nil && f.Severity != "" {
		out = append(out, fmt.Sprintf("severity %s → %s", f.Severity, *e.Severity))
	}
	if e.CVSS != nil && f.CVSS > 0 {
		out = append(out, fmt.Sprintf("CVSS %.1f → %.1f", f.CVSS, *e.CVSS))
	}
	if why = strings.TrimSpace(why); why != "" && len(out) > 0 {
		out = append(out, "why: "+clipRunes(why, 600))
	}
	return out
}

func storeWriteup(w *db.FindingWriteup, f *db.Finding, res writeup.Result, parts writeupParts, before string) error {
	// The sync goes on updating a finding nobody edited: what is written here is no edit. It
	// can have brought something new since this turn began.
	huntSyncMu.Lock()
	defer huntSyncMu.Unlock()
	link, hunted, err := db.HuntEngineFindingOf(f.ID)
	if err != nil {
		return err
	}
	cur, err := db.GetFinding(f.ID)
	if err != nil {
		return err
	}
	unedited := false
	if hunted && !link.Linked {
		_, unedited = huntWrittenStatus(cur, link.Fields)
	}
	raw := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	res.Changed = writeupChanges(f, writeupEdit(w, f, cur, res), res.Draft.WhyChanged)
	next := *w
	next.Draft, next.Material, next.Verdict, next.Ready, next.Error = raw(res.Draft), raw(res.Material), res.Verdict, false, ""
	next.Secrets = parts.secrets.vault.Values
	next.Checked = ""
	switch {
	case res.NotShown != "":
		next.Look = db.LookNotThisBug
	case res.Shown:
		next.Look = db.LookConfirmed
	case res.Looked:
		next.Look = db.LookUndecided
	case w.Look == db.LookNotThisBug:
		res.NotShown = cur.AILookWhy // a check of the text says nothing about the hit
	}
	unchecked := w.Ask == db.WriteupDraft || w.Ask == db.WriteupHit && res.NotShown == ""
	if !unchecked {
		next.Checked, next.Ready = raw(res), res.Verdict == writeup.Ready
	} else {
		next.Verdict = ""
	}
	var text *string
	if w.Ask != db.WriteupCheck && !(w.Ask == db.WriteupDraft && parts.own) || w.Ask == db.WriteupCheck && res.Report != before {
		text = &res.Report
	}
	if _, err := huntengine.Keys(); err != nil && len(next.Secrets) > 0 {
		if parts.own {
			text = nil // their values would be gone
		}
		next.Secrets, next.Ready = nil, false
		next.Error = "Passwords and tokens can only be kept with " + huntengine.SecretEnv + " set: the report has placeholders."
	}
	if err := db.SaveFindingWriteup(&next, before, text); err != nil {
		return err
	}
	if parts.later && text != nil && w.Ask != db.WriteupCheck {
		if err := db.SetHuntProofs(f.ID, db.HuntProofAsked, db.HuntProofAdded, 0); err != nil {
			return err
		}
	}
	now, err := db.GetFinding(f.ID)
	if err != nil {
		return err
	}
	as, edit := *cur, writeupEdit(w, f, now, res)
	as.ReportMD = now.ReportMD
	if edit.Title != nil {
		as.Title = *edit.Title
	}
	if edit.Severity != nil {
		as.Severity = *edit.Severity
	}
	if edit.CVSS != nil {
		as.CVSS = *edit.CVSS
	}
	if !unchecked && w.Ask != db.WriteupHit {
		if notes := withDuplicateNote(now.Notes, res.Dedup, time.Now()); notes != now.Notes {
			edit.Notes, as.Notes = &notes, withDuplicateNote(cur.Notes, res.Dedup, time.Now())
		}
	}
	if !edit.Empty() {
		if err := db.UpdateFindingFields(f.ID, edit); err != nil {
			return err
		}
	}
	if !unedited {
		return nil
	}
	as.Status, _ = huntWrittenStatus(cur, link.Fields)
	link.Fields = db.HuntFindingFields(&as)
	return db.SaveHuntEngineFinding(link)
}

// ── Reading it ──────────────────────────────────────────────────────────

// writeupView is what the Findings page and the tools see of a report's check.
type writeupView struct {
	State    string          `json:"state,omitempty"` // queued or running
	Ask      string          `json:"ask,omitempty"`
	Ready    bool            `json:"ready"`
	Verdict  string          `json:"verdict,omitempty"`
	Points   []writeup.Point `json:"points,omitempty"`
	Critical []writeup.Issue `json:"critical,omitempty"`
	Major    []writeup.Issue `json:"major,omitempty"`
	Minor    []writeup.Issue `json:"minor,omitempty"`
	Good     []string        `json:"good,omitempty"`
	Dedup    *writeup.Dedup  `json:"duplicates,omitempty"`
	Changed  []string        `json:"changed,omitempty"` // what writing it changed on the finding
	Problem  string          `json:"problem,omitempty"` // why it was not written or checked
	Own      bool            `json:"own,omitempty"`     // a person wrote the text there is now
	Checked  bool            `json:"checked"`           // the check is about the text there is now
	Secrets  bool            `json:"secrets,omitempty"` // {{secret-1}} stands in it
	At       int64           `json:"updated_at,omitempty"`
}

// fillWriteup adds the check to a finding, and the exact passwords and tokens to its report.
func fillWriteup(f *db.Finding) *writeupView {
	w, err := db.GetFindingWriteup(f.ID)
	if err == nil && w == nil && f.ReportMD != "" && f.Module != "platform-report" {
		w = &db.FindingWriteup{} // written before AutoAR checked reports
	}
	if err != nil || w == nil {
		return nil
	}
	v := &writeupView{State: w.State, Ask: w.Ask, Ready: w.Ready, Verdict: w.Verdict, Problem: w.Error, At: w.UpdatedAt, Secrets: writeup.HasSecrets(f.ReportMD)}
	v.Own, _ = personWrote(f, w.Written)
	var res writeup.Result
	if w.Checked != "" && json.Unmarshal([]byte(w.Checked), &res) == nil {
		v.Checked = true
		v.Points, v.Critical, v.Major, v.Minor, v.Good, v.Dedup = res.Points, res.Critical, res.Major, res.Minor, res.Good, &res.Dedup
		v.Changed = res.Changed
		v.Problem = firstNonEmptyStr(v.Problem, res.NoAI)
	}
	if v.Secrets && len(w.Secrets) > 0 {
		f.ReportMD, v.Secrets = (&writeup.Vault{Values: w.Secrets}).Fill(f.ReportMD), false
	}
	return v
}

// keepWriteupSecrets puts {{secret-1}} in place of the passwords and tokens of a text that
// somebody saves, new ones too: they are stored sealed.
func keepWriteupSecrets(id int64, text string) string {
	if _, err := huntengine.Keys(); err != nil {
		return text // nothing can be kept sealed
	}
	all, err := savedTestAccounts()
	if err != nil {
		log.Printf("[reports] finding %d: test accounts: %v", id, err)
	}
	for range 3 {
		w, err := db.GetFindingWriteup(id)
		if err != nil {
			return text
		}
		var before []string
		if w != nil {
			before = w.Secrets
		}
		s := newWriteupSecrets(before, all)
		s.reserve(text)
		out := text
		for _, v := range before { // a very short one only where a report shows it
			if v != "" && len(v) < 6 {
				out = strings.ReplaceAll(out, "`"+v+"`", "`"+s.vault.Put(v)+"`")
			}
		}
		out = s.hide(out)
		if len(s.vault.Values) == len(before) {
			return out
		}
		if err = db.AddFindingWriteupSecrets(id, w, s.vault.Values); err == nil {
			return out
		} else if !errors.Is(err, db.ErrFindingReportChanged) {
			log.Printf("[reports] finding %d: %v", id, err)
			return text
		}
	}
	return text
}

// writeupMissing says why a finding cannot be called reportable, "" when it can.
func writeupMissing(id int64) string {
	w, err := db.GetFindingWriteup(id)
	switch {
	case err != nil:
		return err.Error()
	case w != nil && w.Ready:
		return ""
	case w == nil || w.Checked == "":
		return "its report was not checked yet"
	}
	var res writeup.Result
	_ = json.Unmarshal([]byte(w.Checked), &res)
	var out []string
	for _, i := range slices.Concat(res.Critical, res.Major) {
		out = append(out, "- "+i.Issue)
	}
	if len(out) == 0 {
		return "the text was changed after the last check"
	}
	return strings.Join(slices.Compact(out), "\n")
}
