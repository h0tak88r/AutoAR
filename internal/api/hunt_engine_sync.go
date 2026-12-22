package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Copying the engine's findings into AutoAR's Findings, each one once.

const (
	huntFindingPage     = 200
	huntFindingPagesMax = 50
	huntRequestMax      = 4000 // characters of the request kept in the notes
	huntResponseMax     = 2500
	huntEvidenceMax     = 20000
	huntFindingNotesTop = "Found by AutoAR Hunt"

	// huntEvidenceWait is how long a finding waits for a captured request the
	// engine cannot read, before it is copied without it.
	huntEvidenceWait = time.Hour
)

type huntFinding struct {
	FindingID    string `json:"finding_id"`
	NodeID       string `json:"id"`
	Class        string `json:"vulnclass"`
	Name         string `json:"name"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	Summary      string `json:"summary"`
	Evidence     string `json:"evidence"`
	Verification string `json:"verification_status"`
	VerifyNote   string `json:"verification_note"`
	TrafficCount int    `json:"traffic_count"`
	EvidenceVer  int64  `json:"evidence_version"`
	TaskID       string `json:"task_id"`
	Created      string `json:"ts"`
	Inherited    bool   `json:"inherited"`
	AssetsOfHunt []struct {
		Label string `json:"label"`
	} `json:"assets"`
}

func (f huntFinding) id() int64 {
	n, _ := strconv.ParseInt(firstNonEmptyStr(f.FindingID, f.NodeID), 10, 64)
	return n
}

// confirmed: the engine reproduced it, or a person confirmed it there.
func (f huntFinding) confirmed() bool {
	return !f.dismissed() && (f.Verification == "verified" || f.Status == "confirmed")
}

func (f huntFinding) dismissed() bool {
	switch f.Status {
	case "false_positive", "duplicate", "ignored":
		return true
	}
	return f.Verification == "false_positive"
}

// state is what the sync copies; a new value means there is something to update.
func (f huntFinding) state() string {
	return huntHash(strings.Join([]string{f.Severity, f.Status, f.Verification, f.VerifyNote, strconv.FormatInt(f.EvidenceVer, 10)}, "\x00"))
}

// syncHuntFindings copies new and changed findings. One finding that fails does
// not stop the others.
func syncHuntFindings(ctx context.Context, cl *huntengine.Client) error {
	known, err := db.HuntEngineFindings()
	if err != nil {
		return err
	}
	hide, err := huntAccountMask()
	if err != nil {
		return err
	}
	var firstErr error
	for page := 1; page <= huntFindingPagesMax; page++ {
		var out struct {
			Items []huntFinding `json:"items"`
			Total int           `json:"total"`
		}
		if err := cl.JSON(ctx, http.MethodGet, fmt.Sprintf("/api/exploration/findings?page=%d&limit=%d", page, huntFindingPage), nil, &out); err != nil {
			return err
		}
		for _, f := range out.Items {
			if f.id() <= 0 || f.Inherited {
				continue
			}
			// The engine writes times in its own time zone, which can change.
			if at, err := time.Parse(time.RFC3339, f.Created); err == nil {
				f.Created = at.UTC().Format(time.RFC3339)
			}
			m, ok := known[db.HuntEngineFindingKey(f.id(), f.Created)]
			if ok && m.FindingID > 0 && m.State == f.state() {
				continue
			}
			if err := syncHuntFinding(ctx, cl, f, m, hide); err != nil {
				log.Printf("[hunt-engine] finding %d: %v", f.id(), err)
				if firstErr == nil {
					firstErr = err
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if len(out.Items) < huntFindingPage || page*huntFindingPage >= out.Total {
			break
		}
	}
	return firstErr
}

func syncHuntFinding(ctx context.Context, cl *huntengine.Client, f huntFinding, m db.HuntEngineFinding, hide *strings.Replacer) error {
	if m.FindingID > 0 {
		return updateHuntFinding(ctx, cl, f, m, hide)
	}
	if f.dismissed() || (strings.TrimSpace(f.Evidence) == "" && f.TrafficCount == 0) {
		return nil // looked at again on the next round
	}
	ev, err := loadHuntEvidence(ctx, cl, f)
	if err != nil {
		return err
	}
	m = db.HuntEngineFinding{EngineID: f.id(), EngineCreated: f.Created, State: f.state()}
	key := db.HuntEngineFindingKey(m.EngineID, m.EngineCreated)
	rec := huntFindingRecord(f, ev, hide)
	rec.FKey = key

	// A finding written just before a crash already carries the key.
	id, err := db.FindingIDByFKey(key)
	if err != nil {
		return err
	}
	isNew := id == 0
	if id == 0 {
		if id, err = existingHuntFinding(rec.Host, f.Class, rec.MatchedAt); err != nil {
			return err
		}
		if id > 0 {
			m.FindingID, m.Linked, isNew = id, true, false
			return db.SaveHuntEngineFinding(m)
		}
		if err := db.CreateFinding(rec); err != nil {
			return err
		}
		id = rec.ID
	}
	stored, err := db.GetFinding(id)
	if err != nil {
		return err
	}
	m.FindingID, m.Fields = id, db.HuntFindingFields(stored)
	m.Notified = f.confirmed()
	if err := db.SaveHuntEngineFinding(m); err != nil {
		return err
	}
	if isNew {
		auditActor("autoar-hunt", "finding.create", strconv.FormatInt(id, 10), "hunt engine finding "+strconv.FormatInt(m.EngineID, 10))
	}
	if m.Notified {
		notifyHuntFinding(stored)
	}
	return nil
}

// updateHuntFinding brings severity and verification up to date while the AutoAR
// finding still is what the sync wrote. A deleted finding stays deleted, and one
// AutoAR already had is left alone.
func updateHuntFinding(ctx context.Context, cl *huntengine.Client, f huntFinding, m db.HuntEngineFinding, hide *strings.Replacer) error {
	var notify *db.Finding
	if !m.Linked {
		cur, err := db.GetFinding(m.FindingID)
		if err != nil && !errors.Is(err, db.ErrFindingNotFound) {
			return err
		}
		if err == nil && db.HuntFindingFields(cur) == m.Fields {
			ev, err := loadHuntEvidence(ctx, cl, f)
			if err != nil {
				return err
			}
			rec := huntFindingRecord(f, ev, hide)
			if ev.Lost { // what AutoAR copied earlier says more
				rec.Notes, rec.Evidence = cur.Notes, cur.Evidence
			}
			fields, ok, err := db.UpdateHuntFinding(m.FindingID, m.Fields, rec.Severity, rec.Notes, firstNonEmptyStr(rec.Evidence, cur.Evidence))
			if err != nil && !errors.Is(err, db.ErrFindingNotFound) {
				return err
			}
			if ok {
				m.Fields = fields
			}
		}
		if err == nil && f.confirmed() && !m.Notified {
			m.Notified = true
			notify = cur
		}
	}
	m.State = f.state()
	if err := db.SaveHuntEngineFinding(m); err != nil {
		return err
	}
	if notify != nil {
		notifyHuntFinding(notify)
	}
	return nil
}

// notifyHuntFinding tells the team about a confirmed finding, in the app and on
// the monitoring channel. Tests replace the channel.
func notifyHuntFinding(f *db.Finding) {
	sev := firstNonEmptyStr(f.Severity, "unrated")
	link := fmt.Sprintf("/findings?id=%d", f.ID)
	if err := db.CreateNotification(db.Notification{Kind: "finding", Title: "AutoAR Hunt confirmed a " + sev + " finding",
		Body: clipRunes(f.Title, 200) + " on " + firstNonEmptyStr(f.Host, "an unknown host"), Link: link}); err != nil {
		log.Printf("[hunt-engine] finding %d: notification failed: %v", f.ID, err)
	}
	msg := fmt.Sprintf("**AutoAR Hunt confirmed a %s finding**\n%s\nHost: `%s`", sev, clipRunes(f.Title, 200), firstNonEmptyStr(f.Host, "unknown"))
	if base := strings.TrimRight(os.Getenv("AUTOAR_PUBLIC_URL"), "/"); base != "" {
		msg += "\n" + base + link
	}
	huntNotifyChannel(msg)
}

var huntNotifyChannel = func(msg string) { utils.SendMonitorWebhook(msg) }

// huntEvidence is the captured request and response behind a finding.
type huntEvidence struct {
	URL      string
	Request  string
	Response string
	Lost     bool // the engine cannot read it any more
}

func loadHuntEvidence(ctx context.Context, cl *huntengine.Client, f huntFinding) (huntEvidence, error) {
	var ev huntEvidence
	if f.TrafficCount == 0 {
		return ev, nil
	}
	base := "/api/exploration/findings/" + strconv.FormatInt(f.id(), 10) + "/traffic"
	var list struct {
		Bindings []struct {
			ID       string `json:"id"`
			Role     string `json:"role"`
			Position int    `json:"position"`
			Snapshot struct {
				URL string `json:"url"`
			} `json:"snapshot"`
		} `json:"bindings"`
	}
	if err := cl.JSON(ctx, http.MethodGet, base, nil, &list); err != nil {
		return ev, err
	}
	b := list.Bindings
	if len(b) == 0 {
		return ev, nil
	}
	sort.SliceStable(b, func(i, j int) bool {
		if pi, pj := b[i].Role == "proof", b[j].Role == "proof"; pi != pj {
			return pi
		}
		return b[i].Position < b[j].Position
	})
	type body struct {
		Content string `json:"content"`
		Binary  bool   `json:"binary"`
	}
	var one struct {
		Binding struct {
			Snapshot struct {
				URL      string `json:"url"`
				Method   string `json:"method"`
				Status   int    `json:"status"`
				ReqHead  string `json:"req_head"`
				RespHead string `json:"resp_head"`
			} `json:"snapshot"`
		} `json:"binding"`
		Request  body `json:"request"`
		Response body `json:"response"`
	}
	if err := cl.JSON(ctx, http.MethodGet, base+"/"+url.PathEscape(b[0].ID), nil, &one); err != nil {
		at, terr := time.Parse(time.RFC3339, f.Created)
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusUnprocessableEntity) &&
			terr == nil && time.Since(at) > huntEvidenceWait {
			log.Printf("[hunt-engine] finding %d: going on without its captured request: %v", f.id(), err)
			ev.URL, ev.Lost = b[0].Snapshot.URL, true
			return ev, nil
		}
		return ev, err
	}
	snap := one.Binding.Snapshot
	join := func(head, first string, b body) string {
		head = strings.TrimSpace(firstNonEmptyStr(strings.TrimSpace(head), first))
		content := b.Content
		if b.Binary {
			content = "(binary body)"
		}
		if strings.TrimSpace(content) == "" {
			return head
		}
		return head + "\n\n" + content
	}
	ev.URL = firstNonEmptyStr(snap.URL, b[0].Snapshot.URL)
	ev.Request = redactHuntText(join(snap.ReqHead, snap.Method+" "+snap.URL, one.Request))
	ev.Response = redactHuntText(join(snap.RespHead, fmt.Sprintf("HTTP %d", snap.Status), one.Response))
	return ev, nil
}

var (
	huntSecretHeader = regexp.MustCompile(`(?im)^([ \t>]*[A-Za-z0-9-]+)[ \t]*:[ \t]*(.+?)[ \t\r]*$`)
	// The same headers inside a line: a curl command, a script, escaped JSON.
	huntInlineHeader = regexp.MustCompile(`(?i)((?:["']|-H[ \t]*|\\n)(?:` + huntHeaderNames() + `)\\?["']?[ \t]*:[ \t]*\\?["']?)[^"'\\\r\n]+`)
	huntCookieOption = regexp.MustCompile(`((?:^|\s)(?:-b|--cookie)[ \t=]+)(?:'[^']*=[^']*'|"[^"]*=[^"]*"|[^\s"']+=\S+)`)
	huntBearer       = regexp.MustCompile(`(?i)\b(bearer[ \t]+)[A-Za-z0-9._~+/=-]{12,}`)
	huntJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	huntSecretField  = regexp.MustCompile(`(?i)((?:\\?["']|\b|\\[nrt])(?:password|passwd|passwort|pwd|pass|client_secret|secret|access_token|refresh_token|id_token|auth_token|api_key|apikey|session_token|otp)(?:\\?["'])?\s*(?:=|:|%3D)\s*)(\\"(?:[^"\\]|\\[^"])*\\"|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s&"',;}\\]+)`)
	huntURL          = regexp.MustCompile("(?i)https?://[^\\s\"'<>`)\\]}]+")
)

func huntHeaderNames() string {
	names := make([]string, 0, len(sensitiveHeaders))
	for n := range sensitiveHeaders {
		names = append(names, regexp.QuoteMeta(n))
	}
	return strings.Join(names, "|")
}

// huntAccountMask hides the passwords of the saved test accounts wherever a
// finding repeats one.
func huntAccountMask() (*strings.Replacer, error) {
	list, _, err := db.ListTargetTestAccounts(db.TestAccountFilter{Limit: 1000})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(list, func(i, j int) bool { return len(list[i].Secret) > len(list[j].Secret) })
	var pairs []string
	for _, a := range list {
		if len(a.Secret) < 6 {
			continue // would blank out ordinary words
		}
		inJSON, _ := json.Marshal(a.Secret)
		for _, form := range []string{a.Secret, url.QueryEscape(a.Secret), url.PathEscape(a.Secret), strings.Trim(string(inJSON), `"`)} {
			pairs = append(pairs, form, "(hidden)")
		}
	}
	return strings.NewReplacer(pairs...), nil
}

// redactHuntText hides sign-in data in captured traffic: findings are read by
// every member, the test accounts are the admin's.
func redactHuntText(s string) string {
	s = huntSecretHeader.ReplaceAllStringFunc(s, func(line string) string {
		m := huntSecretHeader.FindStringSubmatch(line)
		if !sensitiveHeaders[strings.ToLower(strings.Trim(m[1], " \t>"))] {
			return line
		}
		return m[1] + ": (hidden, " + strconv.Itoa(len(m[2])) + " characters)"
	})
	s = huntInlineHeader.ReplaceAllString(s, "${1}(hidden)")
	s = huntCookieOption.ReplaceAllString(s, "${1}(hidden)")
	s = huntBearer.ReplaceAllString(s, "${1}(hidden)")
	s = huntJWT.ReplaceAllString(s, "(hidden)")
	return huntSecretField.ReplaceAllString(s, "${1}(hidden)")
}

// huntFindingRecord is the AutoAR finding for an engine finding.
func huntFindingRecord(f huntFinding, ev huntEvidence, hide *strings.Replacer) *db.Finding {
	for _, text := range []*string{&f.Name, &f.Summary, &f.Evidence, &f.VerifyNote, &ev.URL, &ev.Request, &ev.Response} {
		*text = hide.Replace(*text)
	}
	at := redactHuntText(huntFindingURL(f, ev))
	host := db.NormalizeCatalogHost(at)
	if host == "" {
		if ip, ok := huntAssetIP(at); ok && ip.IsSingleIP() {
			host = ip.Addr().String()
		}
	}
	rec := &db.Finding{
		Title: clipRunes(redactHuntText(firstNonEmptyStr(strings.TrimSpace(f.Name), strings.TrimSpace(f.Class), "Finding from AutoAR Hunt")), 490),
		Host:  host, MatchedAt: clipRunes(at, 1900), Severity: huntSeverity(f.Severity), Status: "discovered",
		Source: "autoar-hunt", Module: "hunt", TemplateID: db.NormalizeCoverageClass(f.Class),
	}
	if taskID, _ := strconv.ParseInt(f.TaskID, 10, 64); taskID > 0 && host != "" {
		if t, ok, err := db.GetHuntEngineTask(taskID); err == nil && ok {
			if p, err := loadHuntProgram(t.Platform, t.Handle); err == nil && p.verdict(at) == "in" {
				rec.Platform, rec.Program, rec.ProgramMatch = t.Platform, t.Handle, "in"
			}
		}
	}
	if rec.Program == "" && host != "" {
		p := resolveHostProgramCached(host)
		rec.Platform, rec.Program, rec.ProgramMatch = p.Platform, p.Program, p.Match
	}
	rec.Notes = huntFindingNotes(f, ev, at)
	parts := []string{clipRunes(redactHuntText(strings.TrimSpace(f.Evidence)), huntEvidenceMax)}
	if ev.Request != "" {
		parts = append(parts, "Request:\n"+clipRunes(ev.Request, huntRequestMax))
	}
	if ev.Response != "" {
		parts = append(parts, "Response:\n"+clipRunes(ev.Response, huntResponseMax))
	}
	rec.Evidence = strings.TrimSpace(strings.Join(parts, "\n\n"))
	return rec
}

func huntSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return ""
}

func huntFindingNotes(f huntFinding, ev huntEvidence, at string) string {
	var b strings.Builder
	b.WriteString(huntFindingNotesTop)
	if f.TaskID != "" {
		b.WriteString(" (task " + f.TaskID + ")")
	}
	check := map[string]string{"verified": "reproduced", "unverified": "not reproduced yet", "blocked": "could not be checked",
		"false_positive": "false positive", "not_assessed": "not checked yet"}[f.Verification]
	if f.Status == "false_positive" {
		check = "false positive"
	}
	b.WriteString("\nCheck: " + firstNonEmptyStr(check, "not checked yet"))
	if n := strings.TrimSpace(f.VerifyNote); n != "" {
		b.WriteString(". " + clipRunes(redactHuntText(n), 500))
	}
	if at != "" {
		b.WriteString("\nURL: " + clipRunes(at, 1900))
	}
	b.WriteString("\nOpen in AutoAR Hunt: " + huntPagePrefix + "/function/findings/detail/?id=" + strconv.FormatInt(f.id(), 10))
	if s := strings.TrimSpace(f.Summary); s != "" {
		b.WriteString("\n\n" + clipRunes(redactHuntText(s), 1500))
	}
	if ev.Request != "" {
		b.WriteString("\n\nRequest:\n" + clipRunes(ev.Request, huntRequestMax))
	}
	if ev.Response != "" {
		b.WriteString("\n\nResponse:\n" + clipRunes(ev.Response, huntResponseMax))
	} else if ev.Request == "" {
		b.WriteString("\n\nEvidence:\n" + clipRunes(redactHuntText(strings.TrimSpace(f.Evidence)), huntRequestMax))
	}
	return clipRunes(b.String(), 9900)
}

// huntFindingURL is the exact address of a finding: the captured request's, else
// its asset's, else the first one its text names.
func huntFindingURL(f huntFinding, ev huntEvidence) string {
	if ev.URL != "" {
		return ev.URL
	}
	host := ""
	for _, a := range f.AssetsOfHunt {
		if u := huntURL.FindString(a.Label); u != "" {
			return u
		}
		if host == "" {
			label := strings.TrimSpace(a.Label)
			if h, _, _, _ := huntAssetHost(label); h != "" {
				host = label
			} else if _, ok := huntAssetIP(label); ok {
				host = label
			}
		}
	}
	for _, text := range []string{f.Evidence, f.Summary} {
		for _, u := range huntURL.FindAllString(text, -1) {
			u = strings.TrimRight(u, ".,;:")
			if host == "" || db.NormalizeCatalogHost(u) == db.NormalizeCatalogHost(host) {
				return u
			}
		}
	}
	return host
}

// existingHuntFinding finds a finding AutoAR already has for the same host, class
// and address.
func existingHuntFinding(host, class, at string) (int64, error) {
	class = db.NormalizeCoverageClass(class)
	if host == "" || class == "" || !strings.Contains(at, "://") {
		return 0, nil // without the exact address two different bugs look the same
	}
	list, err := db.FindingsOnHost(host)
	if err != nil {
		return 0, err
	}
	want := huntURLKey(at)
	for _, f := range list {
		if db.NormalizeCatalogHost(firstNonEmptyStr(f.Host, f.MatchedAt)) != host && !strings.EqualFold(f.Host, host) {
			continue
		}
		if huntURLKey(f.MatchedAt) != want || !huntSameClass(class, f) {
			continue
		}
		return f.ID, nil
	}
	return 0, nil
}

// huntSameClass: AutoAR findings have no class of their own, so it is read from
// the template, the module or the title ("IDOR in ...").
func huntSameClass(class string, f *db.Finding) bool {
	if f.Module == "hunt" {
		return f.TemplateID == class
	}
	for _, s := range []string{f.TemplateID, f.Module, f.Title} {
		if strings.Contains("-"+strings.ReplaceAll(db.NormalizeCoverageClass(clipRunes(s, 55)), "_", "-")+"-", "-"+class+"-") {
			return true
		}
	}
	return false
}

// huntURLKey compares addresses without scheme, default port, trailing slash and
// fragment.
func huntURLKey(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(s)
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		host += ":" + p
	}
	key := host + strings.TrimRight(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	return key
}

// huntSyncTimeout bounds one round.
const huntSyncTimeout = 5 * time.Minute
