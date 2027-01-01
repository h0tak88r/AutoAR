package api

// Platform submissions: the operator's own reports on HackerOne, Bugcrowd,
// YesWeHack, Cantina and JetBrains, read with the accounts in Settings every 15
// minutes so the Findings tab shows where each report stands. When a report's state
// or severity changes, a bounty is awarded or (JetBrains) somebody writes a comment,
// one bell notification and one Discord message say so (never the amount: members read both). A report that no finding
// has a link to gets a finding of its own.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Seams for tests.
var (
	submissionsEvery       = 15 * time.Minute
	submissionsHTTP        = &http.Client{Timeout: 30 * time.Second}
	submissionsH1Base      = "https://api.hackerone.com"
	submissionsYWHBase     = "https://api.yeswehack.com"
	submissionsCantinaBase = "https://cantina.xyz/api/v0"
	submissionsYWHLogin    = ywhReauth
	submissionsBCList      = bugcrowd.ListSubmissions
	submissionsBCEngs      = bugcrowd.ListEngagements
	submissionsNotify      = submissionsAnnounce
	submissionsAccounts    = accounts.For
	submissionsFieldsLog   sync.Once
)

// submissionsPlatformState is how the last sync of one platform went.
type submissionsPlatformState struct {
	Platform string `json:"platform"`
	Accounts int    `json:"accounts"`
	Count    int    `json:"count"`
	Error    string `json:"error,omitempty"`
	At       int64  `json:"at,omitempty"`
}

var (
	submissionsRunning atomic.Bool
	submissionsStateMu sync.Mutex
	submissionsState   = map[string]submissionsPlatformState{}
	submissionsLastRun int64
)

// StartSubmissionsSync refreshes the submissions shortly after boot and then
// every submissionsEvery.
func StartSubmissionsSync() {
	go func() {
		defer utils.RecoverPanic("submissions-sync:loop")
		time.Sleep(3 * time.Minute)
		runSubmissionsSync()
		t := time.NewTicker(submissionsEvery)
		defer t.Stop()
		for range t.C {
			runSubmissionsSync()
		}
	}()
}

// runSubmissionsSync reads every platform once; false if a sync was already
// running. Platforms are independent: one failing leaves the others' rows.
func runSubmissionsSync() bool {
	if !submissionsRunning.CompareAndSwap(false, true) {
		return false
	}
	defer submissionsRunning.Store(false)
	var changes []db.SubmissionChange
	list, saved := h1List{reports: map[string]bool{}}, true
	fetchH1 := func() (rows []db.PlatformSubmission, n int, err error) {
		rows, list.read, n, err = fetchH1Submissions()
		for _, r := range rows {
			list.reports[r.ReportID] = true
		}
		return rows, n, err
	}
	for _, p := range []struct {
		key   string
		fetch func() ([]db.PlatformSubmission, int, error)
	}{{"h1", fetchH1}, {"bc", fetchBCSubmissions}, {"ywh", fetchYWHSubmissions}, {"cantina", fetchCantinaSubmissions}, {"jb", fetchJBSubmissions}} {
		var rows []db.PlatformSubmission
		var n int
		var err error
		utils.GuardedRun("submissions-sync:"+p.key, func() { rows, n, err = p.fetch() })
		st := submissionsPlatformState{Platform: p.key, Accounts: n, Count: len(rows), At: time.Now().UTC().Unix()}
		submissionsStateMu.Lock()
		before := submissionsState[p.key].Error
		submissionsStateMu.Unlock()
		if err != nil {
			st.Error = submissionsErrText(err)
		}
		switch { // not the same line every quarter of an hour
		case st.Error == before:
		case err != nil:
			log.Printf("[submissions] %s: %v", p.key, err)
		default:
			log.Printf("[submissions] %s: every account is read again", p.key)
		}
		if len(rows) > 0 {
			news, uerr := db.UpsertPlatformSubmissions(rows)
			changes = append(changes, news...)
			if uerr != nil {
				log.Printf("[submissions] %s: save failed: %v", p.key, uerr)
				st.Error = "save failed"
				saved = saved && p.key != "h1"
			}
		}
		submissionsStateMu.Lock()
		submissionsState[p.key] = st
		submissionsStateMu.Unlock()
	}
	submissionsTell(changes)
	if saved && slices.Contains(slices.Collect(maps.Values(list.read)), true) {
		utils.GuardedRun("submissions-sync:h1-reports", func() {
			changes, err := readH1Reports(list)
			if err != nil {
				log.Printf("[submissions] h1: single reports: %v", err)
			}
			submissionsTell(changes)
		})
	}
	submissionsStateMu.Lock()
	submissionsLastRun = time.Now().UTC().Unix()
	submissionsStateMu.Unlock()
	return true
}

// submissionsTell takes what is new to the findings with those reports, then to the people.
func submissionsTell(changes []db.SubmissionChange) {
	if n, err := db.AddReportFindings(); err != nil {
		log.Printf("[submissions] not every report has a finding: %v", err)
	} else if n > 0 {
		log.Printf("[submissions] %d findings made of reports", n)
	}
	if n, err := db.AnswerFindings(); err != nil {
		log.Printf("[submissions] the answers did not reach the findings: %v", err)
	} else if n > 0 {
		log.Printf("[submissions] %d findings follow their report", n)
	}
	for _, c := range changes {
		submissionsNotify(c)
	}
}

func submissionsErrText(err error) string {
	if h := bugcrowd.APIErrorHint(err); h != "" {
		return h
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

var submissionsPlatformNames = map[string]string{"h1": "HackerOne", "bc": "Bugcrowd", "ywh": "YesWeHack", "cantina": "Cantina", "jb": "JetBrains"}

// submissionsNews says what happened to a report: "new → triaged (high)", "severity medium →
// high", "triaged → resolved (high), bounty awarded".
func submissionsNews(c db.SubmissionChange, bold string) string {
	words := func(s string) string { return strings.NewReplacer("_", " ", "-", " ").Replace(s) }
	move := func(from, to string) string {
		if to = bold + words(to) + bold; from == "" {
			return to
		}
		return words(from) + " → " + to
	}
	var news []string
	if c.Moved {
		n := move(c.From, c.Submission.State)
		if c.Submission.Severity != "" && !c.Rated {
			n += " (" + c.Submission.Severity + ")"
		}
		news = append(news, n)
	}
	if c.Rated {
		news = append(news, "severity "+move(c.FromSeverity, c.Submission.Severity))
	}
	if c.Awarded {
		news = append(news, bold+"bounty awarded"+bold)
	}
	if c.Commented {
		news = append(news, bold+"new comment"+bold)
	}
	return strings.Join(news, ", ")
}

func submissionsAnnounce(c db.SubmissionChange) {
	s := c.Submission
	name := submissionsPlatformNames[s.Platform]
	body := s.Title
	if s.Program != "" {
		body = s.Program + " · " + body
	}
	link := "/findings?view=submissions"
	if linked, err := db.LinkedReports(s.Platform); err != nil {
		log.Printf("[submissions] findings with report %s: %v", s.ReportID, err)
	} else if ids := linked[strings.ToLower(s.ReportID)]; len(ids) > 0 {
		link = fmt.Sprintf("/findings?id=%d", ids[0])
	}
	_ = db.CreateNotification(db.Notification{Kind: db.SubmissionNotifKind, Title: name + " report: " + submissionsNews(c, ""), Body: body, Link: link, Report: db.SubmissionKey(s.Platform, s.ReportID)})
	card := utils.DiscordCard{Title: utils.DiscordEscapeTrunc(s.Title, 200), URL: link, Level: "info",
		Text: submissionsNews(c, "**"), Fields: []utils.DiscordField{{Name: "Platform", Value: name}}}
	if s.Program != "" {
		card.Fields = append(card.Fields, utils.DiscordField{Name: "Program", Value: utils.DiscordEscapeTrunc(s.Program, 100)})
	}
	if c.Awarded {
		card.Level = "ok"
	}
	utils.TellDiscord("reports_news", card)
}

func submissionsGetJSON(u string, header http.Header, out any) error {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header = header
	req.Header.Set("Accept", "application/json")
	resp, err := submissionsHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &submissionsHTTPError{Status: resp.StatusCode}
	}
	return json.Unmarshal(body, out)
}

type submissionsHTTPError struct{ Status int }

func (e *submissionsHTTPError) Error() string { return "http " + strconv.Itoa(e.Status) }

func unixOf(v ...string) int64 {
	for _, s := range v {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s)); err == nil {
			return t.UTC().Unix()
		}
	}
	return 0
}

// ── HackerOne ────────────────────────────────────────────────────────────────

type h1Rel struct {
	Data json.RawMessage `json:"data"`
}

type h1ReportDoc struct {
	ID         string                     `json:"id"`
	Type       string                     `json:"type"`
	Attributes map[string]json.RawMessage `json:"attributes"`
	Relations  map[string]h1Rel           `json:"relationships"`
}

func h1Str(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		var s string
		if raw, ok := m[k]; ok && json.Unmarshal(raw, &s) == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// h1RelAttrs returns the attributes of a to-one relationship.
func h1RelAttrs(d h1ReportDoc, name string) map[string]json.RawMessage {
	var one struct {
		Attributes map[string]json.RawMessage `json:"attributes"`
	}
	if r, ok := d.Relations[name]; ok && json.Unmarshal(r.Data, &one) == nil {
		return one.Attributes
	}
	return nil
}

func h1Amount(raw json.RawMessage) float64 {
	var f float64
	if json.Unmarshal(raw, &f) == nil {
		return f
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		f, _ = strconv.ParseFloat(strings.TrimSpace(s), 64)
	}
	return f
}

// fetchH1Submissions reads /v1/hackers/me/reports for each HackerOne account, and says by
// label which lists it has to the end.
func fetchH1Submissions() ([]db.PlatformSubmission, map[string]bool, int, error) {
	seen, read := map[string]bool{}, map[string]bool{}
	var out []db.PlatformSubmission
	var errs []error
	accts := h1Accounts()
	for _, a := range accts {
		next := submissionsH1Base + "/v1/hackers/me/reports?page%5Bsize%5D=100&page%5Bnumber%5D=1"
		for page := 0; page < 50 && next != ""; page++ {
			var doc struct {
				Data  []h1ReportDoc `json:"data"`
				Links struct {
					Next string `json:"next"`
				} `json:"links"`
			}
			if err := submissionsGetJSON(next, a.head.Clone(), &doc); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", a.label, err))
				break
			}
			if len(doc.Data) > 0 {
				submissionsFieldsLog.Do(func() { logH1Fields(doc.Data[0]) })
			}
			for _, d := range doc.Data {
				if d.ID == "" || seen[d.ID] {
					continue
				}
				seen[d.ID] = true
				s := h1Submission(d, a.label)
				s.Reporter = firstStr(s.Reporter, a.user)
				s.Me = s.Reporter
				out = append(out, s)
			}
			next = strings.TrimSpace(doc.Links.Next)
			if len(doc.Data) < 100 {
				next = ""
			}
		}
		before, twice := read[a.label] // two accounts can have one label
		read[a.label] = next == "" && (before || !twice)
	}
	return out, read, len(accts), errors.Join(errs...)
}

// logH1Fields records which fields HackerOne sends (names only) once a run.
func logH1Fields(d h1ReportDoc) {
	keys := make([]string, 0, len(d.Attributes))
	for k := range d.Attributes {
		keys = append(keys, k)
	}
	rels := make([]string, 0, len(d.Relations))
	for k := range d.Relations {
		rels = append(rels, k)
	}
	sort.Strings(keys)
	sort.Strings(rels)
	log.Printf("[submissions] h1 report fields: %s; relationships: %s", strings.Join(keys, ","), strings.Join(rels, ","))
}

func h1Submission(d h1ReportDoc, label string) db.PlatformSubmission {
	at := d.Attributes
	s := db.PlatformSubmission{
		Platform: "h1", ReportID: d.ID, Account: label,
		Title:          h1Str(at, "title"),
		State:          h1Str(at, "substate", "state"),
		SubmittedAt:    unixOf(h1Str(at, "submitted_at"), h1Str(at, "created_at")),
		LastActivityAt: unixOf(h1Str(at, "last_activity_at"), h1Str(at, "last_program_activity_at"), h1Str(at, "last_reporter_activity_at")),
		AwardedAt:      unixOf(h1Str(at, "bounty_awarded_at")),
		URL:            "https://hackerone.com/reports/" + url.PathEscape(d.ID),
	}
	if p := h1RelAttrs(d, "program"); p != nil {
		s.ProgramHandle = h1Str(p, "handle")
		s.Program = h1Str(p, "name", "handle")
	}
	if r := h1RelAttrs(d, "reporter"); r != nil {
		s.Reporter = h1Str(r, "username")
	}
	if sev := h1RelAttrs(d, "severity"); sev != nil {
		s.Severity = h1Str(sev, "rating")
	}
	if w := h1RelAttrs(d, "weakness"); w != nil {
		s.Weakness = h1Str(w, "name")
	}
	if r, ok := d.Relations["bounties"]; ok {
		var many []struct {
			Attributes map[string]json.RawMessage `json:"attributes"`
		}
		if json.Unmarshal(r.Data, &many) == nil {
			for _, b := range many {
				amt := h1Amount(b.Attributes["amount"]) + h1Amount(b.Attributes["bonus_amount"])
				if amt == 0 {
					amt = h1Amount(b.Attributes["awarded_amount"]) + h1Amount(b.Attributes["awarded_bonus_amount"])
				}
				s.Bounty += amt
				if s.Currency == "" {
					s.Currency = strings.ToUpper(h1Str(b.Attributes, "awarded_currency", "currency"))
				}
			}
		}
	}
	if s.Bounty > 0 && s.Currency == "" {
		s.Currency = "USD"
	}
	if s.State == "" {
		s.State = "new"
	}
	return s
}

// ── Bugcrowd ─────────────────────────────────────────────────────────────────

// fetchBCSubmissions reads /v1/submissions for each Bugcrowd account that has
// a Hacker API token (session-cookie accounts are not read).
func fetchBCSubmissions() ([]db.PlatformSubmission, int, error) {
	var out []db.PlatformSubmission
	var errs []error
	var without []string // accounts the API cannot be asked for
	seen := map[string]bool{}
	n := 0
	for _, a := range submissionsAccounts("bc") {
		if !bugcrowd.IsAPIToken(a.Token) {
			without = append(without, a.Label)
			continue
		}
		if seen["tok:"+a.Token] {
			continue
		}
		seen["tok:"+a.Token] = true
		n++
		subs, err := submissionsBCList(a.Token)
		if err != nil {
			errs = append(errs, err)
		}
		if len(subs) == 0 {
			continue
		}
		names := map[string]bugcrowd.Engagement{}
		if engs, err := submissionsBCEngs(a.Token); err == nil {
			for _, e := range engs {
				names[e.ID] = e
			}
		}
		for _, sub := range subs {
			if seen[sub.ID] {
				continue
			}
			seen[sub.ID] = true
			s := db.PlatformSubmission{
				Platform: "bc", ReportID: sub.ID, Account: a.Label, Title: sub.Title, State: sub.State,
				Severity: bcSeverityLabel(sub.Severity), NeedsAction: sub.NeedsAction, URL: sub.URL,
				Reporter: a.Label, Me: a.Label, // the list has only what the account sent
			}
			if !sub.LastActivityAt.IsZero() {
				s.LastActivityAt = sub.LastActivityAt.UTC().Unix()
			}
			if e, ok := names[sub.EngagementID]; ok {
				s.Program, s.ProgramHandle = e.Name, e.Code
			}
			out = append(out, s)
		}
	}
	if len(without) > 0 {
		errs = append(errs, fmt.Errorf("no API token for %s, so those reports are missing. Add it in Settings, Platforms", strings.Join(without, ", ")))
	}
	return out, n, errors.Join(errs...)
}

// bcSeverityLabel turns p2_high into "P2".
func bcSeverityLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) >= 2 && s[0] == 'p' && s[1] >= '1' && s[1] <= '5' {
		return "P" + s[1:2]
	}
	return s
}

// ── YesWeHack ────────────────────────────────────────────────────────────────

var (
	ywhJWTMu    sync.Mutex
	ywhJWTCache = map[string]ywhJWT{}
)

type ywhJWT struct {
	token string
	until time.Time
}

// ywhSubmissionsJWT signs in at most every 50 minutes per account: the sync
// runs every 15 and a login per run would be noisy on the account.
func ywhSubmissionsJWT(a accounts.Account, fresh bool) (string, error) {
	ywhJWTMu.Lock()
	defer ywhJWTMu.Unlock()
	if c, ok := ywhJWTCache[a.Email]; ok && !fresh && time.Now().Before(c.until) {
		return c.token, nil
	}
	jwt, err := submissionsYWHLogin(a.Email, a.Password, a.TOTPSecret)
	if err != nil {
		return "", err
	}
	ywhJWTCache[a.Email] = ywhJWT{token: jwt, until: time.Now().Add(50 * time.Minute)}
	return jwt, nil
}

// fetchYWHSubmissions reads /user/reports for each YesWeHack account that
// counts toward Money (a 0% share account is someone else's and is never
// signed in to).
func fetchYWHSubmissions() ([]db.PlatformSubmission, int, error) {
	var out []db.PlatformSubmission
	var errs []error
	seen, at := map[string]bool{}, map[string]int{}
	n := 0
	for _, a := range submissionsAccounts("ywh") {
		if moneyYWHShare(a) == 0 || strings.TrimSpace(a.Email) == "" || seen["acct:"+a.Email] {
			continue
		}
		seen["acct:"+a.Email] = true
		n++
		rows, err := ywhAccountReports(a)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Label, err))
		}
		for _, r := range rows {
			i, known := at[r.ReportID]
			if !known {
				i = len(out)
				at[r.ReportID] = i
				out = append(out, r)
			}
			// A report that several accounts have is shared between them.
			for _, name := range []string{r.Reporter, r.Me} {
				if name != "" && !strings.EqualFold(name, out[i].Me) && !slices.ContainsFunc(out[i].People, func(n string) bool { return strings.EqualFold(n, name) }) {
					out[i].People = append(out[i].People, name)
				}
			}
		}
	}
	return out, n, errors.Join(errs...)
}

var ywhFieldsLog sync.Once

func ywhAccountReports(a accounts.Account) ([]db.PlatformSubmission, error) {
	jwt, err := ywhSubmissionsJWT(a, false)
	if err != nil {
		return nil, err
	}
	var me struct {
		Username string `json:"username"`
	}
	if err := submissionsGetJSON(submissionsYWHBase+"/user", http.Header{"Authorization": {"Bearer " + jwt}}, &me); err != nil {
		log.Printf("[submissions] ywh: %s: whose account it is: %v", a.Label, err)
	}
	var out []db.PlatformSubmission
	for page, retried := 1, false; page <= 50; page++ {
		h := http.Header{}
		h.Set("Authorization", "Bearer "+jwt)
		var doc struct {
			Items      []map[string]any `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		err := submissionsGetJSON(fmt.Sprintf("%s/user/reports?page=%d", submissionsYWHBase, page), h, &doc)
		var he *submissionsHTTPError
		if errors.As(err, &he) && he.Status == http.StatusUnauthorized && !retried {
			retried = true
			if jwt, err = ywhSubmissionsJWT(a, true); err != nil {
				return out, err
			}
			page--
			continue
		}
		if err != nil {
			return out, err
		}
		if len(doc.Items) > 0 {
			ywhFieldsLog.Do(func() {
				keys := make([]string, 0, len(doc.Items[0]))
				for k, v := range doc.Items[0] {
					keys = append(keys, k)
					if in, ok := v.(map[string]any); ok && k == "hunter" {
						for name := range in {
							keys = append(keys, k+"."+name)
						}
					}
				}
				sort.Strings(keys)
				log.Printf("[submissions] ywh report fields: %s", strings.Join(keys, ","))
			})
		}
		for _, it := range doc.Items {
			if s, ok := ywhSubmission(it, a.Label); ok {
				s.Me = me.Username
				s.Reporter = firstStr(s.Reporter, s.Me)
				out = append(out, s)
			}
		}
		if page >= doc.Pagination.NbPages {
			break
		}
	}
	return out, nil
}

// anyStr reads a string (or number) at a path of keys; for an object it
// tries the usual naming fields.
func anyStr(m map[string]any, path ...string) string {
	var v any = m
	for _, k := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return ""
		}
		v = mm[k]
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case map[string]any:
		for _, k := range []string{"workflow_state", "slug", "name", "title", "label"} {
			if s, ok := t[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func ywhSubmission(it map[string]any, label string) (db.PlatformSubmission, bool) {
	id := anyStr(it, "id")
	if id == "" {
		return db.PlatformSubmission{}, false
	}
	s := db.PlatformSubmission{
		Platform: "ywh", ReportID: id, Account: label,
		Title:          anyStr(it, "title"),
		State:          firstStr(anyStr(it, "status"), anyStr(it, "workflow_state"), anyStr(it, "state"), "new"),
		Program:        firstStr(anyStr(it, "program", "title"), anyStr(it, "program", "name")),
		ProgramHandle:  anyStr(it, "program", "slug"),
		Severity:       db.ReportSeverity(firstStr(anyStr(it, "cvss", "criticity"), anyStr(it, "criticity"), anyStr(it, "severity"))),
		Weakness:       anyStr(it, "bug_type"),
		SubmittedAt:    unixOf(anyStr(it, "submitted_at"), anyStr(it, "created_at")),
		LastActivityAt: unixOf(anyStr(it, "last_update"), anyStr(it, "updated_at"), anyStr(it, "last_activity_at"), anyStr(it, "changed_at"), anyStr(it, "status_updated_at")),
		URL:            "https://yeswehack.com/user/reports/" + url.PathEscape(id),
		Reporter:       firstStr(anyStr(it, "hunter", "username"), anyStr(it, "hunter")),
	}
	if r, err := strconv.ParseFloat(anyStr(it, "reward"), 64); err == nil && r > 0 {
		// YesWeHack sends the reward in cents.
		s.Bounty = moneyRound2(r / 100)
		s.Currency = strings.ToUpper(firstStr(anyStr(it, "currency"), "EUR"))
	}
	return s, true
}

// ── Cantina ──────────────────────────────────────────────────────────────────

// mapCantinaSubmissionState maps a Cantina FindingStatus to one of
// db.PlatformStatuses. An unknown status returns "" so the stored raw state is
// still shown.
func mapCantinaSubmissionState(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "new":
		return "submitted"
	case "in_review", "disputed":
		return "triaged"
	case "confirmed", "acknowledged", "fixed":
		return "resolved"
	case "duplicate":
		return "duplicate"
	case "rejected", "spam", "withdrawn":
		return "na"
	default:
		return ""
	}
}

// fetchCantinaSubmissions reads each Cantina account's own findings for the
// Submissions view. Cantina has no researcher "list my reports" endpoint, so
// this enumerates the repositories where the account is a reviewer
// (GET /repositories?role=reviewer, role confirmed per repo via
// /repositories/{id}/me) and pages each repo's findings
// (GET /repositories/{id}/findings → {findings,nextValue}), keeping only the
// ones the account authored — a reviewer can see every participant's findings
// once a contest completes. Mirrors fetchCantinaReports (report_sync.go) but
// produces db.PlatformSubmission rows. Fields are the documented OpenAPI schema.
func fetchCantinaSubmissions() ([]db.PlatformSubmission, int, error) {
	var out []db.PlatformSubmission
	var errs []error
	seen := map[string]bool{}
	n := 0
	for _, a := range submissionsAccounts("cantina") {
		if strings.TrimSpace(a.Token) == "" || seen["tok:"+a.Token] {
			continue
		}
		seen["tok:"+a.Token] = true
		n++
		rows, err := cantinaAccountSubmissions(a, seen)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Label, err))
		}
		out = append(out, rows...)
	}
	return out, n, errors.Join(errs...)
}

// parseCantinaReward extracts a numeric amount from Cantina's reward value. The
// API documents `reward` only as a free-form string (no format), so we strip
// everything but digits and a decimal point and parse what remains, returning 0
// when the value is not an unambiguous number. The currency is the repository's currencyCode, not guessed.
func parseCantinaReward(s string) float64 {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= '0' && r <= '9') || r == '.' {
			b.WriteRune(r)
		}
	}
	f, err := strconv.ParseFloat(b.String(), 64)
	if err != nil {
		return 0
	}
	return f
}

func cantinaAccountSubmissions(a accounts.Account, seen map[string]bool) ([]db.PlatformSubmission, error) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+a.Token)
	base := submissionsCantinaBase

	var repos []struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		CurrencyCode string `json:"currencyCode"`
		Company      struct {
			Name string `json:"name"`
		} `json:"company"`
	}
	if err := submissionsGetJSON(base+"/repositories?role=reviewer", h, &repos); err != nil {
		return nil, err
	}

	var out []db.PlatformSubmission
	for _, repo := range repos {
		if repo.ID == "" {
			continue
		}
		// Only this account's reviewer repos, and only its own findings.
		var me struct {
			ID   string `json:"id"`
			Role string `json:"role"`
		}
		if err := submissionsGetJSON(base+"/repositories/"+repo.ID+"/me", h, &me); err != nil {
			continue // no access / not participating in this repo
		}
		if me.Role != "reviewer" || me.ID == "" {
			continue
		}
		program := repo.Name
		if repo.Company.Name != "" {
			program = repo.Company.Name + " — " + repo.Name
		}
		currency := strings.ToUpper(strings.TrimSpace(repo.CurrencyCode))

		next := ""
		for {
			u := base + "/repositories/" + repo.ID + "/findings?limit=100"
			if next != "" {
				u += "&next=" + url.QueryEscape(next)
			}
			var fl struct {
				Findings []struct {
					ID        string `json:"id"`
					Number    int    `json:"number"`
					Title     string `json:"title"`
					Status    string `json:"status"`
					Severity  string `json:"severity"`
					Reward    string `json:"reward"`
					CreatedAt string `json:"createdAt"`
					CreatedBy struct {
						ID string `json:"id"`
					} `json:"createdBy"`
				} `json:"findings"`
				NextValue string `json:"nextValue"`
			}
			if err := submissionsGetJSON(u, h, &fl); err != nil {
				// Skip a repo we can't read rather than abort the account.
				log.Printf("[submissions] cantina %s: findings for %q: %v", a.Label, repo.Name, err)
				break
			}
			for _, f := range fl.Findings {
				if f.CreatedBy.ID != me.ID || seen["ct:"+f.ID] {
					continue // not this account's, or already stored
				}
				seen["ct:"+f.ID] = true
				ts := unixOf(f.CreatedAt)
				out = append(out, db.PlatformSubmission{
					Platform: "cantina", ReportID: f.ID, Account: a.Label,
					Title:         f.Title,
					Program:       program,
					ProgramHandle: repo.Name,
					State:         f.Status,
					Status:        mapCantinaSubmissionState(f.Status),
					Severity:      strings.ToLower(strings.TrimSpace(f.Severity)),
					Bounty:        parseCantinaReward(f.Reward),
					Reporter:      a.Label,
					Me:            a.Label,
					Currency:      currency,
					// Cantina exposes only createdAt on a finding; no updatedAt is
					// documented, so last-activity tracks the creation time.
					SubmittedAt:    ts,
					LastActivityAt: ts,
				})
			}
			if fl.NextValue == "" {
				break
			}
			next = fl.NextValue
		}
	}
	return out, nil
}

// ── API ──────────────────────────────────────────────────────────────────────

// apiListSubmissions returns every stored submission and how the last sync
// went. Members get no bounty amounts: those belong to Money.
func apiListSubmissions(c *gin.Context) {
	rows, err := db.ListPlatformSubmissions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	admin := c.GetString("auth_role") == roleAdmin
	sort.SliceStable(rows, func(i, j int) bool {
		return max(rows[i].SubmittedAt, rows[i].LastActivityAt) > max(rows[j].SubmittedAt, rows[j].LastActivityAt)
	})
	if rows == nil {
		rows = []db.PlatformSubmission{}
	}
	if !admin {
		for i := range rows {
			rows[i].Bounty, rows[i].Currency = 0, ""
		}
	}
	submissionsStateMu.Lock()
	platforms := make([]submissionsPlatformState, 0, 5)
	for _, k := range []string{"h1", "bc", "ywh", "cantina", "jb"} {
		if st, ok := submissionsState[k]; ok {
			platforms = append(platforms, st)
		}
	}
	last := submissionsLastRun
	submissionsStateMu.Unlock()
	c.JSON(http.StatusOK, gin.H{
		"items": rows, "platforms": platforms, "last_sync": last,
		"syncing": submissionsRunning.Load(), "show_bounty": admin,
		"every_minutes": int(submissionsEvery / time.Minute),
	})
}

// apiSyncSubmissions starts a sync now (in the background).
func apiSyncSubmissions(c *gin.Context) {
	if submissionsRunning.Load() {
		c.JSON(http.StatusAccepted, gin.H{"started": false, "syncing": true})
		return
	}
	go func() {
		defer utils.RecoverPanic("submissions-sync:manual")
		runSubmissionsSync()
	}()
	c.JSON(http.StatusAccepted, gin.H{"started": true, "syncing": true})
}
