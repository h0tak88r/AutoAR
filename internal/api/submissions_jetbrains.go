package api

// JetBrains takes reports in its issue tracker, YouTrack. The permanent token of an account
// lists every issue that account reported there, with the state and the comments.

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

var (
	submissionsJBBase = "https://youtrack.jetbrains.com" // a seam for tests
	jbFieldsLog       sync.Once
	errJBGuest        = errors.New("not signed in")
)

const (
	jbPage   = 100
	jbFields = "idReadable,summary,created,updated,resolved,reporter(login),project(name)," +
		"customFields(name,value(name,text,presentation,login)),comments(id,created,deleted,author(login,name)"
	jbListFields = jbFields + ")"
	jbReadFields = jbFields + ",text),description,attachments(name)"
	jbMovedLimit = 20 // reports asked for by their old number in one sync
)

type jbComment struct {
	Created int64  `json:"created"`
	Deleted bool   `json:"deleted"`
	Text    string `json:"text"`
	Author  struct {
		Login string `json:"login"`
		Name  string `json:"name"`
	} `json:"author"`
}

type jbIssue struct {
	ID          string `json:"idReadable"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Created     int64  `json:"created"` // milliseconds, like all of YouTrack's times
	Updated     int64  `json:"updated"`
	Resolved    int64  `json:"resolved"`
	Reporter    struct {
		Login string `json:"login"`
	} `json:"reporter"`
	Project struct {
		Name string `json:"name"`
	} `json:"project"`
	Fields []struct {
		Name  string          `json:"name"`
		Value json.RawMessage `json:"value"`
	} `json:"customFields"`
	Comments    []jbComment `json:"comments"`
	Attachments []struct {
		Name string `json:"name"`
	} `json:"attachments"`
}

func jbGet(token, path string, q url.Values, out any) error {
	return submissionsGetJSON(submissionsJBBase+"/api/"+path+"?"+q.Encode(), http.Header{"Authorization": {"Bearer " + token}}, out)
}

// jbLogin is whose token it is. Without a good one YouTrack answers as its guest user.
func jbLogin(token string) (string, error) {
	var me struct {
		Login string `json:"login"`
		Guest bool   `json:"guest"`
	}
	if err := jbGet(token, "users/me", url.Values{"fields": {"login,guest"}}, &me); err != nil {
		return "", err
	}
	if me.Guest || me.Login == "" {
		return "", errJBGuest
	}
	return me.Login, nil
}

// jbTrouble is an error of jbLogin as the check of an account shows it.
func jbTrouble(err error) (status, detail string) {
	var he *submissionsHTTPError
	switch {
	case errors.Is(err, errJBGuest), errors.As(err, &he) && (he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden):
		return "invalid", "JetBrains does not take this token. Make a new one in YouTrack: Profile, Account Security, Tokens"
	case he != nil && he.Status == http.StatusTooManyRequests:
		return "blocked", "JetBrains asks to slow down; try again in a moment"
	}
	return "error", trimErr(err.Error())
}

// jbText is the value of a field in words: a name, a number, or several names.
func jbText(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	var words func(v any) string
	words = func(v any) string {
		switch t := v.(type) {
		case string:
			return strings.TrimSpace(t)
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		case map[string]any:
			for _, k := range []string{"name", "presentation", "text", "login"} {
				if s, _ := t[k].(string); strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		case []any:
			var all []string
			for _, one := range t {
				if s := words(one); s != "" {
					all = append(all, s)
				}
			}
			return strings.Join(all, ", ")
		}
		return ""
	}
	return words(v)
}

func (i jbIssue) state() string {
	for _, f := range i.Fields {
		if strings.EqualFold(f.Name, "State") {
			return jbText(f.Value)
		}
	}
	return ""
}

// severity reads a field that has the severity or the CVSS score. "Priority" is not one: it
// says when they work on it.
func (i jbIssue) severity() string {
	score := ""
	for _, f := range i.Fields {
		name, value := strings.ToLower(f.Name), jbText(f.Value)
		if strings.Contains(name, "severity") && db.ReportSeverity(value) != "" {
			return db.ReportSeverity(value)
		}
		if n, err := strconv.ParseFloat(value, 64); err == nil && strings.Contains(name, "cvss") && n > 0 && n <= 10 {
			switch {
			case n >= 9:
				score = "critical"
			case n >= 7:
				score = "high"
			case n >= 4:
				score = "medium"
			default:
				score = "low"
			}
		}
	}
	return score
}

// jbStatus is one of db.PlatformStatuses for a state in YouTrack. Every product has its own
// words, so for one that is not here only open or closed counts.
func jbStatus(state string, closed bool) string {
	switch strings.NewReplacer("'", "", "’", "").Replace(strings.ToLower(strings.TrimSpace(state))) {
	case "wait for reply", "waiting for reply", "waiting for info", "needs info", "need more info", "incomplete":
		return "needs_info"
	case "in progress", "to be discussed", "reopened", "review", "in review", "planned", "backlog", "investigating", "under investigation", "to reproduce", "accepted", "confirmed":
		return "triaged"
	case "fixed", "verified", "released", "done", "resolved", "ready for test", "ready to test", "testing", "verification pending", "verification in progress", "without verification":
		return "resolved"
	case "duplicate":
		return "duplicate"
	case "cant reproduce", "cannot reproduce", "invalid", "declined", "rejected", "third party problem", "not an issue", "not a bug":
		return "na"
	}
	if closed {
		return "informative" // As Designed, Won't fix, Obsolete, Answered, Shelved …
	}
	return "submitted"
}

func (i jbIssue) submission(label, me string) db.PlatformSubmission {
	state := cmp.Or(i.state(), "Submitted")
	s := db.PlatformSubmission{
		Platform: "jb", ReportID: i.ID, Account: label, Title: i.Summary,
		Program: i.Project.Name, ProgramHandle: "jetbrains",
		State: state, Status: jbStatus(state, i.Resolved > 0), Severity: i.severity(),
		URL:         jbURL(i.ID),
		SubmittedAt: i.Created / 1000, LastActivityAt: i.Updated / 1000,
		Reporter: cmp.Or(i.Reporter.Login, me), Me: me,
	}
	s.NeedsAction = s.Status == "needs_info"
	for _, c := range i.Comments {
		if !c.Deleted && !strings.EqualFold(c.Author.Login, me) {
			s.CommentedAt = max(s.CommentedAt, c.Created/1000)
		}
	}
	return s
}

func jbURL(id string) string { return "https://youtrack.jetbrains.com/issue/" + url.PathEscape(id) }

// fetchJBSubmissions reads the issues that each JetBrains account reported.
func fetchJBSubmissions() ([]db.PlatformSubmission, int, error) {
	var out []db.PlatformSubmission
	var errs []error
	n, seen := 0, map[string]bool{}
	for _, a := range submissionsAccounts("jb") {
		if a.Token == "" || seen["tok:"+a.Token] {
			continue
		}
		seen["tok:"+a.Token] = true
		n++
		rows, err := jbAccountReports(a)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Label, err))
		}
		for _, r := range rows {
			if !seen[r.ReportID] {
				seen[r.ReportID] = true
				out = append(out, r)
			}
		}
	}
	return out, n, errors.Join(errs...)
}

func jbAccountReports(a accounts.Account) ([]db.PlatformSubmission, error) {
	me, err := jbLogin(a.Token)
	if err != nil {
		if status, detail := jbTrouble(err); status != "error" {
			return nil, errors.New(detail)
		}
		return nil, err
	}
	var out []db.PlatformSubmission
	for page := 0; page < 50; page++ {
		var issues []jbIssue
		if err := jbGet(a.Token, "issues", url.Values{
			"query": {"reporter: me sort by: created asc"}, "fields": {jbListFields},
			"$top": {strconv.Itoa(jbPage)}, "$skip": {strconv.Itoa(page * jbPage)},
		}, &issues); err != nil {
			return out, err
		}
		if len(issues) > 0 {
			jbFieldsLog.Do(func() {
				names := make([]string, 0, len(issues[0].Fields))
				for _, f := range issues[0].Fields {
					names = append(names, f.Name)
				}
				log.Printf("[submissions] jb report fields: %s", strings.Join(names, ","))
			})
		}
		for _, i := range issues {
			if i.ID != "" {
				out = append(out, i.submission(a.Label, me))
			}
		}
		if len(issues) < jbPage {
			return out, jbFollowMoved(a.Token, me, out)
		}
	}
	return out, nil
}

// jbFollowMoved looks for the stored reports that the list does not have. One that JetBrains
// moved to another product has a new number there, and still answers to its old one.
func jbFollowMoved(token, me string, listed []db.PlatformSubmission) error {
	stored, err := db.ListPlatformSubmissions()
	if err != nil {
		return err
	}
	asked := 0
	for _, s := range stored {
		if s.Platform != "jb" || !strings.EqualFold(s.Me, me) || asked == jbMovedLimit ||
			slices.ContainsFunc(listed, func(l db.PlatformSubmission) bool { return l.ReportID == s.ReportID }) {
			continue
		}
		asked++
		var i jbIssue
		err := jbGet(token, "issues/"+url.PathEscape(s.ReportID), url.Values{"fields": {"idReadable"}}, &i)
		var he *submissionsHTTPError
		switch {
		case errors.As(err, &he) && he.Status < 500 && he.Status != http.StatusTooManyRequests: // gone, or hidden from us: it stays as it was
			continue
		case err != nil:
			return err
		case i.ID != "" && i.ID != s.ReportID:
			if err := db.MoveReport("jb", s.ReportID, i.ID, jbURL(i.ID)); err != nil {
				return err
			}
		}
	}
	return nil
}

// jbReport is one report as an agent reads it.
type jbReport struct {
	Platform    string            `json:"platform"`
	ReportID    string            `json:"report_id"`
	URL         string            `json:"url"`
	Account     string            `json:"account"`
	Title       string            `json:"title"`
	Program     string            `json:"program"`
	State       string            `json:"state"`
	Status      string            `json:"status"`
	Severity    string            `json:"severity,omitempty"`
	SubmittedAt int64             `json:"submitted_at"`
	UpdatedAt   int64             `json:"last_activity_at"`
	Fields      map[string]string `json:"fields,omitempty"`
	Text        string            `json:"text"`
	Files       []string          `json:"files,omitempty"`
	Comments    []jbReportComment `json:"comments"`
}

type jbReportComment struct {
	By   string `json:"by"`
	Mine bool   `json:"mine,omitempty"`
	At   int64  `json:"at"`
	Text string `json:"text"`
}

// readJBReport reads one report with its text and comments, with the account that sent it.
func readJBReport(id string) (*jbReport, error) {
	site, ids := db.ReportNames(id, "jb")
	if site != "jb" {
		return nil, fmt.Errorf("%q is not a JetBrains report; give its number, like TW-90210, or its link", id)
	}
	id = strings.ToUpper(ids[0])
	accts := submissionsAccounts("jb")
	if len(accts) == 0 {
		return nil, errors.New("no JetBrains account is on. Add its YouTrack token in Settings, Platforms")
	}
	rows, err := db.ListPlatformSubmissions()
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(rows, func(s db.PlatformSubmission) bool { return s.Platform == "jb" && s.ReportID == id }); i >= 0 {
		if j := slices.IndexFunc(accts, func(a accounts.Account) bool { return a.Label == rows[i].Account }); j > 0 {
			accts = append([]accounts.Account{accts[j]}, accts...) // the one that sent it first
		}
	}
	var last error
	for _, a := range accts {
		me, err := jbLogin(a.Token)
		if err != nil {
			_, detail := jbTrouble(err)
			last = fmt.Errorf("%s: %s", a.Label, detail)
			continue
		}
		var i jbIssue
		if err := jbGet(a.Token, "issues/"+url.PathEscape(id), url.Values{"fields": {jbReadFields}}, &i); err != nil {
			var he *submissionsHTTPError
			if last = fmt.Errorf("%s: %w", a.Label, err); errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusForbidden) {
				last = fmt.Errorf("JetBrains shows %s to none of your accounts", id)
			}
			continue
		}
		s := i.submission(a.Label, me)
		out := &jbReport{
			Platform: "jb", ReportID: i.ID, URL: s.URL, Account: a.Label, Title: s.Title, Program: s.Program, State: s.State, Status: s.Status,
			Severity: s.Severity, SubmittedAt: s.SubmittedAt, UpdatedAt: s.LastActivityAt, Text: i.Description, Fields: map[string]string{}, Comments: []jbReportComment{},
		}
		for _, f := range i.Fields {
			if v := jbText(f.Value); v != "" {
				out.Fields[f.Name] = v
			}
		}
		for _, f := range i.Attachments {
			out.Files = append(out.Files, f.Name)
		}
		for _, c := range i.Comments {
			if !c.Deleted {
				out.Comments = append(out.Comments, jbReportComment{By: cmp.Or(c.Author.Name, c.Author.Login), Mine: strings.EqualFold(c.Author.Login, me), At: c.Created / 1000, Text: c.Text})
			}
		}
		return out, nil
	}
	return nil, last
}
