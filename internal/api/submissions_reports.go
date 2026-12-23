package api

// HackerOne's list of my reports leaves two things out: who else is on a report, and the
// reports a teammate sent and shares with me. Both are in the single report, which is read
// here when something happened in it, the teammates' first.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	h1ReportsPerSync = 100            // a first run over all reports takes some hours, and disturbs nobody
	h1PeopleAgain    = 24 * 3600      // an open report is asked again after this, whatever its dates say
	h1ClosedAgain    = 12 * 3600      // a teammate's report that is closed
	h1HiddenAgain    = 24 * time.Hour // one HackerOne did not show us
	h1BrokenAgain    = time.Hour      // one it had trouble with
	h1TroubleInARow  = 3              // then the trouble is HackerOne's, not the report's
	h1ManyRequests   = http.StatusTooManyRequests
)

var (
	submissionsH1Pause = time.Second            // between two reports; a seam for tests
	h1NotBefore        = map[string]time.Time{} // reports to leave alone for a while; only the running sync touches it
	h1ReportNumber     = regexp.MustCompile(`^[0-9]{4,12}$`)
)

// h1List is what the lists of the HackerOne accounts said in this sync.
type h1List struct {
	reports map[string]bool // that are in one
	read    map[string]bool // by the account's label: whether its list was read to the end
}

type h1Account struct {
	label, user string
	head        http.Header
}

func (a h1Account) get(path string, out any) error {
	return submissionsGetJSON(submissionsH1Base+path, a.head.Clone(), out)
}

func h1Accounts() []h1Account {
	var out []h1Account
	seen := map[string]bool{}
	for _, a := range submissionsAccounts("h1") {
		if a.Username == "" || a.Token == "" || seen[a.Username] {
			continue
		}
		seen[a.Username] = true
		h := http.Header{}
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Token)))
		out = append(out, h1Account{label: a.Label, user: a.Username, head: h})
	}
	return out
}

// h1Wanted lists the reports to read now: teammates' reports that a bounty of ours names or a
// finding has a link to, then the ones whose people are not known or can have changed.
func h1Wanted(rows []db.PlatformSubmission, linked map[string][]int64, earned []string, list h1List, now int64) (wanted []string, shared map[string]bool) {
	shared = map[string]bool{}
	known := map[string]bool{}
	var rest []string
	for _, r := range rows {
		if r.Platform != "h1" {
			continue
		}
		known[r.ReportID] = true
		read, ours := list.read[r.Account]
		switch {
		case !list.reports[r.ReportID] && ours && !read: // it can be in the part we do not have
		case !list.reports[r.ReportID]: // somebody else sent it
			if r.Open() || r.SyncedAt < now-h1ClosedAgain {
				shared[r.ReportID] = true
			}
		case r.PeopleReadAt == 0, r.PeopleReadAt < r.LastActivityAt, r.Open() && r.PeopleReadAt < now-h1PeopleAgain:
			rest = append(rest, r.ReportID)
		}
	}
	for _, id := range slices.AppendSeq(slices.Clone(earned), maps.Keys(linked)) {
		if !known[id] && h1ReportNumber.MatchString(id) {
			shared[id] = true
		}
	}
	for id := range shared {
		wanted = append(wanted, id)
	}
	slices.Sort(wanted)
	return append(wanted, rest...), shared
}

// readH1Reports reads the reports h1Wanted lists and returns what is new in the ones the
// list does not have. An account that fails is left out.
func readH1Reports(list h1List) ([]db.SubmissionChange, error) {
	accts := h1Accounts()
	if len(accts) == 0 {
		return nil, nil
	}
	rows, err := db.ListPlatformSubmissions()
	if err != nil {
		return nil, err
	}
	linked, err := db.LinkedReports("h1")
	if err != nil {
		return nil, err
	}
	earned, err := h1Earned(accts, list.reports)
	if err != nil {
		return nil, err
	}
	wanted, shared := h1Wanted(rows, linked, earned, list, time.Now().UTC().Unix())
	wanted = slices.DeleteFunc(wanted, func(id string) bool { return time.Now().Before(h1NotBefore[id]) })
	if len(wanted) == 0 {
		return nil, nil
	}
	own := map[string][]string{} // by username: that, and the name HackerOne has for the account
	accts = slices.DeleteFunc(accts, func(a h1Account) bool {
		var me struct {
			Data h1ReportDoc `json:"data"`
		}
		if err = a.get("/v1/hackers/me", &me); err != nil {
			log.Printf("[submissions] h1: %s: %v", a.label, err)
			return true
		}
		own[a.user] = []string{a.user, h1Str(me.Data.Attributes, "username")}
		return false
	})
	if len(accts) == 0 {
		return nil, err
	}
	var changes []db.SubmissionChange
	trouble := 0
	for i, id := range wanted {
		if i == h1ReportsPerSync {
			log.Printf("[submissions] h1: %d reports are left for the next sync", len(wanted)-i)
			break
		}
		if i > 0 {
			time.Sleep(submissionsH1Pause)
		}
		doc, acct, err := h1Report(accts, id)
		if err != nil {
			var he *submissionsHTTPError
			errors.As(err, &he)
			switch {
			case he != nil && he.Status == h1ManyRequests: // the next sync goes on from here
				return changes, err
			case he != nil && he.Status < 500:
				h1NotBefore[id] = time.Now().Add(h1HiddenAgain)
			default:
				h1NotBefore[id] = time.Now().Add(h1BrokenAgain)
				if trouble++; trouble == h1TroubleInARow {
					return changes, err
				}
			}
			continue
		}
		trouble = 0
		if shared[id] {
			s := h1Submission(doc, acct.label)
			s.Me = firstStr(own[acct.user][1], acct.user)
			news, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{s})
			if err != nil {
				return changes, err
			}
			changes = append(changes, news...)
		}
		if _, err := db.SetSubmissionPeople("h1", id, h1People(doc, own[acct.user])); err != nil {
			return changes, err
		}
	}
	return changes, nil
}

// h1Earned lists the reports that our bounties are for and that are not in the lists: those
// a teammate sent and shares with us. No list has the ones without a bounty. An account that
// fails is left out; an error means that HackerOne is busy.
func h1Earned(accts []h1Account, listed map[string]bool) ([]string, error) {
	var out []string
	for _, a := range accts {
		path := "/v1/hackers/payments/earnings?page%5Bsize%5D=100&page%5Bnumber%5D="
		for page := 1; page <= 50; page++ {
			var doc struct {
				Data []h1ReportDoc `json:"data"`
			}
			if err := a.get(path+strconv.Itoa(page), &doc); err != nil {
				var he *submissionsHTTPError
				if errors.As(err, &he) && he.Status == h1ManyRequests {
					return nil, err
				}
				log.Printf("[submissions] h1: %s: earnings: %v", a.label, err)
				break
			}
			for _, d := range doc.Data {
				var bounty, report h1ReportDoc
				if d.Type != "earning-bounty-earned" { // a retest is of somebody else's report
					continue
				}
				_ = json.Unmarshal(d.Relations["bounty"].Data, &bounty)
				_ = json.Unmarshal(bounty.Relations["report"].Data, &report)
				if report.ID != "" && !listed[report.ID] && !slices.Contains(out, report.ID) {
					out = append(out, report.ID)
				}
			}
			if len(doc.Data) < 100 {
				break
			}
		}
	}
	return out, nil
}

// h1Report reads one report with the first account that may see it.
func h1Report(accts []h1Account, id string) (doc h1ReportDoc, by h1Account, err error) {
	for _, a := range accts {
		var one struct {
			Data h1ReportDoc `json:"data"`
		}
		if err = a.get("/v1/hackers/reports/"+url.PathEscape(id), &one); err == nil {
			if one.Data.ID != id {
				return doc, a, &submissionsHTTPError{Status: http.StatusNotFound}
			}
			return one.Data, a, nil
		}
		var he *submissionsHTTPError
		if !errors.As(err, &he) || he.Status == h1ManyRequests || he.Status >= 500 {
			break
		}
	}
	return doc, by, err
}

type h1Activity struct {
	Type       string `json:"type"`
	Attributes struct {
		At string `json:"created_at"`
	} `json:"attributes"`
	Relations map[string]h1Rel `json:"relationships"`
}

// h1People are the usernames on a report other than ours: who sent it, and who accepted an
// invitation to it.
func h1People(d h1ReportDoc, ours []string) []string {
	var out []string
	add := func(name string) {
		same := func(n string) bool { return strings.EqualFold(n, name) }
		if name != "" && !slices.ContainsFunc(ours, same) && !slices.ContainsFunc(out, same) {
			out = append(out, name)
		}
	}
	add(h1Str(h1RelAttrs(d, "reporter"), "username"))
	var events []h1Activity
	if r, ok := d.Relations["activities"]; ok {
		_ = json.Unmarshal(r.Data, &events)
	}
	slices.SortStableFunc(events, func(a, b h1Activity) int { return strings.Compare(a.Attributes.At, b.Attributes.At) })
	for _, e := range events {
		if e.Type == "activity-report-collaborator-joined" {
			add(h1Str(h1RelAttrs(h1ReportDoc{Relations: e.Relations}, "actor"), "username"))
		}
	}
	return out
}
