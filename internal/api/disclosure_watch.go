package api

import (
	"cmp"
	"context"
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
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// The watch for disclosed reports. HackerOne tells nobody when a program makes a report
// public, to everybody or only to its own hunters. This asks for what was disclosed in the
// last two weeks, once for each connected account, because a private program shows its
// reports only to those it invited, and tells of the new ones on the bell and on Discord.

const (
	disclosureStoreKey = "H1_DISCLOSURE_WATCH"
	// How far back a look goes. A report shows up in the list some time after its date.
	disclosureWindow    = 14 * 24 * time.Hour
	disclosureMost      = 500 // of one look, for each account
	disclosureKeep      = 50  // the last ones, for whoever asks
	disclosureGroupOver = 5   // more than these are told in one message
	disclosureGroupList = 15

	// HackerOne gives at most 50 rows on the first page and at most 10 on every later one,
	// whatever the request says. So the pages after the first are those of size 10.
	h1FirstPage = 50
	h1NextPages = 10
)

// h1Disclosure is one report that a program disclosed.
type h1Disclosure struct {
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	Program     string  `json:"program"` // its handle
	ProgramName string  `json:"program_name,omitempty"`
	Reporter    string  `json:"reporter,omitempty"`
	Severity    string  `json:"severity,omitempty"`
	Weakness    string  `json:"weakness,omitempty"`
	State       string  `json:"state,omitempty"`
	Bounty      float64 `json:"bounty,omitempty"`
	URL         string  `json:"url"`
	DisclosedAt int64   `json:"disclosed_at,omitempty"`
}

type disclosureStore struct {
	LastLook int64            `json:"last_look"` // the last one that worked
	Seen     map[string]int64 `json:"seen"`      // report id and when it was last in the list
	Recent   []h1Disclosure   `json:"recent"`    // of the watched programs, the newest first
}

var (
	disclosureMu  sync.Mutex // one look at a time
	disclosureErr struct {   // why the last look failed or was not complete
		sync.Mutex
		text string
	}
	disclosureNow     = time.Now
	disclosureBell    = db.CreateNotification
	disclosureDiscord = func(card utils.DiscordCard) { utils.TellDiscord("disclosures", card) }
	// disclosurePrograms is the HackerOne programs of the own accounts.
	disclosurePrograms = func() []ProgramSummary {
		payload, _ := loadProgramsCache()
		return slices.DeleteFunc(payload.Programs, func(p ProgramSummary) bool { return p.Platform != "h1" })
	}
)

// h1DisclosedReports are the disclosed reports that one account sees, those with the
// latest activity first. where narrows them down in HackerOne's own search language.
func h1DisclosedReports(ctx context.Context, a h1Account, where string, most int) ([]h1Disclosure, error) {
	var out []h1Disclosure
	had := map[string]bool{}
	for page, size := 1, h1FirstPage; ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q := url.Values{"queryString": {"disclosed:true AND " + where}, "page[size]": {strconv.Itoa(size)}, "page[number]": {strconv.Itoa(page)}}
		var doc struct {
			Data []struct {
				ID         json.RawMessage `json:"id"` // a number today, text in their other lists
				Attributes map[string]any  `json:"attributes"`
				Relations  map[string]struct {
					Data struct {
						Attributes map[string]any `json:"attributes"`
					} `json:"data"`
				} `json:"relationships"`
			} `json:"data"`
		}
		if err := a.get("/v1/hackers/hacktivity?"+q.Encode(), &doc); err != nil {
			return nil, err
		}
		for _, r := range doc.Data {
			text := func(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
			program := r.Relations["program"].Data.Attributes
			d := h1Disclosure{ID: strings.Trim(string(r.ID), `"`), Title: text(r.Attributes, "title"), Program: text(program, "handle"), ProgramName: text(program, "name"),
				Reporter: text(r.Relations["reporter"].Data.Attributes, "username"), Severity: strings.ToLower(text(r.Attributes, "severity_rating")),
				Weakness: text(r.Attributes, "cwe"), State: text(r.Attributes, "substate"), Bounty: toFloat(r.Attributes["total_awarded_amount"]),
				DisclosedAt: unixOf(text(r.Attributes, "disclosed_at"))}
			// Some old ones have no title: there is nothing to read in them.
			if _, err := strconv.ParseUint(d.ID, 10, 64); err != nil || d.Title == "" || had[d.ID] {
				continue
			}
			had[d.ID] = true
			d.URL = "https://hackerone.com/reports/" + d.ID
			out = append(out, d)
		}
		if len(doc.Data) < size || len(out) >= most {
			return out[:min(len(out), most)], nil
		}
		if size == h1FirstPage {
			page, size = h1FirstPage/h1NextPages, h1NextPages
		}
	}
}

// h1DisclosedToUs is h1DisclosedReports for all accounts together. An account that failed
// is named in the error, beside what the others saw.
func h1DisclosedToUs(ctx context.Context, where string, most int) ([]h1Disclosure, error) {
	accts := h1Accounts()
	if len(accts) == 0 {
		return nil, errors.New("no HackerOne account is connected")
	}
	var all []h1Disclosure
	var failed []string
	worked := false
	for _, a := range accts {
		list, err := h1DisclosedReports(ctx, a, where, most)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", firstNonEmptyStr(a.label, a.user), err))
			continue
		}
		worked = true
		for _, d := range list {
			if !slices.ContainsFunc(all, func(o h1Disclosure) bool { return o.ID == d.ID }) {
				all = append(all, d)
			}
		}
	}
	if len(failed) == 0 {
		return all, nil
	}
	err := errors.New("HackerOne did not answer for " + strings.Join(failed, ", "))
	if !worked {
		return nil, err
	}
	return all, &h1PartlyError{err}
}

// h1PartlyError says that some of the accounts failed and others did not.
type h1PartlyError struct{ error }

func isH1Partly(err error) bool {
	var some *h1PartlyError
	return errors.As(err, &some)
}

func disclosureWatchOn() bool { return settingOn("DISCLOSURE_WATCH") }

// StartDisclosureWatch looks for new disclosed reports as long as AutoAR runs.
func StartDisclosureWatch() {
	go func() {
		defer utils.RecoverPanic("disclosure-watch")
		time.Sleep(3 * time.Minute) // the list of programs comes first
		for {
			utils.GuardedRun("disclosure-watch:look", func() {
				if disclosureWatchOn() && len(h1Accounts()) > 0 {
					if err := disclosureLook(context.Background()); err != nil {
						log.Printf("[disclosures] %v", err)
					}
				}
			})
			sleepInterval(func() time.Duration {
				d, _ := time.ParseDuration(settingValue("DISCLOSURE_WATCH_INTERVAL"))
				return d
			})
		}
	}()
}

// disclosureWatched tells which programs count: the private ones, those with a report of
// yours too, or every program of HackerOne.
func disclosureWatched() (func(handle string) bool, error) {
	which := settingValue("DISCLOSURE_WATCH_PROGRAMS")
	if which == "all" {
		return func(string) bool { return true }, nil
	}
	programs := disclosurePrograms()
	if len(programs) == 0 {
		return nil, errors.New("the list of your HackerOne programs is not there yet")
	}
	ours := map[string]bool{}
	for _, p := range programs {
		if p.State != "" && p.State != "public_mode" {
			ours[strings.ToLower(p.Handle)] = true
		}
	}
	if which == "reported" {
		reports, err := db.ListPlatformSubmissions()
		if err != nil {
			return nil, fmt.Errorf("your reports could not be read: %w", err)
		}
		for _, r := range reports {
			if accounts.Canonical(r.Platform) == "h1" && r.ProgramHandle != "" {
				ours[strings.ToLower(r.ProgramHandle)] = true
			}
		}
	}
	return func(handle string) bool { return ours[strings.ToLower(handle)] }, nil
}

func loadDisclosures() (disclosureStore, error) {
	st := disclosureStore{}
	raw, err := db.GetSetting(disclosureStoreKey)
	if err != nil {
		return st, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			st = disclosureStore{} // as before the first look: it tells of nothing old
		}
	}
	if st.Seen == nil {
		st.Seen = map[string]int64{}
	}
	return st, nil
}

// disclosureLook looks once. The first look only learns what there is already. A report
// counts as told once it is on the bell, so that one that could not be told comes again.
func disclosureLook(ctx context.Context) (err error) {
	disclosureMu.Lock()
	defer disclosureMu.Unlock()
	defer func() {
		disclosureErr.Lock()
		disclosureErr.text = ""
		if err != nil {
			disclosureErr.text = err.Error()
		}
		disclosureErr.Unlock()
	}()
	watched, err := disclosureWatched()
	if err != nil {
		return err
	}
	st, err := loadDisclosures()
	if err != nil {
		return err
	}
	now := disclosureNow().UTC()
	found, partly := h1DisclosedToUs(ctx, "disclosed_at:>="+now.Add(-disclosureWindow).Format(time.DateOnly), disclosureMost)
	if partly != nil && !isH1Partly(partly) {
		return partly
	}
	first := st.LastLook == 0
	var news []h1Disclosure
	for _, d := range found {
		// Those of other programs are kept too: with more programs to watch, only what
		// comes from then on is news.
		_, seen := st.Seen[d.ID]
		st.Seen[d.ID] = now.Unix()
		if !seen && watched(d.Program) {
			news = append(news, d)
		}
	}
	slices.SortStableFunc(news, func(a, b h1Disclosure) int { return cmp.Compare(b.DisclosedAt, a.DisclosedAt) })
	for id, at := range st.Seen {
		if at < now.Add(-2*disclosureWindow).Unix() {
			delete(st.Seen, id)
		}
	}
	st.LastLook = now.Unix()
	told := news
	var cards []utils.DiscordCard
	var untold error
	if !first {
		told = nil
		for _, n := range disclosureNews(news) {
			if untold == nil {
				untold = disclosureBell(n.bell)
			}
			if untold == nil {
				told, cards = append(told, n.of...), append(cards, n.card)
				continue
			}
			for _, d := range n.of {
				delete(st.Seen, d.ID)
			}
		}
	}
	st.Recent = append(slices.Clone(told), st.Recent...)
	st.Recent = st.Recent[:min(len(st.Recent), disclosureKeep)]
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := db.SetSetting(disclosureStoreKey, string(raw)); err != nil {
		return err
	}
	for _, c := range cards {
		disclosureDiscord(c)
	}
	if untold != nil {
		return fmt.Errorf("some new ones could not be told and come again: %w", untold)
	}
	return partly
}

func (d h1Disclosure) programTitle() string { return firstNonEmptyStr(d.ProgramName, d.Program) }

func (d h1Disclosure) programPage() string {
	return "/assets?" + url.Values{"tab": {"programs"}, "platform": {"h1"}, "handle": {d.Program}}.Encode()
}

// disclosureMessage is what the bell and Discord say of some reports.
type disclosureMessage struct {
	of   []h1Disclosure
	bell db.Notification
	card utils.DiscordCard
}

// disclosureNews makes one message for each report, or one for all of them when there are
// many. Titles and names are other people's text.
func disclosureNews(news []h1Disclosure) (out []disclosureMessage) {
	if len(news) <= disclosureGroupOver {
		for _, d := range news {
			facts := []utils.DiscordField{{Name: "Program", Value: utils.DiscordEscapeTrunc(d.programTitle(), 100)}}
			short := []string{}
			add := func(name, v string) {
				if v != "" {
					facts, short = append(facts, utils.DiscordField{Name: name, Value: utils.DiscordEscapeTrunc(v, 100)}), append(short, clipRunes(v, 100))
				}
			}
			add("Severity", d.Severity)
			add("Weakness", d.Weakness)
			if d.Bounty > 0 {
				add("Bounty", strconv.FormatFloat(d.Bounty, 'f', -1, 64))
			}
			add("Reporter", d.Reporter)
			out = append(out, disclosureMessage{of: []h1Disclosure{d},
				bell: db.Notification{Kind: "disclosure", Title: clipRunes(d.programTitle(), 100) + " disclosed: " + clipRunes(d.Title, 200),
					Body: strings.Join(short, " · "), Link: d.programPage()},
				card: utils.DiscordCard{Title: utils.DiscordEscapeTrunc(d.Title, 200), URL: d.URL, Level: "info", Text: "A report was disclosed.", Fields: facts}})
		}
		return out
	}
	title := fmt.Sprintf("%d reports were disclosed", len(news))
	var names, lines []string
	for _, d := range news {
		if n := clipRunes(d.programTitle(), 60); !slices.Contains(names, n) {
			names = append(names, n)
		}
		if len(lines) < disclosureGroupList {
			lines = append(lines, fmt.Sprintf("- **%s** %s <%s>", utils.DiscordEscapeTrunc(d.programTitle(), 60), utils.DiscordEscapeTrunc(d.Title, 120), d.URL))
		}
	}
	if more := len(news) - len(lines); more > 0 {
		lines = append(lines, fmt.Sprintf("- and %d more", more))
	}
	return []disclosureMessage{{of: news,
		bell: db.Notification{Kind: "disclosure", Title: title, Body: clipRunes(strings.Join(names, ", "), 200), Link: "/assets?tab=programs"},
		card: utils.DiscordCard{Title: title, Level: "info", Text: strings.Join(lines, "\n")}}}
}

// GET /api/scope/disclosures: what the watch for disclosed reports does and the last ones it
// found. With handle: the disclosed reports of that HackerOne program, asked for now.
func apiDisclosures(c *gin.Context) {
	if handle := strings.TrimSpace(c.Query("handle")); handle != "" {
		if p := strings.TrimSpace(c.Query("platform")); p != "" && accounts.Canonical(p) != "h1" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "only HackerOne has a list of disclosed reports that AutoAR can read"})
			return
		}
		if !validProgramHandle(handle) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "handle is not that of a program"})
			return
		}
		list, err := h1Disclosed(c.Request.Context(), handle)
		problem := ""
		if isH1Partly(err) {
			problem = err.Error()
		} else if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"handle": handle, "problem": problem, "total": len(list), "reports": append([]h1Disclosure{}, list...)})
		return
	}
	st, err := loadDisclosures()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the watch could not be read"})
		return
	}
	disclosureErr.Lock()
	problem := disclosureErr.text
	disclosureErr.Unlock()
	if len(h1Accounts()) == 0 {
		problem = "no HackerOne account is connected"
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled": disclosureWatchOn(), "programs": settingValue("DISCLOSURE_WATCH_PROGRAMS"), "interval": settingValue("DISCLOSURE_WATCH_INTERVAL"),
		"last_look": st.LastLook, "problem": problem, "total": len(st.Recent), "reports": append([]h1Disclosure{}, st.Recent...),
	})
}
