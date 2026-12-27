package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// One root cause is one report, and the second one is a duplicate. findSimilar looks
// through the own reports on the platform, HackerOne's disclosed ones and AutoAR's findings
// of the same program; which of the closest has the same root cause, the triage says. The
// lists are read once, the search in them can be repeated with a better title.
func findSimilar(ctx context.Context, f *db.Finding, in writeup.Input, hide func(string) string) func(writeup.Draft) writeup.Dedup {
	var out writeup.Dedup
	var others []writeup.Similar
	looked := func(where string, list []writeup.Similar, err error) {
		if err != nil {
			out.Failed = append(out.Failed, where+" ("+clipRunes(err.Error(), 120)+")")
			return
		}
		out.Looked = append(out.Looked, where)
		others = append(others, list...)
	}
	platform := accounts.Canonical(f.Platform)
	if f.Program != "" {
		list, err := ownReports(f, platform)
		looked("own reports", list, err)
		if platform == "h1" {
			list, err = h1Disclosed(ctx, f.Program)
			looked("disclosed reports on HackerOne", list, err)
		}
	}
	list, err := otherFindings(f)
	looked("findings in AutoAR", list, err)
	out.Done = len(out.Failed) == 0

	urls := []string{f.MatchedAt}
	for _, e := range in.Material.Exchanges {
		if e.Kind == writeup.KindExploit {
			urls = append(urls, e.URL)
		}
	}
	texts := map[string]string{}
	return func(d writeup.Draft) writeup.Dedup {
		found := out
		found.Near = writeup.Nearest(d.Title, d.Class, append(slices.Clone(d.Affected), urls...), others, 8)
		for i := range found.Near[:min(len(found.Near), 3)] {
			s := &found.Near[i]
			text, read := texts[s.Ref]
			if !read {
				text = h1ReportText(ctx, *s)
				texts[s.Ref] = text
			}
			s.Text = firstNonEmptyStr(text, s.Text)
		}
		for i := range found.Near { // every member and the AI read them
			s := &found.Near[i]
			s.Title, s.Text, s.URL = hide(s.Title), hide(s.Text), hide(s.URL)
		}
		return found
	}
}

// ownReports are the reports the team sent to the program, on any account.
func ownReports(f *db.Finding, platform string) ([]writeup.Similar, error) {
	list, err := db.ListPlatformSubmissions()
	if err != nil {
		return nil, err
	}
	var out []writeup.Similar
	synced := false
	for _, s := range list {
		synced = synced || accounts.Canonical(s.Platform) == platform
		if accounts.Canonical(s.Platform) != platform || !strings.EqualFold(s.ProgramHandle, f.Program) && !strings.EqualFold(s.Program, f.Program) || isReportOf(f, s.ReportID, s.URL) {
			continue
		}
		out = append(out, writeup.Similar{Ref: s.Platform + " " + s.ReportID, Title: s.Title, State: firstNonEmptyStr(s.State, s.Status), URL: s.URL, From: "own report", Text: s.Weakness, Filed: true})
	}
	if !synced && len(submissionsAccounts(platform)) == 0 && (platform == "h1" || platform == "bc" || platform == "ywh" || platform == "it") {
		return nil, fmt.Errorf("no account of the platform is connected")
	}
	return out, nil
}

// isReportOf tells whether a platform's report is the finding's own.
func isReportOf(f *db.Finding, id, link string) bool {
	ref := strings.TrimRight(strings.TrimSpace(f.ReportRef), "/")
	_, ids := db.ReportNames(ref, f.Platform)
	return ref != "" && (ref == id || strings.EqualFold(ref, strings.TrimRight(link, "/")) || id != "" && slices.Contains(ids, strings.ToLower(id)))
}

// findingPages reads the findings of a filter page by page, until there are max.
func findingPages(filter db.FindingFilter, max int) ([]*db.Finding, error) {
	var list []*db.Finding
	for total := 1; len(list) < total && len(list) < max; filter.Offset = len(list) {
		some, n, err := db.ListFindings(filter)
		if err != nil {
			return nil, err
		}
		if len(some) == 0 {
			break
		}
		list, total = append(list, some...), n
	}
	return list, nil
}

func otherFindings(f *db.Finding) ([]writeup.Similar, error) {
	// Every member reads the result, but not the findings of private scans.
	filter := db.FindingFilter{Program: f.Program, Limit: 500, ExcludePrivate: !db.FindingIsPrivate(f.ID)}
	if f.Program == "" {
		if filter.Target = f.Host; filter.Target == "" {
			return nil, nil
		}
	}
	list, err := findingPages(filter, 20_000)
	if err != nil {
		return nil, err
	}
	list = slices.DeleteFunc(list, func(o *db.Finding) bool { return o.Platform != f.Platform && f.Platform != "" && o.Platform != "" })
	own, has := len(list), map[int64]bool{}
	for _, o := range list {
		has[o.ID] = true
	}
	// The same host often stands under a second name, also on another platform.
	if host := db.NormalizeTarget(f.Host); f.Program != "" && huntOneOwner(host) {
		there, err := findingPages(db.FindingFilter{Hosts: []string{host}, Limit: 500, ExcludePrivate: filter.ExcludePrivate}, 20_000)
		if err != nil {
			return nil, err
		}
		list = append(list, slices.DeleteFunc(there, func(o *db.Finding) bool { return has[o.ID] })...)
	}
	var out []writeup.Similar
	for i, o := range list {
		if o.ID == f.ID || o.BugStatus == "false_positive" || o.BugStatus == "ignored" {
			continue
		}
		filed := o.ReportState != "none" && o.ReportState != "ready"
		if o.Module == "platform-report" && filed && o.ReportRef != "" && isReportOf(f, "", o.ReportRef) {
			continue
		}
		s := writeup.Similar{Ref: "finding " + strconv.FormatInt(o.ID, 10), Finding: o.ID, Title: o.Title, State: o.ReportState, URL: o.ReportRef, From: "finding in AutoAR", Filed: filed,
			Text: strings.TrimSpace(o.MatchedAt + " " + o.Short)}
		if s.State == "none" {
			s.State = "not submitted"
		}
		if i >= own { // what was written about it stays with its program
			s.From, s.Text = "finding in AutoAR under another program", o.MatchedAt
		}
		out = append(out, s)
	}
	return out, nil
}

var (
	h1DisclosedMu    sync.Mutex
	h1DisclosedCache = map[string]h1DisclosedEntry{}
)

type h1DisclosedEntry struct {
	list []writeup.Similar
	at   time.Time
}

func h1Header(a accounts.Account) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Token)))
	return h
}

// h1Disclosed are the program's disclosed reports, the newest 200.
func h1Disclosed(ctx context.Context, handle string) ([]writeup.Similar, error) {
	if !validProgramHandle(handle) {
		return nil, fmt.Errorf("unknown program")
	}
	key := strings.ToLower(handle)
	h1DisclosedMu.Lock()
	kept, ok := h1DisclosedCache[key]
	h1DisclosedMu.Unlock()
	if ok && time.Since(kept.at) < 6*time.Hour {
		return kept.list, nil
	}
	err := fmt.Errorf("no HackerOne account is connected")
	for _, a := range submissionsAccounts("h1") {
		if a.Username == "" || a.Token == "" {
			continue
		}
		var list []writeup.Similar
		for page := 1; page <= 2; page++ {
			q := url.Values{"queryString": {"team:" + handle + " AND disclosed:true"}, "page[size]": {"100"}, "page[number]": {strconv.Itoa(page)}}
			var doc struct {
				Data []struct {
					ID         any            `json:"id"`
					Attributes map[string]any `json:"attributes"`
				} `json:"data"`
			}
			if err = submissionsGetJSON(submissionsH1Base+"/v1/hackers/hacktivity?"+q.Encode(), h1Header(a), &doc); err != nil {
				break
			}
			for _, r := range doc.Data {
				str := func(k string) string { s, _ := r.Attributes[k].(string); return s }
				if title := str("title"); title != "" {
					id := strings.TrimSuffix(fmt.Sprintf("%.0f", toFloat(r.ID)), ".0")
					if s, isText := r.ID.(string); isText {
						id = s
					}
					list = append(list, writeup.Similar{Ref: "h1 " + id, Title: title, State: firstNonEmptyStr(str("substate"), "disclosed"), From: "disclosed report", Filed: true,
						URL: firstNonEmptyStr(str("url"), "https://hackerone.com/reports/"+url.PathEscape(id)), Text: str("cwe")})
				}
			}
			if len(doc.Data) < 100 {
				break
			}
		}
		if err == nil {
			h1DisclosedMu.Lock()
			h1DisclosedCache[key] = h1DisclosedEntry{list, time.Now()}
			h1DisclosedMu.Unlock()
			return list, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, err
}

func toFloat(v any) float64 { f, _ := v.(float64); return f }

// h1ReportText is what a report on HackerOne says, as far as the own account may read it.
func h1ReportText(ctx context.Context, s writeup.Similar) string {
	id, ok := strings.CutPrefix(s.Ref, "h1 ")
	if _, err := strconv.ParseInt(id, 10, 64); !ok || err != nil {
		return ""
	}
	for _, a := range submissionsAccounts("h1") {
		if a.Username == "" || a.Token == "" || ctx.Err() != nil {
			continue
		}
		var doc struct {
			Data h1ReportDoc `json:"data"`
		}
		if submissionsGetJSON(submissionsH1Base+"/v1/hackers/reports/"+id, h1Header(a), &doc) == nil {
			if text := h1Str(doc.Data.Attributes, "vulnerability_information"); text != "" {
				return clipRunes(text, 900)
			}
		}
	}
	return ""
}

// withDuplicateNote keeps the result of the duplicate check in the finding's notes.
func withDuplicateNote(notes string, dup writeup.Dedup, now time.Time) string {
	var lines []string
	for _, line := range strings.Split(notes, "\n") {
		if !strings.HasPrefix(line, writeupNotesLine) {
			lines = append(lines, line)
		}
	}
	text := writeupNotesLine + now.UTC().Format("2006-01-02") + ": "
	switch {
	case dup.Same != nil:
		text += "same root cause as " + dup.Same.Name()
		if dup.Same.State != "" {
			text += ", " + dup.Same.State
		}
		if dup.Same.URL != "" {
			text += ", " + dup.Same.URL
		}
		if dup.Same.Why != "" {
			text += ". " + dup.Same.Why
		}
	case !dup.Done:
		text += "not complete, " + strings.Join(dup.Failed, ", ") + "."
	default:
		text += "no report with the same root cause in " + strings.Join(dup.Looked, ", ") + "."
	}
	return strings.TrimSpace(strings.TrimSpace(strings.Join(lines, "\n")) + "\n" + strings.Join(strings.Fields(text), " "))
}
