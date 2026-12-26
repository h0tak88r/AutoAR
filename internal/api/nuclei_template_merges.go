package api

// What was merged into nuclei-templates, read from GitHub.
//
// The template index alone does not show a merge: a template that was open as a
// pull request keeps the created_at it had then, so once merged it lies below the
// watermark of the watch, and the index can be a day behind the repository.
// The repository itself keeps a list of the templates added since its last release
// (.new-additions), and a bot commits it within minutes of every merge. The commits
// of that one file say what was added and when, for one API request per look. The
// repository's other commits would need a request each, and most of them only sign
// or rate thousands of old templates.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
)

const (
	nucleiAdditionsFile = ".new-additions"
	// nucleiWatchMergedKey holds the newest addition that was handled: its time
	// and its path. Without a path it is only where the watch started.
	nucleiWatchMergedKey = "nuclei_templates_last_merged"
)

// nucleiWatchMergedWindow is how far back the first look goes (a var for tests).
var nucleiWatchMergedWindow = 7 * 24 * time.Hour

// templateAddition is one template that was added to the main branch.
type templateAddition struct {
	Path string
	At   time.Time
}

// String is how the setting stores it.
func (a templateAddition) String() string {
	if a.At.IsZero() {
		return ""
	}
	return strings.TrimSpace(a.At.UTC().Format(time.RFC3339) + " " + a.Path)
}

func nucleiWatchLastMerged() templateAddition {
	v, _ := db.GetSetting(nucleiWatchMergedKey)
	at, p, _ := strings.Cut(v, " ")
	t, _ := time.Parse(time.RFC3339, at)
	return templateAddition{Path: p, At: t}
}

func nucleiWatchSaveMerged(a templateAddition) {
	if had, _ := db.GetSetting(nucleiWatchMergedKey); a.String() != had && !a.At.IsZero() {
		_ = db.SetSetting(nucleiWatchMergedKey, a.String())
	}
}

// nucleiTplAt reads a file of nuclei-templates as it was in a commit. Unlike the
// address of a branch, that of a commit never gives an old answer from a cache.
func nucleiTplAt(commit, file string) (raw string, status int, err error) {
	b, status, err := cveRadarHTTPStatus(strings.TrimSuffix(nucleiTplRawBase, "main")+commit+"/"+file, nil)
	return string(b), status, err
}

// nucleiAddedByCommit keeps what a commit added to the list; commits never change.
var nucleiAddedByCommit sync.Map

// nucleiAddedBy lists the templates a commit added to the list of its parent.
func nucleiAddedBy(commit, parent string) ([]string, error) {
	if v, ok := nucleiAddedByCommit.Load(commit); ok {
		return v.([]string), nil
	}
	before, _, err := nucleiTplAt(parent, nucleiAdditionsFile)
	if err != nil {
		return nil, err
	}
	after, _, err := nucleiTplAt(commit, nucleiAdditionsFile)
	if err != nil {
		return nil, err
	}
	had := map[string]bool{}
	for _, p := range strings.Fields(before) {
		had[p] = true
	}
	var added []string
	for _, p := range strings.Fields(after) {
		if !had[p] && isTemplateFile(p) && nucleiSafeURIRE.MatchString(p) && filepath.IsLocal(p) {
			added = append(added, p)
		}
	}
	nucleiAddedByCommit.Store(commit, added)
	return added, nil
}

// nucleiAdditionsSince lists what was added after a time, oldest first, and the
// newest commit of the list.
func nucleiAdditionsSince(since time.Time) (adds []templateAddition, head string, err error) {
	type commit struct {
		SHA     string `json:"sha"`
		Parents []struct {
			SHA string `json:"sha"`
		} `json:"parents"`
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	const perPage, maxPages = 100, 20
	var commits []commit // newest first
	had := map[string]bool{}
	q := url.Values{"path": {nucleiAdditionsFile}, "per_page": {strconv.Itoa(perPage)}, "since": {since.UTC().Format(time.RFC3339)}}
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		body, err := cveRadarGitHubGet(nucleiTplRepoAPI + "/commits?" + q.Encode())
		if err != nil {
			return nil, "", err
		}
		var list []commit
		if err := json.Unmarshal(body, &list); err != nil {
			return nil, "", fmt.Errorf("decode the commits of nuclei-templates: %w", err)
		}
		for _, c := range list {
			if !had[c.SHA] { // a merge in between moves the last ones to the next page
				had[c.SHA] = true
				commits = append(commits, c)
			}
		}
		if len(list) < perPage {
			break
		}
		if page == maxPages {
			logger.GetLogger().Infof("[NUCLEI-WATCH] more than %d merges since %s: older ones are skipped", perPage*maxPages, since.UTC().Format(time.RFC3339))
			break
		}
	}
	for i := len(commits) - 1; i >= 0; i-- {
		c := commits[i]
		if !c.Commit.Committer.Date.After(since) || len(c.Parents) == 0 {
			continue
		}
		paths, err := nucleiAddedBy(c.SHA, c.Parents[0].SHA)
		if err != nil {
			return nil, "", err
		}
		for _, p := range paths {
			adds = append(adds, templateAddition{Path: p, At: c.Commit.Committer.Date})
		}
		head = c.SHA
	}
	return adds, head, nil
}

// nucleiWatchMerged returns the templates merged since the last look that were
// not handled as merged yet, and the newest addition GitHub lists.
func nucleiWatchMerged(seen map[string]int64) (merged []pdcpTemplate, newest templateAddition, err error) {
	last := nucleiWatchLastMerged()
	if last.At.IsZero() {
		// Kept at once: templates can wait for days for their sweep, and would drop
		// out of a window that moves on with the clock.
		last.At = time.Now().Add(-nucleiWatchMergedWindow)
		nucleiWatchSaveMerged(last)
	}
	adds, head, err := nucleiAdditionsSince(last.At)
	if err != nil {
		return nil, last, err
	}
	newest = last
	for _, a := range adds {
		newest = a
		if _, ok := seen[strings.TrimSuffix(path.Base(a.Path), path.Ext(a.Path))]; ok {
			continue // the file is named after its id: nothing to fetch
		}
		raw, status, err := nucleiTplAt(head, a.Path)
		if status == http.StatusNotFound {
			continue // removed again
		}
		if err != nil {
			return nil, last, err
		}
		t, err := templateFromRaw(raw, a.Path, true)
		if err != nil {
			logger.GetLogger().Infof("[NUCLEI-WATCH] %s was merged but cannot be read: %v", a.Path, err)
			continue
		}
		if _, ok := seen[t.ID]; !ok {
			t.CreatedAt = a.At.UTC().Format(time.RFC3339)
			merged = append(merged, t)
		}
	}
	return merged, newest, nil
}

// nucleiWatchAddMerged puts the merged templates into a batch, each id once: the
// merged file replaces the pull request of the same template.
func nucleiWatchAddMerged(fresh, merged []pdcpTemplate) []pdcpTemplate {
	at := map[string]int{}
	for i, t := range fresh {
		at[t.ID] = i
	}
	for _, t := range merged {
		if i, ok := at[t.ID]; !ok {
			at[t.ID] = len(fresh)
			fresh = append(fresh, t)
		} else if !fresh[i].merged() {
			fresh[i] = t
		}
	}
	return fresh
}
