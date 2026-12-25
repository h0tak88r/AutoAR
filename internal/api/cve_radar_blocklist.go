package api

// PoC author blocklist: people who publish fake CVE PoCs (malware lures,
// empty repos) or advertise paid "exploits", and sites that only sell them.
// A blocked author or domain never confirms a CVE in CVE Radar: their GitHub
// repos fail the PoC verdict (per-CVE search and firehose), and feed links
// pointing at them are skipped so another source can still confirm the CVE.
//
// Entries:
//   kind "author" — a GitHub owner or an X/Twitter handle (both namespaces:
//                   fake-PoC accounts usually use the same name on both).
//   kind "domain" — a host and its subdomains (ad / "exploit shop" sites).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	pocBlocklistKey = "cve_radar_author_blocklist"
	pocBlocklistMax = 1000
	pocBlockReason  = 200
)

type pocBlockEntry struct {
	Value   string `json:"value"`
	Kind    string `json:"kind"` // author | domain
	Reason  string `json:"reason,omitempty"`
	Added   int64  `json:"added"`
	AddedBy string `json:"added_by,omitempty"`
}

var (
	pocAuthorRE = regexp.MustCompile(`^[a-z0-9_-]{1,39}$`)
	pocDomainRE = regexp.MustCompile(`^([a-z0-9-]{1,63}\.)+[a-z]{2,63}$`)

	pocBlockMu     sync.Mutex
	pocBlockCache  []pocBlockEntry
	pocBlockLoaded time.Time
)

// pocXHosts are the hosts whose first path segment is an X/Twitter handle.
var pocXHosts = map[string]bool{"x.com": true, "twitter.com": true, "mobile.twitter.com": true, "mobile.x.com": true}

// pocProtectedDomains are radar sources and shared hosts: blocking the whole
// site would silence every author on it.
var pocProtectedDomains = map[string]bool{
	"github.com": true, "githubusercontent.com": true, "x.com": true, "twitter.com": true,
	"sploitus.com": true, "exploit-db.com": true, "cxsecurity.com": true, "seclists.org": true,
	"ycombinator.com": true, "watchtowr.com": true, "rapid7.com": true, "nist.gov": true,
	"cisa.gov": true, "mitre.org": true, "gitlab.com": true, "medium.com": true,
	"youtube.com": true, "t.co": true, "pastebin.com": true, "google.com": true,
}

// pocGitHubHosts are the hosts whose first path segment is a GitHub owner.
var pocGitHubHosts = map[string]bool{"github.com": true, "gist.github.com": true, "raw.githubusercontent.com": true, "codeload.github.com": true}

func loadPoCBlocklist() []pocBlockEntry {
	pocBlockMu.Lock()
	defer pocBlockMu.Unlock()
	if time.Since(pocBlockLoaded) < time.Minute && pocBlockCache != nil {
		return pocBlockCache
	}
	var list []pocBlockEntry
	if raw, _ := db.GetSetting(pocBlocklistKey); strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	if list == nil {
		list = []pocBlockEntry{}
	}
	pocBlockCache, pocBlockLoaded = list, time.Now()
	return list
}

func savePoCBlocklist(list []pocBlockEntry) error {
	sort.SliceStable(list, func(i, j int) bool { return list[i].Added > list[j].Added })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if err := db.SetSetting(pocBlocklistKey, string(b)); err != nil {
		return err
	}
	pocBlockMu.Lock()
	pocBlockCache, pocBlockLoaded = list, time.Now()
	pocBlockMu.Unlock()
	return nil
}

// pocLinkIdentity pulls the author (GitHub owner / X handle) and host out of a link.
func pocLinkIdentity(link string) (author, host string) {
	link = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(link), "<"), ">"))
	if link == "" {
		return "", ""
	}
	if !strings.Contains(link, "://") {
		link = "https://" + link
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	seg := strings.ToLower(strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 2)[0])
	if (pocXHosts[host] || pocGitHubHosts[host]) && pocAuthorRE.MatchString(seg) {
		author = seg
	}
	return author, host
}

// parsePoCBlockInput turns what a user typed (a profile/repo/post URL,
// "@handle", a bare name or a domain) into an entry.
func parsePoCBlockInput(input, kind string) (pocBlockEntry, error) {
	in := strings.ToLower(strings.TrimSpace(input))
	kind = strings.ToLower(strings.TrimSpace(kind))
	if in == "" || len(in) > 300 {
		return pocBlockEntry{}, fmt.Errorf("value is required (a GitHub/X profile or post URL, @handle, name or domain)")
	}
	in = strings.TrimPrefix(in, "@")
	for _, p := range []string{"github:", "x:", "twitter:"} {
		in = strings.TrimPrefix(in, p)
	}
	if strings.Contains(in, "/") || strings.Contains(in, ".") {
		author, host := pocLinkIdentity(in)
		switch {
		case kind != "domain" && author != "":
			in, kind = author, "author"
		case pocXHosts[host] || pocGitHubHosts[host]:
			return pocBlockEntry{}, fmt.Errorf("give the account (e.g. https://x.com/name or https://github.com/name), not the whole of %s", host)
		default:
			in, kind = host, "domain"
		}
	}
	if kind == "" {
		kind = "author"
	}
	switch kind {
	case "author":
		if !pocAuthorRE.MatchString(in) {
			return pocBlockEntry{}, fmt.Errorf("%q is not a valid GitHub owner or X handle", input)
		}
		if cveRadarTrustedPoCOwners[in] {
			return pocBlockEntry{}, fmt.Errorf("%s is a trusted PoC source and cannot be blocked", in)
		}
	case "domain":
		if !pocDomainRE.MatchString(in) {
			return pocBlockEntry{}, fmt.Errorf("%q is not a valid domain", input)
		}
		for d := range pocProtectedDomains {
			if in == d || strings.HasSuffix(in, "."+d) || strings.HasSuffix(d, "."+in) {
				return pocBlockEntry{}, fmt.Errorf("%s is a CVE Radar source or a shared host; block the author's GitHub or X account instead", in)
			}
		}
	default:
		return pocBlockEntry{}, fmt.Errorf("kind must be author or domain")
	}
	return pocBlockEntry{Value: in, Kind: kind}, nil
}

// pocBlockedAuthor reports the entry blocking a GitHub owner / X handle.
func pocBlockedAuthor(author string) (pocBlockEntry, bool) {
	author = strings.ToLower(strings.TrimSpace(author))
	if author == "" {
		return pocBlockEntry{}, false
	}
	for _, e := range loadPoCBlocklist() {
		if e.Kind == "author" && e.Value == author {
			return e, true
		}
	}
	return pocBlockEntry{}, false
}

// pocBlockedLink reports the entry blocking a PoC/feed link, if any.
func pocBlockedLink(link string) (pocBlockEntry, bool) {
	author, host := pocLinkIdentity(link)
	if e, ok := pocBlockedAuthor(author); ok {
		return e, true
	}
	if host == "" {
		return pocBlockEntry{}, false
	}
	for _, e := range loadPoCBlocklist() {
		if e.Kind == "domain" && (host == e.Value || strings.HasSuffix(host, "."+e.Value)) {
			return e, true
		}
	}
	return pocBlockEntry{}, false
}

// pocFilterFeedHits drops merged feed proofs ("label: <url>") from blocked
// sources, and the ones the PoC check turned down.
func pocFilterFeedHits(hits map[string]string) map[string]string {
	for cve, proof := range hits {
		if _, link := splitFeedProof(proof); link != "" {
			if _, blocked := pocBlockedLink(link); blocked || pocLinkRejected(cve, link) {
				delete(hits, cve)
			}
		}
	}
	return hits
}

// ── add / remove (shared by the API and MCP) ────────────────────────────────

func pocBlocklistAdd(input, kind, reason, actor string) (pocBlockEntry, bool, error) {
	e, err := parsePoCBlockInput(input, kind)
	if err != nil {
		return e, false, err
	}
	reason = strings.Join(strings.Fields(reason), " ")
	if r := []rune(reason); len(r) > pocBlockReason {
		reason = string(r[:pocBlockReason])
	}
	list := append([]pocBlockEntry(nil), loadPoCBlocklist()...)
	for _, x := range list {
		if x.Kind == e.Kind && x.Value == e.Value {
			return x, false, nil
		}
	}
	if len(list) >= pocBlocklistMax {
		return e, false, fmt.Errorf("blocklist is full (%d entries)", pocBlocklistMax)
	}
	e.Reason, e.Added, e.AddedBy = reason, time.Now().Unix(), actor
	if err := savePoCBlocklist(append(list, e)); err != nil {
		return e, false, err
	}
	auditActor(actor, "cve_radar.block.add", e.Kind+":"+e.Value, reason)
	// Retroactive: a CVE the now-blocked author/link already confirmed must
	// stop showing as confirmed. Re-derive the stored confirmed flag from the
	// live blocklist (the read-time filter already hides the proofs on serve).
	cveRadarRecomputeConfirmed()
	return e, true, nil
}

func pocBlocklistRemove(input, kind, actor string) (bool, error) {
	e, err := parsePoCBlockInput(input, kind)
	if err != nil {
		// Allow removing an entry that no longer parses (e.g. now trusted).
		e = pocBlockEntry{Value: strings.ToLower(strings.TrimPrefix(strings.TrimSpace(input), "@")), Kind: strings.ToLower(kind)}
	}
	list := loadPoCBlocklist()
	out := make([]pocBlockEntry, 0, len(list))
	removed := false
	for _, x := range list {
		if x.Value == e.Value && (e.Kind == "" || x.Kind == e.Kind) {
			removed = true
			continue
		}
		out = append(out, x)
	}
	if !removed {
		return false, nil
	}
	if err := savePoCBlocklist(out); err != nil {
		return false, err
	}
	auditActor(actor, "cve_radar.block.remove", e.Value, "")
	// Reversible: unblocking restores the author's proofs, so re-derive the
	// stored confirmed flag from the live blocklist — a CVE whose only proofs
	// were from this author is confirmed again.
	cveRadarRecomputeConfirmed()
	return true, nil
}

// ── HTTP API ─────────────────────────────────────────────────────────────────

func apiPoCBlocklistList(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"entries": loadPoCBlocklist()})
}

func apiPoCBlocklistAdd(c *gin.Context) {
	var req struct {
		Value  string `json:"value"`
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	e, added, err := pocBlocklistAdd(req.Value, req.Kind, req.Reason, currentUsername(c))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"entry": e, "added": added})
}

func apiPoCBlocklistRemove(c *gin.Context) {
	removed, err := pocBlocklistRemove(c.Query("value"), c.Query("kind"), currentUsername(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !removed {
		c.JSON(http.StatusNotFound, gin.H{"error": "not on the blocklist"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ── MCP ──────────────────────────────────────────────────────────────────────

var mcpPoCBlocklistTool = mcpTool{
	Name: "poc_blocklist",
	Description: "CVE Radar blocklist of people who publish fake CVE PoCs or advertise paid exploits, and of ad/exploit-shop domains. " +
		"A blocked author's GitHub repos and X/Twitter posts, and any link to a blocked domain, never confirm a CVE. " +
		"action: list | add (value: GitHub or X profile/repo/post URL, @handle, name or domain; optional kind author|domain, reason) | remove (value, optional kind; admin token only).",
	InputSchema: obj(map[string]any{
		"action": strProp("list | add | remove"),
		"value":  strProp("add/remove: https://github.com/name, https://x.com/name/status/…, @name, name, or a domain"),
		"kind":   strProp("author (GitHub owner or X handle, default) | domain"),
		"reason": strProp("add: why (e.g. \"fake PoC, malware zip\" or \"sells exploits\")"),
	}, "action"),
}

func init() {
	mcpTools = append(mcpTools, mcpPoCBlocklistTool)
	mcpMemberTools["poc_blocklist"] = true
	mcpRoleTools["poc_blocklist"] = mcpPoCBlocklist
}

func mcpPoCBlocklist(role, actor, _ string, args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	switch act := strings.ToLower(getStr("action")); act {
	case "list":
		list := loadPoCBlocklist()
		return mcpText(mcpJSON(map[string]any{"entries": list, "total": len(list)}))
	case "add":
		e, added, err := pocBlocklistAdd(getStr("value"), getStr("kind"), getStr("reason"), actor)
		if err != nil {
			return mcpErr(err)
		}
		if !added {
			return mcpText(mcpJSON(map[string]any{"already_blocked": e}))
		}
		return mcpText(mcpJSON(map[string]any{"blocked": e}))
	case "remove":
		if role != mcpRoleAdmin {
			return mcpErr(fmt.Errorf("poc_blocklist action=remove is not available to this MCP token (member access)"))
		}
		removed, err := pocBlocklistRemove(getStr("value"), getStr("kind"), actor)
		if err != nil {
			return mcpErr(err)
		}
		if !removed {
			return mcpErr(fmt.Errorf("%s is not on the blocklist", getStr("value")))
		}
		return mcpText(getStr("value") + " removed from the blocklist")
	default:
		return mcpErr(fmt.Errorf("action must be list, add or remove"))
	}
}
