package api

// PoC material for the CVE radar's AI review: the public PoC (README +
// exploit code via the GitHub API, or an allowlisted write-up) is fetched as
// text, screened for malware drops, and handed to the reviewer. Nothing from
// the PoC is ever executed. (AutoAR no longer writes templates from it.)

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// pocdayLabelUnsafeRe matches characters stripped from a staged template label.
var pocdayLabelUnsafeRe = regexp.MustCompile(`[^a-z0-9-]`)

const (
	pocdaySourceFileMax  = 12 * 1024
	pocdaySourceTotalMax = 40 * 1024
	pocdayArticleMax     = 24 * 1024
	pocdayMaxRepoFiles   = 4
	pocdayAITemplateMax  = 16 * 1024
	pocdayAIDailyKey     = "pocday_ai_calls"
)

// Test seams.
var (
	pocdayComplete     = brain.Complete
	pocdayCompileCheck = nuclei.ValidateTemplateFile
	pocdayGitHubGet    = cveRadarGitHubGet
	pocdayRawGet       = func(u string) ([]byte, error) { return githubRawFetch(u) }
	pocdayArticleGet   = pocdaySafeFetch
)

// pocdaySource is one piece of PoC material handed to the model.
type pocdaySource struct {
	URL   string   `json:"url"`
	Kind  string   `json:"kind"` // repo | commit | article
	Files []string `json:"files,omitempty"`
	Text  string   `json:"-"`
	// Listing names what a repo holds besides its README, licence and pictures.
	Listing []string `json:"-"`
}

// ── fetching ─────────────────────────────────────────────────────────────────

// pocdayFetchHosts are the only hosts an article fetch may reach (feed links
// can point anywhere). Extend with the POCDAY_FETCH_HOSTS setting.
var pocdayFetchHosts = map[string]bool{
	"labs.watchtowr.com": true, "horizon3.ai": true, "www.horizon3.ai": true,
	"www.exploit-db.com": true, "attackerkb.com": true, "projectdiscovery.io": true,
	"blog.projectdiscovery.io": true, "www.rapid7.com": true, "packetstormsecurity.com": true,
	"gist.github.com": true, "gist.githubusercontent.com": true, "raw.githubusercontent.com": true,
	"hn.algolia.com": true, "slcyber.io": true, "www.assetnote.io": true,
	"sploitus.com": true, "cxsecurity.com": true, "seclists.org": true,
}

func pocdayHostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if pocdayFetchHosts[host] {
		return true
	}
	extra, _ := db.GetSetting("POCDAY_FETCH_HOSTS")
	for _, h := range strings.Split(extra, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && h == host {
			return true
		}
	}
	return false
}

// pocdayPublicIP rejects every address that is not a public unicast one.
func pocdayPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1]&0xc0 == 64 { // 100.64.0.0/10 carrier-grade NAT
			return false
		}
		if v4[0] == 0 || v4[0] >= 224 {
			return false
		}
	}
	return true
}

// pocdaySafeFetch GETs an allowlisted https URL through a dialer that refuses
// private/loopback/link-local addresses (no SSRF into the box or its cloud
// metadata), re-checking every redirect hop. Bodies are capped.
func pocdaySafeFetch(raw string) ([]byte, error) {
	check := func(u *url.URL) error {
		if u.Scheme != "https" {
			return fmt.Errorf("only https is fetched")
		}
		if !pocdayHostAllowed(u.Hostname()) {
			return fmt.Errorf("host %s is not on the PoC fetch allowlist", u.Hostname())
		}
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if err := check(u); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if pocdayPublicIP(ip.IP) {
					return dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
				}
			}
			return nil, fmt.Errorf("%s resolves to no public address", host)
		},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	client := &http.Client{
		Timeout:   25 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			return check(req.URL)
		},
	}
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "AutoAR-PoC-day/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s -> %d", u.Host, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512*1024))
}

var (
	// Only a bare repo link is a "PoC repo"; links into a repo (a release, a
	// file, a folder, a commit) are references and are read as such.
	ghRepoLinkRE    = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[?#].*)?$`)
	ghTreeLinkRE    = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/tree/([^/?#]+)/?([^?#]*)`)
	ghBlobLinkRE    = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/blob/([^/?#]+)/([^?#]+?)(?:#L(\d+)(?:-L(\d+))?)?$`)
	ghReleaseLinkRE = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/releases/tag/([^/?#]+)`)
	ghCommitLinkRE  = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-f]{7,40})`)
	hnItemRE        = regexp.MustCompile(`^https://news\.ycombinator\.com/item\?id=(\d+)`)
	ghBranchRE      = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	htmlScriptRE    = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	htmlTagRE       = regexp.MustCompile(`(?s)<[^>]+>`)
	spaceRunRE      = regexp.MustCompile(`[ \t\r\f\v]+`)
	blankLinesRE    = regexp.MustCompile(`\n{3,}`)
)

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…[truncated]"
}

// htmlToText reduces an article to readable text for the prompt.
func htmlToText(b []byte) string {
	s := htmlScriptRE.ReplaceAllString(string(b), " ")
	s = strings.NewReplacer("<br>", "\n", "<br/>", "\n", "<br />", "\n", "</p>", "\n", "</pre>", "\n", "</li>", "\n").Replace(s)
	s = htmlTagRE.ReplaceAllString(s, " ")
	s = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`, "&#39;", "'", "&nbsp;", " ").Replace(s)
	s = spaceRunRE.ReplaceAllString(s, " ")
	return strings.TrimSpace(blankLinesRE.ReplaceAllString(s, "\n\n"))
}

// ── fake-PoC screening ───────────────────────────────────────────────────────

var pocdaySuspiciousContent = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(?i)\b(exec|eval)\s*\(\s*[^)\n]{0,120}(b64decode|base64|fromhex|zlib\.decompress|marshal\.loads|codecs\.decode)`), "executes decoded/obfuscated code"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{800,}={0,2}`), "carries a large encoded blob"},
	{regexp.MustCompile(`(?i)powershell(\.exe)?\s+(-w\s+hidden\s+)?-e(nc|ncodedcommand)?\s`), "runs encoded PowerShell"},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z|)sh\b`), "pipes a download into a shell"},
	{regexp.MustCompile(`(?i)(subprocess|os\.system|os\.popen)[^\n]{0,80}pip3?\s+install`), "installs packages at runtime"},
}

// pocdaySuspiciousStrong applies only the signals that never appear in a
// vendor's own code — obfuscated exec, encoded PowerShell. Commits, files and
// release notes get this screen; install scripts piping curl into bash or
// embedded base64 assets are normal in vendor repos (Countly's README tripped
// the full screen on 2026-10-18).
func pocdaySuspiciousStrong(text string) string {
	for _, i := range []int{0, 2} {
		if pocdaySuspiciousContent[i].re.MatchString(text) {
			return pocdaySuspiciousContent[i].why
		}
	}
	return ""
}

var (
	pocdayLureLinkRE = regexp.MustCompile(`(?i)(mega\.nz|mediafire\.com|anonfiles|gofile\.io|drive\.google\.com|dropbox\.com/s|t\.me/|discord\.gg/|sendspace\.com|pixeldrain\.com)`)
	pocdayDownloadRE = regexp.MustCompile(`(?i)\bdownload\b`)
)

// pocdaySuspiciousReason returns why PoC material looks like a fake-PoC /
// malware drop ("" = nothing found). Such repos are skipped, never modelled.
func pocdaySuspiciousReason(text string, readme string, codeFiles, binFiles int) string {
	for _, c := range pocdaySuspiciousContent {
		if c.re.MatchString(text) {
			return c.why
		}
	}
	if pocdayLureLinkRE.MatchString(readme) && pocdayDownloadRE.MatchString(readme) {
		return "README points to a file-hosting download"
	}
	if codeFiles == 0 && binFiles > 0 {
		return "repo ships only archives/binaries, no readable exploit code"
	}
	return ""
}

var (
	pocdayCodeExt = map[string]bool{".py": true, ".go": true, ".sh": true, ".rb": true, ".js": true, ".ts": true,
		".php": true, ".java": true, ".pl": true, ".c": true, ".cpp": true, ".rs": true, ".yaml": true, ".yml": true,
		".txt": true, ".http": true, ".req": true, ".nse": true, ".lua": true}
	pocdayBinExt = map[string]bool{".exe": true, ".dll": true, ".msi": true, ".scr": true, ".bat": true, ".cmd": true,
		".vbs": true, ".jar": true, ".apk": true, ".zip": true, ".rar": true, ".7z": true, ".gz": true, ".bin": true, ".ps1": true}
	pocdayBoilerplateRE = regexp.MustCompile(`(?i)(^|/)(readme[^/]*|licen[cs]e[^/]*|copying|notice|\.git(ignore|attributes|keep)|\.nojekyll|(code_of_conduct|contributing|security|funding)[^/]*)$|(^|/)\.github/|\.(png|jpe?g|gif|svg|webp|ico|bmp|mp4|mov|webm)$`)
	pocdaySkipDirRE     = regexp.MustCompile(`(?i)(^|/)(node_modules|vendor|\.github|tests?|docs?|images?|assets|screenshots?|venv|\.venv|dist|build)/`)
)

// pocdayRankFiles picks the files most likely to hold the exploit logic.
func pocdayRankFiles(paths []string, sizes map[string]int, cve string) (readme string, picks []string, codeCount, binCount int) {
	type scored struct {
		path  string
		score int
	}
	low := strings.ToLower(cve)
	var cands []scored
	for _, p := range paths {
		base := strings.ToLower(filepath.Base(p))
		ext := strings.ToLower(filepath.Ext(p))
		if pocdayBinExt[ext] {
			binCount++
			continue
		}
		if strings.HasPrefix(base, "readme") {
			if readme == "" || strings.Count(p, "/") < strings.Count(readme, "/") {
				readme = p
			}
			continue
		}
		if !pocdayCodeExt[ext] || pocdaySkipDirRE.MatchString(p) || sizes[p] > 64*1024 {
			continue
		}
		codeCount++
		s := 0
		switch {
		case strings.Contains(base, strings.ReplaceAll(low, "-", "")) || strings.Contains(base, low) || strings.Contains(base, strings.ReplaceAll(low, "-", "_")):
			s += 5
		}
		for _, w := range []string{"exploit", "poc"} {
			if strings.Contains(base, w) {
				s += 4
			}
		}
		for _, w := range []string{"check", "scan", "detect", "vuln"} {
			if strings.Contains(base, w) {
				s += 3
			}
		}
		for _, w := range []string{"main", "index", "run"} {
			if strings.Contains(base, w) {
				s++
			}
		}
		if ext == ".txt" || ext == ".yaml" || ext == ".yml" {
			s -= 2 // requirements.txt / configs rarely hold the logic
		}
		s -= strings.Count(p, "/")
		cands = append(cands, scored{p, s})
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].score > cands[j].score })
	for i := 0; i < len(cands) && len(picks) < pocdayMaxRepoFiles; i++ {
		picks = append(picks, cands[i].path)
	}
	return readme, picks, codeCount, binCount
}

// pocdayRepoSource reads a GitHub PoC repo through the API (tree + raw
// files). ref/sub narrow it to one branch and folder (a /tree/ link into an
// exploit collection); empty means the default branch, whole repo.
func pocdayRepoSource(owner, repo, cve, ref, sub string) (*pocdaySource, string, error) {
	body, err := pocdayGitHubGet("https://api.github.com/repos/" + owner + "/" + repo)
	if err != nil {
		return nil, "", err
	}
	var meta struct {
		DefaultBranch string `json:"default_branch"`
		Fork          bool   `json:"fork"`
		Description   string `json:"description"`
	}
	if err := json.Unmarshal(body, &meta); err != nil || meta.DefaultBranch == "" {
		return nil, "", fmt.Errorf("repo metadata unreadable")
	}
	if ref == "" {
		ref = meta.DefaultBranch
	}
	if !ghBranchRE.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(sub, "..") {
		return nil, "", fmt.Errorf("odd branch or folder name")
	}
	sub = strings.Trim(sub, "/")
	meta.DefaultBranch = ref
	tb, err := pocdayGitHubGet("https://api.github.com/repos/" + owner + "/" + repo + "/git/trees/" + url.PathEscape(ref) + "?recursive=1")
	if err != nil {
		return nil, "", err
	}
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Size int    `json:"size"`
		} `json:"tree"`
	}
	if err := json.Unmarshal(tb, &tree); err != nil {
		return nil, "", fmt.Errorf("repo tree unreadable")
	}
	var paths []string
	sizes := map[string]int{}
	for _, e := range tree.Tree {
		if e.Type == "blob" && (sub == "" || strings.HasPrefix(e.Path, sub+"/")) {
			paths = append(paths, e.Path)
			sizes[e.Path] = e.Size
		}
	}
	readme, picks, codeCount, binCount := pocdayRankFiles(paths, sizes, cve)
	src := &pocdaySource{URL: "https://github.com/" + owner + "/" + repo, Kind: "repo"}
	for _, p := range paths {
		if p != readme && !pocdayBoilerplateRE.MatchString(p) {
			src.Listing = append(src.Listing, p)
		}
	}
	if sub != "" {
		src.URL += "/tree/" + ref + "/" + sub
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Repository %s/%s — %s\n", owner, repo, meta.Description)
	readmeText := ""
	fetch := func(p string, max int) string {
		raw, err := pocdayRawGet("https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + meta.DefaultBranch + "/" + p)
		if err != nil {
			return ""
		}
		return clipText(string(raw), max)
	}
	if readme != "" {
		readmeText = fetch(readme, pocdaySourceFileMax)
		fmt.Fprintf(&b, "\n--- %s ---\n%s\n", readme, readmeText)
		src.Files = append(src.Files, readme)
	}
	for _, p := range picks {
		if b.Len() > pocdaySourceTotalMax {
			break
		}
		txt := fetch(p, pocdaySourceFileMax)
		if txt == "" {
			continue
		}
		fmt.Fprintf(&b, "\n--- %s ---\n%s\n", p, txt)
		src.Files = append(src.Files, p)
	}
	if len(src.Files) == 0 && (readme != "" || len(picks) > 0) {
		return nil, "", fmt.Errorf("repo files unreadable")
	}
	src.Text = clipText(b.String(), pocdaySourceTotalMax)
	return src, pocdaySuspiciousReason(src.Text, readmeText, codeCount, binCount), nil
}

// pocdayCommitSource reads a commit: the unified diff of each changed file
// (a vendor fix commit shows exactly what the patch closed) or, without a
// diff, the file itself (an Exploit-DB commit adds the exploit file).
func pocdayCommitSource(owner, repo, sha string) (*pocdaySource, error) {
	body, err := pocdayGitHubGet("https://api.github.com/repos/" + owner + "/" + repo + "/commits/" + sha)
	if err != nil {
		return nil, err
	}
	var c struct {
		Commit struct {
			Message string `json:"message"`
		} `json:"commit"`
		Files []struct {
			Filename string `json:"filename"`
			RawURL   string `json:"raw_url"`
			Status   string `json:"status"`
			Patch    string `json:"patch"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, err
	}
	src := &pocdaySource{URL: "https://github.com/" + owner + "/" + repo + "/commit/" + sha, Kind: "commit"}
	var b strings.Builder
	fmt.Fprintf(&b, "Commit %s/%s@%s: %s\n", owner, repo, sha, clipText(c.Commit.Message, 1500))
	for _, f := range c.Files {
		if len(src.Files) >= 5 || b.Len() > pocdaySourceTotalMax {
			break
		}
		if f.Status == "removed" || pocdayBinExt[strings.ToLower(filepath.Ext(f.Filename))] {
			continue
		}
		if f.Patch != "" && f.Status != "added" {
			fmt.Fprintf(&b, "\n--- diff %s ---\n%s\n", f.Filename, clipText(f.Patch, pocdaySourceFileMax))
			src.Files = append(src.Files, f.Filename)
			continue
		}
		if !strings.HasPrefix(f.RawURL, "https://github.com/") {
			continue
		}
		raw, err := pocdayRawGet(f.RawURL)
		if err != nil {
			continue
		}
		fmt.Fprintf(&b, "\n--- %s ---\n%s\n", f.Filename, clipText(string(raw), pocdaySourceFileMax))
		src.Files = append(src.Files, f.Filename)
	}
	src.Text = clipText(b.String(), pocdaySourceTotalMax)
	if why := pocdaySuspiciousStrong(src.Text); why != "" {
		return nil, fmt.Errorf("suspicious commit: %s", why)
	}
	return src, nil
}

// pocdayBlobSource reads one file at a ref (a link to the vulnerable code),
// with the referenced line range quoted first.
func pocdayBlobSource(owner, repo, ref, path string, from, to int) (*pocdaySource, error) {
	if !ghBranchRE.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(path, "..") {
		return nil, fmt.Errorf("odd ref or path")
	}
	raw, err := pocdayRawGet("https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + ref + "/" + path)
	if err != nil {
		return nil, err
	}
	text := string(raw)
	var b strings.Builder
	fmt.Fprintf(&b, "File %s/%s@%s:%s\n", owner, repo, ref, path)
	if from > 0 {
		lines := strings.Split(text, "\n")
		if to < from {
			to = from
		}
		if from <= len(lines) {
			end := min(to, len(lines))
			fmt.Fprintf(&b, "\n--- referenced lines %d-%d ---\n", from, end)
			for i := from; i <= end; i++ {
				fmt.Fprintf(&b, "%5d  %s\n", i, lines[i-1])
			}
		}
	}
	fmt.Fprintf(&b, "\n--- full file ---\n%s\n", clipText(text, pocdaySourceFileMax))
	src := &pocdaySource{URL: "https://github.com/" + owner + "/" + repo + "/blob/" + ref + "/" + path, Kind: "file",
		Files: []string{path}, Text: clipText(b.String(), pocdaySourceTotalMax)}
	if why := pocdaySuspiciousStrong(src.Text); why != "" {
		return nil, fmt.Errorf("suspicious file: %s", why)
	}
	return src, nil
}

// pocdayReleaseSource reads a release's notes (vendors list the security fix
// there).
func pocdayReleaseSource(owner, repo, tag string) (*pocdaySource, error) {
	body, err := pocdayGitHubGet("https://api.github.com/repos/" + owner + "/" + repo + "/releases/tags/" + url.PathEscape(tag))
	if err != nil {
		return nil, err
	}
	var rel struct {
		Name string `json:"name"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, err
	}
	if strings.TrimSpace(rel.Body) == "" {
		return nil, fmt.Errorf("release has no notes")
	}
	return &pocdaySource{URL: "https://github.com/" + owner + "/" + repo + "/releases/tag/" + tag, Kind: "release",
		Text: clipText(fmt.Sprintf("Release %s (%s) notes:\n%s", tag, rel.Name, rel.Body), pocdaySourceFileMax)}, nil
}

// pocdayArticleSource fetches an allowlisted write-up (HN items resolve to
// their story URL first).
func pocdayArticleSource(link string) (*pocdaySource, error) {
	if m := hnItemRE.FindStringSubmatch(link); m != nil {
		body, err := pocdayArticleGet("https://hn.algolia.com/api/v1/items/" + m[1])
		if err != nil {
			return nil, err
		}
		var item struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(body, &item) != nil || item.URL == "" {
			return nil, fmt.Errorf("HN item has no story URL")
		}
		link = item.URL
		if gm := ghRepoLinkRE.FindStringSubmatch(link); gm != nil {
			return nil, errRepoLink{owner: gm[1], repo: strings.TrimSuffix(gm[2], ".git")}
		}
	}
	body, err := pocdayArticleGet(link)
	if err != nil {
		return nil, err
	}
	return &pocdaySource{URL: link, Kind: "article", Text: clipText(htmlToText(body), pocdayArticleMax)}, nil
}

// errRepoLink tells the gatherer an article link is really a GitHub repo.
type errRepoLink struct{ owner, repo string }

func (e errRepoLink) Error() string { return "github repo " + e.owner + "/" + e.repo }

// pocdayGatherSources turns a CVE's PoC links into prompt material. A
// source that looks like a fake-PoC / malware drop is skipped with a warning;
// the CVE is only flagged when nothing usable is left (the caller decides).
func pocdayGatherSources(cve string, links []db.CVEPoCLink) ([]pocdaySource, []string) {
	var out []pocdaySource
	var warnings []string
	seen := map[string]bool{}
	total := 0
	keep := func(src *pocdaySource, err error, link string) {
		if err != nil {
			if msg := err.Error(); strings.HasPrefix(msg, "suspicious ") {
				warnings = append(warnings, link+": "+msg[strings.Index(msg, ": ")+2:])
			}
			return
		}
		if src != nil && strings.TrimSpace(src.Text) != "" {
			out = append(out, *src)
			total += len(src.Text)
		}
	}
	addRepo := func(owner, repo, ref, sub string) {
		key := strings.ToLower(owner + "/" + repo + "@" + ref + "/" + sub)
		if seen[key] {
			return
		}
		seen[key] = true
		src, why, err := pocdayRepoSource(owner, repo, cve, ref, sub)
		if err != nil || src == nil {
			return
		}
		if why != "" {
			warnings = append(warnings, src.URL+": "+why)
			return
		}
		keep(src, nil, "")
	}
	for _, l := range links {
		if len(out) >= 3 || total > pocdaySourceTotalMax*2 {
			break
		}
		link := strings.TrimSpace(l.Link)
		if _, raw := splitFeedProof(link); raw != "" {
			link = raw
		}
		if seen[link] {
			continue
		}
		seen[link] = true
		switch {
		case ghCommitLinkRE.MatchString(link):
			m := ghCommitLinkRE.FindStringSubmatch(link)
			src, err := pocdayCommitSource(m[1], m[2], m[3])
			keep(src, err, link)
		case ghBlobLinkRE.MatchString(link):
			m := ghBlobLinkRE.FindStringSubmatch(link)
			from, _ := strconv.Atoi(m[5])
			to, _ := strconv.Atoi(m[6])
			src, err := pocdayBlobSource(m[1], m[2], m[3], m[4], from, to)
			keep(src, err, link)
		case ghReleaseLinkRE.MatchString(link):
			m := ghReleaseLinkRE.FindStringSubmatch(link)
			src, err := pocdayReleaseSource(m[1], m[2], m[3])
			keep(src, err, link)
		case ghTreeLinkRE.MatchString(link):
			m := ghTreeLinkRE.FindStringSubmatch(link)
			addRepo(m[1], m[2], m[3], m[4])
		case ghRepoLinkRE.MatchString(link):
			m := ghRepoLinkRE.FindStringSubmatch(link)
			addRepo(m[1], m[2], "", "")
		case strings.HasPrefix(link, "https://github.com/"):
			// issues, pulls, security advisories, wikis: not read (yet)
		default:
			src, err := pocdayArticleSource(link)
			var rl errRepoLink
			if errors.As(err, &rl) {
				addRepo(rl.owner, rl.repo, "", "")
				continue
			}
			keep(src, err, link)
		}
	}
	return out, warnings
}

// extractJSONObjects returns every brace-balanced {...} span in s, innermost
// first, ignoring braces inside string literals. Capturing nested spans — not
// just the top-level one — means the valid object survives when the model wraps
// it in an extra brace pair ({ {...} }) or appends prose/apostrophes/another
// brace group; the old first-{/last-} slice swallowed all of that, producing
// "invalid character … object key string".
func extractJSONObjects(s string) []string {
	var out []string
	var stack []int // positions of currently-open '{'
	inStr, esc := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			stack = append(stack, i)
		case '}':
			if n := len(stack); n > 0 {
				start := stack[n-1]
				stack = stack[:n-1]
				out = append(out, s[start:i+1])
			}
		}
	}
	return out
}

// pocdayStageTemplateCopy writes a template to the durable PoC-day dir
// (results/global-subdomains/templates/pocday/<cve>-<label>-<hash>.yaml).
func pocdayStageTemplateCopy(cve, label, yml string) (string, string, error) {
	sum := sha256.Sum256([]byte(yml))
	safe := pocdayLabelUnsafeRe.ReplaceAllString(strings.ToLower(label), "")
	id := strings.ToLower(cve) + "-" + firstNonEmptyStr(safe, "tpl")
	dir := filepath.Join(utils.GetResultsDir(), "global-subdomains", "templates", "pocday")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, id+"-"+hex.EncodeToString(sum[:])[:10]+".yaml")
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		return "", "", err
	}
	return path, id, nil
}
