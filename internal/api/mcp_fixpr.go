package api

// The `fix_pr` MCP umbrella: Bug Bunny's auto remediation-PR drafter. Given a
// finding id it writes a remediation DRAFT — a human fix description plus a
// suggested patch/diff stub — and attaches it to the finding (db stores one
// draft per finding). That half is pure bookkeeping, like create_finding.
//
// Opening a real pull request is OUTWARD and risky, so it is gated HARD and
// stays OFF unless two independent conditions both hold:
//
//   1. the finding's program has an EXPLICITLY configured source repo (a
//      per-program setting an admin sets with action=set_repo), and
//   2. the caller passes confirm=true on action=open.
//
// With both, a DRAFT pull request is opened on that repo (a branch carrying the
// remediation write-up, then a draft PR) — never a merge, never a push to an
// unconfigured or caller-supplied repo. Without either, the drafted write-up +
// patch are returned WITHOUT pushing anything, with a one-line reason saying
// what is missing.
//
// Admin-only: fix_pr is in mcpAdminOnlyTools, so a member MCP token can neither
// list nor call it (TestMCPEveryToolClassified enforces the classification).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// fixPRReposKey holds the per-program source-repo map in settings (admin-only
// surface). Value: JSON map keyed by "<platform>|<program>" → fixPRRepo.
const fixPRReposKey = "fixpr_repos"

// fixPRRepo is one program's configured source repository. Repo is "owner/name"
// on github.com; Base is the branch a draft PR targets (default "main").
type fixPRRepo struct {
	Repo string `json:"repo"`
	Base string `json:"base,omitempty"`
	Note string `json:"note,omitempty"`
}

var fixPRRepoNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

var mcpFixPRTool = mcpTool{Name: "fix_pr",
	Description: "Bug Bunny auto remediation-PR drafter (admin only). action=draft (default; finding_id — write a remediation draft: fix description + suggested patch/diff stub, and attach it to the finding; never pushes) | get (finding_id — the stored draft and whether the program has a repo configured) | open (finding_id, confirm — draft+attach, then open a DRAFT pull request ONLY when the finding's program has a configured source repo AND confirm=true; otherwise returns the draft WITHOUT pushing and says what is missing) | set_repo (platform, program, repo=\"owner/name\", base, note — configure a program's source repo; empty repo clears it) | list_repos (configured program→repo map). Opening a PR never merges and never pushes to an unconfigured or caller-supplied repo.",
	InputSchema: obj(map[string]any{
		"action":     strProp("draft (default) | get | open | set_repo | list_repos"),
		"finding_id": intProp("finding id (action=draft | get | open)"),
		"confirm":    boolProp("action=open: must be true to actually open the draft PR; without it the draft is returned but nothing is pushed"),
		"platform":   strProp("program platform for the repo map, e.g. h1 | bc | ywh (action=set_repo)"),
		"program":    strProp("program handle/slug the repo belongs to (action=set_repo)"),
		"repo":       strProp("source repo as \"owner/name\" on github.com (action=set_repo; empty clears the mapping)"),
		"base":       strProp("base branch a draft PR targets (action=set_repo; default main)"),
		"note":       strProp("free note kept with the repo mapping (action=set_repo)"),
	}, "action")}

func init() { mcpTools = append(mcpTools, mcpFixPRTool) }

// ── per-program repo config (settings-backed) ───────────────────────────────

func fixPRRepoKey(platform, program string) string {
	return strings.ToLower(strings.TrimSpace(platform)) + "|" + strings.ToLower(strings.TrimSpace(program))
}

func fixPRLoadRepos() map[string]fixPRRepo {
	out := map[string]fixPRRepo{}
	raw, _ := db.GetSetting(fixPRReposKey)
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	return out
}

func fixPRSaveRepos(m map[string]fixPRRepo) error {
	if m == nil {
		m = map[string]fixPRRepo{}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return db.SetSetting(fixPRReposKey, string(b))
}

// fixPRRepoFor resolves the configured repo for a finding's program. ok is
// false when the program has no mapping (or has no program at all).
func fixPRRepoFor(platform, program string) (fixPRRepo, bool) {
	program = strings.TrimSpace(program)
	if program == "" || program == db.NoProgram {
		return fixPRRepo{}, false
	}
	r, ok := fixPRLoadRepos()[fixPRRepoKey(platform, program)]
	if !ok || strings.TrimSpace(r.Repo) == "" {
		return fixPRRepo{}, false
	}
	if r.Base == "" {
		r.Base = "main"
	}
	return r, true
}

// ── tool entry ──────────────────────────────────────────────────────────────

func mcpFixPR(args map[string]any) map[string]any {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	getID := func() int64 {
		if f, ok := args["finding_id"].(float64); ok {
			return int64(f)
		}
		return 0
	}
	action := strings.ToLower(getStr("action"))
	if action == "" {
		action = "draft"
	}
	switch action {
	case "set_repo":
		return fixPRSetRepo(getStr("platform"), getStr("program"), getStr("repo"), getStr("base"), getStr("note"))
	case "list_repos":
		return mcpText(mcpJSON(fixPRLoadRepos()))
	case "get":
		return fixPRGet(getID())
	case "draft":
		return fixPRDraft(getID())
	case "open":
		confirm, _ := args["confirm"].(bool)
		return fixPROpen(getID(), confirm)
	}
	return mcpErr(fmt.Errorf("fix_pr: action must be one of draft | get | open | set_repo | list_repos"))
}

func fixPRSetRepo(platform, program, repo, base, note string) map[string]any {
	if program == "" {
		return mcpErr(fmt.Errorf("program is required (fix_pr set_repo)"))
	}
	m := fixPRLoadRepos()
	key := fixPRRepoKey(platform, program)
	if repo == "" {
		delete(m, key)
		if err := fixPRSaveRepos(m); err != nil {
			return mcpErr(err)
		}
		mcpAudit("fixpr_repo_clear", key, "")
		return mcpText("fix_pr: cleared source repo for " + key)
	}
	if !fixPRRepoNameRE.MatchString(repo) {
		return mcpErr(fmt.Errorf("repo must be \"owner/name\" (got %q)", repo))
	}
	if base == "" {
		base = "main"
	}
	m[key] = fixPRRepo{Repo: repo, Base: base, Note: note}
	if err := fixPRSaveRepos(m); err != nil {
		return mcpErr(err)
	}
	mcpAudit("fixpr_repo_set", key, repo)
	return mcpText(mcpJSON(map[string]any{"program": key, "repo": repo, "base": base, "note": note}))
}

func fixPRGet(id int64) map[string]any {
	if id <= 0 {
		return mcpErr(fmt.Errorf("finding_id is required (fix_pr get)"))
	}
	rem, err := db.GetFindingRemediation(id)
	if err != nil {
		return mcpErr(err)
	}
	if rem == nil {
		return mcpText(fmt.Sprintf("finding #%d has no remediation draft yet — run fix_pr action=draft", id))
	}
	f, _ := db.GetFinding(id)
	_, hasRepo := fixPRRepoForFinding(f)
	return mcpText(mcpJSON(map[string]any{"remediation": rem, "repo_configured": hasRepo}))
}

// fixPRDraft writes a remediation draft for a finding and attaches it. Never
// pushes.
func fixPRDraft(id int64) map[string]any {
	rem, _, res := fixPRBuildAndStore(id)
	if res != nil {
		return res
	}
	return mcpText(mcpJSON(map[string]any{
		"remediation": rem,
		"pushed":      false,
		"note":        "draft attached to the finding; nothing pushed. To open a DRAFT PR: configure the program's repo (action=set_repo) and call action=open with confirm=true.",
	}))
}

// fixPROpen drafts+attaches, then opens a DRAFT PR only when the finding's
// program has a configured repo AND confirm is true. Otherwise it returns the
// draft and the reason nothing was pushed.
func fixPROpen(id int64, confirm bool) map[string]any {
	rem, f, res := fixPRBuildAndStore(id)
	if res != nil {
		return res
	}
	repo, hasRepo := fixPRRepoForFinding(f)

	var missing []string
	if !hasRepo {
		missing = append(missing, "no source repo configured for this finding's program (set one with action=set_repo)")
	}
	if !confirm {
		missing = append(missing, "confirm=true was not passed")
	}
	if len(missing) > 0 {
		return mcpText(mcpJSON(map[string]any{
			"remediation": rem,
			"pushed":      false,
			"gated":       true,
			"reason":      "draft attached, PR NOT opened: " + strings.Join(missing, "; "),
		}))
	}

	title := fixPRTitle(f)
	body := fixPRBody(f, rem)
	branch := fmt.Sprintf("bugbunny/fix-finding-%d", id)
	url, err := fixPRPush(repo, title, body, branch)
	if err != nil {
		// The draft is already attached; report the push failure plainly.
		return mcpText(mcpJSON(map[string]any{
			"remediation": rem,
			"pushed":      false,
			"error":       "draft attached, but opening the draft PR failed: " + err.Error(),
		}))
	}
	rem.PRState = db.RemediationPROpen
	rem.Repo = repo.Repo
	rem.PRURL = url
	if err := db.SaveFindingRemediation(rem); err != nil {
		return mcpErr(err)
	}
	mcpAudit("fixpr_open", fmt.Sprint(id), repo.Repo+" "+url)
	return mcpText(mcpJSON(map[string]any{"remediation": rem, "pushed": true, "pr_url": url, "repo": repo.Repo}))
}

// fixPRBuildAndStore loads the finding, builds its remediation draft, and
// persists it (preserving an existing draft's PR state). It returns an error
// RESULT (non-nil third value) on failure.
func fixPRBuildAndStore(id int64) (*db.FindingRemediation, *db.Finding, map[string]any) {
	if id <= 0 {
		return nil, nil, mcpErr(fmt.Errorf("finding_id is required (fix_pr)"))
	}
	f, err := db.GetFinding(id)
	if err != nil {
		return nil, nil, mcpErr(err)
	}
	class, summary, patch := remediationFor(f)
	rem := &db.FindingRemediation{
		FindingID: id,
		Class:     class,
		Summary:   summary,
		Patch:     patch,
		PRState:   db.RemediationDraft,
		CreatedBy: "mcp-admin",
	}
	// Keep an already-opened PR's state/url if this is a re-draft.
	if prev, _ := db.GetFindingRemediation(id); prev != nil && prev.PRState == db.RemediationPROpen {
		rem.PRState, rem.Repo, rem.PRURL = prev.PRState, prev.Repo, prev.PRURL
	}
	if err := db.SaveFindingRemediation(rem); err != nil {
		return nil, nil, mcpErr(err)
	}
	mcpAudit("fixpr_draft", fmt.Sprint(id), class)
	return rem, f, nil
}

func fixPRRepoForFinding(f *db.Finding) (fixPRRepo, bool) {
	if f == nil {
		return fixPRRepo{}, false
	}
	return fixPRRepoFor(f.Platform, f.Program)
}

// ── PR text ──────────────────────────────────────────────────────────────────

func fixPRTitle(f *db.Finding) string {
	t := strings.TrimSpace(f.Title)
	if t == "" {
		t = fmt.Sprintf("finding #%d", f.ID)
	}
	return "fix: remediate " + t
}

func fixPRBody(f *db.Finding, rem *db.FindingRemediation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Bug Bunny remediation draft — finding #%d\n\n", f.ID)
	fmt.Fprintf(&b, "> DRAFT pull request opened by AutoAR. Review the suggested change before marking it ready; it is a starting point, not a verified fix.\n\n")
	if f.Host != "" {
		fmt.Fprintf(&b, "- **Affected host:** %s\n", f.Host)
	}
	if f.Severity != "" {
		fmt.Fprintf(&b, "- **Severity:** %s\n", f.Severity)
	}
	if rem.Class != "" {
		fmt.Fprintf(&b, "- **Class:** %s\n", rem.Class)
	}
	b.WriteString("\n")
	b.WriteString(rem.Summary)
	if strings.TrimSpace(rem.Patch) != "" {
		b.WriteString("\n\n### Suggested patch (stub — adapt to the codebase)\n\n")
		b.WriteString("```diff\n")
		b.WriteString(strings.TrimRight(rem.Patch, "\n"))
		b.WriteString("\n```\n")
	}
	return b.String()
}

// ── the GitHub push seam ─────────────────────────────────────────────────────

// fixPRPush opens a DRAFT pull request carrying the remediation write-up and
// returns its URL. It is a package variable so the gated outward path can be
// stubbed in tests; the default talks to the GitHub API with the stored
// GITHUB_TOKEN. It is only ever reached from fixPROpen after the repo+confirm
// gate passes.
var fixPRPush = fixPRGitHubDraftPR

// fixPRGitHubDraftPR creates a branch holding the remediation markdown, then
// opens a DRAFT PR for it. No merge is ever performed.
func fixPRGitHubDraftPR(repo fixPRRepo, title, body, branch string) (string, error) {
	token := strings.TrimSpace(db.GetSettingOr("GITHUB_TOKEN", ""))
	if token == "" {
		return "", fmt.Errorf("GITHUB_TOKEN is not configured; cannot open a PR")
	}
	if !fixPRRepoNameRE.MatchString(repo.Repo) {
		return "", fmt.Errorf("invalid repo %q", repo.Repo)
	}
	base := repo.Base
	if base == "" {
		base = "main"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	gh := &githubPRClient{token: token, repo: repo.Repo}

	baseSHA, err := gh.refSHA(ctx, base)
	if err != nil {
		return "", fmt.Errorf("resolve base branch %q: %w", base, err)
	}
	if err := gh.createRef(ctx, "refs/heads/"+branch, baseSHA); err != nil {
		return "", fmt.Errorf("create branch %q: %w", branch, err)
	}
	path := fmt.Sprintf("REMEDIATION/%s.md", strings.TrimPrefix(branch, "bugbunny/"))
	if err := gh.putFile(ctx, path, branch, "docs(security): "+title, body); err != nil {
		return "", fmt.Errorf("commit remediation file: %w", err)
	}
	url, err := gh.createDraftPR(ctx, title, branch, base, body)
	if err != nil {
		return "", fmt.Errorf("open draft PR: %w", err)
	}
	return url, nil
}

// githubPRClient is a tiny GitHub REST helper for the gated push path only.
type githubPRClient struct {
	token string
	repo  string
}

func (g *githubPRClient) do(ctx context.Context, method, path string, in any) (map[string]any, error) {
	var rdr io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://api.github.com/repos/"+g.repo+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github %s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out map[string]any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out, nil
}

func (g *githubPRClient) refSHA(ctx context.Context, branch string) (string, error) {
	out, err := g.do(ctx, http.MethodGet, "/git/ref/heads/"+branch, nil)
	if err != nil {
		return "", err
	}
	obj, _ := out["object"].(map[string]any)
	sha, _ := obj["sha"].(string)
	if sha == "" {
		return "", fmt.Errorf("no sha for %q", branch)
	}
	return sha, nil
}

func (g *githubPRClient) createRef(ctx context.Context, ref, sha string) error {
	_, err := g.do(ctx, http.MethodPost, "/git/refs", map[string]any{"ref": ref, "sha": sha})
	return err
}

func (g *githubPRClient) putFile(ctx context.Context, path, branch, message, content string) error {
	enc := base64.StdEncoding.EncodeToString([]byte(content))
	_, err := g.do(ctx, http.MethodPut, "/contents/"+path, map[string]any{
		"message": message, "content": enc, "branch": branch,
	})
	return err
}

func (g *githubPRClient) createDraftPR(ctx context.Context, title, head, base, body string) (string, error) {
	out, err := g.do(ctx, http.MethodPost, "/pulls", map[string]any{
		"title": title, "head": head, "base": base, "body": body, "draft": true,
	})
	if err != nil {
		return "", err
	}
	url, _ := out["html_url"].(string)
	return url, nil
}
