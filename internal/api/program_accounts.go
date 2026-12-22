package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The card behind the accounts chip on a finding: WHICH OF YOUR ACCOUNTS can see this
// program — i.e. the account to submit the report from.
//
// The chip used to render bbp_program_accounts alone, a blob only the bbcatalog
// sync writes. That sync needs every platform's token valid at once and takes
// ~20 minutes end to end, so on a box where it has never completed the blob is
// empty and every finding showed a dead "?" account chip with no way to resolve it. Two
// stored sources are read here, cheapest first, and a live per-account probe is
// available on demand — one HTTP call per account against the program's own
// endpoint, whose answer is written back to the same blob so the chip stays
// filled afterwards.

// programAccountRow is one of the operator's accounts, as the card shows it.
// Secrets never appear: only whether a token is stored.
type programAccountRow struct {
	Label    string `json:"label"`
	Email    string `json:"email,omitempty"`
	Username string `json:"username,omitempty"`
	Enabled  bool   `json:"enabled"`
	HasToken bool   `json:"has_token"`
	// Probe is filled only by a live check: "yes", "no", or why it could not
	// be answered for this account.
	Probe string `json:"probe,omitempty"`
	// Credentials are this account's claimed test credentials for the program
	// (redacted — reveal_credential returns secrets), because the account that
	// holds the creds is usually the account to submit from.
	Credentials []programAccountCred `json:"credentials,omitempty"`
}

type programAccountCred struct {
	ID        int64  `json:"id"`
	PoolName  string `json:"pool_name,omitempty"`
	Status    string `json:"status,omitempty"`
	HasSecret bool   `json:"has_secret"`
}

type programAccountsOut struct {
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
	URL      string `json:"url,omitempty"`
	// Source says where the holder list came from: "programs" (the Programs
	// page cache, refreshed every 2h), "catalog" (the bbcatalog sync blob),
	// "live" (this request probed each account), or "none".
	Source string `json:"source"`
	// Holders can see the program; Others are the platform's other accounts.
	Holders []programAccountRow `json:"holders"`
	Others  []programAccountRow `json:"others"`
	// CanProbe is true when a live check is implemented for this platform.
	CanProbe bool   `json:"can_probe"`
	Note     string `json:"note,omitempty"`
}

// programsCacheAccountsMap indexes the Programs page cache as
// "<platform>|<handle>" -> the account labels that fetched it.
//
// That cache is the better record of who can see what: it is rebuilt every 2
// hours from a per-account fetch, where bbp_program_accounts is only written by
// the full catalog sync, which needs every platform token valid at once and may
// never have completed. It is one large JSON blob, and the findings list
// consults it for every row, so the index is memoized like its counterpart.
var (
	progCacheAcctMu sync.Mutex
	progCacheAcct   map[string][]string
	progCacheAcctAt time.Time
)

func programsCacheAccountsMap() map[string][]string {
	progCacheAcctMu.Lock()
	defer progCacheAcctMu.Unlock()
	if progCacheAcct != nil && time.Since(progCacheAcctAt) < progAcctTTL {
		return progCacheAcct
	}
	m := map[string][]string{}
	if payload, ok := loadProgramsCache(); ok {
		for _, p := range payload.Programs {
			if len(p.Sources) == 0 || p.Handle == "" {
				continue
			}
			m[strings.ToLower(p.Platform+"|"+p.Handle)] = append([]string(nil), p.Sources...)
		}
	}
	progCacheAcct, progCacheAcctAt = m, time.Now()
	return m
}

// programAccountLabels resolves which account labels can see a program from
// what is already stored, best source first. Returns nil when nothing is
// recorded — which means "never checked", NOT "no account has it".
func programAccountLabels(platform, handle string) (labels []string, source string) {
	key := strings.ToLower(platform + "|" + handle)
	if l := programsCacheAccountsMap()[key]; len(l) > 0 {
		return append([]string(nil), l...), "programs"
	}
	// The catalog sync blob, keyed "<source>|<handle>" (source == platform code
	// for the four authenticated platforms).
	if l := programAccountsMap()[key]; len(l) > 0 {
		return append([]string(nil), l...), "catalog"
	}
	return nil, "none"
}

// programCredsFor indexes this operator's claimed test credentials for one
// program by account label.
func programCredsFor(platform, handle string) map[string][]programAccountCred {
	out := map[string][]programAccountCred{}
	rows, err := db.ListProgramCredentials(platform)
	if err != nil {
		return out
	}
	for _, pc := range rows {
		if !strings.EqualFold(pc.ProgramSlug, handle) {
			continue
		}
		out[pc.AccountLabel] = append(out[pc.AccountLabel], programAccountCred{
			ID: pc.ID, PoolName: pc.PoolName, Status: pc.Status,
			HasSecret: pc.Login != "" || pc.Secret != "",
		})
	}
	return out
}

// buildProgramAccountsCard splits the platform's accounts into the ones that
// hold the program and the ones that do not. probe, when non-nil, is a live
// result keyed by label and overrides the stored lists.
func buildProgramAccountsCard(platform, handle string, probe map[string]string) programAccountsOut {
	out := programAccountsOut{
		Platform: platform, Handle: handle,
		CanProbe: canProbeProgramVisibility(platform),
		Holders:  []programAccountRow{}, Others: []programAccountRow{},
	}
	if u, _ := resolveProgramURL(platform, handle, nil); u != "" {
		out.URL = u
	}

	var labels []string
	if probe != nil {
		out.Source = "live"
		for label, verdict := range probe {
			if verdict == "yes" {
				labels = append(labels, label)
			}
		}
	} else {
		labels, out.Source = programAccountLabels(platform, handle)
	}
	holder := map[string]bool{}
	for _, l := range labels {
		holder[strings.ToLower(strings.TrimSpace(l))] = true
	}

	creds := programCredsFor(platform, handle)
	rows, err := db.ListBBPAccounts(platform)
	if err != nil {
		out.Note = "could not read your accounts: " + err.Error()
		return out
	}
	for _, a := range rows {
		name := accountDisplayName(a)
		row := programAccountRow{
			Label: name, Email: a.Email, Username: a.Username,
			Enabled: a.Enabled, HasToken: a.Token != "",
			Probe:       probe[name],
			Credentials: creds[a.Label],
		}
		if holder[strings.ToLower(name)] {
			out.Holders = append(out.Holders, row)
			continue
		}
		out.Others = append(out.Others, row)
	}
	// A label recorded by a sync whose account has since been renamed or removed
	// still belongs on the card — dropping it would silently understate who can
	// submit. Carry it through with no account detail.
	known := map[string]bool{}
	for _, r := range out.Holders {
		known[strings.ToLower(r.Label)] = true
	}
	for _, l := range labels {
		if l = strings.TrimSpace(l); l != "" && !known[strings.ToLower(l)] {
			known[strings.ToLower(l)] = true
			out.Holders = append(out.Holders, programAccountRow{Label: l, Probe: probe[l]})
		}
	}
	sort.Slice(out.Holders, func(i, j int) bool { return out.Holders[i].Label < out.Holders[j].Label })
	sort.Slice(out.Others, func(i, j int) bool { return out.Others[i].Label < out.Others[j].Label })

	switch {
	case len(out.Holders) > 0:
	case out.Source == "live":
		out.Note = "No account of yours can see this program — it may be a private invite you do not hold, or the handle may be wrong."
	case len(rows) == 0:
		out.Note = "No " + strings.ToUpper(platform) + " account is configured yet. Add one under Settings → Accounts."
	case out.CanProbe:
		out.Note = "Not recorded yet. Check now asks each account whether it can see this program."
	default:
		out.Note = "Not recorded yet, and a live check is not available for this platform — run a Platforms catalog sync to fill it in."
	}
	return out
}

// accountDisplayName matches bbcatalog's visibilityName: the label a sync would
// have recorded. Both must agree or stored labels never match an account row.
func accountDisplayName(a db.BBPAccount) string {
	if s := strings.TrimSpace(a.Label); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.Username); s != "" {
		return s
	}
	return strings.TrimSpace(a.Email)
}

func canProbeProgramVisibility(platform string) bool {
	return platform == "ywh" || platform == "h1"
}

// probeProgramVisibility asks each configured account whether it can see one
// program: a single authenticated GET of that program's own endpoint, where 200
// means visible and 403/404 means not. Returns label -> "yes" | "no" | reason.
//
// Only h1 and ywh are implemented: both expose a per-program endpoint that
// answers with one call. Bugcrowd and Intigriti would need a full program-list
// walk per account, which is what the catalog sync is for.
func probeProgramVisibility(platform, handle string) map[string]string {
	accts := accounts.For(platform)
	out := make(map[string]string, len(accts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, a := range accts {
		a := a
		name := strings.TrimSpace(a.Label)
		if name == "" {
			name = strings.TrimSpace(a.Username)
		}
		if name == "" {
			name = strings.TrimSpace(a.Email)
		}
		if name == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdict := probeOneAccount(platform, handle, a)
			mu.Lock()
			out[name] = verdict
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

func probeOneAccount(platform, handle string, a accounts.Account) string {
	client := &http.Client{Timeout: 20 * time.Second}
	switch platform {
	case "ywh":
		token := a.Token
		if token == "" && a.Email != "" && a.Password != "" {
			jwt, err := ywhReauth(a.Email, a.Password, a.TOTPSecret)
			if err != nil {
				return "no token (" + err.Error() + ")"
			}
			token = jwt
			ywhPersistToken(a, jwt)
		}
		if token == "" {
			return "no token stored"
		}
		code := probeStatus(client, "https://api.yeswehack.com/programs/"+url.PathEscape(handle), map[string]string{
			"Authorization": "Bearer " + token,
		})
		// An expired JWT answers 401 for every program, which would read as
		// "this account does not have it". Re-auth once and ask again.
		if code == http.StatusUnauthorized && a.Email != "" && a.Password != "" {
			if jwt, err := ywhReauth(a.Email, a.Password, a.TOTPSecret); err == nil {
				ywhPersistToken(a, jwt)
				code = probeStatus(client, "https://api.yeswehack.com/programs/"+url.PathEscape(handle), map[string]string{
					"Authorization": "Bearer " + jwt,
				})
			}
		}
		return probeVerdict(code)
	case "h1":
		if a.Token == "" {
			return "no API token stored"
		}
		code := probeStatus(client, h1StructuredScopesURL(handle), map[string]string{
			"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(a.Username+":"+a.Token)),
		})
		return probeVerdict(code)
	}
	return "not supported for this platform"
}

func probeStatus(client *http.Client, u string, headers map[string]string) int {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return -1
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func probeVerdict(code int) string {
	switch {
	case code == http.StatusOK:
		return "yes"
	case code == http.StatusNotFound || code == http.StatusForbidden:
		return "no"
	case code == http.StatusUnauthorized:
		return "token rejected (401) — refresh this account"
	case code == http.StatusTooManyRequests:
		return "rate limited (429) — try again shortly"
	case code < 0:
		return "could not reach the platform"
	default:
		return fmt.Sprintf("unclear (HTTP %d)", code)
	}
}

// GET /api/programs/accounts?platform=&handle=  — who can submit here.
// GET /api/programs/accounts?...&finding_id=N   — takes both from the finding.
func apiProgramAccounts(c *gin.Context) {
	_ = db.Init()
	platform, handle := strings.ToLower(strings.TrimSpace(c.Query("platform"))), strings.TrimSpace(c.Query("handle"))
	if id := strings.TrimSpace(c.Query("finding_id")); id != "" && handle == "" {
		p, h, err := findingProgramRef(id)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		platform, handle = p, h
	}
	if platform == "" || !validProgramHandle(handle) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and a valid program handle are required"})
		return
	}
	c.JSON(http.StatusOK, buildProgramAccountsCard(platform, handle, nil))
}

// POST /api/programs/accounts/check — live probe, then store the answer so the
// chip is filled from then on.
func apiProgramAccountsCheck(c *gin.Context) {
	_ = db.Init()
	var body struct {
		Platform  string `json:"platform"`
		Handle    string `json:"handle"`
		FindingID string `json:"finding_id"`
	}
	_ = c.ShouldBindJSON(&body)
	platform, handle := strings.ToLower(strings.TrimSpace(body.Platform)), strings.TrimSpace(body.Handle)
	if body.FindingID != "" && handle == "" {
		p, h, err := findingProgramRef(body.FindingID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		platform, handle = p, h
	}
	if platform == "" || !validProgramHandle(handle) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "platform and a valid program handle are required"})
		return
	}
	if !canProbeProgramVisibility(platform) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "a live check is only available for HackerOne and YesWeHack"})
		return
	}
	probe := probeProgramVisibility(platform, handle)
	if len(probe) == 0 {
		c.JSON(http.StatusOK, buildProgramAccountsCard(platform, handle, nil))
		return
	}
	// Only persist when at least one account answered cleanly. A platform-wide
	// outage would otherwise overwrite a good list with "nobody".
	var holders []string
	answered := false
	for label, verdict := range probe {
		switch verdict {
		case "yes":
			answered = true
			holders = append(holders, label)
		case "no":
			answered = true
		}
	}
	if answered {
		if err := bbcatalog.SaveProgramVisibility(platform, handle, holders); err == nil {
			invalidateProgramAccountsCache()
		}
	}
	audit(c, "programs.accounts.check", platform+"/"+handle, fmt.Sprintf("%d of %d account(s) can see it", len(holders), len(probe)))
	c.JSON(http.StatusOK, buildProgramAccountsCard(platform, handle, probe))
}

// findingProgramRef reads a finding's platform + program handle. The
// scope_program stored with its judgement ("ywh acme") is the fallback for a
// finding whose own program column was never filled.
func findingProgramRef(idStr string) (platform, handle string, err error) {
	id, perr := strconv.ParseInt(strings.TrimSpace(idStr), 10, 64)
	if perr != nil || id <= 0 {
		return "", "", fmt.Errorf("invalid finding id %q", idStr)
	}
	f, ferr := db.GetFinding(id)
	if ferr != nil || f == nil {
		return "", "", fmt.Errorf("finding %s not found", idStr)
	}
	platform, handle = strings.ToLower(f.Platform), f.Program
	if handle == "" && f.AI != nil && f.AI.ScopeProgram != "" {
		platform, handle = db.ProgramOf(f.AI.ScopeProgram)
	}
	if handle == "" {
		return "", "", fmt.Errorf("finding %s has no program set", idStr)
	}
	return platform, handle, nil
}
