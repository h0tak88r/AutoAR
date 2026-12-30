package api

// Credentials engine: discovers program test-credential pools and (for opted-in
// programs) claims them, per account. It reuses the per-account YWH auth path
// (token → reauth-on-401 → persist) already proven by fetchYWHPrograms, so no
// new sign-in plumbing. "Every account claims its own set" (the operator's
// choice), bounded by per-program opt-in so small pools aren't drained.
//
// Two entry points:
//   - credentialSweepOnce: daily daemon — opted-in programs only, probe + claim.
//   - credentialScanAll:    on-demand — iterate all programs to populate the
//     "programs with credentials" list (claims only the opted-in ones).

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// credCallDelay paces outbound platform calls so a sweep is gentle on the API
// (and on limited credential pools).
const credCallDelay = 400 * time.Millisecond

var (
	credSweepMu     sync.Mutex // serialize sweeps/scans — never two at once
	credDaemonOnce  sync.Once
	credScanRunning bool
	credScanMu      sync.Mutex
)

// credAccountLabel names the account for the "which creds for which account"
// column: label, else username, else email.
func credAccountLabel(a accounts.Account) string {
	if s := strings.TrimSpace(a.Label); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.Username); s != "" {
		return s
	}
	return strings.TrimSpace(a.Email)
}

// ywhAccountToken returns a usable JWT for an account, minting one from stored
// email+password (+TOTP) if there's no cached token.
func ywhAccountToken(a accounts.Account) (string, bool) {
	token := a.Token
	if token == "" && a.Email != "" && a.Password != "" {
		if jwt, err := ywhReauth(a.Email, a.Password, a.TOTPSecret); err == nil {
			token = jwt
			ywhPersistToken(a, jwt)
		}
	}
	return token, token != ""
}

// ywhGetCredsWithReauth fetches pools, re-authenticating once on a 401 if the
// account carries login creds. Returns the (possibly refreshed) token.
func ywhGetCredsWithReauth(a accounts.Account, token, slug string) (raw string, pools []ywhCredPool, status int, used string, err error) {
	raw, pools, status, err = ywhGetCredentials(token, slug)
	if err != nil && isYWHUnauthorized(err) && a.Email != "" && a.Password != "" {
		if jwt, rerr := ywhReauth(a.Email, a.Password, a.TOTPSecret); rerr == nil {
			token = jwt
			ywhPersistToken(a, jwt)
			raw, pools, status, err = ywhGetCredentials(token, slug)
		}
	}
	return raw, pools, status, token, err
}

// credErrStr redacts and caps an error for storage in last_error (any webhook
// token in the message is masked first).
func credErrStr(err error) string {
	if err == nil {
		return ""
	}
	s := utils.RedactWebhookURL(err.Error())
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// credKey identifies one stored credential row.
type credKey struct {
	slug      string
	accountID int64
	poolID    string
}

// credIndex is a one-shot snapshot of the stored rows for a platform, keyed by
// (program, account, pool), plus a record of which keys this pass looked at.
//
// It replaces a findExistingCred that re-ran ListProgramCredentials — a full
// table scan — on every single lookup. Six of the eight call sites are inside
// per-program or per-scope loops, so one H1 sweep over P programs scanned the
// whole table once per program and again per scope.
//
// The "which keys did we look at" half is what makes revocation detectable: a
// row the upstream list no longer mentions is never looked up, so anything
// still marked claimed and never seen is a set this account no longer holds.
type credIndex struct {
	rows map[credKey]*db.ProgramCredential
	seen map[credKey]bool
}

func newCredIndex(platform string) *credIndex {
	ix := &credIndex{rows: make(map[credKey]*db.ProgramCredential), seen: make(map[credKey]bool)}
	rows, err := db.ListProgramCredentials(platform)
	if err != nil {
		return ix
	}
	for i := range rows {
		ix.rows[credKey{rows[i].ProgramSlug, rows[i].AccountID, rows[i].PoolID}] = &rows[i]
	}
	return ix
}

// get returns the stored row for a key, marking it as still present upstream.
func (ix *credIndex) get(slug string, accountID int64, poolID string) *db.ProgramCredential {
	k := credKey{slug, accountID, poolID}
	ix.seen[k] = true
	return ix.rows[k]
}

// claimedButUnseen lists the account's rows that still say "claimed" but were
// never looked up in this pass — the upstream list dropped them.
func (ix *credIndex) claimedButUnseen(accountID int64) []*db.ProgramCredential {
	var out []*db.ProgramCredential
	for k, row := range ix.rows {
		if k.accountID == accountID && !ix.seen[k] && row.Status == db.CredStatusClaimed {
			out = append(out, row)
		}
	}
	return out
}

// findExistingCred looks up one row without an index, for the handful of
// one-off call sites outside a loop.
func findExistingCred(platform, slug string, accountID int64, poolID string) *db.ProgramCredential {
	rows, err := db.ListProgramCredentials(platform)
	if err != nil {
		return nil
	}
	for i := range rows {
		if rows[i].ProgramSlug == slug && rows[i].AccountID == accountID && rows[i].PoolID == poolID {
			return &rows[i]
		}
	}
	return nil
}

// credPoolLabel names a pool for an alert: its name, else its id.
func credPoolLabel(row *db.ProgramCredential) string {
	if s := strings.TrimSpace(row.PoolName); s != "" {
		return s
	}
	return row.PoolID
}

// markCredentialRevoked records that a set we used to hold is gone and fires the
// alert. Until now notifyCredentialRevoked was only reachable from
// credentialProbeProgram — the legacy per-program YWH probe, which nothing
// calls — so no revocation alert had fired on any live path. The stored
// login/secret are deliberately kept: they are the record of what was held when
// the credential worked.
func markCredentialRevoked(prev *db.ProgramCredential, status string, now int64) {
	row := *prev
	row.Status = status
	row.RevokedAt = now
	row.LastAttemptAt = now
	_, _ = db.UpsertProgramCredential(row)
	notifyCredentialRevoked(row.Platform, row.ProgramSlug, row.ProgramTitle, row.AccountLabel, credPoolLabel(&row))
}

// credentialProbeProgram probes one program for one account, upserts a row per
// pool, and (when autoClaim) claims available pools. Returns new-claim count and
// the possibly-refreshed token.
func credentialProbeProgram(a accounts.Account, token, slug, title string, autoClaim bool) (int, string) {
	now := time.Now().UTC().Unix()
	label := credAccountLabel(a)
	raw, pools, status, used, err := ywhGetCredsWithReauth(a, token, slug)
	if err != nil {
		if status == 404 {
			return 0, used // no credential feature for this program/account
		}
		st := db.CredStatusError
		if status == 403 {
			st = db.CredStatusBlocked // KYC / not accepted / insufficient signal
		}
		_, _ = db.UpsertProgramCredential(db.ProgramCredential{
			Platform: "ywh", ProgramSlug: slug, ProgramTitle: title,
			AccountID: a.ID, AccountLabel: label, PoolID: "",
			Status: st, LastError: credErrStr(err), RawJSON: raw, LastAttemptAt: now,
		})
		return 0, used
	}
	newClaims := 0
	for _, p := range pools {
		prev := findExistingCred("ywh", slug, a.ID, p.ID)
		row := db.ProgramCredential{
			Platform: "ywh", ProgramSlug: slug, ProgramTitle: title,
			AccountID: a.ID, AccountLabel: label,
			PoolID: p.ID, PoolName: p.Name, RawJSON: p.Raw, LastAttemptAt: now,
		}
		switch {
		case p.Assigned:
			row.Status = db.CredStatusClaimed
			row.Login, row.Secret = p.Login, p.Secret
			if prev != nil && prev.Status == db.CredStatusClaimed {
				row.ClaimedAt = prev.ClaimedAt
			} else {
				row.ClaimedAt = now
				newClaims++
				notifyCredentialClaimed("ywh", slug, title, label, p.ID)
			}
		case autoClaim && p.Available != 0:
			craw, login, secret, cstatus, cerr := ywhClaimCredential(used, slug, p.ID)
			switch {
			case cerr != nil:
				row.Status = db.CredStatusError
				if cstatus == 403 {
					row.Status = db.CredStatusBlocked
				}
				row.LastError, row.RawJSON = credErrStr(cerr), craw
			case login != "" || secret != "":
				row.Status, row.Login, row.Secret = db.CredStatusClaimed, login, secret
				row.ClaimedAt, row.RawJSON = now, craw
				newClaims++
				notifyCredentialClaimed("ywh", slug, title, label, p.ID)
			default:
				row.Status, row.RawJSON = db.CredStatusAvailable, craw
			}
			time.Sleep(credCallDelay)
		case p.Available == 0:
			row.Status = db.CredStatusPoolEmpty
			if prev != nil && prev.Status == db.CredStatusClaimed {
				row.RevokedAt = now
				notifyCredentialRevoked("ywh", slug, title, label, p.ID)
			}
		default:
			row.Status = db.CredStatusAvailable
			if prev != nil && prev.Status == db.CredStatusClaimed {
				row.RevokedAt = now
				notifyCredentialRevoked("ywh", slug, title, label, p.ID)
			}
		}
		_, _ = db.UpsertProgramCredential(row)
	}
	return newClaims, used
}

// ywhSyncUserCredentials fetches one account's full credential list from YWH's
// user-scoped endpoint and upserts a program_credentials row per entry (keyed by
// the credential id so multiple sets in one pool each get a row). Returns the
// count of newly-seen assigned (status "A") credentials. Reauths once on 401.
func ywhSyncUserCredentials(a accounts.Account, token string) (newClaims int, used string, err error) {
	now := time.Now().UTC().Unix()
	label := credAccountLabel(a)
	used = token
	creds, _, e := ywhGetUserCredentials(token)
	if e != nil && isYWHUnauthorized(e) && a.Email != "" && a.Password != "" {
		if jwt, re := ywhReauth(a.Email, a.Password, a.TOTPSecret); re == nil {
			used = jwt
			ywhPersistToken(a, jwt)
			creds, _, e = ywhGetUserCredentials(jwt)
		}
	}
	if e != nil {
		return 0, used, e
	}
	// One snapshot of the stored rows, so the per-credential lookup below is a
	// map hit rather than a full table scan, and so anything still marked
	// claimed that this fetch never mentioned can be reconciled afterwards.
	ix := newCredIndex("ywh")
	for _, c := range creds {
		poolID := strconv.Itoa(c.ID)
		if c.ID == 0 {
			poolID = c.PoolSlug
		}
		prev := ix.get(c.ProgramSlug, a.ID, poolID)
		row := db.ProgramCredential{
			Platform: "ywh", ProgramSlug: c.ProgramSlug, ProgramTitle: c.ProgramName,
			AccountID: a.ID, AccountLabel: label,
			PoolID: poolID, PoolName: c.PoolName,
			RawJSON: c.Raw, LastAttemptAt: now,
		}
		if strings.EqualFold(c.Status, "A") && (c.Login != "" || c.Secret != "") {
			row.Status, row.Login, row.Secret = db.CredStatusClaimed, c.Login, c.Secret
			if prev != nil && prev.Status == db.CredStatusClaimed {
				row.ClaimedAt = prev.ClaimedAt
			} else {
				row.ClaimedAt = now
				newClaims++
				notifyCredentialClaimed("ywh", c.ProgramSlug, c.ProgramName, label, c.PoolName)
			}
			_, _ = db.UpsertProgramCredential(row)
			continue
		}
		// Requested/pending (status R/REQ) or email-alias pools (no login/pass).
		row.Status = db.CredStatusAvailable
		if prev != nil && prev.Status == db.CredStatusClaimed {
			// A set we held has dropped out of "assigned": keep the login/secret
			// as the record of what it was, and alert.
			row.Login, row.Secret = prev.Login, prev.Secret
			row.ClaimedAt, row.RevokedAt = prev.ClaimedAt, now
			_, _ = db.UpsertProgramCredential(row)
			notifyCredentialRevoked("ywh", c.ProgramSlug, c.ProgramName, label, credPoolLabel(&row))
			continue
		}
		_, _ = db.UpsertProgramCredential(row)
	}
	// /user/credentials is authoritative for what this account holds, and
	// ywhGetUserCredentials errors rather than truncating (we returned above on
	// any error), so a row it never listed is a set we no longer hold.
	for _, gone := range ix.claimedButUnseen(a.ID) {
		markCredentialRevoked(gone, db.CredStatusAvailable, now)
	}
	return newClaims, used, nil
}

// credentialSweepOnce runs the daily pass: refresh every YWH account's assigned
// credentials (user-scoped), then claim opted-in H1 programs. Returns the count
// of new/updated credentials.
func credentialSweepOnce(reason string) int {
	credSweepMu.Lock()
	defer credSweepMu.Unlock()
	claimed := 0
	// ── YesWeHack: refresh every account's assigned credentials (user-scoped,
	// independent of opt-in — assigned creds should always be visible). ──
	for _, a := range accounts.For("ywh") {
		t, ok := ywhAccountToken(a)
		if !ok {
			continue
		}
		if n, _, e := ywhSyncUserCredentials(a, t); e != nil {
			log.Printf("[WARN] credential sweep ywh %s: %v", credAccountLabel(a), e)
		} else {
			claimed += n
		}
		time.Sleep(credCallDelay)
	}
	// ── HackerOne: a full pass over every discovered program. Reading a scope's
	// already-granted credential is free, so the daily sweep picks up anything a
	// program has issued since yesterday without the operator opting in. Whether
	// it also SUBMITS a request (an outward action) is decided per scope inside
	// credentialProbeH1Program — opted-in programs always, plus any request whose
	// prompt explicitly names our own alias domain, and never one whose prompt
	// demands a domain we can't satisfy. ──
	if ph, hc, he := credentialDiscoverH1(); he != nil {
		log.Printf("[WARN] credential sweep h1 (%d program(s) seen): %v", ph, he)
		claimed += hc
	} else {
		claimed += hc
	}
	log.Printf("[INFO] credential sweep (%s): %d new/updated credential(s)", reason, claimed)
	return claimed
}

// credentialScanAll iterates every YWH program for every account to populate the
// "programs with credentials" list. Claims only programs already opted in.
func credentialScanAll() (programsSeen int, claimed int, err error) {
	credSweepMu.Lock()
	defer credSweepMu.Unlock()
	ywhAccts := accounts.For("ywh")
	if len(ywhAccts) == 0 && !anyH1Session() {
		return 0, 0, fmt.Errorf("no YesWeHack accounts or HackerOne web sessions configured")
	}
	// ── YesWeHack: one user-scoped fetch per account (all assigned creds). ──
	for _, a := range ywhAccts {
		t, ok := ywhAccountToken(a)
		if !ok {
			continue
		}
		n, _, e := ywhSyncUserCredentials(a, t)
		if e != nil {
			if err == nil {
				err = e
			}
			continue
		}
		claimed += n
		programsSeen++
		time.Sleep(credCallDelay)
	}
	// ── HackerOne discovery (per-account web session) ──
	hp, hc, he := credentialDiscoverH1()
	programsSeen += hp
	claimed += hc
	if he != nil && err == nil {
		err = he
	}
	log.Printf("[INFO] credential full scan: %d account/program sync(s), %d new claim(s)", programsSeen, claimed)
	return programsSeen, claimed, err
}

// runCredentialScanAsync runs a full scan in the background (operator-triggered).
func runCredentialScanAsync() bool {
	credScanMu.Lock()
	if credScanRunning {
		credScanMu.Unlock()
		return false
	}
	credScanRunning = true
	credScanMu.Unlock()
	go func() {
		defer func() {
			credScanMu.Lock()
			credScanRunning = false
			credScanMu.Unlock()
		}()
		if _, _, err := credentialScanAll(); err != nil {
			log.Printf("[WARN] credential full scan: %v", err)
		}
	}()
	return true
}

// StartCredentialDaemon runs the daily claim sweep. It no-ops cheaply when no
// program is opted in, so it's safe to start unconditionally at boot.
func StartCredentialDaemon() {
	credDaemonOnce.Do(func() {
		go func() {
			time.Sleep(90 * time.Second) // let boot settle
			credentialSweepOnce("startup")
			t := time.NewTicker(24 * time.Hour)
			defer t.Stop()
			for range t.C {
				credentialSweepOnce("daily")
			}
		}()
	})
}

// credentialProgramURL is the program's own page on its platform
// (hackerone.com/<handle>, yeswehack.com/programs/<slug>), preferring the
// catalog's stored URL. Credential notifications link straight there: a
// claimed set exists to be used ON the program, and the in-app Credentials
// tab was retired in v4.88.0 — a relative link had nowhere good to land.
func credentialProgramURL(platform, slug string) string {
	exact, _ := db.CatalogProgramsByHandle([]string{slug})
	u, _ := resolveProgramURL(platform, slug, exact)
	return u
}

func notifyCredentialClaimed(platform, slug, title, account, pool string) {
	name := title
	if name == "" {
		name = slug
	}
	plat := strings.ToUpper(platform)
	_ = db.CreateNotification(db.Notification{
		Kind:  "credentials",
		Title: "Credentials claimed",
		Body:  fmt.Sprintf("%s · %s, claimed by %s", plat, name, account),
		Link:  credentialProgramURL(platform, slug),
	})
	// Secrets are NEVER sent to Discord — only which account claimed where.
	utils.SendDiscordText("credentials_claims", fmt.Sprintf("[CLAIMED] **Credentials claimed** — %s · **%s** by account **%s** (pool `%s`)", plat, name, account, pool))
}

func notifyCredentialRevoked(platform, slug, title, account, pool string) {
	name := title
	if name == "" {
		name = slug
	}
	plat := strings.ToUpper(platform)
	_ = db.CreateNotification(db.Notification{
		Kind:  "credentials",
		Title: "Credentials revoked",
		Body:  fmt.Sprintf("%s · %s: the set of %s is gone. AutoAR tries again.", plat, name, account),
		Link:  credentialProgramURL(platform, slug),
	})
	utils.SendDiscordText("credentials_claims", fmt.Sprintf("[WARNING] **Credentials revoked** — %s · **%s** (account **%s**, pool `%s`). AutoAR tries again.", plat, name, account, pool))
}
