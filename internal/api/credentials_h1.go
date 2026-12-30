package api

// HackerOne credential engine (per-account web session). Mirrors the YWH engine
// shape but over GraphQL: discover programs with credentials, then per opted-in
// program enumerate structured scopes (REST) and, per scope, read the claimed
// credential or claim it via a credential inquiry. Session liveness is tracked on
// the H1WebSession row so the UI can flag "session expired → re-paste".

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

// markH1SessionStatus records a session's liveness and notifies ONCE on the
// ok→expired transition. A dead H1 session makes every discovery/claim quietly
// return nothing, so without this the only symptom is "nothing happens" — the
// operator finds out by accident. Notifying on the edge (not on every check)
// keeps a long-dead session from spamming the channel.
func markH1SessionStatus(accountID int64, status, username, label string) {
	prev := ""
	if cur, err := db.GetH1WebSession(accountID); err == nil && cur != nil {
		prev = strings.TrimSpace(cur.Status)
	}
	_ = db.SetH1WebSessionStatus(accountID, status, username)
	if status != "expired" || strings.EqualFold(prev, "expired") {
		return
	}
	who := strings.TrimSpace(label)
	if who == "" {
		who = "account " + strconv.FormatInt(accountID, 10)
	}
	_ = db.CreateNotification(db.Notification{
		Kind:  "credentials",
		Title: "HackerOne session expired",
		Body:  fmt.Sprintf("%s: credential discovery and claiming are paused until a fresh web session is pasted.", who),
		Link:  "/settings",
	})
	utils.SendDiscordText("credentials_sessions", fmt.Sprintf("[AUTH] **HackerOne session expired** — account **%s**. Credential discovery/claim is paused until you paste a fresh session (Settings ▸ Platforms).", who))
}

var h1KeepaliveOnce sync.Once

// StartH1SessionKeepalive pings each stored H1 web session on a timer. The
// session cookie has a sliding expiry, so one cheap authenticated call keeps a
// pasted session alive far longer than the once-daily sweep would — and when one
// does die, the status flips (and the notification fires) right away instead of
// at the next claim. Safe to start unconditionally: it no-ops with no sessions.
func StartH1SessionKeepalive() {
	h1KeepaliveOnce.Do(func() {
		go func() {
			time.Sleep(3 * time.Minute) // let boot settle
			for {
				alive, dead := 0, 0
				for _, hs := range h1AccountsWithSessions() {
					if uname, err := h1CurrentUsername(hs.sess); err != nil {
						markH1SessionStatus(hs.acct.ID, "expired", "", hs.label)
						dead++
					} else {
						markH1SessionStatus(hs.acct.ID, "ok", uname, hs.label)
						alive++
					}
					time.Sleep(credCallDelay)
				}
				if alive+dead > 0 {
					log.Printf("[INFO] h1 session keepalive: %d alive, %d expired", alive, dead)
				}
				time.Sleep(6 * time.Hour)
			}
		}()
	})
}

type h1AcctSession struct {
	acct  accounts.Account
	sess  *db.H1WebSession
	label string
}

// anyH1Session reports whether at least one H1 account has a pasted web session.
func anyH1Session() bool {
	rows, err := db.ListH1WebSessions()
	if err != nil {
		return false
	}
	for _, s := range rows {
		if strings.TrimSpace(s.SessionCookie) != "" {
			return true
		}
	}
	return false
}

// h1AccountsWithSessions pairs each H1 account that has a stored session cookie
// with that session.
func h1AccountsWithSessions() []h1AcctSession {
	var out []h1AcctSession
	for _, a := range accounts.For("h1") {
		sess, err := db.GetH1WebSession(a.ID)
		if err != nil || strings.TrimSpace(sess.SessionCookie) == "" {
			continue
		}
		out = append(out, h1AcctSession{acct: a, sess: sess, label: credAccountLabel(a)})
	}
	return out
}

// h1CredEmail is the address submitted when claiming an inquiry-type credential.
// It prefers the per-session override and otherwise falls back to the account's
// own stored email, so adding the email once on the account (Settings ▸ Platforms)
// is enough — no need to also retype it on every pasted session.
func h1CredEmail(a accounts.Account, sess *db.H1WebSession) string {
	if sess != nil {
		if v := strings.TrimSpace(sess.CredEmail); v != "" {
			return v
		}
	}
	return strings.TrimSpace(a.Email)
}

// credentialDiscoverH1 lists each session-backed H1 account's programs that offer
// credentials (upserting a program-level marker) and probes the opted-in ones.
func credentialDiscoverH1() (programsSeen, claimed int, err error) {
	sessions := h1AccountsWithSessions()
	if len(sessions) == 0 {
		return 0, 0, nil
	}
	autoset := map[string]bool{}
	if ws, e := db.ListAutoClaimPrograms(); e == nil {
		for _, w := range ws {
			if w.Platform == "h1" {
				autoset[w.ProgramSlug] = true
			}
		}
	}
	now := time.Now().UTC().Unix()
	// One snapshot for the whole pass: the lookups below sit inside a
	// per-program and a per-scope loop.
	ix := newCredIndex("h1")
	for _, hs := range sessions {
		uname, ue := h1CurrentUsername(hs.sess)
		if ue != nil {
			markH1SessionStatus(hs.acct.ID, "expired", "", hs.label)
			if err == nil {
				err = ue
			}
			continue
		}
		markH1SessionStatus(hs.acct.ID, "ok", uname, hs.label)
		label := uname
		if label == "" {
			label = hs.label
		}
		progs, pe := h1DiscoverCredPrograms(hs.sess)
		if pe != nil {
			markH1SessionStatus(hs.acct.ID, "expired", uname, label)
			if err == nil {
				err = pe
			}
			continue
		}
		for _, p := range progs {
			// Program-level marker (pool_id "") so the program lists even before
			// per-scope enumeration resolves it into real rows.
			if cur := ix.get(p.Handle, hs.acct.ID, ""); cur == nil {
				_, _ = db.UpsertProgramCredential(db.ProgramCredential{
					Platform: "h1", ProgramSlug: p.Handle, ProgramTitle: p.Name,
					AccountID: hs.acct.ID, AccountLabel: label, PoolID: "",
					PoolName: "(program offers credentials)", Status: db.CredStatusAvailable, LastAttemptAt: now,
				})
			}
			programsSeen++
			// Probe EVERY program, not just opted-in ones: reading a scope's
			// already-granted credential is a read, and gating it behind opt-in
			// left sets the programs had already issued sitting invisible. Only
			// autoClaim (submitting an inquiry — an outward request) stays opt-in.
			claimed += credentialProbeH1Program(hs.acct, hs.sess, p.Handle, p.Name, autoset[p.Handle], label, ix)
			time.Sleep(credCallDelay)
		}
	}
	return programsSeen, claimed, err
}

// credentialProbeH1Program enumerates a program's structured scopes (REST) and,
// per scope that offers credentials, reads the claimed set or claims via inquiry.
func credentialProbeH1Program(a accounts.Account, sess *db.H1WebSession, slug, title string, autoClaim bool, label string, ix *credIndex) int {
	now := time.Now().UTC().Unix()
	credEmail := h1CredEmail(a, sess)
	if ix == nil {
		ix = newCredIndex("h1")
	}
	// Recover the program title from the marker row if the caller (sweep) has none.
	if title == "" {
		if ph := ix.get(slug, a.ID, ""); ph != nil && ph.ProgramTitle != "" {
			title = ph.ProgramTitle
		}
	}
	scopes, err := h1ListScopeCreds(sess, slug)
	if err != nil {
		if strings.Contains(err.Error(), "session invalid") {
			markH1SessionStatus(a.ID, "expired", "", label)
		}
		_, _ = db.UpsertProgramCredential(db.ProgramCredential{
			Platform: "h1", ProgramSlug: slug, ProgramTitle: title, AccountID: a.ID,
			AccountLabel: label, PoolID: "", Status: db.CredStatusError,
			LastError: credErrStr(err), LastAttemptAt: now,
		})
		return 0
	}
	newClaims, scopeRows := 0, 0
	for _, sc := range scopes {
		creds, inquiryID := sc.Credentials, sc.InquiryID
		reqDomain := h1InquiryRequiredDomain(sc.InquiryDesc)
		// A prompt that names OUR own alias domain is unambiguous — the address we
		// would send is provably the one asked for — so the daily sweep may answer
		// it without the program being opted in. Anything vaguer stays opt-in only.
		reqDomainMatches := reqDomain != "" && strings.HasSuffix(strings.ToLower(credEmail), "@"+reqDomain)
		if creds == "" && inquiryID == "" {
			continue // scope has no credentials
		}
		scopeRows++
		poolID := strconv.Itoa(sc.ScopeID)
		poolName := sc.Asset
		prev := ix.get(slug, a.ID, poolID)
		row := db.ProgramCredential{
			Platform: "h1", ProgramSlug: slug, ProgramTitle: title, AccountID: a.ID,
			AccountLabel: label, PoolID: poolID, PoolName: poolName, LastAttemptAt: now,
		}
		switch {
		case creds != "":
			row.Status, row.Secret = db.CredStatusClaimed, creds
			if prev != nil && prev.Status == db.CredStatusClaimed {
				row.ClaimedAt = prev.ClaimedAt
			} else {
				row.ClaimedAt = now
				newClaims++
				notifyCredentialClaimed("h1", slug, title, label, poolName)
			}
		case inquiryID != "" && credEmail != "" && reqDomain != "" && !strings.HasSuffix(strings.ToLower(credEmail), "@"+reqDomain):
			// The program names a required email domain and ours doesn't match.
			// H1 accepts ONE response per inquiry with no way to amend it, so a
			// wrong address burns the claim for good — refuse rather than guess.
			row.Status = db.CredStatusBlocked
			row.LastError = fmt.Sprintf("this program requires an @%s address (you have %s); set a matching cred email on this H1 session, then claim", reqDomain, credEmail)
		case inquiryID != "" && credEmail != "" && (autoClaim || reqDomainMatches):
			details := h1InquiryDetails(sc.InquiryDesc, sess.Username, credEmail)
			ok, raw, ce := h1ClaimInquiry(sess, inquiryID, details)
			switch {
			case ce != nil && strings.Contains(strings.ToLower(ce.Error()), "already submitted"):
				// Benign: the inquiry went in on an earlier pass.
				row.Status, row.LastError, row.RawJSON = db.CredStatusAvailable, "inquiry sent before; waiting for HackerOne to hand out the login", raw
			case ce != nil:
				row.Status, row.LastError, row.RawJSON = db.CredStatusError, credErrStr(ce), raw
			case ok:
				// Re-read just this scope to see if it provisioned immediately.
				if c2, _, _, re := h1FetchScopeCred(sess, slug, sc.ScopeID); re == nil && c2 != "" {
					row.Status, row.Secret, row.ClaimedAt = db.CredStatusClaimed, c2, now
					newClaims++
					notifyCredentialClaimed("h1", slug, title, label, poolName)
				} else {
					row.Status, row.LastError = db.CredStatusAvailable, "inquiry sent; waiting for HackerOne to hand out the login"
				}
			default:
				row.Status, row.LastError = db.CredStatusAvailable, "inquiry submit was not successful"
			}
			_ = reqDomain
			time.Sleep(credCallDelay)
		case inquiryID != "":
			row.Status = db.CredStatusAvailable
			switch {
			case credEmail == "" && reqDomain != "":
				row.LastError = fmt.Sprintf("needs an @%s address; set a cred email on this H1 session, then claim", reqDomain)
			case credEmail == "":
				row.LastError = "no cred email for this account; add an Email on the account (Settings ▸ Platforms) or a cred email on its H1 session"
			}
		default:
			row.Status = db.CredStatusAvailable
		}
		// A scope we held a set for no longer returns one: the credential is
		// gone. Only report it when the scope was read successfully — a transient
		// error status means we do not know, not that it was revoked. Keep the
		// stored secret as the record of what was held.
		if prev != nil && prev.Status == db.CredStatusClaimed &&
			row.Status != db.CredStatusClaimed && row.Status != db.CredStatusError {
			row.Secret = prev.Secret
			row.Login = prev.Login
			row.ClaimedAt, row.RevokedAt = prev.ClaimedAt, now
			_, _ = db.UpsertProgramCredential(row)
			notifyCredentialRevoked("h1", slug, title, label, credPoolLabel(&row))
			continue
		}
		_, _ = db.UpsertProgramCredential(row)
	}
	// Once real per-scope rows exist, drop the program-level placeholder.
	if scopeRows > 0 {
		if ph := ix.get(slug, a.ID, ""); ph != nil {
			_ = db.DeleteProgramCredential(ph.ID)
		}
	}
	return newClaims
}
