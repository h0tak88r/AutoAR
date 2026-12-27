package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Saving a sign-in on the page Browser. A person who hands a browser back is asked whether
// to keep what they did there. Nothing is saved without that click.

// savedSignInNote is the note of an account that a hunt knows only by its saved sign-in.
// AutoAR writes the same (huntSignInNote), agent/autoar_creds.go knows the words.
const savedSignInNote = "Its sign-in is saved: open it with saved_sign_in, and do not register the account."

type signInAccount struct {
	Login string `json:"login"`
	Host  string `json:"host"`
	Shown bool   `json:"shown"` // the page shows the login
}

type signInOffer struct {
	Offer    bool            `json:"offer"`
	Site     string          `json:"site,omitempty"`
	Accounts []signInAccount `json:"accounts,omitempty"` // of the hunt
	Opened   []string        `json:"opened,omitempty"`   // hosts out of scope that hold a part of it
}

// signInBrowser is the browser of a hunt that the person who asks has in control.
func (s *Server) signInBrowser(w http.ResponseWriter, r *http.Request) (*runBrowser, string) {
	b, run := s.browserFor(w, r)
	if b == nil {
		return nil, ""
	}
	if run == nil || run.owner.TaskID <= 0 || s.autoar == nil || s.autoar.origin == nil {
		return nil, ""
	}
	p, _ := requestPrincipal(r)
	return run, p.Username
}

// GET /api/browser/sign-in?id= says whether the browser holds a sign-in to save.
func (s *Server) browserSignIn(w http.ResponseWriter, r *http.Request) {
	b, who := s.signInBrowser(w, r)
	if b == nil {
		if r.URL.Query().Get("id") == "" || runBrowserByID(r.URL.Query().Get("id")) != nil {
			writeJSON(w, 200, signInOffer{})
		}
		return
	}
	offer, err := s.offerSignIn(r, b, who)
	if err != nil {
		log.Printf("[browser] offer to save a sign-in: %v", err)
		offer = signInOffer{}
	}
	s.writeMasked(w, r, "", offer)
}

func (s *Server) offerSignIn(r *http.Request, b *runBrowser, who string) (out signInOffer, err error) {
	creds, err := s.m.PG().TaskCredentialsContext(r.Context(), b.owner.TaskID)
	if err != nil {
		return out, err
	}
	wants := []string{}
	for _, c := range creds {
		if credentialFor(r, c).Username == c.Username { // a member does not see every one
			out.Accounts = append(out.Accounts, signInAccount{Login: c.Username, Host: c.Domain})
			wants = append(wants, c.Username)
		}
	}
	seen, err := b.asPerson(r.Context(), who, func(ctx context.Context, p *browserProc) (seenPage, error) {
		ctx, cancel := context.WithTimeout(ctx, signInLooks)
		defer cancel()
		return p.runCode(ctx, findSignInCode, map[string]any{"wants": append(wants, "\x00")}) // never none
	})
	if err != nil {
		return signInOffer{}, err
	}
	for i := range out.Accounts {
		out.Accounts[i].Shown = seen.Shown[i]
	}
	if seen.AsksLogin && !slices.Contains(seen.Shown, true) {
		return signInOffer{}, nil // nobody is signed in yet
	}
	in, opened, err := s.signInOf(r.Context(), b.owner.TaskID, seen, "", nil)
	if err != nil || b.holdsSaved(in) {
		return signInOffer{}, nil // nothing to save, or nothing new
	}
	out.Offer, out.Site, out.Opened = true, hostOnly(in.URL), opened
	return out, nil
}

// holdsSaved reports whether in is the saved sign-in that the browser started with.
func (b *runBrowser) holdsSaved(in signIn) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.as == nil {
		return false
	}
	was := (&signIn{State: b.as.state}).secrets()
	return slices.ContainsFunc(in.Secrets, func(v string) bool { return slices.Contains(was, v) })
}

// POST /api/browser/sign-in?id= saves what the browser holds as the sign-in of an account.
func (s *Server) browserSaveSignIn(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Login string   `json:"login"`
		Host  string   `json:"host"`  // where the hunt has the account; empty for a new one
		Shows string   `json:"shows"` // the text on the page that shows who is signed in
		Also  []string `json:"also"`  // of the opened hosts
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	b, who := s.signInBrowser(w, r)
	if b == nil {
		if runBrowserByID(r.URL.Query().Get("id")) != nil {
			writeErr(w, 409, "only the sign-in of a hunt's browser can be saved")
		}
		return
	}
	login, err := s.personSavesSignIn(r, b, who, strings.TrimSpace(req.Login), req.Host, strings.TrimSpace(req.Shows), req.Also)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.writeMasked(w, r, "", map[string]any{"ok": true, "login": login})
}

func (s *Server) personSavesSignIn(r *http.Request, b *runBrowser, who, login, host, shows string, also []string) (string, error) {
	ctx, taskID := r.Context(), b.owner.TaskID
	if login == "" || len(login) > 200 {
		return "", errors.New("name the account")
	}
	if err := checkShows(shows, seenPage{}); err != nil {
		return "", err
	}
	creds, err := s.m.PG().TaskCredentialsContext(ctx, taskID)
	if err != nil {
		return "", errors.New("the accounts of this hunt cannot be read right now")
	}
	creds = slices.DeleteFunc(creds, func(c db.TaskCredential) bool { return !strings.EqualFold(c.Username, login) })
	seen, err := b.asPerson(ctx, who, findSignIn(shows))
	if err != nil {
		return "", err
	}
	in, _, err := s.signInOf(ctx, taskID, seen, shows, also)
	if err != nil {
		return "", err
	}
	site := hostOnly(in.URL)
	c := db.TaskCredential{Domain: site, Username: login}
	if known := slices.IndexFunc(creds, func(c db.TaskCredential) bool { return c.Domain == host }); known >= 0 {
		c = creds[known]
	} else if len(creds) > 0 {
		c = credentialAt(creds, site)
	}
	if err := s.saveSignIn(ctx, taskID, who, c.Domain, c.Username, in); err != nil {
		return "", err
	}
	b.setUsedAs(c.Username, in)
	if len(creds) == 0 {
		if _, err := s.m.PG().UpsertTaskCredential(taskID, db.TaskCredentialInput{Domain: site, Username: login, Source: "user", Note: savedSignInNote}); err != nil {
			log.Printf("[browser] add the account of a saved sign-in: %v", err)
			return "", errors.New("the sign-in is saved, but this hunt could not be given the account")
		}
	}
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
		hint := "The operator signed in to " + site + " as " + c.Username + " and saved it. A work that needs this account starts its browser with saved_sign_in action=use."
		if _, err := s.hintTask(t, hint); err != nil {
			log.Printf("[browser] tell the hunt of a saved sign-in: %v", err)
		}
	}
	return c.Username, nil
}
