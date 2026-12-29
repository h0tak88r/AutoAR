package api

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// The sign-ins that a program hands out itself (internal/db/program_credentials.go), offered to
// a hunt beside the saved test accounts and given to it the same way. Their numbers are below 0,
// so one list of numbers names both. Only a set with a login and a password is offered: often
// that is what HackerOne gives as one text.

var (
	issuedLogin    = regexp.MustCompile(`(?i)\b(?:user(?:[ _-]?name)?|login|e-?mail)\b["']?\s*[:=]\s*["']?([^\s"',;]+)`)
	issuedPassword = regexp.MustCompile(`(?i)\bpass(?:word|code)?\b["']?\s*[:=]\s*["']?([^\s"']+)`)
)

// issuedPlace reports whether the name of a set is an address. Others are words, such as
// "Credentials for researchers".
func issuedPlace(name string) bool {
	return strings.Contains(name, ".") && !strings.ContainsFunc(name, unicode.IsSpace)
}

// issuedAccount is a set as a test account, without a password when its text names none, or
// several.
func issuedAccount(set db.ProgramCredential) *db.TargetTestAccount {
	// The engine knows such an account by the words of this note (issuedNote in artex/server/autoar_members.go).
	a := &db.TargetTestAccount{ID: -set.ID, Platform: set.Platform, Program: set.ProgramSlug, Role: "user",
		Host: firstNonEmptyStr(set.ProgramTitle, set.ProgramSlug), Login: set.Login, Secret: set.Secret, Note: "The program hands it out"}
	pool := strings.TrimSpace(set.PoolName)
	if set.Platform == "h1" && issuedPlace(pool) { // the asset of the scope it is for
		a.Host = pool
	} else if pool != "" && pool != manualCredPool {
		a.Note += ": " + pool
	}
	if a.Login == "" && strings.ContainsAny(strings.TrimSpace(set.Secret), " \t\r\n:=") {
		a.Secret = ""
		words := issuedPassword.FindAllStringSubmatch(set.Secret, -1)
		if len(words) == 1 {
			a.Secret = words[0][1]
			if user := issuedLogin.FindStringSubmatch(set.Secret); user != nil {
				a.Login = user[1]
			}
		} else {
			for _, w := range words {
				a.Former = append(a.Former, w[1]) // nobody can say whose each is, so they are only hidden
			}
		}
	}
	if set.AccountLabel != "" {
		a.Note += ". Claimed by " + set.AccountLabel
	}
	return a
}

// issuedAccounts are the sets that which picks and that name a password.
func issuedAccounts(which func(db.ProgramCredential) bool) ([]*db.TargetTestAccount, error) {
	sets, err := db.ListProgramCredentials("")
	if err != nil {
		return nil, err
	}
	var out []*db.TargetTestAccount
	for _, set := range sets {
		if a := issuedAccount(set); (a.Secret != "" || len(a.Former) > 0) && which(set) {
			out = append(out, a)
		}
	}
	return out, nil
}

// issued are the sets that somebody can sign in with today and that are for the program: handed
// out under its name, or for a host it has in scope. One company often has several programs.
func (p *huntProgram) issued() ([]*db.TargetTestAccount, error) {
	owns := p.ownHosts(nil)
	list, err := issuedAccounts(func(set db.ProgramCredential) bool {
		return set.Status == db.CredStatusClaimed && set.RevokedAt == 0 && (p.id.is(set.Platform, set.ProgramSlug) || owns(set.PoolName))
	})
	return slices.DeleteFunc(list, func(a *db.TargetTestAccount) bool { return a.Login == "" }), err
}

// account is a saved test account by its number, or a set of the program by one below 0.
func (p *huntProgram) account(id int64) (*db.TargetTestAccount, error) {
	if id >= 0 {
		return db.GetTargetTestAccount(id)
	}
	list, err := p.issued()
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(list, func(a *db.TargetTestAccount) bool { return a.ID == id }); i >= 0 {
		return list[i], nil
	}
	return nil, db.ErrTestAccountNotFound
}

// fits reports whether an account is for a host in the scope. A set of the program that names
// no host is for the program.
func (p *huntProgram) fits(a *db.TargetTestAccount) bool {
	return p.verdict(a.Host) == "in" || a.ID < 0 && (a.Platform != "h1" || !issuedPlace(a.Host) || strings.EqualFold(a.Host, p.Name))
}
