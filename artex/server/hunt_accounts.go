package server

import (
	"cmp"
	"context"
	"log"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// withHuntAccounts tells the mutation lease which test accounts a run of a hunt
// works with, read from the text of its intent, so that it takes turns only with
// the workers that use the same ones.
func (e *Engine) withHuntAccounts(ctx context.Context, taskID, text string) context.Context {
	if !intercept.HuntLeases() {
		return ctx
	}
	logins := e.huntLogins(taskID)
	named := accountsIn(logins, text)
	if len(named) == 0 { // it can mean any of them
		named = logins
	}
	return intercept.WithStatefulAccounts(ctx, named, func(command string) []string { return e.accountsUsed(taskID, command) })
}

// accountsUsed returns the test accounts that a command names or carries a password or
// token of, or nil when it carries none: it can take that from a file. A password too
// short to be there on purpose does not count.
func (e *Engine) accountsUsed(taskID, command string) []string {
	carried := func(s string) bool { return len(s) >= 8 && strings.Contains(command, s) }
	creds := e.huntCredentials(taskID)
	var used []string
	for _, c := range creds {
		if l := accountLogin(c); !slices.Contains(used, l) && slices.ContainsFunc(c.Secrets(), carried) {
			used = append(used, l)
		}
	}
	if len(used) == 0 {
		return nil
	}
	for _, l := range accountsIn(accountLogins(creds), command) {
		if !slices.Contains(used, l) {
			used = append(used, l)
		}
	}
	return used
}

// freeAccountsFirst puts those of the waiting intents first whose test accounts no
// running intent uses: two that share an account wait for each other's changes. One
// that names nobody works signed out and waits for no one.
func (e *Engine) freeAccountsFirst(t *Task, waiting []*db.Node) []*db.Node {
	if len(waiting) < 2 || !intercept.HuntLeases() {
		return waiting
	}
	running, err := t.Store.NodesInState(db.KindIntent, "running", 50)
	if err != nil || len(running) == 0 {
		return waiting
	}
	logins, busy := e.huntLogins(t.ID), map[string]bool{}
	for _, n := range running {
		for _, l := range accountsIn(logins, intentSummaryOf(n)) {
			busy[l] = true
		}
	}
	shared := map[int64]int{}
	for _, n := range waiting {
		for _, l := range accountsIn(logins, intentSummaryOf(n)) {
			if busy[l] {
				shared[n.ID]++
			}
		}
	}
	out := slices.Clone(waiting)
	slices.SortStableFunc(out, func(a, b *db.Node) int { return cmp.Compare(shared[a.ID], shared[b.ID]) })
	return out
}

// huntLogins are the logins of a hunt's test accounts.
func (e *Engine) huntLogins(taskID string) []string { return accountLogins(e.huntCredentials(taskID)) }

func (e *Engine) huntCredentials(taskID string) []db.TaskCredential {
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || e.m == nil || e.m.PG() == nil {
		return nil
	}
	creds, err := e.m.PG().TaskCredentials(id)
	if err != nil {
		log.Printf("[engine] read the test accounts of task %s: %v", taskID, err)
		return nil
	}
	return creds
}

// accountLogin is the login of a test account, a saved session counting as its account.
func accountLogin(c db.TaskCredential) string {
	return strings.ToLower(strings.TrimPrefix(c.Username, "session:"))
}

func accountLogins(creds []db.TaskCredential) []string {
	var logins []string
	for _, c := range creds {
		if l := accountLogin(c); !slices.Contains(logins, l) {
			logins = append(logins, l)
		}
	}
	return logins
}

// accountsIn returns the logins that text names: in full, by the part before the @,
// or by the first word of it ("maya" for maya.lind@example.test). A short form that
// two logins share names neither.
func accountsIn(logins []string, text string) []string {
	forms := map[string]int{}
	short := func(login string) []string {
		local, _, _ := strings.Cut(login, "@")
		first := strings.FieldsFunc(local, func(r rune) bool { return !unicode.IsLetter(r) })
		out := []string{local}
		if len(first) > 0 && len(first[0]) > 2 && first[0] != local {
			out = append(out, first[0])
		}
		return out
	}
	for _, l := range logins {
		for _, f := range short(l) {
			forms[f]++
		}
	}
	text = strings.ToLower(text)
	var named []string
	for _, l := range logins {
		if hasWord(text, l) || slices.ContainsFunc(short(l), func(f string) bool { return forms[f] == 1 && hasWord(text, f) }) {
			named = append(named, l)
		}
	}
	return named
}

// hasWord reports whether text has word with no letter or digit next to it.
func hasWord(text, word string) bool {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	for from := 0; word != ""; {
		i := strings.Index(text[from:], word)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(word)
		before, after := []rune(text[max(0, start-4):start]), []rune(text[end:min(len(text), end+4)])
		if (len(before) == 0 || !inWord(before[len(before)-1])) && (len(after) == 0 || !inWord(after[0])) {
			return true
		}
		from = end
	}
	return false
}
