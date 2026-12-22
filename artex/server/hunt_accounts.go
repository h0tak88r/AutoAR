package server

import (
	"context"
	"log"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/intercept"
)

// withHuntAccounts tells the mutation lease which test accounts a run of a hunt
// works with, read from the text of its intent, so that it takes turns only with
// the workers that use the same ones.
func (e *Engine) withHuntAccounts(ctx context.Context, taskID, text string) context.Context {
	if !intercept.HuntLeases() || e.m == nil || e.m.PG() == nil {
		return ctx
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		return ctx
	}
	creds, err := e.m.PG().TaskCredentials(id)
	if err != nil {
		log.Printf("[engine] read the test accounts of task %s: %v", taskID, err)
		return ctx
	}
	var logins []string
	for _, c := range creds {
		if l := strings.ToLower(strings.TrimPrefix(c.Username, "session:")); !slices.Contains(logins, l) {
			logins = append(logins, l)
		}
	}
	return intercept.WithStatefulAccounts(ctx, namedAccounts(logins, text))
}

// namedAccounts returns the logins that text names: in full, by the part before
// the @, or by the first word of it ("maya" for maya.lind@example.test). A short
// form that two logins share names neither. A text that names nobody can mean any
// of them, so it gets all.
func namedAccounts(logins []string, text string) []string {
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
	if len(named) == 0 {
		return logins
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
