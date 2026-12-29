package api

// Reads test accounts out of a .txt or .csv file (hunt_accounts_import.go saves them). It
// knows a table whose first line names the columns, as browsers and password managers
// export it, "Username: ... Password: ..." one below the other, and one account per line:
// login and password, with the site before them when there is one. What it cannot read it
// names by line and never by its text, which may hold a password.

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const accountFileRows = 1000

type (
	accountLine struct {
		db.TargetTestAccount
		Line int
	}
	accountSkipped struct {
		Line int    `json:"line"`
		Why  string `json:"why"`
	}
	accountFile struct {
		rows    []accountLine
		skipped []accountSkipped
		leftOut []string // the names of columns that AutoAR has no place for
		isSite  func(string) bool
	}
)

// accountWords are the names a column or a line can have, in small letters without spaces
// and signs.
var accountWords = func() map[string]string {
	out := map[string]string{}
	for field, words := range map[string]string{
		"site":      "site host hostname domain target url uri website webaddress app",
		"login_url": "loginurl loginuri signinurl signinat loginpage",
		"login":     "login username user email mail emailaddress account accountname loginusername loginname usernameemail emailusername",
		"password":  "password pass passwd pwd passphrase secret loginpassword",
		"role":      "role accountrole userrole permission permissions",
		"note":      "note notes comment comments description remark remarks",
		"title":     "title name", // of the entry in a password manager
	} {
		for _, w := range strings.Fields(words) {
			out[w] = field
		}
	}
	return out
}()

func accountWord(s string) string {
	return accountWords[strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)]
}

// readAccountFile reads a file. known tells a host that is a site although no public domain
// ends like it.
func readAccountFile(text string, known func(host string) bool) (*accountFile, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	if strings.HasPrefix(text, "PK\x03\x04") {
		return nil, errors.New("This is an Excel or ZIP file. Save the sheet as CSV first.")
	}
	// A page that reads a file in another encoding puts U+FFFD where a letter was.
	if !utf8.ValidString(text) || strings.ContainsAny(text, "\x00\ufffd") {
		return nil, errors.New("This is not plain text in UTF-8. Save the file as .txt or .csv in UTF-8.")
	}
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n")
	f := &accountFile{isSite: func(s string) bool { return isAccountSite(s, known) }}
	if len(lines[0]) == 5 && strings.HasPrefix(strings.ToLower(lines[0]), "sep=") { // Excel's
		lines[0] = ""
	}
	first := slices.IndexFunc(lines, func(l string) bool { return strings.TrimSpace(l) != "" })
	if first < 0 {
		return nil, errors.New("The file is empty.")
	}
	columns, sep, err := accountHeader(lines[first])
	switch {
	case err != nil:
		return nil, err
	case columns != nil:
		err = f.readTable(lines, first, columns, sep)
	case accountsBelowEachOther(lines):
		f.readBlocks(lines)
	default:
		f.readLines(lines)
	}
	if err != nil {
		return nil, err
	}
	if len(f.rows) > accountFileRows {
		return nil, fmt.Errorf("The file has more than %d accounts. Split it.", accountFileRows)
	}
	return f, nil
}

// accountHomeEnds are the ends of names inside a network and of examples.
var accountHomeEnds = []string{"local", "localhost", "internal", "intranet", "lan", "corp", "home", "test", "example"}

// isAccountSite tells a site from a login or a password: an address, an IP or a name that
// ends like a public domain.
func isAccountSite(s string, known func(string) bool) bool {
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		return db.HostOf(s) != ""
	}
	host := db.HostOf(s)
	if host == "" || strings.ContainsAny(s, "@ \t\\") || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" || !strings.Contains(host, ".") {
		return false
	}
	_, _, public := utils.ParseSubdomainAndRoot(host)
	return public || slices.Contains(accountHomeEnds, host[strings.LastIndex(host, ".")+1:]) || net.ParseIP(host) != nil || known != nil && known(host)
}

func (f *accountFile) skip(line int, why string) {
	f.skipped = append(f.skipped, accountSkipped{line, why})
}

func (f *accountFile) leaveOut(name string) {
	if name = clipRunes(strings.TrimSpace(name), 40); name != "" && !slices.Contains(f.leftOut, name) {
		f.leftOut = append(f.leftOut, name)
	}
}

// add takes an account that has a login and a password.
func (f *accountFile) add(a accountLine) {
	switch {
	case a.Login == "" && a.Secret == "", accountRule.MatchString(a.Login): // the line below a drawn table's head
	case a.Login == "":
		f.skip(a.Line, "no login")
	case a.Secret == "":
		f.skip(a.Line, "no password")
	default:
		f.rows = append(f.rows, a)
	}
}

func (a *accountLine) remark(text string) {
	if text = strings.TrimSpace(text); text != "" {
		a.Note = strings.TrimPrefix(a.Note+"\n"+text, "\n")
	}
}

// set fills one field. A second login, as a name beside an e-mail address, and a role that
// AutoAR does not know go into the note.
func (a *accountLine) set(field, name, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	switch field {
	case "site":
		a.Host = db.HostOf(value)
		if strings.Contains(value, "://") && a.LoginURL == "" {
			a.LoginURL = value
		}
	case "login_url":
		a.LoginURL = value
		if a.Host == "" {
			a.Host = db.HostOf(value)
		}
	case "login":
		if a.Login != "" {
			a.remark(strings.TrimSpace(name) + ": " + value)
			return
		}
		a.Login = value
	case "password":
		a.Secret = value
	case "role":
		if role := accountRole(value); role != "" {
			a.Role = role
			return
		}
		a.Role = "other"
		a.remark("Role: " + value)
	case "note":
		a.remark(value)
	}
}

// accountRole is the role in words like "Victim" or "attacker account", or empty.
func accountRole(s string) string {
	s = strings.ToLower(strings.Trim(s, " \t#*-=:[]()"))
	for _, tail := range []string{" account", " user", " role"} {
		s = strings.TrimSuffix(s, tail)
	}
	if slices.Contains(db.TestAccountRoles, s) {
		return s
	}
	return ""
}

// ── A table ─────────────────────────────────────────────────────────────────

func accountFields(line string, sep rune) *csv.Reader {
	r := csv.NewReader(strings.NewReader(line))
	r.Comma, r.LazyQuotes, r.FieldsPerRecord = sep, true, -1
	r.TrimLeadingSpace = sep != '\t' // else it swallows empty fields
	return r
}

// accountHeader is the names of the columns when the line has them.
func accountHeader(line string) (columns []string, sep rune, err error) {
	for _, sep := range ",;\t|" {
		names, err := accountFields(line, sep).Read()
		if err != nil || len(names) < 2 {
			continue
		}
		has, all := map[string]bool{}, true
		for _, n := range names {
			has[accountWord(n)] = true
			all = all && accountWord(n) != ""
		}
		if has["login"] && has["password"] {
			return names, sep, nil
		}
		if all && (has["login"] || has["password"]) {
			return nil, 0, errors.New("The first line has the names of the columns, and one for the login or the password is missing.")
		}
	}
	return nil, 0, nil
}

func (f *accountFile) readTable(lines []string, header int, columns []string, sep rune) error {
	r := accountFields(strings.Join(lines[header+1:], "\n"), sep)
	for {
		cells, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("The file is not a table that can be read. Check its quotation marks.")
		}
		at, _ := r.FieldPos(0)
		a := accountLine{Line: header + 1 + at}
		// The site first: an address of the sign-in page fills it only when there is none.
		for _, sites := range []bool{true, false} {
			for i, cell := range cells {
				if i >= len(columns) {
					break
				}
				field := accountWord(columns[i])
				if (field == "site") != sites {
					continue
				}
				if field == "" && strings.TrimSpace(cell) != "" {
					f.leaveOut(columns[i])
				}
				a.set(field, columns[i], cell)
			}
		}
		if strings.Contains(a.Login+a.Secret, "\n") {
			f.skip(a.Line, "a quotation mark is not closed here")
			continue
		}
		f.add(a)
	}
}

// ── "Username: ..." and "Password: ..." one below the other ─────────────────

var accountPair = regexp.MustCompile(`^[\s\-*•>]*([\pL\d][\pL\d _./-]{0,30}?)\s*[:=]\s*(.*)$`)

func accountsBelowEachOther(lines []string) bool {
	has := map[string]bool{}
	for _, l := range lines {
		if m := accountPair.FindStringSubmatch(l); m != nil {
			has[accountWord(m[1])] = true
		}
	}
	return has["login"] && has["password"]
}

// readBlocks ends an account where a name comes again, and at an empty line once it has
// login and password. A site is for the accounts below it until another one comes.
func (f *accountFile) readBlocks(lines []string) {
	var a accountLine
	var has map[string]bool
	site := ""
	start := func() { a, has = accountLine{}, map[string]bool{} }
	end := func() {
		if a.Host == "" && a.LoginURL == "" {
			a.set("site", "", site)
		}
		f.add(a)
		start()
	}
	start()
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			if has["login"] && has["password"] {
				end()
			}
			continue
		}
		field, name, value := "", "", ""
		if m := accountPair.FindStringSubmatch(l); m != nil {
			field, name, value = accountWord(m[1]), m[1], m[2]
		}
		if role := accountRole(l); role != "" { // a heading, as "Victim account:"
			field, value = "role", role
		} else if s := strings.TrimSpace(l); f.isSite(s) {
			field, value = "site", s
		}
		if field == "" {
			if strings.TrimSpace(value) != "" {
				f.leaveOut(name)
			}
			continue
		}
		if has[field] && !(field == "login" && !has["password"]) || (field == "role" && has["login"] && accountRole(l) != "") {
			end()
		}
		has[field] = true
		if a.Line == 0 || field == "login" && a.Login == "" {
			a.Line = i + 1
		}
		if field == "site" {
			site = value
		}
		a.set(field, name, value)
	}
	end()
}

// ── One account per line ────────────────────────────────────────────────────

var (
	accountSitePart = regexp.MustCompile(`^((?:https?://)?[^\s,;|:/@"]+(?::\d{2,5})?(?:/[^\s,;|:]*)?)\s*[\s,;|:]\s*(.+)$`)
	accountSep      = regexp.MustCompile(`\s+[-/|:;,>]+\s+|\s*[,;|\t:]\s*|\s+`)
	accountNamed    = regexp.MustCompile(`(?i)^(?:user ?name|user|login|e-?mail)\s*[:=]\s*(\S+?)[\s,;|/]+(?:password|passwd|pass|pwd)\s*[:=]\s*(\S+)$`)
	accountRule     = regexp.MustCompile(`^[\s\-=*_+|]+$`)
)

func (f *accountFile) readLines(lines []string) {
	for i, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") || accountRule.MatchString(l) || accountHeading(l) {
			continue
		}
		a := accountLine{Line: i + 1}
		if why := f.readLine(&a, l); why != "" {
			f.skip(a.Line, why)
			continue
		}
		f.add(a)
	}
}

// accountHeading reports a line like "username:password".
func accountHeading(l string) bool {
	names := strings.Split(l, ":")
	return len(names) > 1 && !slices.ContainsFunc(names, func(n string) bool { return accountWord(n) == "" })
}

func (f *accountFile) readLine(a *accountLine, l string) (why string) {
	const unclear = "not clear what is the login and what the password"
	if m := accountNamed.FindStringSubmatch(l); m != nil {
		a.Login, a.Secret = m[1], m[2]
		return ""
	}
	if m := accountSitePart.FindStringSubmatch(l); m != nil && f.isSite(m[1]) && accountSep.MatchString(m[2]) {
		a.set("site", "", m[1])
		l = m[2]
	}
	at := accountSep.FindStringIndex(l)
	if strings.HasPrefix(l, `"`) { // the sign after the closing quotation mark
		if end := strings.Index(l[1:], `"`); end >= 0 && end+2 < len(l) {
			at = []int{end + 2, end + 3}
		}
	}
	if at == nil || at[0] == 0 {
		return "no password"
	}
	switch sep := l[at[0]:at[1]]; {
	case strings.ContainsAny(sep, ",;|\t"):
		fields, err := accountFields(l, rune(sep[strings.IndexAny(sep, ",;|\t")])).Read()
		if err != nil {
			return unclear
		}
		f.fill(a, fields)
	case strings.TrimSpace(sep) != "": // everything behind it is the password
		a.Login, a.Secret = l[:at[0]], l[at[1]:]
		if strings.ContainsAny(a.Secret, " \t") && !strings.Contains(a.Login, "@") {
			return unclear // words, as in "Note: ask the team"
		}
	default:
		fields := strings.Fields(l)
		if len(fields) > 3 || len(fields) == 3 && accountRole(fields[2]) == "" ||
			!strings.Contains(fields[0], "@") && !strings.ContainsFunc(fields[1], func(r rune) bool { return !unicode.IsLetter(r) }) {
			return unclear
		}
		f.fill(a, fields)
	}
	return ""
}

// fill takes login and password, and behind them a role, a site and notes in any order.
func (f *accountFile) fill(a *accountLine, fields []string) {
	if len(fields) > 2 && a.Host == "" && f.isSite(fields[0]) { // in quotation marks
		a.set("site", "", fields[0])
		fields = fields[1:]
	}
	for i, v := range fields {
		v = strings.TrimSpace(v)
		switch {
		case i == 0:
			a.Login = v
		case i == 1:
			a.Secret = v
		case a.Role == "" && accountRole(v) != "":
			a.Role = accountRole(v)
		case a.Host == "" && f.isSite(v):
			a.set("site", "", v)
		default:
			a.remark(v)
		}
	}
}
