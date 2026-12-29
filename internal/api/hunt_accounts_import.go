package api

// Saves the test accounts of a .txt or .csv file (hunt_accounts_file.go reads it), for the
// page Test accounts, the New hunt form and the MCP tool test_accounts. A check comes
// first: it shows what the file has and saves nothing. No answer holds a password.

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const accountImportBytes = 1 << 20

type (
	accountImport struct {
		Text     string `json:"text"`
		File     string `json:"file"` // its name, for the audit log
		Site     string `json:"site"` // of the accounts that have none in the file
		Program  string `json:"program"`
		Platform string `json:"platform"`
		Hunt     bool   `json:"hunt"`  // for a hunt on the program: only accounts in its scope
		Check    bool   `json:"check"` // read the file and save nothing

		by, source, session string
	}
	accountImportRow struct {
		Line  int    `json:"line"`
		Host  string `json:"host"`
		Login string `json:"login"`
		Role  string `json:"role,omitempty"`
		Note  string `json:"note,omitempty"`
		Known bool   `json:"known,omitempty"` // saved already: it gets the password of the file
	}
	accountImportResult struct {
		Rows      []accountImportRow `json:"rows,omitempty"` // of a check
		IDs       []int64            `json:"ids,omitempty"`
		Added     int                `json:"added"`
		Updated   int                `json:"updated"`
		Skipped   []accountSkipped   `json:"skipped,omitempty"`
		LeftOut   []string           `json:"left_out,omitempty"` // columns that are not imported
		NeedsSite int                `json:"needs_site,omitempty"`
	}
)

var errAccountImport = errors.New("The test accounts could not be saved.")

// importTestAccounts reads the file and, unless it is a check, saves its accounts. Its
// errors are texts for the person.
func importTestAccounts(in accountImport) (*accountImportResult, error) {
	if len(in.Text) > accountImportBytes {
		return nil, errors.New("The file is larger than 1 MB.")
	}
	known := func(host string) bool { return resolveHostProgramCached(host).Program != "" }
	if in.Hunt {
		p, err := loadHuntProgram(in.Platform, in.Program)
		if err != nil {
			return nil, errors.New("The program's scope could not be read.")
		}
		seen := map[string]bool{} // the scope is read again for each question
		known = func(host string) bool {
			in, asked := seen[host]
			if !asked {
				in = p.verdict(host) == "in"
				seen[host] = in
			}
			return in
		}
		in.Program, in.Platform = p.id.Handle, p.id.Platform
	}
	f, err := readAccountFile(in.Text, known)
	if err != nil {
		return nil, err
	}
	site := strings.TrimSpace(in.Site)
	if site != "" && (db.HostOf(site) == "" || strings.ContainsAny(site, " \t,;")) {
		return nil, errors.New("This is not a site. Write it like app.example.com.")
	}
	saved, err := db.TestAccountPrograms()
	if err != nil {
		log.Printf("[test-accounts] import: %v", err)
		return nil, errors.New("The test accounts could not be read.")
	}

	out := &accountImportResult{LeftOut: f.leftOut}
	rows, last := []accountLine{}, map[string]int{} // last: where a login on a site comes last
	for _, a := range f.rows {
		if a.Host == "" && a.LoginURL == "" {
			if site == "" {
				out.NeedsSite++
				if in.Check {
					rows = append(rows, a)
				}
				continue
			}
			a.set("site", "", site)
		}
		if err := a.Clean(); err != nil {
			f.skip(a.Line, accountProblem(err))
			continue
		}
		if in.Hunt && !known(a.Host) {
			f.skip(a.Line, clipRunes(a.Host, 100)+" is not in the program's scope")
			continue
		}
		key := db.TestAccountKey(a.Host, a.Login)
		if i, again := last[key]; again {
			f.skip(rows[i].Line, fmt.Sprintf("the same login comes again on line %d", a.Line))
			rows[i].Line = 0
		}
		last[key] = len(rows)
		rows = append(rows, a)
	}
	rows = slices.DeleteFunc(rows, func(a accountLine) bool { return a.Line == 0 })
	slices.SortStableFunc(f.skipped, func(a, b accountSkipped) int { return cmp.Compare(a.Line, b.Line) })
	out.Skipped = f.skipped

	if in.Check {
		for _, a := range rows {
			_, there := saved[db.TestAccountKey(a.Host, a.Login)]
			out.Rows = append(out.Rows, accountImportRow{Line: a.Line, Host: a.Host, Login: a.Login, Role: a.Role, Note: a.Note, Known: there})
		}
		return out, nil
	}
	if out.NeedsSite > 0 {
		return out, fmt.Errorf("The file names no site for %s. Say which site they are for.", countOf(out.NeedsSite, "account"))
	}
	for _, a := range rows {
		a.Source, a.Agent, a.Session = in.source, in.by, in.session
		if saved[db.TestAccountKey(a.Host, a.Login)] == "" { // else it stays with its program
			a.Program, a.Platform = in.Program, in.Platform
			if a.Program == "" {
				hp := resolveHostProgramCached(a.Host)
				a.Program, a.Platform = hp.Program, hp.Platform
			}
		}
		id, created, err := db.SaveTargetTestAccount(a.TargetTestAccount)
		if err != nil {
			log.Printf("[test-accounts] import: %v", err)
			return out, fmt.Errorf("%w Saved before it: %s.", errAccountImport, countOf(len(out.IDs), "account"))
		}
		out.IDs = append(out.IDs, id)
		if created {
			out.Added++
		} else {
			out.Updated++
		}
	}
	return out, nil
}

// accountProblem says in a few words why an account is left out, without what it holds.
func accountProblem(err error) string {
	if errors.Is(err, db.ErrTestAccountHost) {
		return "its site is not a site"
	}
	return err.Error()
}

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// auditText is what the audit log has about an import, beside the name of the file.
func (r *accountImportResult) auditText(via string) string {
	return fmt.Sprintf("%d added, %d updated, %s", r.Added, r.Updated, via)
}

// POST /api/test-accounts/import {text, file, site, program, platform, hunt, check}, audited
// when it saves.
func apiImportHuntAccounts(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 6*accountImportBytes) // JSON writes some signs with six
	var in accountImport
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "The file could not be read, or it is larger than 1 MB."})
		return
	}
	in.by, in.source = c.GetString("auth_sub"), "ui"
	out, err := importTestAccounts(in)
	if out != nil && len(out.IDs) > 0 {
		audit(c, "test_account.import", firstNonEmptyStr(clipRunes(in.File, 100), "a file"), out.auditText("via UI")) // never a password
	}
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errAccountImport) {
			status = http.StatusInternalServerError
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, out)
}

// mcpImportTestAccounts is action=import of the tool test_accounts.
func mcpImportTestAccounts(args map[string]any) map[string]any {
	in := accountImport{
		Text: argStr(args, "text"), Site: argStr(args, "host"), Program: argStr(args, "program"), Platform: argStr(args, "platform"),
		Check: argBool(args, "check"), by: argStr(args, "agent"), source: "mcp", session: argStr(args, "session"),
	}
	if strings.TrimSpace(in.Text) == "" {
		return mcpErr(errors.New("text is required: what the .txt or .csv file holds"))
	}
	out, err := importTestAccounts(in)
	if out != nil && len(out.IDs) > 0 {
		mcpAudit("test_account.import", "a file", out.auditText("via MCP"))
	}
	if err != nil {
		return mcpErr(err)
	}
	said := "read, nothing is saved yet"
	if !in.Check {
		said = fmt.Sprintf("%d stored, %d updated", out.Added, out.Updated)
	}
	return mcpText(said + ", passwords are not shown:\n" + mcpJSON(out))
}
