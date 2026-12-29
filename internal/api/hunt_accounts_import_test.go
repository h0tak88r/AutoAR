package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// accountText is one read account as "line host login password role note".
func accountText(a accountLine) string {
	return strings.Join([]string{fmt.Sprint(a.Line), a.Host, a.Login, a.Secret, a.Role, strings.ReplaceAll(a.Note, "\n", "; ")}, "|")
}

func TestReadAccountFile(t *testing.T) {
	inScope := func(host string) bool { return strings.HasSuffix(host, ".acme.dev7") }
	for name, c := range map[string]struct {
		text          string
		want, skipped []string
		leftOut       string
	}{
		"a browser's export": {
			text: "\ufeffname,url,username,password,note\r\napp,https://app.example.com/login,one@example.com,\"p,w\"\"1\",Org 7\r\n,https://shop.example.com/,two,pw2,\r\n",
			want: []string{`2|app.example.com|one@example.com|p,w"1||Org 7`, "3|shop.example.com|two|pw2||"},
		},
		"a password manager's export": {
			text:    "folder,type,name,notes,login_uri,login_username,login_password,login_totp\n,login,App,two\\nlines,https://app.example.com,one,pw1,SEED\n",
			want:    []string{`2|app.example.com|one|pw1||two\nlines`},
			leftOut: "type,login_totp",
		},
		"a sheet saved with semicolons": {
			text: "sep=;\nSite;E-mail;User name;Password;Role\napp.example.com;one@example.com;hunter;p,w;Victim\napp.example.com;two@example.com;;pw;Org owner\n",
			want: []string{"3|app.example.com|one@example.com|p,w|victim|User name: hunter", "4|app.example.com|two@example.com|pw|other|Role: Org owner"},
		},
		"empty cells between tabs": {
			text: "login\tpassword\trole\tsite\none\tpw\t\tapp.example.com\n",
			want: []string{"2|app.example.com|one|pw||"},
		},
		"a drawn table": {
			text: "| site | login | password |\n|---|---|---|\n| app.example.com | one | pw |\n",
			want: []string{"3|app.example.com|one|pw||"},
		},
		"what is missing, and an open quotation mark": {
			text:    "login,password,site\n,pw,app.example.com\none,,app.example.com\ntwo,\"pw,app.example.com\nthree,pw,app.example.com\n",
			skipped: []string{"2 no login", "3 no password", "4 a quotation mark is not closed here"},
		},
		"one account per line": {
			text: "# test accounts\nusername:password\n\none@example.com:p:w,1\ntwo@example.com, pw2, admin, Org 7\nthree@example.com pw3 victim\nfour@example.com / pw 4\n" +
				"https://app.example.com:8443/login:five:pw5\napp.example.com,six,\"p,6\"\n\"https://app.example.com\",\"seven\",\"pw7\"\napi.acme.dev7;eight;pw8\nnine\tpw9\nEmail: ten@example.com / Password: pw10\n",
			want: []string{"4||one@example.com|p:w,1||", "5||two@example.com|pw2|admin|Org 7", "6||three@example.com|pw3|victim|", "7||four@example.com|pw 4||",
				"8|app.example.com|five|pw5||", "9|app.example.com|six|p,6||", "10|app.example.com|seven|pw7||", "11|api.acme.dev7|eight|pw8||", "12||nine|pw9||", "13||ten@example.com|pw10||"},
		},
		"words are no accounts": {
			text: "These are the accounts for the test\nTest accounts\nNote: ask the team first\nalone@example.com\nfirst.last:pa:ss\n----\n",
			want: []string{"5||first.last|pa:ss||"},
			skipped: []string{"1 not clear what is the login and what the password", "2 not clear what is the login and what the password",
				"3 not clear what is the login and what the password", "4 no password"},
		},
		"one below the other": {
			text:    "URL: https://app.example.com/login\n\nAttacker:\nUsername: one\nEmail: one@example.com\nPassword: p:w = 1\n2FA: SEED\n\nVictim account\nUsername: two\nPassword: pw2\nUsername: three\nRole: admin\nPassword: pw3\nhttps://shop.example.com\n- Login = four\n- Password = pw4\nUsername: five\n",
			want:    []string{"4|app.example.com|one|p:w = 1|attacker|Email: one@example.com", "10|app.example.com|two|pw2|victim|", "12|shop.example.com|three|pw3|admin|", "16|shop.example.com|four|pw4||"},
			skipped: []string{"18 no password"},
			leftOut: "2FA",
		},
	} {
		f, err := readAccountFile(c.text, inScope)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got, skipped []string
		for _, a := range f.rows {
			got = append(got, accountText(a))
		}
		for _, s := range f.skipped {
			skipped = append(skipped, fmt.Sprint(s.Line, " ", s.Why))
		}
		if !slices.Equal(got, c.want) || !slices.Equal(skipped, c.skipped) || strings.Join(f.leftOut, ",") != c.leftOut {
			t.Errorf("%s:\n got %q\nwant %q\nskipped %q\n   want %q\nleft out %q", name, got, c.want, skipped, c.skipped, f.leftOut)
		}
	}

	for text, want := range map[string]string{
		"": "empty", " \n\n": "empty", "PK\x03\x04rest": "Excel", "one\x00,\x00": "UTF-8", "caf\ufffd,pw": "UTF-8", "site,login\na.example.com,one\n": "missing",
		strings.Repeat("one,pw1\n", accountFileRows+1): "more than 1000",
	} {
		if _, err := readAccountFile(text, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.20q: %v, want %q", text, err, want)
		}
	}
}

func TestImportTestAccounts(t *testing.T) {
	huntTestDB(t)
	pass := "fixture-" + strings.Repeat("p", 6) // built at runtime: not a real credential
	r := gin.New()
	r.POST("/import", func(c *gin.Context) { c.Set("auth_sub", "lead") }, apiImportHuntAccounts)
	send := func(body map[string]any) (int, accountImportResult, string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/import", bytes.NewReader(raw)))
		var out accountImportResult
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if strings.Contains(w.Body.String(), pass) {
			t.Errorf("the answer has a password: %s", w.Body.String())
		}
		return w.Code, out, w.Body.String()
	}
	count := func() int {
		t.Helper()
		_, total, err := db.ListTargetTestAccounts(db.TestAccountFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return total
	}
	old, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "app.acme.example", Login: "One@acme.example", Secret: pass + "-old", Program: "beta", Role: "victim", Note: "Org 7"})
	if err != nil {
		t.Fatal(err)
	}
	file := "site,login,password,role\napp.acme.example,one@acme.example," + pass + "1,\nhttps://shop.example/in,two," + pass + "2,admin\n,three," + pass + "3,\n" +
		"other.example,four," + pass + "4,\nshop.example,TWO," + pass + "5,attacker\n"

	// The check shows everything and saves nothing.
	code, out, _ := send(map[string]any{"text": file, "check": true})
	if code != http.StatusOK || out.NeedsSite != 1 || len(out.Rows) != 4 || !out.Rows[0].Known || out.Rows[1].Known || count() != 1 {
		t.Fatalf("check: %d %+v, %d saved", code, out, count())
	}
	if want := []accountSkipped{{3, "the same login comes again on line 6"}}; !slices.Equal(out.Skipped, want) {
		t.Errorf("skipped %v, want %v", out.Skipped, want)
	}
	// Without the missing site nothing is saved either.
	if code, _, body := send(map[string]any{"text": file}); code != http.StatusBadRequest || !strings.Contains(body, "no site for 1 account") || count() != 1 {
		t.Errorf("without a site: %d %s, %d saved", code, body, count())
	}
	for _, bad := range []map[string]any{{"text": ""}, {"text": file, "site": "two words"}, {"text": file, "hunt": true, "platform": "h1", "program": "nobody"}} {
		if code, _, body := send(bad); code != http.StatusBadRequest || count() != 1 {
			t.Errorf("%v: %d %s", bad, code, body)
		}
	}

	// For a hunt only what is in the scope of its program is taken.
	code, out, body := send(map[string]any{"text": file, "site": "api.acme.example", "hunt": true, "platform": "h1", "program": "acme", "file": "accounts.csv"})
	if code != http.StatusOK || out.Added != 2 || out.Updated != 1 || len(out.IDs) != 3 || out.IDs[0] != old || count() != 3 {
		t.Fatalf("import: %d %s, %d saved", code, body, count())
	}
	if !slices.Contains(out.Skipped, accountSkipped{5, "other.example is not in the program's scope"}) {
		t.Errorf("skipped %v", out.Skipped)
	}
	for i, want := range []db.TargetTestAccount{
		{Host: "app.acme.example", Login: "one@acme.example", Secret: pass + "1", Program: "beta", Role: "victim", Note: "Org 7"}, // it stays with its program
		{Host: "api.acme.example", Login: "three", Secret: pass + "3", Program: "acme", Role: "user", Agent: "lead"},
		{Host: "shop.example", Login: "TWO", Secret: pass + "5", Program: "acme", Role: "attacker", Agent: "lead"},
	} {
		a, err := db.GetTargetTestAccount(out.IDs[i])
		if err != nil {
			t.Fatal(err)
		}
		got := db.TargetTestAccount{Host: a.Host, Login: a.Login, Secret: a.Secret, Program: a.Program, Role: a.Role, Note: a.Note, Agent: a.Agent}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("saved %+v, want %+v", got, want)
		}
	}
	p, err := loadHuntProgram("h1", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, herr := p.testAccounts(out.IDs); herr != nil {
		t.Errorf("a hunt refuses what was imported for it: %s", herr.Message)
	}

	// Outside a hunt the program comes from the site, or from the page.
	if code, out, body := send(map[string]any{"text": "beta.example,five," + pass}); code != http.StatusOK || out.Added != 1 {
		t.Errorf("%d %s", code, body)
	} else if a, _ := db.GetTargetTestAccount(out.IDs[0]); a.Program != "beta" {
		t.Errorf("program %q", a.Program)
	}
	log, err := db.ListAuditEvents(10, "", "test_account.import")
	if err != nil || len(log) != 2 || log[1].Target != "accounts.csv" || strings.Contains(fmt.Sprint(log), pass) {
		t.Errorf("audit log: %+v %v", log, err)
	}
}

func TestMCPImportsTestAccounts(t *testing.T) {
	withTestDB(t)
	pass := "fixture-" + strings.Repeat("p", 6)
	call := func(args map[string]any) (string, bool) {
		args["action"] = "import"
		text, isErr := mcpToolText(t, mcpCallTool("test_accounts", args))
		if strings.Contains(text, pass) {
			t.Errorf("the answer has a password: %s", text)
		}
		return text, isErr
	}
	file := "one@example.com:" + pass + "\napp.example.com,two," + pass + ",victim\n"
	if text, isErr := call(map[string]any{"text": file, "check": true}); isErr || !strings.Contains(text, "nothing is saved yet") || !strings.Contains(text, `"needs_site": 1`) {
		t.Errorf("check: %s", text)
	}
	if text, isErr := call(map[string]any{"text": file}); !isErr || !strings.Contains(text, "names no site") {
		t.Errorf("without a host: %s", text)
	}
	if text, isErr := call(map[string]any{"text": file, "host": "app.example.com"}); isErr || !strings.Contains(text, "2 stored, 0 updated") {
		t.Errorf("import: %s", text)
	}
	if text, isErr := call(map[string]any{}); !isErr || !strings.Contains(text, "text is required") {
		t.Errorf("without text: %s", text)
	}
}
