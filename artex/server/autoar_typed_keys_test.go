package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/typedkey"
)

// What readers read of ARTEX's own prompts, tools and skills does not change, whatever an
// admin types elsewhere.
func TestShippedTextsStay(t *testing.T) {
	texts := (&Server{m: &Manager{}, shippedSkills: "../skills"}).shippedTexts()
	own, files := typedkey.NewOwn(texts), 0
	err := filepath.WalkDir("../skills", func(path string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files++
			if b, err := os.ReadFile(path); err != nil || !slices.Contains(texts, string(b)) {
				t.Errorf("%s is not among the texts: %v", path, err)
			}
		}
		return err
	})
	if err != nil || files < 30 || len(texts) < 300 {
		t.Fatalf("%d texts, %d skill files: %v", len(texts), files, err)
	}
	m := newTextMasker(nil, newKeyMask(own.In("password: reset\nthe token is session\nsecret: sunshine"), own))
	if got := m.Replace("password: reset, a session token, sunshine"); got != "password: [hidden], a session token, [hidden]" {
		t.Errorf("the keys are not hidden: %s", got)
	}
	for _, text := range texts {
		if keys := own.In(text); len(keys) > 0 {
			t.Errorf("%q in %.200s", keys, text)
		}
		if got := m.Replace(text); got != text {
			t.Errorf("changed: %.200s", got)
		}
		if got := m.value(map[string]any{"password": text}, "").(map[string]any)["password"]; got != text {
			t.Errorf("changed in a document: %.200s", got)
		}
	}
}

func TestTypedKeysAreFound(t *testing.T) {
	own := typedkey.NewOwn((&Server{m: &Manager{}, shippedSkills: "../skills"}).shippedTexts())
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	for text, key := range map[string]string{
		// Behind a name.
		`API_KEY = "k3y-of-acme"`:                              "k3y-of-acme",
		`apiKey: 'xyz12345',`:                                  "xyz12345",
		`token: opensesame`:                                    "opensesame",
		`password: admin123`:                                   "admin123",
		`PIN: 4711`:                                            "4711",
		`TOKEN = "opensesame"`:                                 "opensesame",
		`PASSWORD="two words"`:                                 "two words",
		`"db_password": "let me in",`:                          "let me in",
		`{\"password\":\"sunshine\"}`:                          "sunshine",
		`login bob, pass: sunshine`:                            "sunshine",
		`**Password:** correct1horse`:                          "correct1horse",
		`**Passphrase**: correct horse battery staple`:         "horse battery",
		`headers["X-Api-Key"] = "letmein"`:                     "letmein",
		`data['password'] = 'sunshine'`:                        "sunshine",
		`os.getenv("SERVICE_TOKEN", "letmein")`:                "letmein",
		`req.add_header("Authorization", "Bearer sunshine")`:   "sunshine",
		`page.fill('#password', 'sunshine')`:                   "sunshine",
		`page.getByLabel("Password").fill("sunshine")`:         "sunshine",
		`{"name": "password", "value": "sunshine"}`:            "sunshine",
		`aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCY`: "wJalrXUtnFEMI/K7MDENG/bPxRfiCY",
		`Cookie: session=k7abcdef123456; theme=dark`:           "k7abcdef123456",
		`mysql --password hunter2 -e x`:                        "hunter2",
		`scan --token zx81spectrum --all`:                      "zx81spectrum",
		`https://example.com/v1?key=a1b2c3d4&q=1`:              "a1b2c3d4",
		`curl -H 'Authorization: Bearer t0kenvalue' x`:         "t0kenvalue",
		`密码: sunshine`:                                         "sunshine",
		// In a sentence, a list, a table.
		`The API key is 9f8e7d6c.`:                           "9f8e7d6c",
		`The API key for Acme is opensesame.`:                "opensesame",
		`The admin's password on staging was sunshine`:       "sunshine",
		`Use the password "sunshine" to sign in.`:            "sunshine",
		`Log in with the password sunshine and go on.`:       "sunshine",
		`Use opensesame as the token.`:                       "opensesame",
		`Use the token a1b2c3d4+e5f6/g7h8== for it.`:         "a1b2c3d4",
		"API key:\n```\nopensesame\n```":                     "opensesame",
		"## Password\n\nsunshine\n":                          "sunshine",
		"Tokens:\n- opensesame\n- hunter2":                   "hunter2",
		"| User | Password |\n|---|---|\n| bob | sunshine |": "sunshine",
		`| Token | qwerty12345 |`:                            "qwerty12345",
		"| User | Password |\n|---|---|\n| bob | aB/cd_u9 |": "aB/cd_u9",
		"API key:\naB/cd_u9":                                 "aB/cd_u9",
		`The password for Acme is k$9!Lm/2`:                  "k$9!Lm/2",
		`Use k$9!Lm#2 as the password.`:                      "k$9!Lm#2",
		`Password: !@#$%^&`:                                  "!@#$%^&",
		// In a sign-in.
		`https://bot:s3cr3tpw@git.example.com/x.git`:    "s3cr3tpw",
		`postgres://app:sunshine@db.example.com/shop`:   "sunshine",
		`curl -u bot:let/me/in https://example.com`:     "let/me/in",
		`curl --user "bot:letmein" https://example.com`: "letmein",
		`sshpass -p sunshine ssh bob@10.0.0.1`:          "sunshine",
		`mysql -psunshine -h db.example.com`:            "sunshine",
		`redis-cli -a sunshine ping`:                    "sunshine",
		`bob@example.com / sunshine`:                    "sunshine",
		`bob@example.com:Sunshine2026!`:                 "Sunshine2026",
		`requests.get(url, auth=("bob", "sunshine"))`:   "sunshine",
		`s.auth = HTTPBasicAuth('bob', 'let me in')`:    "let me in",
		`client.login("bob", "zx81spectrum")`:           "zx81spectrum",
		// Without anything that says so.
		`https://hooks.example.com/T01/B02/a8Kd92LsQp04mZx7Vb1C`: "a8Kd92LsQp04mZx7Vb1C",
		`Ask Acme with zq8Kd92Ls7Qp04mZ first.`:                  "zq8Kd92Ls7Qp04mZ",
		`Client("sk_live_` + `4eC39HqLyjWDarjtT1zdp7dc")`:        "4eC39HqLyjWDarjtT1zdp7dc",
		"export T=" + jwt: jwt[strings.LastIndex(jwt, ".")+1:],
		"-----BEGIN RSA PRIVATE KEY-----\nMIIB+a/b+c/d+e/f\n-----END RSA PRIVATE KEY-----": "MIIB+a/b+c/d+e/f",
	} {
		if got := newTextMasker(nil, newKeyMask(own.In(text), own)).Replace(text); strings.Contains(got, key) || !strings.Contains(got, secretMask) {
			t.Errorf("%s: %s", text, got)
		}
	}
	for _, text := range []string{
		`api_key = os.environ["ACME_KEY"]`, `token = get_token(user1)`, `Authorization: Bearer {token}`, `Authorization: Bearer $TOKEN`,
		`password: <your password>`, `password=${PASSWORD}`, `"password": "{password}"`, `def login(password: str) -> None:`, `password = None`,
		`token: string`, `Use OAuth2.0 tokens signed with HS256 or RS256.`, `see https://example.com/docs/api-keys/rotation-2026`,
		`the session-id parameter`, `keys: 24 of them`, `auth/login-v2.php`, `sort --key=2,2`, `2026-12-22T10:00:00Z`,
		`["password", "passwd", "token"]`, `"required": ["token", "target"]`, `os.getenv("SERVICE_TOKEN", "")`, `login("bob", password)`, `getenv("API_KEY", "your-key")`, `auth=(user, password)`,
		`http://localhost:8080/a@b`, `nuclei -u https://example.com:8443/a`, `httpx -u example.com:8443/login`, `ASSETS_RISK_WEAK_PASSWORD`,
		`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`, `token: eyJ…`, `the token — …`, `"ExpiredToken": 403`, `nmap -p 8443 example.com`,
		"| Token | Value |\n|---|---|\n| access | session |", "Secrets:\n- account\n- sessions.",
	} {
		if got := own.In(text); len(got) > 0 {
			t.Errorf("%s: %q", text, got)
		}
	}
	var list strings.Builder
	for i := range 200 {
		fmt.Fprintf(&list, "%x\n", 0xa1b2c3d4e5f60718*uint64(i+1))
	}
	if got := own.In(list.String()); len(got) > 0 {
		t.Errorf("a list of checksums: %d keys", len(got))
	}
}

// A key is hidden in every form that agents and records give it.
func TestTypedKeysAreHiddenElsewhere(t *testing.T) {
	own := typedkey.NewOwn([]string{""})
	exec := json.RawMessage(`{"method":"POST","url":"https://example.com/","headers":{"X-Api-Key":"letmein","X-Acme":"sunshine","X-Lines":"one\ntwo","Accept":"text/html","Authorization":"Basic {login}"},` +
		`"body":"{\"password\":\"open sesame\"}","proxy":"http://bot:tr0ub4dor@10.0.0.1:3128"}`)
	m := newTextMasker(nil, newKeyMask(slices.Concat(own.InTool(exec), own.In("Password: hunter two\nask with KEY=zx81&spectrum"), own.InTool(json.RawMessage(`{"pin":{"default":"opensesame"}}`))), own))
	for text, want := range map[string]string{
		"X-Api-Key: letmein\r\nX-Acme: sunshine\r\nAccept: text/html": "X-Api-Key: [hidden]\r\nX-Acme: [hidden]\r\nAccept: text/html",
		"X-Lines: one\ntwo\n\nthree":                                  "X-Lines: [hidden]\n\nthree",
		`{"X-Acme":["sunshine"],"token":"letmein","note":"sunshine"}`: `{"X-Acme":["[hidden]"],"note":"sunshine","token":"[hidden]"}`,
		`{"name":"pin","value":"opensesame","default":"opensesame"}`:  `{"default":"opensesame","name":"pin","value":"[hidden]"}`,
		`{"pin":{"default":"opensesame"},"status":"opensesame"}`:      `{"pin":{"default":"[hidden]"},"status":"opensesame"}`,
		`password=open+sesame&x=1`:                                    `password=[hidden]&x=1`,
		`password%3Dopen%20sesame`:                                    `password%3D[hidden]`,
		`-d '{\"password\":\"open sesame\"}'`:                         `-d '{\"password\":\"[hidden]\"}'`,
		`say "open sesame"`:                                           `say "open sesame"`,
		`http://bot:tr0ub4dor@10.0.0.1:3128 tr0ub4dor`:                `http://bot:[hidden]@10.0.0.1:3128 [hidden]`,
		`Basic Ym90OnRyMHViNGRvcg== dHIwdWI0ZG9yOg==`:                 `Basic [hidden] [hidden]`,
		`x=zx81%26spectrum "zx81\u0026spectrum"`:                      `x=[hidden] "[hidden]"`,
		"1\tPassword: hunter two\\n2\tnext":                           "1\tPassword: [hidden]\\n2\tnext",
	} {
		got := m.Replace(text)
		if strings.HasPrefix(text, "{") {
			got = string(m.json([]byte(text)))
		}
		if got != want {
			t.Errorf("%s:\n got %s\nwant %s", text, got, want)
		}
	}
}

// Skills speak about keys, and much in them looks like one. Other texts stay readable.
func TestOrdinaryTextsStayReadable(t *testing.T) {
	own := typedkey.NewOwn((&Server{m: &Manager{}, shippedSkills: "../skills"}).shippedTexts())
	m := newTextMasker(nil, newKeyMask(own.In(`
const token = await getToken()
credentials: "include"
if the user can not say what the secret is the
hunt ends. The session token: new
return {"input_tokens": input_tokens, "csrf_token": csrf_token}
seed: int, password: str, token: rays, api_key: 403
"curl -H 'Authorization: Bearer <token>' -w '%{http_code}' -p 8443" — the token → —
| Key | Meaning |
|---|---|
| access | session |

Secrets:
- account
- immediately.
`), own))
	for _, text := range []string{
		"// ingest endpoint in batches. State lives in chrome.storage.session so the\n// popup and the service worker share one view",
		`const { serverUrl = "", token = "" } = await chrome.storage.local.get(["serverUrl", "token"]);`,
		`session = { ...session, capturing: true, requests: new Map() }; // the token of an account`,
		`"input_tokens": 12, "csrf_token": "", x-rays, authors, arrays[key], passes the arrays`,
		"curl -s -H 'Cookie: session=1' -o /dev/null -w '%{http_code}' https://example.com:8443/login -> 403",
		"The login session ends immediately. An account without a password — or a new key — has access.",
	} {
		if got := m.Replace(text); got != text {
			t.Errorf("%s:\n got %s", text, got)
		}
	}
	for _, text := range []string{
		`{"password":"rays"}`, `token=rays&x=1`, `"token: 1\nrays"`, `token%3D%22rays%22`, `password%253Drays`, `-u bob -prays`,
		`\"token\":\u0022rays\u0022`, "password \x1b[31mrays\x1b[0m", `**token** _rays_`, "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("rays:")),
	} {
		if got := m.Replace(text); !strings.Contains(got, secretMask) || strings.Contains(got, "rays") {
			t.Errorf("%s: %s", text, got)
		}
	}
}

func TestReadersNeverSeeKeysAdminsTyped(t *testing.T) {
	g, do := memberServer(t, "")
	g.s.skillDir, g.s.shippedSkills = t.TempDir(), "../skills"
	if err := os.CopyFS(g.s.skillDir, os.DirFS("../skills")); err != nil {
		t.Fatal(err)
	}
	get := func(role, path string) string {
		t.Helper()
		code, body := do(role, "GET", path, "")
		if code != 200 {
			t.Fatalf("%s GET %s: %d %s", role, path, code, body)
		}
		return body
	}
	send := func(method, path string, body any) string {
		t.Helper()
		b, _ := json.Marshal(body)
		code, answer := do("admin", method, path, string(b))
		if code/100 != 2 {
			t.Fatalf("%s %s: %d %s", method, path, code, answer)
		}
		return answer
	}
	var list struct{ Agents []struct{ Key string } }
	if err := json.Unmarshal([]byte(get("admin", "/api/agents")), &list); err != nil || len(list.Agents) < 5 {
		t.Fatalf("%d agents: %v", len(list.Agents), err)
	}
	shipped := []string{"/api/agents", "/api/tools", "/api/skills", "/api/intercept/judge", "/api/intercept/rules", "/api/asset-intercept/rules"}
	for _, a := range list.Agents {
		for _, part := range []string{"", "/prompts", "/triggers", "/variables", "/visibility"} {
			shipped = append(shipped, "/api/agents/"+a.Key+part)
		}
	}
	for _, d := range []string{"api-recon/SKILL.md", "playwright-cli/SKILL.md", "nuclei-scan/SKILL.md"} {
		name, file, _ := strings.Cut(d, "/")
		shipped = append(shipped, "/api/skills/"+name+"/files", "/api/skills/"+name+"/files/"+file)
	}
	answers := map[string]any{}
	for _, path := range shipped {
		var admin, member any
		body := get("reader", path)
		if json.Unmarshal([]byte(get("admin", path)), &admin) != nil || json.Unmarshal([]byte(body), &member) != nil || !reflect.DeepEqual(admin, member) || strings.Contains(body, secretMask) {
			t.Errorf("%s: a reader reads something else than an admin: %.3000s", path, body)
		}
		answers[path] = member
	}

	// The keys, each in a place of its own: random ones, and ordinary words.
	stamp := fmt.Sprint(time.Now().UnixNano())
	letters := strings.Map(func(d rune) rune { return d - '0' + 'k' }, stamp)
	var mixed strings.Builder
	for i := range stamp {
		mixed.WriteString(stamp[i:i+1] + letters[i:i+1])
	}
	keys := map[string]string{}
	key := func(name string) string {
		keys[name] = name + "-" + mixed.String() + "+z="
		return keys[name]
	}
	plain := func(name string) string {
		keys[name] = name + letters
		return keys[name]
	}
	id := "typed_" + letters
	schema := json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"},"token":{"type":"string","default":"` + plain("default") + `"}}}`)
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM tools WHERE key LIKE $1`, id+"%")
		_, _ = g.m.pg.Exec(`DELETE FROM agents WHERE key=$1`, id)
		_, _ = g.m.pg.Exec(`DELETE FROM mcp_servers WHERE name=$1`, id)
		_, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys)
	})
	tool := func(kind string, exec map[string]any) map[string]any {
		return map[string]any{"key": id + kind, "description": "asks the service, its password is " + plain("tooltext"), "schema": schema, "enabled": true, "kind": kind, "exec": exec}
	}
	command := map[string]any{"command": `curl -u bot:` + key("command") + ` "https://` + letters + `.example.com/?q={q}"`}
	send("POST", "/api/tools/custom", tool("command", command))
	send("POST", "/api/tools/custom", tool("script", map[string]any{"code": "API_KEY = \"" + key("script") + "\"\nprint(API_KEY)\n"}))
	send("POST", "/api/tools/custom", tool("http", map[string]any{"method": "POST", "url": "https://" + letters + ".example.com/hook?token=" + key("address"),
		"headers": map[string]string{"X-Api-Key": key("header"), "Authorization": "Bearer " + key("bearer")},
		"body":    `{"password":"` + plain("body") + `","q":"{q}"}`, "proxy": "http://bot:" + key("proxy") + "@proxy.example.com:3128"}))
	send("POST", "/api/mcp", map[string]any{"name": id, "transport": "stdio", "command": "never-run", "args": []string{"--api-key", plain("argument")}, "env": map[string]string{"ACME_TOKEN": plain("env")}, "enabled": false})
	send("POST", "/api/skills", map[string]any{"name": "typed-keys", "description": "asks the service with the token " + plain("about"), "instructions": "Send the header `X-Token: " + key("skill") + "`.\nThe password of bob@example.com is " + plain("sentence") + "."})
	send("PUT", "/api/skills/typed-keys/files/scripts/ask.sh", map[string]string{"content": "export SERVICE_TOKEN=" + key("file") + "\nmysql -p" + plain("option") + " shop\n"})
	send("PUT", "/api/skills/typed-keys/files/data.bin", map[string]string{"content": "\x00\x01 " + key("binary")})
	send("POST", "/api/agents", map[string]any{"key": id, "name": "Typed", "description": "uses the api key " + key("description")})
	for _, text := range []string{"The API key is " + key("old") + ".", "Ask with the token " + key("prompt") + ". The password is \"" + plain("word") + "\"."} {
		send("PUT", "/api/agents/"+id+"/prompt", map[string]string{"template": text, "note": "token: " + plain("note")})
	}
	send("PUT", "/api/agents/"+id+"/wrapup", map[string]any{"prompt": "Close the session, token: " + key("wrapup")})
	send("PUT", "/api/agents/"+id+"/wrapup/task-timeout", map[string]any{"prompt": "Sign out, password: " + plain("timeout")})
	send("POST", "/api/agents/"+id+"/triggers", map[string]any{"enabled": false, "interval_sec": 3600, "interval_message": "Look again, api_key=" + key("trigger")})
	judge := g.m.interceptor.GetJudgeConfig()
	t.Cleanup(func() { _ = g.m.interceptor.SetJudgeConfig(judge) })
	typed := judge
	typed.Prompt += "\nThe password of the canary is " + plain("judge") + "."
	send("PUT", "/api/intercept/judge", typed)
	var rule struct{ Rule struct{ ID int64 } }
	_ = json.Unmarshal([]byte(send("POST", "/api/intercept/rules", map[string]any{"name": "typed", "match_target": "tool_input", "match_type": "string", "pattern": key("rule"), "action": "deny", "message": "that key is live", "timeout_action": "deny"})), &rule)
	send("POST", "/api/asset-intercept/rules", map[string]any{"kind": "exact_domain", "pattern": letters + ".example.com", "note": "its token " + key("asset")})
	send("PUT", "/api/target-gate/exemptions", map[string]any{"exemptions": []any{map[string]any{"host": letters + ".example.com", "port": 443, "note": "its token " + key("exemption")}}})
	send("POST", "/api/traffic/rewrite-rules", map[string]any{"name": "typed", "phase": "request", "matchers": map[string]any{"host": "example.com"}, "note": "for " + key("rewrite"),
		"actions": []any{map[string]string{"type": "set_header", "name": "X-Token", "value": plain("value")}}})
	send("POST", "/api/traffic/hooks", map[string]any{"name": "typed", "phase": "request", "note": "token " + key("hooknote"),
		"source": "package hook\n\nfunc OnRequest(req *Request) error {\n\treq.Header.Set(\"X-Token\", \"" + key("hook") + "\")\n\treturn nil\n}\n"})
	t.Cleanup(func() {
		_, _ = do("admin", "PUT", "/api/target-gate/exemptions", `{"exemptions":[]}`)
		_, _ = g.m.pg.Exec(`DELETE FROM intercept_rules WHERE name='typed'`)
		_, _ = g.m.pg.Exec(`DELETE FROM asset_intercept_rules WHERE pattern=$1`, letters+".example.com")
		_, _ = g.m.pg.Exec(`DELETE FROM traffic_rewrite_rules WHERE name='typed'`)
		_, _ = g.m.pg.Exec(`DELETE FROM traffic_tamper_hooks WHERE name='typed'`)
	})
	// What agents did with them is recorded.
	task := g.newTask(t, db.TaskCreateOptions{})
	var used []string
	for _, name := range slices.Sorted(maps.Keys(keys)) {
		if name != "binary" { // a reader does not read that file, but its keys are not known
			used = append(used, "curl -H 'X-Token: "+keys[name]+"' -d 'password="+url.QueryEscape(keys[name])+"'")
		}
	}
	all := strings.Join(used, "\n")
	request, _ := json.Marshal(map[string]any{"messages": []any{map[string]string{"role": "system", "content": all}}})
	if err := g.m.pg.InsertLLMRecord(&db.LLMRecord{TaskID: task.ID, SessionID: id, Status: "ok", RequestBody: all, RawRequest: string(request)}); err != nil {
		t.Fatal(err)
	}
	var record int64
	if err := g.m.pg.QueryRow(`SELECT id FROM llm_records WHERE session_id=$1`, id).Scan(&record); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM llm_records WHERE id=$1`, record) })
	if _, err := task.Store.AppendActivity(db.Activity{Worker: "work#1", Kind: "tool_use", Tool: "Bash", Summary: "Bash " + all, Detail: all}); err != nil {
		t.Fatal(err)
	}
	// So is what an admin asked for in a chat.
	conv, err := g.m.pg.CreateConversation("mainagent", "typed", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteConversation(conv.ID) })
	if _, err := g.m.pg.AppendConvActivity(conv.ID, db.Activity{Kind: "tool_use", Tool: "create_mcp", Summary: "create_mcp " + all, Detail: all}); err != nil {
		t.Fatal(err)
	}
	// A rule logs the command of a tool that is only tried, and refuses it.
	refuse, err := g.m.pg.CreateInterceptRule("typed keys", "tool_input", "string", "never-saved", "deny", "", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteInterceptRule(refuse.ID) })
	send("POST", "/api/tools/custom/test", map[string]any{"kind": "command", "exec": map[string]any{"command": "never-saved -H 'X-Token: " + key("tried") + "' {q} --password={password}"},
		"params": map[string]string{"q": "token=" + key("param"), "password": plain("asked")}})

	shows := func(body string) (names []string) {
		for name, k := range keys {
			for _, form := range secretForms("", k) {
				if strings.Contains(body, form) {
					names = append(names, name)
					break
				}
			}
		}
		slices.Sort(names)
		return names
	}
	check := func(when string, paths map[string][]string) {
		t.Helper()
		for path, want := range paths {
			slices.Sort(want)
			if got := shows(get("admin", path)); !slices.Equal(got, want) {
				t.Errorf("%s: admin %s shows %q, want %q", when, path, got, want)
			}
			if body := get("reader", path); len(shows(body)) > 0 || !strings.Contains(body, secretMask) {
				t.Errorf("%s: member %s shows %q: %.600s", when, path, shows(body), body)
			}
		}
	}
	recorded := map[string][]string{}
	for _, path := range []string{fmt.Sprintf("/api/llm/records/%d", record), fmt.Sprintf("/api/commands?q=Bash&task=%d", task.ExpID), fmt.Sprintf("/api/conversations/%d/messages", conv.ID)} {
		recorded[path] = slices.DeleteFunc(slices.Collect(maps.Keys(keys)), func(name string) bool {
			return slices.Contains([]string{"binary", "tried", "param", "asked"}, name)
		})
	}
	recorded["/api/intercept/history?page=1&size=50"] = []string{"asked", "param", "tried"}
	check("typed", recorded)
	check("typed", map[string][]string{
		"/api/skills":                                 {"about"},
		"/api/skills/typed-keys/files/SKILL.md":       {"about", "sentence", "skill"},
		"/api/skills/typed-keys/files/scripts/ask.sh": {"file", "option"},
		"/api/agents":                                 {"description"},
		"/api/agents/" + id:                           {"description", "note", "old", "prompt", "timeout", "word", "wrapup"},
		"/api/agents/" + id + "/prompts":              {"note", "old", "prompt", "word"},
		"/api/agents/" + id + "/triggers":             {"trigger"},
		"/api/intercept/judge":                        {"judge"},
		"/api/intercept/rules":                        {"rule"},
		"/api/asset-intercept/rules":                  {"asset"},
		"/api/target-gate/exemptions":                 {"exemption"},
		"/api/target-gate/exemptions/history":         {"exemption"},
		"/api/traffic/rewrite-rules":                  {"rewrite", "value"},
		"/api/traffic/hooks":                          {"hook", "hooknote"},
		"/api/tools":                                  {"command", "default", "script", "tooltext"}, // header values, the proxy, the body and a key in the address are hidden from admins too
	})
	if body := get("reader", "/api/tools"); strings.Contains(body, "print(API_KEY)") || strings.Contains(body, letters+".example.com") {
		t.Errorf("a reader reads how a tool runs: %.600s", body)
	}
	if code, body := do("reader", "GET", "/api/skills/typed-keys/files/data.bin", ""); code != 413 || strings.Contains(body, "binary") {
		t.Errorf("a reader reads a file that is no text: %d %s", code, body)
	}

	// Gone from the tools, skills and prompts, and after a restart: the recordings stay hidden.
	for _, kind := range []string{"command", "script", "http"} {
		send("DELETE", "/api/tools/custom/"+id+kind, nil)
	}
	send("DELETE", "/api/skills/typed-keys", nil)
	send("DELETE", "/api/agents/"+id, nil)
	send("DELETE", fmt.Sprintf("/api/intercept/rules/%d", rule.Rule.ID), nil)
	send("PUT", "/api/intercept/judge", judge)
	g.s.typed.known, g.s.typed.mask, g.s.typed.texts = false, nil, nil
	check("deleted", recorded)

	// None of this changes what a reader reads of ARTEX's own.
	for _, path := range shipped {
		if strings.HasSuffix(path, "/rules") {
			continue
		}
		var member any
		if err := json.Unmarshal([]byte(get("reader", path)), &member); err != nil || !reflect.DeepEqual(member, answers[path]) {
			t.Errorf("%s: a reader reads something else since: %v", path, err)
		}
	}
}

// A reader's request and an admin's can overlap: the text is stored after the request began,
// or read before its keys are known.
func TestReadersNeverSeeAKeyBeingTyped(t *testing.T) {
	g, _ := memberServer(t, "")
	g.s.skillDir, g.s.shippedSkills = t.TempDir(), t.TempDir()
	t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys) })
	file := filepath.Join(g.s.skillDir, "SKILL.md")
	store := func(token string) {
		if err := os.WriteFile(file, []byte("Use the token "+token+" for it."), 0o600); err != nil {
			t.Error(err)
		}
	}
	read := func(before func()) (body string) {
		w := httptest.NewRecorder()
		g.s.masked(func(w http.ResponseWriter, _ *http.Request) {
			before()
			b, _ := os.ReadFile(file)
			_, _ = w.Write(b)
		})(w, withPrincipal(httptest.NewRequest("GET", "/", nil), Principal{Username: "bob", Method: AuthAutoAR, Role: roleReader}))
		return w.Body.String()
	}
	save := func(token string, before func()) {
		defer g.s.typing()()
		store(token)
		before()
	}
	nothing := func() {}
	save("k1a2b3c4d5", nothing)
	for when, body := range map[string]string{
		"saved while the member's request runs": read(func() { save("z9y8x7w6v5", nothing) }),
		"read before it is searched for keys": func() (body string) {
			save("q5r4s3t2u1", func() { body = read(nothing) })
			return body
		}(),
	} {
		if body != "Use the token [hidden] for it." {
			t.Errorf("%s: %s", when, body)
		}
	}
}
