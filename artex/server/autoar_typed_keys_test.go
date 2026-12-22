package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// What members read of ARTEX's own prompts, tools and skills must not change.
func TestNothingARTEXShipsLooksLikeAKey(t *testing.T) {
	texts := map[string]string{"assistant": agent.DefaultAssistantPrompt, "reporter": agent.ReporterDefaultPrompt, "judge": intercept.DefaultJudgePrompt}
	for key, text := range agent.BuiltinPromptSeeds() {
		texts["prompt "+key] = text
		texts["wrap-up "+key] = agent.WrapupDefault(key) + "\n" + agent.TaskTimeoutWrapupDefault(key)
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(seed.Schema)
		texts["tool "+seed.Key] = seed.Desc + "\n" + string(schema)
	}
	s := &Server{m: &Manager{}}
	for _, tool := range append(append(s.orchestrationTools(), s.platformTools()...), s.dnslogTool()) {
		schema, _ := json.Marshal(tool.InputSchema())
		texts["tool "+tool.Name()] = tool.Description() + "\n" + string(schema)
	}
	files := 0
	err := filepath.WalkDir("../skills", func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			var text []byte
			text, err = os.ReadFile(path)
			texts[path], files = string(text), files+1
		}
		return err
	})
	if err != nil || files < 30 || len(texts) < 100 {
		t.Fatalf("%d texts, %d of them skill files: %v", len(texts), files, err)
	}
	size, start := 0, time.Now()
	for name, text := range texts {
		size += len(text)
		for _, k := range keysIn(text) {
			t.Errorf("%s: %q", name, k.Value)
		}
	}
	t.Logf("%d texts, %d KB in %s", len(texts), size>>10, time.Since(start))
}

func TestTypedKeysAreFound(t *testing.T) {
	const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	for text, key := range map[string]string{
		`API_KEY = "k3y-of-acme"`:                                "k3y-of-acme",
		`apiKey: 'xyz12345',`:                                    "xyz12345",
		`curl -H "X-Api-Key: acme2026!" https://example.com`:     "acme2026!",
		`curl -H 'Authorization: Bearer t0kenvalue' x`:           "t0kenvalue",
		`https://example.com/v1?key=a1b2c3d4&q=1`:                "a1b2c3d4",
		`scan --token zx81spectrum --all`:                        "zx81spectrum",
		`The API key is 9f8e7d6c.`:                               "9f8e7d6c",
		`| Token | qwerty12345 |`:                                "qwerty12345",
		`**Password:** correct1horse`:                            "correct1horse",
		`password: sunshine`:                                     "sunshine",
		`PASSWORD="two words"`:                                   "two words",
		`"db_password": "let me in",`:                            "let me in",
		`mysql --password hunter2 -e x`:                          "hunter2",
		`curl -u bot:let/me/in https://example.com`:              "let/me/in",
		`curl --user "bot:letmein" https://example.com`:          "letmein",
		`https://bot:s3cr3tpw@git.example.com/x.git`:             "s3cr3tpw",
		`Cookie: session=k7abcdef123456; theme=dark`:             "k7abcdef123456",
		`https://hooks.example.com/T01/B02/a8Kd92LsQp04mZx7Vb1C`: "a8Kd92LsQp04mZx7Vb1C",
		"export T=" + jwt:                                        jwt[strings.LastIndex(jwt, ".")+1:],
		`aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCY`:   "wJalrXUtnFEMI/K7MDENG/bPxRfiCY",
		`TOKEN = "opensesame"`:                                   "opensesame",
		`login bob, pass: sunshine`:                              "sunshine",
		`sshpass -p sunshine ssh bob@10.0.0.1`:                   "sunshine",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIB+a/b+c/d+e/f\n-----END RSA PRIVATE KEY-----": "MIIB+a/b+c/d+e/f",
		`headers["X-Api-Key"] = "letmein"`:                                                 "letmein",
		`data['password'] = 'sunshine'`:                                                    "sunshine",
		`requests.get(url, auth=("bob", "sunshine"))`:                                      "sunshine",
		`s.auth = HTTPBasicAuth('bob', 'let me in')`:                                       "let me in",
		`client.login("bob", "zx81spectrum")`:                                              "zx81spectrum",
		`os.getenv("SERVICE_TOKEN", "letmein")`:                                            "letmein",
		`req.add_header("Authorization", "Bearer sunshine")`:                               "sunshine",
		`page.fill('#password', 'sunshine')`:                                               "sunshine",
		`page.getByLabel("Password").fill("sunshine")`:                                     "sunshine",
		`{"name": "password", "value": "sunshine"}`:                                        "sunshine",
		`the password is sunshine`:                                                         "sunshine",
		"secret = 'ZGVtb0tleVZhbHVl=='":                                                    "ZGVtb0tleVZhbHVl==",
	} {
		if got := newTextMasker(nil, keysIn(text)...).Replace(text); strings.Contains(got, key) || !strings.Contains(got, secretMask) {
			t.Errorf("%s: %s", text, got)
		}
	}
	for _, text := range []string{
		`api_key = os.environ["ACME_KEY"]`, `token = get_token(user1)`, `Authorization: Bearer {token}`, `Authorization: Bearer $TOKEN`,
		`password: <your password>`, `password=${PASSWORD}`, `"password": "{password}"`, `def login(password: str) -> None:`, `password = None`,
		`token: string`, `Use OAuth2.0 tokens signed with HS256 or RS256.`, `see https://example.com/docs/api-keys/rotation-2026`,
		`the session-id parameter`, `keys: 24 of them`, `auth/login-v2.php`, `sort --key=2,2`, `2026-12-22T10:00:00Z`, `c0ffee00-1111-2222-3333-444455556666`,
		`["password", "passwd", "token"]`, `"required": ["token", "target"]`, `os.getenv("SERVICE_TOKEN", "")`, `login("bob", password)`, `getenv("API_KEY", "your-key")`, `auth=(user, password)`,
		`integrity: sha512-XZ5apbzreCbXSKwPjJstu8R0zOi247w3XYwWxtwBXgpZrCyc1Ka7p9`, `http://localhost:8080/a@b`, `nuclei -u https://example.com:8443/a`, `httpx -u example.com:8443/login`, `ASSETS_RISK_WEAK_PASSWORD`,
	} {
		if got := keysIn(text); len(got) > 0 {
			t.Errorf("%s: %v", text, got)
		}
	}
	exec := json.RawMessage(`{"method":"POST","url":"https://example.com/","headers":{"X-Api-Key":"letmein","Accept":"text/html","Authorization":"Basic {login}"},"body":"{\"password\":\"open sesame\"}","proxy":"http://bot:tr0ub4dor@10.0.0.1:3128"}`)
	text := `letmein text/html {login} {"password":"open sesame"} pwd=open+sesame&x=1 say "open sesame" http://bot:tr0ub4dor@10.0.0.1:3128`
	if got := newTextMasker(nil, keysInTool(exec)...).Replace(text); got != `[hidden] text/html {login} {"password":"[hidden]"} pwd=[hidden]&x=1 say "open sesame" http://bot:[hidden]@10.0.0.1:3128` {
		t.Errorf("tool: %s", got)
	}
}

func TestMembersNeverSeeKeysAdminsTyped(t *testing.T) {
	g, do := memberServer(t, "")
	g.s.skillDir = t.TempDir()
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
	shipped := []string{"/api/agents", "/api/tools", "/api/skills", "/api/intercept/judge"}
	for _, a := range list.Agents {
		shipped = append(shipped, "/api/agents/"+a.Key, "/api/agents/"+a.Key+"/prompts")
	}
	for _, d := range []string{"api-recon/SKILL.md", "playwright-cli/SKILL.md", "nuclei-scan/SKILL.md"} {
		name, file, _ := strings.Cut(d, "/")
		shipped = append(shipped, "/api/skills/"+name+"/files", "/api/skills/"+name+"/files/"+file)
	}
	answers := map[string]any{}
	for _, path := range shipped {
		var admin, member any
		body := get("member", path)
		if json.Unmarshal([]byte(get("admin", path)), &admin) != nil || json.Unmarshal([]byte(body), &member) != nil || !reflect.DeepEqual(admin, member) || strings.Contains(body, secretMask) {
			t.Errorf("%s: a member reads something else than an admin: %.3000s", path, body)
		}
		answers[path] = member
	}

	// The keys, each in a place of its own.
	stamp := time.Now().UnixNano()
	keys := map[string]string{}
	key := func(name string) string {
		keys[name] = fmt.Sprintf("%s-x%d+z=", name, stamp)
		return keys[name]
	}
	word := fmt.Sprintf("sun %d shine", stamp) // hidden where a password is expected
	id := fmt.Sprintf("typed_%d", stamp)
	schema := json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`)
	t.Cleanup(func() {
		_, _ = g.m.pg.Exec(`DELETE FROM tools WHERE key LIKE $1`, id+"%")
		_, _ = g.m.pg.Exec(`DELETE FROM agents WHERE key=$1`, id)
		_, _ = g.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingTypedKeys)
	})
	tool := func(kind string, exec map[string]any) map[string]any {
		return map[string]any{"key": id + kind, "description": "asks the service", "schema": schema, "enabled": true, "kind": kind, "exec": exec}
	}
	command := map[string]any{"command": `curl -u bot:` + key("command") + ` "https://api.example.com/?q={q}"`}
	send("POST", "/api/tools/custom", tool("command", command))
	send("POST", "/api/tools/custom", tool("script", map[string]any{"code": "API_KEY = \"" + key("script") + "\"\nprint(API_KEY)\n"}))
	send("POST", "/api/tools/custom", tool("http", map[string]any{"method": "POST", "url": "https://api.example.com/hook?token=" + key("address"),
		"headers": map[string]string{"X-Api-Key": key("header"), "Authorization": "Bearer " + key("bearer")},
		"body":    `{"password":"` + word + `","q":"{q}"}`, "proxy": "http://bot:" + key("proxy") + "@proxy.example.com:3128"}))
	send("POST", "/api/skills", map[string]any{"name": "typed-keys", "description": "asks the service", "instructions": "Send the header `X-Token: " + key("skill") + "`."})
	send("PUT", "/api/skills/typed-keys/files/scripts/ask.sh", map[string]string{"content": "export SERVICE_TOKEN=" + key("file") + "\n"})
	send("POST", "/api/agents", map[string]any{"key": id, "name": "Typed", "description": "uses the api key " + key("description")})
	for _, text := range []string{"The API key is " + key("old") + ".", "Ask with the token " + key("prompt") + ". The password is \"" + word + "\"."} {
		send("PUT", "/api/agents/"+id+"/prompt", map[string]string{"template": text, "note": "a version"})
	}
	send("PUT", "/api/agents/"+id+"/wrapup", map[string]any{"prompt": "Close the session, token: " + key("wrapup")})
	send("POST", "/api/agents/"+id+"/triggers", map[string]any{"enabled": false, "interval_sec": 3600, "interval_message": "Look again, api_key=" + key("trigger")})

	// What agents did with them is recorded.
	task := g.newTask(t, db.TaskCreateOptions{})
	all := "log in with password=" + word + "\n" + strings.Join(slices.Sorted(maps.Values(keys)), "\n")
	keys["word"] = word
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
	// A rule logs the command of a tool that is only tried, and refuses it.
	rule, err := g.m.pg.CreateInterceptRule("typed keys", "tool_input", "string", "never-saved", "deny", "", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteInterceptRule(rule.ID) })
	send("POST", "/api/tools/custom/test", map[string]any{"kind": "command", "exec": map[string]any{"command": "never-saved -H 'X-Token: " + key("tried") + "' {q}"}, "params": map[string]string{"q": "token=" + key("param")}})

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
			if body := get("member", path); len(shows(body)) > 0 || !strings.Contains(body, secretMask) {
				t.Errorf("%s: member %s shows %q: %.600s", when, path, shows(body), body)
			}
		}
	}
	recorded := map[string][]string{}
	for _, path := range []string{fmt.Sprintf("/api/llm/records/%d", record), fmt.Sprintf("/api/commands?q=Bash&task=%d", task.ExpID)} {
		recorded[path] = slices.DeleteFunc(slices.Collect(maps.Keys(keys)), func(name string) bool { return name == "tried" || name == "param" })
	}
	recorded["/api/intercept/history?page=1&size=50"] = []string{"param", "tried"}
	check("typed", recorded)
	check("typed", map[string][]string{
		"/api/skills/typed-keys/files/SKILL.md":       {"skill"},
		"/api/skills/typed-keys/files/scripts/ask.sh": {"file"},
		"/api/agents/" + id:                           {"description", "old", "prompt", "word", "wrapup"},
		"/api/agents/" + id + "/prompts":              {"old", "prompt", "word"},
		"/api/agents/" + id + "/triggers":             {"trigger"},
		"/api/tools":                                  {"address", "command", "script"},
	})
	// Header values, the proxy and the body are hidden from admins too.
	if body := get("member", "/api/tools"); !strings.Contains(body, `print(API_KEY)`) || !strings.Contains(body, `api.example.com/?q={q}`) {
		t.Errorf("a member does not read how a tool runs: %.600s", body)
	}

	// Gone from the tools, skills and prompts, and after a restart: the recordings stay hidden.
	for _, kind := range []string{"command", "script", "http"} {
		send("DELETE", "/api/tools/custom/"+id+kind, nil)
	}
	send("DELETE", "/api/skills/typed-keys", nil)
	send("DELETE", "/api/agents/"+id, nil)
	g.s.typed.known, g.s.typed.keys, g.s.typed.texts = false, nil, nil
	check("deleted", recorded)

	// None of this changes what a member reads of ARTEX's own.
	for _, path := range shipped {
		var member any
		if err := json.Unmarshal([]byte(get("member", path)), &member); err != nil || !reflect.DeepEqual(member, answers[path]) {
			t.Errorf("%s: a member reads something else since: %v", path, err)
		}
	}
}
