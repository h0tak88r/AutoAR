package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// connectorPage is the page of the hunt connectors, as the admin uses it.
type connectorPage struct {
	*testing.T
	r     *gin.Engine
	admin string
}

func newConnectorPage(t *testing.T) (connectorPage, memberPagesEnv) {
	env := newMemberPagesEnv(t)
	t.Setenv(huntengine.URLEnv, "")
	t.Setenv(huntengine.SecretEnv, huntTestSecret)
	return connectorPage{t, SetupAPI(), env.admin}, env
}

func (p connectorPage) do(method, path string, body any) (int, string) {
	p.Helper()
	w := req(p.T, p.r, method, "/api/hunt/connectors"+path, p.admin, body)
	return w.Code, w.Body.String()
}

func (p connectorPage) must(method, path string, body any) string {
	p.Helper()
	code, got := p.do(method, path, body)
	if code != http.StatusOK {
		p.Fatalf("%s %s %v: %d %s", method, path, body, code, got)
	}
	return got
}

func (p connectorPage) list() map[string]connectorView {
	p.Helper()
	var out struct {
		Connectors []connectorView `json:"connectors"`
	}
	if err := json.Unmarshal([]byte(p.must("GET", "", nil)), &out); err != nil {
		p.Fatal(err)
	}
	by := map[string]connectorView{}
	for _, c := range out.Connectors {
		by[c.Name] = c
	}
	return by
}

func connectorSetting(t *testing.T, id string) (string, ConnectorConfig) {
	t.Helper()
	raw, err := db.GetSetting(connectorSettingPrefix + id)
	if err != nil || raw == "" {
		return raw, ConnectorConfig{}
	}
	c, err := readConnector(connectorSettingPrefix+id, raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, c
}

func TestSaveHuntConnector(t *testing.T) {
	p, _ := newConnectorPage(t)
	command := map[string]any{"name": "files", "transport": "stdio", "command": "npx", "args": []string{"-y", "", "@acme/files", "/my files"},
		"env": map[string]string{"API_KEY": "s3cret-cmd"}, "description": " Reads  files. ", "timeout": 300, "enabled": true}
	remote := map[string]any{"name": "scan", "transport": "http", "endpoint": "https://u:s3cret-pw@a.example/mcp?key=s3cret-url&v=2",
		"env": map[string]string{"X-Key": "s3cret-hdr", "Accept": "a/b"}, "enabled": true}
	events := map[string]any{"name": "old_events", "transport": "sse", "endpoint": "https://a.example/events"}

	// Without a key nothing is stored, and the answer says what to do.
	t.Setenv(huntengine.SecretEnv, "")
	if code, got := p.do("POST", "", command); code != http.StatusConflict || !strings.Contains(got, "Set AUTOAR_HUNT_SECRET") {
		t.Fatalf("without a key: %d %s", code, got)
	}
	if raw, _ := connectorSetting(t, "files"); raw != "" {
		t.Fatalf("stored %q", raw)
	}
	t.Setenv(huntengine.SecretEnv, huntTestSecret)

	for _, c := range []map[string]any{command, remote, events} {
		if got := p.must("POST", "", c); strings.Contains(got, "s3cret") {
			t.Errorf("the answer shows a value: %s", got)
		}
		if raw, _ := connectorSetting(t, c["name"].(string)); !huntengine.IsSealed(raw) {
			t.Errorf("%s is stored as %.20s", c["name"], raw)
		}
	}
	if got := p.must("GET", "", nil); strings.Contains(got, "s3cret") {
		t.Errorf("the list shows a value: %s", got)
	}
	all := p.list()
	if c := all["files"]; c.Transport != "stdio" || c.Command != "npx" || !slices.Equal(c.Args, []string{"-y", "@acme/files", "/my files"}) ||
		!slices.Equal(c.Values, []string{"API_KEY"}) || c.Timeout != 300 || c.Description != "Reads files." || !c.Enabled {
		t.Errorf("the command is listed as %+v", c)
	}
	if c := all["scan"]; c.Transport != "http" || c.Endpoint != "https://***@a.example/mcp?key=***&v=***" || !slices.Equal(c.Values, []string{"Accept", "X-Key"}) || c.Timeout != 120 {
		t.Errorf("the remote server is listed as %+v", c)
	}
	if c := all["old_events"]; c.Transport != "sse" || c.Enabled {
		t.Errorf("the SSE server is listed as %+v", c)
	}

	// An empty value stays as it is. The address comes back as it was shown.
	edit := func(c map[string]any, change map[string]any) map[string]any {
		out := map[string]any{"id": c["name"]}
		for _, m := range []map[string]any{c, change} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	p.must("POST", "", edit(remote, map[string]any{"endpoint": all["scan"].Endpoint, "transport": "sse", "env": map[string]string{"X-Key": "", "X-New": "n"}}))
	if _, c := connectorSetting(t, "scan"); c.Endpoint != remote["endpoint"] || c.Transport != "sse" || len(c.Env) != 2 || c.Env["X-Key"] != "s3cret-hdr" || c.Env["X-New"] != "n" {
		t.Errorf("after an edit: %+v", c)
	}
	// But a saved value never goes to another address or command.
	for _, c := range []map[string]any{
		edit(remote, map[string]any{"endpoint": "https://b.example/mcp", "env": map[string]string{"X-Key": ""}}),
		edit(command, map[string]any{"args": []string{"-y", "@other/files"}, "env": map[string]string{"API_KEY": ""}}),
	} {
		if code, got := p.do("POST", "", c); code != http.StatusBadRequest || !strings.Contains(got, "again: the ") {
			t.Errorf("%v: %d %s", c, code, got)
		}
	}
	// A new name moves it, and takes its values along.
	p.must("POST", "", edit(command, map[string]any{"name": "my-files", "env": map[string]string{"API_KEY": ""}}))
	if raw, _ := connectorSetting(t, "files"); raw != "" {
		t.Error("the old name is still there")
	}
	if _, c := connectorSetting(t, "my-files"); c.Env["API_KEY"] != "s3cret-cmd" {
		t.Errorf("renamed: %+v", c)
	}
	// "old-events" and "old_events" are one name for the engine.
	for _, name := range []string{"scan", "old-events"} {
		if code, got := p.do("POST", "", edit(map[string]any{"name": "my-files"}, map[string]any{"name": name, "transport": "stdio", "command": "x"})); code != http.StatusConflict {
			t.Errorf("the name %s, which is taken: %d %s", name, code, got)
		}
	}
	if code, _ := p.do("POST", "", edit(command, nil)); code != http.StatusNotFound {
		t.Errorf("saving a removed one: %d", code)
	}

	// The switch changes nothing else.
	p.must("PATCH", "/my-files/enabled", map[string]any{"enabled": false})
	if _, c := connectorSetting(t, "my-files"); c.Enabled || c.Env["API_KEY"] != "s3cret-cmd" || c.Timeout != 300 {
		t.Errorf("switched off: %+v", c)
	}
	if code, _ := p.do("PATCH", "/nobody/enabled", map[string]any{"enabled": true}); code != http.StatusNotFound {
		t.Errorf("a switch of nothing: %d", code)
	}
	p.must("DELETE", "/my-files", nil)
	if _, ok := p.list()["my-files"]; ok {
		t.Error("it is still listed")
	}

	// Another key: it is listed, and can be entered again.
	t.Setenv(huntengine.SecretEnv, "another-secret-another-secret-another")
	if c := p.list()["scan"]; !strings.Contains(c.Error, "enter its address and values again") {
		t.Errorf("one that does not open: %+v", c)
	}
	p.must("POST", "", edit(remote, nil))
}

func TestHuntConnectorChecks(t *testing.T) {
	for name, c := range map[string]struct {
		c    ConnectorConfig
		want string
	}{
		"no type":          {ConnectorConfig{Name: "a"}, "Choose a type"},
		"no command":       {ConnectorConfig{Name: "a", Transport: "stdio", Endpoint: "https://a.example"}, "Enter the command"},
		"a whole line":     {ConnectorConfig{Name: "a", Transport: "stdio", Command: "npx -y x"}, "one per line"},
		"argument":         {ConnectorConfig{Name: "a", Transport: "stdio", Command: "npx", Args: []string{"a\nb"}}, "line break"},
		"no address":       {ConnectorConfig{Name: "a", Transport: "http", Command: "npx"}, "http://"},
		"ftp":              {ConnectorConfig{Name: "a", Transport: "sse", Endpoint: "ftp://a.example"}, "http://"},
		"no host":          {ConnectorConfig{Name: "a", Transport: "http", Endpoint: "https:///mcp"}, "http://"},
		"hidden part":      {ConnectorConfig{Name: "a", Transport: "http", Endpoint: "https://a.example/mcp?key=***"}, "whole address"},
		"no name":          {ConnectorConfig{Transport: "stdio", Command: "x"}, "The name"},
		"big letters":      {ConnectorConfig{Name: "Files", Transport: "stdio", Command: "x"}, "The name"},
		"long name":        {ConnectorConfig{Name: strings.Repeat("a", 33), Transport: "stdio", Command: "x"}, "The name"},
		"short timeout":    {ConnectorConfig{Name: "a", Transport: "stdio", Command: "x", Timeout: 9}, "10 to 600"},
		"long timeout":     {ConnectorConfig{Name: "a", Transport: "stdio", Command: "x", Timeout: 601}, "10 to 600"},
		"long description": {ConnectorConfig{Name: "a", Transport: "stdio", Command: "x", Description: strings.Repeat("a", 501)}, "500"},
		"variable":         {ConnectorConfig{Name: "a", Transport: "stdio", Command: "x", Env: map[string]string{"MY-KEY": "v"}}, "name of a variable"},
		"header":           {ConnectorConfig{Name: "a", Transport: "http", Endpoint: "https://a.example", Env: map[string]string{"X Key": "v"}}, "name of a header"},
		"two headers":      {ConnectorConfig{Name: "a", Transport: "http", Endpoint: "https://a.example", Env: map[string]string{"X-Key": "v\r\nX: y"}}, "line break"},
		"no value":         {ConnectorConfig{Name: "a", Transport: "http", Endpoint: "https://a.example", Env: map[string]string{"X-Key": ""}}, "X-Key has no value"},
	} {
		if err := c.c.complete(ConnectorConfig{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What older versions saved keeps its address, its values and its place in the engine.
func TestOldHuntConnectors(t *testing.T) {
	p, _ := newConnectorPage(t)
	for id, saved := range map[string]string{
		"mcp_server_a1":  `{"label":"My Files","kind":"mcp_server","endpoint":"stdio:npx -y  @acme/files","auth_token":"tok","extra":{"HOME_DIR":"/x"},"enabled":true}`,
		"mcp_server_sms": `{"kind":"mcp_server","endpoint":"https://a.example/sse/","auth_token":"tok","enabled":true,"sensitive":true,"description":"Phone numbers"}`,
		"scan":           `{"kind":"mcp_server","endpoint":"https://a.example/mcp","extra":{"X-Key":"{env:KEY}"}}`,
		"interceptor":    `{"label":"Interceptor","kind":"interceptor","endpoint":"http://127.0.0.1:1","auth_token":"tok","enabled":true}`,
	} {
		if err := db.SetSetting(connectorSettingPrefix+id, saved); err != nil {
			t.Fatal(err)
		}
	}
	all := p.list()
	if c := all["my-files"]; c.ID != "mcp_server_a1" || c.Transport != "stdio" || c.Command != "npx" || !slices.Equal(c.Args, []string{"-y", "@acme/files"}) || !slices.Equal(c.Values, []string{"AUTH_TOKEN", "HOME_DIR"}) {
		t.Errorf("command: %+v", c)
	}
	if c := all["sms"]; c.Transport != "sse" || !c.Sensitive || c.Description != "Phone numbers" || !slices.Equal(c.Values, []string{"Authorization"}) {
		t.Errorf("sms: %+v", c)
	}
	if c := all["scan"]; c.Transport != "http" || c.Enabled {
		t.Errorf("scan: %+v", c)
	}
	if c := all["interceptor"]; c.Kind != "interceptor" || c.Transport != "" {
		t.Errorf("one no hunt ever got: %+v", c)
	}
	servers, err := huntWantedServers()
	if err != nil || len(servers) != 3 {
		t.Fatalf("the engine gets %+v, %v", servers, err)
	}
	if w := servers[0]; w.name != "hunt-mcp-server-a1" || w.env["AUTH_TOKEN"] != "tok" || w.env["HOME_DIR"] != "/x" {
		t.Errorf("command: %+v", w)
	}
	if w := servers[1]; w.name != "hunt-mcp-server-sms" || w.env["Authorization"] != "Bearer tok" || w.url != "https://a.example/sse/" {
		t.Errorf("sms: %+v", w)
	}
	if w := servers[2]; w.env["X-Key"] != "{env:KEY}" { // a hunt never gets what AutoAR's environment has there
		t.Errorf("scan: %+v", w)
	}
	// The name an old one shows is taken, although its id is another.
	if code, _ := p.do("POST", "", map[string]any{"name": "sms", "transport": "http", "endpoint": "https://b.example/mcp"}); code != http.StatusConflict {
		t.Errorf("a second sms: %d", code)
	}
	// A label without a Latin letter still gives a name to show.
	if c, err := readConnector(connectorSettingPrefix+"mcp_server_", `{"label":"بريد","kind":"mcp_server","endpoint":"https://a.example/mcp"}`); err != nil || c.Name != "server" {
		t.Errorf("no name: %+v, %v", c, err)
	}
	// Saved again it has its name, with the old value.
	p.must("POST", "", map[string]any{"id": "mcp_server_sms", "name": "sms", "transport": "sse", "endpoint": "https://a.example/sse/",
		"env": map[string]string{"Authorization": ""}, "enabled": true, "sensitive": true})
	if _, c := connectorSetting(t, "sms"); c.Env["Authorization"] != "Bearer tok" {
		t.Errorf("saved again: %+v", c)
	}
	if raw, _ := connectorSetting(t, "mcp_server_sms"); raw != "" {
		t.Error("it is there twice")
	}
}

// Connectors from an older AutoAR are plain text, token and all. They are encrypted at the
// start, whether an engine runs or not, and after a set-up. None is lost on the way.
func TestPlainHuntConnectorsAreSealed(t *testing.T) {
	huntTestDB(t)
	t.Setenv(huntengine.URLEnv, "")
	t.Setenv(huntengine.SecretEnv, "")
	const name, plain = connectorSettingPrefix + "old", `{"id":"old","kind":"mcp_server","endpoint":"https://a.example/mcp","auth_token":"old-tok","enabled":true}`
	const deleted = connectorSettingPrefix + "deleted"
	for k, v := range map[string]string{name: plain, deleted: "", "hunt_other": plain} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(key string) string {
		t.Helper()
		v, err := db.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	isSealed := func(when string) {
		t.Helper()
		if c, err := readConnector(name, stored(name)); !huntengine.IsSealed(stored(name)) || err != nil || c.Env["Authorization"] != "Bearer old-tok" || !c.Enabled {
			t.Errorf("%s: stored as %.12s, read as %+v, %v", when, stored(name), c, err)
		}
	}
	// The MCP settings tool of the admin prints neither.
	if got := fmt.Sprint(mcpSettingTool("list_settings", "", "")); !strings.Contains(got, name) || strings.Contains(strings.ReplaceAll(got, "hunt_other = "+plain, ""), "old-tok") {
		t.Errorf("the settings tool prints a token: %s", got)
	}

	var b huntBridge
	b.round(time.Now()) // no key: they stay readable
	if stored(name) != plain {
		t.Fatalf("without a key: %s", stored(name))
	}
	t.Setenv(huntengine.SecretEnv, huntTestSecret)
	raw := dbtest.SQL(t)
	if _, err := raw.Exec(`CREATE FUNCTION disk_full() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$;
		CREATE TRIGGER disk_full BEFORE UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION disk_full()`); err != nil {
		t.Fatal(err)
	}
	b = huntBridge{}
	b.round(time.Now())
	if stored(name) != plain {
		t.Fatalf("a write that failed changed it: %s", stored(name))
	}
	if _, err := raw.Exec(`DROP TRIGGER disk_full ON settings`); err != nil {
		t.Fatal(err)
	}
	b.round(time.Now())
	isSealed("the next round")
	if stored(deleted) != "" || stored("hunt_other") != plain {
		t.Errorf("other settings changed: %q, %q", stored(deleted), stored("hunt_other"))
	}
	// What was saved or deleted since it was read stays.
	if err := db.ReplaceSetting(name, plain, "x"); err != nil {
		t.Fatal(err)
	}
	isSealed("a late write")

	newFakeEngine(t)
	if err := db.SetSetting(name, plain); err != nil {
		t.Fatal(err)
	}
	huntProvision(t)
	isSealed("a set-up")
}

func TestTestHuntConnector(t *testing.T) {
	p, env := newConnectorPage(t)
	p.must("POST", "", map[string]any{"name": "scan", "transport": "http", "endpoint": "https://a.example/mcp?k=saved-url", "timeout": 60,
		"env": map[string]string{"X-Key": "saved-hdr"}})
	if code, got := p.do("POST", "/test", map[string]any{"id": "scan"}); code != http.StatusConflict {
		t.Fatalf("without an engine: %d %s", code, got)
	}

	var asked struct {
		Transport string            `json:"transport"`
		URL       string            `json:"url"`
		Command   string            `json:"command"`
		Args      []string          `json:"args"`
		Env       map[string]string `json:"env"`
		Timeout   int               `json:"timeout_seconds"`
	}
	const tools = `{"ok":true,"tools":["look","send"]}`
	status, answer := 200, tools
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/mcp/test":
			asked.Env, asked.Args = nil, nil
			_ = json.NewDecoder(r.Body).Decode(&asked)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(answer))
		case "/api/mcp": // a hunt used it since
			_, _ = w.Write([]byte(`{"servers":[{"id":1,"name":"hunt-used","tools":["mcp__hunt-used__fetch"]}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer engine.Close()
	t.Setenv(huntengine.URLEnv, engine.URL)

	if w := req(t, p.r, http.MethodPost, "/api/hunt/connectors/test", env.member, map[string]any{"id": "scan"}); w.Code != http.StatusForbidden || asked.URL != "" {
		t.Fatalf("a member's test: %d, the engine was asked for %q", w.Code, asked.URL)
	}
	// As the form has it, with the saved values where nothing was entered. Nothing is saved.
	form := map[string]any{"id": "scan", "name": "scan", "transport": "http", "endpoint": "https://***"}
	if code, _ := p.do("POST", "/test", form); code != http.StatusBadRequest {
		t.Errorf("a part of an address: %d", code)
	}
	form["endpoint"], form["env"] = p.list()["scan"].Endpoint, map[string]string{"X-Key": "", "X-New": "n"}
	if got := p.must("POST", "/test", form); !strings.Contains(got, `"look"`) || asked.URL != "https://a.example/mcp?k=saved-url" || asked.Env["X-Key"] != "saved-hdr" || asked.Env["X-New"] != "n" || asked.Timeout != 120 {
		t.Errorf("%s, the engine was asked for %+v", got, asked)
	}
	p.must("POST", "/test", map[string]any{"transport": "stdio", "command": "npx", "args": []string{"/my files"}, "env": map[string]string{"KEY": "v"}})
	if asked.Transport != "stdio" || asked.Command != "npx" || !slices.Equal(asked.Args, []string{"/my files"}) || asked.Env["KEY"] != "v" {
		t.Errorf("a command: the engine was asked for %+v", asked)
	}
	if c := p.list()["scan"]; len(c.Tools) != 0 || len(c.Values) != 1 {
		t.Errorf("a test of the form was saved: %+v", c)
	}
	// A test of the saved one keeps the names of its tools, until it goes to another address.
	p.must("POST", "/test", map[string]any{"id": "scan"})
	if c := p.list()["scan"]; !slices.Equal(c.Tools, []string{"look", "send"}) || asked.Timeout != 60 {
		t.Errorf("after a test: %+v, asked for %+v", c, asked)
	}
	p.must("POST", "", map[string]any{"name": "used", "transport": "http", "endpoint": "https://a.example/mcp"})
	if c := p.list()["used"]; !slices.Equal(c.Tools, []string{"fetch"}) {
		t.Errorf("what the engine saw: %+v", c)
	}
	p.must("POST", "", map[string]any{"id": "scan", "name": "scan", "transport": "http", "endpoint": "https://b.example/mcp"})
	if c := p.list()["scan"]; len(c.Tools) != 0 {
		t.Errorf("tools of another address: %+v", c)
	}
	if code, _ := p.do("POST", "/test", map[string]any{"id": "nobody"}); code != http.StatusNotFound {
		t.Errorf("a test of nothing: %d", code)
	}
	status, answer = 500, `{"error":"saved-hdr"}`
	if code, got := p.do("POST", "/test", map[string]any{"id": "scan"}); code != http.StatusBadGateway || strings.Contains(got, "saved-") {
		t.Errorf("a broken engine: %d %s", code, got)
	}
}

// Whoever has the address of a webhook can post there, so the tool shows its start only.
func TestSettingsToolHidesWebhookAddresses(t *testing.T) {
	for key, want := range map[string]string{
		"MONITOR_WEBHOOK_URL": "http…(32 chars)", "WEBHOOK_SCANS": "http…(32 chars)", "DISCORD_BOT_TOKEN": "http…(32 chars)",
		"WEBHOOK_MUTE_ALL": "https://hooks.example.com/abcdef", "THEME": "https://hooks.example.com/abcdef",
	} {
		if got := mcpMask(key, "https://hooks.example.com/abcdef"); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	if got := mcpMask("WEBHOOK_SCANS", ""); got != "" {
		t.Errorf("an empty setting reads %q", got)
	}
}
