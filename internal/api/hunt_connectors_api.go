package api

// Settings ▸ Hunt Connectors: the MCP servers an admin gives the hunts. They are
// saved as settings, encrypted; hunt_engine_setup.go hands them to the engine.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const (
	connectorSettingPrefix = "hunt_conn_"
	connectorKind          = "mcp_server"
	connectorTimeout       = 120 // seconds a call may take, unless the admin says otherwise
	huntNoConnectorKey     = "The server was not saved: AutoAR has no key to encrypt it with. Set AUTOAR_HUNT_SECRET, at least 32 characters, in AutoAR's .env, start AutoAR again and save it then."
)

// ConnectorConfig is an MCP server for the hunts.
type ConnectorConfig struct {
	ID   string `json:"id"` // what it is saved under: its name, or an older one
	Name string `json:"name"`
	// Kind is connectorKind. Older versions also saved others, which no hunt ever got.
	Kind      string   `json:"kind"`
	Transport string   `json:"transport"` // stdio, http or sse, as the engine calls them
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"args,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	// Env are the variables of a command, or the headers of every request to a server.
	Env     map[string]string `json:"env,omitempty"`
	Timeout int               `json:"timeout,omitempty"`
	Enabled bool              `json:"enabled"`
	// Sensitive: it reaches phone numbers, mailboxes, account creation or payments.
	// The engine gets it only with AUTOAR_HUNT_ALLOW_SENSITIVE=1, and a person
	// approves every call.
	Sensitive   bool     `json:"sensitive,omitempty"`
	Description string   `json:"description,omitempty"` // the agents read it
	Tools       []string `json:"tools,omitempty"`       // as of the last test
}

// connectorView is a connector as the page gets it: with the names of its headers or
// variables, never a value.
type connectorView struct {
	ConnectorConfig
	Values []string `json:"values,omitempty"`
	Error  string   `json:"error,omitempty"` // it does not open
}

func (cc ConnectorConfig) view() connectorView {
	v := connectorView{ConnectorConfig: cc, Values: slices.Sorted(maps.Keys(cc.Env))}
	v.Env, v.Endpoint = nil, shownEndpoint(cc.Endpoint)
	return v
}

const notShown = "***"

// shownEndpoint is an address without what can be a key: the password and the values of
// the query.
func shownEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.User != nil {
		u.User = url.User(notShown)
	}
	parts := strings.Split(u.RawQuery, "&")
	for i, p := range parts {
		if k, v, _ := strings.Cut(p, "="); v != "" {
			parts[i] = k + "=" + notShown
		}
	}
	u.RawQuery = strings.Join(parts, "&")
	return strings.Replace(u.String(), url.User(notShown).String()+"@", notShown+"@", 1)
}

// goesTo is where the values of a connector end up: at an address, or in a command.
func (cc ConnectorConfig) goesTo() string {
	return strings.Join(append([]string{cc.Endpoint, cc.Command}, cc.Args...), "\x00")
}

var (
	connectorName   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	connectorVar    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	connectorHeader = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
)

// complete checks a connector from the form and fills in what the form leaves out: the
// saved values, as far as they still go to the same place as in old. The error is for the
// person at the form.
func (cc *ConnectorConfig) complete(old ConnectorConfig) error {
	cc.Kind, cc.Name = connectorKind, strings.TrimSpace(cc.Name)
	cc.Command, cc.Endpoint = strings.TrimSpace(cc.Command), strings.TrimSpace(cc.Endpoint)
	cc.Description = strings.Join(strings.Fields(cc.Description), " ")
	cc.Timeout = cmp.Or(cc.Timeout, connectorTimeout)
	named, value, place := connectorHeader, "header", "address"
	switch cc.Transport {
	case "stdio":
		cc.Endpoint, named, value, place = "", connectorVar, "variable", "command"
		cc.Args = slices.DeleteFunc(cc.Args, func(a string) bool { return strings.TrimSpace(a) == "" })
		if cc.Command == "" {
			return errors.New("Enter the command.")
		}
		if strings.ContainsAny(cc.Command, " \t\r\n\x00") {
			return errors.New("The command is the program alone. Its arguments go into the field below, one per line.")
		}
		if strings.ContainsAny(strings.Join(cc.Args, ""), "\r\n\x00") {
			return errors.New("An argument has a line break.")
		}
	case "http", "sse":
		cc.Command, cc.Args = "", nil
		if cc.Endpoint == shownEndpoint(old.Endpoint) {
			cc.Endpoint = old.Endpoint
		} else if strings.Contains(cc.Endpoint, notShown) {
			return errors.New("Enter the whole address again: " + notShown + " stands for a part that is not shown.")
		}
		if u, err := url.Parse(cc.Endpoint); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return errors.New("Enter an address that begins with http:// or https://.")
		}
	default:
		return errors.New("Choose a type: a command, or a remote server over HTTP or SSE.")
	}
	switch {
	case !connectorName.MatchString(cc.Name):
		return errors.New("The name needs lowercase letters, digits, - and _, at most 32 of them, and begins with a letter or digit.")
	case cc.Timeout < 10 || cc.Timeout > 600:
		return errors.New("The timeout must be 10 to 600 seconds.")
	case len([]rune(cc.Description)) > 500:
		return errors.New("The description is longer than 500 characters.")
	}
	env := map[string]string{}
	for k, v := range cc.Env {
		k = strings.TrimSpace(k)
		saved := old.Env[k]
		switch {
		case !named.MatchString(k):
			return fmt.Errorf("%q cannot be the name of a %s.", k, value)
		case strings.ContainsAny(v, "\r\n\x00"):
			return fmt.Errorf("The value of %s has a line break.", k)
		case v == "" && saved == "":
			return fmt.Errorf("%s has no value.", k)
		case v == "" && cc.goesTo() != old.goesTo():
			return fmt.Errorf("Enter the value of %s again: the %s changed, and a saved value never goes to another one.", k, place)
		}
		env[k] = cmp.Or(v, saved)
	}
	cc.Env, cc.Tools = env, nil
	if cc.goesTo() == old.goesTo() {
		cc.Tools = old.Tools
	}
	return nil
}

// storeConnector encrypts a connector: its values, and the address, which can hold a key too.
// Without AUTOAR_HUNT_SECRET there is no key, and nothing is stored.
func storeConnector(cc ConnectorConfig) error {
	sealed, err := sealConnector(cc)
	if err != nil {
		return err
	}
	return db.SetSetting(connectorSettingPrefix+cc.ID, sealed)
}

func sealConnector(cc ConnectorConfig) (string, error) {
	keys, err := huntengine.Keys()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(cc)
	if err != nil {
		return "", err
	}
	return keys.Seal(connectorSettingPrefix+cc.ID, string(raw))
}

// sealPlainConnectors encrypts the connectors an older AutoAR saved as plain text. One that
// cannot be written stays as it is, and so does one that is saved or deleted meanwhile.
func sealPlainConnectors() error {
	keys, err := huntengine.Keys()
	if err != nil {
		return nil // no key yet
	}
	all, err := db.GetAllSettings()
	if err != nil {
		return err
	}
	var failed error
	for name, plain := range all {
		if !strings.HasPrefix(name, connectorSettingPrefix) || plain == "" || huntengine.IsSealed(plain) {
			continue
		}
		sealed, err := keys.Seal(name, plain)
		if err == nil {
			err = db.ReplaceSetting(name, plain, sealed)
		}
		if err != nil {
			failed = fmt.Errorf("%s is still plain text: %w", name, err)
		}
	}
	return failed
}

// readConnector is a connector from the setting name. One saved by an older AutoAR is
// plain text.
func readConnector(name, saved string) (ConnectorConfig, error) {
	id := strings.TrimPrefix(name, connectorSettingPrefix)
	fail := func(err error) (ConnectorConfig, error) {
		return ConnectorConfig{ID: id, Name: oldConnectorName(id), Kind: connectorKind}, err
	}
	if huntengine.IsSealed(saved) {
		keys, err := huntengine.Keys()
		if err != nil {
			return fail(err)
		}
		if saved, err = keys.Open(name, saved); err != nil {
			return fail(err)
		}
	}
	var o struct {
		ConnectorConfig
		oldConnector
	}
	if err := json.Unmarshal([]byte(saved), &o); err != nil {
		return fail(err)
	}
	o.ID = id
	return o.upgrade(o.ConnectorConfig), nil
}

// oldConnector is what AutoAR up to v7.4 saved in other fields. The address of a command
// began with "stdio:", and the engine took one that ends in /sse as SSE.
type oldConnector struct {
	Label     string            `json:"label"`
	AuthToken string            `json:"auth_token"`
	Extra     map[string]string `json:"extra"`
}

func (o oldConnector) upgrade(cc ConnectorConfig) ConnectorConfig {
	cc.Timeout = cmp.Or(cc.Timeout, connectorTimeout)
	if cc.Transport != "" {
		return cc
	}
	// A label without a Latin letter or digit leaves nothing to show.
	cc.Name = cmp.Or(oldConnectorName(cmp.Or(o.Label, cc.ID)), oldConnectorName(cc.ID), "server")
	if cc.Kind != connectorKind {
		return ConnectorConfig{ID: cc.ID, Name: cc.Name, Kind: cc.Kind}
	}
	cc.Env = map[string]string{}
	for k, v := range o.Extra {
		if k = strings.TrimSpace(k); k != "" {
			cc.Env[k] = v
		}
	}
	token, name := strings.TrimSpace(o.AuthToken), "Authorization"
	cc.Endpoint = strings.TrimSpace(cc.Endpoint)
	if cmd, ok := strings.CutPrefix(cc.Endpoint, "stdio:"); ok {
		cc.Transport, cc.Endpoint, name = "stdio", "", "AUTH_TOKEN"
		if f := strings.Fields(cmd); len(f) > 0 {
			cc.Command, cc.Args = f[0], f[1:]
		}
	} else {
		cc.Transport = "http"
		if u, err := url.Parse(cc.Endpoint); err == nil && strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/sse") {
			cc.Transport = "sse"
		}
		if token != "" {
			token = "Bearer " + token
		}
	}
	if token != "" {
		cc.Env[name] = token
	}
	return cc
}

// oldConnectorName makes a name of a label or an id of an older version.
func oldConnectorName(s string) string {
	s = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(strings.TrimPrefix(s, "mcp_server_")), "-")
	return strings.Trim(s[:min(len(s), 32)], "-")
}

// savedConnector is the connector saved under id and its setting as it is, "" for none.
func savedConnector(id string) (cc ConnectorConfig, raw string, err error) {
	name := connectorSettingPrefix + id
	if raw, err = db.GetSetting(name); err != nil || raw == "" || id == "" {
		return ConnectorConfig{}, "", err
	}
	if cc, err = readConnector(name, raw); err != nil { // it is entered again
		cc, err = ConnectorConfig{}, nil
	}
	return cc, raw, err
}

func allConnectors() ([]connectorView, error) {
	all, err := db.GetAllSettings()
	if err != nil {
		return nil, err
	}
	out := []connectorView{}
	for k, v := range all {
		if !strings.HasPrefix(k, connectorSettingPrefix) || v == "" {
			continue
		}
		cc, err := readConnector(k, v)
		row := cc.view()
		if err != nil {
			row.Error = "Edit it and enter its address and values again: " + err.Error()
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b connectorView) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out, nil
}

func apiHuntListConnectors(c *gin.Context) {
	out, err := allConnectors()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	used := huntConnectorTools(c.Request.Context())
	for i := range out {
		if t := used[huntConnectorName(out[i].ID)]; len(t) > 0 {
			out[i].Tools = t
		}
	}
	c.JSON(http.StatusOK, gin.H{"connectors": out, "sensitive_allowed": huntSensitiveAllowed()})
}

// huntConnectorTools are the tools the engine saw at each server, by the server's name
// there. A test saves them there too.
func huntConnectorTools(ctx context.Context) map[string][]string {
	out := map[string][]string{}
	cl, err := huntengine.NewClient()
	if err != nil {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, huntStatusTimeout)
	defer cancel()
	var have struct {
		Servers []huntEngineMCP `json:"servers"`
	}
	if cl.JSON(ctx, http.MethodGet, "/api/mcp", nil, &have) != nil {
		return out
	}
	for _, s := range have.Servers {
		for _, t := range s.Tools {
			out[s.Name] = append(out[s.Name], strings.TrimPrefix(t, "mcp__"+s.Name+"__"))
		}
	}
	return out
}

func apiHuntSaveConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	old, raw, err := savedConnector(cc.ID)
	if err == nil && cc.ID != "" && raw == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "This server was removed meanwhile."})
		return
	}
	var all []connectorView
	if err == nil {
		all, err = allConnectors()
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := cc.complete(old); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// "a-b" and "a_b" are one name for the engine. One of an older version shows a name
	// that is not its id.
	if slices.ContainsFunc(all, func(o connectorView) bool {
		return o.ID != cc.ID && (o.Name == cc.Name || huntConnectorName(o.ID) == huntConnectorName(cc.Name))
	}) {
		c.JSON(http.StatusConflict, gin.H{"error": "There is already a server with this name."})
		return
	}
	if _, err := huntengine.Keys(); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": huntNoConnectorKey})
		return
	}
	before := cc.ID
	cc.ID = cc.Name
	err = storeConnector(cc)
	if err == nil && before != "" && before != cc.ID {
		err = db.SetSetting(connectorSettingPrefix+before, "")
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.save", cc.ID, cc.Transport)
	c.JSON(http.StatusOK, gin.H{"status": "saved", "connector": cc.view()})
}

// apiHuntEnableConnector is the switch of a server.
func apiHuntEnableConnector(c *gin.Context) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	cc, _, err := savedConnector(c.Param("id"))
	if err == nil && cc.Transport == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "There is no such server, or it has to be entered again."})
		return
	}
	if _, err := huntengine.Keys(); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": huntNoConnectorKey})
		return
	}
	if err == nil {
		cc.Enabled = in.Enabled
		err = storeConnector(cc)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.enable", cc.ID, fmt.Sprint(in.Enabled))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// apiHuntTestConnector asks the hunt engine to connect to an MCP server as a hunt
// does, so the engine's address rules apply. The body is a connector as the form has
// it, or only the id of a saved one, which then keeps the list of its tools.
func apiHuntTestConnector(c *gin.Context) {
	var cc ConnectorConfig
	if err := c.ShouldBindJSON(&cc); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body"})
		return
	}
	old, raw, err := savedConnector(cc.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	asSaved := cc.Transport == ""
	if asSaved {
		if cc = old; cc.Transport == "" {
			c.JSON(http.StatusNotFound, gin.H{"error": "There is no such server, or it has to be entered again."})
			return
		}
	} else {
		cc.Name = cmp.Or(strings.TrimSpace(cc.Name), "test")
		if err := cc.complete(old); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		cc.ID = cc.Name
	}
	w, ok := huntConnectorMCP(cc)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "This server has no address or command. Edit it."})
		return
	}
	cl, err := huntengine.NewClient()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Hunt is not set up, so there is nothing to test the server with."})
		return
	}
	// The engine gives a command 45 seconds to start, and an address 8 to answer.
	ctx, cancel := context.WithTimeout(c.Request.Context(), 55*time.Second)
	defer cancel()
	var result struct {
		OK    bool     `json:"ok"`
		Tools []string `json:"tools"`
		Error string   `json:"error,omitempty"`
	}
	if err := cl.JSON(ctx, http.MethodPost, "/api/mcp/test", w.body(), &result); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "Hunt did not answer, so the server was not tested."})
		return
	}
	if asSaved && result.OK {
		cc.Tools = result.Tools
		if sealed, err := sealConnector(cc); err == nil {
			_ = db.ReplaceSetting(connectorSettingPrefix+cc.ID, raw, sealed) // not over a change made meanwhile
		}
	}
	audit(c, "hunt.connector.test", cc.ID, "")
	c.JSON(http.StatusOK, result)
}

func apiHuntDeleteConnector(c *gin.Context) {
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "id required"})
		return
	}
	if err := db.SetSetting(connectorSettingPrefix+id, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "hunt.connector.delete", id, "")
	c.JSON(http.StatusOK, gin.H{"status": "deleted"})
}
