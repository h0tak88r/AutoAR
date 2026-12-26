package api

// What the admin tool does of the Settings and AI pages: usage, health, the activity log,
// whether the saved keys and the mailbox for sign-ups work, and the proxies. Nothing here
// shows a key or a login: a key goes by its number, as its place in the setting.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// mcpAdminCheck runs these actions of the admin tool. ok is false for others.
func mcpAdminCheck(action string, args map[string]any) (answer map[string]any, ok bool) {
	getStr := func(k string) string { s, _ := args[k].(string); return strings.TrimSpace(s) }
	page := func(out map[string]any, err error) map[string]any {
		if err != nil {
			return mcpErr(errors.New(withoutKeyTails(err.Error())))
		}
		return mcpText(withoutKeyTails(mcpJSON(out)))
	}
	switch action {
	case "ai_usage":
		return page(mcpPage(mcpRoleAdmin, apiAIUsage, mcpPageCall{Query: url.Values{"tz": {getStr("tz")}}})), true
	case "ai_quota":
		q := url.Values{"provider": {getStr("provider")}}
		if again, _ := args["refresh"].(bool); again {
			q.Set("refresh", "1")
		}
		out, err := mcpPage(mcpRoleAdmin, apiAIQuota, mcpPageCall{Query: q})
		keys, _ := out["keys"].([]any)
		for _, k := range keys {
			if k, _ := k.(map[string]any); k != nil {
				delete(k, "mask")
			}
		}
		return page(out, err), true
	case "ai_test":
		p := brain.Active()
		if id := getStr("provider"); id != "" {
			p, _ = brain.ProviderByID(id) // the handler refuses an unknown one
		}
		if p.AdminOnly() {
			return mcpErr(errors.New("the Claude plan answers only what an admin starts on a page: test it there. ai_quota tells what is left of it")), true
		}
		out, err := mcpPage(mcpRoleAdmin, apiAITest, mcpPageCall{Body: map[string]any{"provider": getStr("provider")}})
		if why := mcpStrArg(out["error"]); why != "" {
			out["error"] = p.Scrub(why)
		}
		return page(out, err), true

	case "ai_models":
		out, err := mcpPage(mcpRoleAdmin, apiAIModels, mcpPageCall{Query: url.Values{"provider": {getStr("provider")}}})
		return page(out, err), true
	case "ai_free":
		return page(mcpPage(mcpRoleAdmin, apiAIFree, mcpPageCall{})), true

	case "health":
		return page(mcpPage(mcpRoleAdmin, apiHealthDetailed, mcpPageCall{})), true
	case "activity_log":
		return page(mcpPage(mcpRoleAdmin, apiListAudit, mcpPageCall{Query: url.Values{
			"limit": {strconv.Itoa(argInt(args, "limit", 50))}, "actor": {getStr("actor")}, "action": {getStr("event")}}})), true

	case "keys_status":
		return page(mcpKeysStatus()), true
	case "keys_check":
		out, err := mcpPage(mcpRoleAdmin, apiCheckSubfinderKeys, mcpPageCall{Body: map[string]any{"sources": mcpNames(args["sources"])}})
		checks, _ := out["checks"].([]any)
		for _, c := range checks {
			if c, _ := c.(map[string]any); c != nil {
				numberKeys(c)
			}
		}
		if err == nil && len(checks) == 0 {
			err = errors.New("no saved key to check: keys_status names the sources that have one")
		}
		return page(out, err), true
	case "pd_keys_check":
		out, err := mcpPage(mcpRoleAdmin, apiTestPDKeys, mcpPageCall{Body: map[string]any{}})
		numberKeys(out)
		return page(out, err), true

	case "signup_mail":
		return mcpSignupMail(), true
	case "proxy_list":
		return mcpProxies(), true
	case "proxy_test":
		return mcpProxyTest(getStr("id")), true
	case "proxy_add":
		return mcpSaveProxy("", args), true
	case "proxy_edit":
		if getStr("id") == "" {
			return mcpErr(errors.New("id is required (admin proxy_edit): a proxy's id from proxy_list")), true
		}
		return mcpSaveProxy(getStr("id"), args), true
	case "proxy_delete":
		return mcpDeleteProxy(getStr("id"), args), true
	}
	return nil, false
}

// keyTail is how the pages show a key: by its last four characters.
var keyTail = regexp.MustCompile(`…[^\s…"\\]{1,4}`)

func withoutKeyTails(s string) string { return keyTail.ReplaceAllString(s, "[key]") }

// numberKeys puts the number of a key where a check names it by its last characters, in
// the check's own keys and in the texts of beside. An older check says itself which of
// the keys saved now it means: they can have changed since.
func numberKeys(check map[string]any, beside ...map[string]any) {
	keys, _ := check["keys"].([]any)
	for i, x := range keys {
		k, _ := x.(map[string]any)
		if k == nil {
			continue
		}
		tail, n := mcpStrArg(k["key"]), i+1
		delete(k, "key")
		if at, _ := k["n"].(float64); at > 0 {
			n = int(at)
		}
		k["n"] = n
		for _, row := range beside {
			for _, name := range []string{"why", "detail"} {
				if s := mcpStrArg(row[name]); s != "" && tail != "" {
					row[name] = strings.ReplaceAll(s, "Key "+tail, "Key "+strconv.Itoa(n))
				}
			}
		}
	}
}

// mcpKeysStatus is what is known about the keys of the subdomain sources: from the last
// check and from the scans since. Sources without a key are only named.
func mcpKeysStatus() (map[string]any, error) {
	out, err := mcpPage(mcpRoleAdmin, apiProviderHealth, mcpPageCall{})
	if err != nil {
		return nil, err
	}
	rows, _ := out["providers"].([]any)
	with, without := []map[string]any{}, []string{}
	for _, x := range rows {
		row, _ := x.(map[string]any)
		if n, _ := row["keys"].(float64); n == 0 {
			without = append(without, mcpStrArg(row["source"]))
			continue
		}
		if check, _ := row["check"].(map[string]any); check != nil {
			numberKeys(check, row)
		}
		with = append(with, row)
	}
	return map[string]any{"sources": with, "without_a_key": without}, nil
}

// mcpSignupMail tells whether hunts can read a mailbox for their sign-ups. A connection
// that Google ended is known only when it is used, so each is.
func mcpSignupMail() map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, _ := loadGmail() // gmailStatusNow says what is wrong with it
	boxes := make([]map[string]any, len(l.Boxes))
	var all sync.WaitGroup // one that hangs must not use up the time of the others
	for i, b := range l.Boxes {
		box := map[string]any{"address": b.Address, "works": true}
		if !b.Ends.IsZero() {
			box["ends_at"] = b.Ends.Unix()
		}
		boxes[i] = box
		all.Go(func() {
			if _, err := gmailToken(ctx, b, false); err != nil {
				box["works"], box["error"] = false, err.Error()
			}
		})
	}
	all.Wait()
	now := gmailStatusNow()
	out := map[string]any{"connected": len(boxes) > 0, "mailboxes": boxes, "hunts": now.Engine, "signups_allowed": now.Allowed}
	if now.Error != "" {
		out["error"] = now.Error
	}
	return mcpText(mcpJSON(out))
}

// proxyAddress is a proxy's URL without its login.
func proxyAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "" // whatever it is, a password can be in it
	}
	return u.Scheme + "://" + u.Host
}

func mcpProxies() map[string]any {
	list, err := db.ListProxies()
	if err != nil {
		return mcpErr(err)
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		out = append(out, map[string]any{"id": p.ID, "label": p.Label, "address": proxyAddress(p.URL), "region": p.Region,
			"enabled": p.Enabled, "status": p.Status, "latency_ms": p.LatencyMs, "last_check": p.LastCheck})
	}
	return mcpText(mcpJSON(out))
}

// mcpSaveProxy adds a proxy (no id) or changes one. The page's handler answers with the
// proxy's whole URL, so the login in it is left out here.
func mcpSaveProxy(id string, args map[string]any) map[string]any {
	body := map[string]any{}
	for _, k := range []string{"label", "url", "region", "enabled"} {
		if v, ok := args[k]; ok {
			body[k] = v
		}
	}
	h, what := createProxy, "proxy_add"
	if id != "" {
		h, what = updateProxy, "proxy_edit"
		if len(body) == 0 {
			return mcpErr(errors.New("give label, url, region or enabled"))
		}
	}
	if raw, given := body["url"].(string); given && proxyAddress(raw) == "" {
		return mcpErr(errors.New("url must be a proxy's address, such as http://proxy.example.com:8080"))
	}
	out, err := mcpPage(mcpRoleAdmin, h, mcpPageCall{ID: id, Body: body})
	if err != nil {
		return mcpErr(err)
	}
	saved := mcpStrArg(out["id"])
	mcpAudit(what, saved, mcpStrArg(out["label"]))
	return mcpText(mcpJSON(map[string]any{"id": saved, "label": out["label"], "address": proxyAddress(mcpStrArg(out["url"])),
		"region": out["region"], "enabled": out["enabled"], "status": out["status"]}))
}

func mcpDeleteProxy(id string, args map[string]any) map[string]any {
	if err := mcpSaidTwice(args, id, "deleting a proxy"); err != nil {
		return mcpErr(err)
	}
	list, err := db.ListProxies()
	if err != nil {
		return mcpErr(err)
	}
	for _, p := range list {
		if p.ID != id {
			continue
		}
		if _, err := mcpPage(mcpRoleAdmin, deleteProxy, mcpPageCall{ID: id, Body: map[string]any{}}); err != nil {
			return mcpErr(err)
		}
		mcpAudit("proxy_delete", id, p.Label)
		return mcpText("proxy deleted: " + id)
	}
	return mcpErr(fmt.Errorf("no proxy has the id %s: proxy_list names them", id))
}

func mcpProxyTest(id string) map[string]any {
	if id == "" {
		return mcpErr(errors.New("id is required (admin proxy_test): a proxy's id from proxy_list"))
	}
	list, err := db.ListProxies()
	if err != nil {
		return mcpErr(err)
	}
	address, login := "", []string{}
	for _, p := range list {
		if u, err := url.Parse(p.URL); p.ID == id && err == nil {
			password, _ := u.User.Password()
			address, login = proxyAddress(p.URL), []string{password, u.User.Username()}
		}
	}
	out, err := mcpPage(mcpRoleAdmin, testProxy, mcpPageCall{ID: id, Body: map[string]any{}})
	if err != nil {
		return mcpErr(err)
	}
	if why := mcpStrArg(out["error"]); why != "" {
		for _, s := range login {
			if s != "" {
				why = strings.ReplaceAll(why, s, "[login]")
			}
		}
		if address == "" {
			why = "its address cannot be read"
		}
		out["error"] = why
	}
	return mcpText(mcpJSON(out))
}
