package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// The operator can lend their own Chrome to a hunt, with a switch in the extension of AutoAR
// that links it. The workers then have pages open in it with the tool operator_browser. AutoAR
// hands their steps to the extension (its file internal/api/browser_link_drive.go) and gives
// back only pages in the scope of the hunt.

const (
	browserDrivePath = "/internal/hunt/browser-drive"
	browserDriveWait = 55 * time.Second // AutoAR waits 50 for the browser
)

var (
	operatorBrowserSteps = []string{"goto", "read", "click", "fill", "key", "hover", "scroll", "back", "forward", "reload", "screenshot", "tabs", "switch", "show", "close"}
	operatorBrowserKeys  = []string{"Enter", "Tab", "Escape", "Backspace", "Delete", "ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight", "PageDown", "PageUp", "Home", "End"}
)

// operatorBrowserTool is operator_browser for one work. A run keeps the tools it started with
// and a browser can be lent at any time, so it is there before one is.
func (s *Server) operatorBrowserTool(run agent.RunInfo, created int64) actool.CoreTool {
	step := strParam("goto opens `url`, and makes your tab when you have none: nobody has to open one for you. read gives the page: its text, and its elements with a number `ref`. click and fill take a `ref` from the last answer; fill replaces what is in the field by `text`, and picks an option of a choice by its text. " +
		"key presses one key. hover puts the mouse on a `ref`. scroll moves the page. screenshot saves a picture. " +
		"tabs lists the tabs in scope that you can use: yours, those that a page opened, and those that the operator has open. switch goes to one of them by its number in `tab`. " +
		"show brings your tab to the front, for the operator. close closes your tab when you are done; one of the operator's stays open.")
	step["enum"] = operatorBrowserSteps
	key := strParam("For key.")
	key["enum"] = operatorBrowserKeys
	return wrTool("operator_browser", "Work in the operator's own Chrome, when they lent it to this task. You get tabs of your own there, on hosts in scope, with the sign-ins of that Chrome profile. "+
		"Use it where your own browser is not enough: a site that turns automated browsers away, or a page that needs a sign-in which is only there. For everything else use your own browser and commands, which are faster. "+
		"Every step answers with the page as it is then; what the tab sends is in the traffic of this task. "+
		"`checks` names a CAPTCHA or another check for people that did not pass by itself. You cannot pass it and must not try: ask the operator with ask_operator to solve it in that tab, naming the host, and read the page again after the answer. "+
		"Never sign out, change a password or a setting of the account, or delete what this task did not make: it is the operator's browser. A page asks with a dialog before some steps: it is answered with no unless you set `accept`."+mcpUntrustedNote,
		objSchema(map[string]any{
			"do":      step,
			"url":     strParam("For goto: the full address, on a host in scope."),
			"new_tab": map[string]any{"type": "boolean", "description": "For goto: open it in one more tab, and leave the one you are in as it is."},
			"tab":     map[string]any{"type": "integer", "description": "For switch: the number of the tab, from the step tabs."},
			"ref":     map[string]any{"type": "integer", "description": "For click, hover and fill: the number of the element."},
			"text":    strParam("For fill. Empty clears the field."),
			"key":     key,
			"up":      map[string]any{"type": "boolean", "description": "For scroll: up instead of down."},
			"accept":  map[string]any{"type": "boolean", "description": "Answer yes to the dialog that this step opens."},
			"account": strParam("Only when several browsers are lent: the account of the one to use, by the name the operator gave it."),
		}, "do"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			out, err := s.operatorBrowser(ctx, run, created, in)
			if err != nil {
				return actool.Errorf("operator_browser: " + err.Error()), nil
			}
			return actool.Text(out), nil
		})
}

func (s *Server) operatorBrowser(ctx context.Context, run agent.RunInfo, created int64, in json.RawMessage) (string, error) {
	var req struct {
		Do      string `json:"do"`
		URL     string `json:"url"`
		NewTab  bool   `json:"new_tab"`
		Tab     int64  `json:"tab"`
		Ref     *int   `json:"ref"`
		Text    string `json:"text"`
		Key     string `json:"key"`
		Up      bool   `json:"up"`
		Accept  bool   `json:"accept"`
		Account string `json:"account"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		return "", errors.New("the input is not valid: " + err.Error())
	}
	step := map[string]any{"work": run.IntentID, "do": req.Do, "accept": req.Accept}
	switch req.Do {
	case "goto":
		u, err := url.Parse(strings.TrimSpace(req.URL))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return "", errors.New("goto needs the full address of a page in `url`, with https://")
		}
		p, err := s.scopeOf(scopeguard.Owner{TaskID: run.TaskID}, s.neverAddrs())
		if err != nil {
			return "", err
		}
		host := hostOnly(u.Hostname())
		s.autoar.lentTried.Store(lentTry{run.IntentID, host}, true)
		if host == "" || p.CheckName(ctx, host, sandbox.AnyPort) != nil {
			return "", errors.New(u.Hostname() + " is not in the scope of this hunt")
		}
		step["url"] = u.String()
		if req.NewTab {
			step["new_tab"] = true
		}
	case "switch":
		if req.Tab <= 0 {
			return "", errors.New("switch needs the number of a tab in `tab`. tabs lists them")
		}
		step["tab"] = req.Tab
	case "click", "hover", "fill":
		if req.Ref == nil {
			return "", errors.New(req.Do + " needs the number of an element in `ref`. read lists them")
		}
		step["ref"], step["text"] = *req.Ref, req.Text
	case "key":
		if req.Key == "" {
			return "", errors.New("key needs the key to press in `key`")
		}
		step["key"] = req.Key
	case "scroll":
		step["down"] = !req.Up
	default:
		if !slices.Contains(operatorBrowserSteps, req.Do) {
			return "", errors.New("`do` is one of " + strings.Join(operatorBrowserSteps, ", "))
		}
	}
	var out struct {
		Host       string          `json:"host"`
		Page       json.RawMessage `json:"page"`
		Dialogs    json.RawMessage `json:"dialogs"`
		Screenshot string          `json:"screenshot"`
		Tabs       json.RawMessage `json:"tabs"`
		Outside    int             `json:"outside"`
		Shown      string          `json:"shown"`
	}
	if err := s.autoar.callAutoAR(ctx, browserDriveWait, http.MethodPost, browserDrivePath,
		map[string]any{"task": run.TaskID, "created": created, "account": req.Account, "step": step}, &out); err != nil {
		return "", err
	}
	if out.Host != "" { // where a redirect or a tab of the operator led to
		s.autoar.lentTried.Store(lentTry{run.IntentID, strings.ToLower(out.Host)}, true)
	}
	if req.Do == "close" {
		return "Your tab is closed.", nil
	}
	var lines []string
	if out.Screenshot != "" {
		name, err := s.saveOperatorPicture(run, out.Screenshot)
		if err != nil {
			return "", err
		}
		lines = append(lines, "The picture is saved in your work directory as "+name+".")
	}
	if req.Do == "tabs" && len(out.Tabs) == 0 {
		out.Tabs = json.RawMessage("[]")
	}
	if len(out.Tabs) > 0 {
		what := "The tabs in scope: "
		if req.Do != "tabs" {
			what = "The page opened another tab. switch goes to it, also when it takes a moment to be on its page. " + what
		}
		lines = append(lines, what+string(out.Tabs))
	}
	if out.Outside > 0 {
		lines = append(lines, fmt.Sprintf("Tabs of yours on pages outside the scope of this hunt, which you cannot use: %d.", out.Outside))
	}
	if len(out.Dialogs) > 0 {
		lines = append(lines, "The page asked with a dialog: "+string(out.Dialogs))
	}
	if len(out.Page) > 0 {
		var page struct {
			Checks []string `json:"checks"`
		}
		if json.Unmarshal(out.Page, &page) == nil && len(page.Checks) > 0 {
			lines = append(lines, fmt.Sprintf("A check for people is on this page (%s). Do not try to pass it: ask the operator with ask_operator to solve it on %s in the tab you use in their Chrome, then read the page again.", strings.Join(page.Checks, ", "), out.Host))
			if out.Shown != "" {
				lines = append(lines, fmt.Sprintf("Tell them where it is: in the Chrome window with the tab group %q, where this tab is in front now. The button Show in the popup of the extension AutoAR Browser Link opens it.", out.Shown))
			}
		}
		lines = append(lines, string(out.Page))
	}
	return strings.Join(lines, "\n"), nil
}

// saveOperatorPicture puts a screenshot into the run directory of a worker, where ask_operator
// and a finding take pictures from. The directory is the worker's, so a link in it leads
// nowhere else, and a file that is there is not replaced.
func (s *Server) saveOperatorPicture(run agent.RunInfo, picture string) (string, error) {
	failed := errors.New("the picture could not be saved")
	data, err := base64.StdEncoding.DecodeString(picture)
	if err != nil || http.DetectContentType(data) != "image/jpeg" {
		return "", failed
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return "", failed
	}
	defer root.Close()
	dir := filepath.Join("tasks", strconv.FormatInt(run.TaskID, 10), "i"+strconv.FormatInt(run.IntentID, 10))
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return "", failed
	}
	for n := 1; n < 1000; n++ {
		name := fmt.Sprintf("operator-browser-%d.jpg", n)
		f, err := root.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", failed
		}
		_, err = f.Write(data)
		if err = errors.Join(err, f.Close()); err != nil {
			return "", failed
		}
		return name, nil
	}
	return "", failed
}
