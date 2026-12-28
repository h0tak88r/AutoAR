package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

// Signing in, getting or renewing a token and searching are sent as POST, and change nothing
// that another check looks at. They need no reservation of the host. A renewal ends the
// session that was there before, though: two of the same account do not run at once.
//
// Only a request whose method and path stand in the call counts. Every other one is a change
// as before.

// softCall is a call without those requests.
type softCall struct {
	tool             string
	input            json.RawMessage
	rendered, method string
	urls             []string // where it signs in or renews a session, as written
}

var (
	searches = strSet(strings.Fields("search _search lookup autocomplete typeahead")...)
	signIns  = strSet(strings.Fields(`login signin logon dologin userlogin authenticate refreshtoken tokenrefresh renewtoken tokenrenew apitokenrefresh apitokenauth
		refreshsession renewsession accounts:signinwithpassword accounts:signinwithcustomtoken accounts:signinwithidp accounts:signinwithemaillink`)...)
	// What follows a sign-in in the path when it has more than one step.
	signInSteps = strSet(strings.Fields("otp email password code identifier verify request start complete finish mfa 2fa totp challenge callback")...)
	// These say something about a session only next to a word like that.
	sessionWords = strSet(strings.Fields("token refresh session sessions")...)
	besideThem   = strSet(strings.Fields("auth oauth oauth2 token session identity login signin jwt sso connect openidconnect protocol")...)
	versionRe    = regexp.MustCompile(`^(?:api|v\d+(?:\.\d+)?)?$`)
	overrideRe   = regexp.MustCompile(`(?i)x-(?:http-)?method`)
	mailRe       = regexp.MustCompile(`(?i)\b[\w.%+-]+@[\w-]+(?:\.[\w-]+)+`)
)

// softPath reports whether a POST to an address is a search, or signs in or renews a session.
func softPath(address string) (search, session bool) {
	address, _, _ = strings.Cut(address, "?")
	address, _, _ = strings.Cut(address, "#")
	if _, rest, ok := strings.Cut(address, "://"); ok {
		_, address, _ = strings.Cut(rest, "/")
	}
	parts := strings.Split(strings.Trim(strings.ToLower(address), "/"), "/")
	last := parts[len(parts)-1]
	if searches[last] {
		return true, false
	}
	short := func(s string) string { return strings.NewReplacer("-", "", "_", "").Replace(s) }
	if sessionWords[last] {
		before := ""
		if len(parts) > 1 {
			before = short(parts[len(parts)-2])
		}
		return false, besideThem[before] || (last == "token" || last == "session") && versionRe.MatchString(before)
	}
	i := slices.IndexFunc(parts, func(p string) bool { return signIns[short(p)] })
	return false, i >= 0 && !slices.ContainsFunc(parts[i+1:], func(p string) bool { return !signInSteps[p] && !signIns[short(p)] })
}

// withoutSoft takes the searches and sign-ins out of a call. ok is false when it has none.
func withoutSoft(toolName string, input json.RawMessage, rendered, method string) (c softCall, ok bool) {
	c = softCall{tool: toolName, input: input, rendered: rendered, method: method}
	if inner, innerInput, wrapped := UnwrapExtraTool(toolName, input); wrapped {
		c.tool, c.input = inner, innerInput
	}
	switch {
	case method != "":
		if !c.takes(method, rendered) || len(input) > 0 {
			return c, false
		}
		c.method = "GET"
		return c, true
	case rendered != "":
		c.rendered, ok = c.takeOut(rendered)
		return c, ok
	case c.tool == "RawHTTP":
		return c, c.takeWire()
	}
	field, text := "command", declaredFields(c.input).Command
	switch c.tool {
	case "py_exec":
		field, text = "code", declaredFields(c.input).Code
	case "Bash", "Monitor":
	default:
		return c, false
	}
	if text, ok = c.takeOut(text); ok {
		c.input = withField(c.input, field, text)
	}
	return c, ok
}

// takes notes a request and reports whether it is one to take out.
func (c *softCall) takes(method, address string) bool {
	search, session := softPath(address)
	if !strings.EqualFold(strings.TrimSpace(method), "POST") || !search && !session {
		return false
	}
	if session {
		c.urls = append(c.urls, address)
	}
	return true
}

func withField(input json.RawMessage, name, value string) json.RawMessage {
	fields := map[string]json.RawMessage{}
	if json.Unmarshal(input, &fields) != nil {
		return input
	}
	for k := range fields {
		if strings.EqualFold(k, name) {
			delete(fields, k)
		}
	}
	fields[name], _ = json.Marshal(value)
	out, _ := json.Marshal(fields)
	return out
}

// takeWire reads a RawHTTP call with one request or a list of them.
func (c *softCall) takeWire() (any bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(c.input, &fields) != nil || len(fields["desync_probe"]) > 0 || len(fields["waf_differential"]) > 0 {
		return false
	}
	quiet := func(raw json.RawMessage) json.RawMessage {
		var r wireRequestShape
		if json.Unmarshal(raw, &r) != nil || overrideRe.Match(raw) {
			return raw
		}
		u, err := url.Parse(strings.TrimSpace(r.URL))
		if err != nil {
			return raw
		}
		method, address := r.Method, r.URL
		if strings.TrimSpace(r.RawWire) != "" {
			methods, verified := inspectRawWire(r.RawWire)
			line := strings.Fields(r.RawWire)
			if !verified || len(methods) != 1 || len(line) < 2 {
				return raw
			}
			method, address = methods[0], u.Scheme+"://"+u.Host+line[1]
			if !strings.HasPrefix(line[1], "/") {
				return raw
			}
		} else if slices.ContainsFunc(r.Headers, func(h wireHeaderShape) bool {
			name := strings.ToLower(strings.TrimSpace(h.Name))
			return name == "transfer-encoding" || name == "content-length" && strings.TrimSpace(h.Value) != strconv.Itoa(len(r.Body))
		}) {
			return raw
		}
		if !c.takes(method, address) {
			return raw
		}
		any = true
		out, _ := json.Marshal(map[string]string{"method": "GET", "url": r.URL})
		return out
	}
	var list []json.RawMessage
	if json.Unmarshal(fields["requests"], &list) == nil && len(list) > 0 {
		for i := range list {
			list[i] = quiet(list[i])
		}
		fields["requests"], _ = json.Marshal(list)
		if any {
			c.input, _ = json.Marshal(fields)
		}
		return any
	}
	c.input = quiet(c.input)
	return any
}

// takeOut puts a GET, or nothing, of the same length in the place of every such request of a
// command or a script.
func (c *softCall) takeOut(text string) (rest string, any bool) {
	out := []byte(text)
	put := func(from, to int, s, end string) {
		copy(out[from:to], s+strings.Repeat(" ", to-from-len(s)-len(end))+end)
		any = true
	}
	calls := pySendRe.FindAllStringSubmatchIndex(text, -1)
	for _, m := range slices.Backward(calls) { // one inside the arguments of another one first
		args, end, ok := callArgs(string(out), m[1])
		if !ok || !c.takesPython(string(out[m[2]:m[3]]), args) {
			continue
		}
		if string(out[m[2]:m[3]]) == "Request" {
			put(m[1], end, `""`, ")")
		} else {
			put(m[0], end, ".get(", ")")
		}
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(string(out)), "")
	if err != nil {
		return string(out), any
	}
	syntax.Walk(f, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, w := range call.Args {
			words[i] = callWordOf(w)
			words[i].word = w
		}
		readings, incomplete := unwrapReadings(words)
		if incomplete || len(readings) != 1 || readings[0].prog != "curl" {
			return true
		}
		method, urls, ok := curlSends(readings[0].rest)
		if ok && !slices.ContainsFunc(urls, func(u string) bool { search, session := softPath(u); return !search && !session }) {
			for _, u := range urls {
				ok = ok && c.takes(method, u)
			}
			if ok {
				before := slices.Clone(out)
				put(int(call.Args[0].Pos().Offset()), int(call.End().Offset()), ":", "")
				for _, w := range call.Args { // a command inside it runs all the same, and is read for itself
					syntax.Walk(w, func(node syntax.Node) bool {
						switch node.(type) {
						case *syntax.CmdSubst, *syntax.ProcSubst:
							copy(out[node.Pos().Offset():node.End().Offset()], before[node.Pos().Offset():])
							return false
						}
						return true
					})
				}
			}
		}
		return true
	})
	return string(out), any
}

// curlSends is the method and the addresses of a curl command. ok is false when it takes
// something from elsewhere or an option is not known.
func curlSends(args []callWord) (method string, urls []string, ok bool) {
	body := false
	for i := 0; i < len(args); i++ {
		v := callWordText(args[i])
		if v == "" || !args[i].Literal && (strings.HasPrefix(v, "-") || !strings.Contains(v, "/")) {
			return "", nil, false
		}
		if v == "-" || v[0] != '-' {
			urls = append(urls, v)
			continue
		}
		option, value := "", ""
		if strings.HasPrefix(v, "--") {
			option = v[2:]
			switch {
			case curlOptions.longFlags[option]:
				if option == "get" || option == "head" {
					return "", nil, false
				}
				continue
			case !curlOptions.longArgs[option] && !curlOptions.longData[option]:
				return "", nil, false
			}
			body = body || curlOptions.longData[option] && option != "url-query"
		} else {
			j := 1
			for j < len(v) && curlOptions.shortFlags[v[j]] && v[j] != 'G' && v[j] != 'I' {
				j++
			}
			if j == len(v) {
				continue
			}
			if !curlOptions.shortArgs[v[j]] && !curlOptions.shortData[v[j]] {
				return "", nil, false
			}
			option, value = v[j:j+1], v[j+1:]
			body = body || curlOptions.shortData[v[j]]
		}
		if value == "" {
			if i++; i == len(args) {
				return "", nil, false
			}
			value = callWordText(args[i])
		}
		switch option {
		case "X", "request":
			method = value
		case "url":
			urls = append(urls, value)
		case "K", "config", "T", "upload-file":
			return "", nil, false
		case "H", "header":
			if overrideRe.MatchString(value) || !args[i].Literal && !strings.Contains(value, ":") {
				return "", nil, false
			}
		}
	}
	if method == "" && body {
		method = "POST"
	}
	return method, urls, len(urls) > 0
}

var (
	pySendRe = regexp.MustCompile(`(?:\.\s*|\b)(post|request|Request)\s*\(`)
	// An address that ends with a text: "https://…", BASE + "/login", f"{base}/login".
	pyAddressRe = regexp.MustCompile(`^(?:url\s*=\s*)?(?:(?:[\w.]+(?:\[[^\]]*\])?|"[^"\n]*"|'[^'\n]*')\s*\+\s*)*[fFrRbBuU]{0,2}(?:"([^"\\\n]*)"|'([^'\\\n]*)')$`)
	pyIsPostRe  = regexp.MustCompile(`(?i)^(?:method\s*=\s*)?["']post["']$`)
)

// takesPython reads the arguments of s.post(…), requests.request(…) or urllib's Request(…).
func (c *softCall) takesPython(name string, args []string) bool {
	var at []string // without a name
	named := map[string]string{}
	for _, a := range args {
		if m := pyNamedRe.FindStringSubmatch(a); m != nil {
			named[m[1]] = a
		} else if strings.HasPrefix(a, "*") || len(named) > 0 {
			return false
		} else {
			at = append(at, a)
		}
	}
	take := func(name string) (arg string) {
		if len(at) > 0 {
			arg, at = at[0], at[1:]
			return arg
		}
		arg = named[name]
		delete(named, name)
		return arg
	}
	isPost := true
	if name == "request" {
		isPost = pyIsPostRe.MatchString(take("method"))
	}
	where := take("url")
	address := pyAddressRe.FindStringSubmatch(where)
	if name == "Request" {
		method, ok := named["method"]
		_, data := named["data"]
		isPost = ok && pyIsPostRe.MatchString(method) || !ok && (data || len(at) > 0)
		delete(named, "method")
	}
	rest := where + "\n" + strings.Join(at, "\n")
	for _, a := range named {
		rest += "\n" + a
	}
	sends := slices.ContainsFunc(pyCallRe.FindAllStringSubmatch(rest, -1), func(m []string) bool {
		name := m[1] + m[2]
		return pySendsRe.MatchString(strings.TrimSpace(name[strings.LastIndex(name, ".")+1:]))
	})
	return isPost && address != nil && !sends && !overrideRe.MatchString(rest) && !mutatingScriptCallRe.MatchString(rest) && c.takes("POST", address[1]+address[2])
}

// withoutSoftCalls is action without the searches and sign-ins of the call, for the
// reservation of its hosts: a host that nothing else changes needs none.
func withoutSoftCalls(toolName string, input json.RawMessage, rendered, method string, action statefulAction) statefulAction {
	action.hidden = hidesChange(toolName, input, rendered, method, action)
	if !action.mutating {
		return action
	}
	c, ok := withoutSoft(toolName, input, rendered, method)
	if !ok {
		return action
	}
	rest, err := classifyHTTPActionDetailed(c.tool, c.input, c.rendered, c.method)
	if err != nil {
		return action
	}
	action.hidden = hidesChange(c.tool, c.input, c.rendered, c.method, rest)
	action.mutationHosts = slices.DeleteFunc(slices.Clone(action.mutationHosts), func(h string) bool { return !slices.Contains(rest.mutationHosts, h) })
	for _, u := range c.urls {
		if t, ok := NormalizeTarget(u); ok && strings.Contains(u, "://") && slices.Contains(action.hosts, canonicalHost(t.Host)) {
			action.signsIn = append(action.signsIn, canonicalHost(t.Host))
		} else { // the host stands in a variable
			action.signsIn = append(action.signsIn, action.hosts...)
		}
	}
	if len(c.urls) > 0 {
		text := strings.NewReplacer(`\n`, " ", `\r`, " ", `\t`, " ").Replace(rendered + string(input))
		action.accounts = mailRe.FindAllString(text, -1)
	}
	return action
}

// signIn is a call that signs in or renews a session on a host.
type signIn struct {
	intentID int64
	accounts []string // the addresses in it, empty when it names none
	call     *statefulCall
	until    time.Time
}

// signInTakes is how long the others wait for such a call at most. A script may go on for long
// after it.
const signInTakes = 30 * time.Second

// beginSignIn waits until no other intent signs in with the same account on one of hosts. One
// that names no account may use any.
func (g *StatefulTargetGuard) beginSignIn(ctx context.Context, actor StatefulActor, action statefulAction, tool string, input json.RawMessage) error {
	if len(action.signsIn) == 0 || actor.IntentID <= 0 {
		return nil
	}
	try := func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		now := g.clockNow()
		for _, h := range action.signsIn {
			key := canonicalGuardKey(actor.TaskID, h)
			g.signIns[key] = slices.DeleteFunc(g.signIns[key], func(s signIn) bool { return s.call != nil && s.call.ended || !now.Before(s.until) })
			if slices.ContainsFunc(g.signIns[key], func(s signIn) bool {
				return s.intentID != actor.IntentID && (len(s.accounts) == 0 || len(action.accounts) == 0 ||
					slices.ContainsFunc(s.accounts, func(a string) bool {
						return slices.ContainsFunc(action.accounts, func(b string) bool { return strings.EqualFold(a, b) })
					}))
			}) {
				return false
			}
		}
		s := signIn{intentID: actor.IntentID, accounts: action.accounts, until: now.Add(signInTakes)}
		if a := g.actors[actorKey(actor.TaskID, actor.IntentID)]; a != nil {
			if s.call = a.call(toolCallKey(tool, input), tool); s.call == nil && len(a.calls) > 0 {
				s.call = a.calls[len(a.calls)-1] // inside a call of another name
			}
		}
		for _, h := range action.signsIn {
			key := canonicalGuardKey(actor.TaskID, h)
			g.signIns[key] = append(g.signIns[key], s)
		}
		return true
	}
	for began := time.Now(); !try(); {
		if time.Since(began) >= signInTakes {
			err := fmt.Errorf("another intent signs in or renews a session on host %s right now, and a second one at the same time ends its session. This call did not run: send it again", action.signsIn[0])
			markCoordinationError(ctx, tool, err.Error())
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}
