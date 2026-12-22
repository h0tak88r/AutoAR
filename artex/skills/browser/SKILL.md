---
name: browser
description: A real browser - open pages that need JavaScript, sign in through forms, and prove XSS, clickjacking and postMessage bugs. Loading it unlocks the browser tools. Not needed for plain requests, curl is cheaper.
mcps: browser
---

# The browser

Use it when a page is empty without JavaScript, when sign-in works only through a form, or to prove that a script runs. For everything else use curl: one page costs more than ten requests.

Call the tools with ExecuteExtraTool, tool_name `mcp__browser__browser_<name>`. These params are enough, you do not need SearchExtraTools:

| name | params |
|---|---|
| navigate | `{"url": "https://..."}` returns the page as a tree; `[ref=e12]` is the target of an element |
| snapshot / find | `{"target": "e12"}` or `{}` / `{"text": "Sign in"}` |
| fill_form | `{"fields": [{"target": "e3", "name": "email", "type": "textbox", "value": "..."}]}` |
| type / click | `{"target": "e3", "text": "...", "submit": true}` / `{"target": "e5"}`; a CSS selector works as target too |
| evaluate | `{"function": "() => document.title"}` runs in the page |
| console_messages | `{"level": "info"}` |
| network_requests / network_request | `{"static": false}` / `{"index": 3}` |
| cookie_set | `{"name": "sid", "value": "...", "domain": "app.example.com", "path": "/", "httpOnly": true, "secure": true}` |
| tabs | `{"action": "new", "url": "...", "isolatedContext": "B"}`, `{"action": "select", "index": 0}`, `{"action": "list"}` |
| handle_dialog, wait_for, press_key, select_option, navigate_back | `{"accept": false}`, `{"text": "Saved"}`, `{"key": "Enter"}`, `{"target": "e7", "values": ["x"]}`, `{}` |

## Limits
- Hosts in scope work as always. From another https host the page gets only scripts, styles, fonts and images. Opening, framing, posting to or fetching from it is refused. Do not try again.
- `alert()` opens no window. It writes `[alert] "text" ran in origin https://...` to the console.
- No downloads and no screenshots: use curl. After 5 minutes without a call, or when a page hangs, the browser closes and you have to sign in again.
- It is your own browser. Other workers do not share its session.

## Two accounts
- Account A in the first tab. Account B: tabs `{"action": "new", "url": "...", "isolatedContext": "B"}`. Tabs with the same isolatedContext share cookies, others share nothing. Every call goes to the selected tab, so select first.
- When a "session:<login>" credential exists, set it instead of signing in: open any page of the host, then cookie_set, or evaluate `() => localStorage.setItem("token", "...")`.

## Proving XSS
Payload: `<img src=x onerror=alert(document.domain)>`, or whatever fits the place where it lands. Send a harmless marker first and look where it comes back.
- Reflected: navigate to the URL with the payload. DOM: the same with the payload in `#`, the query or whatever source the script reads (location, name, referrer, postMessage). When only the part after `#` changes, the page does not load again and nothing runs: open `about:blank` in between.
- Stored: save it as account A, in a place only your accounts see, then open the page that shows it as account B, or signed out. Remove it afterwards.
- Then console_messages. **Proof: the `[alert]` line with the origin of the target, from a payload the page itself delivered.** An alert you started with evaluate, a payload that only stands in the HTML, or an origin of `null` or another host proves nothing.
- Impact, once, with your own accounts: what the script reaches there. evaluate `() => document.cookie` shows whether the session cookie is readable. If not, show one action or private value of B that the payload itself reads with fetch on the same origin.
- Nothing ran: read the console for a CSP message and network_requests for the page. A policy that blocks it means no finding, unless you get around it.

## Attacker pages: clickjacking, postMessage, CORS
Open `about:blank` and write the page with evaluate: `() => { document.body.innerHTML = '<iframe src="https://app.example.com/settings" width=900 height=600></iframe>' }`. Its origin is foreign to the target, as an attacker's is, and shows as `null`. A web server of your own on 127.0.0.1 would wait for an approval, so do not start one.
- Clickjacking: frame the target page while signed in as your account. Proof: the frame shows the signed-in page (snapshot) and a click in it does something that matters, read back afterwards. Session cookies with SameSite=Lax or Strict are not sent into the frame: then there is no bug.
- postMessage: frame the target or `window.open` it, send the message, and show what it did in the target's origin (an `[alert]` line, changed data), or show the private data the target posted to your page. A check of the sender's origin that refuses `null` needs its own bypass.
- CORS: fetch with `credentials: "include"` from that page, and show private data of your account in the answer. For another Origin than `null` compare the headers with curl first.

## For the finding
- Give the full URL or request with the payload, the exact console line, which account stored it and which one saw it. The requests of the browser are in the captured traffic like those of curl: bind the one that delivered the payload.
