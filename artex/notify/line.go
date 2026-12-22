package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// lineTextLimit is where a LINE text message is cut, in characters. The LINE
// Messaging API caps a single text message object at 5000 characters; the cut
// is a little earlier to leave room for a truncation notice.
const lineTextLimit = 4900

// lineReservedRunes is reserved for the digest title and a possible truncation
// notice (in characters).
const lineReservedRunes = 160

// lineChannel implements the LINE Messaging API push endpoint
// (POST /v2/bot/message/push).
//
// Platform traits:
//   - Authentication is a long-lived channel access token sent in the
//     Authorization: Bearer header, not in the URL — so, unlike DingTalk/WeCom/
//     Telegram, the delivery URL carries no credential and does not need the
//     same URL redaction.
//   - A text message object is plain text with no markup, so nothing in the
//     body needs escaping; untrusted multi-line text is still flattened with
//     OneLine so a newline cannot forge a second digest entry. The LINE client
//     auto-links a bare URL, so link-backs are written as plain text.
//   - Business errors are returned as non-2xx with a JSON {"message": ...} body,
//     which doJSONQuiet classifies as retryable (429) or permanent (other 4xx).
//     The body itself is not kept: a reverse proxy could reflect the bearer
//     token into it, so only the HTTP status reaches the delivery history.
//   - The token is in a header, so redirects are followed only within the same
//     scheme, host and port (sameOriginClient).
type lineChannel struct{}

func (lineChannel) Kind() string { return KindLine }

// The push API allows a very high request rate; this conservative default keeps
// the recipient chat from being flooded and can be raised per channel instance.
func (lineChannel) DefaultRatePerMin() int { return 60 }

// The Channel Access Token is the full credential; the recipient id (to) is not
// a secret — holding it without the token does not let you send.
func (lineChannel) SecretKeys() []string { return []string{"channel_access_token"} }

// base_url decides which API endpoint the token is sent to (e.g. a self-hosted
// reverse proxy); changing it requires re-declaring the token. The recipient
// (to) is deliberately not listed, for the same reason chat_id is not on
// Telegram: it cannot carry the stored token to a new host.
func (lineChannel) DestinationKeys() []string { return []string{"base_url"} }

func (lineChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "channel_access_token") == "" {
		return errors.New("missing Channel Access Token")
	}
	if cfgString(cfg, "to") == "" {
		return errors.New("missing recipient ID (to): a LINE userId, groupId, or roomId")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		// The LINE-specific checks run first so a base_url with embedded
		// credentials is refused with a fixed message before anything else
		// parses or dials it.
		if err := lineCheckBaseURL(base); err != nil {
			return err
		}
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("invalid API URL: %w", err)
		}
	}
	return nil
}

// lineCheckBaseURL checks the base_url hygiene the LINE channel relies on. It
// rejects:
//
//   - embedded credentials (https://user:pass@host). base_url is not a secret
//     field, so MaskConfig returns it verbatim to the UI and the delivery
//     history; a password in it would be shown in clear text. The token has its
//     own secret field, so there is no reason to put a credential here.
//   - an empty host name (https://:443). validateHTTPURL only checks that the
//     authority is non-empty, and ":443" is not.
//   - a port outside 1–65535, or an empty one after the colon. url.Parse accepts
//     any run of digits, including 0 and 65536.
//   - an http:// base for any non-loopback host. The channel access token
//     travels in the Authorization header, so a cleartext endpoint would expose
//     it to a network observer (CWE-319); http is allowed only for loopback
//     hosts (localhost, 127.0.0.1, ::1), e.g. a local reverse proxy.
//   - a query or fragment. lineEndpoint appends the push path to the base: with
//     "https://p/?k=v" the appended path would be parsed as part of the query
//     and the request would target "/" instead of the push endpoint. A plain
//     path prefix ("https://p/prefix") stays valid.
//
// Error messages never echo the URL, so a rejected credential is not repeated
// back into an API response or a log.
func lineCheckBaseURL(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return fmt.Errorf("invalid API URL (%s)", redactRequestTarget(base))
	}
	if u.User != nil {
		return errors.New("invalid API URL: it must not contain a user name or password")
	}
	if u.Hostname() == "" {
		return errors.New("invalid API URL: missing host name")
	}
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("invalid API URL: the port must be between 1 and 65535")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid API URL: the port must be between 1 and 65535")
		}
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(base, "#") {
		// strings.Contains catches a bare "#" too: url.Parse reports an empty
		// Fragment for "https://p/#", but the delimiter still breaks path joining.
		return errors.New("invalid API URL: it must not contain a query or fragment")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil
	}
	return errors.New("invalid API URL: https is required (http is allowed only for localhost)")
}

// isLoopbackHost reports whether host is localhost or a loopback IP literal.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func (c lineChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := lineEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := lineText(m)
	payload := map[string]any{
		"to": cfgString(cfg, "to"),
		"messages": []map[string]any{
			{"type": "text", "text": text},
		},
	}
	headers := map[string]string{
		"Authorization": "Bearer " + cfgString(cfg, "channel_access_token"),
	}
	// doJSONQuiet sets Content-Type, applies the Authorization header, redacts any
	// credential in a transport error, and classifies the HTTP status (429
	// retryable, other 4xx permanent). The "quiet" variant drops the peer's
	// response body from the error: a reflecting proxy must not be able to echo
	// the bearer token (or request content) into last_error.
	//
	// sameOriginClient follows a redirect only within the same scheme, host and
	// port. Go resends the Authorization header on a same-host redirect, so the
	// shared client's host-only check would let https://h redirect to http://h
	// and put the bearer token on the wire in clear text.
	if _, err := doJSONQuiet(ctx, sameOriginClient, "POST", endpoint, headers, payload); err != nil {
		return 0, err
	}
	return kept, nil
}

// lineEndpoint builds the push URL. An empty base_url uses the official API; a
// non-empty one is for a self-hosted reverse proxy (a common need on networks
// where the official API is unreachable).
func lineEndpoint(cfg map[string]any) (string, error) {
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = "https://api.line.me"
	}
	u, err := url.Parse(base)
	if err != nil {
		// Mirror the other channels: do not pass err through, so the address is
		// not echoed into an error string.
		return "", fmt.Errorf("failed to build API URL (base URL: %s)", redactRequestTarget(base))
	}
	// JoinPath appends the push path, touching only the path: it preserves the
	// authority (including an IPv6 zone id, which a manual scheme+host+path
	// concat would corrupt by re-emitting the decoded host) and an escaped
	// separator such as %2F in a proxy path prefix. Clearing the query and
	// fragment keeps a stray delimiter on base_url from riding along; Validate
	// already rejects both, so this is the robust backstop.
	endpoint := u.JoinPath("v2", "bot", "message", "push")
	endpoint.RawQuery, endpoint.Fragment = "", ""
	return endpoint.String(), nil
}

// lineText renders the plain-text body and returns it together with the number
// of items actually written (see Channel.Send). It mirrors slackText with no
// markup and no escaping.
func lineText(m Message) (string, int) {
	lim := m.limits()
	keep := 0 // UTF-16 size of the head lineFit must not cut for the link
	if m.Batch {
		footer := ""
		if m.HomeURL != "" {
			footer = "\n\nView all on the platform: " + m.HomeURL
		}
		// Lines are measured as written, so the digest cannot outgrow the budget
		// and drop items that were counted as sent.
		kept := packItemCount(m.Items, lineTextLimit, lineReservedRunes, footer, utf16Size, func(it Item, idx int) string {
			return "\n" + lineBatchLine(it, idx+1, lim)
		})
		items := m.Items[:kept]
		var b strings.Builder
		b.WriteString(lineBatchTitle(m, items, len(m.Items)))
		for i, it := range items {
			b.WriteString("\n" + lineBatchLine(it, i+1, lim))
			if i == 0 {
				// The title and the first entry must survive a long footer link.
				keep = utf16Size(b.String())
			}
		}
		return lineFit(b.String(), keep, footer), kept
	}
	var b strings.Builder
	b.WriteString(markdownTitle(m))
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		b.WriteString("\nStatus change: " + StatusLabel(it.FromStatus) + " → " + StatusLabel(it.ToStatus))
	}
	// The title names the finding, and a status line says what changed. Both
	// must survive a long detail link.
	keep = utf16Size(b.String())
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\nType: " + OneLine(it.VulnClass, 0))
	}
	if a := OneLine(assetLine(it.Assets, lim.AssetsShown), 0); a != "" {
		b.WriteString("\nAssets: " + a)
	}
	if s := OneLine(it.Summary, lim.SummaryRunes); s != "" {
		b.WriteString("\nSummary: " + s)
	}
	link := ""
	if it.DetailURL != "" {
		link = "\n\nView details: " + it.DetailURL
	}
	return lineFit(b.String(), keep, link), 1
}

// lineFit cuts body so that body+tail fits lineTextLimit, measured in UTF-16
// code units the way the LINE Messaging API counts a text message, then appends
// tail.
//
// keep is the UTF-16 size of the leading part of body that must be delivered:
// the title, plus the first digest entry or the status line. The tail (a detail
// or "view all" link) gets only the space left after keep. If the tail does not
// fit beside keep it is dropped, not shortened (a cut URL would point somewhere
// else), and body gets the whole limit. Without the reservation a link of a few
// thousand units would cut the body down to a fragment of the title, and the
// caller would still record the message as sent.
//
// A keep larger than the limit (an oversized title) is capped at the limit, so
// the title is cut to the limit and no tail is added.
func lineFit(body string, keep int, tail string) string {
	keep = min(max(keep, 0), lineTextLimit)
	budget := lineTextLimit - utf16Size(tail)
	if budget < keep {
		return truncateUTF16(body, lineTextLimit)
	}
	return truncateUTF16(body, budget) + tail
}

// truncateUTF16 returns the longest prefix of s, cut at a rune boundary, whose
// UTF-16 size is at most max. Unlike TruncateRunes, a nonpositive max yields ""
// (not the whole string), so an oversized tail cannot leave the body untrimmed.
func truncateUTF16(s string, max int) string {
	if max <= 0 {
		return ""
	}
	n := 0
	for i, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
		if n > max {
			return s[:i]
		}
	}
	return s
}

// lineBatchLine renders one digest entry, flattened to one line so a newline in
// an untrusted title or asset cannot forge another entry.
func lineBatchLine(it Item, idx int, lim Limits) string {
	return OneLine(lineBatchLineRaw(it, idx, lim), 0)
}

func lineBatchLineRaw(it Item, idx int, lim Limits) string {
	if a := assetLine(it.Assets, lim.AssetsShown); a != "" {
		return fmt.Sprintf("%d. %s — %s", idx, withSeverity("%s · %s", it.Severity, it.Title()), a)
	}
	return fmt.Sprintf("%d. %s", idx, withSeverity("%s · %s", it.Severity, it.Title()))
}

// lineBatchTitle renders the digest title. The count shown first is the batch
// total; when the message holds fewer items, it says how many follow.
func lineBatchTitle(m Message, items []Item, total int) string {
	title := fmt.Sprintf("Vulnerability digest · %d total", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf(" (showing the first %d, %d more in the next message)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("Last %d min · %s", m.WindowMinutes, title)
	}
	return title
}
