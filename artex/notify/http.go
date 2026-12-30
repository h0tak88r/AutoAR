package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/managementnet"
)

// allowLocalTargets decides whether delivering messages to loopback / link-local
// addresses is allowed.
//
// Default is deny. These address ranges are not where IM bots or public mail
// servers live, and what they can reach is very sensitive: the admin port of
// another service on the same machine, and the cloud metadata endpoint
// (169.254.169.254, which gives out instance credentials). Delivery addresses
// are configured by admins, but an admin session hijacked via XSS/CSRF, or a
// second person sharing the same JWT, can change the configuration to read
// response content back — doJSON writes the first 200 bytes of a 4xx/5xx
// response body into last_error, and the delivery history API echoes it back,
// which amounts to a half-blind read primitive.
//
// However, a "local SMTP relay" (postfix on 127.0.0.1:25) is a common setup for
// self-hosted email, and an across-the-board ban would strand people. So there
// is an explicit escape hatch instead of a hardcoded allowance:
// set ARTEX_NOTIFY_ALLOW_LOCAL=1 to allow it.
//
// It is exported as AllowLocalTargetsEnv so tests can turn it on explicitly —
// many test cases in this package and the server package use httptest fake
// receivers on 127.0.0.1, and without turning it on they would all be stopped by
// the guard.
const AllowLocalTargetsEnv = "ARTEX_NOTIFY_ALLOW_LOCAL"

// PrivateEndpointsEnv grants notification/chat-bridge delivery to exact
// management-network endpoints, independently of task and LLM permissions.
const PrivateEndpointsEnv = "ARTEX_NOTIFY_PRIVATE_ENDPOINTS"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether the target IP belongs to the ranges "not
// allowed for delivery by default".
//
// Only loopback, link-local (including the cloud metadata 169.254.169.254),
// unspecified, and multicast are rejected. RFC1918 private networks are **not**
// rejected: self-hosted Mattermost / SMTP relays on an intranet are very common
// legitimate uses, and blocking them too would make the feature flat-out
// unusable in real environments. This trade-off is deliberate — the protection
// must stop the truly sensitive targets without killing normal deployments along
// the way.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return blockedDialAddr(addr)
}

// blockedDialAddr classifies one address, including the IPv4-translating forms.
// A NAT64 or 6to4 encoding of loopback, link-local or multicast is that address
// (64:ff9b::7f00:1 is 127.0.0.1, 2002:a9fe:a9fe:: is 169.254.169.254), and the
// literal IPv6 predicates cannot see it: an IPv6 address is never loopback
// because the IPv4 address inside it is. The RFC 8215 local-use NAT64 prefix has
// no extractable address, so the whole prefix is refused.
func blockedDialAddr(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if v4, ok := managementnet.TranslatedIPv4(addr); ok {
		return blockedDialAddr(v4)
	}
	if managementnet.IsLocalUseNAT64(addr) {
		return true
	}
	ip := net.IP(addr.AsSlice())
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial is the Control hook of the http.Transport dialer, checking
// the target address **when the connection is established**.
//
// Why at dial time instead of only validating when the configuration is saved:
// this is the final point of enforcement. It covers both ways of bypassing
// configuration-time validation — DNS rebinding (resolving to a public IP at
// validation time but to an intranet IP at connection time) and redirects
// (cross-host redirects are already refused, but a same-host redirect can still
// point the path elsewhere).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	return checkDeliveryDial("", address)
}

func checkDeliveryDial(endpoint, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("cannot parse target address %q", host)
	}
	// A metadata endpoint is refused before any allowance is considered: it is
	// not inside the overlay prefixes (the IPv6 ones are unique-local), so an
	// exception or the local-targets escape hatch must not reach it either.
	if managementnet.IsMetadata(addr) {
		return errors.New("refusing delivery to a protected metadata address")
	}
	if managementnet.Contains(addr) {
		if !privateEndpointAllowed(endpoint) {
			return fmt.Errorf("refusing delivery to a protected management network (configure an exact host:port in %s for a self-hosted integration)", PrivateEndpointsEnv)
		}
		return nil
	}
	// The local-use NAT64 prefix is refused before the local-targets allowance:
	// its IPv4 address sits at an operator-chosen offset, so the destination
	// cannot be classified at all, and the allowance exists for a local service
	// the operator runs, not for a translated address.
	if managementnet.IsLocalUseNAT64(addr) {
		return errors.New("refusing delivery to the RFC 8215 local-use NAT64 prefix")
	}
	if allowLocalTargets() {
		return nil
	}
	// Strip the interface zone only for classification; the dial keeps it.
	ip := net.IP(addr.WithZone("").AsSlice())
	if isBlockedDialIP(ip) {
		return fmt.Errorf("refusing to deliver to loopback/link-local address %s (if you really need to deliver to a local service, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

func normalizedEndpoint(raw string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n/*@?#[]\\") {
		return ""
	}
	// SMTP resolves the original host without IDNA folding. Require ASCII
	// exception identities; internationalized names must use their A-labels.
	if strings.ContainsFunc(host, func(r rune) bool { return r > 127 }) {
		return ""
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		// Zones identify interfaces and are case-sensitive. Unmapping a zoned
		// IPv4-in-IPv6 address would discard its zone and broaden the grant.
		if ip.Zone() == "" {
			ip = ip.Unmap()
		}
		host = ip.String()
	} else {
		// A trailing dot disables DNS search; keep it in the exception identity.
		host = strings.ToLower(host)
		name := strings.TrimSuffix(host, ".")
		if len(name) == 0 || len(name) > 253 {
			return ""
		}
		for label := range strings.SplitSeq(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return ""
			}
			for _, c := range label {
				if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
					return ""
				}
			}
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(n))
}

func privateEndpointAllowed(endpoint string) bool {
	key := normalizedEndpoint(endpoint)
	if key == "" {
		return false
	}
	for entry := range strings.SplitSeq(os.Getenv(PrivateEndpointsEnv), ",") {
		if normalizedEndpoint(entry) == key {
			return true
		}
	}
	return false
}

// The original host:port selects the exception; Control checks every resolved
// address before connecting. The exception never follows an IP to another name.
func deliveryDialer(endpoint string, timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: func(_ string, address string, _ syscall.RawConn) error {
		return checkDeliveryDial(endpoint, address)
	}}
}

// notifyTransport adds only a dial guard on top of the default Transport. Clone
// keeps all of the default tuning (connection pool, HTTP/2, timeouts, proxy,
// etc.), avoiding changing other behaviors just to add one check.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	}
	clone := t.Clone()
	// Clone keeps ProxyFromEnvironment. The dial would then be to the proxy, so
	// blockInternalDial would see the proxy address and a link-local target
	// could still be reached through it. Notifications go direct.
	clone.Proxy = nil
	clone.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return deliveryDialer(address, 10*time.Second).DialContext(ctx, network, address)
	}
	return clone
}()

// httpClient is the client shared by all channel deliveries.
//
// It deliberately does **not** reuse the project's global egress proxy (the
// server-side GlobalProxy): that proxy is for traffic to penetration-testing
// targets, often an unstable tunnel, and notification availability should not be
// hostage to jitter in the target network. IM pushes go direct. The timeout is
// 15 seconds — a peer slower than that is effectively down.
//
// Cross-host redirects are refused: delivery targets in this feature all take
// the shape of "one fixed endpoint" and would not normally redirect to another
// host; and the credentials of these platforms (DingTalk's access_token, WeCom's
// key, Telegram's bot token) **are in the URL** — following a cross-host redirect
// means handing the credentials to the redirect target. Same-host redirects
// (such as adding a trailing slash) are still allowed.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing cross-host redirect (%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// sameOriginClient is httpClient with a stricter redirect policy, for a channel
// that sends its credential in a request header (LINE's Authorization: Bearer).
//
// httpClient compares only the host, which is enough when the credential is in
// the URL: a same-host redirect re-requests the URL the peer chose. A header
// credential is different. Go's client resends Authorization on any redirect
// that stays on the same host, including https://h to http://h, so the token
// would cross the network in clear text. Here a redirect is followed only if it
// keeps the original scheme, host and port.
var sameOriginClient = &http.Client{
	Timeout:       15 * time.Second,
	Transport:     notifyTransport,
	CheckRedirect: sameOriginRedirect,
}

// sameOriginRedirect is sameOriginClient's CheckRedirect. Every hop is compared
// with the first request, so a chain cannot step away from the original origin
// one hop at a time. The error names only scheme://host (never userinfo, path or
// query), and redactTransportError strips the full URL that the client wraps it
// with.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
		return fmt.Errorf("refusing redirect to a different origin (%s → %s)", originOf(via[0].URL), originOf(req.URL))
	}
	return nil
}

// sameOrigin reports whether a and b share scheme, host and port. The scheme and
// host compare case-insensitively, and a missing port counts as the scheme's
// default, so https://h and https://h:443 are the same origin.
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

// effectivePort returns u's explicit port, or the default port for its scheme.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// originOf renders scheme://host for an error message. url.URL.Host never holds
// userinfo, so nothing secret is printed.
func originOf(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// respBodyLimit caps how much of the response body is read. An abnormal peer may
// spit back oversized content, while all we need is the error code and a short
// error description to show in the delivery history.
const respBodyLimit = 8 << 10

// doJSON sends one request and returns the response body (length-capped).
//
// A nil payload sends an empty body (for GET or platforms that do not require a
// body). Key-value pairs in headers are appended verbatim, for the generic
// webhook's custom headers.
//
// Error classification is a core responsibility of this function: network-layer
// failures and 5xx/408/429 are "retryable"; the remaining 4xx are "permanent
// failures" — retrying a 403 just logs the same error 3 times.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	return doRequest(ctx, httpClient, method, url, headers, payload, true)
}

// doJSONQuiet is doJSON for a channel whose request carries a credential the peer
// could reflect back in its error body (LINE sends a bearer token in the
// Authorization header). On a non-2xx status it reports only the HTTP status and
// a fixed category, never the response body, so nothing the peer echoes reaches
// the test-send response, the server logs, or notification_deliveries.last_error.
// The caller picks the client, so a header-credential channel can also choose
// sameOriginClient's redirect policy.
func doJSONQuiet(ctx context.Context, client *http.Client, method, url string, headers map[string]string, payload any) ([]byte, error) {
	return doRequest(ctx, client, method, url, headers, payload, false)
}

// doRequest is the shared implementation behind doJSON and doJSONQuiet. With
// includeResponseBody false, a non-2xx error reports only the status code and a
// fixed category, dropping the peer's response body.
func doRequest(ctx context.Context, client *http.Client, method, url string, headers map[string]string, payload any, includeResponseBody bool) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// A serialization failure is a local bug (wrong config field type);
			// retrying will not make it better.
			return nil, Permanent(fmt.Errorf("failed to build request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// Invalid URL — most likely the user mistyped the address; a permanent
		// failure. err must not be passed through here either: url.Parse's error
		// text contains the full address.
		return nil, Permanent(fmt.Errorf("invalid request URL: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		// Connection refused, DNS failure, timeout — mostly transient, handed to
		// backoff retries.
		//
		// The error text must be redacted before being passed on. Reason:
		// http.Client.Do returns a *url.Error whose Error() is
		// `Op "full URL": underlying error`, and the credentials of these
		// platforms **are in the URL** (DingTalk access_token, WeCom key, Feishu
		// hook id, Telegram /bot<token>/). Without redaction, the credentials
		// ride this error string to four places: the last_error column of
		// notification_deliveries (stored in plaintext), the delivery history
		// API response (**bypassing the channel config masking**), server logs,
		// and the 502 text the test-send API returns to the frontend.
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, withRetryAfter(resp, fmt.Errorf("failed to read response: %w", readErr))
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429 (rate limit) and 408 (timeout) are worth retrying; the remaining 4xx
	// are configuration or permission problems, and retrying is pointless.
	//
	// detail carries the peer's response body only when the caller allows it;
	// doJSONQuiet keeps it to the status code so a credential the peer reflects
	// back cannot reach last_error.
	detail := fmt.Sprintf("(HTTP %d)", resp.StatusCode)
	if includeResponseBody {
		detail = fmt.Sprintf("(HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, withRetryAfter(resp, fmt.Errorf("peer rate limit or timeout %s", detail))
	}
	if resp.StatusCode >= 500 {
		return nil, withRetryAfter(resp, fmt.Errorf("peer server error %s", detail))
	}
	return nil, Permanent(fmt.Errorf("peer rejected the request %s", detail))
}

type retryAfterError struct {
	error
	delay time.Duration
}

func (e *retryAfterError) Unwrap() error { return e.error }

// RetryAfter returns the peer's requested delay for a failed delivery, or zero
// when normal backoff applies. The dispatcher schedules the retry without sleeping.
func RetryAfter(err error) time.Duration {
	var hint *retryAfterError
	if errors.As(err, &hint) {
		return hint.delay
	}
	return 0
}

func withRetryAfter(resp *http.Response, err error) error {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable {
		return err
	}
	values := resp.Header.Values("Retry-After")
	if len(values) != 1 {
		return err
	}
	if delay := retryAfterDelay(values[0], time.Now()); delay > 0 {
		return &retryAfterError{error: err, delay: delay}
	}
	return err
}

// Bound how long a remote receiver can postpone a notification. Clamp seconds
// before conversion to time.Duration so a large value cannot wrap around.
const maxRetryAfter = 24 * time.Hour

func retryAfterDelay(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if strings.Trim(value, "0123456789") == "" {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds > uint64(maxRetryAfter/time.Second) {
			return maxRetryAfter
		}
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return min(at.Sub(now), maxRetryAfter)
	}
	return 0
}

// snippet compresses a response body into a one-line short text for error
// messages. Responses can carry newlines and lots of whitespace, and stuffing
// them raw into last_error would wreck the layout of the delivery history page.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget compresses a delivery address into "scheme://host/…" for
// error messages.
//
// This is the package's only address redaction convention, deliberately made
// **crude enough**: everything except scheme and host is dropped. The reason is
// that there is no "generic and safe" way to tell which part of a URL is the
// credential:
//
//	DingTalk  credential in query            /robot/send?access_token=xxx
//	WeCom     credential in query            /cgi-bin/webhook/send?key=xxx
//	Feishu    credential in the **last path segment** /open-apis/bot/v2/hook/<hook_id>
//	Telegram  credential in the **middle of the path** /bot<token>/sendMessage
//
// "Keeping only the useful parts" means patching per channel, and missing any
// one of them is a credential leak. Keeping the host is already enough for
// troubleshooting (DNS failures, connection failures, certificate problems can
// all be located), and which bot it is can be told from the masked tail hint in
// the channel configuration.
//
// On parse failure a fixed placeholder is returned — the raw string is never
// echoed back.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(unparseable address)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError strips the address from a transport-layer error, keeping
// only the underlying cause.
//
// A *url.Error is structured as {Op, URL, Err}, and Error() prints the URL along
// with it. Here the Err field is taken explicitly, bypassing its Error() — more
// reliable than string replacement after the fact, because replacement has to
// cope correctly with all the URL-encoded/escaped variants and is easy to get
// wrong.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	// Non-*url.Error errors (such as the ones returned by the redirect policy)
	// can also carry addresses; redact them uniformly.
	return redactURLsInText(err.Error())
}

// redactURLsInText replaces http(s) addresses appearing in a piece of text with
// their redacted form.
//
// A fallback for errors whose structured fields are unavailable (redirect policy
// errors, custom errors from third-party libraries). Only http/https prefixes
// are recognized, split on whitespace and quotes — addresses never contain
// either.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if hasHTTPSchemePrefix(rest) {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// hasHTTPSchemePrefix reports whether s starts with an http:// or https://
// prefix in any letter case. A scheme is case-insensitive (RFC 3986 3.1), and a
// client library writing the failing URL back into an error is free to use any
// case, so a case-sensitive prefix test leaves the address, and any credential
// inside it, in the message.
func hasHTTPSchemePrefix(s string) bool {
	for _, scheme := range []string{"https://", "http://"} {
		if len(s) >= len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) {
			return true
		}
	}
	return false
}

// The helpers below let the inbound chat bridge (package chatbridge) talk to the
// same chat platforms with the same protections as delivery: the dial guard,
// the redirect policy and the credential-safe error text. They are wrappers,
// not copies, so a fix to the guard reaches both directions at once.

// NewGuardedClient returns a client with the delivery dial guard and redirect
// policy and its own timeout. Long polling needs a timeout longer than the
// 15 seconds a delivery gets.
func NewGuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     notifyTransport,
		CheckRedirect: httpClient.CheckRedirect,
	}
}

// NewSameOriginGuardedClient returns a client with the delivery dial guard,
// its own timeout, and sameOriginRedirect so same-host HTTPS->HTTP downgrades
// are rejected for channels that place credentials in the URL path.
func NewSameOriginGuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		Transport:     notifyTransport,
		CheckRedirect: sameOriginRedirect,
	}
}

// RedactTransportError returns the text of a transport error with any URL
// reduced to scheme and host, so a credential carried in the URL never
// reaches a log line or an API response.
func RedactTransportError(err error) string { return redactTransportError(err) }

// ValidateEndpointURL checks a configured platform address the way the
// channels do: http(s) only, a host, and no loopback or link-local literal.
func ValidateEndpointURL(raw string) error { return validateHTTPURL(raw) }

// AllowLocalTargets reports whether ARTEX_NOTIFY_ALLOW_LOCAL is set, the
// explicit opt-in for local and test endpoints.
func AllowLocalTargets() bool { return allowLocalTargets() }
