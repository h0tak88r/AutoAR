package traffic

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/internal/proxyguard"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http/httpguts"
	xproxy "golang.org/x/net/proxy"
)

// CaptureMarkerUser is the Proxy-Authorization user a sandbox egress proxy
// sends when it chains an allowed request to the recording proxy
// (sandbox.CaptureMarkerUser). The password is
// "<port>:<token>[:<task id>[:<call token>[:<host>]]]": the port of
// the egress proxy's direct leg, and the capture token of this recording proxy
// (CaptureToken), which the panel hands to the runner with each exec request.
//
// The recording proxy has no destination check. For a marked client
// connection it therefore never dials a target itself: every upstream
// connection of that client connection (the CONNECT target, a plain-HTTP
// request, a request inside the intercepted tunnel that names another host, a
// WebSocket) goes through the direct leg at the client's own address, where
// the egress proxy checks, pins and dials it under the task policy.
//
// The marker is trusted only with the token, and only on the first request a
// client connection sends to the proxy itself (admit). A marker without the
// token is refused, so a header a model controls cannot point the proxy at a
// port of the panel; a request inside an intercepted tunnel is never read for
// one, so the route of a connection cannot be changed once it is open.
const CaptureMarkerUser = "artex-capture"

// HostOverrideUser is the Proxy-Authorization user of a plain-HTTP request that
// goes back to a direct leg with a Host that is not the host of its URL
// (sandbox.HostOverrideUser). The password is that Host. net/http and go-mitmproxy
// both send the host of the URL, so the Host cannot travel as a header.
const HostOverrideUser = "artex-host"

// upstreamProxyLine is what the direct leg of a sandbox egress proxy answers,
// instead of HTTP, when the operator's upstream proxy failed and not the target:
// the name of that setting (sandbox.EnvEgressUpstreamProxy).
const upstreamProxyLine = "ARTEX_EGRESS_UPSTREAM_PROXY"

// pinLegUser is the Proxy-Authorization user the recording proxy sends to its
// own pinned leg; the password is the ticket of one PinUpstream call.
const pinLegUser = "artex-pin"

// upstreamLegUser is the Proxy-Authorization user the recording proxy sends to
// its own loopback upstream-proxy relay for HTTPS global egress proxies.
const upstreamLegUser = "artex-upstream"

// PanelMarkerUser is the Proxy-Authorization user for internal loopback panel
// clients (such as operator Replay) authenticating to the recording proxy
// without a task id.
const PanelMarkerUser = "artex-panel"

// TaskMarkerUser is the Proxy-Authorization user for unpaced panel HTTP
// clients (WebFetch, custom HTTP tools) attributing traffic to a task in
// non-sandbox mode. Local Bash uses egress.PaceUser so the recording proxy
// both paces and attributes the connection.
const TaskMarkerUser = "artex-task"

// CustomToolRedactedValue replaces stored secret header values and bodies of
// custom HTTP tools before they are persisted to SQLite, blobs, or full-text
// search. The real values still cross the wire to the target.
const CustomToolRedactedValue = "[REDACTED:custom-tool-secret]"

// pinAcceptWait bounds how long PinUpstream waits for the recording proxy to
// accept the connection it pins.
const pinAcceptWait = 2 * time.Second

// maxClientTunnels is how many client connections of the recording proxy hold a
// CONNECT tunnel at a time, all tasks together: the full table of four task
// proxies.
const maxClientTunnels = 4 * proxyguard.MaxOpen

// Shortened by tests.
var (
	// upstreamHandshakeTimeout bounds the way through the global egress proxy:
	// connect, TLS, and its answer once it reached the target.
	upstreamHandshakeTimeout = time.Minute
	// pinTunnelIdle closes a silent tunnel of the pinned leg.
	pinTunnelIdle = proxyguard.IdleTimeout
)

// DialFunc opens one upstream connection.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// PinDial opens target for a pinned client connection (PinUpstream). It
// decides whether target may be reached and at which address, and opens that
// address with open and nothing else: open leaves this host the way the
// recording proxy does, through the global egress proxy when one is set.
type PinDial = func(ctx context.Context, network, target string, open DialFunc) (net.Conn, error)

type fingerprintPinKey struct{}

type fingerprintPin struct {
	reportTLSFailure    func(error)
	reportOriginFailure func(error)
}

type customToolRedactionKey struct{}

type customToolRedaction struct {
	headers map[string]struct{} // canonical http.CanonicalHeaderKey names
	body    bool
}

func (r customToolRedaction) active() bool {
	return len(r.headers) > 0 || r.body
}

// WithCustomToolRedaction marks a PinUpstream context so exchanges recorded on
// the pinned connection replace the named request headers and/or request body
// with CustomToolRedactedValue before persisting them into exchange_bodies,
// blobs, or the full-text index. The wire request sent to the target is never
// modified.
func WithCustomToolRedaction(ctx context.Context, secretHeaderNames []string, redactBody bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(secretHeaderNames) == 0 && !redactBody {
		return ctx
	}
	var hdrs map[string]struct{}
	if len(secretHeaderNames) > 0 {
		hdrs = make(map[string]struct{}, len(secretHeaderNames))
		for _, name := range secretHeaderNames {
			if n := strings.TrimSpace(name); n != "" {
				hdrs[http.CanonicalHeaderKey(n)] = struct{}{}
			}
		}
	}
	if len(hdrs) == 0 && !redactBody {
		return ctx
	}
	redaction := customToolRedaction{headers: hdrs, body: redactBody}
	return context.WithValue(ctx, customToolRedactionKey{}, redaction)
}

// WithFingerprintPin marks one PinUpstream call as the read-only fingerprint
// route. Only that route bypasses recorder transformations and authenticates
// target TLS with system roots inside the recorder. reportTLSFailure returns a
// verification failure to the caller so the proxy's 502 cannot become a fact.
// The optional origin-failure callback does the same for a transport failure
// that the recorder must represent as a synthetic response; it is separate so
// an actual origin response (including an actual 502) remains a response.
func WithFingerprintPin(ctx context.Context, reportTLSFailure func(error), reportOriginFailure ...func(error)) context.Context {
	pin := fingerprintPin{reportTLSFailure: reportTLSFailure}
	if len(reportOriginFailure) > 0 {
		pin.reportOriginFailure = reportOriginFailure[0]
	}
	return context.WithValue(ctx, fingerprintPinKey{}, pin)
}

// upstreamPin is one PinUpstream call: its dial, and a context that ends when
// the pin is released.
type upstreamPin struct {
	dial PinDial
	ctx  context.Context
}

// upstreamRoute is where the upstream connections of one client connection
// go. It is decided once, on the first request the connection sends to the
// proxy itself, and kept until the connection closes.
type upstreamRoute struct {
	// leg is the proxy every upstream connection goes through: a sandbox
	// egress proxy's direct leg, or this process's pinned leg. nil leaves the
	// choice to the recording proxy (direct, or the global egress proxy).
	leg *url.URL
	// chained is set for a connection a sandbox egress proxy opened with the
	// capture marker.
	chained bool
	// taskID is the sandbox task a chained connection records for; "" for
	// panel traffic and for markers without attribution.
	taskID string
	// bashCallToken attributes a connection to one active Bash tool call when
	// set by BashCallProxyURL or a sandbox egress proxy capture marker.
	bashCallToken string
	// directToken is the capture token of a chained connection. The recording
	// proxy puts it in the credentials of every request it sends back through
	// the sandbox egress proxy's direct leg, which refuses a request without it.
	directToken string
	// redaction masks secret-bearing custom HTTP tool request headers/body
	// before persistence while forwarding the unmodified request on the wire.
	redaction customToolRedaction
	// Fingerprint pins preserve the read-only request and response the caller
	// sent and authenticate origin TLS before the recorder sends HTTP bytes.
	bypassRewrites      bool
	verifyTargetTLS     bool
	reportTLSFailure    func(error)
	reportOriginFailure func(error)
	tlsMu               sync.Mutex
	tlsErr              error
	// admit, set for a connection of the scope guard (PinTask), decides on every
	// request the connection carries. None of them is tunneled unread.
	admit RequestGate
	// part is set instead for a connection to a host out of scope that carries
	// parts of a page only (PinParts).
	part PartGate
}

func (r *upstreamRoute) setTLSVerificationError(err error) {
	if r == nil || err == nil {
		return
	}
	r.tlsMu.Lock()
	r.tlsErr = err
	r.tlsMu.Unlock()
}

func (r *upstreamRoute) tlsVerificationError() error {
	if r == nil {
		return nil
	}
	r.tlsMu.Lock()
	defer r.tlsMu.Unlock()
	return r.tlsErr
}

// connKey is the form of a client address shared by the proxy's view of a
// connection (its RemoteAddr) and the client's own (its LocalAddr).
func connKey(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	return addr
}

// basicCredentials decodes a "Basic" Proxy-Authorization value.
func basicCredentials(proxyAuthorization string) (user, pass string, ok bool) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	user, pass, _ = strings.Cut(string(dec), ":")
	return user, pass, true
}

// isCaptureMarker reports whether a Proxy-Authorization value claims to be the
// capture marker, valid or not.
func isCaptureMarker(proxyAuthorization string) bool {
	user, _, ok := basicCredentials(proxyAuthorization)
	return ok && user == CaptureMarkerUser
}

// CaptureToken is the secret a sandbox egress proxy presents in its capture
// marker. It is made when the recording proxy is opened and never stored.
func (t *Traffic) CaptureToken() string { return t.captureToken }

// captureDirectLeg returns the direct leg, task attribution, and optional
// per-Bash-call token named by a capture marker from peer, or nil when the
// value is not the marker with this proxy's token. A task id or call token
// that does not parse drops attribution only; the token is what authenticates
// the chain.
func (t *Traffic) captureDirectLeg(proxyAuthorization, peer string) (*url.URL, string, string, string) {
	user, pass, ok := basicCredentials(proxyAuthorization)
	if !ok || user != CaptureMarkerUser {
		return nil, "", "", ""
	}
	portStr, rest, _ := strings.Cut(pass, ":")
	token, rest, _ := strings.Cut(rest, ":")
	taskID, callToken, _ := strings.Cut(rest, ":")
	callToken, _, _ = strings.Cut(callToken, ":") // the host after it: markerHost
	if t.captureToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(t.captureToken)) != 1 {
		return nil, "", "", ""
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", "", ""
	}
	ap, err := netip.ParseAddrPort(peer)
	if err != nil || ap.Addr().IsUnspecified() {
		return nil, "", "", ""
	}
	if taskID != "" && !validCaptureTaskID(taskID) {
		taskID = ""
		callToken = ""
	}
	if taskID == "" || (callToken != "" && !validBashCallToken(callToken)) {
		callToken = ""
	}
	// The leg carries no credentials of its own; legFor adds the capture token
	// (and any Host override) to every request the recording proxy sends to the
	// direct leg, which refuses a request without the token.
	leg := &url.URL{Scheme: "http", Host: net.JoinHostPort(ap.Addr().Unmap().String(), strconv.Itoa(port))}
	return leg, taskID, callToken, token
}

// markerHost returns the Host that a capture marker says the client sent with a
// plain-HTTP request, "" when it is the host of the URL. ok is false for a host
// that cannot be read: the request must not go out with another one.
func markerHost(proxyAuthorization string) (host string, ok bool) {
	_, pass, _ := basicCredentials(proxyAuthorization)
	fields := strings.SplitN(pass, ":", 5)
	if len(fields) < 5 {
		return "", true
	}
	dec, err := base64.RawURLEncoding.DecodeString(fields[4])
	if err != nil || len(dec) == 0 || !httpguts.ValidHostHeader(string(dec)) {
		return "", false
	}
	return string(dec), true
}

// hostOverride returns the Host of a request whose URL names another authority,
// "" when they agree. Only admit makes them differ: net/http gives an absolute
// URL's host to both, and go-mitmproxy fills the URL of a request in a tunnel
// from its Host.
func hostOverride(req *http.Request) string {
	if req == nil || req.URL == nil || req.Method == http.MethodConnect || req.Host == req.URL.Host {
		return ""
	}
	return req.Host
}

// legFor is the leg req goes through, with the Host the leg must send when it is
// not the host of the URL.
func (r *upstreamRoute) legFor(req *http.Request) *url.URL {
	if !r.chained || r.leg == nil {
		return r.leg
	}
	// Every request to the direct leg carries the capture token (and the Host
	// override when the request names a different authority). The direct leg
	// refuses a request without the token.
	leg := *r.leg
	leg.User = url.UserPassword(HostOverrideUser, directLegPass(hostOverride(req), r.directToken))
	return &leg
}

// directLegPass is the password the recording proxy sends to the sandbox egress
// proxy's direct leg: base64url(host) "." base64url(token). Both parts and the
// separator are URL-unreserved, so they survive url.Userinfo.String(), which the
// recording proxy uses when it sends the capture token on the CONNECT it opens
// to the direct leg for an HTTPS target. sandbox.(*EgressProxy).recorderCredential
// parses the same shape.
func directLegPass(host, token string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(host)) + "." + base64.RawURLEncoding.EncodeToString([]byte(token))
}

// validCaptureTaskID mirrors sandbox.ValidateTaskID without importing the
// sandbox package: a marker's task id is attribution, never policy.
func validCaptureTaskID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= 'A' && c0 <= 'Z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
		if c == '.' && id[i-1] == '.' {
			return false
		}
	}
	return true
}

// signTaskID computes a compact HMAC tag binding taskID to this proxy instance.
func (t *Traffic) signTaskID(taskID string) string {
	if len(t.taskAuthKey) == 0 || taskID == "" {
		return ""
	}
	mac := hmac.New(sha256.New, t.taskAuthKey)
	_, _ = mac.Write([]byte(taskID))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// signPanelToken computes a domain-separated HMAC tag for PanelMarkerUser.
// Because valid task IDs cannot contain ':', "panel:" cannot collide with any
// TaskProxyURL or BashCallProxyURL payload.
func (t *Traffic) signPanelToken() string {
	return t.signTaskID("panel:")
}

// PanelProxyURL returns the local recording proxy URL carrying HMAC-signed
// PanelMarkerUser credentials for internal loopback panel clients (such as
// operator Replay). Returns ProxyAddr() unchanged when taskAuthKey is unset.
func (t *Traffic) PanelProxyURL() string {
	if t == nil {
		return ""
	}
	raw := t.ProxyAddr()
	if len(t.taskAuthKey) == 0 {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	u.User = url.UserPassword(PanelMarkerUser, t.signPanelToken())
	return u.String()
}

// recordingProxyRequireAuthDefault reports whether loopback clients must
// present authenticated recording proxy credentials by default. On by default;
// only ARTEX_RECORDING_PROXY_REQUIRE_AUTH set to "0", "false", "off", or "no"
// (case- and space-insensitive) opts out for local external tools.
func recordingProxyRequireAuthDefault() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RECORDING_PROXY_REQUIRE_AUTH"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// SetRequireAuth controls whether loopback clients without Proxy-Authorization
// (or with the legacy unsigned pace marker) are refused with HTTP 407.
// Loopback authentication is enabled by default unless explicitly disabled via
// ARTEX_RECORDING_PROXY_REQUIRE_AUTH=0 or SetRequireAuth(false). Non-loopback
// peers and invalid/unknown credentials are always refused regardless of this
// setting.
func (t *Traffic) SetRequireAuth(required bool) {
	if t == nil {
		return
	}
	t.requireAuth.Store(required)
}

// RequireAuth reports whether loopback clients must present a verified
// recording proxy credential (or a PinUpstream registration).
func (t *Traffic) RequireAuth() bool {
	return t != nil && t.requireAuth.Load()
}

func isLoopbackPeer(remoteAddr string) bool {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

func isPanelCredential(proxyAuthorization string) bool {
	user, _, ok := basicCredentials(proxyAuthorization)
	return ok && user == PanelMarkerUser
}

func (t *Traffic) verifyPanelAuth(proxyAuthorization string) bool {
	if t == nil || len(t.taskAuthKey) == 0 {
		return false
	}
	user, pass, ok := basicCredentials(proxyAuthorization)
	if !ok || user != PanelMarkerUser {
		return false
	}
	want := t.signPanelToken()
	return want != "" && subtle.ConstantTimeCompare([]byte(pass), []byte(want)) == 1
}

func isTaskOrPaceCredential(proxyAuthorization string) bool {
	user, _, ok := basicCredentials(proxyAuthorization)
	return ok && (user == egress.PaceUser || user == TaskMarkerUser)
}

func isLegacyPaceMarker(proxyAuthorization string) bool {
	user, pass, ok := basicCredentials(proxyAuthorization)
	return ok && user == egress.PaceUser && pass == egress.PaceUser
}

// TaskProxyURL returns rawURL with per-task HMAC-authenticated proxy userinfo
// so non-sandbox connections to the recording proxy carry verified task_id
// attribution. When paced is true, egress.PaceUser is used so the recording
// proxy also paces the connection; when false, TaskMarkerUser is used.
// An existing PanelMarkerUser credential on this recording proxy is upgraded to
// per-task credentials; rawURL is returned unchanged if it cannot be parsed,
// carries any other userinfo, or taskID is invalid.
func (t *Traffic) TaskProxyURL(rawURL, taskID string, paced bool) string {
	if t == nil || len(t.taskAuthKey) == 0 {
		return rawURL
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || taskID == "0" || !validCaptureTaskID(taskID) {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	if u.User != nil {
		if u.User.Username() != PanelMarkerUser {
			return rawURL
		}
		if t.addr != "" {
			if own, perr := url.Parse(t.ProxyAddr()); perr == nil && own.Host != "" && !strings.EqualFold(u.Host, own.Host) {
				return rawURL
			}
		}
	}
	user := TaskMarkerUser
	if paced {
		user = egress.PaceUser
	}
	u.User = url.UserPassword(user, taskID+"."+t.signTaskID(taskID))
	return u.String()
}

// BashCallProxyURL returns rawURL with per-Bash-call HMAC-authenticated
// egress.PaceUser credentials (<taskID>.<callToken>.<hmac>) when rawURL targets
// this recording proxy. Existing pace/task marker credentials on rawURL are
// replaced; non-recording proxy URLs and unrelated credentials are returned
// unchanged.
func (t *Traffic) BashCallProxyURL(rawURL, taskID, callToken string) string {
	if t == nil || len(t.taskAuthKey) == 0 {
		return rawURL
	}
	taskID = strings.TrimSpace(taskID)
	callToken = strings.TrimSpace(callToken)
	if taskID == "" || taskID == "0" || !validCaptureTaskID(taskID) || !validBashCallToken(callToken) {
		return rawURL
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || !strings.EqualFold(u.Scheme, "http") {
		return rawURL
	}
	if t.addr != "" {
		if own, perr := url.Parse(t.ProxyAddr()); perr == nil && own.Host != "" && !strings.EqualFold(u.Host, own.Host) {
			return rawURL
		}
	}
	if u.User != nil {
		user := u.User.Username()
		if user != egress.PaceUser && user != TaskMarkerUser && user != PanelMarkerUser {
			return rawURL
		}
	}
	payload := taskID + "." + callToken
	u.User = url.UserPassword(egress.PaceUser, payload+"."+t.signTaskID(payload))
	return u.String()
}

// verifyTaskAttribution extracts and verifies task and optional Bash call
// attribution from a Basic Proxy-Authorization header minted by TaskProxyURL
// (2-part: taskID.sig) or BashCallProxyURL (3-part: taskID.callToken.sig).
// Invalid, forged, or unattributed credentials return "", "".
func (t *Traffic) verifyTaskAttribution(proxyAuthorization string) (string, string) {
	if t == nil || len(t.taskAuthKey) == 0 {
		return "", ""
	}
	user, pass, ok := basicCredentials(proxyAuthorization)
	if !ok || (user != egress.PaceUser && user != TaskMarkerUser && user != egress.OwnerUser) {
		return "", ""
	}
	dot := strings.LastIndexByte(pass, '.')
	if dot <= 0 || dot >= len(pass)-1 {
		return "", ""
	}
	payload, sig := pass[:dot], pass[dot+1:]
	want := t.signTaskID(payload)
	if want == "" || subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return "", ""
	}
	if user == egress.PaceUser {
		if inner := strings.LastIndexByte(payload, '.'); inner > 0 && inner < len(payload)-1 {
			candTask, candToken := payload[:inner], payload[inner+1:]
			if candTask != "0" && validCaptureTaskID(candTask) && validBashCallToken(candToken) {
				return candTask, candToken
			}
		}
	}
	if payload == "0" || !validCaptureTaskID(payload) {
		return "", ""
	}
	return payload, ""
}

// admit runs on every request a client sends to the proxy itself (a CONNECT
// or an absolute URL), never on a request inside an intercepted tunnel. The
// first one of a client connection decides the connection's upstream route:
// the pinned leg when PinUpstream registered the connection, the egress
// proxy's direct leg when the request carries the capture marker with this
// proxy's token, or the recording proxy's own choice otherwise (with verified
// per-task attribution when TaskProxyURL or BashCallProxyURL credentials are
// present). A capture marker that does not authenticate is refused (407)
// instead of being served unchained. Later requests of the connection keep the
// route.
//
// The marker also restores the Host of its request, which net/http replaced by the
// host of the URL. The URL keeps the authority the egress proxy approved: the
// exchange is recorded under it and the direct leg dials it.
//
// A CONNECT past maxClientTunnels is answered 503 here.
func (t *Traffic) admit(w http.ResponseWriter, req *http.Request) (bool, error) {
	key := connKey(req.RemoteAddr)
	id, ok := t.conns.Load(key)
	if !ok {
		return false, errors.New("unknown client connection " + key)
	}
	auth := req.Header.Get("Proxy-Authorization")
	var route *upstreamRoute
	if decided, ok := t.routes.Load(id); ok {
		route = decided.(*upstreamRoute)
	} else {
		loopback := isLoopbackPeer(req.RemoteAddr)
		if loopback {
			if pinned, ok := t.pinned.Load(key); ok {
				route = pinned.(*upstreamRoute)
			}
		}
		if route == nil {
			switch {
			case isCaptureMarker(auth):
				leg, taskID, callToken, directToken := t.captureDirectLeg(auth, req.RemoteAddr)
				if leg == nil {
					return false, errors.New("capture marker refused from " + key)
				}
				route = &upstreamRoute{leg: leg, chained: true, taskID: taskID, bashCallToken: callToken, directToken: directToken}
			case !loopback:
				// Non-loopback peers may connect only as an authenticated sandbox
				// egress proxy capture chain.
				return false, errors.New("proxy authentication required from " + key)
			case isPanelCredential(auth):
				if !t.verifyPanelAuth(auth) {
					return false, errors.New("panel proxy authentication refused from " + key)
				}
				route = &upstreamRoute{}
			case isTaskOrPaceCredential(auth):
				if taskID, callToken := t.verifyTaskAttribution(auth); taskID != "" {
					route = &upstreamRoute{taskID: taskID, bashCallToken: callToken}
				} else if !t.requireAuth.Load() && isLegacyPaceMarker(auth) {
					route = &upstreamRoute{}
				} else {
					return false, errors.New("proxy task authentication refused from " + key)
				}
			case egress.OwnerOf(auth) != "": // AutoAR: a WebFetch that names its hunt or chat
				taskID, callToken := t.verifyTaskAttribution(auth)
				if taskID == "" && t.requireAuth.Load() && !t.verifyOwner(egress.OwnerOf(auth)) {
					return false, errors.New("proxy owner authentication refused from " + key)
				}
				route = &upstreamRoute{taskID: taskID, bashCallToken: callToken}
			case strings.TrimSpace(auth) != "":
				// Refuse unknown or malformed Proxy-Authorization headers rather
				// than admitting arbitrary credentials.
				return false, errors.New("proxy authentication refused from " + key)
			case t.requireAuth.Load():
				return false, errors.New("proxy authentication required from " + key)
			default:
				route = &upstreamRoute{}
			}
		}
		actual, _ := t.routes.LoadOrStore(id, route)
		route = actual.(*upstreamRoute)
	}
	// Acquire a CONNECT tunnel slot only after authentication succeeds so
	// unauthenticated peers cannot exhaust tunnel capacity.
	if req.Method == http.MethodConnect && !t.takeTunnel(id) {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "recording proxy busy: too many open tunnels, close some or retry later", http.StatusServiceUnavailable)
		return false, errors.New("too many open tunnels")
	}
	return restoreHost(route, req, auth)
}

// restoreHost gives req the Host its marker names. Only a sandbox egress proxy
// writes on a chained connection outside a tunnel.
func restoreHost(route *upstreamRoute, req *http.Request, proxyAuthorization string) (bool, error) {
	if !route.chained || req.Method == http.MethodConnect || !isCaptureMarker(proxyAuthorization) {
		return true, nil
	}
	host, ok := markerHost(proxyAuthorization)
	if !ok {
		return false, errors.New("capture marker with an unreadable host refused")
	}
	if host != "" {
		req.Host = host
	}
	return true, nil
}

// route is the upstream route of the client connection req arrived on. req is
// the request the proxy received: its RemoteAddr is the client connection's
// peer, inside an intercepted tunnel as well. A connection that is closed, or
// whose route is not decided, has none: its upstream connection is refused
// rather than dialled from here.
func (t *Traffic) route(req *http.Request) (*upstreamRoute, error) {
	if req == nil {
		return nil, errors.New("no client request")
	}
	id, ok := t.conns.Load(connKey(req.RemoteAddr))
	if !ok {
		return nil, errors.New("client connection closed")
	}
	r, ok := t.routes.Load(id)
	if !ok {
		return nil, errors.New("client connection has no upstream route")
	}
	return r.(*upstreamRoute), nil
}

// chainedConn reports whether a sandbox egress proxy opened c with the
// capture marker.
func (t *Traffic) chainedConn(c *mproxy.ClientConn) bool {
	if c == nil {
		return false
	}
	r, ok := t.routes.Load(c.Id)
	return ok && r.(*upstreamRoute).chained
}

// PolicyStartFunc returns a task's committed constraint policy snapshot at the
// moment an outbound request starts.
type PolicyStartFunc func(taskID string) db.ConstraintPolicySnapshot

const maxPolicyStartEntries = 65536

// SetPolicyStart registers the callback used to capture a task's committed
// constraint policy snapshot before outbound requests are sent.
func (t *Traffic) SetPolicyStart(fn PolicyStartFunc) {
	if t == nil {
		return
	}
	if fn == nil {
		t.policyStart.Store(nil)
		return
	}
	t.policyStart.Store(&fn)
}

// CapturePolicyStart captures the current committed constraint policy snapshot
// for taskID before an outbound request is sent. Returns an invalid snapshot
// when no callback is configured or taskID is empty.
func (t *Traffic) CapturePolicyStart(taskID string) db.ConstraintPolicySnapshot {
	if t == nil || strings.TrimSpace(taskID) == "" {
		return db.ConstraintPolicySnapshot{}
	}
	fn := t.policyStart.Load()
	if fn == nil {
		return db.ConstraintPolicySnapshot{}
	}
	return (*fn)(strings.TrimSpace(taskID))
}

func (t *Traffic) recordPolicyStart(id string, snap db.ConstraintPolicySnapshot) {
	if t == nil || id == "" {
		return
	}
	t.policyStartMu.Lock()
	defer t.policyStartMu.Unlock()
	if !snap.Valid {
		delete(t.policyStarts, id)
		return
	}
	if t.policyStarts == nil {
		t.policyStarts = make(map[string]db.ConstraintPolicySnapshot)
	}
	if _, exists := t.policyStarts[id]; !exists {
		if len(t.policyRing) < maxPolicyStartEntries {
			t.policyRing = append(t.policyRing, id)
		} else {
			old := t.policyRing[t.policyRingPos]
			delete(t.policyStarts, old)
			t.policyRing[t.policyRingPos] = id
			t.policyRingPos = (t.policyRingPos + 1) % maxPolicyStartEntries
		}
	}
	t.policyStarts[id] = snap
}

// ExchangePolicyStart returns the request-start constraint policy provenance
// recorded for exchange id, or (zero, false) when none was captured or it was
// evicted. Callers must fail closed when ok is false and deny constraints exist.
func (t *Traffic) ExchangePolicyStart(id string) (db.ConstraintPolicySnapshot, bool) {
	if t == nil || strings.TrimSpace(id) == "" {
		return db.ConstraintPolicySnapshot{}, false
	}
	t.policyStartMu.Lock()
	defer t.policyStartMu.Unlock()
	snap, ok := t.policyStarts[strings.TrimSpace(id)]
	if !ok || !snap.Valid {
		return db.ConstraintPolicySnapshot{}, false
	}
	return snap, true
}

type flowAttribution struct {
	taskID        string
	bashCallToken string
	policyStart   db.ConstraintPolicySnapshot
	redaction     customToolRedaction
}

// rememberFlowTask captures the task and optional Bash call attribution of a
// connection while its route is still registered: a client can disconnect after
// the response is buffered and connClosed then deletes the route, before the
// exchange is recorded.
func (t *Traffic) rememberFlowTask(f *mproxy.Flow) {
	if f == nil || f.ConnContext == nil {
		return
	}
	if f.Request != nil && f.ConnContext.ClientConn != nil &&
		strings.EqualFold(f.Request.Header.Get("Connection"), "Upgrade") &&
		strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		t.wsUpgrades.Store(f.ConnContext.ClientConn.Id, struct{}{})
	}
	attr := t.attributionForConn(f.ConnContext.ClientConn)
	if attr.taskID != "" {
		attr.policyStart = t.CapturePolicyStart(attr.taskID)
	}
	if attr.taskID != "" || attr.bashCallToken != "" || attr.redaction.active() {
		t.flowTasks.Store(keyOf(f), attr)
	}
}

// rememberFingerprintFlow captures the route while the connection is live, so
// a later body error remains a fingerprint failure after ClientDisconnected.
func (t *Traffic) rememberFingerprintFlow(f *mproxy.Flow) {
	c := flowClientConn(f)
	if c == nil {
		return
	}
	if v, ok := t.routes.Load(c.Id); ok && v.(*upstreamRoute).bypassRewrites {
		t.fingerprintFlows.Store(keyOf(f), v)
		t.fpMu.Lock()
		t.originClosed.Delete(c.Id)
		if f.Request != nil && f.Request.Raw() != nil {
			t.fingerprintReqs.Store(c.Id, f.Request.Raw().Context())
		}
		t.fpMu.Unlock()
	}
}

// upstreamClosed notes that the upstream connection of a fingerprint client
// connection closed while its request was still live. go-mitmproxy then
// half-closes a plain-HTTP client connection, which cancels that request, so
// the request fails as canceled although the origin ended it.
func (t *Traffic) upstreamClosed(c *mproxy.ConnContext) {
	if c == nil || c.ClientConn == nil {
		return
	}
	t.fpMu.Lock()
	defer t.fpMu.Unlock()
	v, ok := t.fingerprintReqs.Load(c.ClientConn.Id)
	if ok && v.(context.Context).Err() == nil {
		t.originClosed.Store(c.ClientConn.Id, struct{}{})
	}
}

// rememberFlowStart starts the clock of a flow. It is called once the request
// is about to leave for the target, after the pacing wait: time the request
// spent queued by ARTEX itself must not read as a slow target.
func (t *Traffic) rememberFlowStart(f *mproxy.Flow) {
	if f != nil {
		t.flowStarts.Store(keyOf(f), time.Now())
	}
}

// forgetFlowStart drops the clock of a flow that is not timed, a stream.
func (t *Traffic) forgetFlowStart(f *mproxy.Flow) {
	if f != nil {
		t.flowStarts.Delete(keyOf(f))
	}
}

// takeFlowDurationMs returns the milliseconds since rememberFlowStart and
// removes the start timestamp. Returns 0 when unknown.
func (t *Traffic) takeFlowDurationMs(f *mproxy.Flow) int64 {
	if f == nil {
		return 0
	}
	v, ok := t.flowStarts.LoadAndDelete(keyOf(f))
	if !ok {
		return 0
	}
	start, ok := v.(time.Time)
	if !ok {
		return 0
	}
	ms := time.Since(start).Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

// takeFlowAttribution returns and forgets the task and optional Bash call
// attribution captured at request time, falling back to the live route when it
// was not captured.
func (t *Traffic) takeFlowAttribution(f *mproxy.Flow) flowAttribution {
	if f != nil {
		t.fingerprintFlows.Delete(keyOf(f))
		if v, ok := t.flowTasks.LoadAndDelete(keyOf(f)); ok {
			return v.(flowAttribution)
		}
	}
	return t.attributionForConn(flowClientConn(f))
}

// takeFlowTaskID returns and forgets the task id captured at request time,
// falling back to the live route when it was not captured.
func (t *Traffic) takeFlowTaskID(f *mproxy.Flow) string {
	return t.takeFlowAttribution(f).taskID
}

// peekFlowTaskID returns the task id captured for a flow without consuming it,
// so a transport-error hook can attribute the failure before forgetFlowTask.
func (t *Traffic) peekFlowTaskID(f *mproxy.Flow) string {
	if f != nil {
		if v, ok := t.flowTasks.Load(keyOf(f)); ok {
			return v.(flowAttribution).taskID
		}
	}
	return t.taskIDForConn(flowClientConn(f))
}

// forgetFlowTask drops any task id captured for a flow that ends without being
// recorded (transport error, streamed large response, incomplete flow).
func (t *Traffic) forgetFlowTask(f *mproxy.Flow) {
	if f != nil {
		t.loginAnswered(f, 0)
		t.flowTasks.Delete(keyOf(f))
		t.flowStarts.Delete(keyOf(f))
		t.fingerprintFlows.Delete(keyOf(f))
	}
}

func (t *Traffic) attributionForConn(c *mproxy.ClientConn) flowAttribution {
	if c == nil {
		return flowAttribution{}
	}
	r, ok := t.routes.Load(c.Id)
	if !ok {
		return flowAttribution{}
	}
	route := r.(*upstreamRoute)
	return flowAttribution{
		taskID:        route.taskID,
		bashCallToken: route.bashCallToken,
		redaction:     route.redaction,
	}
}

// taskIDForConn returns the task a chained connection records for, or "" for
// panel traffic and unknown connections.
func (t *Traffic) taskIDForConn(c *mproxy.ClientConn) string {
	return t.attributionForConn(c).taskID
}

// bypassRewritesForFlow reports a flow on a pinned fingerprint connection.
// The recorder still stores the exchange, but must not turn a read-only probe
// into another method or change the evidence returned to the caller.
func (t *Traffic) bypassRewritesForFlow(f *mproxy.Flow) bool {
	if f != nil {
		if _, ok := t.fingerprintFlows.Load(keyOf(f)); ok {
			return true
		}
	}
	c := flowClientConn(f)
	if c == nil {
		return false
	}
	r, ok := t.routes.Load(c.Id)
	return ok && r.(*upstreamRoute).bypassRewrites
}

// takeTunnel counts a client connection that asks for a CONNECT tunnel, once
// however many it asks for, until connClosed.
func (t *Traffic) takeTunnel(id any) bool {
	if _, held := t.tunnelConns.Load(id); held {
		return true
	}
	release, ok := t.tunnels.Acquire(maxClientTunnels)
	if ok {
		t.tunnelConns.Store(id, release)
	}
	return ok
}

// connOpened and connClosed keep the live client connections by address.
func (t *Traffic) connOpened(c *mproxy.ClientConn) {
	if c != nil && c.Conn != nil {
		t.conns.Store(connKey(c.Conn.RemoteAddr().String()), c.Id)
	}
}

func (t *Traffic) connClosed(c *mproxy.ClientConn) {
	if c == nil {
		return
	}
	t.routes.Delete(c.Id)
	t.wsUpgrades.Delete(c.Id)
	if release, ok := t.tunnelConns.LoadAndDelete(c.Id); ok {
		release.(func())()
	}
	t.fpMu.Lock()
	t.fingerprintReqs.Delete(c.Id)
	t.originClosed.Delete(c.Id)
	t.fpMu.Unlock()
	if c.Conn != nil {
		// Only this connection's entry: the address may already belong to a
		// newer one.
		t.conns.CompareAndDelete(connKey(c.Conn.RemoteAddr().String()), c.Id)
	}
}

// PinUpstream makes dial open every upstream connection of one client
// connection: the one the caller has just opened to the recording proxy from
// local (the connection's LocalAddr) and has not written to yet. The
// recording proxy then dials no target for that connection itself; it sends
// each upstream connection through a loopback leg of this process that calls
// dial with the target's host:port. When taskID is a valid non-zero task
// identifier, every exchange recorded on the pinned connection is attributed
// to that task_id. A caller whose dial checks and pins the target (the
// sandbox dialer of a panel tool) thereby keeps the name resolution and the
// check in one place, whatever the proxy would resolve.
// release ends the pin and closes the tunnels it still has on the leg; the
// caller runs it before it closes the connection.
func (t *Traffic) PinUpstream(ctx context.Context, local net.Addr, taskID string, dial PinDial) (release func(), err error) {
	if local == nil || dial == nil {
		return nil, errors.New("pin upstream: no connection or no dialer")
	}
	legAddr, err := t.pinLeg()
	if err != nil {
		return nil, err
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "0" || !validCaptureTaskID(taskID) {
		taskID = ""
	}
	ticket := rand.Text()
	fingerprint, isFingerprint := ctx.Value(fingerprintPinKey{}).(fingerprintPin)
	guard, _ := ctx.Value(guardPinKey{}).(guardPin)
	redaction, _ := ctx.Value(customToolRedactionKey{}).(customToolRedaction)
	route := &upstreamRoute{
		leg:                 &url.URL{Scheme: "http", User: url.UserPassword(pinLegUser, ticket), Host: legAddr},
		taskID:              taskID,
		redaction:           redaction,
		bypassRewrites:      isFingerprint,
		verifyTargetTLS:     isFingerprint,
		reportTLSFailure:    fingerprint.reportTLSFailure,
		reportOriginFailure: fingerprint.reportOriginFailure,
		bashCallToken:       guard.bashCall,
		admit:               guard.admit,
		part:                guard.part,
	}
	key := connKey(local.String())
	pinCtx, cancel := context.WithCancel(context.Background())
	t.pinTickets.Store(ticket, &upstreamPin{dial: dial, ctx: pinCtx})
	t.pinned.Store(key, route)
	release = func() {
		t.pinned.CompareAndDelete(key, route)
		t.pinTickets.Delete(ticket)
		cancel()
	}
	// The proxy must know the connection under the same address, or its first
	// request would not find the pin and would be served unpinned.
	deadline := time.Now().Add(pinAcceptWait)
	for {
		if _, ok := t.conns.Load(key); ok {
			return release, nil
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			release()
			return nil, errors.New("pin upstream: the recording proxy did not accept the connection from " + key)
		}
		time.Sleep(time.Millisecond)
	}
}

// pinLeg starts the loopback leg of PinUpstream once and returns its address.
func (t *Traffic) pinLeg() (string, error) {
	t.pinLegOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.pinLegErr = err
			return
		}
		t.pinLegAddr = ln.Addr().String()
		srv := &http.Server{Handler: http.HandlerFunc(t.servePinLeg), ReadHeaderTimeout: 15 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		if t.closed != nil {
			go func() {
				<-t.closed
				_ = srv.Close()
			}()
		}
	})
	return t.pinLegAddr, t.pinLegErr
}

// servePinLeg is the pinned leg: a proxy only the recording proxy uses, with
// the ticket of a pinned connection. It opens the target with that pin's dial
// and nothing else: a CONNECT becomes a tunnel, a plain-HTTP request (the
// recording proxy's separate client) is forwarded.
func (t *Traffic) servePinLeg(w http.ResponseWriter, r *http.Request) {
	var pin *upstreamPin
	if user, ticket, ok := basicCredentials(r.Header.Get("Proxy-Authorization")); ok && user == pinLegUser {
		if v, found := t.pinTickets.Load(ticket); found {
			pin = v.(*upstreamPin)
		}
	}
	if pin == nil {
		http.Error(w, "unknown upstream pin", http.StatusProxyAuthRequired)
		return
	}
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		pinCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(pin.ctx, cancel)
		defer stop()
		return pin.dial(pinCtx, network, target, t.openUpstream)
	}
	if r.Method != http.MethodConnect {
		pinForward(w, r, dial)
		return
	}
	if strings.TrimSpace(r.Host) == "" {
		http.Error(w, "upstream leg: missing CONNECT host", http.StatusBadRequest)
		return
	}
	releaseSlot, ok := t.pinTunnels.Acquire(maxClientTunnels)
	if !ok {
		http.Error(w, "pinned leg busy: too many open tunnels", http.StatusServiceUnavailable)
		return
	}
	defer releaseSlot()
	up, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	idle := proxyguard.WatchIdle(pinTunnelIdle, func() {
		_ = client.Close()
		_ = up.Close()
	})
	defer idle.Stop()
	// A tunnel does not outlive its pin: the recording proxy's separate
	// client would otherwise keep it in a pool no later pin can reuse.
	defer context.AfterFunc(pin.ctx, func() {
		_ = client.Close()
		_ = up.Close()
	})()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, idle.Reader(buf))
		if hc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, idle.Reader(up))
	_ = client.Close()
	_ = up.Close()
	wg.Wait()
}

// pinForward sends one plain-HTTP request to its target over dial.
func pinForward(w http.ResponseWriter, r *http.Request, dial DialFunc) {
	if !r.URL.IsAbs() || !strings.EqualFold(r.URL.Scheme, "http") {
		http.Error(w, "pinned leg: CONNECT or an absolute http URL only", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	proxyguard.DropHeaders(out.Header, "proxy-authorization", "proxy-connection")
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	// One request per leg connection: the ticket in the leg's address makes
	// an idle one useless to every other pin.
	w.Header().Set("Connection", "close")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// upstreamLeg starts the loopback relay used by the ordinary recorder path
// when the global egress proxy uses https://. Routing through this relay
// decouples HTTPS upstream proxy certificate verification from go-mitmproxy's
// target-side SslInsecure: true setting.
func (t *Traffic) upstreamLeg() (*url.URL, error) {
	if t.stopping() {
		return nil, errors.New("recording proxy is closed")
	}
	t.upstreamLegOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.upstreamLegErr = err
			return
		}
		t.upstreamLegAddr = ln.Addr().String()
		t.upstreamLegTicket = rand.Text()
		srv := &http.Server{Handler: http.HandlerFunc(t.serveUpstreamLeg), ReadHeaderTimeout: 15 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		if t.closed != nil {
			go func() {
				<-t.closed
				_ = srv.Close()
			}()
		}
	})
	if t.upstreamLegErr != nil {
		return nil, t.upstreamLegErr
	}
	u := &url.URL{
		Scheme: "http",
		User:   url.UserPassword(upstreamLegUser, t.upstreamLegTicket),
		Host:   t.upstreamLegAddr,
	}
	return u, nil
}

// serveUpstreamLeg relays CONNECT and plain-HTTP requests from go-mitmproxy
// through openUpstreamTLS so HTTPS global egress proxies undergo standard TLS
// certificate verification before Basic proxy credentials are sent.
func (t *Traffic) serveUpstreamLeg(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackPeer(r.RemoteAddr) {
		http.Error(w, "upstream leg loopback only", http.StatusProxyAuthRequired)
		return
	}
	user, ticket, ok := basicCredentials(r.Header.Get("Proxy-Authorization"))
	if !ok || user != upstreamLegUser || t.upstreamLegTicket == "" ||
		subtle.ConstantTimeCompare([]byte(ticket), []byte(t.upstreamLegTicket)) != 1 {
		http.Error(w, "upstream leg authentication required", http.StatusProxyAuthRequired)
		return
	}
	dial := func(ctx context.Context, network, target string) (net.Conn, error) {
		return t.openUpstreamTLS(ctx, network, target)
	}
	if r.Method != http.MethodConnect {
		pinForward(w, r, dial)
		return
	}
	if strings.TrimSpace(r.Host) == "" {
		http.Error(w, "upstream leg: missing CONNECT host", http.StatusBadRequest)
		return
	}
	releaseSlot, ok := t.upstreamTunnels.Acquire(maxClientTunnels)
	if !ok {
		http.Error(w, "upstream leg busy: too many open tunnels", http.StatusServiceUnavailable)
		return
	}
	defer releaseSlot()
	up, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	idle := proxyguard.WatchIdle(pinTunnelIdle, func() {
		_ = client.Close()
		_ = up.Close()
	})
	defer idle.Stop()
	if t.closed != nil {
		stopClose := make(chan struct{})
		defer close(stopClose)
		go func() {
			select {
			case <-t.closed:
				_ = client.Close()
				_ = up.Close()
			case <-stopClose:
			}
		}()
	}
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, idle.Reader(buf))
		if hc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		}
	}()
	_, _ = io.Copy(client, idle.Reader(up))
	_ = client.Close()
	_ = up.Close()
	wg.Wait()
}

// openUpstream opens addr the way the recording proxy leaves this host:
// through the global egress proxy when one is set (SetUpstreamProxy),
// directly otherwise. A pinned connection's dial uses it for the address it
// approved, so the pin changes who resolves and checks the target, not the
// address the target sees.
func (t *Traffic) openUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.openUpstreamTLS(ctx, network, addr)
}

func (t *Traffic) openUpstreamTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	u := t.upstream.Load()
	if u == nil {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	return dialUpstreamProxyWithTLS(ctx, u, network, addr, t.upstreamTLSConfig.Load())
}

// ProxyDialer returns a dialer that opens only the address it receives through
// raw. Callers resolve and approve the target first, then pass the resulting IP
// address here; HTTP proxies therefore receive CONNECT for that pinned address
// instead of resolving the target name themselves.
func ProxyDialer(raw string) (DialFunc, error) {
	u, err := ValidateProxyURL(raw)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialUpstreamProxy(ctx, u, network, addr)
	}, nil
}

func dialUpstreamProxy(ctx context.Context, u *url.URL, network, addr string) (net.Conn, error) {
	return dialUpstreamProxyWithTLS(ctx, u, network, addr, nil)
}

func dialUpstreamProxyWithTLS(ctx context.Context, u *url.URL, network, addr string, tlsConfig *tls.Config) (net.Conn, error) {
	// A proxy that accepts the connection and then says nothing would hold the
	// caller for as long as its own context lasts.
	ctx, cancel := context.WithTimeout(ctx, upstreamHandshakeTimeout)
	defer cancel()
	if u.Scheme == "socks5" {
		var auth *xproxy.Auth
		if u.User != nil {
			pass, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pass}
		}
		d, err := xproxy.SOCKS5("tcp", u.Host, auth, xproxy.Direct)
		if err != nil {
			return nil, errors.New("global egress proxy: " + err.Error())
		}
		return d.(xproxy.ContextDialer).DialContext(ctx, network, addr)
	}
	var d net.Dialer
	return dialHTTPUpstreamProxyWithTLS(ctx, u, addr, d.DialContext, tlsConfig)
}

// dialHTTPUpstreamProxy dials addr through an HTTP or HTTPS proxy, verifying
// the proxy certificate with the system trust pool by default.
func dialHTTPUpstreamProxy(ctx context.Context, u *url.URL, addr string, connect DialFunc) (net.Conn, error) {
	return dialHTTPUpstreamProxyWithTLS(ctx, u, addr, connect, nil)
}

// dialHTTPUpstreamProxyWithTLS is dialHTTPUpstreamProxy with an explicit TLS
// configuration for an HTTPS proxy. A nil tlsConfig uses the production
// default: verify with the system roots, or skip verification only when
// ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS is explicitly "1".
func dialHTTPUpstreamProxyWithTLS(ctx context.Context, u *url.URL, addr string, connect DialFunc, tlsConfig *tls.Config) (net.Conn, error) {
	conn, err := connect(ctx, "tcp", u.Host)
	if err != nil {
		return nil, errors.New("global egress proxy: cannot connect")
	}
	rawConn := conn
	defer context.AfterFunc(ctx, func() { _ = rawConn.Close() })()
	if u.Scheme == "https" {
		tcCfg := tlsConfig
		if tcCfg == nil {
			// Verify the proxy certificate by default (system trust pool + SNI).
			// Opt out only for a private/self-signed proxy certificate via explicit env.
			tcCfg = &tls.Config{ServerName: u.Hostname()}
			if os.Getenv("ARTEX_GLOBAL_EGRESS_PROXY_INSECURE_TLS") == "1" {
				tcCfg.InsecureSkipVerify = true // explicit opt-in only
			}
		}
		tc := tls.Client(conn, tcCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, errors.New("global egress proxy: TLS handshake failed")
		}
		conn = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: http.Header{}}
	if u.User != nil {
		pass, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pass)))
	}
	if err := req.Write(conn); err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	// Byte by byte up to the end of the header: nothing of the tunnel is read
	// ahead, so the connection can be handed over as it is.
	br := bufio.NewReaderSize(oneByteReader{conn}, 1)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT failed")
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, errors.New("global egress proxy: CONNECT refused with status " + strconv.Itoa(resp.StatusCode))
	}
	return conn, nil
}

// oneByteReader hands out one byte per Read, so a bufio.Reader on top of it
// never holds bytes past the ones it has returned.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}
