package sandbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Panel-dial client errors.
var (
	// ErrPanelDialAuth reports that the task egress proxy rejected the panel's
	// Proxy-Authorization credentials (missing token -> 407, wrong token -> 403
	// with PanelDialAuthErrHeader). Callers may refresh the task's token once
	// via EnsureEgressDial and retry.
	ErrPanelDialAuth = errors.New("panel egress dial authentication failed")

	// ErrPanelDialUnavailable reports that the panel could not reach or complete
	// a handshake with the per-task egress proxy itself (distinct from target
	// policy denials or target upstream failures).
	ErrPanelDialUnavailable = errors.New("panel egress proxy unavailable")
)

// IsValidPanelDialToken reports whether token is a valid per-task panel-dial
// secret: 32 to 128 lowercase hexadecimal characters.
func IsValidPanelDialToken(token string) bool {
	if len(token) < MinPanelDialTokenLen || len(token) > MaxPanelDialTokenLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func newPanelDialToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate panel dial token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// SanitizePanelDialTool validates an X-Artex-Tool header value against the
// strict lowercase pattern [a-z0-9_-]{1,32}. Invalid or empty values fall back
// to "panel" so untrusted input can never pollute the audit log.
func SanitizePanelDialTool(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) == 0 || len(s) > 32 {
		return PanelDialUser
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return PanelDialUser
		}
	}
	return s
}

// PanelDialProtocol converts a raw tool tag into the egress.jsonl protocol
// string ("panel-<tool>", or "panel" when the sanitized tool is "panel").
func PanelDialProtocol(raw string) string {
	tool := SanitizePanelDialTool(raw)
	if tool == PanelDialUser {
		return PanelDialUser
	}
	return PanelDialUser + "-" + tool
}

// NewPanelDialProxy builds an authenticated raw-TCP CONNECT listener backed by
// policy for panel-executed target dialers. Plain HTTP requests are refused
// with 405, CaptureChain is never used, and every CONNECT tunnel requires
// Proxy-Authorization: Basic base64("panel:<token>").
func NewPanelDialProxy(policy *EgressPolicy, token string) (*EgressProxy, error) {
	if policy == nil {
		return nil, errors.New("panel dial proxy requires a non-nil egress policy")
	}
	token = strings.TrimSpace(token)
	if !IsValidPanelDialToken(token) {
		return nil, fmt.Errorf("invalid panel dial token: want %d..%d lowercase hex characters", MinPanelDialTokenLen, MaxPanelDialTokenLen)
	}
	ep := NewEgressProxy(policy)
	ep.panelDialMode = true
	ep.panelDialToken = token
	return ep, nil
}

func verifyPanelDialAuth(header, wantToken string) bool {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok {
		return false
	}
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(PanelDialUser)) == 1
	tokenOK := subtle.ConstantTimeCompare([]byte(pass), []byte(wantToken)) == 1
	return userOK && tokenOK
}

func (p *EgressProxy) handlePanelDial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		w.Header().Set("Allow", http.MethodConnect)
		http.Error(w, "panel dial listener accepts CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	if !IsValidPanelDialToken(p.panelDialToken) {
		w.Header().Set(PanelDialAuthErrHeader, "1")
		http.Error(w, "panel dial listener is not configured", http.StatusForbidden)
		return
	}
	authHdr := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if authHdr == "" {
		w.Header().Set("Proxy-Authenticate", `Basic realm="artex-panel-dial"`)
		w.Header().Set(PanelDialAuthErrHeader, "1")
		http.Error(w, "panel dial authentication required", http.StatusProxyAuthRequired)
		return
	}
	if !verifyPanelDialAuth(authHdr, p.panelDialToken) {
		w.Header().Set(PanelDialAuthErrHeader, "1")
		http.Error(w, "panel dial authentication failed", http.StatusForbidden)
		return
	}

	proto := PanelDialProtocol(r.Header.Get(PanelDialToolHeader))
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(r.Host))
	if err != nil || strings.TrimSpace(host) == "" {
		http.Error(w, "bad CONNECT host:port", http.StatusBadRequest)
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "bad CONNECT port", http.StatusBadRequest)
		return
	}

	var pinnedAddr netip.Addr
	if pinnedVals := r.Header.Values(PanelDialPinnedIPHeader); len(pinnedVals) > 0 {
		if len(pinnedVals) > 1 {
			http.Error(w, "duplicate "+PanelDialPinnedIPHeader+" header", http.StatusBadRequest)
			return
		}
		rawPinned := strings.TrimSpace(pinnedVals[0])
		if rawPinned != "" {
			parsed, perr := netip.ParseAddr(rawPinned)
			if perr != nil || parsed.Zone() != "" {
				http.Error(w, "bad "+PanelDialPinnedIPHeader+" header", http.StatusBadRequest)
				return
			}
			pinnedAddr = parsed.Unmap()
		}
	}

	pol, err := p.Policy.current(r.Context())
	if err != nil {
		p.Policy.logDecision(host, port, "", proto, EgressDecisionError, 0)
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	var addr netip.Addr
	if pinnedAddr.IsValid() {
		addr, err = pol.CheckPinned(r.Context(), host, port, pinnedAddr, proto)
	} else {
		addr, err = pol.Check(r.Context(), host, port, proto)
	}
	if err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	if pol.IsADBEndpoint(addr, port) {
		pol.logDecision(host, port, addr.String(), proto, "deny_adb", 0)
		http.Error(w, "egress denied: ADB endpoints are only reachable over filtered SOCKS5", http.StatusForbidden)
		return
	}
	release, ok := p.tunnels.Acquire(p.maxTunnels)
	if !ok {
		pol.logDecision(host, port, addr.String(), proto, EgressDecisionBusy, 0)
		w.Header().Set("Retry-After", "5")
		http.Error(w, errTooManyTunnels.Error(), http.StatusServiceUnavailable)
		return
	}
	defer release()

	// Panel-dial tunnels NEVER chain through CaptureChain: wire tools record
	// their own exchanges and raw/malformed HTTP wire cannot traverse an HTTP
	// MITM recorder. Dial directly through pol.dialPinnedAddr (which enforces
	// DNS pinning and ARTEX_EGRESS_UPSTREAM_PROXY if configured).
	up, err := pol.dialPinnedAddr(r.Context(), host, port, addr, proto)
	if err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	if wc, ok := clientConn.(*wireConn); ok {
		wc.stop()
		clientConn = wc.Conn
	}

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	n := p.relay(clientConn, buf, up)
	pol.logDecision(host, port, addr.String(), proto, "allow", n)
}

// DialPanelProxy opens an authenticated raw-TCP CONNECT tunnel to targetAddr
// ("host:port") through a task's egress proxy panel-dial listener at proxyAddr.
// tool is sent in X-Artex-Tool after strict sanitization. Token values are
// never included in returned errors.
func DialPanelProxy(ctx context.Context, proxyAddr, token, tool, targetAddr string) (net.Conn, error) {
	return DialPanelProxyPinned(ctx, proxyAddr, token, tool, targetAddr, "")
}

// DialPanelProxyPinned is DialPanelProxy with an optional panel-checked pinned
// IP (sent in X-Artex-Pinned-IP). When non-empty, artex-egress-<id> verifies
// the pinned IP against its own policy and DNS resolution for targetAddr and
// dials that exact IP (refusing with 403 if DNS drifted or the IP is not
// approved).
func DialPanelProxyPinned(ctx context.Context, proxyAddr, token, tool, targetAddr, pinnedIP string) (net.Conn, error) {
	proxyAddr = strings.TrimSpace(proxyAddr)
	token = strings.TrimSpace(token)
	targetAddr = strings.TrimSpace(targetAddr)
	pinnedIP = strings.TrimSpace(pinnedIP)
	if proxyAddr == "" {
		return nil, fmt.Errorf("%w: empty panel dial proxy address", ErrPanelDialUnavailable)
	}
	if !IsValidPanelDialToken(token) {
		return nil, fmt.Errorf("%w: invalid panel dial token", ErrPanelDialAuth)
	}
	if targetAddr == "" || strings.ContainsAny(targetAddr, "\r\n \t") {
		return nil, deniedf("invalid CONNECT target %q", targetAddr)
	}
	if _, portStr, err := net.SplitHostPort(targetAddr); err != nil {
		return nil, deniedf("invalid CONNECT target %q: %v", targetAddr, err)
	} else if port, perr := strconv.Atoi(portStr); perr != nil || port < 1 || port > 65535 {
		return nil, deniedf("invalid CONNECT port %q", portStr)
	}
	if pinnedIP != "" {
		parsed, err := netip.ParseAddr(pinnedIP)
		if err != nil || parsed.Zone() != "" {
			return nil, deniedf("invalid pinned IP %q", pinnedIP)
		}
		pinnedIP = parsed.Unmap().String()
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: dial %s: %w", ErrPanelDialUnavailable, proxyAddr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// Bound the CONNECT handshake by 15s and ctx cancellation.
	deadline := time.Now().Add(15 * time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })

	auth := base64.StdEncoding.EncodeToString([]byte(PanelDialUser + ":" + token))
	sanitizedTool := SanitizePanelDialTool(tool)
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n%s: %s\r\n",
		targetAddr, targetAddr, auth, PanelDialToolHeader, sanitizedTool)
	if pinnedIP != "" {
		fmt.Fprintf(&reqBuf, "%s: %s\r\n", PanelDialPinnedIPHeader, pinnedIP)
	}
	reqBuf.WriteString("\r\n")
	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		stopWatch()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: send CONNECT to %s: %w", ErrPanelDialUnavailable, proxyAddr, err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		stopWatch()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: read CONNECT response from %s: %w", ErrPanelDialUnavailable, proxyAddr, err)
	}
	if resp.StatusCode != http.StatusOK {
		bodyRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		stopWatch()
		_ = conn.Close()
		msg := strings.TrimSpace(string(bodyRaw))
		if msg == "" {
			msg = resp.Status
		}
		switch resp.StatusCode {
		case http.StatusProxyAuthRequired:
			return nil, fmt.Errorf("%w: %s", ErrPanelDialAuth, resp.Status)
		case http.StatusForbidden:
			if resp.Header.Get(PanelDialAuthErrHeader) == "1" {
				return nil, fmt.Errorf("%w: %s", ErrPanelDialAuth, resp.Status)
			}
			return nil, &egressDeniedError{msg: msg}
		case http.StatusBadGateway:
			if strings.Contains(msg, "TARGET_RESOLVE_FAILED") || strings.Contains(msg, ErrEgressDNS.Error()) {
				return nil, fmt.Errorf("%w: %s", ErrEgressDNS, msg)
			}
			return nil, fmt.Errorf("%w: %s", ErrEgressUpstream, msg)
		case http.StatusBadRequest:
			return nil, deniedf("CONNECT %s: %s", resp.Status, msg)
		case http.StatusServiceUnavailable:
			return nil, fmt.Errorf("%w: %s", ErrEgressUpstream, msg)
		default:
			return nil, fmt.Errorf("%w: CONNECT %s: %s", ErrPanelDialUnavailable, resp.Status, msg)
		}
	}

	if !stopWatch() {
		// Context was cancelled concurrently right as the 200 arrived.
		_ = conn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() == 0 {
		return conn, nil
	}
	return &bufferedConn{Conn: conn, r: br}, nil
}
