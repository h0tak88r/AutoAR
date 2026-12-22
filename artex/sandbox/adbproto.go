package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ADB protocol framing. An ADB client-to-server request is a 4-hex-digit
// payload length followed by the payload; host replies are OKAY or FAIL,
// followed by another length-prefixed payload when the service returns data.
const (
	adbMaxPayload = 0xffff
)

// adbClientEnv returns the task-scoped ADB environment for a worker or MCP
// container: the exact endpoint, the SOCKS5 proxy URL that reaches it, and the
// pinned device serial.
func adbClientEnv(endpoint netip.AddrPort, socksURL, serial string) []string {
	if !endpoint.IsValid() {
		return nil
	}
	env := []string{
		EnvADBEndpoint + "=" + endpoint.String(),
		EnvADBProxy + "=" + socksURL,
	}
	if serial != "" {
		env = append(env, EnvADBSerial+"="+serial)
	}
	return env
}

// ParseADBEndpoint parses one exact ip:port ADB server endpoint (an IP
// literal, never a hostname or CIDR).
func ParseADBEndpoint(raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, errors.New("no ADB endpoint configured")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q is not ip:port", s)
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q must be an IP literal", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q has an invalid port", s)
	}
	return netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(port)), nil
}

// ValidADBSerial reports whether serial is a safe, non-empty ADB device serial.
// ADB serials are printable tokens (emulator-5554, a TCP serial like
// 192.168.1.50:5555 or a USB serial); whitespace and control characters are
// rejected because the broker and the egress filter compare the exact value.
func ValidADBSerial(serial string) bool {
	if serial == "" || len(serial) > 128 {
		return false
	}
	for i := 0; i < len(serial); i++ {
		c := serial[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '.', '_', '-', ':':
			continue
		default:
			return false
		}
	}
	return true
}

// EnvADBProxy is the SOCKS5 URL a task uses to reach its configured ADB
// endpoint. It is separate from ALL_PROXY because MCP containers intentionally
// do not export ALL_PROXY (Chromium reads it for every scheme).
const EnvADBProxy = "ARTEX_ADB_PROXY"

// EnvADBSerial pins the single ADB device serial exposed to a task. When ADB
// endpoints are configured this value is required and is enforced by both the
// egress proxy's ADB protocol filter and the in-container broker.
const EnvADBSerial = "ARTEX_ADB_SERIAL"

// EnvADBEndpoint is the first configured ADB endpoint (ip:port) exported to
// the worker and REA MCP containers for the task-scoped ADB broker.
const EnvADBEndpoint = "ARTEX_ADB_ENDPOINT"

// ADBSOCKS5ProxyAddr parses a socks5:// or socks5h:// proxy URL into host:port
// suitable for dialing. Only SOCKS5 proxies are accepted.
func ADBSOCKS5ProxyAddr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("no SOCKS5 proxy configured")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("proxy %q is not a socks5h://host:port address", raw)
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("proxy scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// ADBDialSOCKS5 opens one SOCKS5 CONNECT (RFC 1928, no authentication) to the
// exact endpoint through proxyAddr. The egress proxy decides whether the
// destination is allowed; a refusal closes the connection.
func ADBDialSOCKS5(proxyAddr string, endpoint netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	_ = c.SetDeadline(deadline)
	fail := func(err error) (net.Conn, error) {
		_ = c.Close()
		return nil, err
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return fail(errors.New("proxy refused SOCKS5 no-auth method"))
	}
	addr := endpoint.Addr().Unmap()
	req := []byte{0x05, 0x01, 0x00}
	if addr.Is4() {
		b := addr.As4()
		req = append(req, 0x01)
		req = append(req, b[:]...)
	} else {
		b := addr.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, endpoint.Port())
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return fail(errors.New("invalid SOCKS5 reply"))
	}
	if buf[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT refused (reply %d)", buf[1]))
	}
	var addrLen int
	switch buf[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l, err := adbReadByte(c)
		if err != nil {
			return fail(err)
		}
		addrLen = int(l)
	default:
		return fail(errors.New("invalid SOCKS5 reply address type"))
	}
	if _, err := io.ReadFull(c, make([]byte, addrLen+2)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func adbReadByte(r io.Reader) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// ADBReadRequest reads one 4-hex-length-prefixed ADB request payload.
func ADBReadRequest(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid ADB request length %q", hdr[:])
	}
	if n > adbMaxPayload {
		return nil, errors.New("ADB request payload too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// ADBWriteRequest writes one 4-hex-length-prefixed ADB request payload.
func ADBWriteRequest(w io.Writer, payload []byte) error {
	if len(payload) > adbMaxPayload {
		return errors.New("ADB request payload too large")
	}
	if _, err := fmt.Fprintf(w, "%04x", len(payload)); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ADBReadLengthPayload reads a 4-hex length followed by that many bytes.
func ADBReadLengthPayload(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid ADB reply length %q", hdr[:])
	}
	if n > adbMaxPayload {
		return nil, errors.New("ADB reply payload too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// ADBReadSmartStatusPayload reads an OKAY/FAIL status and its length-prefixed
// payload, as returned by host services such as host:version or
// host:devices-l.
func ADBReadSmartStatusPayload(r io.Reader) (string, []byte, error) {
	var st [4]byte
	if _, err := io.ReadFull(r, st[:]); err != nil {
		return "", nil, err
	}
	status := string(st[:])
	if status != "OKAY" && status != "FAIL" {
		return "", nil, fmt.Errorf("unexpected ADB status %q", status)
	}
	payload, err := ADBReadLengthPayload(r)
	if err != nil {
		return "", nil, err
	}
	return status, payload, nil
}

// ADBWriteOK writes OKAY followed by a length-prefixed payload.
func ADBWriteOK(w io.Writer, payload []byte) error {
	if len(payload) > adbMaxPayload {
		return errors.New("ADB reply payload too large")
	}
	if _, err := fmt.Fprintf(w, "OKAY%04x", len(payload)); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ADBWriteFailPayload writes FAIL followed by a length-prefixed message.
func ADBWriteFailPayload(w io.Writer, payload []byte) error {
	if len(payload) > adbMaxPayload {
		payload = payload[:adbMaxPayload]
	}
	if _, err := io.WriteString(w, "FAIL"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "%04x", len(payload)); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// ADBWriteFail writes FAIL followed by a length-prefixed message.
func ADBWriteFail(w io.Writer, message string) error {
	return ADBWriteFailPayload(w, []byte(message))
}

// ADBTransportSerial recognizes the two ADB requests that select a device
// transport: host:tport:serial:<serial> (new client, returns an 8-byte
// transport id) and host:transport:<serial> (legacy, no id).
func ADBTransportSerial(req string) (serial string, tport bool, ok bool) {
	if s, found := strings.CutPrefix(req, "host:tport:serial:"); found {
		return s, true, true
	}
	if s, found := strings.CutPrefix(req, "host:transport:"); found {
		return s, false, true
	}
	return "", false, false
}

// ADBIsFeaturesRequest reports whether req is a safe per-transport host query
// for the pinned serial (the adb client uses it to negotiate shell_v2 and
// related features).
func ADBIsFeaturesRequest(req, serial string) bool {
	prefix := "host-serial:" + serial + ":"
	if !strings.HasPrefix(req, prefix) {
		return false
	}
	switch strings.TrimPrefix(req, prefix) {
	case "features", "get-state", "get-serialno", "get-devpath":
		return true
	}
	return false
}

func isADBWaitForSubcmd(sub string) bool {
	switch sub {
	case "wait-for-any-device", "wait-for-device", "wait-for-usb-device", "wait-for-local-device":
		return true
	default:
		return false
	}
}

// ADBIsWaitForDeviceRequest reports whether req is a serial-pinned
// wait-for-*-device host command matching the task's exact pinned serial.
// Wildcard host:wait-for-* requests and other serials are always rejected.
func ADBIsWaitForDeviceRequest(req, serial string) bool {
	if !ValidADBSerial(serial) {
		return false
	}
	rest, ok := strings.CutPrefix(req, "host-serial:"+serial+":")
	if !ok {
		return false
	}
	return isADBWaitForSubcmd(rest)
}

// ADBPinnedWaitForDeviceRequest accepts either a serial-pinned wait-for-*-device
// request for serial or an unpinned host:wait-for-*-device request and returns
// the canonical serial-pinned upstream request (host-serial:<serial>:wait-for-*).
// Requests naming a different serial or an unsupported wait target are rejected.
func ADBPinnedWaitForDeviceRequest(req, serial string) (string, bool) {
	if !ValidADBSerial(serial) {
		return "", false
	}
	if ADBIsWaitForDeviceRequest(req, serial) {
		return req, true
	}
	if rest, ok := strings.CutPrefix(req, "host:"); ok && isADBWaitForSubcmd(rest) {
		return "host-serial:" + serial + ":" + rest, true
	}
	return "", false
}

// ADBAllowedDeviceService reports whether a service request sent after a
// selected transport is allowed. It permits the device operations an Android
// assessment needs (shell, exec, sync, package install, root) and refuses
// device-wide or reconfiguration services (reboot, tcpip), host-dialing
// services (reverse), and anything unknown. tcp:<port> and
// localabstract:<name> are allowed as ADB forward targets so the broker can
// tunnel a local loopback listener to the device.
func ADBAllowedDeviceService(req string) bool {
	for _, denied := range []string{"reboot:", "tcpip:", "usb:", "reconnect:", "reverse:"} {
		if strings.HasPrefix(req, denied) {
			return false
		}
	}
	for _, allowed := range []string{
		"shell:", "shell,", "exec:", "sync:", "abb:", "abb_exec:",
		"root:", "unroot:", "remount:", "bugreport:",
	} {
		if strings.HasPrefix(req, allowed) {
			return true
		}
	}
	if pstr, ok := strings.CutPrefix(req, "tcp:"); ok {
		port, err := strconv.Atoi(pstr)
		return err == nil && port > 0 && port <= 65535 && strconv.Itoa(port) == pstr
	}
	if name, ok := strings.CutPrefix(req, "localabstract:"); ok {
		return validADBName(name)
	}
	return false
}

func validADBName(name string) bool {
	if name == "" || len(name) > 200 || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '.', '_', '-', '/', ':':
			continue
		default:
			return false
		}
	}
	return true
}

// ADBParseForwardSpec parses an ADB forward specification
// <local>;<remote>. The local side must be a loopback tcp:<port> listener
// (port 0 asks for an ephemeral port); the remote side must be tcp:<port> or
// localabstract:<name>.
func ADBParseForwardSpec(spec string) (localPort int, remote string, err error) {
	local, remote, ok := strings.Cut(spec, ";")
	if !ok {
		return 0, "", errors.New("invalid forward specification")
	}
	port, err := ADBParseForwardLocal(local)
	if err != nil {
		return 0, "", err
	}
	if !validADBRemoteSpec(remote) {
		return 0, "", errors.New("forward target is not allowed")
	}
	return port, remote, nil
}

// ADBParseForwardLocal parses one loopback tcp:<port> forward local
// specification (port 0 asks for an ephemeral listener).
func ADBParseForwardLocal(local string) (int, error) {
	portStr, ok := strings.CutPrefix(local, "tcp:")
	if !ok {
		return 0, errors.New("only tcp loopback forward listeners are allowed")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 || strconv.Itoa(port) != portStr {
		return 0, errors.New("invalid local tcp port")
	}
	return port, nil
}

func validADBRemoteSpec(remote string) bool {
	if pstr, ok := strings.CutPrefix(remote, "tcp:"); ok {
		port, err := strconv.Atoi(pstr)
		return err == nil && port > 0 && port <= 65535 && strconv.Itoa(port) == pstr
	}
	if name, ok := strings.CutPrefix(remote, "localabstract:"); ok {
		return validADBName(name)
	}
	return false
}

// ADBFilterDevicesPayload keeps only device lines belonging to serial in a
// host:devices or host:devices-l reply. Each line starts with the serial; the
// returned payload preserves the original lines and trailing newline.
func ADBFilterDevicesPayload(payload []byte, serial string) []byte {
	var kept []string
	for _, line := range strings.Split(string(payload), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == serial {
			kept = append(kept, line)
		}
	}
	if len(kept) == 0 {
		return nil
	}
	return []byte(strings.Join(kept, "\n") + "\n")
}
