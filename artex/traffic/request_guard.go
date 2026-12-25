package traffic

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/internal/proxyguard"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// requestGuard refuses requests the recording proxy does not forward, whether
// they reach it directly or inside an intercepted tunnel: TRACE and TRACK, and a
// request that names two hosts. RawHTTP opens its own connection and is not
// concerned.
type requestGuard struct {
	mproxy.BaseAddon
	t *Traffic
}

func (g *requestGuard) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil || f.Request.Method == http.MethodConnect {
		return
	}
	switch {
	case proxyguard.EchoMethod(f.Request.Method):
		f.Response = refusal(http.StatusMethodNotAllowed, "the recording proxy does not forward "+f.Request.Method+"; send it with RawHTTP")
	case ambiguousHost(f.Request):
		f.Response = refusal(http.StatusMisdirectedRequest, "the request names two different hosts; send it with RawHTTP if that is the test")
	default:
		// The sink removed Proxy-Authorization itself, after it read it.
		proxyguard.DropHeaders(f.Request.Header, "proxy-authorization", "proxy-connection")
		return
	}
	g.t.forgetFlowTask(f)
}

func refusal(status int, why string) *mproxy.Response {
	body := "[ARTEX-PROXY: " + why + "]"
	return &mproxy.Response{
		StatusCode: status,
		Header: http.Header{
			"Content-Type":   []string{"text/plain; charset=utf-8"},
			"Content-Length": []string{strconv.Itoa(len(body))},
		},
		Body: []byte(body),
	}
}

// ambiguousHost reports a Host field that disagrees with the authority of the
// request. net/http moves the only Host line of an HTTP/1 request out of the
// header and answers 400 to a second one; over HTTP/2 the field stays there
// beside :authority, and would be dropped without a word on the way out.
func ambiguousHost(r *mproxy.Request) bool {
	for name, values := range r.Header {
		if !strings.EqualFold(name, "Host") {
			continue
		}
		for _, v := range values {
			if r.URL == nil || !sameHost(hostOnly(v), r.URL.Hostname()) {
				return true
			}
			if urlPort, hdrPort := r.URL.Port(), portOnly(v); urlPort != "" && hdrPort != "" && urlPort != hdrPort {
				return true
			}
		}
	}
	return false
}

func portOnly(hostport string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(hostport)); err == nil {
		return port
	}
	return ""
}

// misdirected reports a request that names another host than the connection it
// is about to leave on: the target of its CONNECT, the name of its TLS
// handshake, or the authority of its URL when the Host is another one. Testing
// virtual hosts does that on purpose, so such a request is forwarded; only a
// credential a rewrite rule would add to it is not (applyRequestRewrites). Ports
// are not compared: a rule names none.
func misdirected(f *mproxy.Flow) bool {
	if host := hostOverride(f.Request.Raw()); host != "" {
		return !sameHost(hostOnly(host), f.Request.URL.Hostname())
	}
	if f.ConnContext == nil || f.ConnContext.ServerConn == nil || f.UseSeparateClient {
		return false // the connection will be opened for the host the request names
	}
	server, host := f.ConnContext.ServerConn, f.Request.URL.Hostname()
	if !sameHost(host, hostOnly(server.Address)) {
		return true
	}
	tls := server.TlsState()
	return tls != nil && tls.ServerName != "" && !sameHost(host, tls.ServerName)
}

// sameHost compares two host names without port: case, the final dot, the
// brackets and the spelling of an IP address do not matter.
func sameHost(a, b string) bool {
	return normalHost(a) == normalHost(b)
}

func normalHost(h string) string {
	h = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(h), "["), "]")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// credentialRefusal answers a misdirected request to which rule would add a
// credential.
func credentialRefusal(f *mproxy.Flow, rule int64) *mproxy.Response {
	host, address := f.Request.URL.Hostname(), f.Request.URL.Host
	if override := hostOverride(f.Request.Raw()); override != "" {
		host = hostOnly(override)
	} else {
		address = f.ConnContext.ServerConn.Address
	}
	slog.Warn("[traffic] request refused: a rewrite rule would send its credential to another host", "host", host, "connection", address, "rule", rule)
	return refusal(http.StatusMisdirectedRequest, fmt.Sprintf(
		"rewrite rule %d adds a credential for %s, but this connection was opened to another host or TLS name; nothing was sent. Disable the rule to test this virtual host, or connect to %s itself", rule, host, host))
}
