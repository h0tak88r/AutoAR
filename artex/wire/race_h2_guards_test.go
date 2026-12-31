package wire

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// h2_single_packet validates every request before it dials, because a request
// that a strict HTTP/2 peer rejects as malformed never becomes a race: the peer
// answers with a stream error, and the run reports a concurrency result for
// requests that were never accepted. Each row below is one shape the mode
// refuses, with the reason a strict peer gives for it.
//
// The refusal reasons come from RFC 9113:
//   - 3.1/8.2: h2 needs TLS with ALPN in practice, so a plaintext target is
//     refused rather than sent as h2c.
//   - 8.2.2: connection-specific fields (Connection, Proxy-Connection,
//     Keep-Alive, Transfer-Encoding, Upgrade) are forbidden; TE may only carry
//     "trailers".
//   - 8.3: the request must carry :scheme, :path, :method and, when it names a
//     target, an authority that matches where the connection goes.
//   - 6.5.2/6.9: one connection's flow-control window bounds the bodies that can
//     go out before any response is read.
func TestH2SinglePacketRefusesShapesAStrictPeerRejects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		reqs   []RawHTTPRequest
		reason string
	}{
		{
			name: "plaintext target",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "http://a.example/"},
				{Method: "GET", URL: "http://a.example/"},
			},
			reason: "requires https",
		},
		{
			name: "two authorities on one connection",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/"},
				{Method: "GET", URL: "https://b.example/"},
			},
			reason: "share one scheme://host:port",
		},
		{
			name: "different TLS options on one connection",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/"},
				{Method: "GET", URL: "https://a.example/", TLSInsecure: true},
			},
			reason: "identical effective TLS options",
		},
		{
			name: "different timeouts on one connection",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", TimeoutMS: 1000},
				{Method: "GET", URL: "https://a.example/", TimeoutMS: 2000},
			},
			reason: "equal per-request timeout_ms",
		},
		{
			name: "method is not a token",
			reqs: []RawHTTPRequest{
				{Method: "GE T", URL: "https://a.example/"},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "invalid method",
		},
		{
			name: "header name is not a token",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "Bad Name", Value: "v"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "invalid header name",
		},
		{
			name: "pseudo-header supplied as a header",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: ":path", Value: "/x"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "invalid header name",
		},
		{
			name: "header value carries a line break",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "X", Value: "a\r\nb"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "contains a line break",
		},
		{
			name: "Connection is a connection-specific field",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "Connection", Value: "keep-alive"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "not valid in HTTP/2",
		},
		{
			name: "Transfer-Encoding is a connection-specific field",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "transfer-encoding", Value: "chunked"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "not valid in HTTP/2",
		},
		{
			name: "Upgrade is a connection-specific field",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "Upgrade", Value: "h2c"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "not valid in HTTP/2",
		},
		{
			name: "TE carries more than trailers",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "TE", Value: "gzip"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "is not valid in HTTP/2",
		},
		{
			name: "Host names another host",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example/", Headers: []Header{{Name: "Host", Value: "other.example"}}},
				{Method: "GET", URL: "https://a.example/"},
			},
			reason: "does not match URL host",
		},
		{
			name: "Host omits a non-default port",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example:8443/", Headers: []Header{{Name: "Host", Value: "a.example"}}},
				{Method: "GET", URL: "https://a.example:8443/"},
			},
			reason: "omits the non-default URL port",
		},
		{
			name: "bodies exceed the connection's initial window",
			reqs: []RawHTTPRequest{
				{Method: "POST", URL: "https://a.example/", Body: make([]byte, h2InitialWindow)},
				{Method: "POST", URL: "https://a.example/", Body: []byte("x")},
			},
			reason: "flow-control window",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dialled := false
			_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: tc.reqs},
				func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialled = true
					return nil, net.ErrClosed
				})
			if err == nil {
				t.Fatal("request accepted; a strict peer rejects it")
			}
			if dialled {
				t.Fatalf("dialled before refusing the shape: %v", err)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error %q does not name the reason (%q)", err, tc.reason)
			}
		})
	}
}

// The same mode has to keep accepting what a strict peer accepts: the guards
// above are the only shapes it refuses. Each row here must reach the dial, and
// the test fails if validation refuses it first.
func TestH2SinglePacketAcceptsShapesAStrictPeerAccepts(t *testing.T) {
	t.Parallel()
	base := func() []RawHTTPRequest {
		return []RawHTTPRequest{
			{Method: "GET", URL: "https://a.example/"},
			{Method: "GET", URL: "https://a.example/"},
		}
	}
	with := func(mut func([]RawHTTPRequest)) []RawHTTPRequest {
		reqs := base()
		mut(reqs)
		return reqs
	}
	cases := []struct {
		name string
		reqs []RawHTTPRequest
	}{
		{"plain GET pair", base()},
		{"TE trailers", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "TE", Value: "trailers"}} })},
		{"TE trailers in mixed case", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "TE", Value: "Trailers"}} })},
		{"uppercase header name", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "X-Custom", Value: "v"}} })},
		{"empty header value", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "X-Empty", Value: ""}} })},
		{"tab inside a header value", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "X-Tab", Value: "a\tb"}} })},
		{"two Cookie fields", with(func(r []RawHTTPRequest) {
			r[0].Headers = []Header{{Name: "Cookie", Value: "a=1"}, {Name: "Cookie", Value: "b=2"}}
		})},
		{"Host matches the URL host in another case", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "Host", Value: "A.EXAMPLE"}} })},
		{"Host names the default port explicitly", with(func(r []RawHTTPRequest) { r[0].Headers = []Header{{Name: "Host", Value: "a.example:443"}} })},
		{"lowercase method", with(func(r []RawHTTPRequest) { r[0].Method = "options" })},
		{
			name: "non-default port named in Host",
			reqs: []RawHTTPRequest{
				{Method: "GET", URL: "https://a.example:8443/", Headers: []Header{{Name: "Host", Value: "a.example:8443"}}},
				{Method: "GET", URL: "https://a.example:8443/"},
			},
		},
		{
			name: "body within the initial window",
			reqs: []RawHTTPRequest{
				{Method: "POST", URL: "https://a.example/", Body: []byte("a=1")},
				{Method: "GET", URL: "https://a.example/"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dialled := false
			_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: tc.reqs},
				func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialled = true
					return nil, net.ErrClosed
				})
			if !dialled {
				t.Fatalf("refused a shape a strict peer accepts: %v", err)
			}
			if err == nil || !errors.Is(err, net.ErrClosed) {
				t.Fatalf("expected the dial failure to surface, got %v", err)
			}
		})
	}
}

// AllowArbitraryHost accepts a Host header that differs from the URL, and the
// HTTP/1 path honours it so a Host can name an internal virtual host while the
// connection stays on the URL's host:port. The h2 path validates the Host
// against the URL regardless, so it refuses that shape. No caller reaches it
// today (raw_wire and the desync carriers are HTTP/1 only), so this pins
// today's behaviour rather than a bug: if the mode is meant to carry a vhost
// probe, the fix is to take :authority from the Host field when the flag is set.
func TestH2SinglePacketIgnoresAllowArbitraryHost(t *testing.T) {
	t.Parallel()
	reqs := []RawHTTPRequest{
		{Method: "GET", URL: "https://a.example/", AllowArbitraryHost: true, Headers: []Header{{Name: "Host", Value: "internal.example"}}},
		{Method: "GET", URL: "https://a.example/"},
	}
	dialled := false
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{Mode: ModeH2SinglePacket, Requests: reqs},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialled = true
			return nil, net.ErrClosed
		})
	if dialled {
		t.Fatal("h2 now honours AllowArbitraryHost; the shape below is a vhost probe and this test needs rewriting")
	}
	if err == nil || !strings.Contains(err.Error(), "does not match URL host") {
		t.Fatalf("error %v does not name the Host mismatch", err)
	}
}
