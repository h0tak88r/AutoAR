package wire

import (
	"strings"
	"testing"
)

func TestCompileDesyncProbeSmuggledHostOverridesOnlySmuggled(t *testing.T) {
	t.Parallel()
	carrier := RawHTTPRequest{
		Method: "POST", URL: "http://127.0.0.1:9/car",
		Headers: []Header{{Name: "Host", Value: "carrier.example"}, {Name: "Content-Length", Value: "1"}},
		Body:    []byte("x"),
	}
	smuggled := RawHTTPRequest{
		Method: "GET", URL: "/admin",
		Headers: []Header{{Name: "Host", Value: "wrong.example"}, {Name: "X-Keep", Value: "1"}, {Name: "host", Value: "second-wrong.example"}},
	}
	follower := RawHTTPRequest{
		Method: "GET", URL: "/witness",
		Headers: []Header{{Name: "Host", Value: "follower.example"}},
	}
	compiled, err := CompileDesyncProbe(DesyncProbeRequest{
		Carrier: carrier, Smuggled: smuggled, Follower: follower,
		SmuggledHost: "internal.router:8001", Variants: []string{DesyncCLTE},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled) != 1 {
		t.Fatalf("compiled = %d, want 1", len(compiled))
	}
	c := compiled[0]
	smuggledWire := string(c.SmuggledWire)
	if strings.Count(smuggledWire, "Host: internal.router:8001\r\n") != 1 ||
		strings.Contains(smuggledWire, "wrong.example") || strings.Contains(smuggledWire, "host: second-wrong") ||
		!strings.Contains(smuggledWire, "X-Keep: 1\r\n") || !strings.HasPrefix(smuggledWire, "GET /admin HTTP/1.1\r\n") {
		t.Fatalf("smuggled wire = %q", smuggledWire)
	}
	if !strings.Contains(string(c.CarrierHead), "Host: carrier.example\r\n") {
		t.Fatalf("carrier head changed: %q", c.CarrierHead)
	}
	if !strings.Contains(string(c.FollowerWire), "Host: follower.example\r\n") {
		t.Fatalf("follower wire changed: %q", c.FollowerWire)
	}
	if !strings.Contains(string(c.CarrierBody), "Host: internal.router:8001\r\n") {
		t.Fatalf("carrier body lost the smuggled bytes: %q", c.CarrierBody)
	}
}

func TestCompileDesyncProbeSmuggledHostRewritesRawWire(t *testing.T) {
	t.Parallel()
	carrier := RawHTTPRequest{Method: "POST", URL: "http://127.0.0.1:9/car", Body: []byte("x")}
	follower := RawHTTPRequest{Method: "GET", URL: "/witness"}
	compile := func(raw string) (DesyncCompiled, error) {
		smuggled := RawHTTPRequest{URL: "/admin", RawWire: []byte(raw)}
		out, err := CompileDesyncProbe(DesyncProbeRequest{
			Carrier: carrier, Smuggled: smuggled, Follower: follower,
			SmuggledHost: "internal.router", Variants: []string{DesyncCLTE},
		})
		if err != nil {
			return DesyncCompiled{}, err
		}
		return out[0], nil
	}
	c, err := compile("GET /admin HTTP/1.1\r\nHost: old.example\r\nX-Keep: 1\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.SmuggledWire); got != "GET /admin HTTP/1.1\r\nHost: internal.router\r\nX-Keep: 1\r\n\r\n" {
		t.Fatalf("rewritten raw smuggled wire = %q", got)
	}
	c, err = compile("GET /admin HTTP/1.1\r\nHost: old-a\r\nX-Keep: 1\r\nhost: old-b\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.SmuggledWire); strings.Count(got, "Host: internal.router\r\n") != 1 ||
		strings.Contains(got, "old-a") || strings.Contains(got, "old-b") ||
		!strings.Contains(got, "X-Keep: 1\r\n") {
		t.Fatalf("duplicate raw Host rewrite = %q", got)
	}
	if _, err := compile("GET /admin HTTP/1.1\r\nX-Keep: 1"); err == nil || !strings.Contains(err.Error(), "blank line") {
		t.Fatalf("unterminated raw_wire error = %v", err)
	}
	c, err = compile("GET /admin HTTP/1.1\r\nHost: old.example\n\nPOST /next HTTP/1.1\r\nHost: body.example\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.SmuggledWire); !strings.Contains(got, "Host: internal.router\n") ||
		!strings.Contains(got, "Host: body.example\r\n") || strings.Contains(got, "old.example") {
		t.Fatalf("mixed-ending rewritten raw_wire = %q", got)
	}
	c, err = compile("GET / HTTP/1.1\nHost: a\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.SmuggledWire); got != "GET / HTTP/1.1\nHost: internal.router\n\r\n" {
		t.Fatalf("mixed blank-line rewritten raw_wire = %q", got)
	}
	smuggled := RawHTTPRequest{URL: "/admin", RawWire: []byte("GET /admin HTTP/1.1\r\nHost: old.example\r\n\r\n")}
	if _, err := CompileDesyncProbe(DesyncProbeRequest{
		Carrier: carrier, Smuggled: smuggled, Follower: follower,
		SmuggledHost: "bad\r\nX-Injected: 1", Variants: []string{DesyncCLTE},
	}); err == nil || !strings.Contains(err.Error(), "smuggled_host") {
		t.Fatalf("invalid smuggled_host error = %v", err)
	}
}
