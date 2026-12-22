package main

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestParseDNSList(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "comma separated",
			input: "10.21.232.232,10.22.232.232,1.1.1.1",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "space separated",
			input: "10.21.232.232 10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "mixed separators with surrounding whitespace",
			input: "  10.21.232.232 ,  10.22.232.232\t1.1.1.1 ",
			want:  []string{"10.21.232.232", "10.22.232.232", "1.1.1.1"},
		},
		{
			name:  "newline separated",
			input: "10.21.232.232\n10.22.232.232\n",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "ipv6 addresses",
			input: "2001:db8::1,fd00::53",
			want:  []string{"2001:db8::1", "fd00::53"},
		},
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "only separators and whitespace",
			input: " ,  \t\n ,, ",
			want:  nil,
		},
		{
			name:  "invalid entries dropped with valid kept",
			input: "10.21.232.232,not-an-ip,10.22.232.232",
			want:  []string{"10.21.232.232", "10.22.232.232"},
		},
		{
			name:  "hostnames are not addresses and are dropped",
			input: "dns.corp.example,10.21.232.232",
			want:  []string{"10.21.232.232"},
		},
		{
			name:  "all invalid",
			input: "nope,,still-nope",
			want:  nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseDNSList(tc.input)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseDNSList(%q) = %v, want %v", tc.input, got, tc.want)
			}
			// Every returned entry must be a parseable IP (the contract the
			// Docker daemon will enforce on HostConfig.Dns).
			for _, e := range got {
				if net.ParseIP(e) == nil {
					t.Fatalf("parseDNSList(%q) returned non-IP entry %q", tc.input, e)
				}
			}
		})
	}
}

func TestParseWorkerMemoryMiB(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  int64
	}{
		{name: "unset keeps the backend default", input: "", want: 0},
		{name: "whitespace only keeps the default", input: "   ", want: 0},
		{name: "a MiB value", input: "4096", want: 4096},
		{name: "surrounding whitespace", input: " 4096 ", want: 4096},
		{name: "lower bound", input: "512", want: 512},
		{name: "upper bound", input: "32768", want: 32768},
		{name: "below the lower bound", input: "511", want: 0},
		{name: "above the upper bound", input: "32769", want: 0},
		{name: "zero keeps the default", input: "0", want: 0},
		{name: "negative", input: "-1", want: 0},
		{name: "non-integer", input: "4096.5", want: 0},
		{name: "a size suffix is not a MiB integer", input: "4g", want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseWorkerMemoryMiB(tc.input); got != tc.want {
				t.Fatalf("parseWorkerMemoryMiB(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseExtraHosts(t *testing.T) {
	cases := []struct {
		name            string
		input           string
		captureUpstream string
		want            []string
	}{
		{name: "host gateway", input: "host.docker.internal:host-gateway", want: []string{"host.docker.internal:host-gateway"}},
		{name: "ipv4 and ipv6", input: "db.test:192.0.2.10,v6.test:2001:db8::1", want: []string{"db.test:192.0.2.10", "v6.test:2001:db8::1"}},
		{name: "RFC 1123 hostnames", input: "API-v1.Example.COM:192.0.2.30,db:192.0.2.31", want: []string{"API-v1.Example.COM:192.0.2.30", "db:192.0.2.31"}},
		{name: "duplicate hostnames keep the first entry", input: "db.test:192.0.2.30,DB.test:192.0.2.31,good.test:192.0.2.20", want: []string{"db.test:192.0.2.30", "good.test:192.0.2.20"}},
		{name: "mixed separators", input: "one.test:192.0.2.1, two.test:192.0.2.2\nthree.test:host-gateway", want: []string{"one.test:192.0.2.1", "two.test:192.0.2.2", "three.test:host-gateway"}},
		{name: "invalid addresses dropped", input: "missing-colon,empty:,bad.test:not-ip,zone.test:2001:db8::1%eth0,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "invalid hostnames dropped", input: "bad#fragment.test:192.0.2.1,bad/path.test:192.0.2.1,bad_under.test:192.0.2.1,-leading.test:192.0.2.1,trailing-.test:192.0.2.1,double..dot.test:192.0.2.1,trailing.dot.:192.0.2.1,bad\x00.test:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "reserved infrastructure names dropped", input: "artex:192.0.2.1,ARTEX:192.0.2.1,artex-runner:192.0.2.1,artex-proxy-t1:192.0.2.1,artex-egress-t1:192.0.2.1,artex-worker-t1:192.0.2.1,artex-mcp-t1:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "localhost names dropped", input: "localhost:192.0.2.1,LOCALHOST:192.0.2.1,api.localhost:192.0.2.1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "configured capture hostname dropped", input: "capture.internal:192.0.2.1,CAPTURE.INTERNAL:192.0.2.2,good.test:192.0.2.20", captureUpstream: "capture.internal:8788", want: []string{"good.test:192.0.2.20"}},
		{name: "absolute capture hostname dropped", input: "capture.internal:192.0.2.1,good.test:192.0.2.20", captureUpstream: "capture.internal.:8788", want: []string{"good.test:192.0.2.20"}},
		{name: "never allowed addresses dropped", input: "loopback.test:127.0.0.1,loopback6.test:::1,unspecified.test:0.0.0.0,unspecified6.test:::,metadata.test:169.254.169.254,mapped.test:::ffff:127.0.0.1,management.test:100.64.0.1,management6.test:fd7a:115c:a1e0::1,good.test:192.0.2.20", want: []string{"good.test:192.0.2.20"}},
		{name: "overlong hostname label", input: strings.Repeat("a", 64) + ".test:192.0.2.1", want: nil},
		{name: "overlong hostname", input: strings.Repeat("a.", 127) + "a:192.0.2.1", want: nil},
		{name: "IP literal as hostname", input: "192.0.2.1:192.0.2.2", want: nil},
		{name: "empty", input: "", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseExtraHosts(tc.input, tc.captureUpstream); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseExtraHosts(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

// main asks for the token first, so a missing or unexpanded one stops the
// runner before it builds a backend or recovers a container. The refusal
// never repeats the value.
func TestRunnerTokenRefusesAMissingOrUnexpandedToken(t *testing.T) {
	for _, bad := range []string{
		"",
		" \t\n",
		"$(openssl rand -hex 32)",
		"  $(openssl rand -hex 32)\n",
		"${ARTEX_RUNNER_TOKEN_FROM_A_VAULT}",
		"hunter2-$(openssl rand -hex 32)",
	} {
		t.Setenv(sandbox.EnvRunnerToken, bad)
		token, err := runnerToken()
		if err == nil || token != "" {
			t.Errorf("runnerToken() with %q: token %q, error %v; want a refusal and no token", bad, token, err)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, sandbox.EnvRunnerToken) {
			t.Errorf("the refusal of %q does not name %s: %s", bad, sandbox.EnvRunnerToken, msg)
		}
		if value := strings.TrimSpace(bad); value != "" && (strings.Contains(msg, value) ||
			strings.Contains(msg, "hunter2") || strings.Contains(msg, "openssl") || strings.Contains(msg, "VAULT")) {
			t.Errorf("the refusal of %q prints the token: %s", bad, msg)
		}
	}
	for _, ok := range []string{"testtoken", strings.Repeat("0123456789abcdef", 4), "pa$$word"} {
		t.Setenv(sandbox.EnvRunnerToken, "  "+ok+"\n")
		if token, err := runnerToken(); err != nil || token != ok {
			t.Errorf("runnerToken() with %q: token %q, error %v; want the token", ok, token, err)
		}
	}
}
