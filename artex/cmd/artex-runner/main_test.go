package main

import (
	"net"
	"reflect"
	"testing"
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
