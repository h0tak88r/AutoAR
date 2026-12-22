package enrich

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeResolver(t *testing.T) {
	ok := map[string]string{
		"1.1.1.1":              "udp:1.1.1.1:53",
		"10.0.0.53:5353":       "udp:10.0.0.53:5353",
		"udp:9.9.9.9:53":       "udp:9.9.9.9:53",
		"2001:db8::1":          "udp:[2001:db8::1]:53",
		"udp:[2001:db8::1]:53": "udp:[2001:db8::1]:53",
		" dns.internal:53 ":    "udp:dns.internal:53",
	}
	for in, want := range ok {
		got, err := normalizeResolver(in)
		if err != nil || got != want {
			t.Fatalf("normalizeResolver(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"",
		"https://1.1.1.1",
		"tcp:1.1.1.1:53",
		"1.1.1.1:0",
		"1.1.1.1:99999",
		"resolver-without-port",
		"1.1.1.1:abc",
	}
	for _, in := range bad {
		if got, err := normalizeResolver(in); err == nil {
			t.Fatalf("normalizeResolver(%q) = %q, want an error", in, got)
		}
	}
}

func TestResolveResolverListExplicit(t *testing.T) {
	got, disabled, err := resolveResolverList("1.1.1.1, 8.8.8.8:53,udp:9.9.9.9:53,1.1.1.1", nil)
	if err != nil || disabled {
		t.Fatalf("explicit list: %v disabled=%v", err, disabled)
	}
	want := []string{"udp:1.1.1.1:53", "udp:8.8.8.8:53", "udp:9.9.9.9:53"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("resolvers = %v, want %v", got, want)
	}

	if _, _, err := resolveResolverList("1.1.1.1,not-a-resolver", nil); err == nil {
		t.Fatal("an invalid entry must fail the whole setting")
	}
}

func TestResolveResolverListOff(t *testing.T) {
	for _, v := range []string{"off", "OFF", " none ", "disabled"} {
		got, disabled, err := resolveResolverList(v, func(string) ([]byte, error) {
			t.Fatal("the off switch must not read /etc/resolv.conf")
			return nil, nil
		})
		if err != nil || !disabled || got != nil {
			t.Fatalf("%q: got %v disabled=%v err=%v", v, got, disabled, err)
		}
	}
}

func TestResolveResolverListSystem(t *testing.T) {
	conf := "nameserver 10.0.0.53\nnameserver 2001:db8::1\nnameserver 10.0.0.53\nsearch corp.example\noptions timeout:1\n"
	got, disabled, err := resolveResolverList("", func(path string) ([]byte, error) {
		if path != resolvConfPath {
			t.Fatalf("read %q, want %q", path, resolvConfPath)
		}
		return []byte(conf), nil
	})
	if err != nil || disabled {
		t.Fatalf("system resolvers: %v disabled=%v", err, disabled)
	}
	want := []string{"udp:10.0.0.53:53", "udp:[2001:db8::1]:53"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("resolvers = %v, want %v", got, want)
	}
}

func TestResolveResolverListNoSystemConf(t *testing.T) {
	got, disabled, err := resolveResolverList("", func(string) ([]byte, error) {
		return nil, errors.New("no such file")
	})
	if err != nil || disabled {
		t.Fatalf("missing resolv.conf: %v disabled=%v", err, disabled)
	}
	if len(got) != 0 {
		t.Fatalf("missing resolv.conf must yield no resolvers, got %v", got)
	}
}

// TestNewResolverDisabled proves the fail-closed path: without an approved
// resolver the engine keeps resolving disabled instead of falling back to a
// hardcoded public resolver.
func TestNewResolverDisabled(t *testing.T) {
	if r := newResolver("off", nil); r != nil {
		t.Fatal("off must disable the resolver")
	}
	if r := newResolver("", func(string) ([]byte, error) { return nil, errors.New("missing") }); r != nil {
		t.Fatal("no configured resolver must disable the resolver")
	}
}
