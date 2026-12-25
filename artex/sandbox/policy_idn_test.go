package sandbox

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

// Task scope is stored as the operator typed it, while clients ask for the
// punycode name. Both spellings of one name must get the same decision.
func TestScopeDomainMatchesBothIDNSpellings(t *testing.T) {
	for _, spelling := range []string{"bücher.example", "Bücher.Example.", "xn--bcher-kva.example"} {
		for _, exact := range []bool{false, true} {
			entry := spelling
			if exact {
				entry = "=" + spelling
			}
			p, err := NewEgressPolicy("1", []string{entry}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"xn--bcher-kva.example", "XN--BCHER-KVA.example.", "bücher.example", "BÜCHER.example"} {
				if !p.HostInScope(host) || !p.AllowsDomain(host) {
					t.Errorf("scope %q refuses %q", entry, host)
				}
			}
			for _, host := range []string{"www.xn--bcher-kva.example", "www.bücher.example"} {
				if got := p.HostInScope(host); got == exact {
					t.Errorf("scope %q: HostInScope(%q) = %v", entry, host, got)
				}
			}
			for _, host := range []string{"evilxn--bcher-kva.example", "evilbücher.example", "bucher.example", "xn--bcher-kva.example.test", "example"} {
				if p.HostInScope(host) {
					t.Errorf("scope %q allows %q", entry, host)
				}
			}
		}
	}
}

// Names IDNA cannot map are matched as written, as before.
func TestScopeDomainUnmappableNames(t *testing.T) {
	p, err := NewEgressPolicy("1", []string{"_dmarc.example.test", "=_sip.bücher.example", "münchen.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"_dmarc.example.test", "a._dmarc.example.test", "_sip.bücher.example",
		"_x.münchen.example", "_x.xn--mnchen-3ya.example",
	} {
		if !p.HostInScope(host) {
			t.Errorf("refuses %q", host)
		}
	}
	// Known limit: IDNA maps a whole name or nothing, so a Unicode host with an
	// underscore label does not reach a scope entered in punycode.
	puny, err := NewEgressPolicy("1", []string{"xn--mnchen-3ya.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !puny.HostInScope("_x.xn--mnchen-3ya.example") || puny.HostInScope("_x.münchen.example") {
		t.Error("punycode scope: want only the punycode spelling of an underscore host")
	}
	for _, host := range []string{"example.test", "x_dmarc.example.test", "bücher.example", "_sip.xn--bcher-kva.example"} {
		if p.HostInScope(host) {
			t.Errorf("allows %q", host)
		}
	}
}

// The ASCII spelling is an extra grant for the same name only: never an IP, an
// empty label, or the "ss" form of a name with "ß" (a different domain).
func TestScopeDomainASCIINeverWidens(t *testing.T) {
	for _, d := range []string{
		"", "example.test", "xn--zzzz.example",
		"\u00ad",                   // maps to nothing
		"\u3002example",            // maps to an empty first label
		"a\u3002\u3002b",           // maps to an empty label
		"\uff11\uff12\uff17.0.0.1", // full-width digits map to an IP
	} {
		if got := ScopeDomainASCII(d); got != d {
			t.Errorf("ScopeDomainASCII(%q) = %q, want it unchanged", d, got)
		}
	}
	p, err := NewEgressPolicy("1", []string{"faß.example", "\uff11\uff12\uff17.0.0.1", "\u00ad"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"fass.example", "127.0.0.1", "x.127.0.0.1", "example"} {
		if p.HostInScope(host) || p.domainAllowed(host) {
			t.Errorf("allows %q", host)
		}
	}
	if !p.HostInScope("xn--fa-hia.example") {
		t.Error("refuses the punycode form of faß.example")
	}
}

// A block rule wins over an allow entry whichever spelling each one uses.
func TestScopeDomainIDNDenyWins(t *testing.T) {
	spellings := []string{"bücher.example", "xn--bcher-kva.example"}
	for _, allow := range spellings {
		for _, deny := range spellings {
			p, err := NewEgressPolicy("1", []string{allow}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.SetDeny([]DenyRule{{Kind: "domain_suffix", Pattern: deny}}); err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"bücher.example", "xn--bcher-kva.example", "www.bücher.example", "www.xn--bcher-kva.example"} {
				if p.HostInScope(host) || p.AllowsDomain(host) {
					t.Errorf("allow %q, deny %q: allows %q", allow, deny, host)
				}
			}
		}
	}
}

func TestDomainAllowedASCIIHostDoesNotAllocate(t *testing.T) {
	p, err := NewEgressPolicy("1", []string{"bücher.example", "example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.example.test", "xn--bcher-kva.example", "unapproved.example.org"} {
		if n := testing.AllocsPerRun(100, func() { p.domainAllowed(host) }); n != 0 {
			t.Errorf("domainAllowed(%q) allocates %v times", host, n)
		}
	}
}

// DNS only knows the punycode name, so that is what must be resolved.
func TestIDNHostIsResolvedAsPunycode(t *testing.T) {
	for _, scope := range []string{"bücher.example", "xn--bcher-kva.example"} {
		for _, host := range []string{"bücher.example", "BÜCHER.example", "xn--bcher-kva.example", "bücher.example.", "xn--bcher-kva.example.", "bücher.example\u3002", "bücher.example\uff0e", "bücher.example\uff61", "bücher.example.\u00ad", "bücher.example.\u200b", "xn--bcher-kva.example.\ufeff"} {
			p, err := NewEgressPolicy("1", []string{scope}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			var asked string
			p.Resolver = func(_ context.Context, name string) ([]netip.Addr, error) {
				asked = name
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			}
			if _, err := p.ResolveAndCheck(context.Background(), host); err != nil {
				t.Errorf("scope %q, host %q: %v", scope, host, err)
			}
			want := "xn--bcher-kva.example"
			visible := strings.TrimRight(host, "\u00ad\u200b\ufeff")
			if strings.HasSuffix(visible, ".") || strings.HasSuffix(visible, "\u3002") || strings.HasSuffix(visible, "\uff0e") || strings.HasSuffix(visible, "\uff61") {
				want += "."
			}
			if asked != want {
				t.Errorf("scope %q, host %q: resolved %q", scope, host, asked)
			}
			asked = ""
			if err := p.CheckURL(context.Background(), "https://"+host+"/"); err != nil || asked != want {
				t.Errorf("scope %q, CheckURL host %q: resolved %q, err %v", scope, host, asked, err)
			}
		}
	}
}
