package adgraph

import (
	"math/rand/v2"
	"strings"
	"testing"
)

func TestIDsOfWhatCollectorsWrite(t *testing.T) {
	const guid = "11111111-AAAA-4AAA-8AAA-111111111111"
	for _, c := range []struct{ name, got, want string }{
		{"account SID", sidID(" s-1-5-21-1-2-3-1105 ", "corp.example"), "S-1-5-21-1-2-3-1105"},
		{"domain SID", sidID("S-1-5-21-1-2-3", "corp.example"), "S-1-5-21-1-2-3"},
		{"well-known SID", sidID("S-1-5-32-544", "corp.example."), "CORP.EXAMPLE-S-1-5-32-544"},
		{"well-known SID without a domain", sidID("S-1-5-11", ""), "S-1-5-11"},
		{"the prefix is stronger than the domain of the export", sidID("other.example-S-1-1-0", "corp.example"), "OTHER.EXAMPLE-S-1-1-0"},
		{"an account SID loses the prefix", sidID("CORP.EXAMPLE-S-1-5-21-1-2-3-500", ""), "S-1-5-21-1-2-3-500"},
		{"a domain that looks like a SID", sidID("LAB-S-1-5-S-1-5-11", ""), "LAB-S-1-5-S-1-5-11"},
		{"BloodHound did not find the domain", sidID("UNKNOWN-S-1-5-9", "corp.example"), "S-1-5-9"},
		{"no collector knows the domain", sidID("S-1-5-32-544", "Unknown"), "S-1-5-32-544"},
		{"no SID", sidID("S-1-5-21-x", ""), ""},
		{"a SID with too many parts", sidID("S-1"+strings.Repeat("-1", 16), ""), ""},
		{"GUID", guidID("{11111111-aaaa-4aaa-8aaa-111111111111}"), guid},
		{"short GUID", guidID("11111111-aaaa-4aaa-8aaa-11111111111"), ""},
		{"object by SID", objectID("S-1-1-0", "corp.example"), "CORP.EXAMPLE-S-1-1-0"},
		{"object by GUID", objectID(guid, ""), guid},
		{"object by DN", objectID("CN=Svc,DC=corp,DC=example", ""), "DN:CN=SVC,DC=CORP,DC=EXAMPLE"},
		{"object by a word", objectID("svc", ""), ""},
		{"account of another domain", dnID("CN=S-1-5-21-7-8-9-1105,CN=ForeignSecurityPrincipals,DC=corp,DC=example"), "S-1-5-21-7-8-9-1105"},
		{"well-known principal as a DN", dnID("CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=corp,DC=example"), "CORP.EXAMPLE-S-1-5-11"},
		{"a user with the name of a SID", dnID("CN=S-1-5-21-1-2-3-512,OU=x,DC=corp,DC=example"), "DN:CN=S-1-5-21-1-2-3-512,OU=X,DC=CORP,DC=EXAMPLE"},
		{"a container with such a name", dnID(`CN=S-1-5-11,OU=a\,CN=ForeignSecurityPrincipals,DC=corp`), `DN:CN=S-1-5-11,OU=A\,CN=FOREIGNSECURITYPRINCIPALS,DC=CORP`},
		{"a DN that only looks like a SID", dnID("CN=S-1-x,DC=corp"), "DN:CN=S-1-X,DC=CORP"},
		{"certipy name", accountID(`CORP.EXAMPLE\Jane Doe`, "other.example"), `NAME:CORP.EXAMPLE\JANE DOE`},
		{"certipy group with a RID", accountID(`CORP.EXAMPLE\Domain Users`, ""), `NAME:CORP.EXAMPLE\DOMAIN USERS`},
		{"certipy well-known group", accountID(`CORP.EXAMPLE\Authenticated Users`, ""), "CORP.EXAMPLE-S-1-5-11"},
		{"certipy SID", accountID("S-1-5-21-1-2-3-1105", "corp.example"), "S-1-5-21-1-2-3-1105"},
		{"name without a domain", accountID("svc", "corp.example"), `NAME:CORP.EXAMPLE\SVC`},
		{"empty name", accountID(`CORP.EXAMPLE\`, ""), ""},
		{"template", namedID(byTemplate, "corp.example", "WebUser"), `TEMPLATE:CORP.EXAMPLE\WEBUSER`},
		{"host with a domain", hostID("files01.corp.example.", "other.example"), "HOST:FILES01.CORP.EXAMPLE"},
		{"host without a domain", hostID("files01", "corp.example"), "HOST:FILES01.CORP.EXAMPLE"},
		{"a domain as a host", hostID("example", "example"), "HOST:EXAMPLE"},
		{"IPv4", hostID("10.0.0.5", "corp.example"), "HOST:10.0.0.5"},
		{"IPv4 in IPv6", hostID("::ffff:10.0.0.5", ""), "HOST:10.0.0.5"},
		{"IPv6", hostID("FE80::0001%eth0", "corp.example"), "HOST:FE80::1"},
		{"host of dots", hostID(" . ", "corp.example"), ""},
		{"domain", domainID(".corp.example."), "DOMAIN:CORP.EXAMPLE"},
		{"no domain", domainID(" . "), ""},
		{"domain of a DN", domainOfDN(`CN=a\,DC=evil,OU=x, dc = corp,DC=example`), "CORP.EXAMPLE"},
		{"common name", commonName(`CN=Doe\, Jane,OU=x`), "Doe, Jane"},
		{"no common name", commonName(""), ""},
		{"a DN that ends in an escape", commonName(`CN=a\`), "a"},
		{"domain of an account", domainOfSID("S-1-5-21-1-2-3-1105"), "S-1-5-21-1-2-3"},
		{"domain of a domain", domainOfSID("S-1-5-21-1-2-3"), ""},
		{"domain of a well-known group", domainOfSID("CORP.EXAMPLE-S-1-5-32-544"), ""},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, c.got, c.want)
		}
	}
}

func TestRole(t *testing.T) {
	for id, want := range map[string]string{
		"S-1-5-21-1-2-3-512":                   "512",
		"S-1-5-21-1-2-3-1512":                  "",
		"S-1-5-21-1-2-512":                     "", // a domain
		"S-1-5-21-1-2-3-1303-544":              "", // the local group of one computer
		"CORP.EXAMPLE-S-1-5-32-544":            "S-1-5-32-544",
		"S-1-5-11":                             "S-1-5-11",
		"OPS-1-EU.EXAMPLE-S-1-5-32-544":        "S-1-5-32-544", // the domain has "S-1-" in its name
		`NAME:CORP.EXAMPLE\DOMAIN ADMINS`:      "512",
		`NAME:CORP.EXAMPLE\X-S-1-5-32-544`:     "",
		`TEMPLATE:CORP.EXAMPLE\X-S-1-5-18`:     "", // a name that somebody chose gives no role
		"DN:CN=X-S-1-5-32-544":                 "",
		"HOST:X-S-1-5-18":                      "",
		"11111111-AAAA-4AAA-8AAA-111111111111": "",
		networkID:                              "",
		"":                                     "",
	} {
		if got := role(id); got != want {
			t.Errorf("role(%q) = %q, want %q", id, got, want)
		}
	}
	for name, r := range builtinNames {
		if got := role(byName + `CORP.EXAMPLE\` + name); got != r {
			t.Errorf("%s has the role %q, want %q", name, got, r)
		}
		if roleNames[r] == "" {
			t.Errorf("the role %s has no name", r)
		}
	}
	for r := range tierZeroRoles {
		if broadRoles[r] {
			t.Errorf("%s is tier zero and holds everybody", r)
		}
	}
}

// Whatever an export has in a name, the ID that comes out of it is one that Restore takes.
func TestIDsAreStable(t *testing.T) {
	pieces := []string{"a", " ", ".", ",", "\\", "=", "-", "S-1-5", "S-1-5-11", "-S-1-", "DC=", "CN=", "\u00a0", "\x00", "\xff", "\u202e", "@", "\u00df", "{", "1",
		strings.Repeat("x", 250), strings.Repeat("y", 1010)}
	r := rand.New(rand.NewPCG(1, 2))
	text := func() string {
		var b strings.Builder
		for range r.IntN(8) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		return b.String()
	}
	for range 5000 {
		x, y := text(), text()
		for _, id := range []string{
			sidID(x, y), sidID(x+"-S-1-5-11", y), sidID("S-1-5-11", x), guidID(x), objectID(x, y), dnID("CN=" + x), accountID(x, y), accountID(x+`\`+y, ""),
			hostID(x, y), domainID(x), namedID(byTemplate, x, y), namedID(byCA, y, x), namedID(byPolicy, x, x),
		} {
			if id != "" && (!validID(id) || id != clean(id, maxDN+len(byTemplate))) {
				t.Fatalf("the ID %q of %q and %q is refused later", id, x, y)
			}
		}
		if once := clean(x, 20); once != clean(once, 20) || len([]rune(once)) > 20 {
			t.Fatalf("clean(%q) = %q", x, once)
		}
		if once := domainName(x); once != domainName(once) {
			t.Fatalf("domainName(%q) = %q", x, once)
		}
	}
	for _, id := range []string{"", networkID, "SCOPE:X", "ENFORCED:X", "svc", "s-1-5-11", "S-1-5-21-x"} {
		if validID(id) {
			t.Errorf("%q is taken as an ID", id)
		}
	}
}
