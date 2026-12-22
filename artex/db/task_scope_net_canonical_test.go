package db

import "testing"

// A scope value is validated in Go and stored through a cidr cast. Go accepts
// a CIDR with host bits set and an IPv4-mapped IPv6 address; PostgreSQL's cidr
// rejects both as written. The stored network must be the canonical one, as
// company scope already stores it.
func TestAddScopeStoresCanonicalNetwork(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("scope canonical net", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	for _, tc := range []struct {
		kind, value, wantKind, wantNet string
		operator                       bool
	}{
		{"cidr", "192.168.1.10/24", "cidr", "192.168.1.0/24", true},
		{"cidr", "2001:db8::5/64", "cidr", "2001:db8::/64", false},
		{"ip", "::ffff:10.1.2.3", "ip", "10.1.2.3/32", true},
		{"ip", "[::ffff:10.1.2.4]:8080", "ip", "10.1.2.4/32", false},
		{"ip", "2001:DB8:0:0::7", "ip", "2001:db8::7/128", true},
	} {
		var ts TaskScope
		if tc.operator {
			ts, err = assets.AddOperatorScope(task.ID, tc.kind, tc.value, "")
		} else {
			ts, err = assets.AddAgentScope(task.ID, tc.kind, tc.value, "", "agent")
		}
		if err != nil {
			t.Errorf("add %s %q: %v", tc.kind, tc.value, err)
			continue
		}
		if ts.Kind != tc.wantKind || ts.Net != tc.wantNet {
			t.Errorf("add %s %q stored kind=%q net=%q, want kind=%q net=%q", tc.kind, tc.value, ts.Kind, ts.Net, tc.wantKind, tc.wantNet)
		}
	}
}

func TestIPToHostCIDRCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1":        "10.0.0.1/32",
		"::ffff:10.0.0.1": "10.0.0.1/32",
		"2001:DB8::1":     "2001:db8::1/128",
		" 10.0.0.2 ":      "10.0.0.2/32",
		"nope":            "",
	} {
		if got := ipToHostCIDR(in); got != want {
			t.Errorf("ipToHostCIDR(%q) = %q, want %q", in, got, want)
		}
	}
}
