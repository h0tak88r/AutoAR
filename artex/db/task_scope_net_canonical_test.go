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
	t.Parallel()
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

func TestParseTaskScopeIPCIDRRejectsOverbroad(t *testing.T) {
	t.Parallel()
	rejected := []struct {
		kind, value string
	}{
		{"cidr", "0.0.0.0/0"},
		{"ip", "0.0.0.0/0"},
		{"cidr", "::/0"},
		{"cidr", "10.0.0.0/8"},
		{"cidr", "127.0.0.0/8"},
		{"cidr", "::ffff:0.0.0.0/96"},
		{"cidr", "::ffff:10.0.0.0/104"},
		{"cidr", "::/32"},
		{"cidr", "2001:db8::/16"},
		{"ip", "http://10.0.0.1/path"},
		{"cidr", "10.0.0.1/path"},
		{"cidr", "not-an-ip"},
	}
	for _, tc := range rejected {
		if k, n, err := parseTaskScopeIPCIDR(tc.kind, tc.value); err == nil {
			t.Errorf("parseTaskScopeIPCIDR(%q, %q) succeeded with kind=%q net=%q, want error", tc.kind, tc.value, k, n)
		}
	}

	accepted := []struct {
		kind, value, wantKind, wantNet string
	}{
		{"cidr", "192.168.0.0/16", "cidr", "192.168.0.0/16"},
		{"cidr", "192.168.1.10/24", "cidr", "192.168.1.0/24"},
		{"cidr", "2001:db8::/32", "cidr", "2001:db8::/32"},
		{"cidr", "10.0.0.1/32", "ip", "10.0.0.1/32"},
		{"ip", "10.0.0.1:8080", "ip", "10.0.0.1/32"},
		{"ip", "[::ffff:10.1.2.4]:8080", "ip", "10.1.2.4/32"},
		{"cidr", "::ffff:192.168.1.5/120", "cidr", "192.168.1.0/24"},
		{"cidr", "::ffff:192.168.1.5/128", "ip", "192.168.1.5/32"},
	}
	for _, tc := range accepted {
		k, n, err := parseTaskScopeIPCIDR(tc.kind, tc.value)
		if err != nil {
			t.Errorf("parseTaskScopeIPCIDR(%q, %q): unexpected err %v", tc.kind, tc.value, err)
			continue
		}
		if k != tc.wantKind || n != tc.wantNet {
			t.Errorf("parseTaskScopeIPCIDR(%q, %q) = (%q, %q), want (%q, %q)", tc.kind, tc.value, k, n, tc.wantKind, tc.wantNet)
		}
	}
}

func TestAddScopeRejectsOverbroadCIDR(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("scope breadth guardrail", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	rejected := []struct {
		kind, value string
	}{
		{"cidr", "0.0.0.0/0"},
		{"cidr", "::/0"},
		{"cidr", "10.0.0.0/8"},
		{"cidr", "::ffff:0.0.0.0/96"},
		{"cidr", "::/32"},
		{"cidr", "2001:db8::/16"},
		{"ip", "http://10.0.0.1/path"},
	}
	for _, tc := range rejected {
		if ts, err := assets.AddOperatorScope(task.ID, tc.kind, tc.value, "operator"); err == nil {
			t.Errorf("AddOperatorScope(%q, %q) accepted %+v, want error", tc.kind, tc.value, ts)
		}
		if ts, err := assets.AddAgentScope(task.ID, tc.kind, tc.value, "agent", "agent"); err == nil {
			t.Errorf("AddAgentScope(%q, %q) accepted %+v, want error", tc.kind, tc.value, ts)
		}
	}

	accepted := []struct {
		kind, value, wantKind, wantNet string
	}{
		{"cidr", "192.168.0.0/16", "cidr", "192.168.0.0/16"},
		{"cidr", "2001:db8::/32", "cidr", "2001:db8::/32"},
		{"ip", "10.0.0.1:8080", "ip", "10.0.0.1/32"},
		{"ip", "[::ffff:10.1.2.4]:8080", "ip", "10.1.2.4/32"},
	}
	for _, tc := range accepted {
		ts, err := assets.AddOperatorScope(task.ID, tc.kind, tc.value, "operator")
		if err != nil {
			t.Errorf("AddOperatorScope(%q, %q): %v", tc.kind, tc.value, err)
			continue
		}
		if ts.Kind != tc.wantKind || ts.Net != tc.wantNet {
			t.Errorf("AddOperatorScope(%q, %q) stored (%q, %q), want (%q, %q)", tc.kind, tc.value, ts.Kind, ts.Net, tc.wantKind, tc.wantNet)
		}
	}
}
