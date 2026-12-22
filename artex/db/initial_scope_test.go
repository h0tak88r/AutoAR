package db

import (
	"testing"
)

func TestSeedInitialGoalOperatorScopeExactHostAndGuardrails(t *testing.T) {
	d, err := Open(scratchDSN(t, "initial_goal_scope"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	as := d.Assets()

	// 1. Subdomain URL grants exact host without widening to parent or sibling domains.
	taskDom, err := d.CreateTaskWithOptions("dom seed", "Audit https://app.example.com/login", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := as.SeedInitialGoalOperatorScope(taskDom.ID, "subdomain", "app.example.com", "https://app.example.com/login", "initial target from task goal")
	if err != nil || !seeded {
		t.Fatalf("SeedInitialGoalOperatorScope subdomain: seeded=%v err=%v", seeded, err)
	}
	rows, err := as.ListTaskScope(taskDom.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Kind != "subdomain" || rows[0].Domain != "app.example.com" || rows[0].Source != "manual" || !rows[0].ApprovedByOperator {
		t.Fatalf("unexpected seeded domain scope: %+v", rows)
	}
	// Parent domain and sibling subdomain must NOT be covered by Turbo.
	for _, host := range []string{"example.com", "api.example.com", "evil.org"} {
		ts, err := as.AddAgentScope(taskDom.ID, "subdomain", host, "probe", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s): %v", host, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("host %s should remain unapproved under app.example.com grant: %+v", host, ts)
		}
	}
	// Second call is a no-op because manual scope already exists.
	if seeded2, err := as.SeedInitialGoalOperatorScope(taskDom.ID, "subdomain", "other.example.com", "https://other.example.com/", "second"); err != nil || seeded2 {
		t.Fatalf("second seed should be skipped: seeded=%v err=%v", seeded2, err)
	}

	// 2. IPv4 and IPv6 grant strictly /32 and /128; CIDRs and root_domain are rejected.
	taskIPv4, err := d.CreateTaskWithOptions("ipv4 seed", "Test http://172.22.1.189:32772", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if seeded, err := as.SeedInitialGoalOperatorScope(taskIPv4.ID, "ip", "172.22.1.189/24", "", "cidr rejected"); err != nil || seeded {
		t.Fatalf("CIDR must be rejected: seeded=%v err=%v", seeded, err)
	}
	if seeded, err := as.SeedInitialGoalOperatorScope(taskIPv4.ID, "root_domain", "example.com", "", "root_domain rejected"); err != nil || seeded {
		t.Fatalf("root_domain must be rejected: seeded=%v err=%v", seeded, err)
	}
	if seeded, err := as.SeedInitialGoalOperatorScope(taskIPv4.ID, "ip", "172.22.1.189", "http://172.22.1.189:32772", "initial target from task goal"); err != nil || !seeded {
		t.Fatalf("IPv4 seed failed: seeded=%v err=%v", seeded, err)
	}
	rows, err = as.ListTaskScope(taskIPv4.ID)
	if err != nil || len(rows) != 1 || rows[0].Kind != "ip" || rows[0].Net != "172.22.1.189/32" || rows[0].Source != "manual" || !rows[0].ApprovedByOperator {
		t.Fatalf("unexpected IPv4 seeded scope: %+v, err=%v", rows, err)
	}
	// Adjacent IP in same /24 stays unapproved in Turbo mode.
	if ts, err := as.AddAgentScope(taskIPv4.ID, "ip", "172.22.1.190", "adjacent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("adjacent IP 172.22.1.190 must stay unapproved: %+v, %v", ts, err)
	}

	taskIPv6, err := d.CreateTaskWithOptions("ipv6 seed", "Test http://[2001:4860:4860::8888]:8080/", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	if seeded, err := as.SeedInitialGoalOperatorScope(taskIPv6.ID, "ip", "2001:4860:4860::8888", "http://[2001:4860:4860::8888]:8080/", "initial target from task goal"); err != nil || !seeded {
		t.Fatalf("IPv6 seed failed: seeded=%v err=%v", seeded, err)
	}
	rows, err = as.ListTaskScope(taskIPv6.ID)
	if err != nil || len(rows) != 1 || rows[0].Kind != "ip" || rows[0].Net != "2001:4860:4860::8888/128" || rows[0].Source != "manual" || !rows[0].ApprovedByOperator {
		t.Fatalf("unexpected IPv6 seeded scope: %+v, err=%v", rows, err)
	}

	// 3. Hard-denied prefixes, loopback aliases, and zone-scoped IPv6 are refused.
	taskHard, err := d.CreateTaskWithOptions("hard deny", "goal", TaskCreateOptions{Turbo: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		kind  string
		value string
		url   string
	}{
		{"ip", "127.0.0.1", "http://127.0.0.1:8080/"},
		{"ip", "169.254.169.254", "http://169.254.169.254/latest/meta-data/"},
		{"ip", "0.0.0.0", "http://0.0.0.0/"},
		{"ip", "::1", "http://[::1]:8080/"},
		{"ip", "fe80::1", "http://[fe80::1]/"},
		{"ip", "::ffff:127.0.0.1", "http://[::ffff:127.0.0.1]/"},
		{"ip", "64:ff9b::169.254.169.254", "http://[64:ff9b::169.254.169.254]/"},
		{"subdomain", "localhost", "http://localhost:8080/"},
		{"subdomain", "sub.localhost", "http://sub.localhost:8080/"},
		{"subdomain", "*.example.com", "https://*.example.com/"},
		{"subdomain", "fe80::1%eth0", "http://[fe80::1%25eth0]/"},
	} {
		seeded, err := as.SeedInitialGoalOperatorScope(taskHard.ID, bad.kind, bad.value, bad.url, "should refuse")
		if err != nil || seeded {
			t.Fatalf("hard-denied (%s, %s) must not seed: seeded=%v err=%v", bad.kind, bad.value, seeded, err)
		}
	}
	if rows, err := as.ListTaskScope(taskHard.ID); err != nil || len(rows) != 0 {
		t.Fatalf("expected 0 scope rows after hard-deny refusals, got %+v (err=%v)", rows, err)
	}

	// 4. Task-level block rules (domain and URL) refuse the grant before insert.
	taskBlocked, err := d.CreateTaskWithOptions("blocked goal", "goal", TaskCreateOptions{
		Turbo: true,
		InterceptRules: []TaskInterceptRuleInput{
			{Enabled: true, Action: "block", Kind: "domain_suffix", Pattern: "blocked.example"},
			{Enabled: true, Action: "block", Kind: "exact_url", Pattern: "https://admin.allowed.example/secret"},
			{Enabled: true, Action: "block", Kind: "cidr", Pattern: "198.51.100.0/24"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, blocked := range []struct {
		kind  string
		value string
		url   string
	}{
		{"subdomain", "api.blocked.example", "https://api.blocked.example/"},
		{"subdomain", "admin.allowed.example", "https://admin.allowed.example/secret"},
		{"ip", "198.51.100.42", "http://198.51.100.42:8080/"},
	} {
		seeded, err := as.SeedInitialGoalOperatorScope(taskBlocked.ID, blocked.kind, blocked.value, blocked.url, "blocked")
		if err != nil || seeded {
			t.Fatalf("block-rule target (%s, %s, %s) must not seed: seeded=%v err=%v", blocked.kind, blocked.value, blocked.url, seeded, err)
		}
	}
	if rows, err := as.ListTaskScope(taskBlocked.ID); err != nil || len(rows) != 0 {
		t.Fatalf("expected 0 scope rows after block-rule refusals, got %+v (err=%v)", rows, err)
	}
}
