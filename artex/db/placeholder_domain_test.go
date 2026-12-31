package db

import (
	"fmt"
	"testing"
	"time"
)

func TestIsPlaceholderExampleDomain(t *testing.T) {
	t.Parallel()
	shouldMatch := []string{
		"example.com",
		"EXAMPLE.COM",
		"example.com.",
		"example.com...",
		"  SubDomain.Example.COM.  ",
		"subdomain.example.com",
		"a.b.c.example.com",
		"example.org",
		"api.example.org",
		"example.net",
		"sub.example.net",
		"example",
		"foo.example",
		"a.b.example",
		"*.example.com",
		"*.sub.example.org",
		".example.net",
		".example",
		"subdomain.example.com:8443",
		"example.com:443",
		"example.com:https",
		"subdomain.example.com:http-alt",
		"https://example.com:https/login",
		"https://subdomain.example.com/login",
		"HTTP://USER:PASS@API.EXAMPLE.ORG:8443/v1?x=1#frag",
		"//sub.example.net/path",
		"https://subdomain.example.com/%zz",
		"_dmarc.example.com",
		"bücher.example.com",
		"xn--bcher-kva.example.com",
		"ｅｘａｍｐｌｅ.com",
		"example\u3002com",
		"sub\uff0eexample\uff61org",
	}
	for _, raw := range shouldMatch {
		if !IsPlaceholderExampleDomain(raw) {
			t.Errorf("IsPlaceholderExampleDomain(%q) = false, want true (normalized=%q)", raw, NormalizePlaceholderHost(raw))
		}
	}

	shouldNotMatch := []string{
		"",
		"   ",
		".",
		"..",
		"com",
		"org",
		"net",
		"onsexprime.fr",
		"www.onsexprime.fr",
		"example.fr",
		"example.io",
		"example.co.uk",
		"example.test",
		"api.example.test",
		"example.invalid",
		"foo.invalid",
		"example.localhost",
		"localhost",
		"notexample.com",
		"my-example.com",
		"sub.notexample.org",
		"example.com.evil.net",
		"example.org.attacker.io",
		"example.net.company.fr",
		"*example.com",
		"127.0.0.1",
		"198.51.100.7",
		"2001:db8::1",
		"[2001:db8::1]:443",
		"https://[::1]:8080/example.com",
		"https://onsexprime.fr/example.com",
		"https://onsexprime.fr/redirect?next=https://example.com",
		"https://example.com@onsexprime.fr/",
		"https://onsexprime.fr/%zz?next=https://example.com",
		"onsexprime.fr/?next=https://example.com",
		"onsexprime.fr?next=x.example.com",
		"onsexprime.fr#x.example.com",
		"onsexprime.fr\\x.example.com",
		"foo:bar.example.com",
		"onsexprime.fr:https",
		"[2001:db8::1]:https",
		"example.com:pass@onsexprime.fr",
	}
	for _, raw := range shouldNotMatch {
		if IsPlaceholderExampleDomain(raw) {
			t.Errorf("IsPlaceholderExampleDomain(%q) = true, want false (normalized=%q)", raw, NormalizePlaceholderHost(raw))
		}
	}
}

func TestShouldRejectPlaceholderDomainFastPaths(t *testing.T) {
	t.Parallel()
	var nilStore *AssetStore
	if reject, err := nilStore.ShouldRejectPlaceholderDomain(7, "subdomain.example.com"); err != nil || reject {
		t.Fatalf("nil store: reject=%v err=%v, want false, nil", reject, err)
	}
	zeroStore := &AssetStore{}
	if reject, err := zeroStore.ShouldRejectPlaceholderDomain(7, "www.onsexprime.fr"); err != nil || reject {
		t.Fatalf("non-placeholder fast path: reject=%v err=%v, want false, nil", reject, err)
	}
	if reject, err := zeroStore.ShouldRejectPlaceholderDomain(0, "subdomain.example.com"); err != nil || reject {
		t.Fatalf("taskID=0 fast path: reject=%v err=%v, want false, nil", reject, err)
	}
}

func TestShouldRejectPlaceholderDomainPG(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "placeholder_domain")
	as := d.Assets()
	cs := d.Companies()

	check := func(name string, taskID int64, host string, want bool) {
		t.Helper()
		got, err := as.ShouldRejectPlaceholderDomain(taskID, host)
		if err != nil {
			t.Fatalf("%s (%q): unexpected err: %v", name, host, err)
		}
		if got != want {
			t.Errorf("%s (%q): got %v, want %v", name, host, got, want)
		}
	}

	// 1. Unscoped task (empty task_scope): zero false positives -> allow.
	unscoped, err := d.CreateTask("unscoped", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	check("unscoped task", unscoped.ID, "subdomain.example.com", false)
	// An unapproved auto row alone still does not trigger rejection.
	if err := as.AddAutoScope(unscoped.ID, "subdomain", "auto.other.invalid", "", ""); err != nil {
		t.Fatal(err)
	}
	check("unapproved auto only", unscoped.ID, "subdomain.example.com", false)

	// 2. Task scoped to a real target domain (like #1583 onsexprime.fr).
	realTask, err := d.CreateTask("real target", "test www.onsexprime.fr", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(realTask.ID, "subdomain", "www.onsexprime.fr", "operator target"); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"subdomain.example.com",
		"example.com",
		"https://subdomain.example.com/login",
		"api.example.org",
		"example.net",
		"foo.example",
	} {
		check("real domain task rejects placeholder", realTask.ID, host, true)
	}
	for _, host := range []string{
		"api.onsexprime.fr",
		"www.onsexprime.fr",
		"api.example.test",
		"foo.invalid",
		"notexample.com",
	} {
		check("real domain task allows non-placeholder", realTask.ID, host, false)
	}

	// 3. Task with agent-declared (goal) scope only still rejects placeholders.
	agentScoped, err := d.CreateTask("agent scoped", "test realtarget.fr", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(agentScoped.ID, "root_domain", "realtarget.fr", "goal target", "agent"); err != nil {
		t.Fatal(err)
	}
	check("agent-declared scope rejects placeholder", agentScoped.ID, "subdomain.example.com", true)

	// 4. Task with IP / CIDR / app declared scope rejects placeholders.
	ipScoped, err := d.CreateTask("ip scoped", "test 198.51.100.7", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(ipScoped.ID, "ip", "198.51.100.7", "operator ip"); err != nil {
		t.Fatal(err)
	}
	check("ip-scoped task rejects placeholder", ipScoped.ID, "subdomain.example.com", true)

	// 5. Task explicitly scoped to example.com allows example.com and its subdomains.
	exTask, err := d.CreateTask("example target", "test example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(exTask.ID, "root_domain", "example.com", "explicit example target"); err != nil {
		t.Fatal(err)
	}
	check("example-scoped allows apex", exTask.ID, "example.com", false)
	check("example-scoped allows subdomain", exTask.ID, "subdomain.example.com", false)
	check("example-only task allows sibling example.org", exTask.ID, "other.example.org", false)

	// 6. Task with BOTH a real domain and an explicit example.com allows
	// example.com but still rejects unrelated example.org.
	mixedTask, err := d.CreateTask("mixed target", "test both", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(mixedTask.ID, "root_domain", "onsexprime.fr", "real"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(mixedTask.ID, "exact_host", "app.example.com", "explicit exact"); err != nil {
		t.Fatal(err)
	}
	check("mixed task allows exact_host match", mixedTask.ID, "app.example.com", false)
	check("mixed task rejects uncovered subdomain of exact_host", mixedTask.ID, "other.example.com", true)
	check("mixed task rejects unrelated example.org", mixedTask.ID, "api.example.org", true)

	// 7. Task scoped to a company: covered company domain allows, unrelated company rejects.
	stamp := time.Now().UnixNano()
	realCoID, _, err := cs.UpsertCompany(fmt.Sprintf("RealCo-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	cs.AddScope(realCoID, []string{"realco.fr"}, "test", true)
	realCoTask, err := d.CreateTaskWithOptions("real company task", "goal", TaskCreateOptions{CompanyIDs: []int64{realCoID}})
	if err != nil {
		t.Fatal(err)
	}
	check("real company task rejects placeholder", realCoTask.ID, "subdomain.example.com", true)

	exCoID, _, err := cs.UpsertCompany(fmt.Sprintf("ExampleCo-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	cs.AddScope(exCoID, []string{"realco.fr", "example.com"}, "test", true)
	exCoTask, err := d.CreateTaskWithOptions("example company task", "goal", TaskCreateOptions{CompanyIDs: []int64{exCoID}})
	if err != nil {
		t.Fatal(err)
	}
	check("company with example.com allows subdomain.example.com", exCoTask.ID, "subdomain.example.com", false)
	check("company with realco.fr+example.com rejects example.org", exCoTask.ID, "api.example.org", true)

	// 8. Enabled task allow rules exempt matching placeholders even on a real-scoped task:
	// exact_url allows only that exact URL (not the bare host or another path), while
	// domain_suffix allows the whole covered domain without exempting unrelated example.org.
	urlAllowTask, err := d.CreateTask("exact url allow", "test onsexprime.fr", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddOperatorScope(urlAllowTask.ID, "root_domain", "onsexprime.fr", "operator target"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.CreateTaskInterceptRule(urlAllowTask.ID, "allow", "exact_url", "https://api.example.com/login", "explicit login allow", true); err != nil {
		t.Fatal(err)
	}
	check("exact_url allow exempts matching URL", urlAllowTask.ID, "https://api.example.com/login", false)
	check("exact_url allow does not exempt bare host", urlAllowTask.ID, "api.example.com", true)
	check("exact_url allow does not exempt other path", urlAllowTask.ID, "https://api.example.com/other", true)

	if _, err := as.CreateTaskInterceptRule(realTask.ID, "allow", "domain_suffix", "example.com", "explicit allow", true); err != nil {
		t.Fatal(err)
	}
	check("task allow rule exempts covered placeholder", realTask.ID, "subdomain.example.com", false)
	check("task allow rule does not exempt unrelated example.org", realTask.ID, "api.example.org", true)

	// 9. Database failure returns an error so callers fail closed.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := as.ShouldRejectPlaceholderDomain(realTask.ID, "subdomain.example.com"); err == nil {
		t.Fatal("closed DB must return an error for placeholder domain check")
	}
}
