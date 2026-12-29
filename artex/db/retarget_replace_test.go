package db

import "testing"

func TestReplaceHostCaseInsensitiveMatchesWholeHostOnly(t *testing.T) {
	t.Parallel()
	cases := []struct{ text, old, new, want string }{
		{"http://10.0.0.1/ and http://10.0.0.10/", "10.0.0.1", "10.0.0.5", "http://10.0.0.5/ and http://10.0.0.10/"},
		{"notexample.com and Example.com:8080", "example.com", "new.com", "notexample.com and new.com:8080"},
		{"example.com.evil.net", "example.com", "new.com", "example.com.evil.net"},
		{"api.example.com, then example.com.", "example.com", "new.com", "api.new.com, then new.com."},
		{"1.10.0.0.1 and (10.0.0.1)", "10.0.0.1", "10.0.0.5", "1.10.0.0.1 and (10.0.0.5)"},
		{"http://[fe80::1]:80/ and fe80::1:5", "fe80::1", "fe80::2", "http://[fe80::2]:80/ and fe80::1:5"},
		{"2001:db8::1", "db8::1", "db8::2", "2001:db8::1"},
		{"see example.com", "example.com", "a$1b", "see a$1b"},
		{"test.test.test and a.test.test.test", "test.test", "new.com", "test.new.com and a.test.new.com"},
		{"target fe80::1: scan", "fe80::1", "fe80::2", "target fe80::2: scan"},
		{"node:fe80::1 and fe80::1:dead-end", "fe80::1", "fe80::2", "node:fe80::2 and fe80::2:dead-end"},
		{"2001:fe80::1 and fe80::1:5: scan", "fe80::1", "fe80::2", "2001:fe80::1 and fe80::1:5: scan"},
		{"id 12345:fe80::1", "fe80::1", "fe80::2", "id 12345:fe80::2"},
	}
	for _, c := range cases {
		got, _ := replaceHostCaseInsensitive(c.text, c.old, c.new)
		if got != c.want {
			t.Errorf("replace(%q, %q→%q) = %q, want %q", c.text, c.old, c.new, got, c.want)
		}
	}
	if _, ok := replaceHostCaseInsensitive("http://10.0.0.10/", "10.0.0.1", "10.0.0.5"); ok {
		t.Errorf("a longer host reported as replaced")
	}
}

func TestRetargetGoalSuffixMatchesWholeHostOnly(t *testing.T) {
	t.Parallel()
	cases := []struct{ goal, want string }{
		{"scan 10.0.0.9", "scan 10.0.0.1"},
		{"scan 10.0.0.10", "scan 10.0.0.10 [Target: http://10.0.0.1/]"},
		{"scan 10.0.0.1 too", "scan 10.0.0.1 too"},
		{"scan the app", "scan the app [Target: http://10.0.0.1/]"},
	}
	for _, c := range cases {
		if got := retargetGoal(c.goal, "10.0.0.9", "10.0.0.1", "http://10.0.0.1/"); got != c.want {
			t.Errorf("retargetGoal(%q) = %q, want %q", c.goal, got, c.want)
		}
	}
}
