package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// xvfb-run, dbus-run-session, eatmydata, chronic and faketime run the
// rest of their argv as a command: in a virtual X server, a private
// session bus, with fsync disabled, with output held back unless the
// command fails, or under a faked clock. None of them was unwrapped,
// so a mutating request behind one was classified read-only: it needed
// no baseline, took no mutation lease, and its completion could be
// recorded as the read-only baseline for the host.
func TestClassifyHTTPActionXvfbRunDbusEatmydataChronicFaketime(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"xvfb-run post", `xvfb-run curl -X POST https://api.example.test/x`, true},
		{"xvfb-run auto servernum delete", `xvfb-run -a curl -X DELETE https://api.example.test/x`, true},
		{"xvfb-run server args put", `xvfb-run -n 99 -s "-screen 0 1280x1024x24" curl -X PUT https://api.example.test/x`, true},
		{"xvfb-run auth file patch", `xvfb-run --auth-file=/tmp/xauth --server-num=100 curl -X PATCH https://api.example.test/x`, true},
		{"xvfb-run shell payload post", `xvfb-run -a sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"dbus-run-session post", `dbus-run-session -- curl -X POST https://api.example.test/x`, true},
		{"dbus-run-session bare delete", `dbus-run-session curl -X DELETE https://api.example.test/x`, true},
		{"dbus-run-session config put", `dbus-run-session --config-file=/tmp/session.conf -- curl -X PUT https://api.example.test/x`, true},
		{"eatmydata post", `eatmydata curl -X POST https://api.example.test/x`, true},
		{"eatmydata separator delete", `eatmydata -- curl -X DELETE https://api.example.test/x`, true},
		{"chronic post", `chronic curl -X POST https://api.example.test/x`, true},
		{"chronic verbose delete", `chronic -v curl -d a=1 https://api.example.test/x`, true},
		{"faketime post", `faketime '2026-01-01 00:00:00' curl -X POST https://api.example.test/x`, true},
		{"faketime relative delete", `faketime -2d curl -X DELETE https://api.example.test/x`, true},
		{"faketime advanced format put", `faketime -f '+2d' curl -X PUT https://api.example.test/x`, true},
		{"faketime multithreaded delete", `faketime -m '2026-01-01' curl -X DELETE https://api.example.test/x`, true},
		{"faketime one digit negative post", `faketime -1 curl -X POST https://api.example.test/x`, true},
		{"faketime fractional negative post", `faketime -f '-.5' curl -X POST https://api.example.test/x`, true},
		{"faketime freeze patch", `faketime --freeze 'last friday' curl -X PATCH https://api.example.test/x`, true},
		{"faketime date prog post", `faketime --date-prog /bin/date '2026-01-01' curl -X POST https://api.example.test/x`, true},
		{"xvfb-run behind a wrapper", `timeout 5 xvfb-run -a curl -X POST https://api.example.test/x`, true},
		{"eatmydata inside a shell payload", `sh -c 'eatmydata curl -X POST https://api.example.test/x'`, true},
		{"xvfb-run read-only command", `xvfb-run -a curl https://api.example.test/x`, false},
		{"xvfb-run help", `xvfb-run --help`, false},
		{"xvfb-run printed payload", `xvfb-run echo curl -X POST https://api.example.test/x`, false},
		{"dbus-run-session read-only command", `dbus-run-session -- curl https://api.example.test/x`, false},
		{"dbus-run-session printed payload", `dbus-run-session echo curl -X POST https://api.example.test/x`, false},
		{"eatmydata read-only command", `eatmydata curl https://api.example.test/x`, false},
		{"eatmydata printed payload", `eatmydata echo curl -X POST https://api.example.test/x`, false},
		{"chronic read-only command", `chronic curl https://api.example.test/x`, false},
		{"chronic printed payload", `chronic echo curl -X POST https://api.example.test/x`, false},
		{"faketime read-only command", `faketime '2026-01-01' curl https://api.example.test/x`, false},
		{"faketime printed payload", `faketime '2026-01-01' echo curl -X POST https://api.example.test/x`, false},
		{"faketime advanced format printed payload", `faketime -f '+2d' echo curl -X POST https://api.example.test/x`, false},
		{"faketime multithreaded printed payload", `faketime -m '2026-01-01' echo curl -X POST https://api.example.test/x`, false},
		{"faketime one digit negative printed payload", `faketime -1 echo curl -X POST https://api.example.test/x`, false},
		{"faketime fractional negative printed payload", `faketime -f '-.5' echo curl -X POST https://api.example.test/x`, false},
		{"mentioned as text", `echo 'xvfb-run curl -X POST https://api.example.test/x'`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts, mutating := ClassifyHTTPAction("Bash", json.RawMessage(`{}`), tc.command, "")
			if mutating != tc.want {
				t.Fatalf("mutating = %v, want %v for %q", mutating, tc.want, tc.command)
			}
			if tc.want && !slices.Contains(hosts, "api.example.test") {
				t.Fatalf("hosts = %v, want api.example.test for %q", hosts, tc.command)
			}
		})
	}
}

// The approval prompt must name the same destination the classifier
// sees: unwrapping stops at these launchers, so the prompt fell back
// to unknown-destination wording for a plain wrapped curl.
func TestShellConnectionDestinationBehindXvfbRunWrappers(t *testing.T) {
	for _, command := range []string{
		`xvfb-run -a curl -X POST https://api.example.test/x`,
		`dbus-run-session -- curl -X POST https://api.example.test/x`,
		`eatmydata curl -X POST https://api.example.test/x`,
		`chronic -v curl -X POST https://api.example.test/x`,
		`faketime -2d curl -X POST https://api.example.test/x`,
		`faketime -1 curl -X POST https://api.example.test/x`,
		`faketime -f '+2d' curl -X POST https://api.example.test/x`,
		`faketime -f '-.5' curl -X POST https://api.example.test/x`,
	} {
		got := shellConnectionDestination(command, promptRequest("api.example.test", 443))
		if !got.flagged || got.indeterminate {
			t.Fatalf("flagged=%v indeterminate=%v for %q, want flagged destination", got.flagged, got.indeterminate, command)
		}
	}
}
