package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// gosu and su-exec run the command after their user-spec, and the
// daemontools chain utilities (setuidgid, envuidgid, envdir, softlimit,
// setlock and pgrphack, the counterparts of the chpst modes already
// unwrapped) run the rest of their argv after an account, a directory,
// resource limits or a lock file. None of them was unwrapped, so a
// mutating request behind one was classified read-only: it needed no
// baseline, took no mutation lease, and its completion could be
// recorded as the read-only baseline for the host.
func TestClassifyHTTPActionGosuSuExecDaemontools(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"gosu post", `gosu www-data curl -X POST https://api.example.test/x`, true},
		{"gosu user group data", `gosu nobody:root curl -d a=1 https://api.example.test/x`, true},
		{"gosu numeric shell payload", `gosu 1000:1 sh -c 'curl -X DELETE https://api.example.test/x'`, true},
		{"gosu behind a wrapper", `sudo gosu www-data curl -X POST https://api.example.test/x`, true},
		{"gosu inside a shell payload", `sh -c 'gosu www-data curl -X POST https://api.example.test/x'`, true},
		{"su-exec delete", `su-exec www-data curl -X DELETE https://api.example.test/x`, true},
		{"su-exec numeric put", `su-exec 1000:2000 curl -X PUT https://api.example.test/x`, true},
		{"setuidgid post", `setuidgid www-data curl -X POST https://api.example.test/x`, true},
		{"envuidgid patch", `envuidgid www-data curl -X PATCH https://api.example.test/x`, true},
		{"envdir post", `envdir ./env curl -X POST https://api.example.test/x`, true},
		{"softlimit memory post", `softlimit -m 1048576 curl -X POST https://api.example.test/x`, true},
		{"softlimit attached delete", `softlimit -m1048576 -o256 curl -X DELETE https://api.example.test/x`, true},
		{"softlimit several limits put", `softlimit -a 1048576 -c 0 -d 1048576 -f 1048576 -l 1048576 -p 64 -r 1048576 -s 1048576 -t 60 curl -X PUT https://api.example.test/x`, true},
		{"setlock post", `setlock /tmp/app.lock curl -X POST https://api.example.test/x`, true},
		{"setlock nonblocking delete", `setlock -n /tmp/app.lock curl -X DELETE https://api.example.test/x`, true},
		{"setlock clustered patch", `setlock -nX /tmp/app.lock curl -X PATCH https://api.example.test/x`, true},
		{"pgrphack post", `pgrphack curl -X POST https://api.example.test/x`, true},
		{"daemontools chain post", `softlimit -m 1048576 setuidgid www-data curl -X POST https://api.example.test/x`, true},
		{"envdir setlock chain delete", `envdir ./env setlock -n /tmp/app.lock curl -X DELETE https://api.example.test/x`, true},
		{"gosu read-only command", `gosu www-data curl https://api.example.test/x`, false},
		{"gosu printed payload", `gosu www-data echo curl -X POST https://api.example.test/x`, false},
		{"gosu user named like a client", `gosu curl echo -X POST https://api.example.test/x`, false},
		{"gosu help runs no command", `gosu --help curl -X POST https://api.example.test/x`, false},
		{"gosu version runs no command", `gosu --version curl -X POST https://api.example.test/x`, false},
		{"gosu short version runs no command", `gosu -v www-data curl -X POST https://api.example.test/x`, false},
		{"gosu mentioned as text", `echo 'gosu www-data curl -X POST https://api.example.test/x'`, false},
		{"su-exec read-only command", `su-exec www-data curl https://api.example.test/x`, false},
		{"su-exec printed payload", `su-exec www-data echo curl -X POST https://api.example.test/x`, false},
		{"su-exec dash zero printed payload", `su-exec -0 echo curl -X POST https://api.example.test/x`, false},
		{"su-exec zero printed payload", `su-exec 0 echo curl -X POST https://api.example.test/x`, false},
		{"su-exec dash zero post", `su-exec -0 curl -X POST https://api.example.test/x`, true},
		{"su-exec zero post", `su-exec 0 curl -X POST https://api.example.test/x`, true},
		{"gosu dash zero printed payload", `gosu -0 echo curl -X POST https://api.example.test/x`, false},
		{"gosu zero printed payload", `gosu 0 echo curl -X POST https://api.example.test/x`, false},
		{"gosu dash zero post", `gosu -0 curl -X POST https://api.example.test/x`, true},
		{"setuidgid printed payload", `setuidgid www-data echo curl -X POST https://api.example.test/x`, false},
		{"setuidgid dash account printed payload", `setuidgid -x echo curl -X POST https://api.example.test/x`, false},
		{"envuidgid printed payload", `envuidgid www-data echo curl -X POST https://api.example.test/x`, false},
		{"envuidgid dash account printed payload", `envuidgid -x echo curl -X POST https://api.example.test/x`, false},
		{"envdir printed payload", `envdir ./env echo curl -X POST https://api.example.test/x`, false},
		{"envdir directory named like a client", `envdir curl echo -X POST https://api.example.test/x`, false},
		{"envdir dashdash directory printed payload", `envdir -- echo curl -X POST https://api.example.test/x`, false},
		{"envdir dash directory printed payload", `envdir -x echo curl -X POST https://api.example.test/x`, false},
		{"envdir help directory printed payload", `envdir --help echo curl -X POST https://api.example.test/x`, false},
		{"envdir dashdash directory post", `envdir -- curl -X POST https://api.example.test/x`, true},
		{"envdir bare dash directory post", `envdir - curl -X POST https://api.example.test/x`, true},
		{"softlimit read-only command", `softlimit -m 1048576 curl https://api.example.test/x`, false},
		{"softlimit printed payload", `softlimit -m 1048576 echo curl -X POST https://api.example.test/x`, false},
		{"softlimit limit value named like a client", `softlimit -m curl echo -X POST https://api.example.test/x`, false},
		{"setlock read-only command", `setlock -n /tmp/app.lock curl https://api.example.test/x`, false},
		{"setlock printed payload", `setlock -n /tmp/app.lock echo curl -X POST https://api.example.test/x`, false},
		{"setlock lock file named like a client", `setlock curl echo -X POST https://api.example.test/x`, false},
		{"pgrphack printed payload", `pgrphack echo curl -X POST https://api.example.test/x`, false},
		{"pgrphack dash command printed payload", `pgrphack -x echo curl -X POST https://api.example.test/x`, false},
		{"gosu no command", `gosu www-data`, false},
		{"softlimit no command", `softlimit -m 1048576`, false},
		{"setlock no command", `setlock -n /tmp/app.lock`, false},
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
	// The same unwrapping feeds argv deny rules: a gosu version
	// invocation, a su-exec dash-led user-spec with echo as its
	// command and an envdir directory named -- run no curl, so
	// none matches a curl deny rule, while su-exec with that
	// user-spec and envdir with that directory, each with curl
	// as the command, still do.
	for _, tc := range []struct {
		name    string
		command string
		want    bool
	}{
		{"gosu short version deny", `gosu -v www-data curl -X POST https://api.example.test/x`, false},
		{"su-exec dash zero printed payload deny", `su-exec -0 echo curl -X POST https://api.example.test/x`, false},
		{"su-exec zero printed payload deny", `su-exec 0 echo curl -X POST https://api.example.test/x`, false},
		{"su-exec dash zero curl deny", `su-exec -0 curl -X POST https://api.example.test/x`, true},
		{"envdir dashdash directory deny", `envdir -- echo curl -X POST https://api.example.test/x`, false},
		{"envdir dashdash directory curl deny", `envdir -- curl -X POST https://api.example.test/x`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, matched := matchSingleArgvRule("deny", `["curl"]`, "Bash", bashInput(tc.command))
			if matched != tc.want {
				t.Fatalf("curl deny matched = %v, want %v for %q", matched, tc.want, tc.command)
			}
		})
	}
}
