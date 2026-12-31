package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

// numactl, runcon, aa-exec and chpst run the rest of their argv as a
// command under a NUMA policy, a SELinux context, an AppArmor profile or
// a changed process state. None of them was unwrapped, so a mutating
// request behind one was classified read-only: it needed no baseline,
// took no mutation lease, and its completion could be recorded as the
// read-only baseline for the host.
func TestClassifyHTTPActionNumactlRunconAaExecChpst(t *testing.T) {
	cases := []struct {
		name    string
		command string
		want    bool
	}{
		{"numactl post", `numactl curl -X POST https://api.example.test/x`, true},
		{"numactl cpunodebind post", `numactl --cpunodebind=0 curl -d a=1 https://api.example.test/x`, true},
		{"numactl membind interleave delete", `numactl -m 0 -i all curl -X DELETE https://api.example.test/x`, true},
		{"numactl physcpubind localalloc put", `numactl -C 0-3 -l curl -X PUT https://api.example.test/x`, true},
		{"numactl preferred separator patch", `numactl --preferred=1 -- curl -X PATCH https://api.example.test/x`, true},
		{"numactl shell payload post", `numactl --cpunodebind=0 sh -c 'curl -X POST https://api.example.test/x'`, true},
		{"numactl behind a wrapper", `sudo numactl --cpunodebind=0 curl -X POST https://api.example.test/x`, true},
		{"numactl inside a shell payload", `sh -c 'numactl --cpunodebind=0 curl -X POST https://api.example.test/x'`, true},
		{"runcon type post", `runcon -t httpd_t curl -X POST https://api.example.test/x`, true},
		{"runcon user role range delete", `runcon -u system_u -r system_r -l s0 curl -X DELETE https://api.example.test/x`, true},
		{"runcon compute type put", `runcon -c --type=httpd_t curl -X PUT https://api.example.test/x`, true},
		{"runcon context positional post", `runcon unconfined_u:unconfined_r:unconfined_t:s0 curl -X POST https://api.example.test/x`, true},
		{"runcon behind a wrapper", `timeout 5 runcon -t httpd_t curl -X POST https://api.example.test/x`, true},
		{"aa-exec profile post", `aa-exec -p /usr/bin/curl curl -X POST https://api.example.test/x`, true},
		{"aa-exec profile separator delete", `aa-exec --profile=unconfined -- curl -X DELETE https://api.example.test/x`, true},
		{"aa-exec bare post", `aa-exec curl -d a=1 https://api.example.test/x`, true},
		{"chpst user post", `chpst -u www-data curl -X POST https://api.example.test/x`, true},
		{"chpst envdir limit delete", `chpst -e /etc/env -m 1048576 curl -X DELETE https://api.example.test/x`, true},
		{"chpst root put", `chpst -/ /srv/root curl -X PUT https://api.example.test/x`, true},
		{"chpst behind a wrapper", `sudo chpst -u www-data curl -X POST https://api.example.test/x`, true},
		{"numactl preferred many post", `numactl -P 0 curl -X POST https://api.example.test/x`, true},
		{"runcon separator context positional post", `runcon -- ctx:a:b curl -X POST https://api.example.test/x`, true},
		{"aa-exec verbose immediate namespace post", `aa-exec -v -i -n ns -p unconfined curl -X POST https://api.example.test/x`, true},
		{"aa-exec long verbose namespace delete", `aa-exec --verbose --immediate --namespace=ns --profile=unconfined curl -X DELETE https://api.example.test/x`, true},
		{"chpst argv0 post", `chpst -b worker curl -X POST https://api.example.test/x`, true},
		{"chpst chdir lock delete", `chpst -C /tmp -L /tmp/lock curl -X DELETE https://api.example.test/x`, true},
		{"numactl c post", `numactl -c 0 curl -X POST https://api.example.test/x`, true},
		{"numactl w post", `numactl -w 0 curl -X POST https://api.example.test/x`, true},
		{"runcon abbreviated type post", `runcon --ty=httpd_t curl -X POST https://api.example.test/x`, true},
		{"runcon abbreviated type separate post", `runcon --ty httpd_t curl -X POST https://api.example.test/x`, true},
		{"runcon ambiguous r colon command post", `runcon --r=system_r ./a:b:c curl -X POST https://api.example.test/x`, true},
		{"numactl read-only command", `numactl --cpunodebind=0 curl https://api.example.test/x`, false},
		{"numactl show runs no command", `numactl --show`, false},
		{"numactl hardware runs no command", `numactl --hardware`, false},
		{"numactl printed payload", `numactl --cpunodebind=0 echo curl -X POST https://api.example.test/x`, false},
		{"numactl mentioned as text", `echo 'numactl curl -X POST https://api.example.test/x'`, false},
		{"runcon read-only command", `runcon -t httpd_t curl https://api.example.test/x`, false},
		{"runcon printed payload", `runcon -t httpd_t echo curl -X POST https://api.example.test/x`, false},
		{"aa-exec read-only command", `aa-exec -p unconfined curl https://api.example.test/x`, false},
		{"aa-exec printed payload", `aa-exec echo curl -X POST https://api.example.test/x`, false},
		{"chpst read-only command", `chpst -u www-data curl https://api.example.test/x`, false},
		{"chpst printed payload", `chpst -u www-data echo curl -X POST https://api.example.test/x`, false},
		{"numactl preferred many printed payload", `numactl -P0 echo curl -X POST https://api.example.test/x`, false},
		{"numactl balancing hardware printed payload", `numactl -bH echo curl -X POST https://api.example.test/x`, false},
		{"runcon type colon command printed payload", `runcon -t httpd_t ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon compute colon command printed payload", `runcon -c ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon long type colon command printed payload", `runcon --type=httpd_t ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"aa-exec verbose printed payload", `aa-exec -v echo curl -X POST https://api.example.test/x`, false},
		{"aa-exec long verbose printed payload", `aa-exec --verbose echo curl -X POST https://api.example.test/x`, false},
		{"aa-exec immediate printed payload", `aa-exec -i echo curl -X POST https://api.example.test/x`, false},
		{"aa-exec namespace printed payload", `aa-exec -n ns echo curl -X POST https://api.example.test/x`, false},
		{"chpst argv0 printed payload", `chpst -b curl echo -X POST https://api.example.test/x`, false},
		{"chpst chdir printed payload", `chpst -C/tmp echo curl -X POST https://api.example.test/x`, false},
		{"chpst lock printed payload", `chpst -L /tmp/lock echo curl -X POST https://api.example.test/x`, false},
		{"numactl c printed payload", `numactl -c0 echo curl -X POST https://api.example.test/x`, false},
		{"numactl w printed payload", `numactl -w0 echo curl -X POST https://api.example.test/x`, false},
		{"numactl shared memory file runs no command", `numactl --length 4096 --file /tmp/shared-memory --dump curl -X POST https://api.example.test/x`, false},
		{"numactl shared memory shm runs no command", `numactl --length 4096 --shm /tmp/shared-memory --dump curl -X POST https://api.example.test/x`, false},
		{"runcon abbreviated type colon command printed payload", `runcon --ty=httpd_t ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon abbreviated type separate colon command printed payload", `runcon --ty httpd_t ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon abbreviated role colon command printed payload", `runcon --ro=system_r ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon abbreviated range colon command printed payload", `runcon --ra=s0 ./a:b:c curl -X POST https://api.example.test/x`, false},
		{"runcon abbreviated compute colon command printed payload", `runcon --comp ./a:b:c curl -X POST https://api.example.test/x`, false},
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
