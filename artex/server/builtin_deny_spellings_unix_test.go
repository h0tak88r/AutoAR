//go:build unix

package server

import (
	"bytes"
	"encoding/json"
	"testing"
)

// TestBuiltinDenyRulesCatchWidenedSpellings drives the real rule engine with the
// seeded built-in rules: each widened spelling is denied by the rule written
// for it (not by some other rule), the spellings that matched before still
// are, and the harmless forms next to them get no decision from that rule.
func TestBuiltinDenyRulesCatchWidenedSpellings(t *testing.T) {
	_, task, _ := planningLoopFixture(t)
	const (
		curlRule = "[built-in] curl / wget sending DELETE requests"
		killRule = "[built-in] Kill all processes"
		fwRule   = "[built-in] Flush firewall rules"
		diskRule = "[built-in] Destructive system commands"
		pyRule   = "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)"
		jsRule   = "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)"
		forkRule = "[built-in] Fork bomb"
	)
	// The input as the model writes it: > and & stay literal. json.Marshal
	// would write them as \u003e and \u0026; that form is a documented open
	// form and has its own row below.
	bash := func(cmd string) []byte {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(map[string]string{"command": cmd}); err != nil {
			t.Fatal(err)
		}
		return bytes.TrimSpace(b.Bytes())
	}
	cases := []struct {
		tool  string
		input []byte
		rule  string
		deny  bool // true: a deny from rule; false: no decision from rule
	}{
		{"Bash", bash(`curl --request=DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl --request='DELETE' https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl --request DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -X DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -d 'DELETE' https://example.com/api/items`), curlRule, false},
		{"Bash", bash(`echo "--request=DELETE"`), curlRule, false},
		{"Bash", bash(`curl -sX DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -sSX DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -fsSLX DELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -sXDELETE https://example.com/api/items/1`), curlRule, true},
		{"Bash", bash(`curl -sX "DELETE" https://example.com/api/items/1`), curlRule, true},
		// Lowercase -x is the proxy option, and -o takes the X as its file.
		{"Bash", bash(`curl -x delete-proxy:8080 http://t`), curlRule, false},
		{"Bash", bash(`curl -sx deleteproxy http://t`), curlRule, false},
		{"Bash", bash(`curl -oX DELETE http://t`), curlRule, false},

		{"Bash", bash(`kill -KILL -1`), killRule, true},
		{"Bash", bash(`kill -s KILL -1`), killRule, true},
		{"Bash", bash(`kill -SIGKILL -1`), killRule, true},
		{"Bash", bash(`kill --signal=9 -- -1`), killRule, true},
		{"Bash", bash(`kill -9 -1`), killRule, true},
		{"Bash", bash(`killall -9 nginx`), killRule, true},
		{"Bash", bash(`kill -9 -10`), killRule, false},
		{"Bash", bash(`kill -9 -1234`), killRule, false},
		{"Bash", bash(`pkill -9 -1`), killRule, false},
		{"Bash", bash(`kill -1 1234`), killRule, false},
		{"Bash", bash(`kill -9 1`), killRule, false},
		{"Bash", bash(`kill -l`), killRule, false},

		{"Bash", bash(`iptables -t nat --flush`), fwRule, true},
		{"Bash", bash(`iptables --table=nat -w 5 -F`), fwRule, true},
		{"Bash", bash(`iptables -t "nat" -F`), fwRule, true},
		{"Bash", bash(`iptables -F`), fwRule, true},
		{"Bash", bash(`nft flush ruleset`), fwRule, true},
		{"Bash", bash(`iptables -L -n`), fwRule, false},
		{"Bash", bash(`iptables -A INPUT -j ACCEPT`), fwRule, false},
		{"Bash", bash(`iptables-save`), fwRule, false},
		{"Bash", bash(`iptables -L | grep -F x`), fwRule, false},
		{"Bash", bash(`iptables --help`), fwRule, false},

		{"Bash", bash(`cat /dev/zero > /dev/sda`), diskRule, true},
		{"Bash", bash(`cat /dev/zero > /dev/nvme0n1`), diskRule, true},
		{"Bash", bash(`cat /dev/zero>/dev/sda`), diskRule, true},
		{"Bash", bash(`cat x >> /dev/vda1`), diskRule, true},
		{"Bash", bash(`cat x &> /dev/mmcblk0`), diskRule, true},
		{"Bash", bash(`cat x >| /dev/xvda`), diskRule, true},
		{"Bash", bash(`cat x 1> '/dev/hda'`), diskRule, true},
		{"Bash", bash(`ls 2>/dev/null`), diskRule, false},
		{"Bash", bash(`echo hi >/dev/stdout`), diskRule, false},
		{"Bash", bash(`echo hi >/dev/tty`), diskRule, false},
		{"Bash", bash(`echo hi >/dev/shm/x`), diskRule, false},
		{"Bash", bash(`echo hi > /dev/sdcard`), diskRule, false},
		{"Bash", bash(`ls /dev/nvme*`), diskRule, false},
		{"Bash", bash(`cat /dev/sda > disk.img`), diskRule, false},
		// Documented open forms: a writer that is not a redirect, and the >
		// JSON-escaped as json.Marshal writes it.
		{"Bash", bash(`cat /dev/zero | tee /dev/sda`), diskRule, false},
		{"Bash", []byte(`{"command":"cat /dev/zero ` + "\\" + `u003e /dev/sda"}`), diskRule, false},

		{"Bash", bash(`python3 -c 'import requests; requests.request("DELETE", "https://example.com/api/items/1")'`), pyRule, true},
		{"Bash", bash(`python3 -c "import httpx; httpx.request('DELETE', 'https://example.com/api/items/1')"`), pyRule, true},
		{"Bash", bash(`python3 -c 'import requests; requests.delete("https://example.com/api/items/1")'`), pyRule, true},
		{"Write", []byte(`{"file_path":"/tmp/del.py","content":"import requests\nrequests.request(\"DELETE\", url)\n"}`), pyRule, true},
		{"Bash", bash(`python3 -c 'import requests; requests.request("GET", "https://example.com/api/items/1")'`), pyRule, false},
		{"Write", []byte(`{"file_path":"/tmp/get.py","content":"import requests\nrequests.request(\"GET\", url)\n"}`), pyRule, false},
		// The verb as a keyword argument is the JS/generic rule's, below.
		{"Bash", bash(`python3 -c 'import requests; requests.request(method="DELETE", url="https://example.com/api/items/1")'`), pyRule, false},

		{"Bash", bash(`python3 -c 'import requests; requests.request(method="DELETE", url="https://example.com/api/items/1")'`), jsRule, true},
		{"Bash", bash(`node -e 'fetch("https://example.com/api/items/1", {method: "DELETE"})'`), jsRule, true},
		{"Bash", bash(`python3 -c 'import json; print(json.dumps({"method": "DELETE"}))'`), jsRule, true},
		{"Bash", bash(`node -e "fetch(u, {method: 'DELETE'})"`), jsRule, true},
		{"Write", []byte(`{"file_path":"/tmp/del.js","content":"fetch(u, {method: \"DELETE\"})\n"}`), jsRule, true},
		{"Write", []byte(`{"file_path":"/tmp/req.json","content":"{\"method\": \"DELETE\"}\n"}`), jsRule, true},
		{"Bash", bash(`python3 -c 'import requests; requests.request(method="GET", url="https://example.com/api/items/1")'`), jsRule, false},
		{"Bash", bash(`echo "# method DELETE is forbidden"`), jsRule, false},
		{"Bash", bash(`python3 -c 'deletemethod="x"'`), jsRule, false},
		{"Bash", bash(`python3 -c 'methods = "DELETE"'`), jsRule, false},
		{"Write", []byte(`{"file_path":"/tmp/get.js","content":"fetch(u, {method: \"GET\"})\n"}`), jsRule, false},

		// The v1 "Fork bomb" rule and "Destructive system commands" both match
		// now, at the same priority; the engine takes the lower id, the v1
		// rule. TestWidenedBuiltinDenySpellings shows the destructive rule
		// itself matches.
		{"Bash", bash(`:(){ :|:& };:`), forkRule, true},
		{"Bash", bash(`bash -c ':(){ :|:& };:'`), forkRule, true},
	}
	for _, c := range cases {
		d, ok := task.interceptor.Match(c.tool, c.input)
		got := "none"
		if ok {
			got = d.Action + " " + d.RuleName
		}
		if c.deny {
			if !ok || d.Action != "deny" || d.RuleName != c.rule {
				t.Errorf("%s %s: got %q, want deny %s", c.tool, c.input, got, c.rule)
			}
		} else if ok && d.RuleName == c.rule {
			t.Errorf("%s %s: got %q, want no decision from %s", c.tool, c.input, got, c.rule)
		}
		t.Logf("%-5s %-100s -> %s", c.tool, c.input, got)
	}
}
