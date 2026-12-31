package intercept

import "testing"

// A forwarding or referer header value is data sent to the destination, not a
// destination the client connects to. The gate must not ask for an approval
// for it (#1196: curl -H 'X-Forwarded-For: 127.0.0.1' opened a request for
// 127.0.0.1). The real destination, a proxy, and routing headers such as Host
// stay targets.
func TestExtractTargetsSkipsNonRoutingHeaderValues(t *testing.T) {
	t.Parallel()
	api := Target{TargetDomain, "api.example.com", 443}
	loop := Target{TargetIP, "127.0.0.1", 0}

	for _, c := range []struct {
		name string
		cmd  string
		want []Target
	}{
		{
			"curl forwarded for loopback",
			`curl -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl forwarded headers and referer",
			`curl -s -H 'X-Real-IP: 10.0.0.9' -H 'Forwarded: for=192.0.2.1;host=internal.example.com' -e https://referer.example.com/page https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl long header with equals and origin",
			`curl --header='X-Forwarded-Host: internal.example.com' -H 'Origin: https://origin.example.com' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl attached header in cluster",
			`curl -sH'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api},
		},
		{
			"wget header and referer",
			`wget -q --header='X-Forwarded-For: 127.0.0.1' --referer=https://referer.example.com/ https://api.example.com/`,
			[]Target{api},
		},
		{
			"header and body values both skipped",
			`curl -H 'X-Forwarded-For: 127.0.0.1' -d 'next=https://callback.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl max-redirs and origin",
			`curl -s --max-redirs 0 -H 'Origin: https://origin.example.com' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl output control flags and forwarded for",
			`curl --no-progress-meter --fail-with-body -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl remote time and long get",
			`curl -R --get -H 'Referer: https://referer.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"host header stays a target",
			`curl -H 'X-Forwarded-For: 127.0.0.1' -H 'Host: 192.168.1.1' https://api.example.com/`,
			[]Target{api, {TargetIP, "192.168.1.1", 0}},
		},
		{
			"proxy stays a target",
			`curl -x http://proxy.example.com:8080 -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{{TargetDomain, "proxy.example.com", 8080}, api},
		},
		{
			"loopback destination stays a target",
			`curl -H 'X-Forwarded-For: 10.0.0.9' http://127.0.0.1:8080/`,
			[]Target{{TargetIP, "127.0.0.1", 8080}},
		},
		{
			"unknown header stays a target",
			`curl -H 'X-Custom-Target: https://other.example.com/' https://api.example.com/`,
			[]Target{{TargetDomain, "other.example.com", 443}, api},
		},
		{
			"end of options keeps operands",
			`curl -- -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api, loop},
		},
		{
			"header flag as another option value",
			`curl -A -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api, loop},
		},
		{
			"unknown option falls back to full scan",
			`curl --not-a-real-option -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api, loop},
		},
		{
			"pipeline falls back to full scan",
			`curl -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/ | jq .`,
			[]Target{api, loop},
		},
		{
			"expansion falls back to full scan",
			`curl -H 'X-Forwarded-For: 127.0.0.1' "$URL"`,
			[]Target{loop},
		},
		{
			"header value with a line break stays scanned",
			"curl -H 'X-Forwarded-For: 127.0.0.1\rHost: 192.168.1.1' https://api.example.com/",
			[]Target{api, loop, {TargetIP, "192.168.1.1", 0}},
		},
		{
			"attached referer and path program",
			`/usr/bin/curl -ehttps://referer.example.com/ -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api},
		},
		{
			"script program name falls back to full scan",
			`./curl.sh -H 'X-Forwarded-For: 127.0.0.1' https://api.example.com/`,
			[]Target{api, loop},
		},
	} {
		wantTargets(t, "Bash "+c.name, targetsOf("Bash", command(c.cmd)), c.want...)
		wantTargets(t, "shell_open "+c.name, targetsOf("shell_open", command(c.cmd)), c.want...)
		wantTargets(t, "Monitor "+c.name, targetsOf("Monitor", command(c.cmd)), c.want...)
		wantTargets(t, "shell_send "+c.name, targetsOf("shell_send", map[string]string{"text": c.cmd + "\n"}), c.want...)
	}
}
