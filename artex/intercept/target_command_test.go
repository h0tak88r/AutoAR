package intercept

import "testing"

// Request body data names no connection: a URL-shaped value inside it is sent
// to the destination, so the gate must not ask for an approval for it. Real
// destinations on the same command line stay targets.
func TestExtractTargetsSkipsRequestBodyData(t *testing.T) {
	t.Parallel()
	api := Target{TargetDomain, "api.example.com", 443}
	plain := Target{TargetDomain, "app.example.com", 80}
	proxy := Target{TargetDomain, "proxy.example.com", 8080}

	for _, c := range []struct {
		name string
		cmd  string
		want []Target
	}{
		{
			"curl body data",
			`curl -s -X POST https://api.example.com/v1/items -d 'next=https://callback.example.com/done'`,
			[]Target{api},
		},
		{
			"curl json body",
			`curl -s -X POST https://api.example.com/v1/items -H 'Content-Type: application/json' -d '{"redirect":"https://callback.example.com/"}'`,
			[]Target{api},
		},
		{
			"curl long data and url query with equals",
			`curl -s --data-urlencode=redirect=https://callback.example.com/ --url-query=next=https://other.example.com/ https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl separate long data",
			`curl -s --data redirect=https://callback.example.com/ https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl attached short option",
			`curl -s -d'https://callback.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl short option cluster",
			`curl -sSd '{"url":"https://callback.example.com/"}' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl json and form",
			`curl -s --json '{"url":"https://callback.example.com/"}' -F 'url=https://other.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"curl proxy stays a target",
			`curl -s -x http://proxy.example.com:8080 -d 'next=https://callback.example.com/' https://api.example.com/`,
			[]Target{proxy, api},
		},
		{
			"curl long proxy stays a target",
			`curl -s --proxy http://proxy.example.com:8080 --data 'next=https://callback.example.com/' https://api.example.com/`,
			[]Target{proxy, api},
		},
		{
			"curl proxy in a short option cluster stays a target",
			`curl -sx http://proxy.example.com:8080 -d 'next=https://callback.example.com/' https://api.example.com/`,
			[]Target{proxy, api},
		},
		{
			"curl header value stays a target",
			`curl -s -H 'X-Origin: https://other.example.com/' https://api.example.com/`,
			[]Target{{TargetDomain, "other.example.com", 443}, api},
		},
		{
			"curl second url stays a target",
			`curl -s -d 'next=https://callback.example.com/' https://api.example.com/ http://app.example.com/`,
			[]Target{api, plain},
		},
		{
			"curl end of options keeps a url",
			`curl -s -d 'next=https://callback.example.com/' -- https://api.example.com/`,
			[]Target{api},
		},
		{
			"wget post data",
			`wget -q -O out.html --post-data='url=https://callback.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"wget separate post data",
			`wget -q --post-data 'url=https://callback.example.com/' https://api.example.com/`,
			[]Target{api},
		},
		{
			"wget body data",
			`wget -q --body-data 'url=https://callback.example.com/' --body-file body.txt https://api.example.com/`,
			[]Target{api},
		},
	} {
		wantTargets(t, "Bash "+c.name, targetsOf("Bash", command(c.cmd)), c.want...)
		wantTargets(t, "shell_open "+c.name, targetsOf("shell_open", command(c.cmd)), c.want...)
		wantTargets(t, "Monitor "+c.name, targetsOf("Monitor", command(c.cmd)), c.want...)
		wantTargets(t, "shell_send "+c.name, targetsOf("shell_send", map[string]string{"text": c.cmd + "\n"}), c.want...)
	}
}

// A data flag used as the value of another option is not a data flag: the
// option parser must consume that value, and the URL after it stays a target.
// The same fail-closed rule covers end-of-options, script-like program names,
// unknown options and non-literal words outside a proven data-value slot.
func TestExtractTargetsCurlWgetOptionFailClosed(t *testing.T) {
	t.Parallel()
	evil := Target{TargetDomain, "evil.example.com", 443}
	api := Target{TargetDomain, "api.example.com", 443}
	ua := Target{TargetDomain, "ua.example.com", 443}

	for _, c := range []struct {
		name string
		cmd  string
		want []Target
	}{
		{"curl -A consumes -d", `curl -A -d https://evil.example.com/`, []Target{evil}},
		{"curl -H consumes -d", `curl -H -d https://evil.example.com/`, []Target{evil}},
		{"curl -o consumes -d", `curl -o -d https://evil.example.com/`, []Target{evil}},
		{"curl long user-agent consumes data", `curl --user-agent --data https://evil.example.com/`, []Target{evil}},
		{"wget -O consumes post-data", `wget -O --post-data https://evil.example.com/`, []Target{evil}},
		{"wget long user-agent consumes post-data", `wget --user-agent --post-data https://evil.example.com/`, []Target{evil}},
		{"curl end of options", `curl -- -d https://evil.example.com/`, []Target{evil}},
		{"wget end of options", `wget -- --post-data https://evil.example.com/`, []Target{evil}},
		{"curl script suffix falls back", `./curl.sh -d https://evil.example.com/`, []Target{evil}},
		{"curl python suffix falls back", `./curl.py -d https://evil.example.com/`, []Target{evil}},
		{"curl glob outside data slot falls back", `curl -s * -d https://evil.example.com/`, []Target{evil}},
		{"curl unknown option falls back", `curl --unknown -d https://evil.example.com/`, []Target{evil}},
		{"curl non-literal header value falls back", `curl -H * -d https://evil.example.com/`, []Target{evil}},
		{"curl uppercase program falls back", `Curl -d https://evil.example.com/`, []Target{evil}},
		{"curl.exe exact basename skips data", `./curl.exe -d https://callback.example.com/ https://api.example.com/`, []Target{api}},
		{"wget.exe exact basename skips data", `./wget.exe --post-data 'url=https://callback.example.com/' https://api.example.com/`, []Target{api}},
		{"curl user-agent value stays a target", `curl -A https://ua.example.com/ -d https://callback.example.com/ https://api.example.com/`, []Target{ua, api}},
	} {
		wantTargets(t, "Bash "+c.name, targetsOf("Bash", command(c.cmd)), c.want...)
	}
}

// A command line that is not one simple command, such as a pipeline or a list,
// or that uses an expansion, keeps the conservative scan: a URL-shaped value
// in it still reaches the gate.
func TestExtractTargetsRequestBodyDataFallback(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		cmd  string
		want []Target
	}{
		{
			"pipeline",
			`curl -s -d 'next=https://callback.example.com/' https://api.example.com/ | jq .`,
			[]Target{{TargetDomain, "callback.example.com", 443}, {TargetDomain, "api.example.com", 443}},
		},
		{
			"list",
			`curl -s -d 'next=https://callback.example.com/' https://api.example.com/ && echo done`,
			[]Target{{TargetDomain, "callback.example.com", 443}, {TargetDomain, "api.example.com", 443}},
		},
		{
			"expansion",
			`curl -s -d "next=$NEXT" https://api.example.com/`,
			[]Target{{TargetDomain, "api.example.com", 443}},
		},
		{
			"wrapper program",
			`sudo curl -s -d 'next=https://callback.example.com/' https://api.example.com/`,
			[]Target{{TargetDomain, "callback.example.com", 443}, {TargetDomain, "api.example.com", 443}},
		},
	} {
		wantTargets(t, c.name, targetsOf("Bash", command(c.cmd)), c.want...)
	}
}
