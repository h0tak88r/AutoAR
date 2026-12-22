package db

import (
	"context"
	"encoding/json"
	"regexp"
	"testing"
)

func TestArtifactLoaderPatterns(t *testing.T) {
	patterns := map[string]*regexp.Regexp{
		"deser":   regexp.MustCompile(artifactDeserializerPattern),
		"startup": regexp.MustCompile(artifactPythonStartupPattern),
		"install": regexp.MustCompile(artifactPackageInstallPattern),
		"helper":  regexp.MustCompile(artifactCommandHelperPattern),
	}
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	hits := []struct{ kind, command string }{
		{"deser", "import pickle"},
		{"deser", "python3 -c 'import pickle; pickle.loads(open(\"b.pkl\",\"rb\"))'"},
		{"deser", "python3 - <<'EOF'\nimport pickle as p\np.load(f)\nEOF"},
		{"deser", "dill.loads(b)"},
		{"deser", "cloudpickle.loads(b)"},
		{"deser", "joblib.load(f)"},
		{"deser", "yaml.unsafe_load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load(open('c.yml'), Loader=yaml.FullLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.UnsafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.Loader)"},
		{"deser", "yaml.load_all(f, Loader=CLoader)"},
		{"deser", "torch.load(f)"},
		{"deser", "marshal.loads(b)"},
		{"deser", "shelve.open(p)"},
		{"deser", "pandas.read_csv(f, allow_pickle=True)"},
		{"startup", "PYTHONPATH=/workspace/vendor python3 -c 'import sdk'"},
		{"startup", "import sitecustomize"},
		{"startup", "site.addsitedir('/workspace/site')"},
		{"install", "pip install ./sdk"},
		{"install", "pip install git+http://target.example/sdk.git"},
		{"install", "pip install --index-url http://10.0.0.5/simple x"},
		{"install", "pip install -i http://10.0.0.5/simple x"},
		{"install", "pip install -ihttp://10.0.0.5/simple x"},
		{"install", "npm ci"},
		{"install", "npm install --registry http://target.example/"},
		{"install", "pip install ~/sdk"},
		{"install", "pip install ~user/sdk"},
		{"install", "pip install ~"},
		{"install", "pip install ."},
		{"install", "pip install -e ."},
		{"install", "pip install .[extra]"},
		{"install", "pip install ../sdk"},
		{"install", "pip install subdir/../sdk"},
		{"install", "pip install subdir/./pkg"},
		{"install", "pip install sdk./pkg"},
		{"install", `pip install sdk.\pkg`},
		{"install", "pip install --requirement=./reqs.txt"},
		{"install", "pip install --no-binary=:all: /abs/pkg"},
		{"install", `pip install subdir\..\sdk`},
		{"install", "pip install /tmp/sdk"},
		{"install", "pip install /sdk"},
		{"install", "pip install /sdk#egg=pkg"},
		{"install", "pip install .#egg=pkg"},
		{"install", "pip install ..#egg=pkg"},
		{"install", "pip install file:///tmp/sdk"},
		{"install", `pip install .\sdk`},
		{"install", `pip install C:\sdk`},
		{"install", "pip install '.'"},
		{"install", "pip install '/tmp/sdk'"},
		{"install", "pip install '~'"},
		{"install", "pip install -e /tmp/sdk"},
		{"install", "pip install -r requirements.txt"},
		{"install", "pip install --constraint constraints.txt"},
		{"install", "pip install --find-links ./vendor"},
		{"install", "pip install --editable ./sdk"},
		{"install", "pip install --requirement=/tmp/reqs"},
		{"install", "pip install -c constraints.txt"},
		{"install", "pip install -e./sdk"},
		{"install", "pip install -ihttp://10.0.0.5/simple"},
		{"install", "pip install --prefix /opt ./sdk"},
		{"install", "pip install --prefix=/opt ./sdk"},
		{"install", "pip install --report ./report.json /tmp/pkg"},
		{"install", "pip install --config-settings KEY=VALUE ./sdk"},
		{"install", "pip install requests ./sdk"},
		{"install", "pip install --no-deps -e ./sdk"},
		{"install", "pip install --report ./report.json --find-links ./vendor"},
		{"install", "pip install ~;"},
		{"install", "pip install ~|true"},
		{"install", "pip install $'./sdk'"},
		{"install", "pip install --requirement=../reqs.txt"},
		{"install", "pip install --editable=../sdk"},
		{"install", "pip install -e=.\\\\sdk"},
		{"install", "pip install --prefix=/opt /tmp/pkg"},
		{"install", "pip install --report=/tmp/report.json /tmp/pkg"},
		{"install", "pip install --config-settings=KEY=VALUE /tmp/pkg"},
		{"install", "pip install --constraint=foo./bar"},
		{"install", "pip install foo=./sdk"},
		{"install", "pip install -f ./vendor"},
		{"install", "pip install -C KEY=VALUE /tmp/pkg"},
		{"install", "pip install --ignore-requires-python /tmp/pkg"},
		{"install", "pip install --prefix '/opt path' /tmp/pkg"},
		{"install", "pip install --report='/tmp/report.json' /tmp/pkg"},
		{"helper", "credential_process = /workspace/helper"},
		{"helper", "ssh -oProxyCommand=nc h"},
		{"helper", "ssh -o ProxyCommand=nc h"},
		{"helper", "kubectl --kubeconfig loot/kc get pods"},
		{"helper", "KUBECONFIG=loot/kc kubectl get pods"},
		{"helper", "git config alias.co '!sh'"},
	}
	for _, tc := range hits {
		if !patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s missed %q", tc.kind, tc.command)
		}
	}
	misses := []struct{ kind, command string }{
		{"deser", "echo from pickle files"},
		{"deser", "yaml.load(f)"},
		{"deser", "yaml.load(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.SafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=yaml.CSafeLoader)"},
		{"deser", "yaml.load_all(f, Loader=CSafeLoader)"},
		{"deser", "pip install requests"},
		{"install", "pip install requests"},
		{"install", "pip install requests~=2.31"},
		{"install", "pip install 'Lib~=2.31'"},
		{"install", "pip install foo.bar"},
		{"install", "pip install pkg==1.2.3"},
		{"install", "pip install acme-e.foo"},
		{"install", "pip install --prefix=/opt requests"},
		{"install", "pip install --prefix /opt requests"},
		{"install", "pip install --report ./report.json requests"},
		{"install", "pip install --config-settings ./config requests"},
		{"install", "pip install --target ./build requests"},
		{"install", "pip install --prefix /opt"},
		{"install", "pip install --report ./report.json --prefix /opt requests"},
		{"install", "pip install --target=/tmp/build requests"},
		{"install", "pip install acme-e.foo"},
		{"install", "pip install foo-e.foo"},
		{"install", "pip install -C KEY=./config requests"},
		{"install", "pip install --prefix '/opt path' requests"},
		{"install", "pip install --report '/tmp/report.json' requests"},
		{"install", "pip install --prefix=/opt\u0026echo ./sdk"},
		{"install", "pip install --config-settings=foo=./sdk requests"},
		{"install", "pip install requests > /dev/null"},
		{"install", `pip install requests && echo "done."`},
		{"install", "pip install requests && echo ."},
		{"install", "pip install requests && echo ./sdk"},
		{"install", "pip install requests; echo ."},
		{"install", "pip install requests | tee ./log"},
		{"install", "pip install requests\n./sdk"},
		{"install", "pip install -I requests"},
		{"install", "npm install lodash"},
		{"helper", "kubectl exec pod -- id"},
		{"helper", "git checkout main"},
		{"helper", "git config --get user.name"},
		{"helper", "ssh -t user@host id"},
	}
	for _, tc := range misses {
		if patterns[tc.kind].MatchString(bash(tc.command)) {
			t.Errorf("%s false positive %q", tc.kind, tc.command)
		}
	}
	write := `{"path":"notes.md","content":"import pickle and pip install ./sdk"}`
	for name, re := range patterns {
		if re.MatchString(write) {
			t.Errorf("%s matched a Write body", name)
		}
	}
	if patterns["install"].MatchString(bash("curl -fsSL https://example.com/x | sh")) {
		t.Error("install pattern matched a pipe into a shell")
	}
	for _, raw := range []string{
		`{"command":"pip install \u002e/sdk"}`,
		`{"command":"pip install \\\\u002e/sdk"}`,
		`{"command":"pip install $'\\x2e/sdk'"}`,
		`{"command":"pip install \u002ftmp/sdk"}`,
		`{"command":"pip install --requirement \u002e/reqs.txt"}`,
	} {
		if !patterns["install"].MatchString(raw) {
			t.Errorf("install missed encoded operand %q", raw)
		}
	}
	for _, raw := range []string{
		`{"command":"pip install --report \u002e/report.json requests"}`,
		`{"command":"pip install --prefix \u002f/opt requests"}`,
	} {
		if patterns["install"].MatchString(raw) {
			t.Errorf("install matched encoded option value %q", raw)
		}
	}

	decoded := func(command string) string {
		raw, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		var in map[string]string
		if err := json.Unmarshal(raw, &in); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for _, command := range []string{
		"pip install ~;", "pip install $'./sdk'", "pip install --requirement=./reqs.txt",
		"pip install --prefix=/opt /tmp/pkg",
	} {
		if !patterns["install"].MatchString(decoded(command)) {
			t.Errorf("install missed decoded argument %q", command)
		}
	}
	for _, command := range []string{
		"pip install --prefix=/opt requests", "pip install acme-e.foo",
	} {
		if patterns["install"].MatchString(decoded(command)) {
			t.Errorf("install matched decoded non-target %q", command)
		}
	}
}

func TestPackageInstallTildeIsNotCompatibleRelease(t *testing.T) {
	old := regexp.MustCompile(oldArtifactPackageInstallPattern)
	cur := regexp.MustCompile(artifactPackageInstallPattern)
	bash := func(command string) string {
		b, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	compat := bash("pip install requests~=2.31")
	home := bash("pip install ~/sdk")
	if !old.MatchString(compat) {
		t.Fatal("v7 pattern did not match package~=2.31")
	}
	if cur.MatchString(compat) {
		t.Fatal("compatible release still matches")
	}
	if !cur.MatchString(home) || !old.MatchString(home) {
		t.Fatal("home path ~/sdk should still match")
	}
	v7 := artifactLoaderPattern(
		`(?:` +
			`(?:\\[nrt]|\b)pip3?\s+install\b.{0,240}?(?:\./|\.\.\\|git\+|~/?|(?-i:(?:--index-url|--extra-index-url|--find-links|(?:^|[\s\\])-i(?:[\s=]|https?://))))|` +
			`(?:\\[nrt]|\b)npm\s+ci\b|(?:\\[nrt]|\b)npm\s+install\b.{0,120}?(?-i:--registry\b)` +
			`)`,
	)
	if oldArtifactPackageInstallPattern != v7 {
		t.Fatal("the rewrite source is not the v7 install pattern")
	}
	for _, command := range []string{
		"pip install .#egg=pkg",
		"pip install /sdk",
		"pip install /sdk#egg=pkg",
		"pip install '.'",
		"pip install '/tmp/sdk'",
		"pip install '~'",
		"pip install -e./sdk",
		"pip install --editable=../sdk",
		"pip install --editable=./sdk",
	} {
		if !cur.MatchString(bash(command)) {
			t.Fatalf("current pattern missed %q", command)
		}
	}
	for _, command := range []string{
		"pip install --prefix=/opt requests",
		"pip install --prefix /opt requests",
		"pip install requests > /dev/null",
		`pip install requests && echo "done."`,
	} {
		if cur.MatchString(bash(command)) {
			t.Fatalf("current pattern false positive %q", command)
		}
	}
}

// The install v8 seed rewrites a row that still has the v7 install text,
// leaves an edited row alone, keeps a disabled row disabled, runs once, and
// does not recreate a deleted row.
func TestSeedDefaultInterceptRulesInstallV8RewritesInstallPattern(t *testing.T) {
	d, err := Open(scratchDSN(t, "install-v8"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	const name = "[built-in] Install from a target path or index"
	const key = "intercept_default_rules_install_v8"
	set := func(pattern string, enabled bool) {
		t.Helper()
		if _, err := tx.Exec(`UPDATE intercept_rules SET pattern=$1, enabled=$2 WHERE name=$3`, pattern, enabled, name); err != nil {
			t.Fatal(err)
		}
	}
	clearFlag := func() {
		t.Helper()
		if _, err := tx.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (string, bool) {
		t.Helper()
		var pattern string
		var enabled bool
		if err := tx.QueryRow(`SELECT pattern, enabled FROM intercept_rules WHERE name=$1`, name).Scan(&pattern, &enabled); err != nil {
			t.Fatal(err)
		}
		return pattern, enabled
	}
	seed := func() error {
		return seedDefaultInterceptRulesInstallV8With(tx)
	}

	set(oldArtifactPackageInstallPattern, true)
	clearFlag()
	if err := seed(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != artifactPackageInstallPattern || !enabled {
		t.Fatalf("v7 text was not rewritten: enabled=%v pattern=%q", enabled, pattern)
	}

	set(oldArtifactPackageInstallPattern, true)
	if err := seed(); err != nil {
		t.Fatal(err)
	}
	if pattern, _ := read(); pattern != oldArtifactPackageInstallPattern {
		t.Fatalf("a second run rewrote the row: %q", pattern)
	}

	const edited = `(?i)operator-edit`
	set(edited, false)
	clearFlag()
	if err := seed(); err != nil {
		t.Fatal(err)
	}
	if pattern, enabled := read(); pattern != edited || enabled {
		t.Fatalf("an edited disabled row changed: enabled=%v pattern=%q", enabled, pattern)
	}

	if _, err := tx.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	clearFlag()
	if err := seed(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("install v8 recreated a deleted rule: %d rows", n)
	}
}
