package subdomains

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"gopkg.in/yaml.v3"
)

// subfinderPinnedVersion is only used in failure messages, so a stale value
// cannot break anything — it just names the tag to go read when this fails.
const subfinderPinnedVersion = "v2.17.0"

// providerEnvVars is every environment variable generateSubfinderConfigFromEnv
// inspects. Tests blank all of them first so the generated config depends only
// on what each test sets — never on the developer's real environment.
var providerEnvVars = []string{
	"GITHUB_TOKEN", "SECURITYTRAILS_API_KEY", "VIRUSTOTAL_API_KEY",
	"BEVIGIL_API_KEY",
	"URLSCAN_API_KEY",
	"CERTSPOTTER_API_KEY", "CHAOS_API_KEY", "FOFA_EMAIL", "FOFA_KEY",
	"FULLHUNT_API_KEY", "INTELX_API_KEY", "INTELX_HOST", "QUAKE_API_KEY",
	"THREATBOOK_API_KEY", "WHOISXMLAPI_API_KEY",
	"ZOOMEYEAPI_API_KEY", "SHODAN_API_KEYS",
	"SHODAN_API_KEY",
}

// isolateAPIKeys makes generateSubfinderConfigFromEnv deterministic and
// hermetic. apikeys.All is DB-first with an env fallback; pointing DB_TYPE at an
// unsupported driver forces db.Init to error, so the env fallback is always
// taken regardless of any DB the host machine happens to have configured. Every
// provider variable is then blanked so only the test's own Setenv calls matter.
func isolateAPIKeys(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "none-for-tests")
	for _, k := range providerEnvVars {
		t.Setenv(k, "")
	}
}

// generateAndParse runs the generator, asserts a file was produced, parses it
// with gopkg.in/yaml.v3 (proving the emitted YAML is valid), and returns both
// the raw text and the decoded top-level map.
func generateAndParse(t *testing.T) (string, map[string]interface{}) {
	t.Helper()
	path, err := generateSubfinderConfigFromEnv()
	if err != nil {
		t.Fatalf("generateSubfinderConfigFromEnv() error = %v", err)
	}
	if path == "" {
		t.Fatalf("generateSubfinderConfigFromEnv() returned empty path, want a config file")
	}
	t.Cleanup(func() { _ = os.Remove(path) })

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading generated config %s: %v", path, err)
	}
	var parsed map[string]interface{}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("generated config is not valid YAML: %v\n---\n%s", err, data)
	}
	return string(data), parsed
}

// usableCredentials runs one generated provider entry through subfinder's OWN
// key parser. This is the contract that matters: subscraping.CreateApiKeys is
// what subfinder calls on the YAML list, so a shape that parses to zero
// credentials here is a shape subfinder silently ignores at runtime.
func usableCredentials(t *testing.T, parsed map[string]interface{}, provider string) [][2]string {
	t.Helper()
	list, ok := parsed[provider].([]interface{})
	if !ok {
		t.Fatalf("%s is not a YAML list: %#v", provider, parsed[provider])
	}
	raw := make([]string, len(list))
	for i, v := range list {
		str, ok := v.(string)
		if !ok {
			t.Fatalf("%s[%d] is not a string: %#v", provider, i, v)
		}
		raw[i] = str
	}
	return subscraping.CreateApiKeys(raw, func(a, b string) [2]string { return [2]string{a, b} })
}

// The regression guard for the shape bug. A two-part provider must be emitted as
// ONE colon-joined element, because subfinder splits each element on ":" and
// keeps only those yielding exactly two parts. The old two-element form
// (["email", "key"]) parsed to zero credentials with no error and nothing
// logged, so fofa/censys/passivetotal were configured but never queried.
//
// Escaping is asserted in the same test: the joined string still has to survive
// a value carrying a double-quote AND a backslash.
func TestGenerateSubfinderConfig_PairIsColonJoinedAndParses(t *testing.T) {
	isolateAPIKeys(t)
	const email = "me@example.com"
	const key = `p"a\ss` // embedded " and \, no colon
	t.Setenv("FOFA_EMAIL", email)
	t.Setenv("FOFA_KEY", key)

	content, parsed := generateAndParse(t)

	list, ok := parsed["fofa"].([]interface{})
	if !ok {
		t.Fatalf("fofa is not a YAML list: %#v", parsed["fofa"])
	}
	if len(list) != 1 {
		t.Fatalf("fofa list len = %d, want 1 colon-joined element (%#v)", len(list), list)
	}
	if want := email + ":" + key; list[0] != want {
		t.Errorf("fofa[0] = %q, want %q", list[0], want)
	}
	// The raw line must Go-quote the joined value: " -> \" and \ -> \\.
	if !strings.Contains(content, `"me@example.com:p\"a\\ss"`) {
		t.Errorf("raw YAML is not correctly escaped; got:\n%s", content)
	}

	creds := usableCredentials(t, parsed, "fofa")
	if len(creds) != 1 {
		t.Fatalf("subfinder parsed %d usable fofa credential(s), want 1 — this provider would be silently ignored", len(creds))
	}
	if creds[0][0] != email || creds[0][1] != key {
		t.Errorf("subfinder parsed fofa as (%q, %q), want (%q, %q)", creds[0][0], creds[0][1], email, key)
	}
}

// The providers that cannot work at all must not be emitted even when their old
// environment variables are still set — which they will be on any box whose
// autoar.env or settings table predates their removal. Writing them would send
// subfinder after a retired PassiveTotal endpoint and a Censys scheme that no
// longer issues credentials.
func TestGenerateSubfinderConfig_RemovedProvidersAreNotEmitted(t *testing.T) {
	isolateAPIKeys(t)
	for k, v := range map[string]string{
		"CENSYS_API_ID": "cid", "CENSYS_API_SECRET": "csecret",
		"PASSIVETOTAL_USERNAME": "ptuser", "PASSIVETOTAL_API_KEY": "ptkey",
		"QUAKE_USERNAME": "quser", "QUAKE_PASSWORD": "qpass",
		"ZOOMEYE_USERNAME": "zuser", "ZOOMEYE_PASSWORD": "zpass",
		"WORDPRESS_API_KEY": "wpkey",
		"GITHUB_TOKEN":      "ghtok", // so a config file is still produced
	} {
		t.Setenv(k, v)
	}

	content, parsed := generateAndParse(t)

	for _, provider := range []string{"censys", "passivetotal", "quake", "zoomeye", "wordpress"} {
		if _, present := parsed[provider]; present {
			t.Errorf("%s was emitted but cannot work; config:\n%s", provider, content)
		}
	}
	// The one provider that was set and IS live must still be there, so this test
	// cannot pass by the generator having silently produced nothing.
	if _, ok := parsed["github"].([]interface{}); !ok {
		t.Fatalf("github missing — the generator wrote nothing, so the assertions above prove nothing:\n%s", content)
	}
}

// IntelX keys are only valid on the instance that issued them, so the source
// wants "host:key". A bare key must be paired with the free instance by default,
// INTELX_HOST must override it, and an already-joined value must pass through.
func TestGenerateSubfinderConfig_IntelXGetsHost(t *testing.T) {
	for _, tc := range []struct {
		name, key, host string
		wantHost        string
	}{
		{"bare key gets the free instance", "uuid-key", "", defaultIntelXHost},
		{"INTELX_HOST overrides", "uuid-key", "2.intelx.io", "2.intelx.io"},
		{"already host:key passes through", "2.intelx.io:uuid-key", "", "2.intelx.io"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateAPIKeys(t)
			t.Setenv("INTELX_API_KEY", tc.key)
			t.Setenv("INTELX_HOST", tc.host)

			_, parsed := generateAndParse(t)

			creds := usableCredentials(t, parsed, "intelx")
			if len(creds) != 1 {
				t.Fatalf("subfinder parsed %d usable intelx credential(s), want 1", len(creds))
			}
			if creds[0][0] != tc.wantHost {
				t.Errorf("intelx host = %q, want %q", creds[0][0], tc.wantHost)
			}
			if creds[0][1] != "uuid-key" {
				t.Errorf("intelx key = %q, want %q", creds[0][1], "uuid-key")
			}
		})
	}
}

// A colon inside either half would re-split into three parts and be dropped by
// subfinder just as silently as the old two-element form. Writing it anyway
// would recreate the original bug, so the provider is skipped instead.
func TestGenerateSubfinderConfig_PairWithColonIsSkipped(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("FOFA_EMAIL", "me@example.com")
	t.Setenv("FOFA_KEY", "has:colon")
	t.Setenv("GITHUB_TOKEN", "ghtok") // so a file is still produced

	content, parsed := generateAndParse(t)

	if _, present := parsed["fofa"]; present {
		t.Errorf("fofa was written despite an unencodable value; got:\n%s", content)
	}
}

// Quake authenticates with a single X-QuakeToken in the pinned subfinder, so it
// must be emitted as a one-element list from QUAKE_API_KEY — never as a pair.
func TestGenerateSubfinderConfig_QuakeIsSingleKey(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("QUAKE_API_KEY", "qtoken")

	_, parsed := generateAndParse(t)

	list, ok := parsed["quake"].([]interface{})
	if !ok || len(list) != 1 || list[0] != "qtoken" {
		t.Fatalf("quake = %#v, want single-element list [\"qtoken\"]", parsed["quake"])
	}
}

// The single-value provider loop must escape values the same way. A GitHub token
// containing a quote and backslash must round-trip as a one-element list.
func TestGenerateSubfinderConfig_EscapesSingleProviderValue(t *testing.T) {
	isolateAPIKeys(t)
	const token = `gh"tok\en` // embedded " and \, no surrounding quotes/whitespace
	t.Setenv("GITHUB_TOKEN", token)

	content, parsed := generateAndParse(t)

	list, ok := parsed["github"].([]interface{})
	if !ok {
		t.Fatalf("github is not a YAML list: %#v", parsed["github"])
	}
	if len(list) != 1 || list[0] != token {
		t.Fatalf("github = %#v, want single-element list [%q]", list, token)
	}
	if !strings.Contains(content, `"gh\"tok\\en"`) {
		t.Errorf("raw YAML is not correctly escaped; got:\n%s", content)
	}
}

// A comma-separated multi-key value must expand into a multi-item YAML list —
// both via the generic single-value loop (virustotal) and the dedicated shodan
// branch.
func TestGenerateSubfinderConfig_MultiKeyBecomesList(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("VIRUSTOTAL_API_KEY", "vt1,vt2,vt3")
	t.Setenv("SHODAN_API_KEYS", "s1,s2")

	_, parsed := generateAndParse(t)

	vt, ok := parsed["virustotal"].([]interface{})
	if !ok || len(vt) != 3 {
		t.Fatalf("virustotal = %#v, want a 3-item list", parsed["virustotal"])
	}
	for i, want := range []string{"vt1", "vt2", "vt3"} {
		if vt[i] != want {
			t.Errorf("virustotal[%d] = %v, want %q", i, vt[i], want)
		}
	}

	sh, ok := parsed["shodan"].([]interface{})
	if !ok || len(sh) != 2 {
		t.Fatalf("shodan = %#v, want a 2-item list", parsed["shodan"])
	}
	for i, want := range []string{"s1", "s2"} {
		if sh[i] != want {
			t.Errorf("shodan[%d] = %v, want %q", i, sh[i], want)
		}
	}
}

// With no provider keys configured at all, the generator writes no file and
// returns an empty path so subfinder falls back to its default providers.
func TestGenerateSubfinderConfig_NoProvidersReturnsEmpty(t *testing.T) {
	isolateAPIKeys(t)

	path, err := generateSubfinderConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if path != "" {
		t.Errorf("expected empty path with no providers configured, got %q", path)
	}
}

// A paired provider needs BOTH halves; supplying only one must not emit the
// provider (and, with nothing else configured, yields an empty path).
func TestGenerateSubfinderConfig_PairedProviderNeedsBothValues(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("FOFA_EMAIL", "solo@example.com") // fofa key intentionally left blank

	path, err := generateSubfinderConfigFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if path != "" {
		t.Errorf("expected empty path when only half of a paired provider is set, got %q", path)
	}
}

// passiveSourceClient must carry a non-zero timeout; without it a stalled read
// from a passive source wedges getSubdomainsFromAPIs' wg.Wait() forever.
func TestPassiveSourceClientHasTimeout(t *testing.T) {
	if passiveSourceClient == nil {
		t.Fatal("passiveSourceClient is nil")
	}
	if passiveSourceClient.Timeout <= 0 {
		t.Fatalf("passiveSourceClient.Timeout = %v, want > 0", passiveSourceClient.Timeout)
	}
	if want := 30 * time.Second; passiveSourceClient.Timeout != want {
		t.Errorf("passiveSourceClient.Timeout = %v, want %v", passiveSourceClient.Timeout, want)
	}
}

// Every provider name the generator writes must be a source subfinder actually
// registers, and must be one that takes a key.
//
// This is the guard for the whole class of silent-dead providers. The config is
// plain YAML: an unknown top-level key is simply never read, so naming a source
// subfinder dropped — or never had — costs a key slot and a scan's worth of
// coverage while looking perfectly configured in the dashboard. It has happened
// three times: "zoomeye" and "wordpress" never existed, and "binaryedge" was
// removed upstream between v2.6.7 and v2.17.0. Nothing failed, nothing logged.
//
// passive.NameSourceMap is subfinder's own registry, so this test re-derives the
// truth from the pinned module on every run and breaks the build on the next
// version bump that drops a source AutoAR still writes.
func TestGenerateSubfinderConfig_ProvidersExistInSubfinder(t *testing.T) {
	isolateAPIKeys(t)
	// One value per provider variable, so every branch of the generator fires.
	for _, k := range providerEnvVars {
		switch k {
		case "FOFA_EMAIL":
			t.Setenv(k, "me@example.com")
		case "INTELX_HOST":
			continue // optional; the default host is exercised elsewhere
		default:
			t.Setenv(k, "probe-value")
		}
	}

	_, parsed := generateAndParse(t)

	if len(parsed) == 0 {
		t.Fatal("generator produced no providers, so this test would prove nothing")
	}
	for provider := range parsed {
		src, ok := passive.NameSourceMap[provider]
		if !ok {
			t.Errorf("provider %q is written to the config but subfinder %s has no such source — "+
				"the key is silently ignored on every scan", provider, subfinderPinnedVersion)
			continue
		}
		if src.KeyRequirement() == subscraping.NoKey {
			t.Errorf("provider %q takes no API key, so configuring one for it is meaningless", provider)
		}
	}
}

// CHAOS_API_KEY and the legacy PDCP_API_KEY are one ProjectDiscovery key list:
// subfinder's chaos source gets every key from both, deduplicated.
func TestGenerateSubfinderConfig_ChaosGetsEveryProjectDiscoveryKey(t *testing.T) {
	isolateAPIKeys(t)
	t.Setenv("CHAOS_API_KEY", "pd-one,pd-two")
	t.Setenv("PDCP_API_KEY", "pd-two,pd-three")
	content, parsed := generateAndParse(t)
	got, ok := parsed["chaos"].([]interface{})
	if !ok || len(got) != 3 || got[0] != "pd-one" || got[1] != "pd-two" || got[2] != "pd-three" {
		t.Fatalf("chaos keys = %v, want [pd-one pd-two pd-three]; config:\n%s", parsed["chaos"], content)
	}
}
