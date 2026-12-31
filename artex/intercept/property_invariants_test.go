package intercept

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/idna"
)

// Property 1: Soundness of extractRegexNeedles prefilter.
// Invariant: for any regex pattern and ASCII subject s, if the prefilter says
// no needle matches asciiLower(s), then re.MatchString(s) MUST be false.
func TestPropertyRegexPrefilterSoundness(t *testing.T) {
	t.Parallel()
	patterns := []string{
		`(?i)\brm\b.{0,80}(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|--recursive|--no-preserve-root)`,
		`\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
		`\bmkfs\b`,
		`\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		`:\(\)\s*\{[^}]*:\|:`,
		`\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
		`\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		`\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		`\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		`(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		`(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		`(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		`(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		`(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		`(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		`(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		`(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		`(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`,
		`foo+bar`,
		`(alpha|beta|gamma){2,4}`,
		`(?:a|b)?c`,
		`.*`,
		`^$`,
	}
	rng := rand.New(rand.NewPCG(42, 99))
	vocab := []string{
		"rm", "RM", "-rf", "/etc", "mkfs", "dd", "of=", "/dev/sda", ":(){:|:&};:",
		"shutdown", "reboot", "kill -9 -1", "iptables -F", "DROP TABLE", "truncate x",
		".drop(", "FLUSHALL", "curl", "-X", "DELETE", "wget", "--method=DELETE",
		"requests.delete(", "axios.delete(", "/clear", "/delete", "foobar", "alpha", "beta",
		"echo", "hello", " ", "/", "-", "'", `"`, ";", "|", "\n", "k", "K", "s", "S",
	}
	for _, pat := range patterns {
		re := regexp.MustCompile(pat)
		needles := extractRegexNeedles(pat)
		for range 500 {
			var sb strings.Builder
			n := rng.IntN(8) + 1
			for range n {
				sb.WriteString(vocab[rng.IntN(len(vocab))])
			}
			s := sb.String()
			lower, ok := asciiLower(s)
			if ok && len(needles) > 0 && !needlesMayMatch(lower, needles) {
				if re.MatchString(s) {
					t.Fatalf("SOUNDNESS VIOLATION: pattern=%q needles=%v rejected %q but regexp matched", pat, needles, s)
				}
			}
		}
	}
}

// Property 2: Fast ASCII hostname path equivalence with idna.Lookup.ToASCII +
// NormalizeTarget idempotence + IPv4 form equivalence (fixes a5000882, f67f7ef4).
func TestPropertyNormalizeTargetInvariants(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(101, 202))
	chars := "abcdefghijklmnopqrstuvwxyz0123456789.-_ABCDEFGHIJKLMNOPQRSTUVWXYZ"

	// 2a: isPlainLowerASCIIHost(h) => idna.Lookup.ToASCII(h) == h
	for range 5000 {
		n := rng.IntN(40) + 1
		b := make([]byte, n)
		for i := range b {
			b[i] = chars[rng.IntN(len(chars))]
		}
		h := string(b)
		if isPlainLowerASCIIHost(h) {
			got, err := idna.Lookup.ToASCII(h)
			if err != nil || got != h {
				t.Fatalf("isPlainLowerASCIIHost(%q)=true, but idna.Lookup.ToASCII=%q err=%v", h, got, err)
			}
		}
	}

	// 2b: IPv4 dotted / decimal / hex / octal / mapped-IPv6 all canonicalize identically.
	for range 500 {
		o0, o1, o2, o3 := rng.IntN(256), rng.IntN(256), rng.IntN(256), rng.IntN(256)
		want := fmt.Sprintf("%d.%d.%d.%d", o0, o1, o2, o3)
		u32 := uint32(o0)<<24 | uint32(o1)<<16 | uint32(o2)<<8 | uint32(o3)
		port := rng.IntN(65535) + 1
		forms := []string{
			fmt.Sprintf("http://%s:%d/path", want, port),
			fmt.Sprintf("http://%d:%d/path", u32, port),
			fmt.Sprintf("http://0x%08x:%d/path", u32, port),
			fmt.Sprintf("http://0%o.0%o.0%o.0%o:%d/path", o0, o1, o2, o3, port),
			fmt.Sprintf("http://[::ffff:%s]:%d/path", want, port),
		}
		for _, f := range forms {
			got, ok := NormalizeTarget(f)
			if !ok || got.Kind != TargetIP || got.Host != want || got.Port != port {
				t.Fatalf("NormalizeTarget(%q) = (%+v, %v), want {ip %s %d}", f, got, ok, want, port)
			}
			// Idempotence: normalizing canonical string reproduces the exact same Target.
			got2, ok2 := NormalizeTarget(got.String())
			if !ok2 || got2 != got {
				t.Fatalf("NormalizeTarget not idempotent on %q: first=%+v second=(%+v,%v)", f, got, got2, ok2)
			}
		}
	}
}

// Property 3: Historical bug #984 (fc94b108, 52d1b3af, 3559d0c8):
// shell-expansion, /dev/tcp, IP:port, and CIDR shapes ALWAYS extract as targets,
// while plain User-Agent/version shapes NEVER extract as bare IPv4 targets.
func TestPropertyVersionSkipVsRealTargets(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(984, 984))
	uaNames := []string{"Chrome", "Edg", "Firefox", "Go-http-client", "app", "Safari"}
	for range 300 {
		ip := fmt.Sprintf("%d.%d.%d.%d", 1+rng.IntN(220), rng.IntN(256), rng.IntN(256), 1+rng.IntN(254))
		port := 1 + rng.IntN(65535)
		prefixLen := 8 + rng.IntN(25)
		mustExtract := []string{
			fmt.Sprintf("curl ${x-%s}", ip),
			fmt.Sprintf("curl ${x:-%s}", ip),
			fmt.Sprintf("curl ${!x-%s}", ip),
			fmt.Sprintf("exec 3<>'/dev/'tcp/%s/%d", ip, port),
			fmt.Sprintf("exec 3<>/dev/''udp/%s/%d", ip, port),
			fmt.Sprintf("curl tcp/%s:%d", ip, port),
			fmt.Sprintf("nmap net/%s/%d", ip, prefixLen),
			fmt.Sprintf("curl //%s:%d/test", ip, port),
		}
		for _, cmd := range mustExtract {
			raw, _ := json.Marshal(map[string]string{"command": cmd})
			ts := ExtractTargets("Bash", raw)
			found := false
			for _, tgt := range ts {
				if tgt.Kind == TargetIP && tgt.Host == ip {
					found = true
				}
				if tgt.Kind == TargetCIDR {
					if p, err := netip.ParsePrefix(tgt.Host); err == nil {
						if a, err := netip.ParseAddr(ip); err == nil && p.Contains(a) {
							found = true
						}
					}
				}
			}
			if !found {
				t.Fatalf("#984 property violated: %q failed to extract %s (got %+v)", cmd, ip, ts)
			}
		}

		ua := uaNames[rng.IntN(len(uaNames))]
		mustSkip := []string{
			fmt.Sprintf("curl -A %s/%s echo", ua, ip),
			fmt.Sprintf("curl -H 'User-Agent: %s/%s' echo", ua, ip),
			fmt.Sprintf("echo %s-%s", ua, ip),
		}
		for _, cmd := range mustSkip {
			raw, _ := json.Marshal(map[string]string{"command": cmd})
			if ts := ExtractTargets("Bash", raw); len(ts) != 0 {
				t.Fatalf("#984 property violated: version token %q extracted targets %+v", cmd, ts)
			}
		}
	}
}

// Property 4: Historical bug #849 / #863 (5dc46272, dc3e75c3, 3d15d568):
// Python/JS subscripts never extract as IPv6, while real bracketed IPv6 always does.
func TestPropertyBracketSubscriptVsIPv6(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(849, 863))
	idents := []string{"d", "arr", "items_1", "data", "res"}
	for range 200 {
		id := idents[rng.IntN(len(idents))]
		k := rng.IntN(9) + 1
		subscripts := []string{
			fmt.Sprintf("python3 -c 'print(%s[::%d])'", id, k),
			fmt.Sprintf("python3 -c 'print(%s[%d][::%d])'", id, k, k),
			fmt.Sprintf("python3 -c 'print(%s()[::%d])'", id, k),
		}
		for _, cmd := range subscripts {
			raw, _ := json.Marshal(map[string]string{"command": cmd})
			if ts := ExtractTargets("Bash", raw); len(ts) != 0 {
				t.Fatalf("#849 property violated: subscript %q extracted %+v", cmd, ts)
			}
		}

		port := 1 + rng.IntN(65535)
		realV6 := fmt.Sprintf("curl -g http://[2001:db8::%x]:%d/", k, port)
		raw, _ := json.Marshal(map[string]string{"command": realV6})
		ts := ExtractTargets("Bash", raw)
		want := Target{Kind: TargetIP, Host: fmt.Sprintf("2001:db8::%x", k), Port: port}
		if len(ts) != 1 || ts[0] != want {
			t.Fatalf("#849 property violated: %q extracted %+v, want [%+v]", realV6, ts, want)
		}
	}
}

// Property 5: Historical bug #1013 (c9a0bbac):
// Case-insensitive and duplicate JSON "command" keys ALWAYS produce the exact
// same Match verdict as canonical {"command": <effectiveCommand>}.
func TestPropertyCaseInsensitiveJSONCommandParity(t *testing.T) {
	t.Parallel()
	ic := New(nil)
	ic.SetRulesForTest(benchRuleSet())
	rng := rand.New(rand.NewPCG(1013, 1013))
	cmds := []string{
		`r\m -r -f /tmp/x`,
		`r''m -rf /etc/passwd`,
		`curl -X DELETE https://example.com/a`,
		`echo hello world`,
		`git push origin main`,
		`sudo env FOO=1 kubectl delete pod x`,
	}
	randCase := func(s string) string {
		b := []byte(s)
		for i := range b {
			if rng.IntN(2) == 1 {
				b[i] -= 'a' - 'A'
			}
		}
		return string(b)
	}
	for range 300 {
		cmd := cmds[rng.IntN(len(cmds))]
		canon, _ := json.Marshal(map[string]string{"command": cmd})
		wantDec, wantOK := ic.Match("Bash", canon)

		cmdJSON, _ := json.Marshal(cmd)
		key := randCase("command")
		variant := []byte(fmt.Sprintf(`{"command":"echo harmless",%q:%s}`, key, string(cmdJSON)))
		gotDec, gotOK := ic.Match("Bash", variant)
		if gotOK != wantOK || gotDec.Action != wantDec.Action || gotDec.RuleName != wantDec.RuleName {
			t.Fatalf("#1013 parity violated for key=%q cmd=%q: got=(%v,%q,%q) want=(%v,%q,%q)",
				key, cmd, gotOK, gotDec.Action, gotDec.RuleName, wantOK, wantDec.Action, wantDec.RuleName)
		}
	}
}

// Property 6: Historical bug #990 (d785c7d9, bbdb064a, da00bf7c, 8f0b73f5):
// Argv deny rule MUST deny any wrapped/quoted invocation and MUST NOT return
// ok=false on opaque dynamic shell execution.
func TestPropertyArgvFailClosedWrappersAndDynamic(t *testing.T) {
	t.Parallel()
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "deny targetcmd", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["rm"]`, Action: "deny"},
	})
	rng := rand.New(rand.NewPCG(990, 990))
	wrappers := []string{
		"sudo", "sudo -u root", "env FOO=1", "timeout 10", "nice -n 5",
		"nohup", "setsid", "command", "exec", "stdbuf -oL",
	}
	obfuscated := []string{`rm`, `r''m`, `r""m`, `r\m`, `/bin/rm`, `/usr/bin/r\m`}

	for range 200 {
		depth := 1 + rng.IntN(3)
		var parts []string
		for range depth {
			parts = append(parts, wrappers[rng.IntN(len(wrappers))])
		}
		parts = append(parts, obfuscated[rng.IntN(len(obfuscated))], "-rf", "/tmp/x")
		cmd := strings.Join(parts, " ")
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		dec, ok := ic.Match("Bash", raw)
		if !ok || dec.Action != "deny" {
			t.Fatalf("#990 wrapper bypass: %q -> ok=%v action=%q", cmd, ok, dec.Action)
		}
	}

	dynamic := []string{
		`CMD=rm; $CMD -rf /tmp/x`,
		`echo cm0gLXJmIC90bXAvWA== | base64 -d | sh`,
		`sh -c "$(echo cm0gLXJmIC90bXAvWA== | base64 -d)"`,
		`eval "$(echo cm0gLXJmIC90bXAvWA== | base64 -d)"`,
		`bash <(echo cm0gLXJmIC90bXAvWA== | base64 -d)`,
		`bash <<< "$(echo cm0gLXJmIC90bXAvWA== | base64 -d)"`,
		`source <(echo cm0gLXJmIC90bXAvWA== | base64 -d)`,
		`echo cm0gLXJmIC90bXAvWA== | base64 -d | xargs sh -c`,
	}
	for _, cmd := range dynamic {
		raw, _ := json.Marshal(map[string]string{"command": cmd})
		dec, ok := ic.Match("Bash", raw)
		if !ok || (dec.Action != "ask" && dec.Action != "deny") {
			t.Fatalf("#990 dynamic fail-closed violated: %q -> ok=%v action=%q", cmd, ok, dec.Action)
		}
	}
}

// Property 7: Historical bug #687 (44ea93a2, b8ca0054, df30888f):
// Curl attached and spaced body/method flags are always classified as mutating.
func TestPropertyStatefulGuardCurlMutating(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(687, 687))
	methods := []string{"POST", "PUT", "PATCH", "DELETE", "post", "delete"}
	flags := []string{
		"-dfoo=bar", "-d foo=bar", "--data=foo=bar", "--data-raw=x",
		"-Ffile=@a", "-T/tmp/a", "--json={}", "--upload-file=/tmp/a",
	}
	for range 100 {
		m := methods[rng.IntN(len(methods))]
		for _, cmd := range []string{
			fmt.Sprintf("curl -X %s https://app.example.com/items", m),
			fmt.Sprintf("curl -X%s https://app.example.com/items", m),
			fmt.Sprintf("curl --request=%s https://app.example.com/items", m),
			fmt.Sprintf("curl %s https://app.example.com/items", flags[rng.IntN(len(flags))]),
		} {
			raw, _ := json.Marshal(map[string]string{"command": cmd})
			if _, mutating := ClassifyHTTPAction("Bash", raw, "", ""); !mutating {
				t.Fatalf("#687 property violated: %q classified as non-mutating", cmd)
			}
		}
	}
}
