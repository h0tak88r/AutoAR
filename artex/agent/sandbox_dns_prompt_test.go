package agent

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// In sandbox mode the worker container has no local resolver by design, so
// every pentest prompt must carry the code-owned DNS note: a local
// getent/SERVFAIL failure is not target evidence. Outside sandbox mode the
// note would be wrong (local resolution works), so it must be absent.
func TestSandboxDNSNoteInPentestPrompts(t *testing.T) {
	previous := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	prompts := map[string]func() string{
		"worker": func() string {
			static, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1")
			return static
		},
		"planner":   func() string { return plannerSystem("goal", "/data", "/work") },
		"mainagent": func() string { return mainAgentSystem("goal", "/data", "/work") },
	}

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	for name, build := range prompts {
		body := build()
		for _, want := range []string{
			"dig, nslookup, host, getent, getaddrinfo",
			"have no resolver for DNS lookups and fail on them",
			"localhost and 127.0.0.1 may still resolve from /etc/hosts",
			"egress proxy resolves names",
			"not evidence that a host is unreachable",
			"do not record it as a blocked-target fact",
			"Test reachability with an HTTP request",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s prompt in sandbox mode missing %q", name, want)
			}
		}
		if n := strings.Count(body, "getent, getaddrinfo"); n != 1 {
			t.Errorf("%s prompt carries the DNS note %d times, want exactly 1", name, n)
		}
	}

	SetSandboxExecutor(nil)
	for name, build := range prompts {
		if body := build(); strings.Contains(body, "getent") {
			t.Errorf("%s prompt outside sandbox mode must not carry the sandbox DNS note", name)
		}
	}
}

// The two older carriers of the note (planner egress-denials block and the
// network_access tool description) must carry the full shared wording,
// guidance sentence included, instead of a second inconsistent variant. The
// tool is registered in every mode, so its description must drop the note
// outside sandbox mode, where local resolution works.
func TestSandboxDNSNoteSharedWording(t *testing.T) {
	previous := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	denials := renderEgressDenials([]EgressDeniedHost{{Host: "x.example", LastDeny: "2026-12-27T00:00:00Z"}}, newDataEnvelope())
	if !strings.Contains(denials, sandboxDNSNote) {
		t.Errorf("egress denials block misses the full shared DNS note:\n%s", denials)
	}
	desc := NewToolSet(nil, "").networkAccess().Description()
	if !strings.Contains(desc, sandboxDNSNote) {
		t.Errorf("network_access description in sandbox mode misses the full shared DNS note: %q", desc)
	}

	SetSandboxExecutor(nil)
	if desc := NewToolSet(nil, "").networkAccess().Description(); strings.Contains(desc, sandboxDNSNote) || strings.Contains(desc, "getent") {
		t.Errorf("network_access description outside sandbox mode must not carry the sandbox DNS note: %q", desc)
	}
}

// Execution chat agents get the DNS note only when they actually run inside
// a task sandbox: a standalone chat in sandbox mode has no egress proxy (and
// no shell), and with sandbox mode off local resolution works, so the note
// must be absent in both cases.
func TestSandboxDNSNoteInChatPrompt(t *testing.T) {
	previous := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	for _, tc := range []struct {
		name     string
		mode     string
		withInfo bool
		wantNote bool
	}{
		{"required_standalone", sandbox.ModeRequired, false, false},
		{"required_task_sandbox", sandbox.ModeRequired, true, true},
		{"sandbox_off", sandbox.ModeOff, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			SetSandboxExecutor(&SandboxExecutor{Mode: tc.mode})
			root := t.TempDir()
			ctx := t.Context()
			if tc.withInfo {
				ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "42", TaskDir: filepath.Join(root, "tasks", "42")})
			}
			p := &requestProbe{}
			c := NewChatAgent(p, "test-model", root, nil, 100000)
			if _, err := c.Chat(ctx, "assistant", "conv-2396", "hello", 1, 0, false, nil); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(p.system, sandboxDNSNote); got != tc.wantNote {
				t.Errorf("chat system prompt carries the sandbox DNS note = %v, want %v", got, tc.wantNote)
			}
		})
	}
}

// TestSandboxDNSDiagnosticGuidance guards #2644: a connectivity diagnostic must
// keep local DNS, proxied HTTPS, and direct-origin certificate validation
// separate; mandatory proxy routing leaves direct-origin TLS NOT TESTED; and the
// agents must not cycle through external DNS resolvers or disable the proxy.
func TestSandboxDNSDiagnosticGuidance(t *testing.T) {
	previous := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(previous) })

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	workerStatic, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1")
	surfaces := map[string]string{
		"worker":  workerStatic,
		"planner": plannerSystem("goal", "/data", "/work"),
	}
	for name, body := range surfaces {
		for _, want := range []string{
			"Local DNS availability, proxied HTTP(S) reachability, and direct-origin certificate validation are separate results",
			"when traffic capture is on, the proxy terminates TLS and presents its own certificate",
			"validates only the proxy-presented certificate, not the origin's",
			"direct-origin TLS is NOT TESTED",
			"With traffic capture off, the egress proxy is a plain CONNECT tunnel that preserves the origin certificate",
			"the client validates that origin certificate itself",
			"close an accepted diagnostic with that limitation documented",
			"Unless the operator explicitly requests external resolver testing, do not request external or alternate DNS resolver endpoints",
			"dns.google or 8.8.8.8",
			"pending, denied, or removed from scope, do not retry it or cycle through equivalent hosts or IPs",
			"Never disable or bypass the configured proxy",
			"--noproxy",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s prompt in sandbox mode missing diagnostic guidance %q", name, want)
			}
		}
		if n := strings.Count(body, "for example dns.google or 8.8.8.8"); n != 1 {
			t.Errorf("%s prompt carries resolver-cycle guidance %d times, want exactly 1", name, n)
		}
	}

	SetSandboxExecutor(nil)
	for name, body := range map[string]string{
		"worker":  func() string { w, _ := workerSystemParts("", "", "/data", "/data/tasks/1/i1"); return w }(),
		"planner": plannerSystem("goal", "/data", "/work"),
	} {
		if strings.Contains(body, "--noproxy") || strings.Contains(body, "external resolver testing") {
			t.Errorf("%s prompt outside sandbox mode carries sandbox diagnostic guidance", name)
		}
	}
}
