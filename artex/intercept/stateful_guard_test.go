package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestStatefulTargetGuardTableDriven(t *testing.T) {
	cases := []struct {
		name         string
		env          map[string]string
		setup        func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration))
		intentID     int64
		tool         string
		input        string
		rendered     string
		method       string
		wantErrAll   []string
		forbidErrSub []string
		recordRO     bool
		verify       func(t *testing.T, g *StatefulTargetGuard, ctx context.Context, advance func(time.Duration))
	}{
		{
			name:       "post_blocked_without_baseline",
			intentID:   1,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/certificates/upload -d '{}'"}`,
			wantErrAll: []string{"pre-mutation baseline required"},
		},
		{
			name:     "get_runs_without_baseline_and_records_it",
			intentID: 1,
			tool:     "WebFetch",
			input:    `{"url":"https://target.lab.local/api/v1/estate"}`,
			recordRO: true,
		},
		{
			name: "post_allowed_after_baseline",
			setup: func(_ *testing.T, g *StatefulTargetGuard, _ func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
			},
			intentID: 1,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/certificates/upload -d '{}'"}`,
		},
		{
			name: "concurrent_mutating_intent_rejected_with_worker_only_guidance",
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 1)
				if !ok {
					t.Fatal("setup lease failed")
				}
				advance(125 * time.Second)
				g.Heartbeat("task-1", 1)
				advance(45 * time.Second)
			},
			intentID: 2,
			tool:     "custom_http_post",
			rendered: "https://target.lab.local/api/v1/deploy",
			method:   "POST",
			wantErrAll: []string{
				"target.lab.local",
				"intent #1",
				"held 170s",
				"last heartbeat 45s ago",
				"lease_status",
				"wait_for_lease",
				"do read-only work",
				"report blocked",
			},
			forbidErrSub: []string{"kill_work", "ask the planner to kill"},
		},
		{
			name: "readonly_runs_in_parallel_while_mutation_lease_held",
			setup: func(_ *testing.T, g *StatefulTargetGuard, _ func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				g.AcquireMutationLease("task-1", "target.lab.local", 1)
			},
			intentID: 2,
			tool:     "WebFetch",
			input:    `{"url":"https://target.lab.local/docs"}`,
		},
		{
			name: "long_600s_tool_call_safe_under_default_900s_ttl",
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 10); !ok {
					t.Fatal("setup lease failed")
				}
				advance(600 * time.Second) // max Bash timeout = 600s (< 900s default TTL)
			},
			intentID:   11,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			wantErrAll: []string{"intent #10", "held 600s", "last heartbeat 600s ago", "ttl 900s"},
		},
		{
			name: "heartbeat_refresh_prevents_steal_past_total_ttl",
			env:  map[string]string{StatefulLeaseTTLEnv: "600"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 1); !ok {
					t.Fatal("setup lease failed")
				}
				advance(400 * time.Second)
				g.Heartbeat("task-1", 1)
				advance(400 * time.Second) // total held 800s > 600s
				g.Heartbeat("task-1", 1)
				advance(100 * time.Second) // lastBeat 100s < 600s
			},
			intentID:   2,
			tool:       "Bash",
			input:      `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			wantErrAll: []string{"intent #1", "held 900s", "last heartbeat 100s ago", "ttl 600s"},
		},
		{
			name: "stale_lease_takeover_after_ttl_logs_warn_and_blocks_old_holder",
			env:  map[string]string{StatefulLeaseTTLEnv: "300"},
			setup: func(t *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.RecordBaseline("task-1", "target.lab.local")
				if ok, _ := g.AcquireMutationLease("task-1", "target.lab.local", 77); !ok {
					t.Fatal("setup lease failed")
				}
				advance(305 * time.Second) // tool exceeded TTL
			},
			intentID: 88,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			verify: func(t *testing.T, g *StatefulTargetGuard, _ context.Context, _ func(time.Duration)) {
				sts := g.LeaseStatuses("task-1", "target.lab.local")
				if len(sts) != 1 || sts[0].HolderIntentID != 88 || sts[0].Stale {
					t.Fatalf("expected intent #88 fresh holder after stale takeover, got %+v", sts)
				}
				// Old holder's late heartbeat must not steal back or refresh intent #88.
				g.Heartbeat("task-1", 77)
				// Old holder attempting another mutation after takeover must be rejected.
				oldCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 77)
				err := CheckStatefulTool(oldCtx, "Bash", json.RawMessage(`{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`), "", "")
				if err == nil || !strings.Contains(err.Error(), "intent #88") {
					t.Fatalf("expected old holder #77 blocked by new holder #88, got %v", err)
				}
			},
		},
		{
			name: "guard_off_case_insensitive_bypasses_all_hooks",
			env:  map[string]string{StatefulGuardEnv: "OfF"},
			setup: func(_ *testing.T, g *StatefulTargetGuard, advance func(time.Duration)) {
				g.AcquireMutationLease("task-1", "target.lab.local", 1)
				advance(50 * time.Second)
			},
			intentID: 2,
			tool:     "Bash",
			input:    `{"command":"curl -X POST https://target.lab.local/api/v1/mutate -d '{}'"}`,
			verify: func(t *testing.T, g *StatefulTargetGuard, _ context.Context, _ func(time.Duration)) {
				// RecordStatefulReadOnly must not record baselines when disabled.
				roCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 2)
				RecordStatefulReadOnly(roCtx, "WebFetch", json.RawMessage(`{"url":"https://ro.lab.local/"}`), "", "")
				if g.HasBaseline("task-1", "ro.lab.local") {
					t.Fatalf("expected RecordStatefulReadOnly bypassed when guard off")
				}
				// TouchStatefulHeartbeat must not update lastBeat when disabled.
				hbCtx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
				TouchStatefulHeartbeat(hbCtx)
				sts := g.LeaseStatuses("task-1", "target.lab.local")
				if len(sts) != 1 || sts[0].LastHeartbeatAgeSeconds != 50 {
					t.Fatalf("expected TouchStatefulHeartbeat bypassed when guard off, got %+v", sts)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			var logBuf bytes.Buffer
			if strings.Contains(tc.name, "logs_warn") {
				prev := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
				t.Cleanup(func() { slog.SetDefault(prev) })
			}

			now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
			advance := func(d time.Duration) { now = now.Add(d) }
			g := NewStatefulTargetGuard()
			g.SetClock(func() time.Time { return now })
			if tc.setup != nil {
				tc.setup(t, g, advance)
			}

			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", tc.intentID)
			err := CheckStatefulTool(ctx, tc.tool, json.RawMessage(tc.input), tc.rendered, tc.method)
			if len(tc.wantErrAll) > 0 {
				if err == nil {
					t.Fatalf("expected error containing %v, got nil", tc.wantErrAll)
				}
				msg := err.Error()
				for _, sub := range tc.wantErrAll {
					if !strings.Contains(msg, sub) {
						t.Fatalf("expected error %q to contain %q", msg, sub)
					}
				}
				for _, bad := range tc.forbidErrSub {
					if strings.Contains(msg, bad) {
						t.Fatalf("error %q must not contain %q", msg, bad)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.recordRO {
				RecordStatefulReadOnly(ctx, tc.tool, json.RawMessage(tc.input), tc.rendered, tc.method)
				if !g.HasBaseline("task-1", "target.lab.local") {
					t.Fatalf("expected baseline recorded after read-only call")
				}
			}
			if strings.Contains(tc.name, "logs_warn") {
				logged := logBuf.String()
				for _, want := range []string{
					"WARN",
					"host=target.lab.local",
					"old_holder_intent_id=77",
					"new_holder_intent_id=88",
					"held_age_s=305",
					"last_heartbeat_age_s=305",
				} {
					if !strings.Contains(logged, want) {
						t.Fatalf("expected WARN log containing %q, got %q", want, logged)
					}
				}
			}
			if tc.verify != nil {
				tc.verify(t, g, ctx, advance)
			}
		})
	}
}

func TestStatefulEnvValidationTableDriven(t *testing.T) {
	ttlCases := []struct {
		name string
		raw  string
		want time.Duration
	}{
		{name: "unset_default_900", raw: "", want: 900 * time.Second},
		{name: "valid_300", raw: "300", want: 300 * time.Second},
		{name: "zero_falls_back", raw: "0", want: 900 * time.Second},
		{name: "negative_falls_back", raw: "-42", want: 900 * time.Second},
		{name: "non_numeric_falls_back", raw: "ten-minutes", want: 900 * time.Second},
		{name: "huge_int64_overflow_falls_back", raw: "9223372036854775807", want: 900 * time.Second},
		{name: "huge_string_falls_back", raw: "999999999999999999999999", want: 900 * time.Second},
		{name: "above_24h_falls_back", raw: "100000", want: 900 * time.Second},
	}
	for _, tc := range ttlCases {
		t.Run("ttl/"+tc.name, func(t *testing.T) {
			t.Setenv(StatefulLeaseTTLEnv, tc.raw)
			if got := StatefulLeaseTTL(); got != tc.want {
				t.Fatalf("StatefulLeaseTTL(%q) = %v, want %v", tc.raw, got, tc.want)
			}
			if !StatefulGuardEnabled() {
				t.Fatal("invalid TTL must never disable guard")
			}
		})
	}

	flagCases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"on", true},
		{"ON", true},
		{"true", true},
		{"off", false},
		{"OFF", false},
		{"False", false},
		{"0", false},
		{"no", false},
		{"NO", false},
	}
	for _, tc := range flagCases {
		t.Run("flag/"+tc.raw, func(t *testing.T) {
			t.Setenv(StatefulGuardEnv, tc.raw)
			if got := StatefulGuardEnabled(); got != tc.want {
				t.Fatalf("StatefulGuardEnabled(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestWaitForMutationLeaseTableDriven(t *testing.T) {
	t.Run("wait_success_when_holder_releases", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.AcquireMutationLease("task-1", "api.lab.local", 1)
		go func() {
			time.Sleep(25 * time.Millisecond)
			g.ReleaseIntent("task-1", 1)
		}()
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 2, 2*time.Second, 5*time.Millisecond)
		if !res.Acquired || res.HolderIntentID != 2 {
			t.Fatalf("expected wait to acquire for #2, got %+v", res)
		}
	})

	t.Run("wait_timeout_returns_false_with_holder_details", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		g.AcquireMutationLease("task-1", "api.lab.local", 10)
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 11, 40*time.Millisecond, 10*time.Millisecond)
		if res.Acquired || res.HolderIntentID != 10 || res.Stale {
			t.Fatalf("expected wait timeout held by #10, got %+v", res)
		}
	})

	t.Run("wait_takes_over_stale_holder", func(t *testing.T) {
		t.Setenv(StatefulLeaseTTLEnv, "10")
		now := time.Date(2026, 11, 27, 13, 0, 0, 0, time.UTC)
		g := NewStatefulTargetGuard()
		g.SetClock(func() time.Time { return now })
		g.AcquireMutationLease("task-1", "api.lab.local", 10)
		now = now.Add(15 * time.Second)
		res := g.WaitForMutationLease(context.Background(), "task-1", "api.lab.local", 12, time.Second, 5*time.Millisecond)
		if !res.Acquired || res.HolderIntentID != 12 {
			t.Fatalf("expected stale takeover to #12, got %+v", res)
		}
	})
}

func TestLeaseStatusesSortingAndStaleFlag(t *testing.T) {
	t.Setenv(StatefulLeaseTTLEnv, "120")
	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)
	g := NewStatefulTargetGuard()
	g.SetClock(func() time.Time { return now })

	g.AcquireMutationLease("task-a", "z.example.test", 10)
	now = now.Add(90 * time.Second)
	g.AcquireMutationLease("task-a", "a.example.test", 20)
	now = now.Add(40 * time.Second) // z is 130s old (>=120 stale); a is 40s old (fresh)

	all := g.LeaseStatuses("task-a", "")
	if len(all) != 2 {
		t.Fatalf("expected 2 leases, got %d", len(all))
	}
	if all[0].Host != "a.example.test" || all[0].HolderIntentID != 20 || all[0].Stale || all[0].AgeSeconds != 40 || all[0].LastHeartbeatAgeSeconds != 40 {
		t.Fatalf("unexpected lease[0]: %+v", all[0])
	}
	if all[1].Host != "z.example.test" || all[1].HolderIntentID != 10 || !all[1].Stale || all[1].AgeSeconds != 130 || all[1].LastHeartbeatAgeSeconds != 130 {
		t.Fatalf("unexpected lease[1]: %+v", all[1])
	}

	filtered := g.LeaseStatuses("task-a", "Z.EXAMPLE.TEST.")
	if len(filtered) != 1 || filtered[0].Host != "z.example.test" {
		t.Fatalf("expected filtered z.example.test, got %+v", filtered)
	}
}

// Read-only curl flags (-f, -D) do not make a call mutating, and the body
// forms curl and wget accept (attached -d values, --json, -T, --post-data,
// --method) do.
func TestClassifyHTTPActionCommandFlags(t *testing.T) {
	cases := []struct {
		command  string
		mutating bool
	}{
		{`curl -f https://target.lab.local/health`, false},
		{`curl -s -D - https://target.lab.local/`, false},
		{`wget -T 10 https://target.lab.local/`, false},
		{`curl -X POST https://target.lab.local/api -d 'a=1'`, true},
		{`curl --request=put https://target.lab.local/api/1`, true},
		{`curl -d@payload.json https://target.lab.local/api/users`, true},
		{`curl -d'{"role":"admin"}' https://target.lab.local/api/users`, true},
		{`curl --json '{"role":"admin"}' https://target.lab.local/api/users`, true},
		{`curl -T shell.php https://target.lab.local/upload/`, true},
		{`curl --upload-file shell.php https://target.lab.local/upload/`, true},
		{`curl --data-ascii a=1 https://target.lab.local/api`, true},
		{`wget --post-data 'a=1' https://target.lab.local/api`, true},
		{`wget --method=DELETE https://target.lab.local/api/1`, true},
		// -X at the end of a short-option cluster: curl parses -sSX POST as
		// -s -S -X POST, so these are mutating requests.
		{`curl -sSX POST https://target.lab.local/api/promote`, true},
		{`curl -4X PUT https://target.lab.local/api/config`, true},
		{`curl -sSXPATCH https://target.lab.local/api/state`, true},
		{`curl -fsSLX DELETE https://target.lab.local/api/1`, true},
		// -o takes a value, so in -oX the X is the output file name, not a
		// method flag; the no-argument short-option class keeps this read-only.
		{`curl -oX POST https://target.lab.local/`, false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.command, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}

// A first read-only curl -f call is not refused for a missing baseline, and it
// records the baseline.
func TestStatefulGuardAllowsCurlFailFlagWithoutBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	input := json.RawMessage(`{"command":"curl -f https://target.lab.local/health"}`)
	if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err != nil {
		t.Fatalf("read-only curl -f refused: %v", err)
	}
	RecordStatefulReadOnly(ctx, "Bash", input, "", "")
	if !g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("read-only curl -f did not record a baseline")
	}
}

// curl accepts a short option's value attached with no separating space, so
// -dfoo=1, -Tshell.php and -Ffile=@payload are mutations just like their spaced
// forms. A flag list that only looks for a separator after the flag lets them
// through as read-only, which skips the baseline gate and records the mutation
// itself as the baseline.
func TestClassifyHTTPActionAttachedShortOptionValues(t *testing.T) {
	cases := []struct {
		command  string
		mutating bool
	}{
		{`curl -dfoo=1 https://target.lab.local/api`, true},
		{`curl -Tshell.php https://target.lab.local/upload/`, true},
		{`curl -Ffile=@payload.txt https://target.lab.local/upload`, true},
		{`curl -d@payload.json https://target.lab.local/api`, true},
		// Read-only short flags whose values are attached or separate stay
		// read-only, including the read-only -D (headers) and -f (fail) that
		// share a case-insensitive spelling with -d and -F.
		{`curl -sfL https://target.lab.local/`, false},
		{`curl -oout.html https://target.lab.local/`, false},
		{`curl -b'cookies.txt' https://target.lab.local/`, false},
		{`curl -w'%{http_code}' https://target.lab.local/`, false},
		{`curl -D- https://target.lab.local/`, false},
		{`curl -Dheaders.txt https://target.lab.local/`, false},
		{`curl -H'Accept: */*' -I https://target.lab.local/`, false},
		{`curl -f --fail-with-body https://target.lab.local/`, false},
		{`wget -T 10 --spider https://target.lab.local/`, false},
	}
	for _, c := range cases {
		input, _ := json.Marshal(map[string]string{"command": c.command})
		hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
		if len(hosts) != 1 || hosts[0] != "target.lab.local" {
			t.Errorf("%s: hosts = %v, want [target.lab.local]", c.command, hosts)
		}
		if mutating != c.mutating {
			t.Errorf("%s: mutating = %v, want %v", c.command, mutating, c.mutating)
		}
	}
}

// An attached-value upload is refused for a missing baseline instead of being
// recorded as the read-only baseline for the host.
func TestStatefulGuardRefusesAttachedValueUploadWithoutBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	input := json.RawMessage(`{"command":"curl -Tshell.php https://target.lab.local/upload/"}`)
	if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err == nil {
		t.Fatal("attached-value upload was allowed with no baseline")
	}
	RecordStatefulReadOnly(ctx, "Bash", input, "", "")
	if g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("a mutating upload was recorded as the read-only baseline")
	}
}

// A mutating -X verb inside a short-option cluster (curl -sSX POST) is refused
// for a missing baseline instead of being recorded as the read-only baseline
// for the host, the same double fail-open the attached-body-flag case guards.
func TestStatefulGuardRefusesClusteredMethodFlagWithoutBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
	input := json.RawMessage(`{"command":"curl -sSX POST https://target.lab.local/api/promote"}`)
	if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err == nil {
		t.Fatal("a clustered -sSX POST was allowed with no baseline")
	}
	RecordStatefulReadOnly(ctx, "Bash", input, "", "")
	if g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("a clustered mutation was recorded as the read-only baseline")
	}
}

// A multi-host mutating command blocked on a later host must not leak leases
// for earlier free hosts, while preserving any lease the caller already held.
func TestCheckStatefulToolMultiHostLeaseAcquisitionIsAtomic(t *testing.T) {
	g := NewStatefulTargetGuard()
	g.RecordBaseline("task-1", "a.lab.local")
	g.RecordBaseline("task-1", "b.lab.local")
	g.RecordBaseline("task-1", "c.lab.local")
	if ok, _ := g.AcquireMutationLease("task-1", "b.lab.local", 10); !ok {
		t.Fatal("setup lease on b.lab.local failed")
	}
	if ok, _ := g.AcquireMutationLease("task-1", "c.lab.local", 20); !ok {
		t.Fatal("setup lease on c.lab.local failed")
	}

	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 20)
	input := json.RawMessage(`{"command":"curl -X POST https://a.lab.local/api && curl -X POST https://c.lab.local/api && curl -X POST https://b.lab.local/api"}`)
	err := CheckStatefulTool(ctx, "Bash", input, "", "")
	if err == nil || !strings.Contains(err.Error(), "b.lab.local") || !strings.Contains(err.Error(), "intent #10") {
		t.Fatalf("expected conflict on b.lab.local held by #10, got %v", err)
	}
	if sts := g.LeaseStatuses("task-1", "a.lab.local"); len(sts) != 0 {
		t.Fatalf("blocked multi-host call leaked lease on a.lab.local: %+v", sts)
	}
	if sts := g.LeaseStatuses("task-1", "c.lab.local"); len(sts) != 1 || sts[0].HolderIntentID != 20 {
		t.Fatalf("existing lease on c.lab.local must stay held by #20, got %+v", sts)
	}
}

// Canceling WaitForMutationLease must not acquire the lease even if the host is
// already free or becomes free as the context cancels.
func TestWaitForMutationLeaseCancelledDoesNotAcquire(t *testing.T) {
	t.Run("already_cancelled_free_host", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res := g.WaitForMutationLease(ctx, "task-1", "api.lab.local", 2, time.Second, 5*time.Millisecond)
		if res.Acquired {
			t.Fatalf("cancelled wait acquired lease: %+v", res)
		}
		if sts := g.LeaseStatuses("task-1", "api.lab.local"); len(sts) != 0 {
			t.Fatalf("cancelled wait left lease behind: %+v", sts)
		}
	})

	t.Run("cancelled_after_holder_releases", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		if ok, _ := g.AcquireMutationLease("task-1", "api.lab.local", 1); !ok {
			t.Fatal("setup lease failed")
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(15 * time.Millisecond)
			g.ReleaseIntent("task-1", 1)
			cancel()
		}()
		// Long poll interval guarantees the select wakes on ctx.Done() after the
		// holder has released the lease.
		res := g.WaitForMutationLease(ctx, "task-1", "api.lab.local", 2, 2*time.Second, time.Second)
		if res.Acquired {
			t.Fatalf("cancelled wait acquired lease on ctx.Done(): %+v", res)
		}
		if sts := g.LeaseStatuses("task-1", "api.lab.local"); len(sts) != 0 {
			t.Fatalf("cancelled wait left lease behind after release: %+v", sts)
		}
	})

	t.Run("cancelled_while_waiting_on_mutex", func(t *testing.T) {
		g := NewStatefulTargetGuard()
		ctx, cancel := context.WithCancel(context.Background())

		g.mu.Lock()
		done := make(chan WaitLeaseResult, 1)
		go func() {
			done <- g.WaitForMutationLease(ctx, "task-1", "api.lab.local", 12, time.Second, 5*time.Millisecond)
		}()
		// Allow WaitForMutationLease to pass the initial ctx.Err() check and block on g.mu.Lock().
		time.Sleep(20 * time.Millisecond)
		cancel()
		g.mu.Unlock()

		res := <-done
		if res.Acquired {
			t.Fatalf("cancelled wait acquired lease under mutex contention: %+v", res)
		}
		if sts := g.LeaseStatuses("task-1", "api.lab.local"); len(sts) != 0 {
			t.Fatalf("cancelled wait left lease behind under mutex contention: %+v", sts)
		}
	})
}

func TestClassifyHTTPActionADBCommandsAndCompoundMutations(t *testing.T) {
	cases := []struct {
		name      string
		tool      string
		command   string
		rendered  string
		wantMut   bool
		wantHosts []string
	}{
		{
			name:    "adb_am_start_https_deeplink",
			tool:    "Bash",
			command: `adb shell am start -a android.intent.action.VIEW -d "https://example.com/path?a=1&b=2"`,
			wantMut: false,
		},
		{
			name:    "adb_serial_am_start_custom_scheme_with_http_query",
			tool:    "Bash",
			command: `adb -s emulator-5554 shell am start -d "oversecured://ovaa/webview?url=http://example.com/"`,
			wantMut: false,
		},
		{
			name:    "adb_usb_flag_am_start",
			tool:    "Bash",
			command: `adb -d shell am start -n oversecured.ovaa/.activities.WebViewActivity -d https://example.com/`,
			wantMut: false,
		},
		{
			name:    "adb_quoted_shell_am_start",
			tool:    "Bash",
			command: `adb shell "am start -a android.intent.action.VIEW -d 'https://example.com/deep'"`,
			wantMut: false,
		},
		{
			name:    "adb_am_broadcast",
			tool:    "Bash",
			command: `adb shell am broadcast -a com.example.ACTION -d https://example.com/notify`,
			wantMut: false,
		},
		{
			name:    "adb_am_startservice",
			tool:    "Bash",
			command: `adb shell am startservice -d https://example.com/svc`,
			wantMut: false,
		},
		{
			name:    "adb_am_start_foreground_service",
			tool:    "Bash",
			command: `adb shell am start-foreground-service -d https://example.com/fsvc`,
			wantMut: false,
		},
		{
			name:    "adb_content_query",
			tool:    "Bash",
			command: `adb shell content query --uri content://oversecured.ovaa.provider/items`,
			wantMut: false,
		},
		{
			name:    "adb_content_insert_with_url",
			tool:    "Bash",
			command: `adb shell content insert --uri content://oversecured.ovaa.provider/items --bind url:s:https://example.com/x`,
			wantMut: false,
		},
		{
			name:    "adb_content_update_delete",
			tool:    "Bash",
			command: `adb shell content update --uri content://oversecured.ovaa.provider/items --bind url:s:https://example.com/x && adb shell content delete --uri content://oversecured.ovaa.provider/items --where "url='https://example.com/x'"`,
			wantMut: false,
		},
		{
			name:    "adb_logcat_dump_piped_grep",
			tool:    "Bash",
			command: `adb logcat -d | grep https://example.com`,
			wantMut: false,
		},
		{
			name:    "adb_wrapped_env_timeout",
			tool:    "Bash",
			command: `env ANDROID_SERIAL=emulator-5554 timeout 15 adb shell am start -d https://example.com/x`,
			wantMut: false,
		},
		{
			name:    "adb_in_cmdsubst_assignment",
			tool:    "Bash",
			command: `OUT=$(adb shell am start -d "https://example.com/foo")`,
			wantMut: false,
		},
		{
			name:    "direct_am_start_in_shell_send",
			tool:    "shell_send",
			command: `am start -a android.intent.action.VIEW -d https://example.com/direct`,
			wantMut: false,
		},
		{
			name:     "rendered_text_adb_am_start",
			tool:     "custom_shell",
			rendered: `adb shell am start -a android.intent.action.VIEW -d https://example.com/foo`,
			wantMut:  false,
		},
		{
			name:      "compound_adb_and_curl_body",
			tool:      "Bash",
			command:   `adb shell am start -d https://example.com/open && curl -d x https://example.com/api`,
			wantMut:   true,
			wantHosts: []string{"example.com"},
		},
		{
			name:      "compound_adb_and_curl_post_different_host",
			tool:      "Bash",
			command:   `adb -s emulator-5554 shell am start -d https://deeplink.example.com/x && curl -X POST https://api.example.com/items`,
			wantMut:   true,
			wantHosts: []string{"api.example.com"},
		},
		{
			name:      "adb_with_nested_curl_cmdsubst",
			tool:      "Bash",
			command:   `adb shell am start -d "https://deeplink.example.com/$(curl -d x https://api.example.com/v1)"`,
			wantMut:   true,
			wantHosts: []string{"api.example.com"},
		},
		{
			name:      "adb_shell_running_curl_post",
			tool:      "Bash",
			command:   `adb shell "curl -X POST https://example.com/api -d a=1"`,
			wantMut:   true,
			wantHosts: []string{"example.com"},
		},
		{
			name:      "httpie_post_mutation",
			tool:      "Bash",
			command:   `http POST https://api.example.com/items name=test`,
			wantMut:   true,
			wantHosts: []string{"api.example.com"},
		},
		{
			name:      "python_requests_post_mutation",
			tool:      "Bash",
			command:   `python3 -c 'import requests; requests.post("https://api.example.com/items", json={"a":1})'`,
			wantMut:   true,
			wantHosts: []string{"api.example.com"},
		},
		{
			name:      "wget_post_data_mutation",
			tool:      "Bash",
			command:   `wget --post-data 'a=1' https://api.example.com/items`,
			wantMut:   true,
			wantHosts: []string{"api.example.com"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var input json.RawMessage
			if tc.command != "" {
				if tc.tool == "shell_send" {
					input, _ = json.Marshal(map[string]string{"text": tc.command})
				} else {
					input, _ = json.Marshal(map[string]string{"command": tc.command})
				}
			}
			hosts, mut := ClassifyHTTPAction(tc.tool, input, tc.rendered, "")
			if mut != tc.wantMut {
				t.Fatalf("ClassifyHTTPAction(%q): mutating = %v, want %v (hosts=%v)", tc.command+tc.rendered, mut, tc.wantMut, hosts)
			}
			if len(tc.wantHosts) > 0 {
				if len(hosts) != len(tc.wantHosts) {
					t.Fatalf("ClassifyHTTPAction(%q): hosts = %v, want %v", tc.command+tc.rendered, hosts, tc.wantHosts)
				}
				for i, wh := range tc.wantHosts {
					if hosts[i] != wh {
						t.Fatalf("ClassifyHTTPAction(%q): hosts[%d] = %q, want %q (all=%v)", tc.command+tc.rendered, i, hosts[i], wh, hosts)
					}
				}
			}
		})
	}
}

func TestStatefulGuardAllowsADBDeeplinkWithoutPoisoningBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)

	adbInput, _ := json.Marshal(map[string]string{
		"command": `adb -s emulator-5554 shell am start -a android.intent.action.VIEW -d "https://target.lab.local/open?x=1"`,
	})
	if err := CheckStatefulTool(ctx, "Bash", adbInput, "", ""); err != nil {
		t.Fatalf("adb deeplink unexpectedly refused: %v", err)
	}
	RecordStatefulReadOnly(ctx, "Bash", adbInput, "", "")
	if g.HasBaseline("task-1", "target.lab.local") {
		t.Fatal("adb deeplink must not record an HTTP read-only baseline for target.lab.local")
	}

	// A subsequent HTTP mutation to target.lab.local still requires a real GET baseline.
	curlInput, _ := json.Marshal(map[string]string{
		"command": `curl -d "x=1" https://target.lab.local/api`,
	})
	if err := CheckStatefulTool(ctx, "Bash", curlInput, "", ""); err == nil {
		t.Fatal("curl mutation after adb deeplink must still require a read-only HTTP baseline")
	}
}

func TestClassifyHTTPActionReadOnlyPipelinesAndPositiveControls(t *testing.T) {
	readOnlyCases := []struct {
		name      string
		command   string
		wantHosts []string
	}{
		{
			name:      "curl_pipe_tr_delete",
			command:   `curl -s http://target.lab.local/ | tr -d '\r'`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "curl_pipe_cut_delimiter",
			command:   `curl -s http://target.lab.local/ | cut -d '"' -f2`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "curl_pipe_base64_decode",
			command:   `curl -s http://target.lab.local/ | base64 -d`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "curl_pipe_grep_fixed",
			command:   `curl -s http://target.lab.local/ | grep -F admin`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "curl_pipe_awk_field_sep",
			command:   `curl -s http://target.lab.local/ | awk -F: '{print $1}'`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "nmap_fast_mode",
			command:   `nmap -F 10.0.0.5`,
			wantHosts: []string{"10.0.0.5"},
		},
		{
			name:      "nuclei_json_output",
			command:   `nuclei -u http://target.lab.local --json`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "httpx_json_output",
			command:   `httpx -u http://target.lab.local --json`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "bracket_dir_test_and_curl",
			command:   `[ -d /workspace ] && curl http://target.lab.local/`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "double_bracket_dir_test_and_curl",
			command:   `[[ -d /workspace ]] && curl http://target.lab.local/`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "test_dir_and_curl",
			command:   `test -d /workspace && curl -s http://target.lab.local/`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "bash_c_readonly_pipeline",
			command:   `bash -c 'curl -s http://target.lab.local/ | tr -d "\r"'`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "xargs_delim_grep_fixed",
			command:   `curl -s http://target.lab.local/ | xargs -d '\n' grep -F admin`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "python_debug_flag_get",
			command:   `python3 -d -c 'import requests; requests.get("https://target.lab.local/api")'`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "python_embedded_readonly_curl_pipe_tr",
			command:   `python3 -c 'import os; os.system("curl -s https://target.lab.local/api | tr -d \r")'`,
			wantHosts: []string{"target.lab.local"},
		},
		{
			name:      "eval_readonly_curl_pipe_tr",
			command:   `eval "curl https://target.lab.local/api | tr -d '\r'"`,
			wantHosts: []string{"target.lab.local"},
		},
	}
	for _, tc := range readOnlyCases {
		t.Run("readonly/"+tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
			if mutating {
				t.Fatalf("%s: classified as mutating, want read-only (hosts=%v)", tc.command, hosts)
			}
			if len(tc.wantHosts) > 0 && (len(hosts) == 0 || hosts[0] != tc.wantHosts[0]) {
				t.Fatalf("%s: hosts = %v, want %v", tc.command, hosts, tc.wantHosts)
			}

			// Guard must allow read-only pipeline without a prior baseline and record baseline.
			g := NewStatefulTargetGuard()
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
			if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err != nil {
				t.Fatalf("%s: CheckStatefulTool blocked read-only command: %v", tc.command, err)
			}
			RecordStatefulReadOnly(ctx, "Bash", input, "", "")
			for _, h := range tc.wantHosts {
				if !g.HasBaseline("task-1", h) {
					t.Fatalf("%s: expected read-only baseline recorded for %s", tc.command, h)
				}
			}
		})
	}

	mutatingCases := []struct {
		name    string
		command string
	}{
		{"curl_dash_d", `curl -d 'a=1' http://target.lab.local/api`},
		{"curl_dash_F", `curl -F 'file=@payload.txt' http://target.lab.local/upload`},
		{"curl_json", `curl --json '{"role":"admin"}' http://target.lab.local/api`},
		{"curl_X_POST", `curl -X POST http://target.lab.local/api`},
		{"wget_post_data", `wget --post-data 'a=1' http://target.lab.local/api`},
		{"python_requests_post", `python3 -c 'import requests; requests.post("http://target.lab.local/api", json={"a":1})'`},
		{"sqlmap_data", `sqlmap -u http://target.lab.local/api --data="id=1"`},
		{"curl_d_piped_to_tr", `curl -d 'a=1' http://target.lab.local/api | tr -d '\r'`},
		{"readonly_then_curl_post", `curl -s http://target.lab.local/ | grep -F admin && curl -X POST http://target.lab.local/api`},
		{"timeout_httpie_post", `timeout 10 http POST http://target.lab.local/api a=1`},
		{"xargs_curl_post", `echo id | xargs -I{} curl -X POST -d 'x=1' http://target.lab.local/{}`},
		{"xargs_replace_no_eq_curl_post", `printf '%s\n' id | xargs --replace curl -X POST https://target.lab.local/api/{}`},
		{"xargs_replace_eq_curl_post", `printf '%s\n' id | xargs --replace={} curl -X POST https://target.lab.local/api/{}`},
		{"xargs_eof_no_eq_curl_post", `printf '%s\n' id | xargs --eof curl -X POST https://target.lab.local/api`},
		{"bash_c_curl_d", `bash -c 'curl -d x http://target.lab.local/api'`},
		{"python_os_system_curl_post", `python3 -c 'import os; os.system("curl -X POST https://target.lab.local/api")'`},
		{"python_subprocess_list_curl_post", `python3 -c 'import subprocess; subprocess.run(["curl", "-X", "POST", "https://target.lab.local/api"])'`},
		{"python_heredoc_curl_post", "python3 -d <<'EOF'\nimport os\nos.system(\"curl -X POST https://target.lab.local/api\")\nEOF"},
		{"node_execsync_wget_post", `node -e 'require("child_process").execSync("wget --post-data a=1 https://target.lab.local/api")'`},
		{"exec_curl_post", `exec curl -X POST https://target.lab.local/api`},
		{"exec_flags_curl_post", `exec -a fake -c -l curl -X POST https://target.lab.local/api`},
		{"busybox_wget_post_data", `busybox wget --post-data 'a=1' https://target.lab.local/api`},
		{"eval_curl_post", `eval "curl -X POST https://target.lab.local/api"`},
	}
	for _, tc := range mutatingCases {
		t.Run("mutating/"+tc.name, func(t *testing.T) {
			input, _ := json.Marshal(map[string]string{"command": tc.command})
			hosts, mutating := ClassifyHTTPAction("Bash", input, "", "")
			if !mutating {
				t.Fatalf("%s: classified as read-only, want mutating (hosts=%v)", tc.command, hosts)
			}
			g := NewStatefulTargetGuard()
			ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-1", 1)
			if err := CheckStatefulTool(ctx, "Bash", input, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required") {
				t.Fatalf("%s: expected pre-mutation baseline block, got %v", tc.command, err)
			}
		})
	}
}

func TestCheckStatefulToolClassifiesWireToolRequests(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire", 7)

	post := json.RawMessage(`{"method":"POST","url":"http://app.example.test/change","headers":[{"name":"Content-Length","value":"4"}],"body":"data"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", post, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required") {
		t.Fatalf("RawHTTP POST without baseline = %v", err)
	}
	RecordStatefulReadOnly(ctx, "RawHTTP", json.RawMessage(`{"method":"GET","url":"http://app.example.test/"}`), "", "")
	if err := CheckStatefulTool(ctx, "RawHTTP", post, "", ""); err != nil {
		t.Fatalf("RawHTTP POST after baseline = %v", err)
	}

	// A mixed race with any mutating request is not read-only.
	g2 := NewStatefulTargetGuard()
	ctx2 := WithStatefulActor(WithStatefulGuard(context.Background(), g2), "task-wire", 8)
	mixed := json.RawMessage(`{"mode":"last_byte_h1","requests":[{"method":"GET","url":"http://race.example.test/a"},{"method":"POST","url":"http://race.example.test/b"}]}`)
	if err := CheckStatefulTool(ctx2, "RaceHTTP", mixed, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host race.example.test") {
		t.Fatalf("RaceHTTP mixed without baseline = %v", err)
	}
}

func TestWireStatefulClassificationUsesOnlyDeclaredURLsAndToolShapes(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-shape", 7)

	// A URL hidden in a header must not create a baseline on that host.
	getA := json.RawMessage(`{"method":"GET","url":"http://a.example.test/","headers":[{"name":"X-Ref","value":"http://b.example.test/"}]}`)
	RecordStatefulReadOnly(ctx, "RawHTTP", getA, "", "")
	if !g.HasBaseline("task-wire-shape", "a.example.test") || g.HasBaseline("task-wire-shape", "b.example.test") {
		t.Fatalf("baselines a=%v b=%v", g.HasBaseline("task-wire-shape", "a.example.test"), g.HasBaseline("task-wire-shape", "b.example.test"))
	}
	// A GET with a non-empty body is mutating and must not create a baseline for any host.
	getWithBody := json.RawMessage(`{"method":"GET","url":"http://a2.example.test/","body":"http://b.example.test/"}`)
	RecordStatefulReadOnly(ctx, "RawHTTP", getWithBody, "", "")
	if g.HasBaseline("task-wire-shape", "a2.example.test") || g.HasBaseline("task-wire-shape", "b.example.test") {
		t.Fatalf("body GET unexpectedly got baseline credit: a2=%v b=%v", g.HasBaseline("task-wire-shape", "a2.example.test"), g.HasBaseline("task-wire-shape", "b.example.test"))
	}
	postB := json.RawMessage(`{"method":"POST","url":"http://b.example.test/change"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", postB, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host b.example.test") {
		t.Fatalf("payload host got baseline credit: %v", err)
	}

	// RawHTTP execution ignores requests; the quoted method still classifies POST.
	rawPostWithExtra := json.RawMessage(`{"method":"POST","url":"http://c.example.test/change","requests":1}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", rawPostWithExtra, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host c.example.test") {
		t.Fatalf("RawHTTP request-shape bypass: %v", err)
	}
	if lease := g.LeaseStatuses("task-wire-shape", "c.example.test"); len(lease) != 0 {
		t.Fatalf("rejected RawHTTP acquired lease: %+v", lease)
	}

	// RaceHTTP execution ignores top-level method; single.method is POST.
	raceSinglePost := json.RawMessage(`{"single":{"method":"POST","url":"http://d.example.test/change"},"count":2,"method":1}`)
	if err := CheckStatefulTool(ctx, "RaceHTTP", raceSinglePost, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host d.example.test") {
		t.Fatalf("RaceHTTP single-shape bypass: %v", err)
	}

	// Malformed batch shapes fail closed before acquiring anything.
	malformed := json.RawMessage(`{"requests":[{"url":"http://e.example.test/a"},{"url":"http://e.example.test/b"}],"single":{"url":"http://e.example.test/c"}}`)
	if err := CheckStatefulTool(ctx, "RaceHTTP", malformed, "", ""); err == nil || !strings.Contains(err.Error(), "cannot verify RaceHTTP") {
		t.Fatalf("malformed RaceHTTP classification = %v", err)
	}
	if lease := g.LeaseStatuses("task-wire-shape", "e.example.test"); len(lease) != 0 {
		t.Fatalf("malformed RaceHTTP acquired lease: %+v", lease)
	}
}

func TestWireStatefulMutationHostsOnlyRequireBaselineAndLease(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-mix", 7)
	RecordStatefulReadOnly(ctx, "RawHTTP", json.RawMessage(`{"method":"GET","url":"http://a.example.test/"}`), "", "")

	mixed := json.RawMessage(`{"mode":"last_byte_h1","requests":[{"method":"POST","url":"http://a.example.test/change"},{"method":"GET","url":"http://b.example.test/read"}]}`)
	if err := CheckStatefulTool(ctx, "RaceHTTP", mixed, "", ""); err != nil {
		t.Fatalf("mixed race on baselined mutation host rejected: %v", err)
	}
	statuses := g.LeaseStatuses("task-wire-mix", "")
	if len(statuses) != 1 || statuses[0].Host != "a.example.test" {
		t.Fatalf("leases = %+v, want only mutation host a.example.test", statuses)
	}
	other := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-mix", 8)
	if err := CheckStatefulTool(other, "RawHTTP", json.RawMessage(`{"method":"POST","url":"http://a.example.test/x"}`), "", ""); err == nil || !strings.Contains(err.Error(), "mutation lease for host a.example.test") {
		t.Fatalf("mutation host lease not enforced: %v", err)
	}
	// A read-only host still needs no baseline and gets no lease.
	readOther := json.RawMessage(`{"mode":"last_byte_h1","requests":[{"method":"GET","url":"http://b.example.test/a"},{"method":"GET","url":"http://b.example.test/b"}]}`)
	if err := CheckStatefulTool(other, "RaceHTTP", readOther, "", ""); err != nil {
		t.Fatalf("read-only race rejected: %v", err)
	}
}

func TestCheckStatefulBaselineDoesNotAcquireWireLease(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-preflight", 7)
	RecordStatefulReadOnly(ctx, "RawHTTP", json.RawMessage(`{"method":"GET","url":"http://a.example.test/"}`), "", "")
	post := json.RawMessage(`{"method":"POST","url":"http://a.example.test/change"}`)
	if err := CheckStatefulBaseline(ctx, "RawHTTP", post, "", ""); err != nil {
		t.Fatalf("baseline preflight = %v", err)
	}
	if leases := g.LeaseStatuses("task-wire-preflight", ""); len(leases) != 0 {
		t.Fatalf("baseline preflight acquired lease: %+v", leases)
	}
}

func TestWireStatefulClassifiesRawWireAndRequestSequences(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-raw", 7)

	// raw_wire without a top-level method must infer POST from the raw request
	// line and require a baseline; a read-only raw_wire GET must not acquire a
	// lease and must not be rejected for a vhost Host header.
	rawPost := json.RawMessage(`{"url":"http://raw.example.test/change","raw_wire":"POST /change HTTP/1.1\r\nHost: raw.example.test\r\nContent-Length: 0\r\n\r\n"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", rawPost, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host raw.example.test") {
		t.Fatalf("raw_wire POST without baseline = %v", err)
	}
	rawGet := json.RawMessage(`{"url":"http://raw.example.test/","raw_wire":"GET / HTTP/1.1\r\nHost: internal.router\r\n\r\n"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", rawGet, "", ""); err != nil {
		t.Fatalf("read-only raw_wire GET rejected: %v", err)
	}
	if lease := g.LeaseStatuses("task-wire-raw", "raw.example.test"); len(lease) != 0 {
		t.Fatalf("read-only raw_wire acquired lease: %+v", lease)
	}

	// A smuggled mutating request line embedded later in raw_wire bytes must
	// not bypass the mutation baseline just because the first line is GET.
	smuggled := json.RawMessage(`{"url":"http://smug.example.test/","raw_wire":"GET / HTTP/1.1\r\nHost: x\r\n\r\nPOST /change HTTP/1.1\r\nHost: x\r\n\r\n"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", smuggled, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host smug.example.test") {
		t.Fatalf("smuggled POST inside raw_wire = %v", err)
	}

	// A pipelined POST hidden after a fixed-length body on the same raw string
	// must also require the baseline; the GET body boundary is verified, but
	// the trailing request makes the whole payload unsafe for lease-free use.
	bodySmuggled := json.RawMessage(`{"url":"http://body-smug.example.test/","raw_wire":"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 15\r\n\r\nGET / HTTP/1.1 POST /change HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", bodySmuggled, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host body-smug.example.test") {
		t.Fatalf("body-hidden POST inside raw_wire = %v", err)
	}

	// Ambiguous framing (Transfer-Encoding, duplicate/mismatched Content-Length)
	// is treated as mutating even when the visible method is GET.
	for name, payload := range map[string]string{
		"chunked":         "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"duplicate-cl":    "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
		"cl-mismatch":     "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nxx",
		"trailing-bytes":  "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\nEXTRA",
		"missing-newline": "GET / HTTP/1.1\r\nHost: x\r\n",
	} {
		data, _ := json.Marshal(map[string]any{"url": "http://ambig.example.test/", "raw_wire": payload})
		if err := CheckStatefulTool(ctx, "RawHTTP", json.RawMessage(data), "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host ambig.example.test") {
			t.Fatalf("%s ambiguous raw_wire not treated as mutating = %v", name, err)
		}
	}

	// A custom first-line method must be retained even when the payload also
	// carries a read-only-looking request line in a header value.
	customMethod := json.RawMessage(`{"url":"http://custom.example.test/","raw_wire":"FOO.BAR / HTTP/1.1\r\nHost: x\r\nX-Note: GET / HTTP/1.1\r\n\r\n"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", customMethod, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host custom.example.test") {
		t.Fatalf("custom first-line method inside raw_wire = %v", err)
	}

	// Structured requests with a body or framing headers are inspected too;
	// a GET with a body containing a POST request must require the baseline.
	structuredSmuggle := json.RawMessage(`{"requests":[{"method":"GET","url":"http://structured.example.test/","headers":[{"name":"Content-Length","value":"0"}],"body":"POST /change HTTP/1.1\r\nHost: structured.example.test\r\nContent-Length: 0\r\n\r\n"}]}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", structuredSmuggle, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host structured.example.test") {
		t.Fatalf("structured GET body smuggle = %v", err)
	}

	// A RawHTTP request sequence classifies every item: GET + raw_wire POST on
	// one host must require the mutation baseline on that host.
	seq := json.RawMessage(`{"requests":[
		{"url":"http://seq.example.test/a","raw_wire":"GET /a HTTP/1.1\r\nHost: internal.router\r\n\r\n"},
		{"url":"http://seq.example.test/b","raw_wire":"POST /b HTTP/1.1\r\nHost: internal.router\r\n\r\n"}
	]}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", seq, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host seq.example.test") {
		t.Fatalf("sequence POST without baseline = %v", err)
	}
	// A read-only sequence passes without a lease.
	seqGet := json.RawMessage(`{"requests":[
		{"url":"http://seq2.example.test/a","method":"GET"},
		{"url":"http://seq2.example.test/b","raw_wire":"GET /b HTTP/1.1\r\nHost: internal.router\r\n\r\n"}
	]}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", seqGet, "", ""); err != nil {
		t.Fatalf("read-only sequence rejected: %v", err)
	}
	if lease := g.LeaseStatuses("task-wire-raw", "seq2.example.test"); len(lease) != 0 {
		t.Fatalf("read-only sequence acquired lease: %+v", lease)
	}

	// RaceHTTP raw_wire single infers POST too.
	raceSingle := json.RawMessage(`{"single":{"url":"http://race-raw.example.test/change","raw_wire":"POST /change HTTP/1.1\r\nHost: x\r\n\r\n"},"count":2}`)
	if err := CheckStatefulTool(ctx, "RaceHTTP", raceSingle, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required for host race-raw.example.test") {
		t.Fatalf("RaceHTTP raw_wire single without baseline = %v", err)
	}
}

func TestWireStatefulCustomMethodRequiresBaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-wire-custom", 7)
	req := json.RawMessage(`{"method":"MOVE","url":"http://app.example.test/resource"}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", req, "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required") {
		t.Fatalf("custom mutating method skipped baseline: %v", err)
	}
	if leases := g.LeaseStatuses("task-wire-custom", ""); len(leases) != 0 {
		t.Fatalf("rejected custom method acquired lease: %+v", leases)
	}
}

func TestRawHTTPStatefulGuardPlaceholderSiblingsAndAmbiguousFallback(t *testing.T) {
	g := NewStatefulTargetGuard()
	ctx := WithStatefulActor(WithStatefulGuard(context.Background(), g), "task-placeholder", 9)

	// Ordinary top-level GET with schema-synthesized placeholder siblings stays read-only.
	plainGet := json.RawMessage(`{"method":"GET","url":"http://app.example.test/ok","timeout_ms":-1,"requests":[{}],"desync_probe":{},"waf_differential":{}}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", plainGet, "", ""); err != nil {
		t.Fatalf("ordinary GET with placeholder siblings rejected: %v", err)
	}
	if leases := g.LeaseStatuses("task-placeholder", ""); len(leases) != 0 {
		t.Fatalf("ordinary GET acquired lease: %+v", leases)
	}

	// Ambiguous top-level GET with Content-Length: 0 and non-empty body must still require baseline/lease.
	for name, payload := range map[string]string{
		"placeholder_desync_probe": `{"method":"GET","url":"http://app.example.test/smuggle","headers":[{"name":"Content-Length","value":"0"}],"body":"GET /admin HTTP/1.1\r\nHost: app.example.test\r\n\r\n","desync_probe":{}}`,
		"placeholder_requests":     `{"method":"GET","url":"http://app.example.test/smuggle","headers":[{"name":"Content-Length","value":"0"}],"body":"GET /admin HTTP/1.1\r\nHost: app.example.test\r\n\r\n","requests":[{}]}`,
	} {
		if err := CheckStatefulTool(ctx, "RawHTTP", json.RawMessage(payload), "", ""); err == nil || !strings.Contains(err.Error(), "pre-mutation baseline required") {
			t.Fatalf("%s: ambiguous fallback skipped baseline: %v", name, err)
		}
	}

	// Non-default positive timeout_ms on top-level conflicts with requests, while nonpositive default does not.
	conflictTimeout := json.RawMessage(`{"timeout_ms":100,"requests":[{"method":"GET","url":"http://app.example.test/x"}]}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", conflictTimeout, "", ""); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatalf("non-default timeout_ms with requests = %v", err)
	}
	defaultNegTimeout := json.RawMessage(`{"timeout_ms":-1,"requests":[{"method":"GET","url":"http://app.example.test/x"}]}`)
	if err := CheckStatefulTool(ctx, "RawHTTP", defaultNegTimeout, "", ""); err != nil {
		t.Fatalf("nonpositive default timeout_ms with requests rejected: %v", err)
	}
}
