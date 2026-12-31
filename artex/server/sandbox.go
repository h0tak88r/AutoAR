package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server & engine.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	CancelExec(ctx context.Context, taskID, execID string) error
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// pauseTaskForSandboxFailure shares the task-control transition so runtime, UI
// and persisted pause state agree. Deletion/terminal guards still apply.
func (s *Server) pauseTaskForSandboxFailure(taskID string, runnerErr error) {
	task, ok := s.m.Task(taskID)
	if !ok {
		return
	}
	if errors.Is(runnerErr, context.DeadlineExceeded) {
		// A runner transport timeout says nothing about the task deadline:
		// the caller skips this callback once the task context is done, so a
		// deadline from the runner means the runner is unavailable.
		log.Printf("[sandbox] runner transport timeout for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	} else {
		log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	}
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		log.Printf("[sandbox] task %s pause: %v", taskID, err)
	}
}

// WithSandbox configures the panel's sandbox execution mode ("required" or "off")
// and its artex-runner client (CONTRACT.md §6).
func WithSandbox(client SandboxClient, mode string) Option {
	return func(s *Server) {
		s.sandboxClient = client
		s.sandboxMode = mode
	}
}

// LogSandboxOffBanner logs one prominent startup warning when ARTEX_SANDBOX=off
// is explicitly selected (CONTRACT.md §6).
func LogSandboxOffBanner() {
	bar := strings.Repeat("!", 78)
	log.Print("[sandbox] " + bar)
	log.Print("[sandbox] !! WARNING: SANDBOX IS OFF (ARTEX_SANDBOX=off) — EXPLICIT DEGRADED MODE.")
	log.Print("[sandbox] !! Agent commands will execute locally on the panel container instead of")
	log.Print("[sandbox] !! isolated per-task artex-worker containers. Do not use with untrusted targets.")
	log.Print("[sandbox] " + bar)
}

// A single health response governs both standard and heavy starts in one
// scheduling pass. A legacy runner can accept only standard tasks.
type sandboxReadiness struct {
	required bool
	health   sandbox.HealthResponse
	err      error
}

func probeSandbox(ctx context.Context, mode string, client SandboxClient) sandboxReadiness {
	if mode != sandbox.ModeRequired {
		return sandboxReadiness{}
	}
	r := sandboxReadiness{required: true}
	if client == nil {
		r.err = fmt.Errorf("%w: ARTEX_SANDBOX=required but no runner client is configured (set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
		return r
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := client.Health(hctx)
	switch {
	case err != nil:
		r.err = fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
	case !h.OK || !h.Docker:
		r.err = fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
	default:
		r.health = h
	}
	return r
}

func (r sandboxReadiness) check(profile string) error {
	if r.err != nil || profile != db.WorkerMemoryProfileHeavy {
		return r.err
	}
	if !r.required {
		return fmt.Errorf("worker_memory_profile=heavy requires ARTEX_SANDBOX=required")
	}
	p := r.health.WorkerMemoryProfiles
	if p == nil || !p.HeavyEnabled || p.StandardMiB <= 0 || p.HeavyMiB <= p.StandardMiB ||
		p.HeavyMiB < sandbox.MinWorkerMemoryMiB || p.HeavyMiB > sandbox.MaxWorkerMemoryMiB {
		return fmt.Errorf("heavy worker memory profile is not enabled on the sandbox runner (set %s)", sandbox.EnvWorkerHeavyMemoryMiB)
	}
	return nil
}

func (s *Server) checkSandboxReady(ctx context.Context) error {
	return s.checkSandboxWorkerMemoryProfile(ctx, db.WorkerMemoryProfileStandard)
}

func (s *Server) checkSandboxWorkerMemoryProfile(ctx context.Context, profile string) error {
	if problem := s.guardProblem(); problem != "" {
		return errors.New("cannot start task: " + problem)
	}
	return probeSandbox(ctx, s.sandboxMode, s.sandboxClient).check(profile)
}

// workerMemoryProfilesResponse reports what the sandbox runner currently accepts
// so the new-task form only offers an enabled heavy profile.
type workerMemoryProfilesResponse struct {
	StandardMiB     int64 `json:"standard_mib,omitempty"`
	HeavyMiB        int64 `json:"heavy_mib,omitempty"`
	HeavyAvailable  bool  `json:"heavy_available"`
	SandboxRequired bool  `json:"sandbox_required"`
}

func (s *Server) getWorkerMemoryProfiles(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	rdy := probeSandbox(ctx, s.sandboxMode, s.sandboxClient)
	out := workerMemoryProfilesResponse{SandboxRequired: rdy.required}
	if p := rdy.health.WorkerMemoryProfiles; p != nil {
		out.StandardMiB, out.HeavyMiB = p.StandardMiB, p.HeavyMiB
		out.HeavyAvailable = rdy.check(db.WorkerMemoryProfileHeavy) == nil
	}
	writeJSON(w, 200, out)
}

// A runner rebuilding its inventory can return 404 for a live worker.
// Both Kill and Delete need proof of absence before freeing a heavy slot.
func confirmMissingSandbox(ctx context.Context, m *Manager, client SandboxClient, taskID string) error {
	if m == nil || m.HeavyConcurrencyLimit() == 0 || !m.ResolveTask(taskID).isHeavy() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := client.Health(ctx)
	if err != nil || !h.OK || !h.Docker || !completeSandboxInventory(h) || slices.Contains(h.TaskIDs, taskID) {
		return errSandboxCleanupPending
	}
	return nil
}

// Kill stops commands but keeps the worker's bind/subPath mount and proxy alive.
// Directory staging needs Delete to finish first; an uncertain cleanup must
// leave the task files untouched so the operation can be retried.
func (s *Server) releaseTaskSandbox(ctx context.Context, taskID string) error {
	if s.sandboxMode != sandbox.ModeRequired {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("release task %s sandbox: %w", taskID, sandbox.ErrRunnerUnavailable)
	}
	// Kubernetes cleanup waits for both worker and proxy Pod deletion.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	resp, err := s.sandboxClient.Delete(ctx, taskID)
	if errors.Is(err, sandbox.ErrNotFound) {
		err = confirmMissingSandbox(ctx, s.m, s.sandboxClient, taskID)
	} else if err == nil && !resp.Deleted {
		err = errSandboxCleanupPending
	}
	if err != nil {
		return fmt.Errorf("release task %s sandbox: %w", taskID, err)
	}
	return nil
}

// taskSandboxRunInfo builds the per-task sandbox metadata (including scope
// domains and CIDRs for the per-task egress proxy) from PostgreSQL.
func taskSandboxRunInfo(pg *db.DB, dataDir, taskID string) agent.SandboxRunInfo {
	// A policy error clears the initial grants. Refreshes also return the
	// error so callers can distinguish an unavailable policy from an empty one.
	info, _ := taskSandboxRunInfoChecked(pg, dataDir, taskID)
	info.RefreshScope = func(ctx context.Context) ([]string, []string, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		fresh, err := taskSandboxRunInfoCheckedContext(ctx, pg, dataDir, taskID)
		if err != nil {
			return nil, nil, err
		}
		return fresh.ScopeDomains, fresh.ScopeCIDRs, nil
	}
	info.PinPathGrants = func(ctx context.Context) ([]sandbox.PathGrant, func(), error) {
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if pg == nil || err != nil || tid <= 0 {
			return nil, nil, errors.New("missing task path policy")
		}
		return pg.PinTaskPathGrants(ctx, tid)
	}
	info.ResolveDeny = func(ctx context.Context) ([]sandbox.DenyRule, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fresh, err := taskSandboxRunInfoCheckedContext(ctx, pg, dataDir, taskID)
		if err != nil {
			return nil, err
		}
		return fresh.DenyRules, nil
	}
	info.NetworkAccessRules = func(ctx context.Context) ([]db.AssetInterceptRule, error) {
		if pg == nil {
			return nil, errors.New("no database")
		}
		tid, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || tid <= 0 {
			return nil, fmt.Errorf("invalid task id %q", taskID)
		}
		var enabled bool
		if err := pg.QueryRowContext(ctx, `SELECT target_gate FROM tasks WHERE id=$1`, tid).Scan(&enabled); err != nil {
			return nil, err
		}
		// Declarations must not ask an operator to approve an explicitly blocked
		// destination even when runtime target-gate enforcement is disabled.
		rules, _, err := pg.Assets().HuntRulesContext(ctx, tid)
		return rules, err
	}
	return info
}

// taskRules are the rules of a task, the global block rules included.
type taskRules struct{ allow, block []db.AssetInterceptRule }

// taskSandboxRunInfoChecked is taskSandboxRunInfo plus the read errors it met.
// The returned scope is the same either way; a caller that persists the scope
// (the egress-guard export) uses the error to refuse a partial result.
func taskSandboxRunInfoChecked(pg *db.DB, dataDir, taskID string) (agent.SandboxRunInfo, error) {
	return taskSandboxRunInfoCheckedContext(context.Background(), pg, dataDir, taskID)
}

func taskSandboxRunInfoCheckedContext(ctx context.Context, pg *db.DB, dataDir, taskID string) (agent.SandboxRunInfo, error) {
	info, _, err := readTaskScope(ctx, pg, dataDir, taskID, true)
	return info, err
}

// readTaskScope reads the scope of a task and its block and allow rules. With
// openAllowed an allow rule opens its host like an approved scope row does. Without
// it only what a person approved counts, so not what Turbo did for them.
func readTaskScope(ctx context.Context, pg *db.DB, dataDir, taskID string, openAllowed bool) (agent.SandboxRunInfo, taskRules, error) {
	var rules taskRules
	info := agent.SandboxRunInfo{
		TaskID:  taskID,
		TaskDir: filepath.Join(dataDir, "tasks", taskID),
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return info, rules, err
	}
	if pg == nil {
		return info, rules, errors.New("no database")
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return info, rules, fmt.Errorf("invalid task id %q", taskID)
	}
	var errs []error
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	addDom := func(d string, port int) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		// Only addExact produces the "=" marker for exact hosts. A suffix
		// value that starts with it is dropped, so it cannot be read as an
		// exact grant. A suffix that merely contains "=" stays here: the
		// overlay still rejects it when it is not a hostname.
		if d == "" || strings.HasPrefix(d, "=") {
			return
		}
		wire := db.FormatScopeDomainWire(d, false, port)
		if !seenDom[wire] {
			seenDom[wire] = true
			info.ScopeDomains = append(info.ScopeDomains, wire)
		}
	}
	addCIDR := func(c string, port int) {
		wire := db.FormatScopeCIDRWire(c, port)
		if wire != "" && !seenCIDR[wire] {
			seenCIDR[wire] = true
			info.ScopeCIDRs = append(info.ScopeCIDRs, wire)
		}
	}
	// addExact records one hostname. The leading "=" tells the egress policy
	// to match that name only. A value that is not a single host is dropped,
	// so a target approval cannot widen into a suffix.
	addExact := func(d string, port int) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d == "" || strings.ContainsAny(d, "*= \t") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
			return
		}
		marked := db.FormatScopeDomainWire(d, true, port)
		if !seenDom[marked] {
			seenDom[marked] = true
			info.ScopeDomains = append(info.ScopeDomains, marked)
		}
	}
	seenDeny := map[string]int{}
	ignoredDenyKinds := 0
	addDeny := func(r db.AssetInterceptRule) {
		if !r.Enabled {
			return
		}
		// A stored rule may be older than the checks of the write path.
		req := assetInterceptRuleReq{Kind: r.Kind, Pattern: r.Pattern}
		if err := validateStoredBlockRule(&req); err != nil {
			errs = append(errs, fmt.Errorf("deny rule %d: %w", r.ID, err))
			return
		}
		switch req.Kind {
		case "exact_url", "fuzzy_url", "fuzzy_ip":
			// URL and fuzzy-IP rules remain enforced by the target gate; they have
			// no safe L3/L4 representation for a raw socket policy.
			ignoredDenyKinds++
			return
		}
		key := req.Kind + "\x00" + req.Pattern
		if at, seen := seenDeny[key]; seen {
			if r.Spares == "" { // a person's rule with the text of a built-in one yields for nothing
				info.DenyRules[at].Spares = ""
			}
			return
		}
		seenDeny[key] = len(info.DenyRules)
		info.DenyRules = append(info.DenyRules, sandbox.DenyRule{Kind: req.Kind, Pattern: req.Pattern, Spares: r.Spares})
	}
	var companyIDs []int64
	seenComp := map[int64]bool{}
	if rows, err := pg.QueryContext(ctx, `SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,''), COALESCE(company_id,0), COALESCE(port,0) FROM task_scope WHERE task_id=$1 AND approved_by_operator=true AND COALESCE(expanded,false)=false AND ($2 OR source='manual' OR opened_at_start IS TRUE)`, tid, openAllowed); err == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, dom, netStr, val string
			var compID int64
			var port int
			if err := rows.Scan(&kind, &dom, &netStr, &val, &compID, &port); err != nil {
				errs = append(errs, fmt.Errorf("task_scope: %w", err))
			} else {
				switch kind {
				case "company":
					if compID > 0 && !seenComp[compID] {
						seenComp[compID] = true
						companyIDs = append(companyIDs, compID)
					}
				case "domain", "root_domain", "subdomain":
					if dom != "" {
						addDom(dom, port)
					} else {
						addDom(val, port)
					}
				case "exact_host":
					if dom != "" {
						addExact(dom, port)
					} else {
						addExact(val, port)
					}
				case "cidr", "ip", "ip_range":
					if netStr != "" {
						addCIDR(netStr, port)
					} else {
						addCIDR(val, port)
					}
				}
			}
		}
		if err := rows.Err(); err != nil {
			errs = append(errs, fmt.Errorf("task_scope: %w", err))
		}
	} else {
		errs = append(errs, fmt.Errorf("task_scope: %w", err))
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, err)
		info.ScopeDomains = nil
		info.ScopeCIDRs = nil
		return info, rules, errors.Join(errs...)
	}
	// Company grants are frozen at operator-approval time in task_scope_egress.
	// Reading live company_scope/assets here let the planner's add_company_scope
	// widen an approved task's egress without a new operator decision.
	for _, cid := range companyIDs {
		entries, err := pg.CompanyEgressForTaskContext(ctx, tid, cid)
		if err != nil {
			errs = append(errs, fmt.Errorf("task_scope_egress: %w", err))
			if ctx.Err() != nil {
				info.ScopeDomains = nil
				info.ScopeCIDRs = nil
				return info, rules, errors.Join(errs...)
			}
			continue
		}
		for _, e := range entries {
			switch e.Kind {
			case "domain":
				addDom(e.Value, e.Port)
			case "cidr":
				addCIDR(e.Value, e.Port)
			}
		}
	}
	// Read both actions in one query so a concurrent edit cannot split the
	// task's allow and block decisions across two different snapshots.
	if block, allow, err := pg.Assets().TaskInterceptRulesSplitContext(ctx, tid); err == nil {
		rules.allow, rules.block = allow, block
		for _, r := range allow {
			if !r.Enabled || !openAllowed {
				continue
			}
			switch r.Kind {
			case "exact_domain":
				addExact(r.Pattern, 0)
			case "domain_suffix":
				addDom(r.Pattern, 0)
			case "cidr", "exact_ip":
				addCIDR(r.Pattern, 0)
			}
		}
		for _, r := range block {
			addDeny(r)
		}
	} else {
		errs = append(errs, fmt.Errorf("task_intercept_rules: %w", err))
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, err)
		info.ScopeDomains = nil
		info.ScopeCIDRs = nil
		return info, rules, errors.Join(errs...)
	}
	// Global asset rules are blocks by definition. Task-level block rules must
	// reach the same egress policy as the target gate; otherwise worker sockets
	// can bypass an operator's deny rule (#802).
	if global, err := pg.ListAssetInterceptRulesContext(ctx); err == nil {
		global = db.SpareScope(global, rules.allow)
		rules.block = append(rules.block[:len(rules.block):len(rules.block)], global...)
		for _, r := range global {
			addDeny(r)
		}
	} else {
		log.Printf("[sandbox] task %s: read global block rules: %v", taskID, err)
		errs = append(errs, fmt.Errorf("asset_intercept_rules: %w", err))
	}
	if len(errs) != 0 {
		// The initial caller can use this value without consulting the error.
		// Never expose partial grants if reading or validating the policy failed.
		info.ScopeDomains = nil
		info.ScopeCIDRs = nil
	}
	if ignoredDenyKinds > 0 && openAllowed {
		log.Printf("[sandbox] task %s: %d block rule(s) have no network-layer equivalent; target gate still enforces them", taskID, ignoredDenyKinds)
	}
	sort.Slice(info.DenyRules, func(i, j int) bool {
		if info.DenyRules[i].Kind != info.DenyRules[j].Kind {
			return info.DenyRules[i].Kind < info.DenyRules[j].Kind
		}
		return info.DenyRules[i].Pattern < info.DenyRules[j].Pattern
	})
	return info, rules, errors.Join(errs...)
}

// emptyEgressScopeWarning describes the chat-spawn scope trap (#830): the task
// carries task_scope rows, but none of them widen the sandbox egress
// allowlist (agent-stamped rows are coverage-only until an operator approves
// them), so the per-task proxy starts empty and denies every connection. ""
// when there is nothing to warn about.
func emptyEgressScopeWarning(pg *db.DB, tid int64, info agent.SandboxRunInfo) string {
	if pg == nil || tid <= 0 || len(info.ScopeDomains) > 0 || len(info.ScopeCIDRs) > 0 {
		return ""
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, tid).Scan(&n); err != nil || n == 0 {
		return ""
	}
	return fmt.Sprintf("sandbox egress empty: this task has %d scope row(s), but none currently grant egress, so every connection from the sandbox will be denied. Agent-added scope is coverage-only until an operator approves it; once the scope is approved, the egress proxy is recreated with the new allowlist without restarting the task.", n)
}
