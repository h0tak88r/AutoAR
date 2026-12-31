package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

const (
	verifyReplayDefaultTimeoutSec = 15
	verifyReplayMinTimeoutSec     = 1
	verifyReplayMaxTimeoutSec     = 60
	verifyReplayMaxHeaders        = 16
	verifyReplayMaxParams         = 16
	verifyReplayMaxRequestBytes   = 64 << 10
	verifyReplayMaxHeaderValBytes = 8192
)

type verifyReplayStepMetaKey struct{}

type verifyReplayDialMarkerKey struct{}

type verifyReplayStepMeta struct {
	host      string
	scheme    string
	targetURL string
}

var (
	errVerifyReplayBlocked = errors.New("verify-replay blocked by task egress policy or block rule")
	reVerifyParamName      = regexp.MustCompile(`^ARTEX_POC_[A-Z0-9_]+$`)
)

type verifyReplayRequest struct {
	AllowMutating  bool              `json:"allow_mutating"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	Headers        map[string]string `json:"headers"`
	Params         map[string]string `json:"params,omitempty"`
}

type verifyReplayResponse struct {
	FindingID          int64                     `json:"finding_id"`
	Verdict            string                    `json:"verdict"`
	Summary            string                    `json:"summary"`
	PartialTrafficSent bool                      `json:"partial_traffic_sent,omitempty"`
	VerifiedAt         time.Time                 `json:"verified_at"`
	DurationMS         int64                     `json:"duration_ms"`
	Steps              []evidence.StepEvalResult `json:"steps"`
}

type pocBundleJSONResponse struct {
	Bundle  *evidence.PoCBundle `json:"bundle"`
	ReproPY string              `json:"repro_py"`
	ReproSH string              `json:"repro_sh"`
}

func (s *Server) findingPoCLoad(w http.ResponseWriter, r *http.Request) (*db.DBFinding, bool) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return nil, false
	}
	pg := s.pg(w)
	if pg == nil {
		return nil, false
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return nil, false
	}
	if taskID := r.URL.Query().Get("context_task"); taskID != "" {
		task := s.m.ResolveTask(taskID)
		if task == nil {
			writeErr(w, http.StatusNotFound, "context task not found")
			return nil, false
		}
		_, _, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			writeErr(w, http.StatusNotFound, "finding not available in task context")
			return nil, false
		}
	}
	return f, true
}

var pocBundleTextFormats = []string{"json", "python", "shell"}

// PoCBundleTextFormats returns a defensive copy of the text-safe formats
// accepted by GET /api/exploration/findings/{id}/poc-bundle (excluding binary zip).
func PoCBundleTextFormats() []string {
	return slices.Clone(pocBundleTextFormats)
}

// ValidPoCBundleFormat reports whether format is accepted by getFindingPoCBundle.
func ValidPoCBundleFormat(format string) bool {
	return format == "zip" || slices.Contains(pocBundleTextFormats, format)
}

// getFindingPoCBundle handles GET /api/exploration/findings/{id}/poc-bundle.
// Supported formats: json (default), python, shell, zip.
func (s *Server) getFindingPoCBundle(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if !ValidPoCBundleFormat(format) {
		writeErr(w, http.StatusBadRequest, "unsupported format; expected json, python, shell, or zip")
		return
	}

	f, ok := s.findingPoCLoad(w, r)
	if !ok {
		return
	}

	now := time.Now().UTC()
	if format == "zip" {
		stage, err := os.MkdirTemp("", "artex-finding-poc-zip-")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer os.RemoveAll(stage)
		if err := s.evidenceStore().StageFindingsExport(r.Context(), []*db.DBFinding{f}, stage, true); err != nil {
			evidenceError(w, err)
			return
		}
		zipPath := filepath.Join(stage, fmt.Sprintf("finding-%d-poc.zip", f.ID))
		if err := buildSingleFindingPoCZip(zipPath, f, stage, now, s.secretMasker(r, maskedTask(r))); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		file, err := os.Open(zipPath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer file.Close()
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-poc.zip"`, f.ID))
		http.ServeContent(w, r, fmt.Sprintf("finding-%d-poc.zip", f.ID), now, file)
		return
	}

	list, err := s.m.pg.GetFindingTraffic(r.Context(), f.ID)
	if err != nil {
		evidenceError(w, err)
		return
	}
	f.TrafficBindings = list.Bindings
	f.TrafficCount = len(list.Bindings)
	f.EvidenceVersion = list.Version
	f.ReportEvidenceVersion = list.ReportVersion

	bundle, err := evidence.BuildPoCBundle(f, s.evidenceStore(), now)
	if err != nil {
		evidenceError(w, err)
		return
	}

	s.secretMasker(r, maskedTask(r)).proof(bundle, f.TrafficBindings) // AutoAR

	switch format {
	case "json":
		writeJSON(w, http.StatusOK, pocBundleJSONResponse{
			Bundle:  bundle,
			ReproPY: evidence.RenderReproPython(bundle),
			ReproSH: evidence.RenderReproShell(bundle),
		})
	case "python":
		w.Header().Set("Content-Type", "text/x-python; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-repro.py"`, f.ID))
		_, _ = io.WriteString(w, evidence.RenderReproPython(bundle))
	case "shell":
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="finding-%d-repro.sh"`, f.ID))
		_, _ = io.WriteString(w, evidence.RenderReproShell(bundle))
	}
}

// verifyFindingReplay handles POST /api/exploration/findings/{id}/verify-replay.
// It deterministically replays bound proof steps through the task's canonical
// sandbox egress policy & dialer without invoking any LLM.
func (s *Server) verifyFindingReplay(w http.ResponseWriter, r *http.Request) {
	req, code, msg := decodeVerifyReplayRequest(w, r)
	if code != 0 {
		writeErr(w, code, msg)
		return
	}

	f, ok := s.findingPoCLoad(w, r)
	if !ok {
		return
	}

	list, err := s.m.pg.GetFindingTraffic(r.Context(), f.ID)
	if err != nil {
		evidenceError(w, err)
		return
	}
	f.TrafficBindings = list.Bindings
	f.TrafficCount = len(list.Bindings)
	f.EvidenceVersion = list.Version
	f.ReportEvidenceVersion = list.ReportVersion

	now := time.Now().UTC()
	bundle, err := evidence.BuildPoCBundle(f, s.evidenceStore(), now)
	if err != nil {
		evidenceError(w, err)
		return
	}

	// Pre-flight bundle completeness, replayability, mutating-method opt-in, and
	// credential checks before consulting egress or dialing the network.
	if errCode, errMsg := preflightVerifyReplayBundle(bundle, req); errCode != 0 {
		writeErr(w, errCode, errMsg)
		return
	}

	if f.TaskID == nil || *f.TaskID <= 0 {
		writeErr(w, http.StatusForbidden, "replay blocked: finding has no owning task for egress policy enforcement")
		return
	}
	tid := *f.TaskID
	taskID := strconv.FormatInt(tid, 10)
	stepTimeout := time.Duration(req.TimeoutSeconds) * time.Second

	dialCtx, dialer, preflightFn, err := s.buildVerifyReplayTransport(r.Context(), tid, taskID, stepTimeout)
	if err != nil {
		writeErr(w, http.StatusForbidden, "replay blocked: "+err.Error())
		return
	}

	resp, statusCode, errMsg := executeVerifyReplay(dialCtx, bundle, req, dialer, preflightFn)
	if statusCode != 0 {
		writeErr(w, statusCode, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func decodeVerifyReplayRequest(w http.ResponseWriter, r *http.Request) (verifyReplayRequest, int, string) {
	var req verifyReplayRequest
	r.Body = http.MaxBytesReader(w, r.Body, verifyReplayMaxRequestBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return req, http.StatusRequestEntityTooLarge, "request body too large"
		}
		return req, http.StatusBadRequest, "failed to read request body"
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return req, http.StatusBadRequest, "invalid JSON request body"
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			return req, http.StatusBadRequest, "trailing data after JSON request body"
		}
	}
	if req.TimeoutSeconds == 0 {
		req.TimeoutSeconds = verifyReplayDefaultTimeoutSec
	}
	if req.TimeoutSeconds < verifyReplayMinTimeoutSec || req.TimeoutSeconds > verifyReplayMaxTimeoutSec {
		return req, http.StatusBadRequest, fmt.Sprintf("timeout_seconds must be between %d and %d", verifyReplayMinTimeoutSec, verifyReplayMaxTimeoutSec)
	}
	if len(req.Headers) > verifyReplayMaxHeaders {
		return req, http.StatusBadRequest, fmt.Sprintf("at most %d custom headers are allowed", verifyReplayMaxHeaders)
	}
	if len(req.Params) > verifyReplayMaxParams {
		return req, http.StatusBadRequest, fmt.Sprintf("at most %d credential parameters are allowed", verifyReplayMaxParams)
	}
	for name, val := range req.Headers {
		if err := validateReplayHeader(name, val); err != nil {
			return req, http.StatusBadRequest, err.Error()
		}
	}
	for name, val := range req.Params {
		if !reVerifyParamName.MatchString(name) {
			return req, http.StatusBadRequest, "invalid parameter name"
		}
		if len(val) > verifyReplayMaxHeaderValBytes || strings.ContainsAny(val, "\r\n\x00") {
			return req, http.StatusBadRequest, "invalid parameter value"
		}
	}
	return req, 0, ""
}

func validateReplayHeader(name, val string) error {
	if name == "" || len(name) > 128 {
		return errors.New("invalid header name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isHTTPTokenChar(c) {
			return errors.New("invalid header name")
		}
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "proxy-") {
		return errors.New("hop-by-hop headers cannot be overridden")
	}
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer":
		return errors.New("hop-by-hop headers cannot be overridden")
	}
	if len(val) > verifyReplayMaxHeaderValBytes || strings.ContainsAny(val, "\r\n\x00") {
		return errors.New("invalid header value")
	}
	return nil
}

func isHTTPTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func preflightVerifyReplayBundle(bundle *evidence.PoCBundle, req verifyReplayRequest) (int, string) {
	if bundle == nil || bundle.Completeness == evidence.PoCCompletenessNarrativeOnly || len(bundle.Steps) == 0 {
		return http.StatusConflict, "finding has no replayable bound HTTP traffic (narrative_only)"
	}

	var nonReplayable []string
	hasProofBearing := false
	for _, step := range bundle.Steps {
		if step.Role != "baseline" {
			hasProofBearing = true
		}
		if step.BodyTruncated || step.NonReplayable {
			reasons := slices.Clone(step.NonReplayableReasons)
			if step.BodyTruncated && !slices.Contains(reasons, "request_body_truncated") {
				reasons = append(reasons, "request_body_truncated")
			}
			if len(reasons) == 0 {
				reasons = []string{"non_replayable"}
			}
			nonReplayable = append(nonReplayable, fmt.Sprintf("step %d (%s)", step.Index, strings.Join(reasons, ", ")))
		}
	}
	if len(nonReplayable) > 0 {
		return http.StatusConflict, fmt.Sprintf("replay refused: bundle contains non-replayable step(s): %s", strings.Join(nonReplayable, "; "))
	}
	if !hasProofBearing {
		return http.StatusConflict, "replay refused: bundle has no proof-bearing HTTP steps (baseline only)"
	}

	var mutating []string
	for _, step := range bundle.Steps {
		if step.Mutating && !slices.Contains(mutating, step.Method) {
			mutating = append(mutating, step.Method)
		}
	}
	if len(mutating) > 0 && !req.AllowMutating {
		return http.StatusConflict, fmt.Sprintf("replay refused: bundle contains mutating HTTP step(s) (%s); set allow_mutating=true to opt in", strings.Join(mutating, ", "))
	}

	headerParams := map[string]int{}
	for _, p := range bundle.Parameters {
		if hn := strings.ToLower(strings.TrimSpace(p.HeaderName)); hn != "" {
			headerParams[hn]++
		}
	}
	for name := range req.Headers {
		if n := headerParams[strings.ToLower(strings.TrimSpace(name))]; n > 1 {
			return http.StatusConflict, fmt.Sprintf("replay refused: header %s overrides %d identity parameters; remove the header and supply params", name, n)
		}
	}

	resolved, missing := resolveVerifyReplayParams(bundle.Parameters, req.Headers, req.Params)
	if len(missing) > 0 {
		return http.StatusConflict, fmt.Sprintf("replay refused: missing required credential parameter(s): %s; supply values via headers or params", strings.Join(missing, ", "))
	}
	for _, p := range bundle.Parameters {
		if val, ok := resolved[p.Name]; ok {
			if err := evidence.ValidatePoCParamValue(p, val); err != nil {
				return http.StatusBadRequest, err.Error()
			}
		}
	}
	return 0, ""
}

func resolveVerifyReplayParams(params []evidence.PoCParam, headers, explicitParams map[string]string) (resolved map[string]string, missing []string) {
	resolved = make(map[string]string, len(params))
	headerCounts := map[string]int{}
	for _, p := range params {
		if hn := strings.ToLower(strings.TrimSpace(p.HeaderName)); hn != "" {
			headerCounts[hn]++
		}
	}
	lowerHeaders := make(map[string]string, len(headers))
	for k, v := range headers {
		lowerHeaders[strings.ToLower(strings.TrimSpace(k))] = v
	}

	for _, p := range params {
		if v := explicitParams[p.Name]; v != "" {
			resolved[p.Name] = v
			continue
		}
		if hn := strings.ToLower(strings.TrimSpace(p.HeaderName)); hn != "" && headerCounts[hn] == 1 {
			if v := lowerHeaders[hn]; v != "" {
				resolved[p.Name] = v
				continue
			}
		}
		if p.Required {
			label := p.Name
			if p.HeaderName != "" {
				label += " (" + p.HeaderName + ")"
			}
			missing = append(missing, label)
		}
	}
	return resolved, missing
}

// resolveVerifyReplayTargetGate determines whether Target Gate enforcement is
// active for tid, failing closed whenever the in-memory task handle is missing
// and PostgreSQL either reports target_gate=true or cannot confirm it is off.
func resolveVerifyReplayTargetGate(ctx context.Context, task *Task, hasLiveTask bool, queryDB func(ctx context.Context) (bool, error)) (bool, error) {
	if hasLiveTask && task != nil {
		return task.targetGate.Load(), nil
	}
	if queryDB == nil {
		return true, errors.New("task target-gate state unavailable")
	}
	enabled, err := queryDB(ctx)
	if err != nil {
		return true, errors.New("task target-gate state unavailable")
	}
	if enabled {
		return true, errors.New("task target gate is enabled while task runtime handle is unavailable")
	}
	return false, nil
}

type pinnedBlockCheckFunc func(ctx context.Context, origHost string, port int, scheme, targetURL, pinnedIP string) error

// newVerifyReplayDialer wraps egress policy resolution, pinned-IP block-rule
// enforcement (including fuzzy_ip/exact_url/fuzzy_url), Target Gate checks, and
// either direct dialing (via SandboxScopeDialContext) or authenticated sandbox
// tunnel dialing (via SandboxTaskDialPinned). Crucially, pinned-IP block rules
// run BEFORE opening either a direct socket or a sandbox tunnel even when Target
// Gate is disabled.
func newVerifyReplayDialer(
	pol *sandbox.EgressPolicy,
	checkPinnedBlock pinnedBlockCheckFunc,
	targetGateEnabled bool,
	routeDial func(ctx context.Context, network, addr string) (net.Conn, error),
	tunnelDial func(ctx context.Context, toolName, network, addr, pinnedIP string) (net.Conn, error),
	useSandboxProxy bool,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if pol == nil {
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("%w: missing task egress policy", errVerifyReplayBlocked)
		}
	}

	if !useSandboxProxy {
		baseDial := func(dctx context.Context, network, pinnedAddr string) (net.Conn, error) {
			pinnedHost, pinnedPortStr, serr := net.SplitHostPort(pinnedAddr)
			if serr != nil {
				return nil, fmt.Errorf("%w: invalid address", errVerifyReplayBlocked)
			}
			pinnedPort, serr := strconv.Atoi(pinnedPortStr)
			if serr != nil || pinnedPort <= 0 || pinnedPort > 65535 {
				return nil, fmt.Errorf("%w: invalid port", errVerifyReplayBlocked)
			}
			origHost := pinnedHost
			scheme := probeTargetScheme("", pinnedPort)
			targetURL := ""
			if meta, ok := dctx.Value(verifyReplayStepMetaKey{}).(verifyReplayStepMeta); ok {
				if meta.host != "" {
					origHost = meta.host
				}
				if meta.scheme != "" {
					scheme = meta.scheme
				}
				targetURL = meta.targetURL
			}
			if checkPinnedBlock != nil {
				if err := checkPinnedBlock(dctx, origHost, pinnedPort, scheme, targetURL, pinnedHost); err != nil {
					return nil, err
				}
			}
			if targetGateEnabled {
				return intercept.PinnedDialerVia("finding_verify_replay", true, routeDial)(dctx, network, pinnedAddr)
			}
			return routeDial(dctx, network, pinnedAddr)
		}
		return agent.SandboxScopeDialContext("finding_verify_replay", pol, baseDial)
	}

	// Sandbox tunnel path (ARTEX_SANDBOX=required): resolve & pin once via pol,
	// enforce pinned-IP block rules BEFORE opening the tunnel, enforce Target Gate
	// when enabled, and forward pinnedIP to artex-egress-<id>:3130.
	return func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid target address", errVerifyReplayBlocked)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid target port", errVerifyReplayBlocked)
		}
		scheme := probeTargetScheme("", port)
		targetURL := ""
		if meta, ok := dctx.Value(verifyReplayStepMetaKey{}).(verifyReplayStepMeta); ok {
			if meta.scheme != "" {
				scheme = meta.scheme
			}
			targetURL = meta.targetURL
		}
		targetHostPort := net.JoinHostPort(host, strconv.Itoa(port))

		pinnedIP, err := pol.ResolveAndCheck(dctx, host)
		if err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) && !targetGateEnabled && pol.AllowsDomain(host) {
				if checkPinnedBlock != nil {
					if berr := checkPinnedBlock(dctx, host, port, scheme, targetURL, ""); berr != nil {
						pol.LogDecision(host, port, "", "http", "deny", 0)
						return nil, berr
					}
				}
				return tunnelDial(dctx, "finding_verify_replay", network, targetHostPort, "")
			}
			ipStr := ""
			if pinnedIP.IsValid() {
				ipStr = pinnedIP.String()
			}
			decision := "deny"
			if errors.Is(err, sandbox.ErrEgressDNS) {
				decision = sandbox.EgressDecisionResolveFailed
			}
			pol.LogDecision(host, port, ipStr, "http", decision, 0)
			return nil, fmt.Errorf("%w: %w", errVerifyReplayBlocked, err)
		}

		// Enforce pinned-IP + URL + fuzzy-IP block rules BEFORE opening the tunnel.
		if checkPinnedBlock != nil {
			if berr := checkPinnedBlock(dctx, host, port, scheme, targetURL, pinnedIP.String()); berr != nil {
				pol.LogDecision(host, port, pinnedIP.String(), "http", "deny", 0)
				return nil, berr
			}
		}

		dctx = intercept.WithSandboxIdentity(dctx, host, pinnedIP)
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		if targetGateEnabled {
			tunnelOpen := func(octx context.Context, netw, dialedAddr string) (net.Conn, error) {
				dialHost, _, herr := net.SplitHostPort(dialedAddr)
				if herr != nil {
					return nil, errVerifyReplayBlocked
				}
				return tunnelDial(octx, "finding_verify_replay", netw, targetHostPort, dialHost)
			}
			conn, derr := intercept.PinnedDialerVia("finding_verify_replay", true, tunnelOpen)(dctx, network, pinnedAddr)
			if derr != nil {
				if _, blocked := intercept.IsTargetBlocked(derr); blocked {
					pol.LogDecision(host, port, pinnedIP.String(), "http", "deny", 0)
				}
				return nil, derr
			}
			return conn, nil
		}
		return tunnelDial(dctx, "finding_verify_replay", network, targetHostPort, pinnedIP.String())
	}
}

func (s *Server) checkVerifyReplayBlockRules(ctx context.Context, tid int64, origHost string, port int, scheme, targetURL, pinnedIP string) error {
	global, err := s.m.pg.ListAssetInterceptRulesContext(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", errVerifyReplayBlocked, err)
	}
	block, _, err := s.m.pg.Assets().TaskInterceptRulesSplitContext(ctx, tid)
	if err != nil {
		return fmt.Errorf("%w: %w", errVerifyReplayBlocked, err)
	}
	rules := append(global, block...)
	domains, ips := []string{}, []string{}
	if h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origHost)), "."); h != "" {
		if net.ParseIP(h) != nil {
			ips = append(ips, h)
		} else {
			domains = append(domains, h)
		}
	}
	if p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pinnedIP)), "."); p != "" {
		if net.ParseIP(p) != nil && !slices.Contains(ips, p) {
			ips = append(ips, p)
		}
	}
	var urls []string
	if targetURL != "" {
		urls = []string{targetURL}
	}
	if _, _, hit := db.MatchAssetInterceptRules(rules, domains, ips, urls); hit {
		return errVerifyReplayBlocked
	}
	return nil
}

func (s *Server) buildVerifyReplayTransport(
	ctx context.Context,
	tid int64,
	taskID string,
	stepTimeout time.Duration,
) (
	dialCtx context.Context,
	dialer func(ctx context.Context, network, addr string) (net.Conn, error),
	preflight func(ctx context.Context, step evidence.PoCStep, targetURL string) error,
	err error,
) {
	info := taskSandboxRunInfo(s.m.pg, s.m.dir, taskID)
	pctx := agent.WithSandboxRunInfo(ctx, info)
	pol := agent.SandboxEgressPolicy(pctx)
	if s.scopeGuard != nil { // AutoAR
		if pctx, pol, err = s.guardedReplay(pctx, tid); err != nil {
			return nil, nil, nil, err
		}
	}
	if pol == nil {
		return nil, nil, nil, errors.New("task egress policy unavailable")
	}

	task, hasLiveTask := s.m.Task(taskID)
	targetGateEnabled, gateErr := resolveVerifyReplayTargetGate(ctx, task, hasLiveTask, func(qctx context.Context) (bool, error) {
		var enabled bool
		qerr := s.m.pg.QueryRowContext(qctx, `SELECT target_gate FROM tasks WHERE id=$1`, tid).Scan(&enabled)
		if errors.Is(qerr, sql.ErrNoRows) {
			return true, qerr
		}
		return enabled, qerr
	})
	if gateErr != nil {
		return nil, nil, nil, gateErr
	}
	if targetGateEnabled {
		pctx = intercept.WithTargetScope(pctx, task.targetScope(0))
	}

	var routeDial func(context.Context, string, string) (net.Conn, error)
	if proxy := strings.TrimSpace(s.m.GlobalProxy()); proxy != "" {
		open, perr := traffic.ProxyDialer(proxyURLString(proxy))
		if perr != nil {
			return nil, nil, nil, perr
		}
		routeDial = open
	} else {
		d := &net.Dialer{Timeout: stepTimeout, KeepAlive: 30 * time.Second}
		routeDial = d.DialContext
	}

	checkPinnedBlock := func(bctx context.Context, origHost string, port int, scheme, targetURL, pinnedIP string) error {
		return s.checkVerifyReplayBlockRules(bctx, tid, origHost, port, scheme, targetURL, pinnedIP)
	}

	scopedDial := newVerifyReplayDialer(
		pol,
		checkPinnedBlock,
		targetGateEnabled,
		routeDial,
		agent.SandboxTaskDialPinned,
		agent.SandboxTaskDialEnabled(),
	)

	preflight = func(fctx context.Context, step evidence.PoCStep, targetURL string) error {
		u, uerr := url.Parse(targetURL)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("%w: invalid target URL", errVerifyReplayBlocked)
		}
		host := u.Hostname()
		port := step.Port
		if port <= 0 {
			if u.Scheme == "https" {
				port = 443
			} else {
				port = 80
			}
		}
		pinned, err := pol.Check(fctx, host, port, "http")
		pinnedStr := ""
		if err != nil {
			// In ARTEX_SANDBOX=required mode with task-internal DNS, allow
			// in-scope domains whose panel DNS lookup fails to proceed to
			// SandboxTaskDial so artex-egress-<id> performs authoritative DNS.
			if !(agent.SandboxTaskDialEnabled() && errors.Is(err, sandbox.ErrEgressDNS) && !targetGateEnabled && pol.AllowsDomain(host)) {
				return fmt.Errorf("%w: %w", errVerifyReplayBlocked, err)
			}
		} else if pinned.IsValid() {
			pinnedStr = pinned.String()
		}
		if err := checkPinnedBlock(fctx, host, port, u.Scheme, targetURL, pinnedStr); err != nil {
			return err
		}
		if targetGateEnabled {
			if !s.probeTargetGateAllowedPinned(fctx, taskID, host, port, u.Scheme, targetURL, pinned) {
				return errVerifyReplayBlocked
			}
		}
		return nil
	}

	return pctx, scopedDial, preflight, nil
}

// executeVerifyReplay runs all steps of bundle deterministically using dialer
// and preflight, evaluating assertions without invoking an LLM and without
// echoing any secret values.
func executeVerifyReplay(
	ctx context.Context,
	bundle *evidence.PoCBundle,
	req verifyReplayRequest,
	dialer func(ctx context.Context, network, addr string) (net.Conn, error),
	preflight func(ctx context.Context, step evidence.PoCStep, targetURL string) error,
) (*verifyReplayResponse, int, string) {
	if code, msg := preflightVerifyReplayBundle(bundle, req); code != 0 {
		return nil, code, msg
	}
	if dialer == nil {
		return nil, http.StatusForbidden, "replay blocked: sandbox dialer unavailable"
	}

	paramValues, _ := resolveVerifyReplayParams(bundle.Parameters, req.Headers, req.Params)

	// Pre-flight every step's target URL against egress/block/gate rules and
	// validate context-encoded request bodies before emitting any traffic.
	resolvedURLs := make([]string, len(bundle.Steps))
	resolvedBodies := make([][]byte, len(bundle.Steps))
	for i, step := range bundle.Steps {
		targetURL := evidence.SubstitutePoCURL(step.RawTarget, paramValues)
		u, err := url.Parse(targetURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return nil, http.StatusBadRequest, fmt.Sprintf("step %d has an invalid target URL", step.Index)
		}
		resolvedURLs[i] = targetURL
		if step.BodyBase64 != "" {
			decoded, err := base64.StdEncoding.DecodeString(step.BodyBase64)
			if err != nil {
				return nil, http.StatusBadRequest, fmt.Sprintf("step %d has an invalid base64 body", step.Index)
			}
			resolvedBodies[i] = decoded
		} else if step.BodyText != "" {
			rendered, err := evidence.SubstitutePoCBody(step.BodyText, step.BodyEncoding, bundle.Parameters, paramValues)
			if err != nil {
				return nil, http.StatusBadRequest, err.Error()
			}
			resolvedBodies[i] = []byte(rendered)
		}
		if preflight != nil {
			if err := preflight(ctx, step, targetURL); err != nil {
				return nil, http.StatusForbidden, "replay blocked by task egress policy or block rule"
			}
		}
	}

	stepTimeout := time.Duration(req.TimeoutSeconds) * time.Second
	stepDialedFlags := make([]*atomic.Bool, len(bundle.Steps))
	for i := range stepDialedFlags {
		stepDialedFlags[i] = &atomic.Bool{}
	}
	trackedDial := func(dctx context.Context, network, addr string) (net.Conn, error) {
		conn, derr := dialer(dctx, network, addr)
		if derr == nil {
			if marker, ok := dctx.Value(verifyReplayDialMarkerKey{}).(*atomic.Bool); ok && marker != nil {
				marker.Store(true)
			}
		}
		return conn, derr
	}
	transport := &http.Transport{
		DialContext:           trackedDial,
		DisableCompression:    true,
		DisableKeepAlives:     true,
		MaxConnsPerHost:       4,
		TLSHandshakeTimeout:   stepTimeout,
		ResponseHeaderTimeout: stepTimeout,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   stepTimeout,
		// Never follow redirects automatically: prevents cross-origin SSRF and
		// preserves exact status/Location replay semantics.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	overrideHeaders := make(map[string]struct{ name, val string }, len(req.Headers))
	for k, v := range req.Headers {
		overrideHeaders[strings.ToLower(strings.TrimSpace(k))] = struct{ name, val string }{name: strings.TrimSpace(k), val: v}
	}

	started := time.Now()
	results := make([]evidence.StepEvalResult, 0, len(bundle.Steps))

	for i, step := range bundle.Steps {
		stepStart := time.Now()
		var bodyReader io.Reader
		if len(resolvedBodies[i]) > 0 {
			bodyReader = bytes.NewReader(resolvedBodies[i])
		}

		stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
		stepCtx = context.WithValue(stepCtx, verifyReplayStepMetaKey{}, verifyReplayStepMeta{
			host:      step.Host,
			scheme:    step.Scheme,
			targetURL: resolvedURLs[i],
		})
		stepCtx = context.WithValue(stepCtx, verifyReplayDialMarkerKey{}, stepDialedFlags[i])
		httpReq, err := http.NewRequestWithContext(stepCtx, step.Method, resolvedURLs[i], bodyReader)
		if err != nil {
			cancel()
			results = append(results, evidence.EvaluatePoCStep(step, evidence.ObservedHTTPResponse{
				LatencyMS: time.Since(stepStart).Milliseconds(),
				Error:     "failed to construct replay HTTP request",
			}))
			continue
		}

		applied := make(map[string]bool, len(step.Headers)+len(overrideHeaders))
		for _, h := range step.Headers {
			lower := strings.ToLower(h.Name)
			if ov, ok := overrideHeaders[lower]; ok {
				httpReq.Header.Set(ov.name, ov.val)
				applied[lower] = true
				continue
			}
			httpReq.Header.Add(h.Name, evidence.SubstitutePoCHeaderValue(h.Value, paramValues))
			applied[lower] = true
		}
		for lower, ov := range overrideHeaders {
			if !applied[lower] {
				httpReq.Header.Set(ov.name, ov.val)
			}
		}

		if err := askReplay(httpReq, resolvedBodies[i]); err != nil { // AutoAR
			cancel()
			results = append(results, evidence.EvaluatePoCStep(step, evidence.ObservedHTTPResponse{
				LatencyMS: time.Since(stepStart).Milliseconds(),
				Error:     "not sent: " + err.Error(),
			}))
			continue
		}

		httpResp, err := client.Do(httpReq)
		if err != nil {
			cancel()
			if isVerifyReplayBlockedError(err) {
				if i == 0 {
					return nil, http.StatusForbidden, "replay blocked by task egress policy or block rule"
				}
				results = append(results, evidence.EvaluatePoCStep(step, evidence.ObservedHTTPResponse{
					LatencyMS: time.Since(stepStart).Milliseconds(),
					Error:     "blocked by task egress policy or block rule",
				}))
				var emitted int
				for j := range i {
					if stepDialedFlags[j].Load() {
						emitted++
					}
				}
				summary := fmt.Sprintf("step %d blocked by task egress policy or block rule after %d earlier failed attempt(s) (no traffic sent)", step.Index, i)
				if emitted > 0 {
					summary = fmt.Sprintf("step %d blocked by task egress policy or block rule after %d earlier step(s) already sent traffic", step.Index, emitted)
				}
				return &verifyReplayResponse{
					FindingID:          bundle.FindingID,
					Verdict:            evidence.PoCVerdictInconclusive,
					Summary:            summary,
					PartialTrafficSent: emitted > 0,
					VerifiedAt:         time.Now().UTC(),
					DurationMS:         time.Since(started).Milliseconds(),
					Steps:              results,
				}, 0, ""
			}
			results = append(results, evidence.EvaluatePoCStep(step, evidence.ObservedHTTPResponse{
				LatencyMS: time.Since(stepStart).Milliseconds(),
				Error:     safeReplayError(err),
			}))
			continue
		}

		rawBody, _, decErr := evidence.DecodeHTTPBody(httpResp.Header.Get("Content-Encoding"), httpResp.Body, evidence.PoCMaxBodyBytes)
		_ = httpResp.Body.Close()
		cancel()

		obs := evidence.ObservedHTTPResponse{
			StatusCode:  httpResp.StatusCode,
			ContentType: httpResp.Header.Get("Content-Type"),
			Location:    httpResp.Header.Get("Location"),
			Body:        rawBody,
			LatencyMS:   time.Since(stepStart).Milliseconds(),
		}
		if decErr != nil {
			obs.Error = "failed to decode response body"
		}
		results = append(results, evidence.EvaluatePoCStep(step, obs))
	}

	verdict, summary := evidence.EvaluatePoCVerdict(bundle, results)
	return &verifyReplayResponse{
		FindingID:  bundle.FindingID,
		Verdict:    verdict,
		Summary:    summary,
		VerifiedAt: time.Now().UTC(),
		DurationMS: time.Since(started).Milliseconds(),
		Steps:      results,
	}, 0, ""
}

func isVerifyReplayBlockedError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errVerifyReplayBlocked) || errors.Is(err, sandbox.ErrEgressDenied) ||
		errors.Is(err, sandbox.ErrRunnerUnavailable) || errors.Is(err, sandbox.ErrMissingSandboxContext) {
		return true
	}
	_, blocked := intercept.IsTargetBlocked(err)
	return blocked
}

// safeReplayError converts a transport error into a short message that never
// echoes URLs (which may hold substituted query credentials) or secret headers.
func safeReplayError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "request timed out"
	case errors.Is(err, context.Canceled):
		return "request canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "network timeout"
	}
	return "network request failed"
}
