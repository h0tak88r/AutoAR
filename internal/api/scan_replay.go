package api

// Restart after a deploy. A restart kills every running worker; scans with a
// checkpoint continue from it (scan_resume.go). Every other scan that was
// running or queued starts again from the beginning, under the same scan id
// and with the same settings, instead of being lost — so a deploy never has
// to wait for scans to finish.
//
// To start a scan again AutoAR keeps how it was launched: the /scan/<route>
// request body or the MCP run_scan type and body (db.ScanLaunchSpec, saved
// when the scan row is written). Asset discovery, port-surface and nuclei sweeps
// over all live hosts keep everything they need in their stored command. Scans launched before specs
// were saved are started again when the target was their only setting
// (legacyReplayTypes).
//
// deploy.sh mirrors this: a running or queued scan is no reason to wait when
// it has a launch spec, is a discover/ports sweep, or is one of
// legacyReplayTypes. Keep the two in step.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	scanLaunchCtxKey = "autoar_scan_launch"
	scanReplayCtxKey = "autoar_scan_replay_id"

	scanLaunchKindRoute = "route"
	scanLaunchKindMCP   = "mcp"
	scanLaunchKindSweep = "sweep" // a nuclei sweep whose command says it all

	scanLaunchKindPipeline = "pipeline" // a root pipeline or collection; the body is its RootPipelineReq

	pendingLaunchCap = 1024
)

// scanRouteHandlers are the POST /scan/<name> launch routes. api.go registers
// them from this table, so every route can be started again after a restart.
var scanRouteHandlers = map[string]gin.HandlerFunc{
	"domain_run":    scanDomainRun,
	"subdomain_run": scanSubdomainRun,
	"subdomains":    scanSubdomains,
	"livehosts":     scanLivehosts,
	"cnames":        scanCnames,
	"urls":          scanURLs,
	"js":            scanJS,
	"clientside":    scanJS,
	"reflection":    scanReflection,
	"nuclei":        scanNuclei,
	"tech":          scanTech,
	"ports":         scanPorts,
	"gf":            scanGF,
	"dns-takeover":  scanDNSTakeover,
	"dns":           scanDNS,       // takeover and dangling-ip
	"dns-cf1016":    scanDNSCF1016, // Cloudflare 1016 dangling DNS
	"firebase":      scanFirebase,  // Firebase misconfiguration exposure
	"mcp-discovery": scanMCPDiscovery,
	"csp-gadget":    scanCSPGadget, // Mermaid + jquery-ujs + CSP-JSONP chain candidates
	"swagger":       scanSwagger,   // every endpoint of a Swagger or OpenAPI document, without a login
	"s3":            scanS3,
	"js-endpoints":  scanJSEndpoints,
	"github":        scanGitHub,
	"github_org":    scanGitHubOrg,
	"docker":        scanDocker,    // Docker Hub images + exposed Docker infrastructure
	"recon":         scanRecon,     // subdomains, livehosts, tech, cnames
	"ffuf":          scanFFuf,      // content fuzzing
	"backup":        scanBackup,    // backup file discovery
	"misconfig":     scanMisconfig, // cloud misconfiguration
	"zerodays":      scanZerodays,
	"asr":           scanASR, // attack surface reduction
}

// scanRouteNames lists scanRouteHandlers in a stable order.
func scanRouteNames() []string {
	names := make([]string, 0, len(scanRouteHandlers))
	for n := range scanRouteHandlers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// legacyReplayTypes maps the scan type a row stores to the run_scan type that
// starts it again, for scans launched before launch specs were saved. Only
// types whose one setting is the target (plus what the stored type names: the
// nuclei mode, the DNS check) are here — the rest had options that were not
// stored.
var legacyReplayTypes = map[string]string{
	"subdomains":      "subdomains",
	"livehosts":       "livehosts",
	"cnames":          "cnames",
	"urls":            "urls",
	"js":              "js",
	"reflection":      "reflection",
	"recon":           "recon",
	"tech":            "tech",
	"gf":              "gf",
	"dns-takeover":    "dns_takeover",
	"dns-dangling-ip": "dns_dangling_ip",
	"mcp-discovery":   "mcp_discovery",
	"dns_cf1016":      "dns_cf1016",
	"backup":          "backup",
	"misconfig":       "misconfig",
	"js-endpoints":    "js_endpoints",
	"github":          "github",
	"github_org":      "github_org",
	// nuclei-<mode> → nuclei_target (legacyReplay)
}

// pendingLaunch is how a scan was started, held from the launch request until
// its row is written.
type pendingLaunch struct {
	kind, name, body string
}

var (
	scanLaunchMu  sync.Mutex
	scanLaunches  = map[string]pendingLaunch{}
	scanReplaying = map[string]bool{}
)

func recordScanLaunch(scanID string, l pendingLaunch) {
	if scanID == "" || l.kind == "" || l.name == "" || len(l.body) > db.ScanLaunchSpecMaxBody {
		return
	}
	scanLaunchMu.Lock()
	defer scanLaunchMu.Unlock()
	if len(scanLaunches) >= pendingLaunchCap {
		for k := range scanLaunches { // launches that never became a scan
			delete(scanLaunches, k)
			break
		}
	}
	scanLaunches[scanID] = l
}

func takeScanLaunch(scanID string) (pendingLaunch, bool) {
	scanLaunchMu.Lock()
	defer scanLaunchMu.Unlock()
	l, ok := scanLaunches[scanID]
	delete(scanLaunches, scanID)
	return l, ok
}

func markScanReplay(scanID string) {
	scanLaunchMu.Lock()
	scanReplaying[scanID] = true
	scanLaunchMu.Unlock()
}

// takeScanReplay reports (once) whether scanID is being started again, so
// the runner reuses its row instead of creating one.
func takeScanReplay(scanID string) bool {
	scanLaunchMu.Lock()
	defer scanLaunchMu.Unlock()
	ok := scanReplaying[scanID]
	delete(scanReplaying, scanID)
	return ok
}

// saveScanLaunch stores the launch held for a scan with its new row. A sweep over
// all live hosts that AutoAR started itself has none: its command says it all, and
// the row in scan_launch_specs tells deploy.sh that it survives a restart.
func saveScanLaunch(rec *db.ScanRecord) {
	scanID := rec.ScanID
	l, ok := takeScanLaunch(scanID)
	if !ok {
		if !wholeCorpusSweep(rec) {
			return
		}
		l = pendingLaunch{kind: scanLaunchKindSweep, name: "nuclei"}
	}
	if err := db.SaveScanLaunchSpec(db.ScanLaunchSpec{ScanID: scanID, Kind: l.kind, Name: l.name, Body: l.body}); err != nil {
		log.Printf("[runner] scan %s: launch settings not saved (it cannot restart after a deploy): %v", scanID, err)
	}
}

// captureScanLaunch keeps a /scan/<route> request body so the scan it starts
// can be started again after a restart.
func captureScanLaunch(c *gin.Context) {
	if c.Request.Method != http.MethodPost || c.Request.Body == nil {
		c.Next()
		return
	}
	name := strings.TrimPrefix(c.FullPath(), "/scan/")
	if scanRouteHandlers[name] == nil {
		c.Next()
		return
	}
	raw, err := io.ReadAll(c.Request.Body)
	c.Request.Body = io.NopCloser(bytes.NewReader(raw))
	if err == nil && len(raw) <= db.ScanLaunchSpecMaxBody {
		c.Set(scanLaunchCtxKey, pendingLaunch{kind: scanLaunchKindRoute, name: name, body: string(raw)})
	}
	c.Next()
}

// invokeScanHandler runs a /scan/* handler in-process as actor and returns the
// scan id it started, or the handler's error message. launch is recorded for
// the new scan; replayID starts that existing scan again instead.
func invokeScanHandler(h gin.HandlerFunc, raw []byte, actor string, launch *pendingLaunch, replayID string) (string, string, error) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/scan/mcp", bytes.NewReader(raw))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set("auth_sub", actor)
	if launch != nil {
		c.Set(scanLaunchCtxKey, *launch)
	}
	if replayID != "" {
		c.Set(scanReplayCtxKey, replayID)
		markScanReplay(replayID)
	}
	h(c)
	var resp struct {
		ScanID  string `json:"scan_id"`
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != http.StatusOK || resp.ScanID == "" {
		if replayID != "" {
			takeScanReplay(replayID)
		}
		if resp.Error == "" {
			resp.Error = fmt.Sprintf("scan was not started (HTTP %d)", w.Code)
		}
		return "", "", errors.New(resp.Error)
	}
	return resp.ScanID, resp.Message, nil
}

// wholeCorpusSweep reports whether a scan is a nuclei sweep over all live hosts whose
// command is enough to run it again.
func wholeCorpusSweep(rec *db.ScanRecord) bool {
	return strings.EqualFold(rec.ScanType, "nuclei") && !isRacePassTarget(rec.Target) &&
		strings.Contains(rec.Command, "target=global-subdomains template=") && !strings.Contains(rec.Command, "targeted=true")
}

// restartSweep puts a sweep that was still in the queue back in it.
func restartSweep(rec *db.ScanRecord) error {
	fn, why := checkpointedScanResume(rec)
	if fn == nil {
		return errors.New(why)
	}
	turn := func() {}
	if strings.HasPrefix(rec.ScanID, racePassIDPrefix) {
		turn = racePassWait() // no second race pass beside it in the queue
	}
	markScanReplay(rec.ScanID)
	utils.SafeGo("scans:restart-sweep", func() {
		defer turn()
		RunScanInProcessWithCommand(rec.ScanID, rec.ScanType, rec.Target, rec.Command, func() error {
			turn() // from here on fn waits for the sweep before it
			return fn()
		})
	})
	return nil
}

// errNoLaunch: nothing says how the scan was started.
var errNoLaunch = errors.New("its launch settings were not stored")

// restartFuncFor is restartInterruptedScan (a seam for tests).
var restartFuncFor = restartInterruptedScan

// restartInterruptedScan starts a scan a restart cut off again from the
// beginning, under its own id. A paused or stopping scan is left alone
// (someone stopped it).
func restartInterruptedScan(rec *db.ScanRecord) error {
	if !scanWasLive(rec) {
		return fmt.Errorf("it was %s when AutoAR stopped", rec.Status)
	}
	spec, err := db.GetScanLaunchSpec(rec.ScanID)
	if err != nil {
		return fmt.Errorf("launch settings unreadable: %w", err)
	}
	return relaunchScan(rec, spec)
}

// relaunchScan starts a scan from the beginning under its own id, the way spec says or, for
// a scan without one, its row.
func relaunchScan(rec *db.ScanRecord, spec *db.ScanLaunchSpec) error {
	actor := rec.CreatedBy
	if spec == nil && wholeCorpusSweep(rec) || spec != nil && spec.Kind == scanLaunchKindSweep {
		return restartSweep(rec)
	}
	if spec != nil && spec.Kind == scanLaunchKindPipeline {
		var req RootPipelineReq
		if err := json.Unmarshal([]byte(spec.Body), &req); err != nil {
			return fmt.Errorf("launch settings unreadable: %w", err)
		}
		markScanReplay(rec.ScanID)
		startRootPipeline(rec.ScanID, req)
		return nil
	}
	if spec != nil {
		var h gin.HandlerFunc
		switch spec.Kind {
		case scanLaunchKindRoute:
			h = scanRouteHandlers[spec.Name]
		case scanLaunchKindMCP:
			if t, ok := mcpScanTypes[spec.Name]; ok {
				h = t.handler
			}
		}
		if h == nil {
			return fmt.Errorf("unknown launch %s %q", spec.Kind, spec.Name)
		}
		_, _, err := invokeScanHandler(h, []byte(spec.Body), actor, nil, rec.ScanID)
		return err
	}

	switch {
	case commandFlag(rec.Command, "passive") && huntScanKinds[rec.ScanType].run != nil:
		markScanReplay(rec.ScanID)
		startHuntScan(rec.ScanID, rec.ScanType, rec.Target, rec.Command)
		return nil
	case strings.HasPrefix(rec.Command, "inprocess:discover "):
		root := commandArg(rec.Command, "root")
		if root == "" {
			return errors.New("discover command has no root")
		}
		markScanReplay(rec.ScanID)
		if err := startAssetDiscovery(rec.ScanID, root, actor); err != nil {
			takeScanReplay(rec.ScanID)
			return err
		}
		return nil
	case strings.HasPrefix(rec.Command, "inprocess:ports "):
		markScanReplay(rec.ScanID)
		startPortSurface(rec.ScanID, commandArg(rec.Command, "target"), actor)
		return nil
	}

	typ, args, ok := legacyReplay(rec)
	if !ok {
		return errNoLaunch
	}
	t := mcpScanTypes[typ]
	body, err := mcpScanBody(t, rec.Target, args)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	_, _, err = invokeScanHandler(t.handler, raw, actor, &pendingLaunch{kind: scanLaunchKindMCP, name: typ, body: string(raw)}, rec.ScanID)
	return err
}

// legacyReplay maps a row with no launch spec to a run_scan type and options.
func legacyReplay(rec *db.ScanRecord) (string, map[string]any, bool) {
	st := strings.ToLower(strings.TrimSpace(rec.ScanType))
	if strings.TrimSpace(rec.Target) == "" || !strings.HasPrefix(rec.Command, "inprocess:") {
		return "", nil, false
	}
	if mode, ok := strings.CutPrefix(st, "nuclei-"); ok && mode != "" {
		return "nuclei_target", map[string]any{"mode": mode}, true
	}
	if st == swaggerScan { // a rescan: its command has it all
		urls, changes := swaggerCommand(rec.Target, rec.Command)
		more := make([]any, 0, len(urls))
		for _, u := range urls[1:] {
			more = append(more, u)
		}
		return swaggerScan, map[string]any{"urls": more, "changes": changes}, true
	}
	typ, ok := legacyReplayTypes[st]
	return typ, map[string]any{}, ok
}

// commandArg reads key=value from a stored in-process command.
func commandArg(command, key string) string {
	for _, f := range strings.Fields(command) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// replayScanID is the id a launch handler must reuse (a restart), or "".
func replayScanID(c *gin.Context) string {
	if c == nil {
		return ""
	}
	return c.GetString(scanReplayCtxKey)
}

// noteScanLaunch records the launch carried by c for scanID.
func noteScanLaunch(c *gin.Context, scanID string) {
	if c == nil {
		return
	}
	if v, ok := c.Get(scanLaunchCtxKey); ok {
		if l, ok := v.(pendingLaunch); ok {
			recordScanLaunch(scanID, l)
		}
	}
}

// requeueReplayedScan reuses a restarted scan's row: queued, then running once
// it holds a slot. false: the row is gone or no longer restartable.
func requeueReplayedScan(scanID, scanType string, holding bool) bool {
	_ = takeScanMeta(scanID) // name and description are already on the row
	_ = takeScanInitiator(scanID)
	_, _ = takeScanLaunch(scanID)
	ok, err := db.RequeueScan(scanID)
	if err != nil || !ok {
		log.Printf("[runner] scan %s (%s) not restarted: row not restartable (err=%v)", scanID, scanType, err)
		return false
	}
	if holding {
		started, err := db.StartQueuedScan(scanID)
		if err != nil || !started {
			log.Printf("[runner] scan %s (%s) not restarted: %v", scanID, scanType, err)
			return false
		}
	}
	auditActor("system", "scan.restart", scanID, scanType+" (restarted from the beginning after a restart)")
	return true
}
