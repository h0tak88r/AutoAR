package nuclei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/apidocs"
	"github.com/h0tak88r/AutoAR/internal/scanner/livehosts"
	"github.com/h0tak88r/AutoAR/internal/scanner/remote"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/utils"
	nucleiSDK "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/interactsh"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// ScanMode represents the nuclei scan mode
type ScanMode string

const (
	ModeFull            ScanMode = "full"
	ModeCVEs            ScanMode = "cves"
	ModePanels          ScanMode = "panels"
	ModeDefaultLogins   ScanMode = "default-logins"
	ModeVulnerabilities ScanMode = "vulnerabilities"
)

// excludedNucleiSeverities are never loaded or run by any nuclei engine built
// through buildEngine. The operator hunts low+ only; info templates are pure
// noise in Results. CSV of info/low/medium/high/critical.
const excludedNucleiSeverities = "info"

// MaxResponseRead is how much of one response a scan reads, after decompression.
// Every response is held two to three times while it is matched, and hundreds
// are in flight at once. At the SDK's own 10 MB, 750 compressed pages (25 MB
// received) took 15 GB in 6 seconds in a local test. The price: a match that
// starts past the first 2 MB of a page is missed.
const MaxResponseRead = 2 << 20

// oastCacheSize is how many sent callback (interactsh) requests an engine keeps
// while it waits for a hit. Each one holds its whole response, twice, and is
// not freed when its 60s are over: only newer entries push it out. The SDK's
// default of 5000 held 5 GB with 400 KB pages. At the SDK's 150 requests/s,
// 1000 leaves a callback about 20s in the densest stretch of the public
// templates and over 30s in most of them.
const oastCacheSize = 1000

// oastOptions are the SDK's own interactsh defaults with the smaller cache.
// The SDK takes these options whole, so start from its defaults, not from zero.
func oastOptions() nucleiSDK.InteractshOpts {
	o := interactsh.DefaultOptions(nil, nil, nil)
	o.CacheSize = oastCacheSize
	return nucleiSDK.InteractshOpts(*o)
}

// Options holds nuclei scan options
type Options struct {
	Domain  string
	URL     string
	Mode    ScanMode
	Threads int
}

// Result holds nuclei scan results
type Result struct {
	TargetName  string
	Mode        ScanMode
	ResultFiles []string
}

// RunNuclei runs nuclei scan based on options
func RunNuclei(opts Options) (*Result, error) {
	if opts.Domain == "" && opts.URL == "" {
		return nil, fmt.Errorf("either domain (-d) or url (-u) must be provided")
	}
	if opts.Domain != "" && opts.URL != "" {
		return nil, fmt.Errorf("cannot use both -d and -u together")
	}
	if opts.Mode == "" {
		opts.Mode = ModeFull
	}
	if opts.Threads == 0 {
		opts.Threads = 100
	}

	// Validate mode
	validModes := map[ScanMode]bool{
		ModeFull: true, ModeCVEs: true, ModePanels: true,
		ModeDefaultLogins: true, ModeVulnerabilities: true,
	}
	if !validModes[opts.Mode] {
		return nil, fmt.Errorf("invalid mode: %s. Must be full, cves, panels, default-logins, or vulnerabilities", opts.Mode)
	}

	root := utils.GetRootDir()
	resultsDir := utils.GetResultsDir()
	var targetFile, outputDir, targetName string

	// Handle URL mode (single URL, no subdomain enum)
	if opts.URL != "" {
		logger.GetLogger().Infof("[INFO] Single URL mode: %s", opts.URL)
		targetName = opts.URL

		// Extract domain from URL for directory structure. SanitizeTargetSegment
		// strips path separators and ".." so a crafted URL (e.g. "https://..../")
		// can't build a results path outside the results root.
		extractedDomain := utils.SanitizeTargetSegment(extractDomainFromURL(opts.URL))
		if extractedDomain == "" {
			return nil, fmt.Errorf("invalid URL: could not derive a safe target directory from %q", opts.URL)
		}
		domainDir := filepath.Join(resultsDir, extractedDomain)
		outputDir = filepath.Join(domainDir, "vulnerabilities")
		if err := utils.EnsureDir(outputDir); err != nil {
			return nil, fmt.Errorf("failed to create output dir: %w", err)
		}

		// Create temporary URL file
		targetFile = filepath.Join(domainDir, "temp-url.txt")
		if err := utils.WriteFile(targetFile, []byte(opts.URL+"\n")); err != nil {
			return nil, fmt.Errorf("failed to create temp URL file: %w", err)
		}
		defer os.Remove(targetFile)

		logger.GetLogger().Infof("[INFO] Running Nuclei in %s mode on single URL", opts.Mode)
		resultFiles, err := runNucleiScan(targetFile, outputDir, opts.Mode, opts.Threads, targetName, root)
		if err != nil {
			return nil, err
		}

		// Index each JSONL result file into the scan directory so the dashboard can find them.
		// We preserve the nuclei JSONL format rather than re-wrapping lines, so template-id,
		// matched-at, info.severity etc. remain accessible for clean dashboard parsing.
		if scanID := utils.GetCurrentScanID(); scanID != "" {
			foundVulnerabilities := copyResultsToScanDir(scanID, resultFiles)
			countAndReportHits(scanID, targetName, string(opts.Mode), 1, resultFiles)
			if !foundVulnerabilities {
				_ = utils.WriteNoFindingsJSON(scanID, targetName, "nuclei", "nuclei-results.json")
			}
		}

		return &Result{TargetName: targetName, Mode: opts.Mode, ResultFiles: resultFiles}, nil
	}

	// Handle domain mode
	logger.GetLogger().Infof("[INFO] Domain mode: %s", opts.Domain)
	targetName = opts.Domain
	domainDir := filepath.Join(resultsDir, utils.SanitizeTargetSegment(opts.Domain))
	outputDir = filepath.Join(domainDir, "vulnerabilities")
	if err := utils.EnsureDir(outputDir); err != nil {
		return nil, fmt.Errorf("failed to create output dir: %w", err)
	}

	// Always perform subdomain enumeration and live-host detection for domain scans
	logger.GetLogger().Infof("[INFO] Performing subdomain enumeration and live-host detection for %s", opts.Domain)
	subsDir := filepath.Join(domainDir, "subs")
	if err := utils.EnsureDir(subsDir); err != nil {
		return nil, fmt.Errorf("failed to create subs dir: %w", err)
	}

	// Ensure subdomains via Go module
	allSubsFile := filepath.Join(subsDir, "all-subs.txt")
	if _, err := os.Stat(allSubsFile); err != nil {
		logger.GetLogger().Infof("[INFO] Enumerating subdomains for %s", opts.Domain)
		subs, err := subdomains.EnumerateSubdomains(opts.Domain, opts.Threads)
		if err != nil {
			logger.GetLogger().Infof("[WARN] Subdomain enumeration failed: %v", err)
		} else {
			if err := writeLines(allSubsFile, subs); err != nil {
				logger.GetLogger().Infof("[WARN] Failed to write subdomains: %v", err)
			} else {
				logger.GetLogger().Infof("[OK] Found %d unique subdomains", len(subs))
			}
		}
	}

	// Get live hosts via DB-backed temp file (ephemeral — deleted after scan).
	// WriteTempHostFile queries the DB first, falls back to the on-disk live-subs.txt.
	tmpPath, cleanupTmp, tmpErr := utils.WriteTempHostFile(opts.Domain)
	if tmpErr != nil {
		// Last resort: run the livehosts phase to populate the DB
		logger.GetLogger().Infof("[WARN] No live hosts available for %s (%v), running live host detection", opts.Domain, tmpErr)
		_, lhErr := livehosts.FilterLiveHosts(opts.Domain, opts.Threads, true)
		if lhErr != nil {
			return nil, fmt.Errorf("no live hosts found for %s: %v", opts.Domain, lhErr)
		}
		tmpPath, cleanupTmp, tmpErr = utils.WriteTempHostFile(opts.Domain)
		if tmpErr != nil {
			return nil, fmt.Errorf("no live hosts found for %s after detection: %v", opts.Domain, tmpErr)
		}
	}
	defer cleanupTmp()
	targetFile = tmpPath

	targetCount, _ := countLines(targetFile)
	if targetCount == 0 {
		logger.GetLogger().Infof("[WARN] Target file %s is empty, Nuclei will have nothing to scan!", targetFile)
	}
	logger.GetLogger().Infof("[INFO] Running Nuclei in %s mode on %d live targets (targets file: %s)", opts.Mode, targetCount, targetFile)

	resultFiles, err := runNucleiScan(targetFile, outputDir, opts.Mode, opts.Threads, targetName, root)
	if err != nil {
		return nil, err
	}

	logger.GetLogger().Infof("[OK] Nuclei scan completed successfully for %s (mode: %s)", targetName, opts.Mode)

	// Index each JSONL result file into the scan dir (preserves nuclei JSON structure)
	if scanID := utils.GetCurrentScanID(); scanID != "" {
		foundVulnerabilities := copyResultsToScanDir(scanID, resultFiles)

		countAndReportHits(scanID, targetName, string(opts.Mode), targetCount, resultFiles)
		if !foundVulnerabilities {
			_ = utils.WriteNoFindingsJSON(scanID, targetName, "nuclei", "nuclei-results.json")
		}
	}

	return &Result{TargetName: targetName, Mode: opts.Mode, ResultFiles: resultFiles}, nil
}

func runNucleiScan(targetFile, outputDir string, mode ScanMode, threads int, targetName, root string) ([]string, error) {
	if err := utils.EnsureDir(outputDir); err != nil {
		return nil, fmt.Errorf("failed to create output dir: %w", err)
	}
	logger.GetLogger().Infof("[INFO] Nuclei output directory: %s", outputDir)

	// Each template pass is a step on the scan page's pipeline.
	scanID := utils.GetCurrentScanID()
	planScanSteps(scanID, mode, root)
	defer finishScanSteps(scanID)
	// A restart (deploy) starts this scan again: its passes continue from
	// their checkpoints, on the hosts the scan started with.
	targetFile = pinScanTargets(scanID, mode, targetFile)
	defer clearScanResume(scanID)

	var resultFiles []string

	switch mode {
	case ModeFull:
		files, err := runFullScan(targetFile, outputDir, threads, targetName, root)
		if err != nil {
			return nil, err
		}
		resultFiles = append(resultFiles, files...)
	case ModeCVEs:
		files, err := runCVEsScan(targetFile, outputDir, threads, targetName, root)
		if err != nil {
			return nil, err
		}
		resultFiles = append(resultFiles, files...)
	case ModePanels:
		files, err := runPanelsScan(targetFile, outputDir, threads, targetName, root)
		if err != nil {
			return nil, err
		}
		resultFiles = append(resultFiles, files...)
	case ModeDefaultLogins:
		files, err := runDefaultLoginsScan(targetFile, outputDir, threads, targetName, root)
		if err != nil {
			return nil, err
		}
		resultFiles = append(resultFiles, files...)
	case ModeVulnerabilities:
		files, err := runVulnerabilitiesScan(targetFile, outputDir, threads, targetName, root)
		if err != nil {
			return nil, err
		}
		resultFiles = append(resultFiles, files...)
	}

	// Write a local debug summary (NOT indexed as a scan artifact — it produces noise in the dashboard)
	summaryFile := filepath.Join(outputDir, "nuclei-summary.txt")
	summaryContent := fmt.Sprintf("Nuclei Scan Summary\nTarget: %s\nMode: %s\n\n", targetName, mode)
	if len(resultFiles) > 0 {
		summaryContent += fmt.Sprintf("Found %d results files:\n", len(resultFiles))
		for _, file := range resultFiles {
			count, _ := countLines(file)
			summaryContent += fmt.Sprintf("- %s (%d findings)\n", filepath.Base(file), count)
		}
	} else {
		summaryContent += "No vulnerabilities found.\n"
	}
	// Write summary for local debugging only — do NOT append to resultFiles
	_ = utils.WriteFile(summaryFile, []byte(summaryContent))

	return resultFiles, nil
}

func runFullScan(targetFile, outputDir string, threads int, targetName, root string) ([]string, error) {
	logger.GetLogger().Infof("[INFO] === Running FULL scan mode ===")
	var resultFiles []string

	// 1. Custom templates (nuclei_templates/vulns)
	customDir := filepath.Join(root, "nuclei_templates", "vulns")
	if templatesPresent(customDir) {
		logger.GetLogger().Infof("[INFO] Scanning with custom templates (nuclei_templates/vulns)...")
		customOut := filepath.Join(outputDir, "nuclei-custom-others.json")
		if err := runNucleiCommand(targetFile, customDir, threads, customOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei custom scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(customOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d findings with custom templates", count)
			resultFiles = append(resultFiles, customOut)
		}
	}

	// 2. Public HTTP templates. This tree already holds http/cves,
	// http/exposed-panels, http/technologies and http/default-logins, so when it
	// ran, the passes below skip those public folders instead of sending every
	// request (and reporting every hit) twice.
	publicDir := filepath.Join(root, "nuclei-templates", "http")
	publicHTTPRan := false
	if templatesPresent(publicDir) {
		publicHTTPRan = true
		logger.GetLogger().Infof("[INFO] Scanning with public HTTP templates (nuclei-templates/http)...")
		publicOut := filepath.Join(outputDir, "nuclei-public-http.json")
		if err := runNucleiCommand(targetFile, publicDir, threads, publicOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei public scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(publicOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d findings with public HTTP templates", count)
			resultFiles = append(resultFiles, publicOut)
		}
	}

	// 3. Technologies Discovery (inside http/ above when that ran)
	techDir := filepath.Join(root, "nuclei-templates", "http", "technologies")
	if !publicHTTPRan && templatesPresent(techDir) {
		logger.GetLogger().Infof("[INFO] Scanning for technologies...")
		techOut := filepath.Join(outputDir, "nuclei-technologies.json")
		if err := runNucleiCommand(targetFile, techDir, threads, techOut); err == nil {
			if count, _ := countLines(techOut); count > 0 {
				logger.GetLogger().Infof("[OK] Found %d tech findings", count)
				resultFiles = append(resultFiles, techOut)
			}
		}
	}

	// 4. Network and SSL
	for _, cat := range []string{"network", "ssl", "dns"} {
		catDir := filepath.Join(root, "nuclei-templates", cat)
		if templatesPresent(catDir) {
			logger.GetLogger().Infof("[INFO] Scanning with public %s templates...", cat)
			catOut := filepath.Join(outputDir, "nuclei-public-"+cat+".json")
			if err := runNucleiCommand(targetFile, catDir, threads, catOut); err == nil {
				if count, _ := countLines(catOut); count > 0 {
					logger.GetLogger().Infof("[OK] Found %d findings with %s templates", count, cat)
					resultFiles = append(resultFiles, catOut)
				}
			}
		}
	}

	// 5. The custom CVE and panel templates (and the public ones when http/
	// did not run).
	if cveFiles, err := runCVEsScanWith(targetFile, outputDir, threads, targetName, root, publicHTTPRan); err == nil {
		resultFiles = append(resultFiles, cveFiles...)
	}
	if panelFiles, err := runPanelsScanWith(targetFile, outputDir, threads, targetName, root, publicHTTPRan); err == nil {
		resultFiles = append(resultFiles, panelFiles...)
	}

	return resultFiles, nil
}

func runCVEsScan(targetFile, outputDir string, threads int, targetName, root string) ([]string, error) {
	return runCVEsScanWith(targetFile, outputDir, threads, targetName, root, false)
}

// runCVEsScanWith runs the custom CVE templates and, unless customOnly, the
// public http/cves folder.
func runCVEsScanWith(targetFile, outputDir string, threads int, targetName, root string, customOnly bool) ([]string, error) {
	logger.GetLogger().Infof("[INFO] === Running CVEs scan mode ===")
	var resultFiles []string

	// Custom CVE templates
	customDir := filepath.Join(root, "nuclei_templates", "cves")
	if templatesPresent(customDir) {
		logger.GetLogger().Infof("[INFO] Scanning with custom CVE templates...")
		customOut := filepath.Join(outputDir, "nuclei-custom-cves.json")
		if err := runNucleiCommand(targetFile, customDir, threads, customOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei custom CVE scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(customOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d CVE findings with custom templates", count)
			resultFiles = append(resultFiles, customOut)
		}
	}

	// Public CVE templates
	publicDir := filepath.Join(root, "nuclei-templates", "http", "cves")
	if !customOnly && templatesPresent(publicDir) {
		logger.GetLogger().Infof("[INFO] Scanning with public CVE templates...")
		publicOut := filepath.Join(outputDir, "nuclei-public-cves.json")
		if err := runNucleiCommand(targetFile, publicDir, threads, publicOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei public CVE scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(publicOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d CVE findings with public templates", count)
			resultFiles = append(resultFiles, publicOut)
		}
	}

	return resultFiles, nil
}

func runPanelsScan(targetFile, outputDir string, threads int, targetName, root string) ([]string, error) {
	return runPanelsScanWith(targetFile, outputDir, threads, targetName, root, false)
}

// runPanelsScanWith runs the custom panel templates and, unless customOnly, the
// public http/exposed-panels folder.
func runPanelsScanWith(targetFile, outputDir string, threads int, targetName, root string, customOnly bool) ([]string, error) {
	logger.GetLogger().Infof("[INFO] === Running Panels Discovery scan mode ===")
	var resultFiles []string

	// Custom panels templates
	customDir := filepath.Join(root, "nuclei_templates", "panels")
	if templatesPresent(customDir) {
		logger.GetLogger().Infof("[INFO] Scanning with custom panel templates...")
		customOut := filepath.Join(outputDir, "nuclei-custom-panels.json")
		if err := runNucleiCommand(targetFile, customDir, threads, customOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei custom panels scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(customOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d panels with custom templates", count)
			resultFiles = append(resultFiles, customOut)
		}
	}

	// Public exposed-panels templates
	publicDir := filepath.Join(root, "nuclei-templates", "http", "exposed-panels")
	if !customOnly && templatesPresent(publicDir) {
		logger.GetLogger().Infof("[INFO] Scanning with public exposed panels templates...")
		publicOut := filepath.Join(outputDir, "nuclei-public-panels.json")
		if err := runNucleiCommand(targetFile, publicDir, threads, publicOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei public panels scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(publicOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d exposed panels with public templates", count)
			resultFiles = append(resultFiles, publicOut)
		}
	}

	return resultFiles, nil
}

func runDefaultLoginsScan(targetFile, outputDir string, threads int, targetName, root string) ([]string, error) {
	logger.GetLogger().Infof("[INFO] === Running Default Logins scan ===")
	var resultFiles []string

	// Custom default logins templates
	customDir := filepath.Join(root, "nuclei_templates", "default-logins")
	if templatesPresent(customDir) {
		logger.GetLogger().Infof("[INFO] Scanning with custom default logins templates...")
		customOut := filepath.Join(outputDir, "nuclei-custom-default-logins.json")
		if err := runNucleiCommand(targetFile, customDir, threads, customOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei custom default logins scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(customOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d default login findings with custom templates", count)
			resultFiles = append(resultFiles, customOut)
		}
	}

	// Public default logins templates
	publicDir := filepath.Join(root, "nuclei-templates", "http", "default-logins")
	if templatesPresent(publicDir) {
		logger.GetLogger().Infof("[INFO] Scanning with public default logins templates...")
		publicOut := filepath.Join(outputDir, "nuclei-public-default-logins.json")
		if err := runNucleiCommand(targetFile, publicDir, threads, publicOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei public default logins scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(publicOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d default login findings with public templates", count)
			resultFiles = append(resultFiles, publicOut)
		}
	}

	return resultFiles, nil
}

func runVulnerabilitiesScan(targetFile, outputDir string, threads int, targetName, root string) ([]string, error) {
	logger.GetLogger().Infof("[INFO] === Running Generic Vulnerabilities scan mode ===")
	var resultFiles []string

	// Custom vulnerability templates
	customDir := filepath.Join(root, "nuclei_templates", "vulns")
	if templatesPresent(customDir) {
		logger.GetLogger().Infof("[INFO] Scanning with custom vulnerability templates...")
		customOut := filepath.Join(outputDir, "nuclei-custom-vulnerabilities.json")
		if err := runNucleiCommand(targetFile, customDir, threads, customOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei custom vulnerabilities scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(customOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d vulnerability findings with custom templates", count)
			resultFiles = append(resultFiles, customOut)
		}
	}

	// Public vulnerability templates
	publicDir := filepath.Join(root, "nuclei-templates", "http", "vulnerabilities")
	if templatesPresent(publicDir) {
		logger.GetLogger().Infof("[INFO] Scanning with public vulnerability templates...")
		publicOut := filepath.Join(outputDir, "nuclei-public-vulnerabilities.json")
		if err := runNucleiCommand(targetFile, publicDir, threads, publicOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei public vulnerabilities scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(publicOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d vulnerability findings with public templates", count)
			resultFiles = append(resultFiles, publicOut)
		}
	}

	// DAST vulnerability templates
	dastDir := filepath.Join(root, "nuclei-templates", "dast", "vulnerabilities")
	if templatesPresent(dastDir) {
		logger.GetLogger().Infof("[INFO] Scanning with DAST vulnerability templates...")
		dastOut := filepath.Join(outputDir, "nuclei-dast-vulnerabilities.json")
		if err := runNucleiCommand(targetFile, dastDir, threads, dastOut); err != nil {
			logger.GetLogger().Infof("[WARN] Nuclei DAST vulnerabilities scan returned error: %v (checking output file anyway)", err)
		}
		if count, _ := countLines(dastOut); count > 0 {
			logger.GetLogger().Infof("[OK] Found %d vulnerability findings with DAST templates", count)
			resultFiles = append(resultFiles, dastOut)
		}
	}

	return resultFiles, nil
}

// runNucleiCommand runs nuclei with JSONL output (-json flag).
// Each line of the output file is a self-contained JSON object with fields:
//
//	template-id, matched-at, info.severity, info.name, host, etc.
//
// This lets the dashboard parse clean vulnerability names instead of raw text.
func runNucleiCommand(targetFile, templateDir string, threads int, outputFile string) (err error) {
	// The scan this pass belongs to: its findings are stored as the scan's
	// rows as they are found, not only when the scan finishes. Taken here,
	// on the scan's goroutine; the SDK calls back on its own goroutines.
	scanID := utils.GetCurrentScanID()
	markPassStep(scanID, templateDir, outputFile, "running")
	defer func() {
		status := "completed"
		if err != nil {
			status = "failed"
		}
		markPassStep(scanID, templateDir, outputFile, status)
	}()
	// Build the engine on the owning scan's lifetime context so UI cancel and
	// the scan timeout genuinely stop it (utils.CurrentScanContext resolves to
	// context.Background() for CLI runs, where nothing can cancel it).
	ctx := utils.CurrentScanContext()
	if err := ctx.Err(); err != nil {
		// Don't start another template batch after the scan was cancelled —
		// mode scans chain several runNucleiCommand calls back to back.
		return fmt.Errorf("scan cancelled before nuclei run: %w", err)
	}
	if ran, remoteErr := remote.RunNuclei(ctx, targetFile, templateDir, threads, outputFile); ran {
		if remoteErr != nil {
			logger.GetLogger().Infof("[REMOTE] nuclei on remote node failed: %v — will NOT retry locally", remoteErr)
		}
		return remoteErr
	}

	targets, err := readTargetLines(targetFile)
	if err != nil {
		return fmt.Errorf("failed to read nuclei targets: %w", err)
	}
	if len(targets) == 0 {
		return fmt.Errorf("no nuclei targets found in %s", targetFile)
	}
	if err := utils.EnsureDir(filepath.Dir(outputFile)); err != nil {
		return fmt.Errorf("failed to ensure nuclei output dir: %w", err)
	}
	// After a restart: a pass that had finished is not run again, and the one
	// that was running continues from its last checkpoint (resume.go).
	resume := newPassResume(scanID, outputFile, targets)
	if resume.restoreFinished(outputFile) {
		n, _ := countLines(outputFile)
		logger.GetLogger().Infof("[RESUME] %s finished before the restart: keeping its %d results", passLabel(templateDir), n)
		return nil
	}
	resumeFrom := resume.load()
	var fh *os.File
	if resumeFrom != nil {
		// Keep what the pass found before the restart.
		fh, err = os.OpenFile(outputFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	} else {
		fh, err = os.Create(outputFile)
	}
	if err != nil {
		return fmt.Errorf("failed to create nuclei output file: %w", err)
	}
	defer fh.Close()

	// Write JSONL directly from the result callback instead of the SDK's
	// buffered writer. The SDK writer silently dropped events in production
	// (result files missing findings the engine had matched), and the workflow
	// mode scans gate their webhook alerts on countLines(outputFile) — so a
	// dropped event suppressed both the dashboard finding AND its alert.
	// Mirrors the SDK's formatJSON (stdlib marshal; see keepProof).
	var fileMu sync.Mutex
	writeEvent := func(event *nucleiOutput.ResultEvent) error {
		keepProof(event)
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		fileMu.Lock()
		defer fileMu.Unlock()
		if _, err := fh.Write(data); err != nil {
			return err
		}
		utils.EmitLiveResult(scanID, outputFile, data)
		return nil
	}

	logger.GetLogger().Infof("[EXEC] Running nuclei SDK with templates: %s (targets=%d, threads=%d)", templateDir, len(targets), threads)
	if err := ensureNucleiIgnoreFile(); err != nil {
		logger.GetLogger().Infof("[WARN] Failed to prepare nuclei ignore file: %v", err)
	}
	// Serialize ENGINE CONSTRUCTION process-wide: concurrent NewNucleiEngineCtx
	// calls race on the shared nuclei config/template cache and can leave the
	// loser with zero compiled templates ("No templates available" — observed
	// when two global scans start in the same minute). Engines still RUN
	// concurrently after init; only construction is mutually exclusive.
	engine, err := buildEngine(ctx, templateDir,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		// Same browser User-Agent as the corpus sweeps: nuclei's own names a
		// scanner, and WAFs block it, which hid real hits on one-target scans.
		nucleiSDK.WithHeaders(scanRequestHeaders()),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{
			Templates: []string{templateDir},
		}),
		nucleiSDK.WithConcurrency(nucleiSDK.Concurrency{
			TemplateConcurrency:           max(1, min(threads, 25)),
			HostConcurrency:               max(1, threads),
			HeadlessHostConcurrency:       max(1, min(threads, 10)),
			HeadlessTemplateConcurrency:   max(1, min(threads, 10)),
			JavascriptTemplateConcurrency: max(1, min(threads, 10)),
			TemplatePayloadConcurrency:    25,
			ProbeConcurrency:              max(1, min(threads, 50)),
		}),
	)
	if err != nil {
		return fmt.Errorf("failed to initialize nuclei SDK: %w", err)
	}
	defer engine.Close()

	engine.LoadTargets(targets, false)
	stopCheckpoints := func() {}
	if xo := engine.GetExecuterOptions(); resume != nil && xo != nil {
		if resumeFrom != nil {
			xo.ResumeCfg = resumeFrom
			done, partial := resumeCounts(resumeFrom)
			logger.GetLogger().Infof("[RESUME] %s continues from its checkpoint: %d templates done, %d part-way", passLabel(templateDir), done, partial)
		}
		stopCheckpoints = resume.autosave(ctx, xo.ResumeCfg)
	}
	defer stopCheckpoints()
	// The SDK invokes result callbacks concurrently from protocol-executor
	// goroutines — writeEvent serializes file appends; sync.Once keeps the
	// first write error.
	var writeErr error
	var writeErrOnce sync.Once
	err = engine.ExecuteWithCallback(func(event *nucleiOutput.ResultEvent) {
		if event == nil {
			return
		}
		// The SDK delivers NON-match events through this callback too: skip/error
		// records for unresponsive targets carry MatcherStatus=false and
		// Error="host was skipped as it was found unresponsive". Treating those
		// as findings caused bare-origin alert storms (scan 1688's 5,554 "hits"
		// were these; scan 1696 alerted CVE-2017-8225 "critical" on hosts the
		// engine never even reached). Only genuine matches are written.
		if !event.MatcherStatus || event.Error != "" {
			return
		}
		if wErr := writeEvent(event); wErr != nil {
			writeErrOnce.Do(func() { writeErr = wErr })
		}
	})
	stopCheckpoints()
	if err == nil && writeErr == nil && ctx.Err() == nil {
		resume.finish(outputFile)
	}
	if writeErr != nil {
		return fmt.Errorf("failed writing nuclei SDK output: %w", writeErr)
	}
	if err != nil {
		logger.GetLogger().Infof("[WARN] Nuclei SDK execution returned error: %v", err)
	}
	return err
}

// RunGlobalTemplate executes a specific nuclei template against a list of targets using the SDK.
// scanRequestHeaders returns headers sent with every nuclei request.
//
// Nuclei's default User-Agent names itself as a scanner, and commodity WAFs
// reject it outright — which produces silent FALSE NEGATIVES, not errors. Proven
// on a host with a confirmed CVE-2025-62138 exposure: identical requests, only
// the UA differing, returned 404/406 with the default agent and 200 with a
// browser one. The vulnerable endpoint answered {"INVALIDEMAIL":true} only in
// the latter, so a WAF-fronted host looked clean when it was not.
//
// Override with AUTOAR_SCAN_USER_AGENT.
func scanRequestHeaders() []string {
	ua := os.Getenv("AUTOAR_SCAN_USER_AGENT")
	if ua == "" {
		ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
	}
	return []string{"User-Agent: " + ua}
}

// RunGlobalTemplate runs one template path/ID/dir over a target file. ctx should
// be the owning scan's context so UI cancel/timeout actually stops the engine.
//
// The engine always runs in nuclei's sandbox: connections to local / private
// networks blocked (-lna) and local file access off. A template names its own
// hosts, and it comes from the community or from any member of the team: it
// must never read what only the box itself can reach.
func RunGlobalTemplate(ctx context.Context, targetFile, templatePath, outPath string, threads int, onResult func(event *nucleiOutput.ResultEvent)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if ran, remoteErr := remote.RunNuclei(ctx, targetFile, templatePath, threads, outPath); ran {
		if remoteErr != nil {
			logger.GetLogger().Infof("[REMOTE] global template on remote node failed: %v", remoteErr)
		}
		return remoteErr
	}

	targets, err := readTargetLines(targetFile)
	if err != nil {
		return fmt.Errorf("failed to read targets: %w", err)
	}
	if len(targets) == 0 {
		return fmt.Errorf("no targets found in %s", targetFile)
	}
	if err := utils.EnsureDir(filepath.Dir(outPath)); err != nil {
		return fmt.Errorf("failed to ensure output dir: %w", err)
	}
	// O_APPEND so a caller may run several sequential batches against one
	// output file (see runGlobalNucleiScan chunking) without truncating the
	// matches already written by earlier batches.
	fh, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer fh.Close()

	// Write JSONL directly from the result callback instead of the SDK's
	// buffered writer. The SDK writer silently dropped events in production:
	// whole scans left 0-byte result files while thousands of callback alerts
	// fired, and the CVE-2021-42392 interactsh match on scan
	// nuclei-watch-20260829051433 reached the webhook but never the file, so
	// file-based triage never saw it. Serializing here makes the callback the
	// single writer — anything onResult sees is already on disk. Mirrors the
	// SDK's formatJSON (stdlib-compatible marshal; see keepProof).
	var fileMu sync.Mutex
	writeEvent := func(event *nucleiOutput.ResultEvent) error {
		keepProof(event)
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		fileMu.Lock()
		defer fileMu.Unlock()
		_, err = fh.Write(data)
		return err
	}

	// See runNucleiCommand for why engine construction is serialized.
	sdkOpts := []nucleiSDK.NucleiSDKOptions{
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithHeaders(scanRequestHeaders()),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{
			Templates: []string{templatePath},
		}),
		nucleiSDK.WithConcurrency(nucleiSDK.Concurrency{
			TemplateConcurrency:           max(1, min(threads, 25)),
			HostConcurrency:               max(1, threads),
			HeadlessHostConcurrency:       max(1, min(threads, 10)),
			HeadlessTemplateConcurrency:   max(1, min(threads, 10)),
			JavascriptTemplateConcurrency: max(1, min(threads, 10)),
			TemplatePayloadConcurrency:    25,
			ProbeConcurrency:              max(1, min(threads, 50)),
		}),
		nucleiSDK.WithSandboxOptions(false, true),
	}
	engine, err := buildEngine(ctx, templatePath, sdkOpts...)
	if err != nil {
		return fmt.Errorf("failed to initialize SDK: %w", err)
	}
	defer engine.Close()

	engine.LoadTargets(targets, false)
	// See runNucleiCommand: callbacks run concurrently — no unsynchronized
	// shared state inside the closure (writeErr via sync.Once).
	var writeErr error
	var writeErrOnce sync.Once
	err = engine.ExecuteWithCallback(func(event *nucleiOutput.ResultEvent) {
		if event == nil {
			return
		}
		// Same non-match filter as runNucleiCommand: skip/error events
		// (MatcherStatus=false / Error set) must not reach the results file or
		// the caller's webhook callback — they are not findings.
		if !event.MatcherStatus || event.Error != "" {
			return
		}
		if wErr := writeEvent(event); wErr != nil {
			writeErrOnce.Do(func() { writeErr = wErr })
			return
		}
		if onResult != nil {
			onResult(event)
		}
	})
	if writeErr != nil {
		return writeErr
	}
	return err
}

// ErrTemplateRefused: nuclei read the template and does not load it.
var ErrTemplateRefused = errors.New("nuclei does not accept this template")

// ValidateTemplateFile compiles one template file in a sandboxed engine
// without sending any traffic. ErrTemplateRefused comes with why it would not run:
// nuclei's own words about the YAML or a matcher, or what AutoAR does not run. Any
// other error (a full disk, a file that cannot be read) says nothing about the
// template.
func ValidateTemplateFile(ctx context.Context, path string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	f, err := os.Open(path) // the engine only leaves out what it cannot open
	if err != nil {
		return err
	}
	f.Close()
	engine, err := buildEngine(ctx, path,
		nucleiSDK.DisableUpdateCheck(),
		nucleiSDK.WithVerbosity(nucleiSDK.VerbosityOptions{Silent: true}),
		nucleiSDK.WithTemplatesOrWorkflows(nucleiSDK.TemplateSources{Templates: []string{path}}),
		nucleiSDK.WithSandboxOptions(false, true),
	)
	if none := (*notCompiledError)(nil); errors.As(err, &none) {
		return fmt.Errorf("%w: %s", ErrTemplateRefused, strings.ReplaceAll(none.why, path, "it"))
	}
	if err != nil {
		return err
	}
	engine.Close()
	return nil
}

func extractDomainFromURL(url string) string {
	// Simple extraction: remove http:// or https://, then take first part before /
	url = strings.TrimPrefix(url, "http://")
	url = strings.TrimPrefix(url, "https://")
	if idx := strings.Index(url, "/"); idx > 0 {
		url = url[:idx]
	}
	return url
}

// templatesPresent reports whether a template directory exists, and when it
// does not, says so in the scan's log and counts it as a warning: a missing
// template library used to be skipped silently, so a "full" scan that ran only
// the custom templates looked complete.
func templatesPresent(dir string) bool {
	if dirExists(dir) {
		return true
	}
	utils.RecordScanWarning(utils.GetCurrentScanID(), "nuclei templates not found at %s — that part of the scan did not run", dir)
	return false
}

// countAndReportHits adds the hits in resultFiles to the scan's result count
// and logs one summary line; nuclei's files are copied in without going
// through WriteJSONToScanDir, so nothing else counts them.
func countAndReportHits(scanID, targetName, mode string, targets int, resultFiles []string) {
	total, files := 0, 0
	for _, rf := range resultFiles {
		if n, err := countLines(rf); err == nil && n > 0 {
			total += n
			files++
		}
	}
	logger.GetLogger().Infof("[SUMMARY] nuclei %s mode on %s (%d target(s)): %d hit(s) in %d file(s)", mode, targetName, targets, total, files)
	if scanID != "" && total > 0 {
		if err := db.IncrementScanResultCount(scanID, total); err != nil {
			logger.GetLogger().Debugf("result count update failed for %s: %v", scanID, err)
		}
	}
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func countLines(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	count := 0
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count, nil
}

func writeLines(path string, lines []string) error {
	return utils.WriteLines(path, lines)
}

func readTargetLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	targets := make([]string, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	skipped := 0
	for _, line := range lines {
		t, ok := sanitizeNucleiTarget(line)
		if !ok {
			skipped++
			continue
		}
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		targets = append(targets, t)
	}
	if skipped > 0 {
		logger.GetLogger().Infof("[WARN] Skipped %d malformed nuclei targets from %s", skipped, path)
	}
	return targets, nil
}

var hostOnlyPattern = regexp.MustCompile(`^[a-zA-Z0-9.-]+(:[0-9]{1,5})?$`)

// nucleiEngineInitMu serializes nuclei SDK engine construction (see the
// comment at each construction site for the failure it prevents).
var nucleiEngineInitMu sync.Mutex

// newNucleiEngine is the SDK constructor; a var so tests can exercise the
// init-lock discipline without building a real engine.
var newNucleiEngine = nucleiSDK.NewNucleiEngineCtx

// buildEngine constructs an engine AND compiles its templates while holding
// nucleiEngineInitMu. The unlock is deferred: a panic inside the SDK
// constructor used to leave the mutex locked forever, hanging every later
// nuclei run in the process until a restart. Templates load here, inside the
// lock — the SDK otherwise loads them lazily in ExecuteWithCallback, outside
// it, re-opening the shared-template-cache race the lock exists for — and an
// engine that compiled nothing fails loudly instead of "finishing" with 0
// matches.
func buildEngine(ctx context.Context, templateSrc string, opts ...nucleiSDK.NucleiSDKOptions) (*nucleiSDK.NucleiEngine, error) {
	nucleiEngineInitMu.Lock()
	defer nucleiEngineInitMu.Unlock()
	// Never load or run info-severity templates anywhere in the scanner: the
	// operator hunts low+ only, and the info templates (ssl/dns/tls/tech)
	// otherwise flood Results with thousands of non-actionable rows. Applied as
	// the first option so it is in effect for every build (full mode, global
	// sweeps and single-template runs all go through here); a template set that
	// is entirely info now compiles to zero templates and the caller skips it.
	opts = append([]nucleiSDK.NucleiSDKOptions{
		nucleiSDK.WithTemplateFilters(nucleiSDK.TemplateFilters{ExcludeSeverities: excludedNucleiSeverities}),
		nucleiSDK.WithResponseReadSize(MaxResponseRead),
		nucleiSDK.WithInteractshOptions(oastOptions()),
	}, opts...)
	engine, err := newNucleiEngine(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if err := engine.LoadAllTemplates(); err != nil {
		engine.Close()
		return nil, fmt.Errorf("load templates from %s: %w", templateSrc, err)
	}
	if len(engine.GetTemplates())+len(engine.GetWorkflows()) == 0 {
		err := &notCompiledError{src: templateSrc, why: notLoadedReason(engine, templateSrc)}
		engine.Close()
		return nil, err
	}
	return engine, nil
}

// notCompiledError: nuclei took none of the templates at src.
type notCompiledError struct{ src, why string }

func (e *notCompiledError) Error() string {
	return fmt.Sprintf("no templates compiled from %s: %s", e.src, e.why)
}

// notLoadedReason says why nuclei took none of the templates at src: of a folder,
// what is wrong with the first ones. The SDK itself only writes it to its log.
func notLoadedReason(engine *nucleiSDK.NucleiEngine, src string) string {
	var reasons []string
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (p != src && !strings.HasSuffix(p, ".yaml")) {
			return nil
		}
		why := templateRefusal(engine, p)
		if p != src {
			why = filepath.Base(p) + ": " + why
		}
		if reasons = append(reasons, why); len(reasons) == 3 {
			return fs.SkipAll
		}
		return nil
	})
	if len(reasons) == 0 {
		return "there is no template in it"
	}
	return strings.Join(reasons, "; ")
}

// nucleiCauseRE finds the innermost cause in an error the SDK has wrapped.
var nucleiCauseRE = regexp.MustCompile(`cause=\\*"([^"\\]+)\\*" tag=`)

// templateRefusal parses and compiles one file again and returns what nuclei says
// against it.
func templateRefusal(engine *nucleiSDK.NucleiEngine, file string) string {
	reason := func(err error) string {
		if m := nucleiCauseRE.FindStringSubmatch(err.Error()); m != nil {
			return m[1]
		}
		return strings.Join(strings.Fields(err.Error()), " ")
	}
	xo := engine.GetExecuterOptions()
	if _, err := engine.GetParser().ParseTemplate(file, xo.Catalog); err != nil {
		return reason(err)
	}
	all, err := templates.NewTagFilter(&templates.TagFilterConfig{})
	if err != nil {
		return reason(err)
	}
	// An error of a template that loads is only a warning.
	if ok, err := engine.GetParser().LoadTemplate(file, all, nil, xo.Catalog); !ok {
		if err != nil {
			return reason(err)
		}
		return "it is a workflow, and those are not run"
	}
	t, err := templates.Parse(file, nil, xo)
	if err != nil {
		return reason(err)
	}
	if t.Info.SeverityHolder.Severity.String() == excludedNucleiSeverities {
		return "its severity is info, and templates run from low on"
	}
	if missing := t.MissingLoadCapabilities(templates.CapabilitiesFromOptions(engine.Options())); len(missing) > 0 {
		return missing[0].TemplateKind() + " templates are not run"
	}
	if t.IsUnsignedJavascriptTemplate() {
		return "javascript templates without ProjectDiscovery's signature are not run"
	}
	return "nuclei leaves it out: it needs a signature, or its tags are on nuclei's ignore list"
}

func sanitizeNucleiTarget(raw string) (string, bool) {
	t := strings.TrimSpace(html.UnescapeString(raw))
	if t == "" {
		return "", false
	}
	if strings.ContainsAny(t, "<>\"'`") || strings.Contains(t, " ") {
		return "", false
	}
	// Reject common template placeholders / malformed URL escapes from noisy sources.
	if strings.Contains(t, "%s") || strings.HasSuffix(t, "%") {
		return "", false
	}
	if strings.Contains(t, "://") {
		u, err := url.ParseRequestURI(t)
		if err != nil || u.Host == "" {
			return "", false
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", false
		}
		return t, true
	}
	if hostOnlyPattern.MatchString(t) {
		return t, true
	}
	return "", false
}

func ensureNucleiIgnoreFile() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ignorePath := filepath.Join(home, ".config", "nuclei", ".nuclei-ignore")
	if err := os.MkdirAll(filepath.Dir(ignorePath), 0755); err != nil {
		return err
	}
	if _, err := os.Stat(ignorePath); err == nil {
		return nil
	}
	f, err := os.Create(ignorePath)
	if err != nil {
		return err
	}
	return f.Close()
}

// copyResultsToScanDir copies each non-empty result file into the scan's
// folder and indexes it, and reports whether any file had hits. The folder may
// not exist yet: a standalone nuclei scan writes nothing else there first, and
// the failed copy was dropped silently, so the scan reported its hit count with
// no result files.
func copyResultsToScanDir(scanID string, resultFiles []string) bool {
	found := false
	dir := utils.GetScanResultsDir(scanID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		utils.RecordScanWarning(scanID, "nuclei: cannot create the scan folder %s: %v", dir, err)
	}
	for _, rf := range resultFiles {
		info, err := os.Stat(rf)
		if err != nil || info.Size() == 0 {
			continue
		}
		found = true
		// Queue any exposed API-doc hits for the unauth endpoint audit
		apidocs.OfferFromFile(rf)
		scanFile := filepath.Join(dir, filepath.Base(rf))
		data, err := os.ReadFile(rf)
		if err == nil {
			err = os.WriteFile(scanFile, data, 0o644)
		}
		if err != nil {
			utils.RecordScanWarning(scanID, "nuclei: result file %s was not saved to the scan: %v", filepath.Base(rf), err)
			continue
		}
		if _, idxErr := utils.IndexExistingResultFile(scanID, scanFile); idxErr != nil {
			logger.GetLogger().Infof("[WARN] Failed to index nuclei file %s: %v", filepath.Base(rf), idxErr)
		}
	}
	return found
}

const (
	proofRequest  = 4 << 10
	proofResponse = 8 << 10
)

// keepProof leaves a hit of medium severity and up its request and the beginning of the
// answer: a report needs both. The others lose them, there can be tens of thousands.
func keepProof(event *nucleiOutput.ResultEvent) {
	switch event.Info.SeverityHolder.Severity {
	case severity.Medium, severity.High, severity.Critical:
		event.Request, event.Response = proofText(event.Request, proofRequest), proofText(event.Response, proofResponse)
	default:
		event.Request, event.Response = "", ""
	}
}

func proofText(s string, most int) string {
	if len(s) > most {
		s = s[:most]
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "."), "\x00", "")
}
