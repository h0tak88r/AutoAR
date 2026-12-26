package domain

import (
	"fmt"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/envloader"
	aemmod "github.com/h0tak88r/AutoAR/internal/scanner/aem"
	"github.com/h0tak88r/AutoAR/internal/scanner/backup"
	"github.com/h0tak88r/AutoAR/internal/scanner/cnames"
	"github.com/h0tak88r/AutoAR/internal/scanner/depconfusion"
	"github.com/h0tak88r/AutoAR/internal/scanner/dns"
	"github.com/h0tak88r/AutoAR/internal/scanner/ffuf"
	"github.com/h0tak88r/AutoAR/internal/scanner/gf"
	"github.com/h0tak88r/AutoAR/internal/scanner/jsscan"
	"github.com/h0tak88r/AutoAR/internal/scanner/livehosts"
	"github.com/h0tak88r/AutoAR/internal/scanner/mcpdiscovery"
	"github.com/h0tak88r/AutoAR/internal/scanner/misconfig"
	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/scanner/ports"
	"github.com/h0tak88r/AutoAR/internal/scanner/reflection"
	"github.com/h0tak88r/AutoAR/internal/scanner/s3"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/scanner/tech"
	"github.com/h0tak88r/AutoAR/internal/scanner/urls"
	wpconfusion "github.com/h0tak88r/AutoAR/internal/scanner/wp-confusion"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Result holds domain scan results
type Result struct {
	Domain string
}

// ScanOptions holds options for domain scan
type ScanOptions struct {
	Domain   string
	SkipFFuf bool
}

// RunDomain runs the full domain scan workflow with ALL features
func RunDomain(opts ScanOptions) (*Result, error) {
	domain := opts.Domain
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}

	_ = envloader.LoadEnvOnce()
	if err := db.CheckType(); err != nil {
		return nil, err
	}

	// Initialize metrics
	metrics := utils.InitMetrics()
	metrics.IncrementActiveScans()
	defer metrics.DecrementActiveScans()

	// Check if shutting down
	shutdownMgr := utils.GetShutdownManager()
	if shutdownMgr.IsShuttingDown() {
		return nil, fmt.Errorf("shutdown in progress")
	}
	shutdownMgr.IncrementActiveScans()
	defer shutdownMgr.DecrementActiveScans()

	resultsDir := utils.GetResultsDir()
	domainDir := filepath.Join(resultsDir, utils.SanitizeTargetSegment(domain))
	_ = os.MkdirAll(domainDir, 0755)

	liveHostsFile := filepath.Join(domainDir, "subs", "live-subs.txt")

	// 1 enumeration + 2 host-discovery + 12 stage-3 + reflection, gf, nuclei
	// (+ ffuf). Keep in step with the phases below and domainWorkflowPhaseSpecs.
	totalSteps := 19
	if opts.SkipFFuf {
		totalSteps = 18
	}
	var currentStep int32

	// Every phase's outcome, so the scan can say how it really went instead of
	// always reporting success.
	var phasesRun, phasesFailed int32
	var failedMu sync.Mutex
	var failedNames []string
	track := func(desc string, err error) {
		atomic.AddInt32(&phasesRun, 1)
		if err != nil {
			atomic.AddInt32(&phasesFailed, 1)
			failedMu.Lock()
			failedNames = append(failedNames, desc)
			failedMu.Unlock()
		}
	}

	getNextStep := func() int {
		return int(atomic.AddInt32(&currentStep, 1))
	}

	// Phase 1: Reconnaissance
	if err := trackErr(track, "Subdomain enumeration", utils.RunWorkflowPhase("subdomains", getNextStep(), totalSteps, "Subdomain enumeration", domain, 0, func() error {
		subs, err := subdomains.EnumerateSubdomainsRefresh(domain, 150)
		if err != nil {
			return err
		}
		subsDir := filepath.Join(domainDir, "subs")
		_ = os.MkdirAll(subsDir, 0755)
		return utils.WriteLines(filepath.Join(subsDir, "all-subs.txt"), subs)
	})); err != nil {
		logger.GetLogger().Infof("[WARN] Subdomain enumeration failed: %v", err)
	}

	// Phase 2: Host Discovery
	// Capture the scan ID now so child goroutines can propagate it.
	parentScanID := utils.GetCurrentScanID()
	var wgPhase2 sync.WaitGroup
	wgPhase2.Add(2)
	go func() {
		defer wgPhase2.Done()
		if parentScanID != "" {
			utils.SetGoroutineScanID(parentScanID)
			defer utils.ClearGoroutineScanID()
		}
		track("CNAME collection", utils.RunWorkflowPhase("cnames", getNextStep(), totalSteps, "CNAME collection", domain, 0, func() error {
			_, err := cnames.CollectCNAMEsWithOptions(cnames.Options{Domain: domain, Threads: 150, Timeout: 5 * time.Minute})
			return err
		}))
	}()
	go func() {
		defer wgPhase2.Done()
		if parentScanID != "" {
			utils.SetGoroutineScanID(parentScanID)
			defer utils.ClearGoroutineScanID()
		}
		track("Live host filtering", utils.RunWorkflowPhase("livehosts", getNextStep(), totalSteps, "Live host filtering", domain, 0, func() error {
			_, err := livehosts.FilterLiveHosts(domain, 150, true)
			return err
		}))
	}()
	wgPhase2.Wait()

	// Phase 3: Vulnerability Discovery
	var wgPhase3 sync.WaitGroup
	phases3 := []struct {
		key, desc string
		fn        func() error
		timeout   int
	}{
		{"tech", "Technology detection", func() error { _, err := tech.DetectTech(domain, 150); return err }, 0},
		{"ports", "Port scanning", func() error { _, err := ports.ScanPorts(domain, 150); return err }, 0},
		{"urls", "URL collection", func() error { _, err := urls.CollectURLs(domain, 150, false); return err }, 0},
		{"jsscan", "Client-side scan (JS secrets + sinks)", func() error { _, err := jsscan.Run(jsscan.Options{Domain: domain, Threads: 150}); return err }, 0},
		{"dns", "DNS takeover scan", func() error { return dns.Takeover(domain) }, 0},
		{"mcp-discovery", "MCP server discovery", func() error {
			lh := ""
			if _, err := os.Stat(liveHostsFile); err == nil {
				lh = liveHostsFile
			}
			_, err := mcpdiscovery.Run(mcpdiscovery.Options{Target: domain, LiveHostsFile: lh, Threads: 15})
			return err
		}, 0},
		{"aem", "AEM webapp discovery and scan", func() error {
			lh := ""
			if _, err := os.Stat(liveHostsFile); err == nil {
				lh = liveHostsFile
			}
			_, err := aemmod.Run(aemmod.Options{Domain: domain, LiveHostsFile: lh, Threads: 50})
			return err
		}, 0},
		{"wp_confusion", "WordPress confusion scan", func() error {
			return wpconfusion.ScanWPConfusion(wpconfusion.ScanOptions{URL: "https://" + domain, Plugins: true, Theme: true, Output: filepath.Join(domainDir, "wp-confusion", "wp-confusion-results.txt")})
		}, 0},
		{"depconfusion", "Dependency confusion scan", func() error {
			lh := liveHostsFile
			if _, err := os.Stat(lh); err != nil {
				lh = filepath.Join(os.TempDir(), domain+"_targets.txt")
				_ = os.WriteFile(lh, []byte("https://"+domain+"\n"), 0644)
				defer os.Remove(lh)
			}
			return depconfusion.Run(depconfusion.Options{Mode: "web", Domain: domain, TargetFile: lh, Workers: 10})
		}, 0},
		{"s3", "S3 bucket enumeration and scanning", func() error {
			if err := s3.Run(s3.Options{Action: "enum", Root: domain}); err != nil {
				return err
			}
			// After enumeration, scan each found bucket for permissions/public access.
			bucketsFile := filepath.Join(resultsDir, "s3", domain, "buckets.txt")
			if info, err := os.Stat(bucketsFile); err == nil && info.Size() > 0 {
				data, _ := os.ReadFile(bucketsFile)
				for _, bn := range strings.Split(strings.TrimSpace(string(data)), "\n") {
					if bn = strings.TrimSpace(bn); bn != "" {
						logger.GetLogger().Infof("[INFO] S3: scanning found bucket: %s", bn)
						s3.Run(s3.Options{Action: "scan", Bucket: bn, Subdomain: domain})
					}
				}
			}
			return nil
		}, 0},
		{"backup", "Backup file discovery", func() error {
			lh := ""
			if _, err := os.Stat(liveHostsFile); err == nil {
				lh = liveHostsFile
			}
			_, err := backup.Run(backup.Options{Domain: domain, LiveHostsFile: lh, Threads: 150, Method: "all"})
			return err
		}, backupTimeoutDomain()},
		{"misconfig", "Cloud misconfiguration scan", func() error {
			lh := ""
			if _, err := os.Stat(liveHostsFile); err == nil {
				lh = liveHostsFile
			}
			return misconfig.Run(misconfig.Options{Target: domain, Action: "scan", Threads: 150, LiveHostsFile: lh})
		}, utils.GetTimeout("misconfig", 1800)},
	}

	for _, p := range phases3 {
		wgPhase3.Add(1)
		go func(phase struct {
			key, desc string
			fn        func() error
			timeout   int
		}) {
			defer wgPhase3.Done()
			if parentScanID != "" {
				utils.SetGoroutineScanID(parentScanID)
				defer utils.ClearGoroutineScanID()
			}
			track(phase.desc, utils.RunWorkflowPhase(phase.key, getNextStep(), totalSteps, phase.desc, domain, phase.timeout, phase.fn))
		}(p)
	}
	wgPhase3.Wait()

	// Phase 4: Final Heavy Scanning
	var wgPhase4 sync.WaitGroup
	wgPhase4.Add(3)
	if !opts.SkipFFuf {
		wgPhase4.Add(1)
	}

	go func() {
		defer wgPhase4.Done()
		if parentScanID != "" {
			utils.SetGoroutineScanID(parentScanID)
			defer utils.ClearGoroutineScanID()
		}
		track("Reflection scan", utils.RunWorkflowPhase("reflection", getNextStep(), totalSteps, "Reflection scan", domain, 0, func() error { _, err := reflection.ScanReflection(domain); return err }))
	}()
	go func() {
		defer wgPhase4.Done()
		if parentScanID != "" {
			utils.SetGoroutineScanID(parentScanID)
			defer utils.ClearGoroutineScanID()
		}
		track("GF pattern matching", utils.RunWorkflowPhase("gf", getNextStep(), totalSteps, "GF pattern matching", domain, 0, func() error { _, err := gf.ScanGFWithOptions(gf.Options{Domain: domain, SkipCheck: true}); return err }))
	}()
	go func() {
		defer wgPhase4.Done()
		if parentScanID != "" {
			utils.SetGoroutineScanID(parentScanID)
			defer utils.ClearGoroutineScanID()
		}
		nucleiCap := nucleiTimeoutDomain()
		track("Nuclei scan", utils.RunWorkflowPhase("nuclei", getNextStep(), totalSteps, "Nuclei scan", domain, nucleiCap, func() error {
			_, err := nuclei.RunNuclei(nuclei.Options{Domain: domain, Mode: nuclei.ModeFull, Threads: 120})
			return err
		}))
	}()
	if !opts.SkipFFuf {
		go func() {
			defer wgPhase4.Done()
			if parentScanID != "" {
				utils.SetGoroutineScanID(parentScanID)
				defer utils.ClearGoroutineScanID()
			}
			track("FFuf fuzzing", utils.RunWorkflowPhase("ffuf", getNextStep(), totalSteps, "FFuf fuzzing", domain, 0, func() error {
				_, err := ffuf.RunFFuf(ffuf.Options{Domain: domain, Threads: 40, Bypass403: true})
				return err
			}))
		}()
	}
	wgPhase4.Wait()

	// Cleanup: new-results/aem holds every target's URL-mode AEM output; leave
	// it while any other scan is active (it may be writing there).
	if other, busy := utils.OtherActiveScan(parentScanID, ""); busy {
		logger.GetLogger().Infof("[INFO] Keeping %s: scan %s is still active", filepath.Join(resultsDir, "aem"), other)
	} else {
		_ = os.RemoveAll(filepath.Join(resultsDir, "aem"))
	}
	metrics.IncrementCompletedScans()
	return &Result{Domain: domain}, workflowOutcome("domain_run", domain, int(phasesRun), int(phasesFailed), failedNames)
}

// trackErr records a phase outcome and hands the error back to the caller.
func trackErr(track func(string, error), desc string, err error) error {
	track(desc, err)
	return err
}

// workflowOutcome logs how a workflow's phases went and returns an error only
// when every phase that ran failed: then nothing was really scanned and the
// scan must not show "completed". Partial failures keep the scan completed;
// each failed phase is already counted in the scan's error_count.
func workflowOutcome(name, target string, run, failed int, failedNames []string) error {
	if failed == 0 {
		logger.GetLogger().Infof("[SUMMARY] %s %s: all %d phase(s) completed", name, target, run)
		return nil
	}
	logger.GetLogger().Warnf("[SUMMARY] %s %s: %d of %d phase(s) failed: %s", name, target, failed, run, strings.Join(failedNames, ", "))
	if run > 0 && failed >= run {
		return fmt.Errorf("every phase failed (%d): %s", failed, strings.Join(failedNames, ", "))
	}
	return nil
}
