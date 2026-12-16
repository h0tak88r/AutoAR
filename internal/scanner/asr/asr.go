package asr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Bundled defaults (the image's Wordlists repo): without a wordlist the DNS
// brute-force step of modes 2-5 was skipped on every API run, since the API
// never sets one.
const (
	defaultASRWordlist  = "/app/Wordlists/dns/words.txt"
	defaultASRResolvers = "/app/Wordlists/dns/resolvers_trusted.txt"
)

// Options holds ASR scan options
type Options struct {
	Domain    string
	Mode      int
	Threads   int
	Wordlist  string
	Resolvers string
	Progress  func(string)
}

// Run executes the ASR scan based on the selected mode
func Run(ctx context.Context, opts Options) error {
	if opts.Mode < 1 || opts.Mode > 5 {
		return fmt.Errorf("invalid mode: %d (must be 1-5)", opts.Mode)
	}

	if opts.Progress == nil {
		opts.Progress = func(msg string) {
			logger.GetLogger().Infof("[ASR] %s", msg)
		}
	}

	started := time.Now()
	if opts.Threads <= 0 {
		opts.Threads = 50
	}
	if opts.Mode > 1 && opts.Wordlist == "" && fileExists(defaultASRWordlist) {
		opts.Wordlist = defaultASRWordlist
	}
	if opts.Resolvers == "" && fileExists(defaultASRResolvers) {
		opts.Resolvers = defaultASRResolvers
	}
	if opts.Mode > 1 && opts.Wordlist == "" {
		utils.RecordScanWarning(utils.GetCurrentScanID(), "[ASR] no DNS wordlist (set one, or ship %s) — the brute-force step is skipped", defaultASRWordlist)
	}

	opts.Progress(fmt.Sprintf("Starting mode %d for %s (threads %d, wordlist %s, resolvers %s)", opts.Mode, opts.Domain, opts.Threads, orNone(opts.Wordlist), orNone(opts.Resolvers)))

	var err error
	switch opts.Mode {
	case 1:
		err = RunMode1(ctx, opts)
	case 2:
		err = RunMode2(ctx, opts)
	case 3:
		err = RunMode3(ctx, opts)
	case 4:
		err = RunMode4(ctx, opts)
	case 5:
		err = RunMode5(ctx, opts)
	}
	indexResults(opts, started)
	return err
}

// resultFiles are the files each mode leaves in the domain folder.
var resultFiles = []string{
	"all_subs_passive.txt", "all_subs_pre_resolve.txt", "all_subs_resolved.txt", "filtered_hosts.txt",
	"asr_results_mode2.txt", "asr_results_mode3.txt", "asr_results_mode4.txt", "asr_results_mode5.txt",
}

// indexResults copies this run's result files into the scan's folder and
// indexes them. ASR writes into the shared domain folder, which the results
// page does not read for an asr scan, so its output never reached the UI.
func indexResults(opts Options, started time.Time) {
	scanID := utils.GetCurrentScanID()
	if scanID == "" {
		return
	}
	domainDir := filepath.Join(utils.GetResultsDir(), utils.SanitizeTargetSegment(opts.Domain))
	scanDir := utils.GetScanResultsDir(scanID)
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		return
	}
	for _, name := range resultFiles {
		src := filepath.Join(domainDir, name)
		info, err := os.Stat(src)
		// Only files this run wrote: the shared folder keeps older runs' files.
		if err != nil || info.Size() == 0 || info.ModTime().Before(started) {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		dst := filepath.Join(scanDir, "asr-"+name)
		if os.WriteFile(dst, data, 0o644) == nil {
			if _, err := utils.IndexExistingResultFile(scanID, dst); err != nil {
				logger.GetLogger().Infof("[WARN] [ASR] could not index %s: %v", name, err)
			}
		}
	}
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func deduplicate(slice []string) []string {
	keys := make(map[string]bool)
	list := []string{}
	for _, entry := range slice {
		if _, value := keys[entry]; !value {
			keys[entry] = true
			list = append(list, entry)
		}
	}
	return list
}
