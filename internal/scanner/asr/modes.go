package asr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/crawl"
	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/dns_asr"
	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/http_asr"
	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/passive"
	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/permutations"
	"github.com/h0tak88r/AutoAR/internal/scanner/asr/internal/tls"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// RunMode1: Passive Recon Only
func RunMode1(ctx context.Context, opts Options) error {
	opts.Progress("Running Mode 1: Passive Recon Only")
	subs, err := subdomains.EnumerateSubdomains(opts.Domain, opts.Threads)
	if err != nil {
		return err
	}
	opts.Progress(fmt.Sprintf("Found %d passive subdomains", len(subs)))

	resultsRoot := utils.GetResultsDir()
	domainDir := filepath.Join(resultsRoot, utils.SanitizeTargetSegment(opts.Domain))
	os.MkdirAll(domainDir, 0755)

	return utils.WriteLines(filepath.Join(domainDir, "all_subs_passive.txt"), subs)
}

// RunMode2: DNS Bruteforce + TLS Probing + Permutations
func RunMode2(ctx context.Context, opts Options) error {
	opts.Progress("Running Mode 2: DNS Bruteforce + TLS Probing + Permutations")

	resultsRoot := utils.GetResultsDir()
	domainDir := filepath.Join(resultsRoot, utils.SanitizeTargetSegment(opts.Domain))
	os.MkdirAll(domainDir, 0755)

	var allSubdomains []string

	// 1. TLS Probing
	opts.Progress("Starting TLS probing")
	tlsSubs, err := probeTLS(ctx, opts)
	if err != nil {
		warn("[ASR] TLS probing failed for %s: %v", opts.Domain, err)
	}
	if err == nil {
		opts.Progress(fmt.Sprintf("Found %d subdomains via TLS", len(tlsSubs)))
		allSubdomains = append(allSubdomains, tlsSubs...)
	}

	// 2. DNS Bruteforce
	if opts.Wordlist != "" {
		opts.Progress("Starting DNS bruteforce (using puredns)")
		dnsClient, _ := dns_asr.NewClientWithResolverFile(opts.Resolvers, opts.Threads)
		bruteSubs, bruteErr := dnsClient.BruteforceWithWordlistFile(ctx, opts.Domain, opts.Wordlist, opts.Threads)
		if bruteErr != nil {
			warn("[ASR] DNS brute force failed for %s: %v", opts.Domain, bruteErr)
		}
		opts.Progress(fmt.Sprintf("Found %d subdomains via DNS bruteforce", len(bruteSubs)))
		allSubdomains = append(allSubdomains, bruteSubs...)
	}

	// 3. Permutations
	opts.Progress("Starting permutations")
	gen := permutations.NewGenerator([]string{"dev", "staging", "prod", "api", "test"})
	permSubs := gen.Generate(allSubdomains, opts.Domain)
	opts.Progress(fmt.Sprintf("Generated %d permutations", len(permSubs)))
	allSubdomains = append(allSubdomains, permSubs...)

	allSubdomains = deduplicate(allSubdomains)
	return utils.WriteLines(filepath.Join(domainDir, "asr_results_mode2.txt"), allSubdomains)
}

// RunMode3: Passive + TLS + DNS Bruteforce + HTTP Check + Scraping
func RunMode3(ctx context.Context, opts Options) error {
	opts.Progress("Running Mode 3: Passive + TLS + DNS Bruteforce + HTTP Check + Scraping")

	resultsRoot := utils.GetResultsDir()
	domainDir := filepath.Join(resultsRoot, utils.SanitizeTargetSegment(opts.Domain))
	os.MkdirAll(domainDir, 0755)

	var allSubdomains []string

	// 1. Passive Recon
	opts.Progress("Starting passive reconnaissance")
	passiveRunner, _ := passive.NewRunner(opts.Threads)
	passSubs, _ := passiveRunner.Enumerate(ctx, opts.Domain)
	opts.Progress(fmt.Sprintf("Found %d subdomains via passive sources", len(passSubs)))
	allSubdomains = append(allSubdomains, passSubs...)

	// 2. TLS Probing
	opts.Progress("Starting TLS probing")
	tlsSubs, err := probeTLS(ctx, opts)
	if err != nil {
		warn("[ASR] TLS probing failed for %s: %v", opts.Domain, err)
	}
	opts.Progress(fmt.Sprintf("Found %d subdomains via TLS certificate probing", len(tlsSubs)))
	allSubdomains = append(allSubdomains, tlsSubs...)

	// 3. DNS Bruteforce
	if opts.Wordlist != "" {
		opts.Progress("Starting DNS bruteforce (using puredns)")
		dnsClient, _ := dns_asr.NewClientWithResolverFile(opts.Resolvers, opts.Threads)
		bruteSubs, bruteErr := dnsClient.BruteforceWithWordlistFile(ctx, opts.Domain, opts.Wordlist, opts.Threads)
		if bruteErr != nil {
			warn("[ASR] DNS brute force failed for %s: %v", opts.Domain, bruteErr)
		}
		opts.Progress(fmt.Sprintf("Found %d subdomains via DNS bruteforce", len(bruteSubs)))
		allSubdomains = append(allSubdomains, bruteSubs...)
	}

	// Deduplicate before resolving
	allSubdomains = deduplicate(allSubdomains)
	dnsClient, _ := dns_asr.NewClientWithResolverFile(opts.Resolvers, opts.Threads)
	allSubdomains, _ = dnsClient.Resolve(ctx, allSubdomains, opts.Threads)
	utils.WriteLines(filepath.Join(domainDir, "all_subs_resolved.txt"), allSubdomains)

	// 4. HTTP Check
	opts.Progress("Checking for live HTTP hosts")
	httpClient, _ := http_asr.NewClient(opts.Threads)
	liveHosts, _ := httpClient.CheckLive(ctx, allSubdomains, opts.Threads)
	opts.Progress(fmt.Sprintf("Found %d live hosts", len(liveHosts)))
	utils.WriteLines(filepath.Join(domainDir, "filtered_hosts.txt"), liveHosts)

	// 5. Scraping
	opts.Progress("Starting web scraping for additional subdomains")
	scraper := crawl.NewScraper()
	var scrapedSubs []string
	for _, host := range liveHosts {
		subs, _ := scraper.Extract(ctx, host, opts.Domain)
		scrapedSubs = append(scrapedSubs, subs...)
	}
	opts.Progress(fmt.Sprintf("Found %d additional subdomains via scraping", len(scrapedSubs)))
	allSubdomains = append(allSubdomains, scrapedSubs...)
	allSubdomains = deduplicate(allSubdomains)

	return utils.WriteLines(filepath.Join(domainDir, "asr_results_mode3.txt"), allSubdomains)
}

// RunMode4: Passive + TLS + HTTP Check + Scraping (No DNS Bruteforce)
func RunMode4(ctx context.Context, opts Options) error {
	opts.Progress("Running Mode 4: Passive + TLS + HTTP Check + Scraping (No DNS Bruteforce)")

	resultsRoot := utils.GetResultsDir()
	domainDir := filepath.Join(resultsRoot, utils.SanitizeTargetSegment(opts.Domain))
	os.MkdirAll(domainDir, 0755)

	var allSubdomains []string

	// 1. Passive Recon
	opts.Progress("Starting passive reconnaissance")
	passiveRunner, _ := passive.NewRunner(opts.Threads)
	passSubs, _ := passiveRunner.Enumerate(ctx, opts.Domain)
	opts.Progress(fmt.Sprintf("Found %d subdomains via passive sources", len(passSubs)))
	allSubdomains = append(allSubdomains, passSubs...)

	// 2. TLS Probing
	opts.Progress("Starting TLS probing")
	tlsSubs, err := probeTLS(ctx, opts)
	if err != nil {
		warn("[ASR] TLS probing failed for %s: %v", opts.Domain, err)
	}
	opts.Progress(fmt.Sprintf("Found %d subdomains via TLS certificate probing", len(tlsSubs)))
	allSubdomains = append(allSubdomains, tlsSubs...)

	allSubdomains = deduplicate(allSubdomains)

	// 3. HTTP Check
	opts.Progress("Checking for live HTTP hosts")
	httpClient, _ := http_asr.NewClient(opts.Threads)
	liveHosts, _ := httpClient.CheckLive(ctx, allSubdomains, opts.Threads)
	opts.Progress(fmt.Sprintf("Found %d live hosts", len(liveHosts)))
	utils.WriteLines(filepath.Join(domainDir, "filtered_hosts.txt"), liveHosts)

	// 4. Scraping
	opts.Progress("Starting web scraping for additional subdomains")
	scraper := crawl.NewScraper()
	var scrapedSubs []string
	for _, host := range liveHosts {
		subs, _ := scraper.Extract(ctx, host, opts.Domain)
		scrapedSubs = append(scrapedSubs, subs...)
	}
	opts.Progress(fmt.Sprintf("Found %d additional subdomains via scraping", len(scrapedSubs)))
	allSubdomains = append(allSubdomains, scrapedSubs...)
	allSubdomains = deduplicate(allSubdomains)

	return utils.WriteLines(filepath.Join(domainDir, "asr_results_mode4.txt"), allSubdomains)
}

// RunMode5: Full Recon
func RunMode5(ctx context.Context, opts Options) error {
	opts.Progress("Running Mode 5: Full Recon")

	resultsRoot := utils.GetResultsDir()
	domainDir := filepath.Join(resultsRoot, utils.SanitizeTargetSegment(opts.Domain))
	os.MkdirAll(domainDir, 0755)

	var allSubdomains []string

	// 1. Passive Recon
	opts.Progress("Starting passive reconnaissance")
	passiveRunner, _ := passive.NewRunner(opts.Threads)
	passSubs, _ := passiveRunner.Enumerate(ctx, opts.Domain)
	opts.Progress(fmt.Sprintf("Found %d subdomains via passive sources", len(passSubs)))
	allSubdomains = append(allSubdomains, passSubs...)
	// Save passive results immediately before any filtering
	utils.WriteLines(filepath.Join(domainDir, "all_subs_passive.txt"), passSubs)

	// 2. TLS Probing
	opts.Progress("Starting TLS probing")
	tlsSubs, err := probeTLS(ctx, opts)
	if err != nil {
		warn("[ASR] TLS probing failed for %s: %v", opts.Domain, err)
	}
	opts.Progress(fmt.Sprintf("Found %d subdomains via TLS certificate probing", len(tlsSubs)))
	allSubdomains = append(allSubdomains, tlsSubs...)

	// 3. DNS Bruteforce
	if opts.Wordlist != "" {
		opts.Progress("Starting DNS bruteforce (using puredns)")
		dnsClient, _ := dns_asr.NewClientWithResolverFile(opts.Resolvers, opts.Threads)
		bruteSubs, bruteErr := dnsClient.BruteforceWithWordlistFile(ctx, opts.Domain, opts.Wordlist, opts.Threads)
		if bruteErr != nil {
			warn("[ASR] DNS brute force failed for %s: %v", opts.Domain, bruteErr)
		}
		opts.Progress(fmt.Sprintf("Found %d subdomains via DNS bruteforce", len(bruteSubs)))
		allSubdomains = append(allSubdomains, bruteSubs...)
	}

	// 4. Permutations
	opts.Progress("Starting permutations")
	gen := permutations.NewGenerator([]string{"dev", "staging", "prod", "api", "test"})
	permSubs := gen.Generate(allSubdomains, opts.Domain)
	opts.Progress(fmt.Sprintf("Generated %d permutations", len(permSubs)))
	allSubdomains = append(allSubdomains, permSubs...)

	// Deduplicate and save ALL subs before DNS resolution filters them
	allSubdomains = deduplicate(allSubdomains)
	opts.Progress(fmt.Sprintf("Total unique subdomains before DNS resolution: %d", len(allSubdomains)))
	utils.WriteLines(filepath.Join(domainDir, "all_subs_pre_resolve.txt"), allSubdomains)

	// DNS resolution — only confirmed-resolving subs survive this step
	dnsClient, _ := dns_asr.NewClientWithResolverFile(opts.Resolvers, opts.Threads)
	allSubdomains, _ = dnsClient.Resolve(ctx, allSubdomains, opts.Threads)
	opts.Progress(fmt.Sprintf("DNS resolution confirmed %d subdomains", len(allSubdomains)))
	utils.WriteLines(filepath.Join(domainDir, "all_subs_resolved.txt"), allSubdomains)

	// 5. HTTP Check
	opts.Progress("Checking for live HTTP hosts")
	httpClient, _ := http_asr.NewClient(opts.Threads)
	liveHosts, _ := httpClient.CheckLive(ctx, allSubdomains, opts.Threads)
	opts.Progress(fmt.Sprintf("Found %d live hosts", len(liveHosts)))
	utils.WriteLines(filepath.Join(domainDir, "filtered_hosts.txt"), liveHosts)

	// 6. Scraping
	opts.Progress("Starting web scraping for additional subdomains")
	scraper := crawl.NewScraper()
	var scrapedSubs []string
	for _, host := range liveHosts {
		subs, _ := scraper.Extract(ctx, host, opts.Domain)
		scrapedSubs = append(scrapedSubs, subs...)
	}
	opts.Progress(fmt.Sprintf("Found %d additional subdomains via scraping", len(scrapedSubs)))
	allSubdomains = append(allSubdomains, scrapedSubs...)
	allSubdomains = deduplicate(allSubdomains)

	return utils.WriteLines(filepath.Join(domainDir, "asr_results_mode5.txt"), allSubdomains)
}

// warn logs a problem in the scan's log and counts it as a scan warning.
func warn(format string, args ...interface{}) {
	utils.RecordScanWarning(utils.GetCurrentScanID(), format, args...)
}

// probeTLS runs the TLS certificate probe; a client that cannot be built is
// an error, not a nil client to call.
func probeTLS(ctx context.Context, opts Options) ([]string, error) {
	c, err := tls.NewClient(opts.Threads)
	if err != nil || c == nil {
		return nil, fmt.Errorf("tls client: %v", err)
	}
	return c.Probe(ctx, opts.Domain)
}
