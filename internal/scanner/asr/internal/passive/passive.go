package passive

import (
	"context"
	"strings"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
)

// Runner asks the passive sources.
type Runner struct {
	threads int
}

// NewRunner creates a runner.
func NewRunner(threads int) *Runner { return &Runner{threads: threads} }

// Enumerate performs passive subdomain enumeration for a domain
func (r *Runner) Enumerate(ctx context.Context, domain string) ([]string, error) {
	var allSubs []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Sources to run
	type source interface {
		Enumerate(context.Context, string) ([]string, error)
	}

	sources := []source{
		NewAlienVaultSource(),
		NewAnubisSource(),
		NewHackerTargetSource(),
		NewWaybackSource(),
		NewRapidDNSSource(),
	}

	// 1. Subfinder (High priority, separate call)
	wg.Add(1)
	go func() {
		defer wg.Done()
		if subs, err := subdomains.Subfinder(domain, r.threads); err == nil {
			mu.Lock()
			allSubs = append(allSubs, subs...)
			mu.Unlock()
		}
	}()

	// 2. Custom Sources
	for _, s := range sources {
		wg.Add(1)
		go func(src source) {
			defer wg.Done()
			subs, err := src.Enumerate(ctx, domain)
			if err == nil {
				mu.Lock()
				allSubs = append(allSubs, subs...)
				mu.Unlock()
			}
		}(s)
	}

	// 3. SecurityTrails — only when a key is configured via env. No baked-in
	// fallback: a committed key leaks publicly and is shared across every
	// instance (operator + tenants). Unset = this source is simply skipped.
	apiKey := apikeys.Get("SECURITYTRAILS_API_KEY")
	if apiKey != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := NewSecurityTrailsSource(apiKey)
			subs, err := st.Enumerate(ctx, domain)
			if err == nil {
				mu.Lock()
				allSubs = append(allSubs, subs...)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	// Deduplicate
	unique := make(map[string]bool)
	var finalResults []string
	for _, s := range allSubs {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !unique[s] {
			unique[s] = true
			finalResults = append(finalResults, s)
		}
	}

	return finalResults, nil
}
