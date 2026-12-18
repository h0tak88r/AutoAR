package dns

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
	miekgdns "github.com/miekg/dns"
)

var cnameHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	// A claimable name usually has no valid certificate for the hunter's host.
	Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // #nosec G402 -- reading a takeover fingerprint page, nothing is sent
	// The fingerprint is on the page the service itself serves for the name.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// cnameTakeoverFetch fetches one page. A variable so tests serve pages from a table.
var cnameTakeoverFetch = func(url string) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; takeover-check)")
	resp, err := cnameHTTPClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	return resp.StatusCode, string(body), nil
}

// cnameChain returns the CNAME targets in an answer, in order.
func cnameChain(r *miekgdns.Msg) []string {
	var out []string
	for _, rr := range r.Answer {
		if rec, ok := rr.(*miekgdns.CNAME); ok {
			out = append(out, dnsName(rec.Target))
		}
	}
	return out
}

// cnameTakeoverResult is one host whose CNAME points at a service on
// can-i-take-over-xyz in a state the list says can be claimed.
type cnameTakeoverResult struct {
	Host       string
	CNAME      string
	Service    *cnameService
	Evidence   string
	Vulnerable bool // false: worth a manual look, not a confirmed claim
}

func (r cnameTakeoverResult) line() string {
	tag := "CANDIDATE"
	if r.Vulnerable {
		tag = "VULNERABLE"
	}
	return fmt.Sprintf("[%s] [SUBDOMAIN:%s] [CNAME:%s] [SERVICE:%s] [STATUS:%s] [LIST:%s]",
		tag, r.Host, r.CNAME, r.Service.Service, r.Evidence, r.Service.Status)
}

// pageEvidence fetches the host over https then http and reports the first
// response that shows the service's fingerprint.
func pageEvidence(host string, svc *cnameService) (string, bool) {
	for _, scheme := range []string{"https", "http"} {
		status, body, err := cnameTakeoverFetch(scheme + "://" + host + "/")
		if err != nil {
			continue
		}
		for _, re := range svc.bodyRes {
			if re.MatchString(body) {
				return fmt.Sprintf("page fingerprint, %s %d", scheme, status), true
			}
		}
		if len(svc.bodyRes) == 0 && svc.HTTPStatus != nil && status == *svc.HTTPStatus {
			return fmt.Sprintf("%s %d (the list's only sign)", scheme, status), true
		}
	}
	return "", false
}

// probeCNAMETakeover checks one host against the services.
func probeCNAMETakeover(host string, services []cnameService, seed int) *cnameTakeoverResult {
	r, err := resolveVia(host, miekgdns.TypeA, seed)
	if err != nil || failedRcode(r.Rcode) {
		return nil
	}
	chain := cnameChain(r)
	if len(chain) == 0 {
		return nil
	}
	var svc *cnameService
	target := ""
	for _, t := range chain {
		for i := range services {
			if services[i].matchesCNAME(t) {
				svc, target = &services[i], t
				break
			}
		}
		if svc != nil {
			break
		}
	}
	if svc == nil || svc.verdict() == verdictNone {
		return nil
	}
	nx := r.Rcode == miekgdns.RcodeNameError
	res := &cnameTakeoverResult{Host: host, CNAME: target, Service: svc}
	switch {
	case nx && azureAWSService(chain[len(chain)-1]) != "":
		// The Azure/AWS check reports this one already.
		return nil
	case svc.NXDomain:
		if !nx {
			return nil
		}
		res.Evidence, res.Vulnerable = "NXDOMAIN", svc.verdict() == verdictVulnerable
	case nx:
		// The service is claimed by its page, but the name behind the CNAME is gone.
		res.Evidence = "dangling CNAME (NXDOMAIN)"
	default:
		ev, ok := pageEvidence(host, svc)
		if !ok {
			return nil
		}
		res.Evidence = ev
		res.Vulnerable = svc.verdict() == verdictVulnerable && len(svc.bodyRes) > 0
	}
	return res
}

// checkCNAMETakeover matches every subdomain's CNAME against can-i-take-over-xyz.
func checkCNAMETakeover(domainDir, findingsDir, subsFile string) error {
	out := filepath.Join(findingsDir, "cname-takeover.txt")
	if err := writeLines(out, nil); err != nil {
		return err
	}
	targets, err := readNonEmptyLines(subsFile)
	if err != nil {
		return err
	}
	services, source := cnameServices()
	logger.GetLogger().Infof("[INFO] CNAME takeover: %d hosts, %d can-i-take-over-xyz services (%s)", len(targets), len(services), source)
	if len(targets) == 0 || len(services) == 0 {
		return nil
	}

	var (
		mu      sync.Mutex
		lines   []string
		wg      sync.WaitGroup
		jobs    = make(chan int)
		workers = 50
		seen    = map[string]bool{}
	)
	if workers > len(targets) {
		workers = len(targets)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if res := probeCNAMETakeover(dnsName(targets[i]), services, i); res != nil {
					mu.Lock()
					lines = append(lines, res.line())
					mu.Unlock()
					logger.GetLogger().Infof("[VULN] CNAME takeover: %s", res.line())
				}
			}
		}()
	}
	for i, t := range targets {
		h := dnsName(t)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	sort.Strings(lines)
	if err := writeLinesToFile(out, lines); err != nil {
		return err
	}
	logger.GetLogger().Infof("[INFO] CNAME takeover: %d reported", len(lines))
	if os.Getenv("DISCORD_WEBHOOK") != "" && len(lines) > 0 {
		domain := filepath.Base(domainDir)
		utils.SendWebhookFileAsync(out, fmt.Sprintf("DNS Finding: CNAME takeover for %s (%d found)", domain, len(lines)))
	}
	return nil
}
