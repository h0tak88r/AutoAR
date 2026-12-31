package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	cveLookupMaxResponseBytes   = 1 << 20
	cveLookupMaxToolRecordBytes = 16 << 10
	cveLookupMaxRenderedBytes   = 24 << 10
	cveLookupCacheTTL           = 15 * time.Minute
	cveLookupCacheEntries       = 256
	cveLookupTimeout            = 5 * time.Second
	cveLookupBaseURL            = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
)

var cveLookupIDPattern = regexp.MustCompile(`(?i)^CVE-([0-9]{4})-(0[0-9]{3}|[1-9][0-9]{3,18})$`)
var processCVELookup = newCVELookupClient(nil, cveLookupBaseURL, cveLookupMaxResponseBytes, cveLookupCacheTTL)

type cveLookupEntry struct {
	body      string
	expiresAt time.Time
}

// cveLookupClient fetches one public CVE record by its identifier. It never
// accepts an asset, host, URL, or other target-controlled value.
type cveLookupClient struct {
	httpClient  *http.Client
	baseURL     string
	maxBytes    int64
	ttl         time.Duration
	now         func() time.Time
	policyAware bool

	mu    sync.Mutex
	cache map[string]cveLookupEntry
}

func newCVELookupClient(client *http.Client, baseURL string, maxBytes int64, ttl time.Duration) *cveLookupClient {
	policyAware := client == nil
	if client == nil {
		client = &http.Client{
			Timeout: cveLookupTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if maxBytes <= 0 {
		maxBytes = cveLookupMaxResponseBytes
	}
	if ttl <= 0 {
		ttl = cveLookupCacheTTL
	}
	return &cveLookupClient{
		httpClient:  client,
		baseURL:     strings.TrimRight(baseURL, "/"),
		maxBytes:    maxBytes,
		ttl:         ttl,
		now:         time.Now,
		policyAware: policyAware,
		cache:       make(map[string]cveLookupEntry),
	}
}

func (c *cveLookupClient) requestClient(ctx context.Context, proxy, caCert string) (*http.Client, func(), error) {
	if !c.policyAware {
		return c.httpClient, func() {}, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// ARTEX's selected route is explicit in proxy. An empty setting means direct
	// egress, so ambient HTTP(S)_PROXY variables cannot silently change routing.
	transport.Proxy = nil
	if proxy != "" {
		proxyURL, err := url.Parse(proxy)
		if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy is invalid")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	if caCert != "" {
		pem, err := os.ReadFile(caCert)
		if err != nil {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy certificate is unavailable")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			transport.CloseIdleConnections()
			return nil, func() {}, errors.New("configured CVE lookup proxy certificate is invalid")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	_, scoped := intercept.TargetScopeFromContext(ctx)
	dial := intercept.PinnedDialer("cve_lookup", scoped)
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		if proxyFor := transport.Proxy; proxyFor != nil {
			transport.Proxy = func(request *http.Request) (*url.URL, error) {
				policy := policyFn(request.Context())
				if policy == nil {
					return nil, errors.New("sandbox cve_lookup blocked: missing task egress policy")
				}
				reqPort := 80
				if strings.EqualFold(request.URL.Scheme, "https") {
					reqPort = 443
				}
				if ps := request.URL.Port(); ps != "" {
					if p, perr := strconv.Atoi(ps); perr == nil && p > 0 && p <= 65535 {
						reqPort = p
					} else {
						return nil, fmt.Errorf("sandbox cve_lookup blocked: invalid port %q", ps)
					}
				}
				if _, err := policy.ResolveAndCheckPort(request.Context(), request.URL.Hostname(), reqPort); err != nil {
					return nil, fmt.Errorf("sandbox cve_lookup blocked: %w", err)
				}
				return proxyFor(request)
			}
		}
		baseDial := sandboxScopeDialContextDynamicScoped("cve_lookup", policyFn, SandboxProxyHop(proxy), scoped, dial)
		dial = func(callCtx context.Context, network, addr string) (net.Conn, error) {
			return baseDial(inheritSandboxRunInfo(callCtx, ctx), network, addr)
		}
	}
	transport.DialContext = dial
	client := *c.httpClient
	client.Transport = transport
	return &client, transport.CloseIdleConnections, nil
}

func defaultCVELookupClient() *cveLookupClient {
	return processCVELookup
}

func normalizeCVELookupID(raw string) (id, path string, err error) {
	m := cveLookupIDPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", "", errors.New("CVE ID must look like CVE-2025-1234")
	}
	year, _ := strconv.Atoi(m[1])
	number, parseErr := strconv.ParseUint(m[2], 10, 64)
	if parseErr != nil || year < 1999 || number == 0 {
		return "", "", errors.New("CVE ID is outside the supported range")
	}
	id = "CVE-" + m[1] + "-" + m[2]
	// Vulnrichment stores records in year/NNxxx/ID.json buckets, where NN is
	// the CVE sequence number divided by 1000 (for example 23296 -> 23xxx).
	bucket := strconv.FormatUint(number/1000, 10) + "xxx"
	return id, m[1] + "/" + bucket + "/" + id + ".json", nil
}

func (c *cveLookupClient) lookup(ctx context.Context, rawID string) (string, error) {
	return c.lookupVia(ctx, rawID, "", "")
}

func (c *cveLookupClient) lookupVia(ctx context.Context, rawID, proxy, caCert string) (string, error) {
	id, path, err := normalizeCVELookupID(rawID)
	if err != nil {
		return "", err
	}
	if c == nil || c.httpClient == nil || c.baseURL == "" {
		return "", errors.New("CVE lookup is unavailable while ARTEX is offline")
	}

	requestURL := c.baseURL + "/" + path
	gate := intercept.GateRenderedURL
	if NetworkGuarded() {
		gate = intercept.CheckFixedURL // only the CVE id leaves, so nobody has to approve it
	}
	if result := gate(ctx, "cve_lookup", requestURL); result.Code != "" {
		message := "CVE lookup blocked by task target policy (" + result.Code + ")"
		if result.Reason != "" {
			message += ": " + result.Reason
		}
		return "", errors.New(message)
	}
	if SandboxRequired() {
		policyCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
		defer cancel()
		policy := SandboxEgressPolicy(policyCtx)
		if policy == nil {
			return "", errors.New("CVE lookup blocked by task sandbox egress policy: missing task policy")
		}
		if err := sandboxCheckURL(policyCtx, policy, requestURL, "cve_lookup"); err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return "", errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
			}
			return "", fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %w", err)
		}
	}
	requestCtx, cancel := context.WithTimeout(ctx, cveLookupTimeout)
	defer cancel()
	now := c.now()
	c.mu.Lock()
	if cached, ok := c.cache[id]; ok {
		if now.Before(cached.expiresAt) {
			c.mu.Unlock()
			return cached.body, nil
		}
		delete(c.cache, id)
	}
	c.mu.Unlock()

	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, requestURL, nil)
	if err != nil {
		return "", errors.New("CVE lookup request could not be prepared")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "ARTEX-cve-lookup")
	if proxy != "" && caCert != "" && !SandboxRequired() {
		proxy = RecordingProxyTaskURLFor(proxy, recordingProxyTaskID(ctx, nil), false)
	}
	requestClient, closeTransport, err := c.requestClient(requestCtx, proxy, caCert)
	if err != nil {
		return "", err
	}
	defer closeTransport()
	type fetchedRecord struct {
		status int
		body   []byte
	}
	fetched, err := egress.Do(egress.Current(), requestCtx, request.URL, func() (*fetchedRecord, error) {
		response, err := requestClient.Do(request)
		if err != nil {
			if errors.Is(err, sandbox.ErrEgressDNS) {
				return nil, errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
			}
			if code, blocked := intercept.IsTargetBlocked(err); blocked {
				return nil, fmt.Errorf("CVE lookup blocked by task target policy (%s): %s", code, err.Error())
			}
			// An egress proxy can reject CONNECT after the Proxy hook ran. Its
			// response body is hidden by net/http, so re-check current task policy
			// only for a CONNECT 403 and classify it only when that policy now denies
			// the fixed origin. Other proxy failures remain ordinary upstream errors.
			if SandboxRequired() && strings.Contains(err.Error(), "proxyconnect tcp: Forbidden") {
				if policy := SandboxEgressPolicy(request.Context()); policy != nil {
					if policyErr := policy.CheckURLProtocol(request.Context(), requestURL, panelDialProtocol("cve_lookup")); policyErr != nil {
						if errors.Is(policyErr, sandbox.ErrEgressDNS) {
							return nil, errors.New("CVE lookup could not resolve the CISA Vulnrichment host")
						}
						return nil, fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %w", policyErr)
					}
				}
			}
			if strings.Contains(err.Error(), "sandbox cve_lookup blocked") {
				return nil, fmt.Errorf("CVE lookup blocked by task sandbox egress policy: %s", err.Error())
			}
			return nil, errors.New("CVE lookup is unavailable (offline or upstream error)")
		}
		defer response.Body.Close()
		limited := io.LimitReader(response.Body, c.maxBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil {
			return nil, errors.New("CVE lookup response could not be read")
		}
		if int64(len(body)) > c.maxBytes {
			return nil, fmt.Errorf("CVE lookup response exceeded the %d byte limit", c.maxBytes)
		}
		return &fetchedRecord{status: response.StatusCode, body: body}, nil
	})
	if err != nil {
		return "", err
	}
	if fetched.status == http.StatusNotFound {
		return "", fmt.Errorf("%s was not found in CISA Vulnrichment", id)
	}
	if fetched.status != http.StatusOK {
		return "", fmt.Errorf("CVE lookup is unavailable: CISA Vulnrichment returned HTTP %d", fetched.status)
	}
	body := fetched.body
	var record struct {
		Metadata struct {
			ID string `json:"cveId"`
		} `json:"cveMetadata"`
	}
	if err := json.Unmarshal(body, &record); err != nil || !strings.EqualFold(record.Metadata.ID, id) {
		return "", errors.New("CVE lookup returned an invalid or mismatched record")
	}

	c.mu.Lock()
	if len(c.cache) >= cveLookupCacheEntries {
		for key, cached := range c.cache {
			if !now.Before(cached.expiresAt) {
				delete(c.cache, key)
			}
		}
		if len(c.cache) >= cveLookupCacheEntries {
			for key := range c.cache {
				delete(c.cache, key)
				break
			}
		}
	}
	c.cache[id] = cveLookupEntry{body: string(body), expiresAt: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return string(body), nil
}

func (t *ToolSet) cveLookup() actool.CoreTool {
	return cveLookupToolVia(defaultCVELookupClient(), t.proxyAddr, t.proxyCACert)
}

func cveLookupTool(client *cveLookupClient) actool.CoreTool {
	return cveLookupToolVia(client, "", "")
}

const (
	legacyCVELookupDescription = "Look up one exact CVE ID in CISA Vulnrichment. Fetches only the requested public CVE record over HTTPS and caches successful results locally for 15 minutes. The upstream HTTP request has a five-second timeout after task target and sandbox authorization checks; approval waits use their task policy bounds. Outbound access follows the task's target and network policies. It does not send target hosts, URLs, IP addresses, or asset data. Results are reference material, not proof that a target is affected."
	cveLookupDescription       = legacyCVELookupDescription + " This tool fetches one exact CVE ID only; for keyword or product CVE searches on NVD, use NVD REST API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=..., not the retired v1.0 API)."
)

func cveLookupToolVia(client *cveLookupClient, proxy, caCert string) actool.CoreTool {
	return readTool("cve_lookup", cveLookupDescription, obj(map[string]any{
		"cve_id": str("exact CVE identifier, for example CVE-2025-1234"),
	}, "cve_id"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			CVEID string `json:"cve_id"`
		}
		if err := json.Unmarshal(in, &input); err != nil {
			return framedCVELookupError(errors.New("invalid CVE lookup input")), nil
		}
		record, err := client.lookupVia(ctx, input.CVEID, proxy, caCert)
		if err != nil {
			return framedCVELookupError(err), nil
		}
		env := newDataEnvelope()
		return cveLookupResult(env, input.CVEID, record), nil
	})
}

func cveLookupResult(env dataEnvelope, cveID, record string) actool.Result {
	render := func(value string) string {
		return env.intro() + "\n\n" + env.wrap("cve_lookup", value)
	}
	if len(record) <= cveLookupMaxToolRecordBytes {
		if rendered := render(record); len(rendered) <= cveLookupMaxRenderedBytes {
			return actool.Text(rendered)
		}
	}
	envelope := map[string]any{
		"cve_id":           strings.ToUpper(strings.TrimSpace(cveID)),
		"record_included":  false,
		"record_byte_size": len(record),
		"reason":           "record exceeds the safe agent output size",
	}
	if rendered := renderCVESummary(record, envelope, render); rendered != "" {
		return actool.Text(rendered)
	}
	bare, _ := json.Marshal(envelope)
	return actool.Text(render(string(bare)))
}

func framedCVELookupError(err error) actool.Result {
	env := newDataEnvelope()
	return actool.Errorf(env.intro() + "\n\n" + env.wrap("cve_lookup_status", err.Error()))
}
