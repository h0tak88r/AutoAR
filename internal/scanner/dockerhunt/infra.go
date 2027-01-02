package dockerhunt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// InfraExposure is self-hosted Docker infrastructure found on a target host.
// Actionable ones (Kind not "*-auth") are findings; the rest are inventory.
type InfraExposure struct {
	Kind     string   `json:"kind"` // registry-open, registry-auth, docker-api-open, portainer-no-admin, portainer, harbor, harbor-self-registration, harbor-public-projects
	URL      string   `json:"url"`
	Severity string   `json:"severity"`
	Detail   string   `json:"detail"`
	Items    []string `json:"items,omitempty"` // repositories / projects seen
}

// Actionable reports whether the exposure is a finding rather than inventory.
func (e InfraExposure) Actionable() bool {
	return e.Severity != "info"
}

// Ports the ports scan may have found that Docker services listen on.
var infraPorts = map[int][]string{
	5000: {"http://%s:5000", "https://%s:5000"}, // registry
	5001: {"https://%s:5001", "http://%s:5001"}, // registry (TLS)
	2375: {"http://%s:2375"},                    // Docker Engine API, plain
	2376: {"https://%s:2376"},                   // Docker Engine API, TLS
	9000: {"http://%s:9000"},                    // Portainer
	9443: {"https://%s:9443"},                   // Portainer (TLS)
}

const maxInfraHosts = 1000

// probeInfra checks the root domain's live hosts (and the Docker ports the
// ports scan recorded for them) with read-only GETs.
func probeInfra(ctx context.Context, root string, opts Options) ([]InfraExposure, error) {
	allowed := opts.HostAllowed
	bases := infraBases(root, allowed)
	if len(bases) == 0 {
		if allowed == nil {
			logf("[DOCKER] No live hosts stored for %s; run livehosts first to probe for exposed registries", root)
		}
		return nil, nil
	}
	logf("[DOCKER] Probing %d base URL(s) on %s for exposed Docker registries, Engine APIs, Harbor and Portainer", len(bases), root)
	if opts.Route == nil {
		return probeBases(ctx, bases, nil), nil
	}
	for range routeTries {
		route, err := opts.Route(ctx)
		if err != nil {
			return nil, err
		}
		if out := probeBases(ctx, bases, route.Dial); !route.Lost() {
			return out, nil
		}
	}
	return nil, errors.New("the way to the hosts broke off each time")
}

// Route is a way to the target's hosts that is not this server's own address.
type Route struct {
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Lost func() bool // it broke: hosts that did not answer may well be there
}

const routeTries = 3

// probeBases asks every URL, over dial when there is one.
func probeBases(ctx context.Context, bases []string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) []InfraExposure {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // probing third-party hosts, not trusting them
		MaxIdleConnsPerHost: 2,
		DialContext:         dial,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:       8 * time.Second,
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var (
		mu  sync.Mutex
		out []InfraExposure
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, 20)
	for _, b := range bases {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(base string) {
			defer wg.Done()
			defer func() { <-sem }()
			found := probeBase(ctx, client, base)
			if len(found) > 0 {
				mu.Lock()
				out = append(out, found...)
				mu.Unlock()
			}
		}(b)
	}
	wg.Wait()
	return out
}

// infraBases lists base URLs to probe: each live host's own URL, plus
// host:port URLs for Docker ports the ports scan saw open. Hosts that allowed (if
// there is one) refuses are left out.
func infraBases(root string, allowed func(host string) bool) []string {
	verdict := map[string]bool{}
	may := func(u string) bool {
		if allowed == nil {
			return true
		}
		h := utils.HostOf(u)
		ok, known := verdict[h]
		if !known {
			ok = allowed(h)
			verdict[h] = ok
		}
		return ok
	}
	seen := map[string]bool{}
	var out []string
	add := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u != "" && !seen[u] && len(out) < maxInfraHosts && may(u) {
			seen[u] = true
			out = append(out, u)
		}
	}
	if subs, err := db.ListLiveSubdomains(root); err == nil {
		for _, s := range subs {
			add(firstNonEmpty(s.HTTPSURL, s.HTTPURL))
		}
	} else {
		warnf("[DOCKER] Reading live hosts of %s failed: %v", root, err)
	}
	for port, tmpls := range infraPorts {
		rows, _, err := db.ListHostPorts(root, port, 1000)
		if err != nil {
			continue
		}
		for _, r := range rows {
			if utils.RootDomain(r.Host) != root {
				continue
			}
			for _, t := range tmpls {
				add(fmt.Sprintf(t, r.Host))
			}
		}
	}
	return out
}

// probeBase runs the read-only checks against one base URL.
func probeBase(ctx context.Context, c *http.Client, base string) []InfraExposure {
	var out []InfraExposure
	if e, ok := probeRegistry(ctx, c, base); ok {
		out = append(out, e)
	}
	if e, ok := probeEngine(ctx, c, base); ok {
		out = append(out, e)
	}
	if e, ok := probeHarbor(ctx, c, base); ok {
		out = append(out, e)
	}
	if e, ok := probePortainer(ctx, c, base); ok {
		out = append(out, e)
	}
	return out
}

func get(ctx context.Context, c *http.Client, u string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; autoar-dockerhunt)")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, resp.Header, body, nil
}

// probeRegistry: a Docker Distribution registry answers /v2/ with the
// Docker-Distribution-Api-Version header. 200 means no auth; then the
// catalog shows which repositories anyone can pull.
func probeRegistry(ctx context.Context, c *http.Client, base string) (InfraExposure, bool) {
	code, h, _, err := get(ctx, c, base+"/v2/")
	if err != nil || !strings.Contains(strings.ToLower(h.Get("Docker-Distribution-Api-Version")), "registry/2") {
		return InfraExposure{}, false
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return InfraExposure{Kind: "registry-auth", URL: base + "/v2/", Severity: "info",
			Detail: "Docker registry, authentication required (" + h.Get("Www-Authenticate") + ")"}, true
	}
	if code != http.StatusOK {
		return InfraExposure{}, false
	}
	e := InfraExposure{Kind: "registry-open", URL: base + "/v2/", Severity: "high",
		Detail: "Docker registry answers /v2/ without authentication"}
	ccode, _, body, err := get(ctx, c, base+"/v2/_catalog?n=100")
	if err == nil && ccode == http.StatusOK {
		var cat struct {
			Repositories []string `json:"repositories"`
		}
		if json.Unmarshal(body, &cat) == nil {
			e.Items = cat.Repositories
			e.Detail = fmt.Sprintf("Docker registry without authentication; /v2/_catalog lists %d repositor(ies) anyone can pull", len(cat.Repositories))
			if len(cat.Repositories) == 0 {
				e.Severity = "medium"
			}
		}
	} else if ccode == http.StatusUnauthorized {
		e.Severity = "medium"
		e.Detail = "Docker registry answers /v2/ without authentication but the catalog requires it; try known repository names"
	}
	return e, true
}

// probeEngine: an unauthenticated Docker Engine API answers /version with
// its version JSON. Only /version is read; the API itself allows running
// containers, so this is critical.
func probeEngine(ctx context.Context, c *http.Client, base string) (InfraExposure, bool) {
	code, _, body, err := get(ctx, c, base+"/version")
	if err != nil || code != http.StatusOK {
		return InfraExposure{}, false
	}
	var v struct {
		Version       string `json:"Version"`
		APIVersion    string `json:"ApiVersion"`
		Os            string `json:"Os"`
		KernelVersion string `json:"KernelVersion"`
	}
	if json.Unmarshal(body, &v) != nil || v.APIVersion == "" || (v.Os == "" && v.KernelVersion == "") {
		return InfraExposure{}, false
	}
	return InfraExposure{Kind: "docker-api-open", URL: base + "/version", Severity: "critical",
		Detail: fmt.Sprintf("Docker Engine API %s (API %s, %s %s) answers without authentication; only /version was read", v.Version, v.APIVersion, v.Os, v.KernelVersion)}, true
}

// probeHarbor: Harbor answers /api/v2.0/ping with "Pong". Public projects can
// be pulled by anyone; listing them is the same request the Harbor UI makes
// for an anonymous visitor.
func probeHarbor(ctx context.Context, c *http.Client, base string) (InfraExposure, bool) {
	code, _, body, err := get(ctx, c, base+"/api/v2.0/ping")
	if err != nil || code != http.StatusOK || !strings.EqualFold(strings.Trim(strings.TrimSpace(string(body)), `"`), "pong") {
		return InfraExposure{}, false
	}
	e := InfraExposure{Kind: "harbor", URL: base, Severity: "info", Detail: "Harbor registry"}
	// systeminfo answers anonymously; self_registration means anyone can sign
	// up and pull from every project open to registered users.
	if scode, _, sbody, err := get(ctx, c, base+"/api/v2.0/systeminfo"); err == nil && scode == http.StatusOK {
		var si struct {
			SelfRegistration bool   `json:"self_registration"`
			AuthMode         string `json:"auth_mode"`
			HarborVersion    string `json:"harbor_version"`
		}
		if json.Unmarshal(sbody, &si) == nil && si.SelfRegistration && si.AuthMode == "db_auth" {
			e.Kind, e.Severity = "harbor-self-registration", "medium"
			e.Detail = "Harbor allows self-registration (systeminfo self_registration=true): anyone can create an account. Check what a new account can pull; nothing was registered"
		}
	}
	pcode, _, pbody, err := get(ctx, c, base+"/api/v2.0/projects?public=true&page_size=100")
	if err != nil || pcode != http.StatusOK {
		return e, true
	}
	var projects []struct {
		Name      string `json:"name"`
		RepoCount int    `json:"repo_count"`
	}
	if json.Unmarshal(pbody, &projects) != nil {
		return e, true
	}
	repos := 0
	for _, p := range projects {
		if p.RepoCount > 0 {
			e.Items = append(e.Items, fmt.Sprintf("%s (%d repos)", p.Name, p.RepoCount))
			repos += p.RepoCount
		}
	}
	if repos > 0 {
		detail := fmt.Sprintf("Harbor has %d public project(s) with %d repositor(ies) anyone can pull; check their images for secrets", len(e.Items), repos)
		if e.Kind == "harbor-self-registration" {
			detail = e.Detail + ". " + detail
		}
		e.Kind, e.Severity, e.Detail = "harbor-public-projects", "medium", detail
	}
	return e, true
}

// probePortainer: Portainer answers /api/system/status (older releases:
// /api/status) with its version. With no admin account yet
// (/api/users/admin/check = 404) the first visitor can create one, unless the
// instance's setup window has closed. Nothing is ever POSTed.
func probePortainer(ctx context.Context, c *http.Client, base string) (InfraExposure, bool) {
	var st struct {
		Version    string `json:"Version"`
		InstanceID string `json:"InstanceID"`
	}
	found := false
	for _, path := range []string{"/api/system/status", "/api/status"} {
		code, _, body, err := get(ctx, c, base+path)
		if err != nil {
			return InfraExposure{}, false
		}
		if code == http.StatusOK && json.Unmarshal(body, &st) == nil && st.Version != "" && st.InstanceID != "" {
			found = true
			break
		}
	}
	if !found {
		return InfraExposure{}, false
	}
	e := InfraExposure{Kind: "portainer", URL: base, Severity: "info", Detail: "Portainer " + st.Version}
	acode, _, _, err := get(ctx, c, base+"/api/users/admin/check")
	if err == nil && acode == http.StatusNotFound {
		e.Kind, e.Severity = "portainer-no-admin", "high"
		e.Detail = fmt.Sprintf("Portainer %s has no admin account (/api/users/admin/check = 404). If its setup window is still open, anyone can create the admin and control the Docker host. Check by hand; nothing was created", st.Version)
	}
	return e, true
}
