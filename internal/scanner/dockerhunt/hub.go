package dockerhunt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Docker Hub endpoints. All are read-only and work without login.
var (
	hubBase      = "https://hub.docker.com"
	registryAuth = "https://auth.docker.io/token"
	registryBase = "https://registry-1.docker.io"
)

// hubClient talks to the Docker Hub web API (namespaces, tags, build
// history, search) and the registry token service. The Hub API answers 429
// past its per-IP window (x-ratelimit-limit, ~180); the client waits for the
// window to reset instead of failing the scan.
type hubClient struct {
	http     *http.Client
	user     string // Docker Hub username (optional)
	pat      string // personal access token (optional, read-only public repos is enough)
	mu       sync.Mutex
	remain   int
	resetAt  time.Time
	maxSleep time.Duration
}

func newHubClient(user, pat string) *hubClient {
	return &hubClient{
		http:     &http.Client{Timeout: 30 * time.Second},
		user:     strings.TrimSpace(user),
		pat:      strings.TrimSpace(pat),
		remain:   -1,
		maxSleep: 10 * time.Minute,
	}
}

type errNotFound struct{ url string }

func (e errNotFound) Error() string { return "not found: " + e.url }

// getJSON GETs a Hub API URL into v, honouring the rate-limit window.
func (c *hubClient) getJSON(ctx context.Context, u string, v any) error {
	for attempt := 0; attempt < 3; attempt++ {
		if err := c.waitWindow(ctx); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "autoar-dockerhunt")
		resp, err := c.http.Do(req)
		if err != nil {
			return err
		}
		c.noteLimit(resp.Header)
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			c.mu.Lock()
			c.remain = 0
			if c.resetAt.Before(time.Now()) {
				c.resetAt = time.Now().Add(time.Minute)
			}
			c.mu.Unlock()
			continue
		case resp.StatusCode == http.StatusNotFound:
			return errNotFound{u}
		case resp.StatusCode >= 300:
			return fmt.Errorf("GET %s: HTTP %d: %s", u, resp.StatusCode, snippet(body))
		}
		return json.Unmarshal(body, v)
	}
	return fmt.Errorf("GET %s: still rate limited after retries", u)
}

func (c *hubClient) noteLimit(h http.Header) {
	rem, err1 := strconv.Atoi(h.Get("X-Ratelimit-Remaining"))
	reset, err2 := strconv.ParseInt(h.Get("X-Ratelimit-Reset"), 10, 64)
	if err1 != nil || err2 != nil {
		return
	}
	c.mu.Lock()
	c.remain, c.resetAt = rem, time.Unix(reset, 0)
	c.mu.Unlock()
}

// waitWindow sleeps until the rate-limit window resets when it is spent.
func (c *hubClient) waitWindow(ctx context.Context) error {
	c.mu.Lock()
	rem, reset := c.remain, c.resetAt
	c.mu.Unlock()
	if rem < 0 || rem > 2 {
		return nil
	}
	wait := time.Until(reset) + time.Second
	if wait <= 0 {
		return nil
	}
	if wait > c.maxSleep {
		return fmt.Errorf("docker hub API rate limit: window resets in %s", wait.Round(time.Second))
	}
	logf("[DOCKER] Hub API rate limit reached; waiting %s for the window to reset", wait.Round(time.Second))
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

// Profile is a Docker Hub user or organization.
type Profile struct {
	Namespace  string `json:"namespace"`
	Type       string `json:"type"` // User | Organization
	FullName   string `json:"full_name,omitempty"`
	Company    string `json:"company,omitempty"`
	Location   string `json:"location,omitempty"`
	ProfileURL string `json:"profile_url,omitempty"`
	DateJoined string `json:"date_joined,omitempty"`
}

// profile returns the namespace's profile; ok is false when no such user or
// organization exists. /v2/users/<ns>/ redirects to /v2/orgs/<ns> for orgs.
func (c *hubClient) profile(ctx context.Context, ns string) (Profile, bool, error) {
	var raw struct {
		Username   string `json:"username"`
		Orgname    string `json:"orgname"`
		Type       string `json:"type"`
		FullName   string `json:"full_name"`
		Company    string `json:"company"`
		Location   string `json:"location"`
		ProfileURL string `json:"profile_url"`
		DateJoined string `json:"date_joined"`
	}
	err := c.getJSON(ctx, hubBase+"/v2/users/"+url.PathEscape(ns)+"/", &raw)
	if _, nf := err.(errNotFound); nf {
		return Profile{}, false, nil
	}
	if err != nil {
		return Profile{}, false, err
	}
	p := Profile{Namespace: ns, Type: raw.Type, FullName: raw.FullName, Company: raw.Company,
		Location: raw.Location, ProfileURL: raw.ProfileURL, DateJoined: raw.DateJoined}
	if p.Type == "" {
		p.Type = "User"
		if raw.Orgname != "" {
			p.Type = "Organization"
		}
	}
	return p, true, nil
}

// Repo is one public repository in a namespace.
type Repo struct {
	Registry    string `json:"registry,omitempty"` // empty for Docker Hub
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	PullCount   int64  `json:"pull_count"`
	StarCount   int    `json:"star_count"`
	LastUpdated string `json:"last_updated,omitempty"`
	StorageSize int64  `json:"storage_size,omitempty"`
}

// Ref is the image reference without a tag: "ns/name" on Docker Hub,
// "ghcr.io/ns/name" or "quay.io/ns/name" elsewhere.
func (r Repo) Ref() string {
	if r.Registry == "" || r.Registry == RegDockerHub {
		return r.Namespace + "/" + r.Name
	}
	return r.Registry + "/" + r.Namespace + "/" + r.Name
}

// repos lists a namespace's public repositories (up to max).
func (c *hubClient) repos(ctx context.Context, ns string, max int) ([]Repo, int, error) {
	var out []Repo
	total := 0
	next := fmt.Sprintf("%s/v2/namespaces/%s/repositories?page_size=100", hubBase, url.PathEscape(ns))
	for next != "" && len(out) < max {
		var page struct {
			Count   int     `json:"count"`
			Next    *string `json:"next"`
			Results []Repo  `json:"results"`
		}
		if err := c.getJSON(ctx, next, &page); err != nil {
			return out, total, err
		}
		total = page.Count
		for _, r := range page.Results {
			if r.Namespace == "" {
				r.Namespace = ns
			}
			out = append(out, r)
		}
		next = ""
		if page.Next != nil {
			next = *page.Next
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, total, nil
}

// Tag is one tag of a repository.
type Tag struct {
	Name        string `json:"name"`
	Digest      string `json:"digest,omitempty"`
	FullSize    int64  `json:"full_size"`
	LastUpdated string `json:"last_updated,omitempty"`
}

// tags lists a repository's tags, newest first (up to max).
func (c *hubClient) tags(ctx context.Context, ns, repo string, max int) ([]Tag, int, error) {
	var out []Tag
	total := 0
	next := fmt.Sprintf("%s/v2/namespaces/%s/repositories/%s/tags?page_size=100&ordering=last_updated",
		hubBase, url.PathEscape(ns), url.PathEscape(repo))
	for next != "" && len(out) < max {
		var page struct {
			Count   int     `json:"count"`
			Next    *string `json:"next"`
			Results []Tag   `json:"results"`
		}
		if err := c.getJSON(ctx, next, &page); err != nil {
			return out, total, err
		}
		total = page.Count
		out = append(out, page.Results...)
		next = ""
		if page.Next != nil {
			next = *page.Next
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, total, nil
}

// Layer is one build step of an image as Docker Hub records it.
type Layer struct {
	Digest      string `json:"digest,omitempty"`
	Size        int64  `json:"size"`
	Instruction string `json:"instruction"`
}

// TagImage is one platform image of a tag with its build history.
type TagImage struct {
	Architecture string  `json:"architecture"`
	OS           string  `json:"os"`
	Digest       string  `json:"digest"`
	Size         int64   `json:"size"`
	Layers       []Layer `json:"layers"`
}

// history returns a tag's per-platform images with their build steps. This is
// the Hub web API, not the registry, so it does not count against pull limits.
func (c *hubClient) history(ctx context.Context, ns, repo, tag string) ([]TagImage, error) {
	var imgs []TagImage
	u := fmt.Sprintf("%s/v2/repositories/%s/%s/tags/%s/images", hubBase,
		url.PathEscape(ns), url.PathEscape(repo), url.PathEscape(tag))
	err := c.getJSON(ctx, u, &imgs)
	return imgs, err
}

// SearchHit is one repository from Docker Hub search.
type SearchHit struct {
	Repo        string `json:"repo"` // namespace/name
	Description string `json:"description,omitempty"`
	PullCount   int64  `json:"pull_count"`
}

// search runs a Docker Hub repository search (up to max hits).
func (c *hubClient) search(ctx context.Context, query string, max int) ([]SearchHit, int, error) {
	var out []SearchHit
	total := 0
	next := fmt.Sprintf("%s/v2/search/repositories/?query=%s&page_size=100", hubBase, url.QueryEscape(query))
	for next != "" && len(out) < max {
		var page struct {
			Count   int     `json:"count"`
			Next    *string `json:"next"`
			Results []struct {
				RepoName         string `json:"repo_name"`
				ShortDescription string `json:"short_description"`
				PullCount        int64  `json:"pull_count"`
				IsOfficial       bool   `json:"is_official"`
			} `json:"results"`
		}
		if err := c.getJSON(ctx, next, &page); err != nil {
			if len(out) > 0 && ctx.Err() == nil {
				// Docker Hub shows only the first pages without a sign-in.
				logf("[DOCKER] Docker Hub search %q: the first %d result(s) only: %v", query, len(out), err)
				break
			}
			return out, total, err
		}
		total = page.Count
		for _, r := range page.Results {
			if r.IsOfficial || !strings.Contains(r.RepoName, "/") {
				continue // library/* images belong to Docker, not the target
			}
			out = append(out, SearchHit{Repo: r.RepoName, Description: r.ShortDescription, PullCount: r.PullCount})
		}
		next = ""
		if page.Next != nil && *page.Next != "" {
			next = *page.Next
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, total, nil
}

// registryToken returns a pull token for one repository: with the Docker Hub
// username and access token when both are set (authenticated pull limits),
// otherwise anonymous.
func (c *hubClient) registryToken(ctx context.Context, ref string) (string, error) {
	u := fmt.Sprintf("%s?service=registry.docker.io&scope=repository:%s:pull", registryAuth, ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if c.user != "" && c.pat != "" {
		req.SetBasicAuth(c.user, c.pat)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry token for %s: HTTP %d: %s", ref, resp.StatusCode, snippet(body))
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return "", err
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	return tok.AccessToken, nil
}

// PullBudget is what the registry reports about the caller's pull limit.
type PullBudget struct {
	Limit     int    `json:"limit"`
	Remaining int    `json:"remaining"`
	Source    string `json:"source,omitempty"` // IP or account the limit is counted against
	Known     bool   `json:"known"`
}

// pullBudget reads the pull limit with a HEAD on a manifest, which Docker Hub
// does not count as a pull.
func (c *hubClient) pullBudget(ctx context.Context, ref, token string) PullBudget {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, registryBase+"/v2/"+ref+"/manifests/latest", nil)
	if err != nil {
		return PullBudget{}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return PullBudget{}
	}
	resp.Body.Close()
	return parsePullBudget(resp.Header)
}

// parsePullBudget reads "ratelimit-limit: 100;w=21600" style headers.
func parsePullBudget(h http.Header) PullBudget {
	num := func(v string) (int, bool) {
		if i := strings.IndexByte(v, ';'); i >= 0 {
			v = v[:i]
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	}
	lim, ok1 := num(h.Get("Ratelimit-Limit"))
	rem, ok2 := num(h.Get("Ratelimit-Remaining"))
	if !ok1 || !ok2 {
		return PullBudget{}
	}
	return PullBudget{Limit: lim, Remaining: rem, Source: h.Get("Docker-Ratelimit-Source"), Known: true}
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
