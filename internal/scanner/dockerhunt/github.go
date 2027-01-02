package dockerhunt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var githubAPI = "https://api.github.com"

// errGitHubLimit: the GitHub API rate limit is spent (60 requests an hour
// without a token, 5,000 with one).
var errGitHubLimit = errors.New("GitHub API rate limit reached")

// githubClient reads public GitHub profiles, repositories and (with a token
// that may read packages) container package lists, to find GHCR images.
type githubClient struct {
	http    *http.Client
	token   string
	mu      sync.Mutex
	limited bool
	wait    bool      // leave githubReserve requests to others and wait for the next hour
	resume  time.Time // with wait: no request before
}

// githubReserve is what a sweep leaves of the 5,000 requests that GitHub allows an hour.
const githubReserve = 1500

// noteLimit keeps when a client that waits may go on.
func (g *githubClient) noteLimit(h http.Header) {
	left, err := strconv.Atoi(h.Get("X-RateLimit-Remaining"))
	reset, err2 := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64)
	if !g.wait || err != nil || err2 != nil || left >= githubReserve {
		return
	}
	g.mu.Lock()
	g.resume = time.Unix(reset, 0).Add(time.Second)
	g.mu.Unlock()
}

// waitTurn sleeps until the client may send again, an hour at most.
func (g *githubClient) waitTurn(ctx context.Context) error {
	g.mu.Lock()
	d := time.Until(g.resume)
	g.mu.Unlock()
	if d <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(min(d, time.Hour)):
		return nil
	}
}

func newGitHubClient(token string) *githubClient {
	return &githubClient{http: &http.Client{Timeout: 30 * time.Second}, token: strings.TrimSpace(token)}
}

// get GETs an API path into v. It returns the status; v is filled only on
// 200. A spent rate limit returns errGitHubLimit and stops later calls.
func (g *githubClient) get(ctx context.Context, path string, v any) (int, error) {
	g.mu.Lock()
	limited := g.limited
	g.mu.Unlock()
	if limited {
		return 0, errGitHubLimit
	}
	if err := g.waitTurn(ctx); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubAPI+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "autoar-dockerhunt")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return 0, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	resp.Body.Close()
	g.noteLimit(resp.Header)
	if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) &&
		resp.Header.Get("X-RateLimit-Remaining") == "0" {
		if g.wait {
			return resp.StatusCode, errGitHubLimit // the next call waits
		}
		g.mu.Lock()
		g.limited = true
		g.mu.Unlock()
		return resp.StatusCode, errGitHubLimit
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, json.Unmarshal(body, v)
}

type ghProfile struct {
	Login    string `json:"login"`
	Type     string `json:"type"` // User | Organization
	Name     string `json:"name"`
	Company  string `json:"company"`
	Blog     string `json:"blog"`
	Location string `json:"location"`
	Email    string `json:"email"`
}

// profile returns a GitHub user or organization; ok is false when none exists.
func (g *githubClient) profile(ctx context.Context, name string) (ghProfile, bool, error) {
	var p ghProfile
	status, err := g.get(ctx, "/users/"+url.PathEscape(name), &p)
	if err != nil {
		return p, false, err
	}
	switch status {
	case http.StatusOK:
		return p, p.Login != "", nil
	case http.StatusNotFound:
		return p, false, nil
	}
	return p, false, fmt.Errorf("GitHub profile %s: HTTP %d", name, status)
}

type ghPackage struct {
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
	UpdatedAt  string `json:"updated_at"`
	Repository *struct {
		Description string `json:"description"`
	} `json:"repository"`
}

// containerPackages lists an owner's public container packages. It needs a
// token that may read packages (classic token with read:packages); ok is
// false when there is no token or the token may not list them.
func (g *githubClient) containerPackages(ctx context.Context, owner string, isOrg bool) ([]ghPackage, bool, error) {
	if g.token == "" {
		return nil, false, nil
	}
	kind := "users"
	if isOrg {
		kind = "orgs"
	}
	var out []ghPackage
	for page := 1; page <= 3; page++ {
		var batch []ghPackage
		path := fmt.Sprintf("/%s/%s/packages?package_type=container&visibility=public&per_page=100&page=%d", kind, url.PathEscape(owner), page)
		status, err := g.get(ctx, path, &batch)
		if err != nil {
			return out, page > 1, err
		}
		if status != http.StatusOK {
			return nil, false, nil
		}
		out = append(out, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return out, true, nil
}

type ghRepo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Fork        bool   `json:"fork"`
	PushedAt    string `json:"pushed_at"`
}

// repos lists an owner's public source repositories, most recently pushed
// first, forks left out (up to max).
func (g *githubClient) repos(ctx context.Context, owner string, max int) ([]ghRepo, error) {
	var out []ghRepo
	for page := 1; page <= 5 && len(out) < max; page++ {
		var batch []ghRepo
		path := fmt.Sprintf("/users/%s/repos?type=owner&sort=pushed&per_page=100&page=%d", url.PathEscape(owner), page)
		status, err := g.get(ctx, path, &batch)
		if err != nil {
			return out, err
		}
		if status != http.StatusOK {
			return out, fmt.Errorf("GitHub repos of %s: HTTP %d", owner, status)
		}
		for _, r := range batch {
			if !r.Fork {
				out = append(out, r)
			}
		}
		if len(batch) < 100 {
			break
		}
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}
