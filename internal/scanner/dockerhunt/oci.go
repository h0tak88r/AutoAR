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

// Registry endpoints (variables so tests can point them at a fake server).
var (
	ghcrBase = "https://ghcr.io"
	quayBase = "https://quay.io"
)

const manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"

// ociClient reads public images from a Docker Registry v2 / OCI registry
// (GHCR, Quay): an anonymous pull token, the tag list, and an image's
// manifest and config. The config carries the full build history, so no
// layer is downloaded to read it. Quay's own REST API (namespace listing,
// tags with dates, search) is on the same client.
type ociClient struct {
	http     *http.Client
	registry string        // ghcr.io | quay.io (as written in image refs)
	base     func() string // where requests go
	tokenURL func(repo string) string
	mu       sync.Mutex
	tokens   map[string]string
}

func newGHCRClient() *ociClient {
	return &ociClient{
		http:     &http.Client{Timeout: 30 * time.Second},
		registry: RegGHCR,
		base:     func() string { return ghcrBase },
		tokenURL: func(repo string) string {
			return ghcrBase + "/token?service=ghcr.io&scope=repository:" + repo + ":pull"
		},
		tokens: map[string]string{},
	}
}

func newQuayClient() *ociClient {
	return &ociClient{
		http:     &http.Client{Timeout: 30 * time.Second},
		registry: RegQuay,
		base:     func() string { return quayBase },
		tokenURL: func(repo string) string {
			return quayBase + "/v2/auth?service=quay.io&scope=repository:" + repo + ":pull"
		},
		tokens: map[string]string{},
	}
}

// get performs one GET and returns status, headers and body (16 MiB cap). A
// 429 is retried after Retry-After (at most a minute) up to twice.
func (c *ociClient) get(ctx context.Context, u, token, accept string) (int, http.Header, []byte, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, nil, nil, err
		}
		req.Header.Set("User-Agent", "autoar-dockerhunt")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 2 {
			wait := 10 * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(min(s, 60)) * time.Second
			}
			select {
			case <-ctx.Done():
				return 0, nil, nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		return resp.StatusCode, resp.Header, body, nil
	}
}

// pullToken returns an anonymous pull token for repo. ok is false when the
// registry refuses one: on GHCR that means no public image of that name.
func (c *ociClient) pullToken(ctx context.Context, repo string) (string, bool, error) {
	c.mu.Lock()
	tok, cached := c.tokens[repo]
	c.mu.Unlock()
	if cached {
		return tok, tok != "", nil
	}
	status, _, body, err := c.get(ctx, c.tokenURL(repo), "", "application/json")
	if err != nil {
		return "", false, err
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound:
		tok = ""
	case status != http.StatusOK:
		return "", false, fmt.Errorf("%s token for %s: HTTP %d", c.registry, repo, status)
	default:
		var t struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(body, &t)
		tok = firstNonEmpty(t.Token, t.AccessToken)
	}
	c.mu.Lock()
	c.tokens[repo] = tok
	c.mu.Unlock()
	return tok, tok != "", nil
}

// tagList returns every tag name of repo (following Link pages, at most 5).
func (c *ociClient) tagList(ctx context.Context, repo, token string) ([]string, error) {
	var out []string
	next := c.base() + "/v2/" + repo + "/tags/list?n=1000"
	for page := 0; next != "" && page < 5; page++ {
		status, hdr, body, err := c.get(ctx, next, token, "application/json")
		if err != nil {
			return out, err
		}
		if status != http.StatusOK {
			return out, fmt.Errorf("tags of %s/%s: HTTP %d", c.registry, repo, status)
		}
		var t struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &t); err != nil {
			return out, err
		}
		out = append(out, t.Tags...)
		next = nextLink(c.base(), hdr.Get("Link"))
	}
	return out, nil
}

// nextLink reads `<url>; rel="next"` (relative URLs are joined to base).
func nextLink(base, h string) string {
	for _, part := range strings.Split(h, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start, end := strings.Index(part, "<"), strings.Index(part, ">")
		if start < 0 || end <= start {
			return ""
		}
		u := part[start+1 : end]
		if strings.HasPrefix(u, "/") {
			return base + u
		}
		if strings.HasPrefix(u, base) {
			return u
		}
		return "" // never follow a link to another host
	}
	return ""
}

// ociImage is one platform image read from a registry.
type ociImage struct {
	Digest  string   // platform manifest digest
	Created string   // config "created"
	Size    int64    // compressed layer bytes
	Steps   []string // build steps, oldest first
}

type ociManifest struct {
	MediaType string `json:"mediaType"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
		Annotations map[string]string `json:"annotations"`
	} `json:"manifests"`
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Size int64 `json:"size"`
	} `json:"layers"`
}

// image reads the linux/amd64 image of repo:ref and its build history.
func (c *ociClient) image(ctx context.Context, repo, ref, token string) (ociImage, error) {
	var img ociImage
	m, digest, err := c.manifest(ctx, repo, ref, token)
	if err != nil {
		return img, err
	}
	if len(m.Manifests) > 0 {
		pick := pickPlatform(m)
		if pick == "" {
			return img, fmt.Errorf("no linux image in %s:%s", repo, ref)
		}
		if m, digest, err = c.manifest(ctx, repo, pick, token); err != nil {
			return img, err
		}
		digest = firstNonEmpty(digest, pick)
	}
	if m.Config.Digest == "" {
		return img, fmt.Errorf("%s:%s is not a container image", repo, ref)
	}
	img.Digest = digest
	for _, l := range m.Layers {
		img.Size += l.Size
	}
	status, _, body, err := c.get(ctx, c.base()+"/v2/"+repo+"/blobs/"+m.Config.Digest, token, "")
	if err != nil {
		return img, err
	}
	if status != http.StatusOK {
		return img, fmt.Errorf("config of %s:%s: HTTP %d", repo, ref, status)
	}
	var cfg struct {
		Created string `json:"created"`
		History []struct {
			CreatedBy string `json:"created_by"`
		} `json:"history"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return img, fmt.Errorf("config of %s:%s: %v", repo, ref, err)
	}
	img.Created = cfg.Created
	for _, h := range cfg.History {
		if s := normalizeCreatedBy(h.CreatedBy); s != "" {
			img.Steps = append(img.Steps, s)
		}
	}
	return img, nil
}

func (c *ociClient) manifest(ctx context.Context, repo, ref, token string) (ociManifest, string, error) {
	var m ociManifest
	status, hdr, body, err := c.get(ctx, c.base()+"/v2/"+repo+"/manifests/"+ref, token, manifestAccept)
	if err != nil {
		return m, "", err
	}
	if status != http.StatusOK {
		return m, "", fmt.Errorf("manifest %s:%s: HTTP %d", repo, ref, status)
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return m, "", fmt.Errorf("manifest %s:%s: %v", repo, ref, err)
	}
	return m, hdr.Get("Docker-Content-Digest"), nil
}

// pickPlatform chooses linux/amd64 from an index, skipping attestation
// entries (platform unknown/unknown), else the first linux image.
func pickPlatform(m ociManifest) string {
	first := ""
	for _, e := range m.Manifests {
		if e.Annotations["vnd.docker.reference.type"] == "attestation-manifest" || e.Platform.OS != "linux" {
			continue
		}
		if e.Platform.Architecture == "amd64" {
			return e.Digest
		}
		if first == "" {
			first = e.Digest
		}
	}
	return first
}

// ── Quay REST API ────────────────────────────────────────────────────────

func (c *ociClient) quayJSON(ctx context.Context, path string, v any) (int, error) {
	status, _, body, err := c.get(ctx, c.base()+"/api/v1"+path, "", "application/json")
	if err != nil || status != http.StatusOK {
		return status, err
	}
	return status, json.Unmarshal(body, v)
}

// quayRepos lists a Quay namespace's public image repositories. A namespace
// that does not exist lists none.
func (c *ociClient) quayRepos(ctx context.Context, ns string, max int) ([]Repo, error) {
	var out []Repo
	next := ""
	for page := 0; page < 10 && len(out) < max; page++ {
		path := "/repository?public=true&namespace=" + url.QueryEscape(ns)
		if next != "" {
			path += "&next_page=" + url.QueryEscape(next)
		}
		var p struct {
			Repositories []struct {
				Namespace   string `json:"namespace"`
				Name        string `json:"name"`
				Description string `json:"description"`
				IsPublic    bool   `json:"is_public"`
				Kind        string `json:"kind"`
			} `json:"repositories"`
			NextPage string `json:"next_page"`
		}
		status, err := c.quayJSON(ctx, path, &p)
		if err != nil {
			return out, err
		}
		if status == http.StatusNotFound {
			return out, nil
		}
		if status != http.StatusOK {
			return out, fmt.Errorf("quay repositories of %s: HTTP %d", ns, status)
		}
		for _, r := range p.Repositories {
			name := strings.ToLower(r.Name)
			if !r.IsPublic || (r.Kind != "" && r.Kind != "image") || !imagePathRe.MatchString(ns+"/"+name) {
				continue
			}
			out = append(out, Repo{Registry: RegQuay, Namespace: ns, Name: name, Description: r.Description})
		}
		if p.NextPage == "" {
			break
		}
		next = p.NextPage
	}
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// quayTags returns up to max active tags of a Quay repo, newest first.
func (c *ociClient) quayTags(ctx context.Context, ns, repo string, max int) ([]Tag, error) {
	limit := min(max*3, 100) // room for signature tags that are skipped
	var p struct {
		Tags []struct {
			Name           string `json:"name"`
			ManifestDigest string `json:"manifest_digest"`
			LastModified   string `json:"last_modified"`
		} `json:"tags"`
	}
	path := fmt.Sprintf("/repository/%s/%s/tag/?limit=%d&onlyActiveTags=true", url.PathEscape(ns), url.PathEscape(repo), limit)
	status, err := c.quayJSON(ctx, path, &p)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("quay tags of %s/%s: HTTP %d", ns, repo, status)
	}
	var out []Tag
	seen := map[string]bool{}
	for _, t := range p.Tags {
		if skipTag(t.Name) || (t.ManifestDigest != "" && seen[t.ManifestDigest]) {
			continue // signatures, and the same image under another tag
		}
		seen[t.ManifestDigest] = true
		out = append(out, Tag{Name: t.Name, Digest: t.ManifestDigest, LastUpdated: quayTime(t.LastModified)})
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

// quayTime converts Quay's "Thu, 10 Dec 2026 08:53:04 -0000" to RFC 3339.
func quayTime(s string) string {
	t, err := time.Parse(time.RFC1123Z, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// quaySearch searches Quay's public repositories (first page).
func (c *ociClient) quaySearch(ctx context.Context, query string) ([]SearchHit, error) {
	var p struct {
		Results []struct {
			Kind        string `json:"kind"`
			Name        string `json:"name"`
			Description string `json:"description"`
			IsPublic    bool   `json:"is_public"`
			Namespace   struct {
				Name string `json:"name"`
			} `json:"namespace"`
		} `json:"results"`
	}
	status, err := c.quayJSON(ctx, "/find/repositories?query="+url.QueryEscape(query), &p)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("quay search %q: HTTP %d", query, status)
	}
	var out []SearchHit
	for _, r := range p.Results {
		if r.Kind != "repository" || !r.IsPublic || r.Namespace.Name == "" {
			continue
		}
		out = append(out, SearchHit{Repo: strings.ToLower(r.Namespace.Name + "/" + r.Name), Description: r.Description})
	}
	return out, nil
}
