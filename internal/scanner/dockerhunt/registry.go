package dockerhunt

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Registries the scan searches.
const (
	RegDockerHub = "docker.io"
	RegGHCR      = "ghcr.io"
	RegQuay      = "quay.io"
)

// imagePathRe is a safe repository path inside a registry ("owner/name",
// "owner/group/name"). Names from registry APIs are checked against it before
// they go into a URL or a TruffleHog argument.
var imagePathRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$`)

// splitRegistryName reads an operator-given namespace: "ghcr.io/acme",
// "quay.io/acme", "docker.io/acme" or a bare "acme" (Docker Hub).
func splitRegistryName(s string) (registry, name string) {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, r := range []string{RegGHCR, RegQuay, RegDockerHub} {
		if strings.HasPrefix(s, r+"/") {
			return r, strings.TrimPrefix(s, r+"/")
		}
	}
	return RegDockerHub, s
}

// hasRegistryPrefix reports whether s names a registry explicitly.
func hasRegistryPrefix(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, RegGHCR+"/") || strings.HasPrefix(s, RegQuay+"/") || strings.HasPrefix(s, RegDockerHub+"/")
}

// splitImageRef splits "ghcr.io/acme/app:1.2" into registry, repository path
// and tag. Docker Hub refs may come with or without "docker.io/".
func splitImageRef(ref string) (registry, repo, tag string) {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	registry = RegDockerHub
	for _, p := range []string{RegGHCR + "/", RegQuay + "/", RegDockerHub + "/", "index.docker.io/", "registry-1.docker.io/"} {
		if strings.HasPrefix(ref, p) {
			if p == RegGHCR+"/" || p == RegQuay+"/" {
				registry = strings.TrimSuffix(p, "/")
			}
			ref = strings.TrimPrefix(ref, p)
			break
		}
	}
	repo = ref
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		repo, tag = ref[:i], ref[i+1:]
	}
	return registry, repo, tag
}

// ImageURL links an image reference to its public page: the Docker Hub tag
// page, the GitHub package page for GHCR, or the Quay tag list.
func ImageURL(ref string) string {
	registry, repo, tag := splitImageRef(ref)
	if repo == "" {
		return ""
	}
	if tag == "" {
		tag = "latest"
	}
	switch registry {
	case RegGHCR:
		owner, pkg, _ := strings.Cut(repo, "/")
		// The users/ path serves organizations' packages too.
		return fmt.Sprintf("https://github.com/users/%s/packages/container/package/%s", owner, url.PathEscape(pkg))
	case RegQuay:
		return fmt.Sprintf("https://quay.io/repository/%s?tab=tags&tag=%s", repo, url.QueryEscape(tag))
	}
	return fmt.Sprintf("https://hub.docker.com/r/%s/tags?name=%s", repo, url.QueryEscape(tag))
}

// layersURL links to the view that shows an image's build steps: Docker
// Hub's layer page, or the image page elsewhere.
func layersURL(ref, digest string) string {
	if registry, _, _ := splitImageRef(ref); registry == RegDockerHub {
		return hubLayersURL(ref, digest)
	}
	return ImageURL(ref)
}

// normalizeCreatedBy turns an image config history line into the instruction
// form Docker Hub shows: "/bin/sh -c #(nop)  ENV X=1" -> "ENV X=1",
// "/bin/sh -c make" -> "RUN make". BuildKit lines are already in that form.
func normalizeCreatedBy(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "#(nop)"); i >= 0 && strings.Contains(s[:i], "/bin/sh -c") {
		return strings.TrimSpace(s[i+len("#(nop)"):])
	}
	if strings.HasPrefix(s, "/bin/sh -c ") || (strings.HasPrefix(s, "|") && strings.Contains(s, "/bin/sh -c ")) {
		return "RUN " + strings.TrimSpace(strings.Replace(s, "/bin/sh -c ", "", 1))
	}
	return s
}

// skipTag drops tags that hold signatures, attestations or SBOMs rather than
// images (cosign pushes these next to every image on GHCR and Quay).
func skipTag(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "sha256-") || strings.HasSuffix(n, ".sig") || strings.HasSuffix(n, ".att") || strings.HasSuffix(n, ".sbom")
}
