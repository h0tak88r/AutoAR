package api

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/apikeys"
	"github.com/h0tak88r/AutoAR/internal/scanner/dockerhunt"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// dockerNamespaceRe matches a registry namespace: a Docker Hub namespace
// ("acme"; current IDs are lowercase letters and digits, older ones may hold
// - or _), or one on GHCR or Quay written with its registry ("ghcr.io/acme",
// "quay.io/acme").
var dockerNamespaceRe = regexp.MustCompile(`^((docker|ghcr|quay)\.io/)?[a-z0-9][a-z0-9_-]{1,63}$`)

// parseDockerNamespaces splits and validates a comma/space list of registry
// namespaces (at most 20).
func parseDockerNamespaces(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		ns := strings.ToLower(strings.TrimSpace(f))
		if ns == "" || seen[ns] {
			continue
		}
		if !dockerNamespaceRe.MatchString(ns) {
			return nil, fmt.Errorf("invalid namespace %q (use acme for Docker Hub, ghcr.io/acme or quay.io/acme)", f)
		}
		seen[ns] = true
		out = append(out, ns)
	}
	if len(out) > 20 {
		return nil, fmt.Errorf("at most 20 namespaces")
	}
	return out, nil
}

// scanDocker launches the docker exposure scan. domain is a root domain
// (namespaces are guessed and searched from it on Docker Hub, GHCR and Quay)
// or one namespace; namespaces adds namespaces the operator knows are the
// target's (bare names are Docker Hub, ghcr.io/x and quay.io/x the others); no_verify
// stops TruffleHog from testing found keys (for programs that forbid using
// leaked credentials). all=true scans every in-scope program (docker_sweep.go), or those
// of one platform, or one program.
func scanDocker(c *gin.Context) {
	var req ScanRequest
	if !bindOrBad(c, &req) {
		return
	}
	if req.All != nil && *req.All {
		startDockerSweep(c, req)
		return
	}
	target := ""
	if req.Domain != nil {
		target = strings.ToLower(strings.TrimSpace(*req.Domain))
	}
	var namespaces []string
	if req.Namespaces != nil {
		ns, err := parseDockerNamespaces(*req.Namespaces)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		namespaces = ns
	}
	if target == "" && len(namespaces) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain (a root domain or a namespace) is required, or all=true for every in-scope program"})
		return
	}
	if target == "" {
		target = namespaces[0]
	}
	if !dockerNamespaceRe.MatchString(target) && (!strings.Contains(target, ".") || strings.Contains(target, "/")) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid target: give a root domain or a namespace (acme, ghcr.io/acme, quay.io/acme)"})
		return
	}
	if badTarget(c, target) {
		return
	}
	opt := ""
	if len(namespaces) > 0 {
		opt = "namespaces=" + strings.Join(namespaces, ",")
	}
	noVerify := req.NoVerify != nil && *req.NoVerify
	scanID := generateScanID(c)
	cmd := inprocessCommand("docker-exposure", target, opt, boolOpt("no_verify", noVerify))
	go RunScanInProcessWithCommand(scanID, "docker-exposure", target, cmd, func() error {
		route := &nodeRoute{scanID: scanID}
		defer route.close()
		_, err := dockerhunt.Run(utils.CurrentScanContext(), dockerhunt.Options{
			Target:      target,
			Namespaces:  namespaces,
			NoVerify:    noVerify,
			Route:       route.get,
			HubUser:     apikeys.Get("DOCKERHUB_USERNAME"),
			HubToken:    apikeys.Get("DOCKERHUB_TOKEN"),
			GitHubToken: apikeys.Get("GITHUB_TOKEN"),
		})
		return err
	})
	okStarted(c, scanID, "Docker exposure scan started for "+target)
}
