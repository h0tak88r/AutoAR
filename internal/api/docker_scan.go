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

// dockerNamespaceRe matches Docker Hub namespaces (current IDs are lowercase
// letters and digits; older ones may hold - or _).
var dockerNamespaceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

// parseDockerNamespaces splits and validates a comma/space list of Docker Hub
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
			return nil, fmt.Errorf("invalid Docker Hub namespace %q", f)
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
// (namespaces are guessed and searched from it) or a Docker Hub namespace;
// namespaces adds namespaces the operator knows are the target's; no_verify
// stops TruffleHog from testing found keys (for programs that forbid using
// leaked credentials).
func scanDocker(c *gin.Context) {
	var req ScanRequest
	if !bindOrBad(c, &req) {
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
		c.JSON(http.StatusBadRequest, gin.H{"error": "domain (a root domain or Docker Hub namespace) is required"})
		return
	}
	if target == "" {
		target = namespaces[0]
	}
	if !strings.Contains(target, ".") && !dockerNamespaceRe.MatchString(target) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid target: give a root domain or a Docker Hub namespace"})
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
		_, err := dockerhunt.Run(utils.CurrentScanContext(), dockerhunt.Options{
			Target:     target,
			Namespaces: namespaces,
			NoVerify:   noVerify,
			HubUser:    apikeys.Get("DOCKERHUB_USERNAME"),
			HubToken:   apikeys.Get("DOCKERHUB_TOKEN"),
		})
		return err
	})
	okStarted(c, scanID, "Docker exposure scan started for "+target)
}
