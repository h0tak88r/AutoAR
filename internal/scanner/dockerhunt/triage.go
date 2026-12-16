package dockerhunt

import (
	"regexp"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// HistoryHit is one image build step that copies a credential file into the
// image or carries a secret inline (ENV/ARG value, URL userinfo, token flag).
// Instruction is stored with the secret values masked.
type HistoryHit struct {
	Image       string `json:"image"` // namespace/repo:tag
	Digest      string `json:"digest,omitempty"`
	Step        int    `json:"step"`
	Rule        string `json:"rule"`
	Severity    string `json:"severity"`
	Instruction string `json:"instruction"`
}

type historyRule struct {
	name     string
	severity string
	re       *regexp.Regexp
}

// historyRules flag build steps worth pulling the layer for. A COPY/ADD of a
// key or credential file stays in that layer even when a later step deletes
// it, which is how most Docker Hub leaks happen.
var historyRules = []historyRule{
	{"ssh-private-key-copied", "high", regexp.MustCompile(`(?i)\b(COPY|ADD)\b[^\n]*(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.ssh/|_rsa\b|deploy[_-]?key)`)},
	{"cloud-credentials-copied", "high", regexp.MustCompile(`(?i)\b(COPY|ADD)\b[^\n]*(\.aws/|aws[_-]?credentials|\.boto\b|gcloud|service[_-]?account[^\s]*\.json|\.azure/|kubeconfig|\.kube/)`)},
	{"package-registry-token-copied", "high", regexp.MustCompile(`(?i)\b(COPY|ADD)\b[^\n]*(\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.docker/config\.json|\.gem/credentials|settings\.xml|\.yarnrc)`)},
	{"secret-file-copied", "medium", regexp.MustCompile(`(?i)\b(COPY|ADD)\b[^\n]*(\s|/)(\.env(\.[a-z]+)?|[^\s/]*secrets?\.(ya?ml|json|env|txt)|[^\s/]*\.(pem|key|p12|pfx|jks|keystore)|terraform\.tfstate|credentials\.(json|ya?ml))(\s|$)`)},
	{"secret-in-env-or-arg", "high", regexp.MustCompile(`(?i)\b(ENV|ARG)\b\s+[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|PASS\b|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|AUTH|CREDENTIALS?|DSN|DATABASE_URL|CONN(ECTION)?_?STRING)[A-Z0-9_]*\s*[= ]\s*["']?[^\s"'$]{6,}`)},
	{"credentials-in-url", "high", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@'"]+:[^\s/@'"$]{3,}@[^\s/'"]+`)},
	{"token-on-command-line", "high", regexp.MustCompile(`(?i)(_authToken=|--password[= ]\s*[^\s$-]|-p\s*[^\s$-]{6,}\s+docker|aws_secret_access_key|x-access-token:|oauth2:[^\s@]{8,}@|ghp_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[bpa]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})`)},
	{"private-key-written", "high", regexp.MustCompile(`(?i)(BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY|echo\s+[^\n]*>\s*[^\s]*(id_rsa|\.pem|\.key)\b)`)},
}

// TriageInstruction returns the rules a build step matches.
func TriageInstruction(instr string) []historyRule {
	var out []historyRule
	for _, r := range historyRules {
		if r.re.MatchString(instr) {
			out = append(out, r)
		}
	}
	return out
}

var (
	assignValueRe = regexp.MustCompile(`(?i)(\b(?:ENV|ARG)\b\s+[A-Z0-9_]+\s*[= ]\s*["']?)([^\s"']+)`)
	urlUserinfoRe = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@'"]+:)([^\s/@'"]+)(@)`)
	tokenFlagRe   = regexp.MustCompile(`(?i)(_authToken=|--password[= ]\s*|x-access-token:|oauth2:)([^\s@'"]+)`)
	longTokenRe   = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)
)

// MaskInstruction hides secret values in a build step before it is written to
// disk, keeping enough of each value to recognise it.
func MaskInstruction(instr string) string {
	s := strings.TrimSpace(instr)
	s = assignValueRe.ReplaceAllStringFunc(s, func(m string) string {
		p := assignValueRe.FindStringSubmatch(m)
		return p[1] + utils.MaskSecret(p[2])
	})
	s = urlUserinfoRe.ReplaceAllStringFunc(s, func(m string) string {
		p := urlUserinfoRe.FindStringSubmatch(m)
		return p[1] + utils.MaskSecret(p[2]) + p[3]
	})
	s = tokenFlagRe.ReplaceAllStringFunc(s, func(m string) string {
		p := tokenFlagRe.FindStringSubmatch(m)
		return p[1] + utils.MaskSecret(p[2])
	})
	s = longTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, "sha256") || isHex(m) || strings.Contains(m, "/") {
			return m // digests and paths, not secrets
		}
		return utils.MaskSecret(m)
	})
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
