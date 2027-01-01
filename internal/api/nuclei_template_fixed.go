package api

// Templates that AutoAR runs in its own version, because the published one matches sites
// without the bug. Only the revision that is known to do so is replaced.

import (
	_ "embed"
	"os"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/logger"
)

//go:embed fixed_templates/CVE-2026-162896.yaml
var fixedOAuth2ProxyBypass string

// fixedTemplate returns what to run in place of raw: AutoAR's version, or raw itself.
func fixedTemplate(raw string) string {
	m := templateIDLineRE.FindStringSubmatch(raw)
	if m == nil || !strings.EqualFold(m[1], "CVE-2026-162896") {
		return raw
	}
	// It looks for OAuth2 Proxy's sign-in page in the answer and never asks whether the host has one.
	if strings.Contains(raw, "/oauth2/start") && strings.Contains(raw, "<title>Sign In</title>") && !strings.Contains(raw, "_oauth2_proxy") {
		return fixedOAuth2ProxyBypass
	}
	return raw
}

// fixedTemplateFile is fixedTemplate for a file. done removes the copy.
func fixedTemplateFile(path string) (use string, done func()) {
	done = func() {}
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return path, done
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return path, done
	}
	fixed := fixedTemplate(string(raw))
	if fixed == string(raw) {
		return path, done
	}
	f, err := os.CreateTemp("", "autoar-template-*.yaml")
	if err == nil {
		_, err = f.WriteString(fixed)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			return f.Name(), func() { os.Remove(f.Name()) }
		}
		os.Remove(f.Name())
	}
	logger.GetLogger().Warnf("[NUCLEI] AutoAR's version of %s: %v", path, err)
	return path, done
}
