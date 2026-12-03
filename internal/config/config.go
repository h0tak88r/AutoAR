// Package config holds the one runtime switch that is read from the
// environment rather than from the settings database.
//
// It used to also carry a YAML config layer: AutoARRoot/AutoARResultsDir/
// AutoARConfigFile path vars, GetRoot/GetResultsDir/GetConfigFile/GetEnv/
// GetRootDir/DetectEnvironment accessors, a GenerateYAMLConfig writer, and a
// GetConfigValue whose body was `// TODO: Add YAML parsing if needed` followed
// by `return defaultValue`. So autoar.yaml was never parsed by anything, every
// one of those functions was unreachable outside config_test.go, and the
// AUTOAR_CONFIG_FILE env var that pointed at the file was written by the
// Dockerfile and the entrypoint but read by nobody. All removed, along with
// autoar.sample.yaml. Paths come from internal/utils (GetRootDir,
// GetResultsDir); everything else lives in the settings DB with an env seed
// (see internal/apikeys).
package config

import (
	"os"
	"strings"
)

// IsTenant reports whether this instance runs as a hosted per-person tenant
// (env AUTOAR_TENANT=1/true/yes/on). Tenant instances drop operator-only,
// infrastructure-heavy features that don't belong to one person's hunting: the
// corpus-wide global Nuclei sweep (manual launch) and its two auto-triggers
// (the nuclei-templates watcher and the PoC→scan bridge). They also never fall
// back to the operator's baked-in API keys — a tenant brings its own or goes
// without that source. The operator's own instance leaves AUTOAR_TENANT unset.
func IsTenant() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AUTOAR_TENANT"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
