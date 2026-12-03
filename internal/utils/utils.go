package utils

import (
	"os"
	"path/filepath"
	"strings"
)

// GetResultsDir returns the results directory path
// Normalizes absolute paths at root (like /new-results) to relative paths when not in Docker
func GetResultsDir() string {
	dir := os.Getenv("AUTOAR_RESULTS_DIR")
	if dir == "" {
		return "new-results"
	}

	// Normalize absolute paths at root when not in Docker
	if filepath.IsAbs(dir) && !strings.HasPrefix(dir, "/app") {
		// Check if we're in Docker
		isDocker := false
		if _, err := os.Stat("/app"); err == nil {
			if err := os.MkdirAll("/app", 0755); err == nil {
				testPath := "/app/.test-write"
				if f, err := os.Create(testPath); err == nil {
					f.Close()
					os.Remove(testPath)
					isDocker = true
				}
			}
		}

		// If not in Docker and path is absolute (like /new-results), convert to relative
		if !isDocker {
			if cwd, err := os.Getwd(); err == nil {
				return filepath.Join(cwd, "new-results")
			}
			return "new-results"
		}
	}

	return dir
}

// SanitizeTargetSegment converts a scan target (domain, subdomain, host,
// bucket, …) into a safe SINGLE filesystem path segment. It strips the URL
// scheme and trailing slashes, replaces every character that is not part of a
// hostname/bucket name with '-', and collapses parent references. The result
// can never contain a path separator or "..", so passing it to filepath.Join
// cannot escape the parent directory (prevents path traversal via crafted
// targets — see internal/scanner/*). Legitimate targets are unchanged except
// for ':' (ports) becoming '-'.
func SanitizeTargetSegment(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimPrefix(t, "http://")
	t = strings.TrimRight(t, "/")

	var b strings.Builder
	b.Grow(len(t))
	for _, r := range t {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	s := b.String()
	// Collapse any "..", and strip leading/trailing dots and dashes, so no
	// parent-dir reference survives even though '.' is otherwise allowed.
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", "-")
	}
	s = strings.Trim(s, ".-")
	if s == "" {
		return "unknown"
	}
	return s
}

// ResultsDir returns the results directory for a specific domain.
// The domain is sanitized into a single safe path segment.
func ResultsDir(domain string) string {
	return filepath.Join(GetResultsDir(), SanitizeTargetSegment(domain))
}

// EnsureDir creates a directory if it doesn't exist
func EnsureDir(path string) error {
	return os.MkdirAll(path, 0755)
}

// DomainDirInit creates and returns the domain results directory structure
func DomainDirInit(domain string) (string, error) {
	dir := ResultsDir(domain)
	subsDir := filepath.Join(dir, "subs")
	urlsDir := filepath.Join(dir, "urls")
	vulnsDir := filepath.Join(dir, "vulnerabilities", "js")

	if err := EnsureDir(subsDir); err != nil {
		return "", err
	}
	if err := EnsureDir(urlsDir); err != nil {
		return "", err
	}
	if err := EnsureDir(vulnsDir); err != nil {
		return "", err
	}

	return dir, nil
}

// DetectEnvironment detects if running in Docker or local
func DetectEnvironment() string {
	if _, err := os.Stat("/app/main.sh"); err == nil {
		return "docker"
	}
	return "local"
}

// GetRootDir returns the AutoAR root directory
func GetRootDir() string {
	if env := DetectEnvironment(); env == "docker" {
		return "/app"
	}

	// Try to find from current working directory
	if cwd, err := os.Getwd(); err == nil {
		if _, err := os.Stat(filepath.Join(cwd, "modules")); err == nil {
			return cwd
		}
	}

	// Try executable directory
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		if _, err := os.Stat(filepath.Join(exeDir, "modules")); err == nil {
			return exeDir
		}
	}

	return "."
}

// URLSlug creates a URL slug (hash)
func URLSlug(url string) string {
	// Simple implementation - in production, use crypto/sha1
	return strings.ReplaceAll(url, "/", "_")
}

// IsFileEmpty strictly checks if a file is empty or contains only whitespace characters
func IsFileEmpty(filePath string) bool {
	info, err := os.Stat(filePath)
	if err != nil || info.Size() == 0 {
		return true // Missing or 0 bytes
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return true // Can't read = assume empty
	}

	// Check if content is only whitespace
	return len(strings.TrimSpace(string(data))) == 0
}

// UniqueStrings returns a deduplicated slice preserving order.
func UniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
