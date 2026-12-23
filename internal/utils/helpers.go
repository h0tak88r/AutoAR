package utils

import (
	"os"
	"path/filepath"
)

// GetAutoarScriptPath returns the path to the autoar binary
func GetAutoarScriptPath() string {
	if p := os.Getenv("AUTOAR_SCRIPT_PATH"); p != "" {
		return p
	}
	// Try current directory
	if cwd, err := os.Getwd(); err == nil {
		path := filepath.Join(cwd, "autoar")
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	// Default to /usr/local/bin/autoar (Docker path)
	return "/usr/local/bin/autoar"
}
