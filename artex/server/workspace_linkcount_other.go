//go:build !unix

package server

import "os"

// Windows and other non-Unix platforms do not expose a portable link count in
// os.FileInfo. Descriptor identity checks still protect the TOCTOU window.
func wsFileHasMultipleLinks(os.FileInfo) bool { return false }
