// Package browserlink is the Chrome extension that links a browser to a hunt. AutoAR hands
// it out as a zip (internal/api/browser_link_api.go).
package browserlink

import "embed"

//go:embed extension
var Files embed.FS
