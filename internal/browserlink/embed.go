// Package browserlink is the Chrome extension that links a browser to a hunt, and the page that
// hands a code to it. AutoAR gives out the one as a zip and serves the other
// (internal/api/browser_link_api.go).
package browserlink

import "embed"

//go:embed extension page
var Files embed.FS
