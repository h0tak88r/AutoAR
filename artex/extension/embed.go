// Package extension is the browser extension that records one tab of a person's own
// Chrome into Traffic. The server hands it out as a zip.
package extension

import "embed"

//go:embed manifest.json background.js popup.html popup.js
var Files embed.FS
