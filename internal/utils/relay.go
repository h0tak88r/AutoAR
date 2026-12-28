package utils

import "sync/atomic"

// Relay is set in an AutoAR that runs one scan on a scan node. What that scan logs, writes
// and tells goes back to the AutoAR that sent it instead of into buffers, tables and
// channels of its own.
type Relay struct {
	ScanID  string
	Log     func(phaseKey, level, msg string, fields map[string]any)
	File    func(path string) // a result file that belongs in the scan's list now
	Discord func(ofScan bool, category string, card DiscordCard) error
}

var relay atomic.Pointer[Relay]

// SetRelay turns the relay on; nil turns it off.
func SetRelay(r *Relay) { relay.Store(r) }

// RelayedScanLog files a line that a scan node sent for a scan.
func RelayedScanLog(scanID, phaseKey, level, msg string, fields map[string]any) {
	if scanID != "" {
		captureScanLogLine(scanID, phaseKey, level, msg, fields)
	}
}
