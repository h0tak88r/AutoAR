package utils

import (
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Live results: scanners report results here as they produce them, and the
// API stores them as rows of the scan (it parses them with the same parser
// the scan page uses, which lives in the api package and so is registered
// here rather than imported).

// LiveResultSink receives one result line a tool reported for a scan while
// it runs; source names the result file the line is also written to.
type LiveResultSink func(scanID, source string, line []byte)

// ResultFileSink receives a result file the moment it is written to a scan's
// folder.
type ResultFileSink func(scanID, path string)

var (
	liveResultSink atomic.Pointer[LiveResultSink]
	resultFileSink atomic.Pointer[ResultFileSink]
)

// SetLiveResultSink registers where live result lines go; nil turns it off.
func SetLiveResultSink(f LiveResultSink) {
	if f == nil {
		liveResultSink.Store(nil)
		return
	}
	liveResultSink.Store(&f)
}

// SetResultFileSink registers where newly written result files go; nil turns
// it off.
func SetResultFileSink(f ResultFileSink) {
	if f == nil {
		resultFileSink.Store(nil)
		return
	}
	resultFileSink.Store(&f)
}

// EmitLiveResult reports one result line of a running scan. It must not
// block: the sink queues the line.
func EmitLiveResult(scanID, source string, line []byte) {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" || len(line) == 0 {
		return
	}
	if p := liveResultSink.Load(); p != nil {
		(*p)(scanID, filepath.Base(source), line)
	}
}

// notifyResultFile reports a result file written to the scan's own folder;
// files elsewhere (a domain's shared results) are not the scan's results.
func notifyResultFile(scanID, path string) {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" || path == "" {
		return
	}
	dir := filepath.Clean(GetScanResultsDir(scanID)) + string(filepath.Separator)
	if !strings.HasPrefix(filepath.Clean(path), dir) {
		return
	}
	if p := resultFileSink.Load(); p != nil {
		(*p)(scanID, path)
	}
}
