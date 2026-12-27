package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Scan results as rows (see db/scan_results.go). Two ways in:
//
//   - Live: a tool reports each result as it finds it (nuclei, from its result
//     callback). Lines are queued and written in batches — every second or
//     every 200 rows — so the scan page and MCP see findings while the scan
//     still runs instead of when it ends.
//   - Files: every result file written to a scan's folder is stored as rows
//     the moment it lands, with the same parser and rules the scan page has
//     always applied to files. Reading a scan's results runs the same sync,
//     so scans from before this change, and any file written some other way,
//     are stored on first read.
//
// The files stay: they are the tools' own output and the downloadable
// archive. Rows only replace re-parsing every file on every page load.

const (
	// fileIngestRowCap is the per-file cap the scan page always applied.
	fileIngestRowCap = 250
	// liveSourceRowCap bounds the rows one live source stores for a scan;
	// the rest stays in the result file.
	liveSourceRowCap = 2000
	liveFlushRows    = 200
	liveFlushEvery   = time.Second
	liveQueueSize    = 20000
)

type liveLine struct {
	scanID, source string
	line           []byte
}

var (
	liveQueue     chan liveLine
	liveFileQueue chan string // scan ids whose folder got a new result file
	liveStartOnce sync.Once

	// liveCounts tracks rows stored per scan source for liveSourceRowCap.
	liveCounts   = map[string]*liveCount{}
	liveCountsMu sync.Mutex

	// scanSyncLocks serializes syncScanResults per scan.
	scanSyncLocks sync.Map // scanID -> *sync.Mutex
)

type liveCount struct {
	n    int
	seen time.Time
}

// startLiveResults turns on live result storage for scans run in this
// process.
func startLiveResults() {
	liveStartOnce.Do(func() {
		liveQueue = make(chan liveLine, liveQueueSize)
		liveFileQueue = make(chan string, 1024)
		go liveResultWriter()
		go liveFileSyncer()
		utils.SetLiveResultSink(enqueueLiveResult)
		utils.SetResultFileSink(enqueueResultFile)
	})
}

// enqueueLiveResult queues one result line; it never blocks the scanner. A
// line dropped because the queue is full is not lost: it is in the result
// file, which is stored when it lands in the scan's folder.
func enqueueLiveResult(scanID, source string, line []byte) {
	cp := make([]byte, len(line))
	copy(cp, line)
	select {
	case liveQueue <- liveLine{scanID: scanID, source: source, line: cp}:
	default:
	}
}

func enqueueResultFile(scanID, _ string) {
	select {
	case liveFileQueue <- scanID:
	default:
	}
}

func liveResultWriter() {
	ticker := time.NewTicker(liveFlushEvery)
	defer ticker.Stop()
	var batch []liveLine
	flush := func() {
		if len(batch) > 0 {
			storeLiveLines(batch)
			batch = batch[:0]
		}
	}
	for {
		select {
		case l := <-liveQueue:
			batch = append(batch, l)
			if len(batch) >= liveFlushRows {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

// liveFileSyncer stores newly landed result files, one sync per scan however
// many files landed meanwhile.
func liveFileSyncer() {
	for scanID := range liveFileQueue {
		pending := map[string]bool{scanID: true}
		// Let a phase finish writing its files before reading the folder.
		time.Sleep(500 * time.Millisecond)
	drain:
		for {
			select {
			case id := <-liveFileQueue:
				pending[id] = true
			default:
				break drain
			}
		}
		for id := range pending {
			if err := syncScanResults(id); err != nil {
				utils.GetLogger().Infof("[WARN] storing result files of scan %s: %v", id, err)
			}
		}
	}
}

// storeLiveLines parses queued lines and stores them per scan source.
func storeLiveLines(lines []liveLine) {
	type key struct{ scanID, source string }
	groups := map[key][]db.ScanResultRow{}
	var order []key
	for _, l := range lines {
		k := key{l.scanID, l.source}
		row, ok := liveRowFromLine(l.source, l.line)
		if !ok {
			continue
		}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], row)
	}
	for _, k := range order {
		rows := groups[k]
		room := liveRowsRoom(k.scanID, k.source, len(rows))
		if room <= 0 {
			continue
		}
		if room < len(rows) {
			rows = rows[:room]
		}
		n, err := db.AppendLiveScanResults(k.scanID, k.source, rows)
		if err != nil {
			utils.GetLogger().Infof("[WARN] storing live results of scan %s: %v", k.scanID, err)
			continue
		}
		liveRowsStored(k.scanID, k.source, n)
	}
	pruneLiveCounts()
}

// liveRowsRoom returns how many of want rows the source may still store.
func liveRowsRoom(scanID, source string, want int) int {
	k := scanID + "\x00" + source
	liveCountsMu.Lock()
	c, ok := liveCounts[k]
	liveCountsMu.Unlock()
	if !ok {
		c = &liveCount{}
		if sources, err := db.ListScanResultSources(scanID); err == nil {
			c.n = sources[source].Rows
		}
		liveCountsMu.Lock()
		if existing, raced := liveCounts[k]; raced {
			c = existing
		} else {
			liveCounts[k] = c
		}
		liveCountsMu.Unlock()
	}
	liveCountsMu.Lock()
	defer liveCountsMu.Unlock()
	c.seen = time.Now()
	return min(want, liveSourceRowCap-c.n)
}

func liveRowsStored(scanID, source string, n int) {
	liveCountsMu.Lock()
	defer liveCountsMu.Unlock()
	if c, ok := liveCounts[scanID+"\x00"+source]; ok {
		c.n += n
	}
}

func pruneLiveCounts() {
	liveCountsMu.Lock()
	defer liveCountsMu.Unlock()
	for k, c := range liveCounts {
		if time.Since(c.seen) > 6*time.Hour {
			delete(liveCounts, k)
		}
	}
}

// liveRowFromLine parses one JSONL line of a result file into the row the
// scan page shows for it.
func liveRowFromLine(source string, line []byte) (db.ScanResultRow, bool) {
	module := inferModuleFromFileName(source)
	category := inferCategoryFromFileName(source)
	r, ok := parseJSONLLine(line, module)
	if !ok {
		return db.ScanResultRow{}, false
	}
	return toScanResultRow(contractRow(r, source, module, category)), true
}

// contractRow fills a parsed row's file columns the way collectParsedRows
// always has.
func contractRow(r parsedFinding, fileName, module, category string) parsedFinding {
	r.File = fileName
	r.Module = module
	r.Category = category
	r.Kind = inferReconKind(fileName)
	return normalizeUnifiedContractRow(r)
}

// toScanResultRow serializes a row; its key is the row without the scanner
// version, so the same result read again (live, then from the finished file,
// or after an upgrade) is one row.
func toScanResultRow(r parsedFinding) db.ScanResultRow {
	data, _ := json.Marshal(r)
	keyed := r
	keyed.ScannerVersion = ""
	keyData, _ := json.Marshal(keyed)
	sum := sha256.Sum256(keyData)
	return db.ScanResultRow{
		Source:   r.File,
		Category: r.Category,
		Severity: strings.ToLower(strings.TrimSpace(r.Severity)),
		RowKey:   hex.EncodeToString(sum[:16]),
		Data:     string(data),
	}
}

func scanSyncLock(scanID string) *sync.Mutex {
	m, _ := scanSyncLocks.LoadOrStore(scanID, &sync.Mutex{})
	return m.(*sync.Mutex)
}

// syncScanResults stores the scan's result files that changed since they
// were last stored, and removes the rows of files the scan page would skip
// (superseded raw files, tool inputs, files that are gone). Rows a tool
// streamed are kept until their file lands.
func syncScanResults(scanID string) error {
	mu := scanSyncLock(scanID)
	mu.Lock()
	defer mu.Unlock()

	entries, err := listLocalFiles(scanID)
	if err != nil {
		return err
	}
	stored, err := db.ListScanResultSources(scanID)
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, e := range entries {
		present[strings.ToLower(e.FileName)] = true
	}
	listed := map[string]bool{}
	for _, e := range entries {
		listed[e.FileName] = true
		prev, had := stored[e.FileName]
		modTime := int64(0)
		if e.LocalPath != "" {
			if st, statErr := os.Stat(e.LocalPath); statErr == nil {
				modTime = st.ModTime().UnixNano()
			}
		}
		if skippedForResults(e.FileName, present) {
			if !had || !prev.Skipped {
				if err := db.SkipScanResultSource(scanID, e.FileName, e.SizeBytes, modTime); err != nil {
					return err
				}
			}
			continue
		}
		if had && !prev.Skipped && prev.SizeBytes == e.SizeBytes && prev.ModTime == modTime {
			continue // stored and unchanged
		}
		rows, ok := parseResultFile(scanID, e)
		if !ok {
			continue // unreadable now: keep what was stored
		}
		out := make([]db.ScanResultRow, 0, len(rows))
		for _, r := range rows {
			out = append(out, toScanResultRow(contractRow(r, e.FileName, e.Module, e.Category)))
		}
		if err := db.StoreScanResultFile(scanID, e.FileName, e.SizeBytes, modTime, out); err != nil {
			return err
		}
	}
	// A stored file no longer listed (deleted, or superseded by its JSON):
	// drop its rows. Live sources wait for their file.
	for name, s := range stored {
		if listed[name] || s.Skipped || (s.Live && s.SizeBytes == 0) {
			continue
		}
		if err := db.SkipScanResultSource(scanID, name, s.SizeBytes, s.ModTime); err != nil {
			return err
		}
	}
	return nil
}

// skippedForResults applies parsedRawSuperseded: raw files whose structured
// JSON is present, and tool inputs, are never results.
func skippedForResults(fileName string, present map[string]bool) bool {
	replacement, isRaw := parsedRawSuperseded[strings.ToLower(fileName)]
	if !isRaw {
		return false
	}
	return replacement == "__pipeline_input__" || present[strings.ToLower(replacement)]
}

// parseResultFile parses one result file as the scan page always has:
// whole files up to the load cap, larger JSONL files streamed from disk.
func parseResultFile(scanID string, e fileEntry) ([]parsedFinding, bool) {
	raw, _, loadErr := loadFileContent(scanID, e.FileName)
	var tooLarge *resultFileTooLargeError
	if errors.As(loadErr, &tooLarge) {
		path := tooLarge.LocalPath
		if path == "" {
			path = e.LocalPath
		}
		if e.IsJSON && path != "" {
			return parseOversizedJSONLFile(path, e.Module, e.Category, fileIngestRowCap), true
		}
		return nil, true
	}
	if loadErr != nil {
		return nil, false
	}
	if len(raw) == 0 {
		return nil, true
	}
	return parseArtifactFindings(raw, e.Module, e.Category, fileIngestRowCap), true
}

// storedParsedRows returns the scan's stored rows for a section
// (all | vulnerability | recon), at most limit.
func storedParsedRows(scanID, section string, limit int) ([]parsedFinding, error) {
	category := ""
	if section == "vulnerability" || section == "recon" {
		category = section
	}
	stored, err := db.ListScanResults(scanID, category, limit)
	if err != nil {
		return nil, err
	}
	rows := make([]parsedFinding, 0, len(stored))
	for _, s := range stored {
		var r parsedFinding
		if json.Unmarshal([]byte(s.Data), &r) == nil {
			rows = append(rows, r)
		}
	}
	return rows, nil
}

// manifestStep is a scan step with the rows its result file has so far.
type manifestStep struct {
	db.ScanStep
	Results int `json:"results"`
}

// manifestResults is the live part of a scan's manifest: how many rows the
// scan has (last_id changes whenever one is added, which is what the scan
// page polls for), rows per phase, and the steps of a nuclei scan.
type manifestResults struct {
	Total    int            `json:"total"`
	LastID   int64          `json:"last_id"`
	ByModule map[string]int `json:"by_module,omitempty"`
}

func manifestLiveFields(scanID string, modules []moduleExecutionEntry) (manifestResults, []manifestStep) {
	var res manifestResults
	var steps []manifestStep
	total, lastID, err := db.ScanResultsStats(scanID)
	if err != nil {
		return res, steps
	}
	res.Total, res.LastID = total, lastID
	sources, err := db.ListScanResultSources(scanID)
	if err != nil {
		return res, steps
	}
	if len(modules) > 0 {
		res.ByModule = map[string]int{}
		for _, m := range modules {
			key := m.PhaseKey
			if key == "" {
				key = m.Module
			}
			n := 0
			if len(modules) == 1 {
				n = total
			} else {
				for _, f := range m.OutputFiles {
					if s, ok := sources[filepath.Base(f)]; ok && !s.Skipped {
						n += s.Rows
					}
				}
			}
			res.ByModule[key] = n
		}
	}
	if list, err := db.ListScanSteps(scanID); err == nil {
		for _, s := range list {
			ms := manifestStep{ScanStep: s}
			if src, ok := sources[s.Source]; ok && !src.Skipped {
				ms.Results = src.Rows
			}
			steps = append(steps, ms)
		}
	}
	return res, steps
}

// mcpStoredScanResults answers MCP scan_results from the scan's stored rows.
func mcpStoredScanResults(scanID, tpl string, offset, limit int) map[string]any {
	rec, err := db.GetScan(scanID)
	if err != nil || rec == nil {
		return mcpErr(fmt.Errorf("scan %s not found", scanID))
	}
	rows, err := collectParsedRows(scanID, "all", 5000)
	if err != nil {
		return mcpErr(err)
	}
	type hit struct {
		Host      string `json:"host"`
		MatchedAt string `json:"matched_at,omitempty"`
		Template  string `json:"template,omitempty"`
		Name      string `json:"name,omitempty"`
		Severity  string `json:"severity,omitempty"`
		Module    string `json:"module,omitempty"`
		File      string `json:"file,omitempty"`
		Curl      string `json:"curl,omitempty"`
	}
	str := func(m map[string]interface{}, k string) string {
		if m == nil {
			return ""
		}
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	hits := []hit{}
	total := 0
	for _, r := range rows {
		if r.Kind == swaggerEndpointsKind {
			continue // what was tested, not what was found
		}
		// The parser stores nuclei's keys with underscores (template_id).
		h := hit{
			Host:      firstNonEmpty(str(r.Raw, "host"), r.Target),
			MatchedAt: firstNonEmpty(str(r.Raw, "matched_at"), str(r.Raw, "matched-at")),
			Template:  firstNonEmpty(str(r.Raw, "template_id"), str(r.Raw, "template-id")),
			Name:      r.Finding,
			Severity:  r.Severity,
			Module:    r.Module,
			File:      r.File,
			Curl:      str(r.Raw, "curl"),
		}
		if info, ok := r.Raw["info"].(map[string]interface{}); ok {
			h.Name = firstNonEmpty(str(info, "name"), h.Name)
		}
		if tpl != "" && !strings.Contains(strings.ToLower(h.Template+" "+h.Name+" "+r.Finding), tpl) {
			continue
		}
		total++
		if total > offset && len(hits) < limit {
			hits = append(hits, h)
		}
	}
	return mcpRows(map[string]any{
		"scan_id":    scanID,
		"status":     rec.Status,
		"source":     "stored result rows (live while the scan runs)",
		"total_hits": total,
		"returned":   hits,
	}, total, offset, len(hits))
}
