package api

// What a scan left behind, over MCP: scan_results with `what`. The rows are in mcpScanResults.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	// mcpFilePart is how many bytes of a file one answer holds.
	mcpFilePart = 40000
	// mcpScanListMax is how many files, URLs, hosts or log lines one answer holds.
	mcpScanListMax = 1000
)

// mcpScanID is the scan_id argument. It becomes part of a path.
func mcpScanID(args map[string]any) (string, error) {
	id := strings.TrimSpace(mcpStrArg(args["scan_id"]))
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, " /\\") {
		return "", errors.New("scan_id required")
	}
	return id, nil
}

// mcpScanOutput answers scan_results. A member's call never gets here with a private scan
// (mcpMemberPrivateGuard).
func mcpScanOutput(role string, args map[string]any) map[string]any {
	what := strings.ToLower(strings.TrimSpace(mcpStrArg(args["what"])))
	if what == "" || what == "rows" {
		return mcpHide(role, mcpScanResults(args))
	}
	scanID, err := mcpScanID(args)
	if err != nil {
		return mcpErr(err)
	}
	if rec, err := db.GetScan(scanID); err != nil || rec == nil {
		return mcpErr(errors.New("scan not found"))
	}
	offset := argInt(args, "offset", 0)
	out := map[string]any{"scan_id": scanID}
	// list puts one part of n entries into the answer; part returns the entries from and to.
	list := func(key string, n int, part func(from, to int) any) map[string]any {
		from, to, next := mcpPart(n, offset, min(argInt(args, "limit", 100), mcpScanListMax))
		out["total"], out[key] = n, part(from, to)
		if next > 0 {
			out["next_offset"] = next
		}
		return mcpAnswer(role, out)
	}
	switch what {
	case "files":
		files, err := sortedResultFiles(scanID)
		if err != nil {
			return mcpErr(err)
		}
		// In folders of the scan are only its logs (what=logs) and where nuclei goes on.
		dir := filepath.Clean(getScanResultsDir(scanID))
		files = slices.DeleteFunc(files, func(f fileEntry) bool { return f.Source == "local" && filepath.Dir(f.LocalPath) != dir })
		for i := range files {
			files[i].LocalPath = "" // where it is on the server is nobody's business
		}
		return list("files", len(files), func(from, to int) any { return files[from:to] })
	case "file":
		part, err := mcpScanFilePart(role, scanID, strings.TrimSpace(mcpStrArg(args["file"])), int64(offset))
		if err != nil {
			return mcpErr(err)
		}
		return mcpText(mcpJSON(part))
	case "urls":
		urls := filterURLEntries(collectAllURLEntries(scanID), mcpStrArg(args["type"]), mcpStrArg(args["q"]))
		return list("urls", len(urls), func(from, to int) any { return urls[from:to] })
	case "assets":
		assets := buildAssets(scanID)
		return list("assets", len(assets), func(from, to int) any { return assets[from:to] })
	case "manifest":
		return mcpPageText(role, scanGate(apiGetScanManifest), mcpPageCall{ID: scanID})
	case "logs":
		module := firstNonEmptyStr(strings.TrimSpace(mcpStrArg(args["module"])), utils.ScanLogKey)
		out["module"] = module
		lines := phaseLogLines(scanID, module)
		return list("lines", len(lines), func(from, to int) any { return lines[from:to] })
	}
	return mcpErr(errors.New("what must be one of rows | files | file | urls | assets | manifest | logs"))
}

// mcpRows is one answer with rows of a scan: shown of total, those before offset left out.
func mcpRows(out map[string]any, total, offset, shown int) map[string]any {
	if next := offset + shown; shown > 0 && next < total {
		out["next_offset"] = next
	}
	return mcpText(mcpJSON(out))
}

// phaseLogLines is the log of one phase of a scan, or with utils.ScanLogKey the scan's own.
func phaseLogLines(scanID, phase string) []string {
	entries, _ := utils.ReadPhaseLogFile(scanID, phase)
	entries = append(entries, utils.ReadPhaseLogBuffer(scanID, phase)...)
	lines := make([]string, 0, len(entries))
	for _, e := range entries {
		lines = append(lines, fmt.Sprintf("%s %s %s", e.Timestamp.UTC().Format(time.TimeOnly), e.Level, e.Message))
	}
	return lines
}

// mcpScanFilePart is the part of a result file that starts at offset. It ends with a line
// where it can, and next_offset is where the following one starts.
func mcpScanFilePart(role, scanID, name string, offset int64) (map[string]any, error) {
	if name == "" {
		return nil, errors.New("file is required: what=files lists them")
	}
	r, size, err := openResultText(role, scanID, name)
	if err != nil {
		return nil, err
	}
	if c, ok := r.(io.Closer); ok {
		defer c.Close()
	}
	offset = min(max(offset, 0), size)
	if s, ok := r.(io.Seeker); ok {
		_, err = s.Seek(offset, io.SeekStart)
	} else {
		_, err = io.CopyN(io.Discard, r, offset)
	}
	if err != nil {
		return nil, err
	}
	part, err := io.ReadAll(io.LimitReader(r, mcpFilePart))
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(part, 0) >= 0 {
		return nil, fmt.Errorf("%s is no text: download it on the scan's page", name)
	}
	if offset+int64(len(part)) < size {
		part = cutPart(part)
	}
	out := map[string]any{"scan_id": scanID, "file": name, "size": size, "offset": offset, "text": strings.ToValidUTF8(string(part), "\uFFFD")}
	if next := offset + int64(len(part)); next < size {
		out["next_offset"], out["left"] = next, size-next
	}
	return out, nil
}

// cutPart ends a part with its last line, or within a very long line with a whole character.
func cutPart(part []byte) []byte {
	if i := bytes.LastIndexByte(part, '\n'); i > len(part)/2 {
		return part[:i+1]
	}
	for i := len(part) - 1; i > 0 && i >= len(part)-utf8.UTFMax; i-- {
		if utf8.RuneStart(part[i]) {
			if !utf8.FullRune(part[i:]) {
				return part[:i]
			}
			break
		}
	}
	return part
}

// openResultText opens a result file from the disk, else from the database. A member gets
// it with what only an admin sees hidden in the whole of it: a part that starts within a
// password would show the rest of it.
func openResultText(role, scanID, name string) (io.Reader, int64, error) {
	if role != mcpRoleAdmin {
		raw, _, err := loadFileContent(scanID, name)
		var tooLarge *resultFileTooLargeError
		switch {
		case errors.As(err, &tooLarge):
			return nil, 0, fmt.Errorf("%s has %d bytes, too many for a member's token: open it on the scan's page", name, tooLarge.Size)
		case errors.Is(err, db.ErrNoScanFile):
			return nil, 0, noResultFile(name)
		case err != nil:
			return nil, 0, err
		}
		// One odd byte, as raw answers of a server have them, must not switch the hiding off.
		text := hideInEvidence(strings.ToValidUTF8(string(raw), "\uFFFD"), memberMask())
		return strings.NewReader(text), int64(len(text)), nil
	}
	if path, info, ok := localScanResultFile(scanID, name); ok {
		f, err := os.Open(path)
		if err != nil {
			return nil, 0, err
		}
		return f, info.Size(), nil
	}
	f, err := db.OpenScanFile(scanID, name)
	if errors.Is(err, db.ErrNoScanFile) {
		return nil, 0, noResultFile(name)
	}
	if err != nil {
		return nil, 0, err
	}
	return f, f.Size, nil
}

func noResultFile(name string) error {
	return fmt.Errorf("this scan has no file %s: what=files lists them", name)
}
