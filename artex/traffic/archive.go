package traffic

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	archiveVersionV1 = 1
	archiveVersionV2 = 2
	// maxIndexCompressedInput leaves room for framing overhead and incompressible data.
	maxIndexCompressedInput = 2 * maxIndexBody
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID             string  `json:"id"`
	TS             int64   `json:"ts"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	URLTemplate    string  `json:"url_template"`
	URL            string  `json:"url"`
	Status         int     `json:"status"`
	ContentType    string  `json:"content_type"`
	ReqLen         int     `json:"req_len"`
	RespLen        int     `json:"resp_len"`
	ReqHead        string  `json:"req_head"`
	ReqBody        []byte  `json:"req_body,omitempty"`
	ReqBlob        string  `json:"req_blob,omitempty"`
	RespHead       string  `json:"resp_head"`
	RespBody       []byte  `json:"resp_body,omitempty"`
	RespBlob       string  `json:"resp_blob,omitempty"`
	TaskID         string  `json:"task_id,omitempty"`
	Rewritten      bool    `json:"rewritten,omitempty"`
	RewriteRuleIDs []int64 `json:"rewrite_rule_ids,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. It holds the traffic writer
// lock while reading SQLite and blobs, so each body and its index row come from
// one consistent point in time.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return 0, err
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, host := range unique {
		placeholders[i] = "?"
		args[i] = host
	}
	// Keep a single cursor even with a one-connection pool. Aggregate the
	// trace separately so multiple applied rules never duplicate large bodies.
	// No applied rows give SQL NULL, while applied hooks alone give JSON [].
	rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,e.req_len,e.resp_len,e.path,COALESCE(e.task_id,''),
  b.id IS NOT NULL, COALESCE(b.req_head,''), b.req_body, COALESCE(b.req_blob,''),
  COALESCE(b.resp_head,''), b.resp_body, COALESCE(b.resp_blob,''),
  (SELECT json_group_array(DISTINCT r.rule_id ORDER BY r.rule_id) FILTER (WHERE r.rule_id IS NOT NULL)
   FROM exchange_rewrites r WHERE r.exchange_id=e.id AND r.outcome='applied' HAVING count(*)>0)
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id
WHERE e.host IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	snapshot := ArchiveSnapshot{Version: archiveVersionV2}
	blobs := map[string]struct{}{}
	for rows.Next() {
		var item ArchiveExchange
		var legacyPath string
		var hasBody bool
		var ruleIDs sql.RawBytes
		if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
			&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath, &item.TaskID,
			&hasBody, &item.ReqHead, &item.ReqBody, &item.ReqBlob,
			&item.RespHead, &item.RespBody, &item.RespBlob, &ruleIDs); err != nil {
			return 0, err
		}
		if !hasBody {
			if strings.TrimSpace(legacyPath) == "" {
				return 0, sql.ErrNoRows
			}
			req, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "request.http"))
			if readErr != nil && !os.IsNotExist(readErr) {
				return 0, readErr
			}
			resp, readErr := os.ReadFile(filepath.Join(t.dir, legacyPath, "response.http"))
			if readErr != nil && !os.IsNotExist(readErr) {
				return 0, readErr
			}
			item.ReqHead, item.ReqBody = splitLegacyArchiveHTTP(req)
			item.RespHead, item.RespBody = splitLegacyArchiveHTTP(resp)
		}
		if ruleIDs != nil {
			item.Rewritten = true
			if err := json.Unmarshal(ruleIDs, &item.RewriteRuleIDs); err != nil {
				return 0, err
			}
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				blobs[hash] = struct{}{}
			}
		}
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	_ = rows.Close()
	// Sort the materialized entries, keeping body bytes out of SQLite's sorter.
	sort.Slice(snapshot.Exchanges, func(i, j int) bool {
		a, b := &snapshot.Exchanges[i], &snapshot.Exchanges[j]
		if a.TS != b.TS {
			return a.TS < b.TS
		}
		return a.ID < b.ID
	})
	if len(blobs) > 0 {
		snapshot.Blobs = make([]string, 0, len(blobs))
		for hash := range blobs {
			snapshot.Blobs = append(snapshot.Blobs, hash)
		}
		sort.Strings(snapshot.Blobs)
		for _, hash := range snapshot.Blobs {
			source, err := t.blobPath(hash)
			if err != nil {
				return 0, err
			}
			if err := exportArchiveBlob(source, filepath.Join(dir, "blobs"), hash); err != nil {
				return 0, err
			}
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

// Check the bytes as they are copied, before the task archive can replace hot
// storage. A valid checksum for the outer package cannot detect a damaged
// source blob, and ImportArchive would reject the package at restore time.
func exportArchiveBlob(source, dir, hash string) error {
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.CreateTemp(dir, ".blob-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(dst.Name())
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(dst, h), src)
	if err := errors.Join(copyErr, dst.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("traffic blob checksum mismatch: %s", hash)
	}
	return os.Rename(dst.Name(), filepath.Join(dir, hash+".bin"))
}

// splitLegacyArchiveHTTP mirrors splitLegacyEvidence's line-based boundary.
func splitLegacyArchiveHTTP(raw []byte) (string, []byte) {
	for start := 0; start < len(raw); {
		relEnd := bytes.IndexByte(raw[start:], '\n')
		if relEnd < 0 {
			break
		}
		end := start + relEnd + 1
		line := raw[start:end]
		if bytes.Equal(line, []byte("\n")) || bytes.Equal(line, []byte("\r\n")) {
			return string(raw[:start]), raw[end:]
		}
		start = end
	}
	return string(raw), nil
}

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
// Version 1 archives carry no rewrite provenance (imported as unrewritten).
// Version 2 archives carry per-exchange rewritten + rewrite_rule_ids and
// reconstruct minimal applied rows in exchange_rewrites (phase='archived',
// outcome='applied', rule_snapshot=NULL) so RewriteInfo and the rewritten list
// filter return the same provenance without inventing a rule snapshot. An
// archive entry without a recorded task_id stays unowned; the restoring task
// is never inferred from host membership.
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	if t == nil {
		return 0, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != archiveVersionV1 && snapshot.Version != archiveVersionV2 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	createdBlobs := make(map[string]struct{})
	committed := false
	defer func() {
		if committed {
			return
		}
		for path := range createdBlobs {
			_ = os.Remove(path)
		}
	}()
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return 0, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		source := filepath.Join(dir, "blobs", hash+".bin")
		data, err := os.ReadFile(source)
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		destination := filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin")
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			createdBlobs[destination] = struct{}{}
			if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
				return 0, err
			}
			// Write through a temp file and rename so a concurrent signal
			// scan (or a crash) never sees a partial blob under its hash.
			if err := writeBlobAtomic(filepath.Dir(destination), destination, hash, data); err != nil {
				return 0, err
			}
		}
	}
	tx, err := t.synced.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var imported int64
	for _, item := range snapshot.Exchanges {
		res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,?,?,?,?,?,?,?,?,?,'',?)`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
			item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen, item.TaskID)
		if err != nil {
			return imported, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		reqHeader, respHeader := archiveBodyHeaders(item)
		reqB, err := t.archiveBody(item.ReqBody, item.ReqBlob, reqHeader.Get("Content-Type"), createdBlobs)
		if err != nil {
			return imported, err
		}
		respB, err := t.archiveBody(item.RespBody, item.RespBlob, respHeader.Get("Content-Type"), createdBlobs)
		if err != nil {
			return imported, err
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, reqB.inline, nullIfEmpty(reqB.hash),
			item.RespHead, respB.inline, nullIfEmpty(respB.hash)); err != nil {
			return imported, err
		}
		for _, hash := range []string{reqB.hash, respB.hash} {
			if hash != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
					return imported, err
				}
			}
		}
		if snapshot.Version >= archiveVersionV2 && item.Rewritten {
			if err := insertArchivedRewriteProvenance(tx, item.ID, item.RewriteRuleIDs); err != nil {
				return imported, err
			}
		}
		if t.fts {
			reqIndex, err := t.archiveIndex(reqB, reqHeader)
			if err != nil {
				return imported, err
			}
			respIndex, err := t.archiveIndex(respB, respHeader)
			if err != nil {
				return imported, err
			}
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			content := strings.Join([]string{item.URL, item.ReqHead, reqIndex, item.RespHead, respIndex}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
				return imported, err
			}
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	committed = true
	return imported, nil
}

func archiveBodyHeaders(item ArchiveExchange) (http.Header, http.Header) {
	_, reqHeaders := parseStoredRequestHead(item.ReqHead)
	_, _, respHeaders := parseStoredResponseHead(item.RespHead)
	request := make(http.Header)
	response := make(http.Header)
	request.Set("Content-Type", findHeaderValue(reqHeaders, "Content-Type"))
	response.Set("Content-Type", findHeaderValue(respHeaders, "Content-Type"))
	for _, hdr := range reqHeaders {
		if strings.EqualFold(strings.TrimSpace(hdr.Name), "Content-Encoding") {
			request.Add("Content-Encoding", hdr.Value)
		}
	}
	for _, hdr := range respHeaders {
		if strings.EqualFold(strings.TrimSpace(hdr.Name), "Content-Encoding") {
			response.Add("Content-Encoding", hdr.Value)
		}
	}
	request.Set("Content-Type", externalContentType(parsedHeaderMap(reqHeaders)))
	// content_type is the exact response value selected at capture time. It can
	// intentionally differ from the first rendered header when duplicate header
	// spellings exist, so use it for both spill classification and FTS indexing.
	// Legacy v1 entries can leave it empty and still rely on the stored header.
	if item.ContentType != "" {
		response.Set("Content-Type", item.ContentType)
	}
	return request, response
}

func parsedHeaderMap(headers []HARHeader) map[string]string {
	flat := make(map[string]string, len(headers))
	for _, header := range headers {
		flat[header.Name] = header.Value
	}
	return flat
}

// archiveBody preserves archived previews and hashes. A large legacy inline
// body is spilled only after its exchange row wins INSERT OR IGNORE.
func (t *Traffic) archiveBody(body []byte, hash, contentType string, created map[string]struct{}) (storedBody, error) {
	if hash != "" {
		return storedBody{inline: body, hash: hash}, nil
	}
	if len(body) <= maxInlineBody {
		return t.spill(body, contentType), nil
	}
	sum := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(sum[:])
	path := filepath.Join(t.dir, "_blobs", "sha256", bodyHash[:2], bodyHash+".bin")
	_, statErr := os.Stat(path)
	newBlob := os.IsNotExist(statErr)
	stored := t.spill(body, contentType)
	if stored.hash == "" {
		if newBlob {
			created[path] = struct{}{}
		}
		return storedBody{}, fmt.Errorf("failed to spill archived traffic body %s", bodyHash)
	}
	if newBlob {
		created[path] = struct{}{}
	}
	return stored, nil
}

// archiveIndex mirrors writeViews: spill supplies raw text, while indexBody
// replaces it when Content-Encoding can be decoded. Compressed input and
// decoded output are independently capped.
// Missing or invalid unlisted blobs keep the historical preview-only index
// behavior; errors opening or reading a found blob abort.
func (t *Traffic) archiveIndex(body storedBody, header http.Header) (string, error) {
	raw := body.inline
	if body.hash != "" {
		hash := strings.ToLower(strings.TrimSpace(body.hash))
		if !blobHashRe.MatchString(hash) {
			return string(body.inline), nil
		}
		path, err := t.blobPath(body.hash)
		if err != nil {
			return string(body.inline), nil
		}
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return archiveIndexBlob(f, header)
	}
	text := ""
	if !isBinaryBody(header.Get("Content-Type"), raw) {
		text = string(clipBytes(raw, maxIndexBody))
	}
	if decoded, ok := indexBody(header, raw); ok {
		text = decoded
	}
	return text, nil
}

func archiveIndexBlob(blob io.ReadSeeker, header http.Header) (string, error) {
	if archiveIndexDecodes(header) {
		if decoded, ok := indexBodyReader(header, io.LimitReader(blob, int64(maxIndexCompressedInput))); ok {
			return decoded, nil
		}
		if _, err := blob.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(blob, int64(maxIndexBody)))
	if err != nil {
		return "", err
	}
	text := ""
	if !isBinaryBody(header.Get("Content-Type"), raw) {
		text = string(raw)
	}
	return text, nil
}

func archiveIndexDecodes(header http.Header) bool {
	if isBinaryBody(header.Get("Content-Type"), nil) {
		return false
	}
	enc, ok := singleContentEncoding(header)
	if !ok {
		return false
	}
	switch enc {
	case "gzip", "x-gzip", "deflate", "br", "zstd":
		return true
	default:
		return false
	}
}

// insertArchivedRewriteProvenance writes minimal applied rows so RewriteInfo
// and the traffic list's rewritten flag/filter return the exact archived
// provenance without fabricating a rule snapshot or request/response phase.
func insertArchivedRewriteProvenance(tx *sql.Tx, exchangeID string, ruleIDs []int64) error {
	ids := normalizeArchiveRuleIDs(ruleIDs)
	if len(ids) == 0 {
		_, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,0,'archived',NULL,'applied','archived')`, exchangeID)
		return err
	}
	for seq, rid := range ids {
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,?,'archived',?,'applied','archived')`, exchangeID, seq, rid); err != nil {
			return err
		}
	}
	return nil
}

func normalizeArchiveRuleIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}
