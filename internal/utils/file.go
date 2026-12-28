package utils

import (
	"bytes"

	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// WriteLines writes lines to a file, one per line, and lists it with the running scan.
func WriteLines(path string, lines []string) error {
	_, err := WriteResultText(path, lines)
	return err
}

// WriteFile writes raw bytes to a file and lists it with the running scan.
func WriteFile(path string, data []byte) error {
	_, err := WriteResultBytes(path, data)
	return err
}

// WriteResultText writes text lines and returns indexed artifact metadata.
func WriteResultText(path string, lines []string) (*db.ScanArtifact, error) {
	data := strings.Join(lines, "\n")
	if len(lines) > 0 {
		data += "\n"
	}
	lineCount := 0
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			lineCount++
		}
	}
	return writeAndIndexResult(path, []byte(data), lineCount, "text/plain; charset=utf-8")
}

// WriteResultBytes writes bytes and returns indexed artifact metadata.
func WriteResultBytes(path string, data []byte) (*db.ScanArtifact, error) {
	contentType := detectContentType(path, data)
	lineCount := 0
	if isTextContent(contentType, data) {
		lineCount = countNonEmptyLines(data)
	}
	return writeAndIndexResult(path, data, lineCount, contentType)
}

// saveScanFile stores a result file in the database under its scan. The copy on
// the disk is the tools' own: it goes when a workflow cleans up behind itself.
func saveScanFile(artifact *db.ScanArtifact, content db.FileContent) error {
	if artifact.ScanID == "" {
		return nil
	}
	if r := relay.Load(); r != nil {
		r.File(artifact.LocalPath)
		return nil
	}
	artifact.Key = resultKey(artifact.LocalPath)
	return db.SaveScanFile(artifact, content)
}

// resultKey is the path of a result file from new-results/ on.
func resultKey(path string) string {
	if idx := strings.Index(path, "new-results/"); idx >= 0 {
		return path[idx:]
	}
	return strings.TrimPrefix(path, "/")
}

// IndexExistingResultFile stores and lists a result file that a tool wrote
// itself, without WriteResult*.
func IndexExistingResultFile(scanID, path string) (*db.ScanArtifact, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() || info.Size() == 0 {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	contentType := detectContentType(path, data)
	lineCount := 0
	if isTextContent(contentType, data) {
		lineCount = countNonEmptyLines(data)
	}

	artifact := &db.ScanArtifact{
		ScanID:      strings.TrimSpace(scanID),
		FileName:    filepath.Base(path),
		LocalPath:   path,
		SizeBytes:   info.Size(),
		LineCount:   lineCount,
		ContentType: contentType,
		CreatedAt:   info.ModTime().UTC(),
	}
	if err := saveScanFile(artifact, db.ContentOf(data)); err != nil {
		return nil, err
	}
	notifyResultFile(artifact.ScanID, path)
	return artifact, nil
}

func writeAndIndexResult(path string, data []byte, lineCount int, contentType string) (*db.ScanArtifact, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return nil, err
	}

	info, _ := os.Stat(path)
	size := int64(len(data))
	modified := time.Now().UTC()
	if info != nil {
		size = info.Size()
		modified = info.ModTime().UTC()
	}

	scanID := strings.TrimSpace(os.Getenv("AUTOAR_CURRENT_SCAN_ID"))
	artifact := &db.ScanArtifact{
		ScanID:      scanID,
		FileName:    filepath.Base(path),
		LocalPath:   path,
		SizeBytes:   size,
		LineCount:   lineCount,
		ContentType: contentType,
		CreatedAt:   modified,
	}

	if err := saveScanFile(artifact, db.ContentOf(data)); err != nil {
		GetLogger().Errorf("[results] %v", err)
	}

	return artifact, nil
}

func detectContentType(path string, data []byte) string {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != "" {
		if byExt := mime.TypeByExtension(ext); byExt != "" {
			return byExt
		}
	}
	if len(data) == 0 {
		return "application/octet-stream"
	}
	sniff := data
	if len(sniff) > 512 {
		sniff = sniff[:512]
	}
	return http.DetectContentType(sniff)
}

func isTextContent(contentType string, data []byte) bool {
	if strings.HasPrefix(contentType, "text/") || strings.Contains(contentType, "json") || strings.Contains(contentType, "xml") || strings.Contains(contentType, "yaml") {
		return true
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func countNonEmptyLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	lines := strings.Split(string(data), "\n")
	n := 0
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}
