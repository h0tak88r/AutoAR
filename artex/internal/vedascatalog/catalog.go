// Package vedascatalog reads index metadata from an operator-staged snapshot.
package vedascatalog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxFile = 256 * 1024
const maxEntries = 60000

var revisionPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var pathPattern = regexp.MustCompile(`^(nuclei/[0-9]{4}/[A-Za-z0-9_.-]+\.ya?ml|suricata/[0-9]{4}/[A-Za-z0-9_.-]+\.rules)$`)
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

type Entry struct {
	Source     string `json:"source"`
	Revision   string `json:"revision"`
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	ID         string `json:"template_id,omitempty"`
	Kind       string `json:"kind"`
	Severity   string `json:"source_severity,omitempty"`
	Validation string `json:"validation"`
	Duplicate  bool   `json:"duplicate_template_id,omitempty"`
}

type Page struct {
	Items []Entry `json:"items"`
	Total int     `json:"total"`
	Next  *int    `json:"next_offset,omitempty"`
}

// Read uses only a configured base directory and a full commit directory name.
// The manifest is operator-created from verified upstream bytes and ordered by path.
func Read(base, revision, query string, offset, limit int) (Page, error) {
	page := Page{Items: []Entry{}}
	if !filepath.IsAbs(base) || !revisionPattern.MatchString(revision) ||
		offset < 0 || offset > maxEntries || limit < 1 || limit > 100 || len(query) > 128 {
		return page, errors.New("expected absolute catalog root, full commit SHA and bounded query/page")
	}

	root, err := os.OpenRoot(base)
	if err != nil {
		return page, err
	}
	defer root.Close()
	info, err := root.Lstat(revision)
	if err != nil || !info.IsDir() {
		return page, errors.New("catalog revision directory unavailable")
	}
	snapshot, err := root.OpenRoot(revision)
	if err != nil {
		return page, err
	}
	defer snapshot.Close()
	marker, err := readFile(snapshot, ".revision", 64)
	if err != nil || string(marker) != revision+"\n" {
		return page, errors.New("catalog revision marker missing or incompatible")
	}
	index, err := openRegular(snapshot, "SHA256SUMS")
	if err != nil {
		return page, err
	}
	defer index.Close()

	scanner := bufio.NewScanner(index)
	scanner.Buffer(make([]byte, 4096), 4096)
	var previous string
	ids := make(map[string]int)
	query = strings.ToLower(query)
	for index := 0; scanner.Scan(); index++ {
		digest, path, ok := strings.Cut(scanner.Text(), "  ")
		if index >= maxEntries || !ok || !digestPattern.MatchString(digest) ||
			!pathPattern.MatchString(path) || len(path) > 256 || path <= previous {
			return Page{}, errors.New("invalid, unordered or oversized catalog manifest")
		}
		previous = path
		entry := inspect(snapshot, revision, path, digest)
		if entry.ID != "" {
			ids[strings.ToLower(entry.ID)]++
		}
		if !strings.Contains(strings.ToLower(path+" "+entry.ID), query) {
			continue
		}
		if page.Total >= offset && len(page.Items) < limit {
			page.Items = append(page.Items, entry)
		}
		page.Total++
	}
	if err := scanner.Err(); err != nil {
		return Page{}, err
	}
	if previous == "" {
		return Page{}, errors.New("empty catalog manifest")
	}
	for index := range page.Items {
		item := &page.Items[index]
		item.Duplicate = ids[strings.ToLower(item.ID)] > 1
	}
	if offset+len(page.Items) < page.Total {
		next := offset + len(page.Items)
		page.Next = &next
	}
	return page, nil
}

func openRegular(root *os.Root, path string) (*os.File, error) {
	// Reject symlink components even when they point inside the rooted filesystem.
	for dir := filepath.Dir(path); dir != "."; dir = filepath.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() {
			return nil, fs.ErrInvalid
		}
	}
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() {
		file.Close()
		return nil, fs.ErrInvalid
	}
	return file, nil
}

func readFile(root *os.Root, path string, limit int64) ([]byte, error) {
	file, err := openRegular(root, path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, fs.ErrInvalid
	}
	return data, err
}

func inspect(root *os.Root, revision, path, digest string) Entry {
	kind, _, _ := strings.Cut(path, "/")
	entry := Entry{
		Source: "vedas", Revision: revision, Path: path, SHA256: digest,
		Kind: kind, Validation: "unavailable",
	}
	data, err := readFile(root, path, maxFile)
	if err != nil {
		return entry
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		entry.Validation = "digest_mismatch"
		return entry
	}
	entry.Validation = "digest_verified"
	if kind != "nuclei" {
		return entry
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, extra yaml.Node
	if decoder.Decode(&doc) != nil || decoder.Decode(&extra) != io.EOF ||
		len(doc.Content) != 1 || !validYAML(doc.Content[0], 0, new(int)) {
		entry.Validation = "malformed_yaml"
		return entry
	}
	node := doc.Content[0]
	id := field(node, "id")
	if !idPattern.MatchString(id) {
		entry.Validation = "invalid_metadata"
		return entry
	}
	entry.ID = id
	if info := child(node, "info"); info != nil {
		severity := strings.ToLower(field(info, "severity"))
		switch severity {
		case "info", "low", "medium", "high", "critical", "unknown":
			entry.Severity = severity
		}
	}
	entry.Validation = "metadata_parsed"
	return entry
}

func validYAML(node *yaml.Node, depth int, count *int) bool {
	(*count)++
	if depth > 32 || *count > 8192 || node.Kind == yaml.AliasNode || node.Anchor != "" {
		return false
	}
	if node.Kind == yaml.MappingNode {
		keys := make(map[string]bool)
		for index := 0; index < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || keys[key.Value] {
				return false
			}
			keys[key.Value] = true
		}
	}
	for _, child := range node.Content {
		if !validYAML(child, depth+1, count) {
			return false
		}
	}
	return true
}

func child(node *yaml.Node, key string) *yaml.Node {
	if node.Kind == yaml.MappingNode {
		for index := 0; index < len(node.Content); index += 2 {
			if node.Content[index].Value == key {
				return node.Content[index+1]
			}
		}
	}
	return nil
}

func field(node *yaml.Node, key string) string {
	if value := child(node, key); value != nil && value.Tag == "!!str" {
		return value.Value
	}
	return ""
}
