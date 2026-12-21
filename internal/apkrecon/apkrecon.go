// Package apkrecon is a thin, static APK recon extractor for the hunt agent.
//
// It reuses the analysis MODEL of the browser-only APK auditor shipped at
// internal/api/ui/apkauditor (engine.js): the same binary-AndroidManifest
// (AXML) parse, the same exported-component inference, the same intent-filter /
// deep-link shape, the same dangerous-permission set, the same named
// secret-pattern families, and the same dex string-pool read. That engine runs
// only in a sandboxed browser worker (JSZip + crypto.subtle), so it cannot be
// called from Go; this package re-implements the static-extraction subset in
// pure Go — manifest, permissions, exported components, deep-link handlers,
// embedded URLs and embedded secrets — over an unzip + parse, with NO device
// automation and NO live ADB (that is a follow-up). The APK is treated as
// untrusted data end to end: nothing in it is executed, and secret-looking
// values are redacted (prefix + length) before they leave this package.
package apkrecon

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Limits keep a hostile/huge APK from exhausting memory or time. They mirror
// the browser engine's own caps (dex string cap, per-file scan cap).
const (
	maxAPKSize        = 400 << 20 // 400 MiB zip payload
	maxEntrySize      = 64 << 20  // 64 MiB per decompressed entry
	maxTextFiles      = 400       // text resource files scanned for URLs/secrets
	maxTextFileScan   = 2 << 20   // 2 MiB scanned per text file
	maxDexFiles       = 12        // classes*.dex parsed for their string pool
	maxDexStrings     = 60000     // strings read per dex (engine caps at 50000)
	maxContentScan    = 300000    // chars scanned per content blob (engine parity)
	maxSecretPerRule  = 40        // matches kept per secret rule
	maxEndpoints      = 400       // unique URLs reported
	maxSecretsTotal   = 400       // redacted secrets reported
	maxDeepLinks      = 300       // deep-link rows reported
	containerMaxDepth = 1         // XAPK/APKM → base.apk (one level)
)

// Component is one declared app component (activity / service / receiver /
// provider) with the fields that decide whether another app can reach it.
type Component struct {
	Type            string         `json:"type"`
	Name            string         `json:"name"`
	Exported        bool           `json:"exported"`
	Permission      string         `json:"permission,omitempty"`
	ReadPermission  string         `json:"read_permission,omitempty"`
	WritePermission string         `json:"write_permission,omitempty"`
	LaunchMode      string         `json:"launch_mode,omitempty"`
	TaskAffinity    string         `json:"task_affinity,omitempty"`
	Authorities     string         `json:"authorities,omitempty"`     // provider only
	GrantURIPerms   bool           `json:"grant_uri_perms,omitempty"` // provider only
	IntentFilters   []IntentFilter `json:"intent_filters,omitempty"`
}

// IntentFilter is one <intent-filter> of a component.
type IntentFilter struct {
	Actions    []string     `json:"actions,omitempty"`
	Categories []string     `json:"categories,omitempty"`
	Data       []IntentData `json:"data,omitempty"`
}

// IntentData is one <data> element of an intent-filter.
type IntentData struct {
	Scheme      string `json:"scheme,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        string `json:"port,omitempty"`
	Path        string `json:"path,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	PathPattern string `json:"path_pattern,omitempty"`
	MimeType    string `json:"mime_type,omitempty"`
}

// DeepLink is a flattened deep-link handler: which exported-or-not component
// receives it, and the scheme/host/path that reaches it. Custom schemes and
// http/https App Links both appear here.
type DeepLink struct {
	Component  string `json:"component"`
	Exported   bool   `json:"exported"`
	Permission string `json:"permission,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Path       string `json:"path,omitempty"`
	MimeType   string `json:"mime_type,omitempty"`
}

// Secret is one embedded secret match, REDACTED. The raw value never leaves
// this package — only a short prefix and the length are kept.
type Secret struct {
	Rule     string `json:"rule"`     // rule id, e.g. "google_api_key"
	Name     string `json:"name"`     // human label
	File     string `json:"file"`     // zip entry it was found in
	Redacted string `json:"redacted"` // prefix + length, e.g. "AIza…[len=39]"
}

// Components groups the four component kinds.
type Components struct {
	Activities []Component `json:"activities"`
	Services   []Component `json:"services"`
	Receivers  []Component `json:"receivers"`
	Providers  []Component `json:"providers"`
}

// Result is the structured static-recon summary the hunt agent consumes.
type Result struct {
	FileName             string     `json:"file_name"`
	FileSize             int64      `json:"file_size"`
	SHA256               string     `json:"sha256"`
	ContainerFormat      string     `json:"container_format,omitempty"` // xapk/apkm/apks when unwrapped
	PackageName          string     `json:"package_name"`
	VersionName          string     `json:"version_name,omitempty"`
	VersionCode          string     `json:"version_code,omitempty"`
	MinSDK               int        `json:"min_sdk,omitempty"`
	TargetSDK            int        `json:"target_sdk,omitempty"`
	AppLabel             string     `json:"app_label,omitempty"`
	MainActivity         string     `json:"main_activity,omitempty"`
	Debuggable           bool       `json:"debuggable"`
	AllowBackup          bool       `json:"allow_backup"`
	NetworkSecurityConf  string     `json:"network_security_config,omitempty"`
	UsesCleartextTraffic *bool      `json:"uses_cleartext_traffic,omitempty"`
	Permissions          []string   `json:"permissions"`
	DangerousPermissions []string   `json:"dangerous_permissions"`
	Components           Components `json:"components"`
	ExportedComponents   int        `json:"exported_components"`
	DeepLinks            []DeepLink `json:"deep_links"`
	Endpoints            []string   `json:"endpoints"`
	Secrets              []Secret   `json:"secrets"`
	DexFiles             int        `json:"dex_files"`
	NativeLibs           []string   `json:"native_libs,omitempty"`
	Warnings             []string   `json:"warnings,omitempty"`
}

// dangerousPerms mirrors engine.js DANGEROUS_PERMS (short names, without the
// android.permission. prefix).
var dangerousPerms = map[string]bool{
	"READ_CONTACTS": true, "WRITE_CONTACTS": true, "GET_ACCOUNTS": true,
	"READ_CALL_LOG": true, "WRITE_CALL_LOG": true, "PROCESS_OUTGOING_CALLS": true,
	"READ_CALENDAR": true, "WRITE_CALENDAR": true, "CAMERA": true, "RECORD_AUDIO": true,
	"READ_SMS": true, "RECEIVE_SMS": true, "SEND_SMS": true,
	"READ_PHONE_STATE": true, "READ_PHONE_NUMBERS": true, "CALL_PHONE": true,
	"ACCESS_FINE_LOCATION": true, "ACCESS_COARSE_LOCATION": true, "ACCESS_BACKGROUND_LOCATION": true,
	"BODY_SENSORS": true, "ACTIVITY_RECOGNITION": true,
	"READ_EXTERNAL_STORAGE": true, "WRITE_EXTERNAL_STORAGE": true,
	"BLUETOOTH_CONNECT": true, "BLUETOOTH_SCAN": true, "BLUETOOTH_ADVERTISE": true,
	"READ_MEDIA_IMAGES": true, "READ_MEDIA_VIDEO": true, "READ_MEDIA_AUDIO": true,
}

// Analyze statically analyzes an APK (or an XAPK/APKM/APKS container holding a
// base APK) given its raw bytes and original file name. It never executes the
// APK. An error is returned only when the bytes are not a readable zip or hold
// no AndroidManifest.xml; per-section parse problems are recorded in
// Result.Warnings so the caller still gets what was extracted.
func Analyze(data []byte, fileName string) (*Result, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty APK")
	}
	if len(data) > maxAPKSize {
		return nil, fmt.Errorf("APK too large (%d bytes; limit %d)", len(data), maxAPKSize)
	}
	sum := sha256.Sum256(data)
	res := &Result{
		FileName: fileName,
		FileSize: int64(len(data)),
		SHA256:   hex.EncodeToString(sum[:]),
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("not a readable zip/APK: %w", err)
	}

	// Unwrap a split/bundle container (XAPK/APKM/APKS): no manifest at the root,
	// but a base.apk / standalone .apk entry inside. One level deep.
	if !zipHasEntry(zr, "AndroidManifest.xml") {
		if inner, name, format, ok := unwrapContainer(zr); ok {
			res.ContainerFormat = format
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("detected %s container — analyzed the base APK inside it: %s", format, name))
			innerRes, innerErr := Analyze(inner, name)
			if innerErr != nil {
				return nil, innerErr
			}
			innerRes.FileName = fileName
			innerRes.FileSize = int64(len(data))
			innerRes.SHA256 = res.SHA256
			innerRes.ContainerFormat = format
			innerRes.Warnings = append(res.Warnings, innerRes.Warnings...)
			return innerRes, nil
		}
	}

	// ── AndroidManifest.xml (binary AXML) ──────────────────────────────────
	mfBytes, ok := readZipEntry(zr, "AndroidManifest.xml")
	if !ok {
		return nil, fmt.Errorf("no AndroidManifest.xml in APK")
	}
	manifest := parseAXML(mfBytes)
	if manifest == nil {
		return nil, fmt.Errorf("AndroidManifest.xml could not be parsed as binary XML")
	}
	extractManifest(res, manifest)

	// Text that URL/secret extraction scans: the rendered manifest plus text
	// resource/asset files plus every dex string pool.
	scanBlobs := []scanBlob{{file: "AndroidManifest.xml", text: axmlToString(manifest)}}

	var nativeLibs []string
	var dexNames, textCandidates []string
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := f.Name
		lower := strings.ToLower(name)
		ext := extOf(lower)
		switch {
		case ext == "dex":
			dexNames = append(dexNames, name)
		case ext == "so":
			nativeLibs = append(nativeLibs, name)
		case isTextExt(ext) && !strings.HasPrefix(name, "META-INF/"):
			textCandidates = append(textCandidates, name)
		}
	}
	sort.Strings(nativeLibs)
	res.NativeLibs = nativeLibs

	// ── dex string pools (classes*.dex) ────────────────────────────────────
	sort.Strings(dexNames)
	if len(dexNames) > maxDexFiles {
		dexNames = dexNames[:maxDexFiles]
	}
	res.DexFiles = len(dexNames)
	for _, name := range dexNames {
		db, ok := readZipEntry(zr, name)
		if !ok {
			res.Warnings = append(res.Warnings, "could not read "+name)
			continue
		}
		strs := dexStrings(db)
		scanBlobs = append(scanBlobs, scanBlob{file: name, text: strings.Join(strs, "\n")})
	}

	// ── text resource / asset files ────────────────────────────────────────
	textCandidates = prioritizeTextFiles(textCandidates)
	if len(textCandidates) > maxTextFiles {
		textCandidates = textCandidates[:maxTextFiles]
	}
	for _, name := range textCandidates {
		raw, ok := readZipEntry(zr, name)
		if !ok {
			continue
		}
		text := decodeTextEntry(name, raw)
		scanBlobs = append(scanBlobs, scanBlob{file: name, text: text})
	}

	// ── embedded URLs + secrets ─────────────────────────────────────────────
	res.Endpoints = extractEndpoints(scanBlobs)
	res.Secrets = extractSecrets(scanBlobs)

	return res, nil
}

// scanBlob is one named chunk of text URL/secret extraction scans.
type scanBlob struct {
	file string
	text string
}

// extractManifest fills the manifest-derived fields of res, mirroring
// engine.js extractManifestInfo.
func extractManifest(res *Result, m *axmlNode) {
	res.PackageName = attrStr(m, "package")
	res.VersionName = attrStr(m, "versionName")
	res.VersionCode = attrStr(m, "versionCode")
	if sdk := findFirst(m, "uses-sdk"); sdk != nil {
		res.MinSDK = attrInt(sdk, "minSdkVersion")
		res.TargetSDK = attrInt(sdk, "targetSdkVersion")
	}

	seenPerm := map[string]bool{}
	for _, p := range findAll(m, "uses-permission") {
		name := strings.TrimPrefix(attrStr(p, "name"), "android.permission.")
		if name == "" || seenPerm[name] {
			continue
		}
		seenPerm[name] = true
		res.Permissions = append(res.Permissions, name)
		if dangerousPerms[name] {
			res.DangerousPermissions = append(res.DangerousPermissions, name)
		}
	}
	if res.Permissions == nil {
		res.Permissions = []string{}
	}
	if res.DangerousPermissions == nil {
		res.DangerousPermissions = []string{}
	}

	app := findFirst(m, "application")
	if app == nil {
		return
	}
	res.AppLabel = attrStr(app, "label")
	res.Debuggable = attrTruthy(app, "debuggable")
	res.AllowBackup = attrTruthy(app, "allowBackup")
	res.NetworkSecurityConf = attrStr(app, "networkSecurityConfig")
	if _, ok := app.attribs["usesCleartextTraffic"]; ok {
		v := attrTruthy(app, "usesCleartextTraffic")
		res.UsesCleartextTraffic = &v
	}

	res.Components.Activities = collectComponents(app, "activity", "activity")
	res.Components.Activities = append(res.Components.Activities, collectComponents(app, "activity-alias", "activity")...)
	res.Components.Services = collectComponents(app, "service", "service")
	res.Components.Receivers = collectComponents(app, "receiver", "receiver")
	res.Components.Providers = collectComponents(app, "provider", "provider")

	// Main launcher activity.
	for _, a := range res.Components.Activities {
		for _, f := range a.IntentFilters {
			if contains(f.Actions, "android.intent.action.MAIN") &&
				contains(f.Categories, "android.intent.category.LAUNCHER") {
				res.MainActivity = a.Name
				break
			}
		}
		if res.MainActivity != "" {
			break
		}
	}

	// Exported count + deep links.
	all := append(append(append(append([]Component{},
		res.Components.Activities...), res.Components.Services...),
		res.Components.Receivers...), res.Components.Providers...)
	for _, c := range all {
		if c.Exported {
			res.ExportedComponents++
		}
		for _, f := range c.IntentFilters {
			for _, d := range f.Data {
				if d.Scheme == "" && d.MimeType == "" {
					continue
				}
				if len(res.DeepLinks) >= maxDeepLinks {
					break
				}
				res.DeepLinks = append(res.DeepLinks, DeepLink{
					Component:  c.Name,
					Exported:   c.Exported,
					Permission: c.Permission,
					Scheme:     d.Scheme,
					Host:       d.Host,
					Path:       firstNonEmpty(d.Path, d.PathPrefix, d.PathPattern),
					MimeType:   d.MimeType,
				})
			}
		}
	}
	if res.DeepLinks == nil {
		res.DeepLinks = []DeepLink{}
	}
}

// collectComponents mirrors engine.js mkComp: exported is true when
// android:exported="true", or when it is absent AND the component declares at
// least one intent-filter (Android's implicit-export rule).
func collectComponents(app *axmlNode, tag, typ string) []Component {
	var out []Component
	for _, e := range findAll(app, tag) {
		filters := collectFilters(e)
		_, hasExported := e.attribs["exported"]
		exported := attrTruthy(e, "exported") || (!hasExported && len(filters) > 0)
		c := Component{
			Type:            typ,
			Name:            attrStr(e, "name"),
			Exported:        exported,
			Permission:      attrStr(e, "permission"),
			ReadPermission:  attrStr(e, "readPermission"),
			WritePermission: attrStr(e, "writePermission"),
			LaunchMode:      attrStr(e, "launchMode"),
			TaskAffinity:    attrStr(e, "taskAffinity"),
			IntentFilters:   filters,
		}
		if typ == "provider" {
			c.Authorities = attrStr(e, "authorities")
			c.GrantURIPerms = attrTruthy(e, "grantUriPermissions")
		}
		out = append(out, c)
	}
	if out == nil {
		out = []Component{}
	}
	return out
}

func collectFilters(e *axmlNode) []IntentFilter {
	var filters []IntentFilter
	for _, filt := range e.Children {
		if filt.Tag != "intent-filter" {
			continue
		}
		f := IntentFilter{}
		for _, c := range filt.Children {
			switch c.Tag {
			case "action":
				if n := attrStr(c, "name"); n != "" {
					f.Actions = append(f.Actions, n)
				}
			case "category":
				if n := attrStr(c, "name"); n != "" {
					f.Categories = append(f.Categories, n)
				}
			case "data":
				f.Data = append(f.Data, IntentData{
					Scheme:      attrStr(c, "scheme"),
					Host:        attrStr(c, "host"),
					Port:        attrStr(c, "port"),
					Path:        attrStr(c, "path"),
					PathPrefix:  attrStr(c, "pathPrefix"),
					PathPattern: attrStr(c, "pathPattern"),
					MimeType:    attrStr(c, "mimeType"),
				})
			}
		}
		filters = append(filters, f)
	}
	return filters
}

// ── container unwrap (XAPK / APKM / APKS) ──────────────────────────────────

func unwrapContainer(zr *zip.Reader) (inner []byte, name, format string, ok bool) {
	var bestName string
	var bestSize uint64
	for _, f := range zr.File {
		lower := strings.ToLower(f.Name)
		if extOf(lower) != "apk" {
			continue
		}
		// Prefer base.apk; otherwise the largest apk (the standalone base).
		if strings.HasSuffix(lower, "base.apk") {
			bestName = f.Name
			bestSize = 1 << 63
			break
		}
		if f.UncompressedSize64 > bestSize {
			bestName, bestSize = f.Name, f.UncompressedSize64
		}
	}
	if bestName == "" {
		return nil, "", "", false
	}
	data, got := readZipEntry(zr, bestName)
	if !got {
		return nil, "", "", false
	}
	return data, bestName, containerFormatName(zr), true
}

func containerFormatName(zr *zip.Reader) string {
	for _, f := range zr.File {
		switch strings.ToLower(f.Name) {
		case "manifest.json":
			return "xapk"
		case "info.json":
			return "apkm"
		}
	}
	return "apk-container"
}

// ── zip helpers ────────────────────────────────────────────────────────────

func zipHasEntry(zr *zip.Reader, name string) bool {
	for _, f := range zr.File {
		if f.Name == name {
			return true
		}
	}
	return false
}

func readZipEntry(zr *zip.Reader, name string) ([]byte, bool) {
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, false
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize+1))
		if err != nil || int64(len(data)) > maxEntrySize {
			return nil, false
		}
		return data, true
	}
	return nil, false
}

// ── small generic helpers ──────────────────────────────────────────────────

func extOf(name string) string {
	if i := strings.LastIndex(name, "."); i >= 0 {
		return name[i+1:]
	}
	return ""
}

func isTextExt(ext string) bool {
	switch ext {
	case "xml", "json", "properties", "yaml", "yml", "js", "html", "txt", "ini", "cfg", "conf", "config", "pem", "env":
		return true
	}
	return false
}

// prioritizeTextFiles puts res/values*.xml, res/xml/*.xml and assets configs
// first, matching the browser engine's scan order.
func prioritizeTextFiles(files []string) []string {
	priority := func(name string) bool {
		l := strings.ToLower(name)
		return strings.HasPrefix(l, "res/values") && strings.HasSuffix(l, ".xml") ||
			strings.HasPrefix(l, "res/xml/") && strings.HasSuffix(l, ".xml") ||
			strings.HasPrefix(l, "assets/")
	}
	var head, tail []string
	for _, f := range files {
		if priority(f) {
			head = append(head, f)
		} else {
			tail = append(tail, f)
		}
	}
	sort.Strings(head)
	sort.Strings(tail)
	return append(head, tail...)
}

// decodeTextEntry returns readable text for a zip entry; a binary-AXML .xml
// (compiled res/xml) is parsed and rendered, everything else is treated as
// UTF-8.
func decodeTextEntry(name string, raw []byte) string {
	if strings.HasSuffix(strings.ToLower(name), ".xml") &&
		len(raw) > 4 && raw[0] == 0x03 && raw[1] == 0x00 {
		if node := parseAXML(raw); node != nil {
			return axmlToString(node)
		}
	}
	if len(raw) > maxTextFileScan {
		raw = raw[:maxTextFileScan]
	}
	return string(raw)
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func parseIntLoose(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	// strconv.ParseInt with base 0 auto-detects the 0x prefix (parity with the
	// browser engine's parseInt, which also reads 0x SDK values).
	n, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		return 0, false
	}
	return int(n), true
}
