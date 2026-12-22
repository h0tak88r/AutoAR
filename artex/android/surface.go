// Package android extracts a deterministic, network-free view of an Android
// application package: manifest components and deep links, storage and
// transport flags, embedded endpoints and secrets, and bundled native
// libraries. It never executes package code and makes no network connections.
package android

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

// SchemaVersion identifies the JSON document emitted by this package.
const SchemaVersion = "artex.android_surface.v1"

const (
	maxManifestBytes       = 8 << 20
	maxNSCBytes            = 2 << 20
	maxDexBytes            = 48 << 20
	maxArscBytes           = 32 << 20
	maxAssetBytes          = 8 << 20
	maxTotalAssetScanBytes = 32 << 20
	maxNativeLibBytes      = 512 << 20
	maxAssetsListed        = 200
	maxScanEntry           = 4000
)

// APKInfo identifies the inspected package.
type APKInfo struct {
	Path   string `json:"path,omitempty"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// AppInfo carries the top-level manifest facts.
type AppInfo struct {
	Package            string `json:"package"`
	VersionName        string `json:"version_name,omitempty"`
	VersionCode        string `json:"version_code,omitempty"`
	MinSDK             string `json:"min_sdk,omitempty"`
	TargetSDK          string `json:"target_sdk,omitempty"`
	Label              string `json:"label,omitempty"`
	Debuggable         *bool  `json:"debuggable,omitempty"`
	AllowBackup        *bool  `json:"allow_backup,omitempty"`
	UsesCleartext      *bool  `json:"uses_cleartext_traffic,omitempty"`
	TestOnly           *bool  `json:"test_only,omitempty"`
	NetworkSecurityRef string `json:"network_security_config_ref,omitempty"`

	// Identity, task and backup attributes. TaskAffinity is set, possibly to an
	// empty string, only when the manifest declares it. FullBackupContent and
	// DataExtractionRules hold the raw attribute: a boolean, or a resource
	// reference this package does not resolve.
	SharedUserID        string  `json:"shared_user_id,omitempty"`
	TaskAffinity        *string `json:"task_affinity,omitempty"`
	FullBackupContent   string  `json:"full_backup_content,omitempty"`
	DataExtractionRules string  `json:"data_extraction_rules,omitempty"`
	FullBackupOnly      *bool   `json:"full_backup_only,omitempty"`
	BackupAgent         string  `json:"backup_agent,omitempty"`
}

// DataSpec is one <data> element of an intent filter.
type DataSpec struct {
	Scheme      string `json:"scheme,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        string `json:"port,omitempty"`
	Path        string `json:"path,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	PathPattern string `json:"path_pattern,omitempty"`
	MIMEType    string `json:"mime_type,omitempty"`
}

// IntentFilter is one component intent filter (actions, categories, data).
type IntentFilter struct {
	Actions    []string   `json:"actions,omitempty"`
	Categories []string   `json:"categories,omitempty"`
	Data       []DataSpec `json:"data,omitempty"`

	// AutoVerify is the filter's request for App Link verification. WebLink is
	// true for a VIEW and BROWSABLE filter on http or https: such a filter is a
	// verified App Link only when AutoVerify is true.
	AutoVerify *bool `json:"auto_verify,omitempty"`
	WebLink    bool  `json:"web_link,omitempty"`
}

// Component is an exported or internal Android component declared in the
// manifest. Exported is the explicit declaration when present;
// ExportedEffective applies Android's legacy default (an intent filter makes
// the component exported) when exported is not declared.
type Component struct {
	Type              string         `json:"type"`
	Name              string         `json:"name"`
	Exported          *bool          `json:"exported,omitempty"`
	ExportedEffective bool           `json:"exported_effective"`
	HasIntentFilter   bool           `json:"has_intent_filter"`
	Permission        string         `json:"permission,omitempty"`
	ReadPermission    string         `json:"read_permission,omitempty"`
	WritePermission   string         `json:"write_permission,omitempty"`
	Authorities       []string       `json:"authorities,omitempty"`
	IntentFilters     []IntentFilter `json:"intent_filters,omitempty"`

	// Task attributes of activities, URI grant settings of providers, and the
	// relevant meta-data of the component.
	TaskAffinity        *string          `json:"task_affinity,omitempty"`
	LaunchMode          string           `json:"launch_mode,omitempty"`
	GrantURIPermissions *bool            `json:"grant_uri_permissions,omitempty"`
	URIGrantPaths       []PathSpec       `json:"uri_grant_paths,omitempty"`
	PathPermissions     []PathPermission `json:"path_permissions,omitempty"`
	MetaData            []MetaData       `json:"meta_data,omitempty"`
	FactsTruncated      bool             `json:"facts_truncated,omitempty"`
}

// DomainConfig is one <domain-config> in a network security configuration.
type DomainConfig struct {
	Domain    string `json:"domain"`
	Cleartext *bool  `json:"cleartext,omitempty"`
}

// NetworkSecurityConfig summarizes one res/xml network security config.
type NetworkSecurityConfig struct {
	File                string         `json:"file"`
	BaseCleartext       *bool          `json:"base_cleartext,omitempty"`
	TrustUserCerts      bool           `json:"trust_user_certs,omitempty"`
	DebugTrustUserCerts bool           `json:"debug_trust_user_certs,omitempty"`
	Domains             []DomainConfig `json:"domains,omitempty"`
	Pins                []string       `json:"pins,omitempty"`
}

// HostRef is a host discovered in the package with the files that mention it.
type HostRef struct {
	Host       string   `json:"host"`
	ThirdParty bool     `json:"third_party,omitempty"`
	Sources    []string `json:"sources"`
}

// SecretRef is a high-confidence credential pattern found in the package. Raw
// values are never emitted; Preview and SHA256 identify the match safely.
type SecretRef struct {
	Kind    string   `json:"kind"`
	Preview string   `json:"preview"`
	SHA256  string   `json:"sha256"`
	Sources []string `json:"sources"`
}

// FileRef identifies a bundled file.
type FileRef struct {
	Path   string `json:"path"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

// Surface is the complete deterministic static view of one APK.
type Surface struct {
	Schema          string                  `json:"schema"`
	APK             APKInfo                 `json:"apk"`
	App             AppInfo                 `json:"app"`
	Permissions     []string                `json:"permissions"`
	Components      []Component             `json:"components"`
	CustomPerms     []CustomPermission      `json:"custom_permissions,omitempty"`
	ProviderPaths   []ProviderPathsFile     `json:"provider_paths,omitempty"`
	BackupRules     []BackupRulesFile       `json:"backup_rules,omitempty"`
	MetaData        []MetaData              `json:"meta_data,omitempty"`
	Signing         *SigningInfo            `json:"signing,omitempty"`
	Frameworks      []Framework             `json:"frameworks,omitempty"`
	Splits          *SplitSet               `json:"splits,omitempty"`
	Truncated       []string                `json:"truncated,omitempty"`
	NetworkSecurity []NetworkSecurityConfig `json:"network_security_config,omitempty"`
	URLs            []string                `json:"urls"`
	Hosts           []HostRef               `json:"hosts"`
	Secrets         []SecretRef             `json:"secrets"`
	NativeLibs      []FileRef               `json:"native_libs"`
	Assets          []string                `json:"assets,omitempty"`
	CodeAnchors     *CodeAnchors            `json:"code_anchors,omitempty"`
}

var (
	urlPattern     = regexp.MustCompile(`(?i)https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+`)
	secretPatterns = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"google_api_key", regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`)},
		{"aws_access_key_id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
		{"private_key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
		{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
		{"slack_token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
		{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`)},
		{"stripe_live_key", regexp.MustCompile(`sk_live_[0-9A-Za-z]{24,}`)},
	}
)

// ParseAPK reads the APK at apkPath and returns its static surface. It only
// reads the file and opens its zip directory; it never runs code from it and
// makes no network calls. An archive of split APKs (no manifest of its own,
// .apk entries inside) is read member by member and merged into one surface.
func ParseAPK(apkPath string) (*Surface, error) {
	return parseAPKFile(apkPath, true)
}

// parseAPKFile is ParseAPK with the split archive handling made optional, so a
// member of an archive is never searched for archives of its own.
func parseAPKFile(apkPath string, allowArchive bool) (*Surface, error) {
	stat, err := os.Stat(apkPath)
	if err != nil {
		return nil, fmt.Errorf("stat apk: %w", err)
	}
	sum, err := fileSHA256(apkPath)
	if err != nil {
		return nil, fmt.Errorf("hash apk: %w", err)
	}
	zr, err := zip.OpenReader(apkPath)
	if err != nil {
		return nil, fmt.Errorf("open apk: %w", err)
	}
	defer zr.Close()

	files := make(map[string]*zip.File, len(zr.File))
	duplicateDex := map[string]int{}
	for _, zf := range zr.File {
		if _, seen := files[zf.Name]; seen && isDexName(zf.Name) {
			duplicateDex[zf.Name]++
		}
		files[zf.Name] = zf
	}
	manifestFile, ok := files["AndroidManifest.xml"]
	if !ok {
		if members := nestedAPKNames(files); allowArchive && len(members) > 0 {
			return parseSplitArchive(apkPath, stat.Size(), sum, files, members)
		}
		return nil, fmt.Errorf("apk has no AndroidManifest.xml")
	}
	manifestData, err := readZipFile(manifestFile, maxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("read AndroidManifest.xml: %w", err)
	}
	root, err := parseXMLDocument(manifestData)
	if err != nil {
		return nil, fmt.Errorf("parse AndroidManifest.xml: %w", err)
	}
	if !strings.EqualFold(root.Tag, "manifest") {
		return nil, fmt.Errorf("AndroidManifest.xml root is %q, want manifest", root.Tag)
	}

	s := &Surface{
		Schema:      SchemaVersion,
		APK:         APKInfo{Path: apkPath, SHA256: sum, Size: stat.Size()},
		Permissions: []string{},
		Components:  []Component{},
		URLs:        []string{},
		Hosts:       []HostRef{},
		Secrets:     []SecretRef{},
		NativeLibs:  []FileRef{},
	}
	s.applyManifest(root)
	anchors := newCodeAnchorScan()
	if len(duplicateDex) > 0 {
		names := make([]string, 0, len(duplicateDex))
		for name := range duplicateDex {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for i := 0; i < duplicateDex[name]; i++ {
				anchors.skip(name, "duplicate entry in the archive; only the last entry is scanned")
			}
		}
	}

	var assetNames []string
	hostSources := map[string]map[string]struct{}{}
	urlSet := map[string]struct{}{}
	secretSets := make([]map[string]map[string]struct{}, len(secretPatterns))
	for i := range secretSets {
		secretSets[i] = map[string]map[string]struct{}{}
	}
	secretPreviews := make([]map[string]string, len(secretPatterns))
	for i := range secretPreviews {
		secretPreviews[i] = map[string]string{}
	}
	noteHost := func(host, source string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return
		}
		if hostSources[host] == nil {
			hostSources[host] = map[string]struct{}{}
		}
		hostSources[host][source] = struct{}{}
	}
	noteURL := func(raw, source string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return
		}
		urlSet[raw] = struct{}{}
		noteHost(host, source)
	}

	fileNames := make([]string, 0, len(files))
	for name := range files {
		fileNames = append(fileNames, name)
	}
	sort.Strings(fileNames)
	s.Signing = inspectSigning(apkPath, files)
	s.Frameworks = detectFrameworks(files, fileNames)

	var totalAssetScanBytes int64
	for _, name := range fileNames {
		zf := files[name]
		switch {
		case strings.HasPrefix(name, "res/xml/") && strings.HasSuffix(strings.ToLower(name), ".xml"):
			data, err := readZipFile(zf, maxNSCBytes)
			if err != nil {
				continue
			}
			nsc, ok := parseNetworkSecurityConfig(name, data)
			if ok {
				s.NetworkSecurity = append(s.NetworkSecurity, nsc)
				for _, dc := range nsc.Domains {
					noteHost(dc.Domain, name)
				}
			} else {
				s.applyResourceXML(name, data)
			}
		case isDexName(name):
			over := zf.UncompressedSize64 > uint64(maxDexBytes)
			data, err := readZipFile(zf, maxDexBytes+1)
			if over || int64(len(data)) > maxDexBytes {
				if int64(len(data)) > maxDexBytes {
					data = data[:maxDexBytes]
				}
				if len(data) > 0 {
					scanText(data, name, noteURL, secretSets, secretPreviews)
				}
				anchors.overLimit(name)
				continue
			}
			if err != nil {
				anchors.unreadable(name)
				continue
			}
			scanText(data, name, noteURL, secretSets, secretPreviews)
			anchors.scan(name, data)
		case name == "resources.arsc":
			data, err := readZipFile(zf, maxArscBytes)
			if err != nil {
				continue
			}
			scanText(data, name, noteURL, secretSets, secretPreviews)
		case strings.HasPrefix(name, "assets/"):
			assetNames = append(assetNames, name)
			if isBinaryAssetExt(name) || totalAssetScanBytes >= maxTotalAssetScanBytes {
				continue
			}
			remain := maxTotalAssetScanBytes - totalAssetScanBytes
			limit := int64(maxAssetBytes)
			if remain < limit {
				limit = remain
			}
			data, err := readZipFile(zf, limit)
			if err != nil {
				continue
			}
			totalAssetScanBytes += int64(len(data))
			scanText(data, name, noteURL, secretSets, secretPreviews)
		case strings.HasPrefix(name, "lib/") && strings.HasSuffix(name, ".so"):
			size, sum, err := hashZipFile(zf, maxNativeLibBytes)
			if err != nil {
				continue
			}
			s.NativeLibs = append(s.NativeLibs, FileRef{
				Path:   name,
				Size:   size,
				SHA256: sum,
			})
		}
	}

	s.sortStaticFacts()
	sort.Strings(s.Permissions)
	sort.Slice(s.Components, func(i, j int) bool {
		if s.Components[i].Type != s.Components[j].Type {
			return s.Components[i].Type < s.Components[j].Type
		}
		return s.Components[i].Name < s.Components[j].Name
	})
	sort.Slice(s.NetworkSecurity, func(i, j int) bool { return s.NetworkSecurity[i].File < s.NetworkSecurity[j].File })
	sort.Slice(s.NativeLibs, func(i, j int) bool { return s.NativeLibs[i].Path < s.NativeLibs[j].Path })
	sort.Strings(assetNames)
	if len(assetNames) > maxAssetsListed {
		assetNames = assetNames[:maxAssetsListed]
		s.noteTruncated("assets")
	}
	s.Assets = assetNames

	for raw := range urlSet {
		s.URLs = append(s.URLs, raw)
	}
	sort.Strings(s.URLs)
	if len(s.URLs) > maxScanEntry {
		s.URLs = s.URLs[:maxScanEntry]
		s.noteTruncated("urls")
	}
	for host, srcs := range hostSources {
		s.Hosts = append(s.Hosts, HostRef{
			Host:       host,
			ThirdParty: isThirdPartySDKHost(host),
			Sources:    sortedKeys(srcs),
		})
	}
	sort.Slice(s.Hosts, func(i, j int) bool { return s.Hosts[i].Host < s.Hosts[j].Host })
	for i, pat := range secretPatterns {
		for digest := range secretSets[i] {
			s.Secrets = append(s.Secrets, SecretRef{
				Kind:    pat.kind,
				Preview: secretPreviews[i][digest],
				SHA256:  digest,
				Sources: sortedKeys(secretSets[i][digest]),
			})
		}
	}
	sort.Slice(s.Secrets, func(i, j int) bool {
		if s.Secrets[i].Kind != s.Secrets[j].Kind {
			return s.Secrets[i].Kind < s.Secrets[j].Kind
		}
		return s.Secrets[i].SHA256 < s.Secrets[j].SHA256
	})
	s.CodeAnchors = anchors.result()
	return s, nil
}

func (s *Surface) applyManifest(root *xmlNode) {
	app := &s.App
	app.Package = attrString(root, "package")
	app.VersionCode = attrString(root, "versionCode")
	app.VersionName = attrString(root, "versionName")
	s.applyManifestFacts(root)
	perms := map[string]struct{}{}
	metaBudget := newMetaDataBudget()
	for _, kid := range root.Kids {
		switch strings.ToLower(kid.Tag) {
		case "uses-sdk":
			app.MinSDK = attrString(kid, "minSdkVersion")
			app.TargetSDK = attrString(kid, "targetSdkVersion")
		case "uses-permission", "uses-permission-sdk-23":
			if name := attrString(kid, "name"); name != "" {
				perms[name] = struct{}{}
			}
		case "application":
			s.applyApplication(kid, metaBudget)
		}
	}
	for name := range perms {
		s.Permissions = append(s.Permissions, name)
	}
}

func (s *Surface) applyApplication(appNode *xmlNode, metaBudget *metaDataBudget) {
	app := &s.App
	app.Label = attrString(appNode, "label")
	app.Debuggable = attrBool(appNode, "debuggable")
	app.AllowBackup = attrBool(appNode, "allowBackup")
	app.UsesCleartext = attrBool(appNode, "usesCleartextTraffic")
	app.TestOnly = attrBool(appNode, "testOnly")
	app.NetworkSecurityRef = attrString(appNode, "networkSecurityConfig")
	s.applyApplicationFacts(appNode, metaBudget)
	var budget componentBudget
	for _, kid := range appNode.Kids {
		tag := strings.ToLower(kid.Tag)
		switch tag {
		case "activity", "activity-alias", "service", "receiver", "provider":
			c := buildComponent(tag, kid, app.Package)
			if applyComponentFacts(&c, tag, kid, &budget, metaBudget) {
				s.noteTruncated("component_facts")
			}
			s.Components = append(s.Components, c)
		}
	}
}

func buildComponent(kind string, node *xmlNode, pkg string) Component {
	c := Component{
		Type:       kind,
		Name:       normalizeComponentName(attrString(node, "name"), pkg),
		Exported:   attrBool(node, "exported"),
		Permission: attrString(node, "permission"),
	}
	if kind == "provider" {
		c.ReadPermission = attrString(node, "readPermission")
		c.WritePermission = attrString(node, "writePermission")
		if raw := attrString(node, "authorities"); raw != "" {
			for _, part := range strings.Split(raw, ";") {
				if p := strings.TrimSpace(part); p != "" {
					c.Authorities = append(c.Authorities, p)
				}
			}
		}
	}
	for _, kid := range node.Kids {
		if strings.EqualFold(kid.Tag, "intent-filter") {
			c.IntentFilters = append(c.IntentFilters, buildIntentFilter(kid))
		}
	}
	c.HasIntentFilter = len(c.IntentFilters) > 0
	if c.Exported != nil {
		c.ExportedEffective = *c.Exported
	} else if c.HasIntentFilter {
		c.ExportedEffective = true
	}
	return c
}

func buildIntentFilter(node *xmlNode) IntentFilter {
	var f IntentFilter
	for _, kid := range node.Kids {
		switch strings.ToLower(kid.Tag) {
		case "action":
			if v := attrString(kid, "name"); v != "" {
				f.Actions = append(f.Actions, v)
			}
		case "category":
			if v := attrString(kid, "name"); v != "" {
				f.Categories = append(f.Categories, v)
			}
		case "data":
			d := DataSpec{
				Scheme:      attrString(kid, "scheme"),
				Host:        attrString(kid, "host"),
				Port:        attrString(kid, "port"),
				Path:        attrString(kid, "path"),
				PathPrefix:  attrString(kid, "pathPrefix"),
				PathPattern: attrString(kid, "pathPattern"),
				MIMEType:    attrString(kid, "mimeType"),
			}
			if d != (DataSpec{}) {
				f.Data = append(f.Data, d)
			}
		}
	}
	applyIntentFilterFacts(&f, node)
	return f
}

func normalizeComponentName(name, pkg string) string {
	name = strings.TrimSpace(name)
	if name == "" || pkg == "" {
		return name
	}
	switch {
	case strings.HasPrefix(name, "."):
		return pkg + name
	case !strings.Contains(name, "."):
		return pkg + "." + name
	default:
		return name
	}
}

func parseNetworkSecurityConfig(name string, data []byte) (NetworkSecurityConfig, bool) {
	root, err := parseXMLDocument(data)
	if err != nil || !strings.EqualFold(root.Tag, "network-security-config") {
		return NetworkSecurityConfig{}, false
	}
	nsc := NetworkSecurityConfig{File: name}
	var checkDomainConfig func(node *xmlNode)
	checkDomainConfig = func(node *xmlNode) {
		cleartext := attrBool(node, "cleartextTrafficPermitted")
		for _, dk := range node.Kids {
			switch strings.ToLower(dk.Tag) {
			case "domain":
				if dom := strings.TrimSpace(dk.Text); dom != "" {
					nsc.Domains = append(nsc.Domains, DomainConfig{Domain: dom, Cleartext: cleartext})
				}
			case "trust-anchors":
				if trustAnchorsHasUserCerts(dk) {
					nsc.TrustUserCerts = true
				}
			case "domain-config":
				checkDomainConfig(dk)
			}
		}
	}
	for _, kid := range root.Kids {
		switch strings.ToLower(kid.Tag) {
		case "base-config":
			if nsc.BaseCleartext == nil {
				nsc.BaseCleartext = attrBool(kid, "cleartextTrafficPermitted")
			}
			for _, bk := range kid.Kids {
				if strings.EqualFold(bk.Tag, "trust-anchors") && trustAnchorsHasUserCerts(bk) {
					nsc.TrustUserCerts = true
				}
			}
		case "domain-config":
			checkDomainConfig(kid)
		case "debug-overrides":
			for _, dk := range kid.Kids {
				if strings.EqualFold(dk.Tag, "trust-anchors") && trustAnchorsHasUserCerts(dk) {
					nsc.DebugTrustUserCerts = true
				}
			}
		}
	}
	walkXML(root, func(n *xmlNode) {
		if strings.EqualFold(n.Tag, "pin") {
			if v := strings.TrimSpace(n.Text); v != "" {
				nsc.Pins = append(nsc.Pins, v)
			}
		}
	})
	nsc.Pins = uniqueSorted(nsc.Pins)
	return nsc, true
}

func trustAnchorsHasUserCerts(n *xmlNode) bool {
	for _, cert := range n.Kids {
		if strings.EqualFold(cert.Tag, "certificates") && strings.EqualFold(strings.TrimSpace(attrString(cert, "src")), "user") {
			return true
		}
	}
	return false
}

func scanText(data []byte, source string, noteURL func(string, string), secretSets []map[string]map[string]struct{}, secretPreviews []map[string]string) {
	for _, raw := range urlPattern.FindAll(data, maxScanEntry) {
		clean := strings.TrimRight(string(raw), ".,;:!?)]}'\"")
		noteURL(clean, source)
	}
	for i, pat := range secretPatterns {
		if secretSets[i] == nil {
			continue
		}
		for _, m := range pat.re.FindAll(data, maxScanEntry) {
			sum := sha256.Sum256(m)
			digest := hex.EncodeToString(sum[:])
			if secretSets[i][digest] == nil {
				secretSets[i][digest] = map[string]struct{}{}
			}
			secretSets[i][digest][source] = struct{}{}
			if _, ok := secretPreviews[i][digest]; !ok {
				secretPreviews[i][digest] = redactSecret(pat.kind, string(m))
			}
		}
	}
}

func redactSecret(kind, raw string) string {
	if kind == "private_key" {
		return raw
	}
	if len(raw) < 12 {
		return "***"
	}
	return raw[:4] + "..." + raw[len(raw)-4:]
}

var thirdPartySDKSuffixes = []string{
	"googleapis.com",
	"google.com",
	"gstatic.com",
	"googleusercontent.com",
	"googlesyndication.com",
	"googletagmanager.com",
	"google-analytics.com",
	"googleadservices.com",
	"doubleclick.net",
	"firebaseio.com",
	"firebaseapp.com",
	"crashlytics.com",
	"app-measurement.com",
	"sentry.io",
	"amplitude.com",
	"mixpanel.com",
	"appsflyer.com",
	"adjust.com",
	"branch.io",
	"segment.io",
	"segment.com",
	"bugsnag.com",
	"datadoghq.com",
	"newrelic.com",
	"facebook.com",
	"fbcdn.net",
	"unity3d.com",
	"applovin.com",
	"ironsrc.com",
	"mopub.com",
	"braze.com",
	"onesignal.com",
	"intercom.io",
	"akamaihd.net",
	"cloudflare.com",
	"schemas.android.com",
	"w3.org",
	"xmlpull.org",
}

// IsThirdPartySDKHost reports whether host belongs to a known third-party SDK
// or telemetry domain that should be kept as intel rather than an owned asset.
func IsThirdPartySDKHost(host string) bool {
	return isThirdPartySDKHost(host)
}

func isThirdPartySDKHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, sfx := range thirdPartySDKSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

var binaryAssetExts = map[string]struct{}{
	".png": {}, ".jpg": {}, ".jpeg": {}, ".webp": {}, ".gif": {}, ".ico": {}, ".bmp": {},
	".ttf": {}, ".otf": {}, ".woff": {}, ".woff2": {},
	".mp3": {}, ".mp4": {}, ".m4a": {}, ".ogg": {}, ".wav": {}, ".webm": {},
	".so": {}, ".bin": {}, ".tflite": {}, ".onnx": {}, ".pdf": {},
	".zip": {}, ".gz": {}, ".bz2": {}, ".xz": {}, ".7z": {}, ".rar": {}, ".jar": {}, ".apk": {},
}

func isBinaryAssetExt(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	_, ok := binaryAssetExts[ext]
	return ok
}

func hashZipFile(zf *zip.File, limit int64) (int64, string, error) {
	rc, err := zf.Open()
	if err != nil {
		return 0, "", err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, limit))
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func isDexName(name string) bool {
	if !strings.HasPrefix(name, "classes") || !strings.HasSuffix(name, ".dex") {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(name, "classes"), ".dex")
	for _, r := range mid {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func readZipFile(zf *zip.File, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("readZipFile requires positive limit")
	}
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func fileSHA256(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func attrString(n *xmlNode, name string) string {
	if n == nil {
		return ""
	}
	return strings.TrimSpace(n.Attrs[name])
}

func attrBool(n *xmlNode, name string) *bool {
	if n == nil {
		return nil
	}
	raw, ok := n.Attrs[name]
	if !ok {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1":
		v := true
		return &v
	case "false", "0":
		v := false
		return &v
	}
	return nil
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
