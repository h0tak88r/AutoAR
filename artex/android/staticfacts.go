package android

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Bounds of the additional static facts. Every list is capped so a hostile or
// very large package cannot grow the document without limit.
const (
	maxCustomPermissions  = 500
	maxMetaDataListed     = 100
	maxComponentPathSpecs = 50
	maxProviderPathFiles  = 50
	maxProviderPathItems  = 200
	maxBackupRuleFiles    = 50
	maxBackupRuleItems    = 200
	maxFrameworkEvidence  = 5

	// maxFactStringLen bounds every string these facts copy from the package.
	// A compiled XML file stores a string once and may refer to it from every
	// attribute, so without this bound a small file could fill the document.
	maxFactStringLen = 512
	// maxMetaDataWorkBytes bounds the names and values classified for the
	// meta-data of one manifest, application and components together. A
	// compiled manifest can point thousands of elements at one large shared
	// string, so each value is charged before it is checked or hashed.
	maxMetaDataWorkBytes = 4 << 20
	// Shared limits of the per-component lists, over all components.
	maxComponentMetaData     = 20
	maxComponentPathSpecsAll = 2000
	maxComponentMetaDataAll  = 1000
)

// metaDataBudget bounds the bytes of meta-data names and values classified for
// one manifest. It is shared by the application and every component, so many
// small elements cannot add up to unbounded work either.
type metaDataBudget struct {
	remaining int
	exhausted bool
}

func newMetaDataBudget() *metaDataBudget {
	return &metaDataBudget{remaining: maxMetaDataWorkBytes}
}

// take charges n bytes to the budget. It reports false when the budget is
// already exhausted or this operation would go past it.
func (b *metaDataBudget) take(n int) bool {
	if b == nil {
		return true
	}
	if b.exhausted || b.remaining <= 0 || n > b.remaining {
		b.exhausted = true
		return false
	}
	b.remaining -= n
	return true
}

// factString bounds one string copied from the package. A cut value ends in
// "..." so it is never taken for the whole value.
func factString(v string) string {
	if len(v) <= maxFactStringLen {
		return v
	}
	return strings.ToValidUTF8(v[:maxFactStringLen], "") + "..."
}

// factAttr is attrString bounded by factString.
func factAttr(n *xmlNode, name string) string { return factString(attrString(n, name)) }

// factPresent is attrPresent bounded by factString.
func factPresent(n *xmlNode, name string) *string {
	v := attrPresent(n, name)
	if v == nil {
		return nil
	}
	cut := factString(*v)
	return &cut
}

// componentBudget counts the per-component entries kept so far for one package.
type componentBudget struct {
	pathSpecs int
	metaData  int
}

// CustomPermission is one <permission> the package declares. ProtectionLevel is
// the base level followed by its flags, for example "signature|privileged";
// a declaration without the attribute is "normal", as on the platform.
type CustomPermission struct {
	Name            string `json:"name"`
	ProtectionLevel string `json:"protection_level"`
	Group           string `json:"permission_group,omitempty"`
}

// PathSpec is the path, path prefix or path pattern of a <grant-uri-permission>.
type PathSpec struct {
	Path        string `json:"path,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	PathPattern string `json:"path_pattern,omitempty"`
}

// PathPermission is one <path-permission> of a provider.
type PathPermission struct {
	Path            string `json:"path,omitempty"`
	PathPrefix      string `json:"path_prefix,omitempty"`
	PathPattern     string `json:"path_pattern,omitempty"`
	Permission      string `json:"permission,omitempty"`
	ReadPermission  string `json:"read_permission,omitempty"`
	WritePermission string `json:"write_permission,omitempty"`
}

// MetaData is one relevant <meta-data> entry. Value holds the literal value, or
// a raw resource reference ("@0x7f...") when the manifest points at a resource.
// A value that looks like a credential is never emitted: Value then holds a
// redacted preview, Redacted is true and ValueSHA256 identifies the value.
type MetaData struct {
	Name        string `json:"name"`
	Value       string `json:"value,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
	ValueSHA256 string `json:"value_sha256,omitempty"`
}

// ProviderPath is one entry of a FileProvider paths file. Broad marks an entry
// that shares a whole root: a root-path, or a path that is empty, "." or "/".
type ProviderPath struct {
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	Path  string `json:"path,omitempty"`
	Broad bool   `json:"broad,omitempty"`
}

// ProviderPathsFile is one res/xml file whose root element is <paths>.
type ProviderPathsFile struct {
	File           string         `json:"file"`
	Paths          []ProviderPath `json:"paths"`
	PathsTruncated bool           `json:"paths_truncated,omitempty"`
}

// BackupRule is one include or exclude of a backup rules file. Section is
// "cloud-backup" or "device-transfer" in a data extraction rules file and empty
// in a full backup content file.
type BackupRule struct {
	Section      string `json:"section,omitempty"`
	Action       string `json:"action"`
	Domain       string `json:"domain,omitempty"`
	Path         string `json:"path,omitempty"`
	RequireFlags string `json:"require_flags,omitempty"`
}

// BackupRulesFile is one res/xml file whose root element is
// <full-backup-content> or <data-extraction-rules>.
type BackupRulesFile struct {
	File                       string       `json:"file"`
	Kind                       string       `json:"kind"`
	CloudBackupNeedsEncryption *bool        `json:"cloud_backup_requires_encryption,omitempty"`
	Rules                      []BackupRule `json:"rules"`
	RulesTruncated             bool         `json:"rules_truncated,omitempty"`
}

// Framework is one application framework recognized from bundled files.
// HermesBytecode is set for React Native when the JavaScript bundle is present:
// true when it is compiled Hermes bytecode, false when it is JavaScript text.
type Framework struct {
	Name           string   `json:"name"`
	Evidence       []string `json:"evidence"`
	HermesBytecode *bool    `json:"hermes_bytecode,omitempty"`
}

// applyManifestFacts reads the <manifest> attributes and the <permission>
// declarations that the base extraction leaves out.
func (s *Surface) applyManifestFacts(root *xmlNode) {
	s.App.SharedUserID = factAttr(root, "sharedUserId")
	split := factAttr(root, "split")
	feature := attrBool(root, "isFeatureSplit")
	required := attrBool(root, "isSplitRequired")
	if split != "" || feature != nil || required != nil {
		s.Splits = &SplitSet{Split: split, FeatureSplit: feature, SplitRequired: required}
	}
	seen := map[string]struct{}{}
	for _, kid := range root.Kids {
		if !strings.EqualFold(kid.Tag, "permission") {
			continue
		}
		name := attrString(kid, "name")
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		if len(s.CustomPerms) >= maxCustomPermissions {
			s.noteTruncated("custom_permissions")
			break
		}
		seen[name] = struct{}{}
		s.CustomPerms = append(s.CustomPerms, CustomPermission{
			Name:            factString(name),
			ProtectionLevel: factString(protectionLevelName(kid.Attrs["protectionLevel"])),
			Group:           factAttr(kid, "permissionGroup"),
		})
	}
}

// applyApplicationFacts reads the <application> attributes and meta-data that
// the base extraction leaves out. metaBudget is shared with the components of
// the same manifest.
func (s *Surface) applyApplicationFacts(appNode *xmlNode, metaBudget *metaDataBudget) {
	app := &s.App
	app.TaskAffinity = factPresent(appNode, "taskAffinity")
	app.FullBackupContent = factAttr(appNode, "fullBackupContent")
	app.DataExtractionRules = factAttr(appNode, "dataExtractionRules")
	app.FullBackupOnly = attrBool(appNode, "fullBackupOnly")
	app.BackupAgent = factAttr(appNode, "backupAgent")
	var cut bool
	if s.MetaData, cut = collectMetaData(appNode, maxMetaDataListed, metaBudget); cut {
		s.noteTruncated("meta_data")
	}
}

// noteTruncated records, once and in order, the name of a top-level list that
// reached its cap, so a reader never takes a cut list for the whole list.
func (s *Surface) noteTruncated(list string) {
	pos := sort.SearchStrings(s.Truncated, list)
	if pos < len(s.Truncated) && s.Truncated[pos] == list {
		return
	}
	s.Truncated = append(s.Truncated, "")
	copy(s.Truncated[pos+1:], s.Truncated[pos:])
	s.Truncated[pos] = list
}

// applyComponentFacts adds the task, launch mode, URI grant and meta-data facts
// of one component. FactsTruncated is set when one of its lists reached its own
// cap or the cap shared by all components; in the second case the result is
// true, and the caller records "component_facts" as truncated. metaBudget is
// shared by the application and every component of the same manifest.
func applyComponentFacts(c *Component, kind string, node *xmlNode, budget *componentBudget, metaBudget *metaDataBudget) (shared bool) {
	c.TaskAffinity = factPresent(node, "taskAffinity")
	c.LaunchMode = factString(launchModeName(attrString(node, "launchMode")))
	keepSpec := func(have int) bool {
		switch {
		case have >= maxComponentPathSpecs:
			c.FactsTruncated = true
		case budget.pathSpecs >= maxComponentPathSpecsAll:
			c.FactsTruncated, shared = true, true
		default:
			budget.pathSpecs++
			return true
		}
		return false
	}
	if kind == "provider" {
		c.GrantURIPermissions = attrBool(node, "grantUriPermissions")
		for _, kid := range node.Kids {
			switch strings.ToLower(kid.Tag) {
			case "grant-uri-permission":
				spec := PathSpec{
					Path:        factAttr(kid, "path"),
					PathPrefix:  factAttr(kid, "pathPrefix"),
					PathPattern: factAttr(kid, "pathPattern"),
				}
				if spec != (PathSpec{}) && keepSpec(len(c.URIGrantPaths)) {
					c.URIGrantPaths = append(c.URIGrantPaths, spec)
				}
			case "path-permission":
				pp := PathPermission{
					Path:            factAttr(kid, "path"),
					PathPrefix:      factAttr(kid, "pathPrefix"),
					PathPattern:     factAttr(kid, "pathPattern"),
					Permission:      factAttr(kid, "permission"),
					ReadPermission:  factAttr(kid, "readPermission"),
					WritePermission: factAttr(kid, "writePermission"),
				}
				if pp != (PathPermission{}) && keepSpec(len(c.PathPermissions)) {
					c.PathPermissions = append(c.PathPermissions, pp)
				}
			}
		}
	}
	limit := maxComponentMetaData
	if left := maxComponentMetaDataAll - budget.metaData; left < limit {
		limit = left
	}
	var cut bool
	if c.MetaData, cut = collectMetaData(node, limit, metaBudget); cut {
		c.FactsTruncated = true
		if limit < maxComponentMetaData || (metaBudget != nil && metaBudget.exhausted) {
			shared = true
		}
	}
	budget.metaData += len(c.MetaData)
	return shared
}

// applyIntentFilterFacts records the App Link verification request of a filter.
func applyIntentFilterFacts(f *IntentFilter, node *xmlNode) {
	f.AutoVerify = attrBool(node, "autoVerify")
	f.WebLink = isWebLinkFilter(*f)
}

// isWebLinkFilter reports whether a filter handles http or https links opened
// from a browser: a VIEW action, the BROWSABLE category and a web scheme. Such
// a filter is an Android App Link only when it also asks for verification.
func isWebLinkFilter(f IntentFilter) bool {
	view, browsable, web := false, false, false
	for _, a := range f.Actions {
		if a == "android.intent.action.VIEW" {
			view = true
		}
	}
	for _, c := range f.Categories {
		if c == "android.intent.category.BROWSABLE" {
			browsable = true
		}
	}
	for _, d := range f.Data {
		switch strings.ToLower(d.Scheme) {
		case "http", "https":
			web = true
		}
	}
	return view && browsable && web
}

// attrPresent returns the attribute value, keeping an explicitly empty value
// apart from an absent attribute.
func attrPresent(n *xmlNode, name string) *string {
	if n == nil {
		return nil
	}
	raw, ok := n.Attrs[name]
	if !ok {
		return nil
	}
	v := strings.TrimSpace(raw)
	return &v
}

var protectionBaseNames = []string{"normal", "dangerous", "signature", "signatureOrSystem", "internal"}

var protectionFlagNames = []struct {
	bit  uint64
	name string
}{
	{0x10, "privileged"},
	{0x20, "development"},
	{0x40, "appop"},
	{0x80, "pre23"},
	{0x100, "installer"},
	{0x200, "verifier"},
	{0x400, "preinstalled"},
	{0x800, "setup"},
	{0x1000, "instant"},
	{0x2000, "runtime"},
	{0x4000, "oem"},
	{0x8000, "vendorPrivileged"},
}

// protectionLevelName renders a protectionLevel attribute, numeric in a compiled
// manifest and symbolic in a plain one, as the base level followed by its flags
// in a fixed order. Bits and words it does not know are kept verbatim.
func protectionLevelName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return protectionBaseNames[0]
	}
	if v, ok := parseManifestInt(raw); ok {
		return renderProtectionLevel(v, nil)
	}
	var value uint64
	var unknown []string
	baseSet := false
	for _, tok := range strings.Split(raw, "|") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		matched := false
		for i, name := range protectionBaseNames {
			if strings.EqualFold(tok, name) {
				if !baseSet {
					value |= uint64(i)
					baseSet = true
				}
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if strings.EqualFold(tok, "system") {
			tok = "privileged"
		}
		for _, f := range protectionFlagNames {
			if strings.EqualFold(tok, f.name) {
				value |= f.bit
				matched = true
				break
			}
		}
		if !matched {
			unknown = append(unknown, tok)
		}
	}
	return renderProtectionLevel(value, unknown)
}

func renderProtectionLevel(value uint64, unknown []string) string {
	base := value & 0xf
	parts := make([]string, 0, 4)
	if int(base) < len(protectionBaseNames) {
		parts = append(parts, protectionBaseNames[base])
	} else {
		parts = append(parts, "0x"+strconv.FormatUint(base, 16))
	}
	rest := value &^ 0xf
	for _, f := range protectionFlagNames {
		if rest&f.bit != 0 {
			parts = append(parts, f.name)
			rest &^= f.bit
		}
	}
	if rest != 0 {
		parts = append(parts, "0x"+strconv.FormatUint(rest, 16))
	}
	parts = append(parts, unknown...)
	return strings.Join(parts, "|")
}

// parseManifestInt accepts the two integer forms a compiled manifest attribute
// takes in this package: decimal and "0x" hexadecimal.
func parseManifestInt(raw string) (uint64, bool) {
	if len(raw) > 2 && (raw[:2] == "0x" || raw[:2] == "0X") {
		v, err := strconv.ParseUint(raw[2:], 16, 32)
		return v, err == nil
	}
	v, err := strconv.ParseUint(raw, 10, 32)
	return v, err == nil
}

var launchModeNames = []string{"standard", "singleTop", "singleTask", "singleInstance", "singleInstancePerTask"}

// launchModeName renders a launchMode attribute, an enum number in a compiled
// manifest, as its name. A value it does not know is kept verbatim.
func launchModeName(raw string) string {
	if raw == "" {
		return ""
	}
	if v, ok := parseManifestInt(raw); ok && int(v) < len(launchModeNames) {
		return launchModeNames[v]
	}
	for _, name := range launchModeNames {
		if strings.EqualFold(raw, name) {
			return name
		}
	}
	return raw
}

// metaDataNameHints selects the meta-data entries worth reporting: keys and
// identifiers of third-party services, endpoints, and switches that change the
// security posture. Everything else (themes, fonts, feature toggles) is noise.
var metaDataNameHints = []string{
	"key", "token", "secret", "passw", "client_id", "clientid", "app_id", "appid",
	"application_id", "applicationid", "url", "uri", "endpoint", "host", "domain",
	"server", "provider_paths", "safebrowsing", "safe_browsing", "debug",
	"environment", "cleartext", "backup",
}

var metaDataSecretHints = []string{"key", "token", "secret", "passw"}

func metaDataRelevant(name string) bool {
	low := strings.ToLower(name)
	for _, hint := range metaDataNameHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// resourceRefRe matches the two forms a resource reference takes in this
// package: the raw id of a compiled manifest ("@0x7f120001") and the symbolic
// form of a plain one ("@string/name", "@android:string/name").
var resourceRefRe = regexp.MustCompile(`^@(0x[0-9a-fA-F]{1,8}|\+?([A-Za-z0-9_.]+:)?[a-z]+/[A-Za-z0-9_.]+)$`)

// urlHasUserinfo reports whether a value is a URL that carries a user name or
// a password before its host.
func urlHasUserinfo(value string) bool {
	if !strings.Contains(value, "://") || !strings.Contains(value, "@") {
		return false
	}
	u, err := url.Parse(value)
	return err == nil && u.User != nil
}

// metaDataSecret reports whether a literal meta-data value must be redacted:
// it is a URL with credentials, the name says it is a credential, or the value
// matches a credential pattern. Resource references, booleans, numbers and
// short values are not credentials. A literal that merely starts with "@" is
// not a resource reference.
func metaDataSecret(name, value string) bool {
	if resourceRefRe.MatchString(value) {
		return false
	}
	if urlHasUserinfo(value) {
		return true
	}
	if len(value) < 8 {
		return false
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return false
	}
	for _, pat := range secretPatterns {
		if pat.re.MatchString(value) {
			return true
		}
	}
	low := strings.ToLower(name)
	for _, hint := range metaDataSecretHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}

// collectMetaData returns the relevant <meta-data> children of node, sorted and
// capped at limit, and whether the cap or the work budget cut the list. Raw
// attribute lengths are charged before trimming, so a huge whitespace-only
// name or value cannot bypass the budget through attrString.
func collectMetaData(node *xmlNode, limit int, budget *metaDataBudget) ([]MetaData, bool) {
	var out []MetaData
	cut := false
	for _, kid := range node.Kids {
		if !strings.EqualFold(kid.Tag, "meta-data") {
			continue
		}
		rawName := kid.Attrs["name"]
		rawValue := kid.Attrs["value"]
		rawResource := kid.Attrs["resource"]
		work := len(rawName) + len(rawResource) + 1
		if rawValue != "" {
			// Classification scans the value and a redacted value is hashed
			// and copied for its preview, so charge twice its length.
			work += 2 * len(rawValue)
		}
		if !budget.take(work) {
			cut = true
			break
		}
		name := strings.TrimSpace(rawName)
		if name == "" || !metaDataRelevant(name) {
			continue
		}
		if limit <= 0 {
			return nil, true
		}
		value := strings.TrimSpace(rawValue)
		md := MetaData{
			Name:     factString(name),
			Resource: factString(strings.TrimSpace(rawResource)),
		}
		if value != "" {
			if metaDataSecret(name, value) {
				sum := sha256.Sum256([]byte(value))
				md.Value = redactSecret("meta_data", value)
				md.Redacted = true
				md.ValueSHA256 = hex.EncodeToString(sum[:])
			} else {
				md.Value = factString(value)
			}
		}
		out = append(out, md)
	}
	sortMetaData(out)
	if limit < 0 {
		limit = 0
	}
	if len(out) > limit {
		if limit == 0 {
			return nil, true
		}
		return out[:limit], true
	}
	return out, cut
}

func sortMetaData(list []MetaData) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Name != list[j].Name {
			return list[i].Name < list[j].Name
		}
		if list[i].Value != list[j].Value {
			return list[i].Value < list[j].Value
		}
		if list[i].Resource != list[j].Resource {
			return list[i].Resource < list[j].Resource
		}
		if list[i].Redacted != list[j].Redacted {
			return !list[i].Redacted && list[j].Redacted
		}
		return list[i].ValueSHA256 < list[j].ValueSHA256
	})
}

// applyResourceXML classifies one res/xml document that is not a network
// security config: a FileProvider paths file or a backup rules file. A compiled
// manifest refers to these files by resource id, which this package does not
// resolve, so they are recognized by their root element.
func (s *Surface) applyResourceXML(name string, data []byte) {
	root, err := parseXMLDocument(data)
	if err != nil {
		return
	}
	switch strings.ToLower(root.Tag) {
	case "paths":
		if len(s.ProviderPaths) >= maxProviderPathFiles {
			s.noteTruncated("provider_paths")
			return
		}
		file := ProviderPathsFile{File: factString(name), Paths: []ProviderPath{}}
		for _, kid := range root.Kids {
			tag := strings.ToLower(kid.Tag)
			if !strings.HasSuffix(tag, "-path") {
				continue
			}
			if len(file.Paths) >= maxProviderPathItems {
				file.PathsTruncated = true
				break
			}
			p := attrString(kid, "path")
			file.Paths = append(file.Paths, ProviderPath{
				Type:  factString(tag),
				Name:  factAttr(kid, "name"),
				Path:  factString(p),
				Broad: tag == "root-path" || p == "" || p == "." || p == "/" || p == "./",
			})
		}
		s.ProviderPaths = append(s.ProviderPaths, file)
	case "full-backup-content":
		if len(s.BackupRules) >= maxBackupRuleFiles {
			s.noteTruncated("backup_rules")
			return
		}
		file := BackupRulesFile{File: factString(name), Kind: "full-backup-content", Rules: []BackupRule{}}
		file.addRules("", root)
		s.BackupRules = append(s.BackupRules, file)
	case "data-extraction-rules":
		if len(s.BackupRules) >= maxBackupRuleFiles {
			s.noteTruncated("backup_rules")
			return
		}
		file := BackupRulesFile{File: factString(name), Kind: "data-extraction-rules", Rules: []BackupRule{}}
		for _, section := range root.Kids {
			tag := strings.ToLower(section.Tag)
			if tag != "cloud-backup" && tag != "device-transfer" {
				continue
			}
			if tag == "cloud-backup" && file.CloudBackupNeedsEncryption == nil {
				file.CloudBackupNeedsEncryption = attrBool(section, "disableIfNoEncryptionCapabilities")
			}
			file.addRules(tag, section)
		}
		s.BackupRules = append(s.BackupRules, file)
	}
}

func (f *BackupRulesFile) addRules(section string, parent *xmlNode) {
	for _, kid := range parent.Kids {
		action := strings.ToLower(kid.Tag)
		if action != "include" && action != "exclude" {
			continue
		}
		if len(f.Rules) >= maxBackupRuleItems {
			f.RulesTruncated = true
			return
		}
		f.Rules = append(f.Rules, BackupRule{
			Section:      section,
			Action:       action,
			Domain:       factAttr(kid, "domain"),
			Path:         factAttr(kid, "path"),
			RequireFlags: factAttr(kid, "requireFlags"),
		})
	}
}

// frameworkMarkers maps a bundled file to the framework it proves. A name
// ending in "/" is a directory prefix; a name without a slash is a native
// library file name under lib/<abi>/.
var frameworkMarkers = []struct {
	framework string
	marker    string
}{
	{"capacitor", "assets/capacitor.config.json"},
	{"capacitor", "assets/capacitor.plugins.json"},
	{"cordova", "assets/www/cordova.js"},
	{"cordova", "assets/www/cordova_plugins.js"},
	{"flutter", "assets/flutter_assets/"},
	{"flutter", "libflutter.so"},
	{"react_native", "assets/index.android.bundle"},
	{"react_native", "libhermes.so"},
	{"react_native", "libjscexecutor.so"},
	{"react_native", "libreactnative.so"},
	{"react_native", "libreactnativejni.so"},
	{"unity", "assets/bin/Data/"},
	{"unity", "libil2cpp.so"},
	{"unity", "libunity.so"},
	{"xamarin", "assemblies/assemblies.blob"},
	{"xamarin", "libmonodroid.so"},
	{"xamarin", "libmonosgen-2.0.so"},
	{"xamarin", "libxamarin-app.so"},
}

const reactNativeBundle = "assets/index.android.bundle"

// hermesMagic is the first eight bytes of a compiled Hermes bytecode file.
var hermesMagic = []byte{0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f}

// detectFrameworks recognizes application frameworks from the names of the
// bundled files. fileNames must be sorted, which keeps the evidence stable.
func detectFrameworks(files map[string]*zip.File, fileNames []string) []Framework {
	evidence := map[string][]string{}
	prefixSeen := map[string]bool{}
	for _, name := range fileNames {
		for _, m := range frameworkMarkers {
			switch {
			case strings.HasSuffix(m.marker, "/"):
				if !strings.HasPrefix(name, m.marker) || prefixSeen[m.marker] {
					continue
				}
				prefixSeen[m.marker] = true
			case strings.Contains(m.marker, "/"):
				if name != m.marker {
					continue
				}
			default:
				if !strings.HasPrefix(name, "lib/") || path.Base(name) != m.marker {
					continue
				}
			}
			if len(evidence[m.framework]) < maxFrameworkEvidence {
				evidence[m.framework] = append(evidence[m.framework], factString(name))
			}
		}
	}
	names := make([]string, 0, len(evidence))
	for name := range evidence {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Framework, 0, len(names))
	for _, name := range names {
		fw := Framework{Name: name, Evidence: evidence[name]}
		if name == "react_native" {
			if zf, ok := files[reactNativeBundle]; ok {
				head, err := readZipFile(zf, int64(len(hermesMagic)))
				if err == nil {
					hermes := bytes.Equal(head, hermesMagic)
					fw.HermesBytecode = &hermes
				}
			}
		}
		out = append(out, fw)
	}
	return out
}

// sortStaticFacts puts the lists of the additional facts in a stable order.
func (s *Surface) sortStaticFacts() {
	sort.Slice(s.CustomPerms, func(i, j int) bool { return s.CustomPerms[i].Name < s.CustomPerms[j].Name })
	sort.Slice(s.ProviderPaths, func(i, j int) bool { return s.ProviderPaths[i].File < s.ProviderPaths[j].File })
	sort.Slice(s.BackupRules, func(i, j int) bool { return s.BackupRules[i].File < s.BackupRules[j].File })
}
