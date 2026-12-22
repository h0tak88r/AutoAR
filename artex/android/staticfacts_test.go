package android

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func writeAPK(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatalf("write apk: %v", err)
	}
	return p
}

func isTrue(p *bool) bool  { return p != nil && *p }
func isFalse(p *bool) bool { return p != nil && !*p }

const staticFactsManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:sharedUserId="com.example.shared">
  <permission android:name="com.example.app.permission.READ" android:protectionLevel="signature|privileged"/>
  <permission android:name="com.example.app.permission.OPEN"/>
  <permission android:name="com.example.app.permission.ASK" android:protectionLevel="dangerous"
      android:permissionGroup="com.example.GROUP"/>
  <application android:taskAffinity="" android:fullBackupContent="@xml/backup_rules"
      android:dataExtractionRules="@xml/extraction_rules" android:fullBackupOnly="true"
      android:backupAgent=".Agent">
    <meta-data android:name="com.google.android.geo.API_KEY" android:value="AIzaSyA1234567890abcdefghijklmnopqrstuv"/>
    <meta-data android:name="com.example.maps.app_id" android:value="AIzaSyA1234567890abcdefghijklmnopqrstuv"/>
    <meta-data android:name="com.example.API_BASE_URL" android:value="https://api.example.com/v1"/>
    <meta-data android:name="com.example.debug_menu" android:value="true"/>
    <meta-data android:name="com.example.theme" android:value="dark"/>
    <meta-data android:name="com.example.push_token_ref" android:resource="@string/token"/>
    <activity android:name=".Main" android:exported="true" android:launchMode="singleTask"
        android:taskAffinity="com.example.task">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="app.example.com"/>
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="http" android:host="legacy.example.com"/>
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="exampleapp" android:host="open"/>
      </intent-filter>
    </activity>
    <activity android:name=".Plain"/>
    <provider android:name="androidx.core.content.FileProvider" android:authorities="com.example.app.files"
        android:exported="false" android:grantUriPermissions="true">
      <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths"/>
      <grant-uri-permission android:pathPrefix="/shared/"/>
      <path-permission android:pathPrefix="/private/" android:readPermission="com.example.app.permission.READ"/>
    </provider>
  </application>
</manifest>`

func TestStaticFactsPlainManifest(t *testing.T) {
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(staticFactsManifest),
		"res/xml/file_paths.xml": []byte(`<paths>
  <root-path name="root" path="docs/"/>
  <files-path name="all" path="."/>
  <cache-path name="images" path="images/"/>
  <unrelated name="x"/>
</paths>`),
		"res/xml/backup_rules.xml": []byte(`<full-backup-content>
  <include domain="sharedpref" path="settings.xml"/>
  <exclude domain="database" path="secrets.db" requireFlags="clientSideEncryption"/>
</full-backup-content>`),
		"res/xml/extraction_rules.xml": []byte(`<data-extraction-rules>
  <cloud-backup disableIfNoEncryptionCapabilities="true">
    <exclude domain="sharedpref" path="tokens.xml"/>
  </cloud-backup>
  <device-transfer>
    <include domain="file" path="."/>
  </device-transfer>
</data-extraction-rules>`),
		"res/xml/other.xml": []byte(`<something/>`),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}

	if s.App.SharedUserID != "com.example.shared" {
		t.Errorf("shared_user_id = %q", s.App.SharedUserID)
	}
	if s.App.TaskAffinity == nil || *s.App.TaskAffinity != "" {
		t.Errorf("an explicitly empty application taskAffinity was not kept: %v", s.App.TaskAffinity)
	}
	if s.App.FullBackupContent != "@xml/backup_rules" || s.App.DataExtractionRules != "@xml/extraction_rules" ||
		!isTrue(s.App.FullBackupOnly) || s.App.BackupAgent != ".Agent" {
		t.Errorf("backup attributes = %+v", s.App)
	}

	wantPerms := []CustomPermission{
		{Name: "com.example.app.permission.ASK", ProtectionLevel: "dangerous", Group: "com.example.GROUP"},
		{Name: "com.example.app.permission.OPEN", ProtectionLevel: "normal"},
		{Name: "com.example.app.permission.READ", ProtectionLevel: "signature|privileged"},
	}
	if !reflect.DeepEqual(s.CustomPerms, wantPerms) {
		t.Errorf("custom_permissions = %+v, want %+v", s.CustomPerms, wantPerms)
	}

	main := findComponent(t, s, "activity", "com.example.app.Main")
	if main.LaunchMode != "singleTask" || main.TaskAffinity == nil || *main.TaskAffinity != "com.example.task" {
		t.Errorf("task attributes of Main = %q %v", main.LaunchMode, main.TaskAffinity)
	}
	if len(main.IntentFilters) != 3 {
		t.Fatalf("intent filters of Main = %+v", main.IntentFilters)
	}
	if f := main.IntentFilters[0]; !isTrue(f.AutoVerify) || !f.WebLink {
		t.Errorf("verified https filter = %+v", f)
	}
	if f := main.IntentFilters[1]; f.AutoVerify != nil || !f.WebLink {
		t.Errorf("unverified http filter = %+v", f)
	}
	if f := main.IntentFilters[2]; f.WebLink {
		t.Errorf("a custom scheme was reported as a web link: %+v", f)
	}
	plain := findComponent(t, s, "activity", "com.example.app.Plain")
	if plain.LaunchMode != "" || plain.TaskAffinity != nil || plain.MetaData != nil {
		t.Errorf("a component without the attributes got values: %+v", plain)
	}

	prov := findComponent(t, s, "provider", "androidx.core.content.FileProvider")
	if !isTrue(prov.GrantURIPermissions) {
		t.Errorf("grant_uri_permissions = %v", prov.GrantURIPermissions)
	}
	if !reflect.DeepEqual(prov.URIGrantPaths, []PathSpec{{PathPrefix: "/shared/"}}) {
		t.Errorf("uri_grant_paths = %+v", prov.URIGrantPaths)
	}
	if !reflect.DeepEqual(prov.PathPermissions, []PathPermission{{PathPrefix: "/private/", ReadPermission: "com.example.app.permission.READ"}}) {
		t.Errorf("path_permissions = %+v", prov.PathPermissions)
	}
	if !reflect.DeepEqual(prov.MetaData, []MetaData{{Name: "android.support.FILE_PROVIDER_PATHS", Resource: "@xml/file_paths"}}) {
		t.Errorf("provider meta_data = %+v", prov.MetaData)
	}

	wantPaths := []ProviderPathsFile{{File: "res/xml/file_paths.xml", Paths: []ProviderPath{
		{Type: "root-path", Name: "root", Path: "docs/", Broad: true},
		{Type: "files-path", Name: "all", Path: ".", Broad: true},
		{Type: "cache-path", Name: "images", Path: "images/"},
	}}}
	if !reflect.DeepEqual(s.ProviderPaths, wantPaths) {
		t.Errorf("provider_paths = %+v, want %+v", s.ProviderPaths, wantPaths)
	}

	if len(s.BackupRules) != 2 {
		t.Fatalf("backup_rules = %+v", s.BackupRules)
	}
	full, rules := s.BackupRules[0], s.BackupRules[1]
	if full.File != "res/xml/backup_rules.xml" || full.Kind != "full-backup-content" || full.CloudBackupNeedsEncryption != nil ||
		!reflect.DeepEqual(full.Rules, []BackupRule{
			{Action: "include", Domain: "sharedpref", Path: "settings.xml"},
			{Action: "exclude", Domain: "database", Path: "secrets.db", RequireFlags: "clientSideEncryption"},
		}) {
		t.Errorf("full backup content = %+v", full)
	}
	if rules.File != "res/xml/extraction_rules.xml" || rules.Kind != "data-extraction-rules" || !isTrue(rules.CloudBackupNeedsEncryption) ||
		!reflect.DeepEqual(rules.Rules, []BackupRule{
			{Section: "cloud-backup", Action: "exclude", Domain: "sharedpref", Path: "tokens.xml"},
			{Section: "device-transfer", Action: "include", Domain: "file", Path: "."},
		}) {
		t.Errorf("data extraction rules = %+v", rules)
	}

	sum := sha256.Sum256([]byte("AIzaSyA1234567890abcdefghijklmnopqrstuv"))
	digest := hex.EncodeToString(sum[:])
	wantMeta := []MetaData{
		{Name: "com.example.API_BASE_URL", Value: "https://api.example.com/v1"},
		{Name: "com.example.debug_menu", Value: "true"},
		{Name: "com.example.maps.app_id", Value: "AIza...stuv", Redacted: true, ValueSHA256: digest},
		{Name: "com.example.push_token_ref", Resource: "@string/token"},
		{Name: "com.google.android.geo.API_KEY", Value: "AIza...stuv", Redacted: true, ValueSHA256: digest},
	}
	if !reflect.DeepEqual(s.MetaData, wantMeta) {
		t.Errorf("meta_data = %+v, want %+v", s.MetaData, wantMeta)
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(encoded), "AIzaSyA1234567890abcdefghijklmnopqrstuv") {
		t.Error("a credential in meta-data reached the document in clear")
	}
	if strings.Contains(string(encoded), "com.example.theme") {
		t.Error("an irrelevant meta-data entry was reported")
	}
}

func TestStaticFactsBinaryManifest(t *testing.T) {
	root := &axmlElem{
		tag:   "manifest",
		attrs: []axmlAttr{{name: "package", kind: axmlString, sval: "com.bin.app"}},
		kids: []*axmlElem{
			{tag: "permission", attrs: []axmlAttr{
				{name: "name", kind: axmlString, sval: "com.bin.app.SIG"},
				{name: "protectionLevel", kind: axmlHex, ival: 0x12},
			}},
			{tag: "permission", attrs: []axmlAttr{
				{name: "name", kind: axmlString, sval: "com.bin.app.DEC"},
				{name: "protectionLevel", kind: axmlInt, ival: 1},
			}},
			{
				tag: "application",
				attrs: []axmlAttr{
					{name: "fullBackupContent", kind: axmlRef, ival: 0x7f120001},
					{name: "fullBackupOnly", kind: axmlBool, ival: 0},
				},
				kids: []*axmlElem{
					{
						tag: "activity",
						attrs: []axmlAttr{
							{name: "name", kind: axmlString, sval: ".Main"},
							{name: "launchMode", kind: axmlInt, ival: 3},
							{name: "taskAffinity", kind: axmlString, sval: "com.bin.task"},
						},
						kids: []*axmlElem{{
							tag:   "intent-filter",
							attrs: []axmlAttr{{name: "autoVerify", kind: axmlBool, ival: 0}},
							kids: []*axmlElem{
								{tag: "action", attrs: []axmlAttr{{name: "name", kind: axmlString, sval: "android.intent.action.VIEW"}}},
								{tag: "category", attrs: []axmlAttr{{name: "name", kind: axmlString, sval: "android.intent.category.BROWSABLE"}}},
								{tag: "data", attrs: []axmlAttr{{name: "scheme", kind: axmlString, sval: "https"}}},
							},
						}},
					},
					{tag: "meta-data", attrs: []axmlAttr{
						{name: "name", kind: axmlString, sval: "com.bin.app.server_url"},
						{name: "resource", kind: axmlRef, ival: 0x7f100002},
					}},
				},
			},
		},
	}
	paths := &axmlElem{tag: "paths", kids: []*axmlElem{
		{tag: "external-path", attrs: []axmlAttr{
			{name: "name", kind: axmlString, sval: "ext"},
			{name: "path", kind: axmlString, sval: "/"},
		}},
	}}
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":   encodeAXML(root),
		"res/xml/provider.xml":  encodeAXML(paths),
		"res/xml/not_paths.xml": encodeAXML(&axmlElem{tag: "preferences"}),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	wantPerms := []CustomPermission{
		{Name: "com.bin.app.DEC", ProtectionLevel: "dangerous"},
		{Name: "com.bin.app.SIG", ProtectionLevel: "signature|privileged"},
	}
	if !reflect.DeepEqual(s.CustomPerms, wantPerms) {
		t.Errorf("custom_permissions = %+v, want %+v", s.CustomPerms, wantPerms)
	}
	if s.App.FullBackupContent != "@0x7f120001" || !isFalse(s.App.FullBackupOnly) {
		t.Errorf("backup attributes = %q %v", s.App.FullBackupContent, s.App.FullBackupOnly)
	}
	main := findComponent(t, s, "activity", "com.bin.app.Main")
	if main.LaunchMode != "singleInstance" || main.TaskAffinity == nil || *main.TaskAffinity != "com.bin.task" {
		t.Errorf("task attributes = %q %v", main.LaunchMode, main.TaskAffinity)
	}
	if len(main.IntentFilters) != 1 || !isFalse(main.IntentFilters[0].AutoVerify) || !main.IntentFilters[0].WebLink {
		t.Errorf("intent filter = %+v", main.IntentFilters)
	}
	if !reflect.DeepEqual(s.MetaData, []MetaData{{Name: "com.bin.app.server_url", Resource: "@0x7f100002"}}) {
		t.Errorf("meta_data = %+v", s.MetaData)
	}
	want := []ProviderPathsFile{{File: "res/xml/provider.xml", Paths: []ProviderPath{
		{Type: "external-path", Name: "ext", Path: "/", Broad: true},
	}}}
	if !reflect.DeepEqual(s.ProviderPaths, want) {
		t.Errorf("provider_paths = %+v, want %+v", s.ProviderPaths, want)
	}
}

func TestProtectionLevelName(t *testing.T) {
	cases := map[string]string{
		"":                             "normal",
		"0":                            "normal",
		"0x2":                          "signature",
		"18":                           "signature|privileged",
		"0x12":                         "signature|privileged",
		"signatureOrSystem":            "signatureOrSystem",
		"signature|system":             "signature|privileged",
		"SIGNATURE | Privileged":       "signature|privileged",
		"dangerous|runtime|instant":    "dangerous|instant|runtime",
		"0x100002":                     "signature|0x100000",
		"signature|futureFlag":         "signature|futureFlag",
		"9":                            "0x9",
		"internal|vendorPrivileged":    "internal|vendorPrivileged",
		"normal|development|appop":     "normal|development|appop",
		"0x8ff2":                       "signature|privileged|development|appop|pre23|installer|verifier|preinstalled|setup|vendorPrivileged",
		"signature|privileged|unknown": "signature|privileged|unknown",
	}
	for in, want := range cases {
		if got := protectionLevelName(in); got != want {
			t.Errorf("protectionLevelName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLaunchModeName(t *testing.T) {
	cases := map[string]string{
		"": "", "0": "standard", "1": "singleTop", "2": "singleTask", "3": "singleInstance",
		"4": "singleInstancePerTask", "singletask": "singleTask", "7": "7", "odd": "odd",
	}
	for in, want := range cases {
		if got := launchModeName(in); got != want {
			t.Errorf("launchModeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAndroidAttrNameStaticFacts(t *testing.T) {
	cases := map[uint32]string{
		0x01010009: "protectionLevel", 0x0101000a: "permissionGroup", 0x0101000b: "sharedUserId",
		0x0101001b: "grantUriPermissions", 0x01010024: "value", 0x01010025: "resource",
		0x0101027f: "backupAgent", 0x01010473: "fullBackupOnly", 0x010104eb: "fullBackupContent",
		0x010104ee: "autoVerify",
		// unchanged neighbours
		0x01010008: "writePermission", 0x0101001d: "launchMode", 0x010104ec: "usesCleartextTraffic",
	}
	for id, want := range cases {
		if got := androidAttrName(id); got != want {
			t.Errorf("androidAttrName(0x%08x) = %q, want %q", id, got, want)
		}
	}
}

func TestMetaDataSecretRule(t *testing.T) {
	cases := []struct {
		name, value string
		want        bool
	}{
		{"com.example.API_KEY", "abcdefgh12345678", true},
		{"com.example.API_KEY", "@0x7f120001", false},
		{"com.example.API_KEY", "true", false},
		{"com.example.API_KEY", "1234567890", false},
		{"com.example.API_KEY", "short", false},
		{"com.example.endpoint", "https://api.example.com/v1", false},
		{"com.example.endpoint", "AKIAABCDEFGHIJKLMNOP", true},
		// A literal that starts with "@" is not a resource reference.
		{"com.example.db_password", "@S3cretValue!", true},
		{"com.example.API_KEY", "@string/maps_key", false},
		{"com.example.API_KEY", "@android:string/ok", false},
		{"com.example.API_KEY", "@0x7f120001", false},
		{"com.example.API_KEY", "@0x7f120001-not-a-reference", true},
		// A URL with credentials is redacted whatever its name says.
		{"com.example.API_BASE_URL", "https://deploy:hunter2@api.example.com/v1", true},
		{"com.example.API_BASE_URL", "ftp://u@h", true},
		{"com.example.API_BASE_URL", "https://api.example.com/v1?contact=a@b.example", false},
	}
	for _, c := range cases {
		if got := metaDataSecret(c.name, c.value); got != c.want {
			t.Errorf("metaDataSecret(%q, %q) = %v, want %v", c.name, c.value, got, c.want)
		}
	}
}

// A list that reaches its cap says so: at the top level for the lists of the
// package, on the component and on the file for theirs.
func TestStaticFactsCapsAreReported(t *testing.T) {
	var m strings.Builder
	m.WriteString(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">`)
	for i := 0; i < maxCustomPermissions+3; i++ {
		fmt.Fprintf(&m, `<permission android:name="com.example.app.P%04d"/>`, i)
	}
	m.WriteString(`<application>`)
	for i := 0; i < maxMetaDataListed+2; i++ {
		fmt.Fprintf(&m, `<meta-data android:name="com.example.endpoint_%04d" android:value="v"/>`, i)
	}
	m.WriteString(`<provider android:name=".Files" android:authorities="com.example.app.files">`)
	for i := 0; i < maxComponentPathSpecs+1; i++ {
		fmt.Fprintf(&m, `<grant-uri-permission android:path="/p%d"/>`, i)
	}
	m.WriteString(`</provider><provider android:name=".Small" android:authorities="com.example.app.small">`)
	m.WriteString(`<grant-uri-permission android:path="/only"/></provider></application></manifest>`)

	var paths strings.Builder
	paths.WriteString(`<paths>`)
	for i := 0; i < maxProviderPathItems+1; i++ {
		fmt.Fprintf(&paths, `<files-path name="n%d" path="d%d/"/>`, i, i)
	}
	paths.WriteString(`</paths>`)

	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":    []byte(m.String()),
		"res/xml/file_paths.xml": []byte(paths.String()),
		"res/xml/small.xml":      []byte(`<paths><cache-path name="c" path="c/"/></paths>`),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if !reflect.DeepEqual(s.Truncated, []string{"custom_permissions", "meta_data"}) {
		t.Errorf("truncated = %v", s.Truncated)
	}
	if len(s.CustomPerms) != maxCustomPermissions || len(s.MetaData) != maxMetaDataListed {
		t.Errorf("lists are not cut at their caps: %d permissions, %d meta-data", len(s.CustomPerms), len(s.MetaData))
	}
	if big := findComponent(t, s, "provider", "com.example.app.Files"); !big.FactsTruncated || len(big.URIGrantPaths) != maxComponentPathSpecs {
		t.Errorf("provider over its cap: facts_truncated=%v, %d paths", big.FactsTruncated, len(big.URIGrantPaths))
	}
	if small := findComponent(t, s, "provider", "com.example.app.Small"); small.FactsTruncated || len(small.URIGrantPaths) != 1 {
		t.Errorf("provider under its cap: %+v", small)
	}
	if len(s.ProviderPaths) != 2 {
		t.Fatalf("provider_paths = %d files", len(s.ProviderPaths))
	}
	if f := s.ProviderPaths[0]; f.File != "res/xml/file_paths.xml" || !f.PathsTruncated || len(f.Paths) != maxProviderPathItems {
		t.Errorf("paths file over its cap: truncated=%v, %d entries", f.PathsTruncated, len(f.Paths))
	}
	if f := s.ProviderPaths[1]; f.PathsTruncated || len(f.Paths) != 1 {
		t.Errorf("paths file under its cap: %+v", f)
	}
}

func TestMetaDataRedactsLookalikesAndURLCredentials(t *testing.T) {
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application>
    <meta-data android:name="com.example.db_password" android:value="@P4ssw0rd-literal"/>
    <meta-data android:name="com.example.API_BASE_URL" android:value="https://deploy:hunter2secret@api.example.com/v1"/>
    <meta-data android:name="com.example.docs_url" android:value="https://docs.example.com/start"/>
    <service android:name=".Sync">
      <meta-data android:name="com.example.sync_endpoint" android:value="https://sync:topsecretvalue@sync.example.com/"/>
    </service>
  </application>
</manifest>`),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	raw, _ := json.Marshal(s)
	for _, secret := range []string{"P4ssw0rd-literal", "hunter2secret", "topsecretvalue"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("%q reached the document in clear", secret)
		}
	}
	if len(s.MetaData) != 3 || !s.MetaData[0].Redacted || !s.MetaData[1].Redacted || s.MetaData[2].Redacted {
		t.Fatalf("meta_data = %+v", s.MetaData)
	}
	if md := s.MetaData[2]; md.Name != "com.example.docs_url" || md.Value != "https://docs.example.com/start" {
		t.Errorf("a URL without credentials is no longer listed in clear: %+v", md)
	}
	sync := findComponent(t, s, "service", "com.example.app.Sync")
	if len(sync.MetaData) != 1 || !sync.MetaData[0].Redacted || len(sync.MetaData[0].ValueSHA256) != 64 {
		t.Errorf("component meta_data = %+v", sync.MetaData)
	}
}

// A compiled XML file stores a string once and can refer to it from every
// attribute. The document must stay small whatever the file does.
func TestStaticFactsBoundCopiedStrings(t *testing.T) {
	long := strings.Repeat("a", 30000)
	paths := &axmlElem{tag: "paths"}
	for i := 0; i < 120; i++ {
		paths.kids = append(paths.kids, &axmlElem{tag: "files-path", attrs: []axmlAttr{
			{name: "name", kind: axmlString, sval: long},
			{name: "path", kind: axmlString, sval: long},
		}})
	}
	rules := &axmlElem{tag: "full-backup-content"}
	for i := 0; i < 120; i++ {
		rules.kids = append(rules.kids, &axmlElem{tag: "exclude", attrs: []axmlAttr{
			{name: "domain", kind: axmlString, sval: long},
			{name: "path", kind: axmlString, sval: long},
		}})
	}
	provider := &axmlElem{tag: "provider", attrs: []axmlAttr{
		{name: "name", kind: axmlString, sval: ".Files"},
		{name: "authorities", kind: axmlString, sval: "com.example.app.files"},
		{name: "taskAffinity", kind: axmlString, sval: long},
	}}
	for i := 0; i < 40; i++ {
		provider.kids = append(provider.kids, &axmlElem{tag: "grant-uri-permission", attrs: []axmlAttr{
			{name: "pathPrefix", kind: axmlString, sval: long},
		}})
	}
	manifest := &axmlElem{
		tag:   "manifest",
		attrs: []axmlAttr{{name: "package", kind: axmlString, sval: "com.example.app"}, {name: "sharedUserId", kind: axmlString, sval: long}},
		kids: []*axmlElem{
			{tag: "permission", attrs: []axmlAttr{
				{name: "name", kind: axmlString, sval: long},
				{name: "protectionLevel", kind: axmlString, sval: long},
			}},
			{tag: "application", attrs: []axmlAttr{
				{name: "backupAgent", kind: axmlString, sval: long},
				{name: "taskAffinity", kind: axmlString, sval: long},
			}, kids: []*axmlElem{
				provider,
				{tag: "meta-data", attrs: []axmlAttr{
					{name: "name", kind: axmlString, sval: "com.example.endpoint." + long},
					{name: "value", kind: axmlString, sval: long},
					{name: "resource", kind: axmlString, sval: long},
				}},
			}},
		},
	}
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":      encodeAXML(manifest),
		"res/xml/file_paths.xml":   encodeAXML(paths),
		"res/xml/backup_rules.xml": encodeAXML(rules),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	limit := maxFactStringLen + len("...")
	check := func(what, v string) {
		t.Helper()
		if len(v) > limit {
			t.Errorf("%s is %d bytes, over the %d byte bound", what, len(v), limit)
		}
	}
	check("shared_user_id", s.App.SharedUserID)
	check("backup_agent", s.App.BackupAgent)
	if s.App.TaskAffinity == nil {
		t.Fatal("application task affinity missing")
	}
	check("application task affinity", *s.App.TaskAffinity)
	if *s.App.TaskAffinity != strings.Repeat("a", maxFactStringLen)+"..." {
		t.Errorf("the cut application task affinity does not end in the cut marker: %d bytes", len(*s.App.TaskAffinity))
	}
	if len(s.CustomPerms) != 1 || len(s.ProviderPaths) != 1 || len(s.BackupRules) != 1 || len(s.MetaData) != 1 {
		t.Fatalf("facts = %d permissions, %d paths files, %d rules files, %d meta-data",
			len(s.CustomPerms), len(s.ProviderPaths), len(s.BackupRules), len(s.MetaData))
	}
	check("custom permission name", s.CustomPerms[0].Name)
	check("protection level", s.CustomPerms[0].ProtectionLevel)
	check("meta-data name", s.MetaData[0].Name)
	check("meta-data resource", s.MetaData[0].Resource)
	if md := s.MetaData[0]; md.Redacted || md.Value != strings.Repeat("a", maxFactStringLen)+"..." {
		t.Errorf("a long clear meta-data value is not cut with the cut marker: redacted = %v, %d bytes", md.Redacted, len(md.Value))
	}
	if got := s.ProviderPaths[0].Paths[0].Path; got != strings.Repeat("a", maxFactStringLen)+"..." {
		t.Errorf("a cut value does not end in the cut marker: %d bytes", len(got))
	}
	for _, p := range s.ProviderPaths[0].Paths {
		check("provider path name", p.Name)
		check("provider path", p.Path)
	}
	for _, r := range s.BackupRules[0].Rules {
		check("backup rule domain", r.Domain)
		check("backup rule path", r.Path)
	}
	files := findComponent(t, s, "provider", "com.example.app.Files")
	if files.TaskAffinity == nil {
		t.Fatal("task affinity missing")
	}
	check("task affinity", *files.TaskAffinity)
	for _, g := range files.URIGrantPaths {
		check("uri grant path", g.PathPrefix)
	}
	raw, _ := json.Marshal(s)
	// 120 + 120 + 40 entries of two or three strings each, every one copied
	// from a 30 kB string: about 15 MB without the bound.
	if len(raw) > 400<<10 {
		t.Errorf("the document is %d bytes", len(raw))
	}
}

func TestNoteTruncatedIsSortedAndUnique(t *testing.T) {
	s := &Surface{}
	for _, list := range []string{"urls", "assets", "urls", "meta_data", "assets", "component_facts"} {
		s.noteTruncated(list)
	}
	if want := []string{"assets", "component_facts", "meta_data", "urls"}; !reflect.DeepEqual(s.Truncated, want) {
		t.Errorf("truncated = %v, want %v", s.Truncated, want)
	}
}

// The per-component lists share one cap over all components of the package.
func TestComponentFactsSharedCap(t *testing.T) {
	var m strings.Builder
	m.WriteString(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application>`)
	providers := maxComponentPathSpecsAll/maxComponentPathSpecs + 2
	for p := 0; p < providers; p++ {
		fmt.Fprintf(&m, `<provider android:name=".P%03d" android:authorities="com.example.app.p%03d">`, p, p)
		for i := 0; i < maxComponentPathSpecs; i++ {
			fmt.Fprintf(&m, `<grant-uri-permission android:path="/p%d"/>`, i)
		}
		m.WriteString(`</provider>`)
	}
	services := maxComponentMetaDataAll/maxComponentMetaData + 2
	for sv := 0; sv < services; sv++ {
		fmt.Fprintf(&m, `<service android:name=".S%03d">`, sv)
		for i := 0; i < maxComponentMetaData; i++ {
			fmt.Fprintf(&m, `<meta-data android:name="com.example.endpoint_%02d" android:value="v"/>`, i)
		}
		m.WriteString(`</service>`)
	}
	m.WriteString(`</application></manifest>`)
	s, err := ParseAPK(buildZip(t, map[string][]byte{"AndroidManifest.xml": []byte(m.String())}))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if !reflect.DeepEqual(s.Truncated, []string{"component_facts"}) {
		t.Errorf("truncated = %v", s.Truncated)
	}
	specs, meta, flagged := 0, 0, 0
	for _, c := range s.Components {
		specs += len(c.URIGrantPaths)
		meta += len(c.MetaData)
		if c.FactsTruncated {
			flagged++
		}
	}
	if specs != maxComponentPathSpecsAll || meta != maxComponentMetaDataAll {
		t.Errorf("kept %d path entries and %d meta-data entries, want the shared caps %d and %d",
			specs, meta, maxComponentPathSpecsAll, maxComponentMetaDataAll)
	}
	if flagged != 4 {
		t.Errorf("%d components are marked facts_truncated, want the 2 providers and 2 services past the caps", flagged)
	}
}

func testCertificate(t *testing.T, subject pkix.Name) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      subject,
		NotBefore:    time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:     time.Date(2054, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func derTLV(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	out := []byte{tag}
	switch n := len(body); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

// testPKCS7 builds the outer structure of a PKCS #7 SignedData that carries
// the given certificates, as a META-INF signature block file does.
func testPKCS7(certs ...[]byte) []byte {
	oidSignedData := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	oidData := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
	signed := derTLV(0x30,
		[]byte{0x02, 0x01, 0x01},
		derTLV(0x31),
		derTLV(0x30, oidData),
		derTLV(0xa0, certs...),
		derTLV(0x31),
	)
	return derTLV(0x30, oidSignedData, derTLV(0xa0, signed))
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

func lengthPrefixed(parts ...[]byte) []byte {
	body := bytes.Join(parts, nil)
	return append(le32(uint32(len(body))), body...)
}

// testSchemeValue builds the value of one scheme v2 or v3 entry with a single
// signer that carries the given certificates.
func testSchemeValue(certs ...[]byte) []byte {
	var list []byte
	for _, c := range certs {
		list = append(list, lengthPrefixed(c)...)
	}
	signedData := bytes.Join([][]byte{lengthPrefixed(), lengthPrefixed(list), lengthPrefixed()}, nil)
	signer := bytes.Join([][]byte{lengthPrefixed(signedData), lengthPrefixed(), lengthPrefixed()}, nil)
	return lengthPrefixed(lengthPrefixed(signer))
}

type sigBlockEntry struct {
	id    uint32
	value []byte
}

// withSigningBlock inserts an APK Signing Block in front of the central
// directory of a zip without a comment and moves the directory offset.
func withSigningBlock(t *testing.T, zipData []byte, entries ...sigBlockEntry) []byte {
	t.Helper()
	eocd := len(zipData) - 22
	if eocd < 0 || binary.LittleEndian.Uint32(zipData[eocd:]) != zipEOCDSignature {
		t.Fatal("test zip has no plain end of central directory record")
	}
	cd := int(binary.LittleEndian.Uint32(zipData[eocd+16:]))
	var pairs []byte
	for _, e := range entries {
		pairs = append(pairs, le64(uint64(4+len(e.value)))...)
		pairs = append(pairs, le32(e.id)...)
		pairs = append(pairs, e.value...)
	}
	size := uint64(len(pairs) + 8 + 16)
	block := bytes.Join([][]byte{le64(size), pairs, le64(size), []byte(apkSigBlockMagic)}, nil)
	out := bytes.Join([][]byte{zipData[:cd], block, zipData[cd:]}, nil)
	binary.LittleEndian.PutUint32(out[len(out)-22+16:], uint32(cd+len(block)))
	return out
}

const minimalManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application/></manifest>`

func TestSigningV1DebugCertificate(t *testing.T) {
	debug := testCertificate(t, pkix.Name{CommonName: "Android Debug", Organization: []string{"Android"}, Country: []string{"US"}})
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":  []byte(minimalManifest),
		"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n"),
		"META-INF/CERT.SF":     []byte("Signature-Version: 1.0\n"),
		"META-INF/CERT.RSA":    testPKCS7(debug),
		"META-INF/sub/X.RSA":   testPKCS7(debug),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil || !reflect.DeepEqual(s.Signing.Schemes, []string{"v1"}) {
		t.Fatalf("signing = %+v", s.Signing)
	}
	if !s.Signing.DebugCertificate || len(s.Signing.Certificates) != 1 {
		t.Fatalf("debug certificate not reported once: %+v", s.Signing)
	}
	sum := sha256.Sum256(debug)
	c := s.Signing.Certificates[0]
	if c.SHA256 != hex.EncodeToString(sum[:]) || !c.Debug || c.Unparsed ||
		c.Subject != "CN=Android Debug,O=Android,C=US" ||
		c.NotBefore != "2024-01-02T03:04:05Z" || c.NotAfter != "2054-01-02T03:04:05Z" {
		t.Errorf("certificate = %+v", c)
	}
}

func TestSigningV1NeedsSignatureFilePair(t *testing.T) {
	cert := testCertificate(t, pkix.Name{CommonName: "Android Debug"})
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/CERT.RSA":   testPKCS7(cert),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil || len(s.Signing.Schemes) != 0 || len(s.Signing.Certificates) != 0 || s.Signing.DebugCertificate {
		t.Errorf("a block file without a .SF file was read as a v1 signature: %+v", s.Signing)
	}
}

func TestSigningBlockSchemes(t *testing.T) {
	release := testCertificate(t, pkix.Name{CommonName: "Example Release", Organization: []string{"Example Corp"}})
	rotated := testCertificate(t, pkix.Name{CommonName: "Example Release 2"})
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	signed := withSigningBlock(t, plain,
		sigBlockEntry{0x42726577, bytes.Repeat([]byte{0}, 64)},
		sigBlockEntry{apkSigSchemeV2, testSchemeValue(release)},
		sigBlockEntry{apkSigSchemeV3, testSchemeValue(release)},
		sigBlockEntry{apkSigSchemeV31, testSchemeValue(rotated)},
	)
	s, err := ParseAPK(writeAPK(t, signed))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.App.Package != "com.example.app" {
		t.Fatalf("the package is no longer readable after the block was inserted: %+v", s.App)
	}
	if s.Signing == nil || !reflect.DeepEqual(s.Signing.Schemes, []string{"v2", "v3", "v3.1"}) {
		t.Fatalf("signing = %+v", s.Signing)
	}
	if s.Signing.DebugCertificate || s.Signing.SigningBlockUnread || len(s.Signing.Certificates) != 2 {
		t.Fatalf("certificates = %+v", s.Signing)
	}
	subjects := []string{s.Signing.Certificates[0].Subject, s.Signing.Certificates[1].Subject}
	if !(subjects[0] == "CN=Example Release,O=Example Corp" && subjects[1] == "CN=Example Release 2") &&
		!(subjects[1] == "CN=Example Release,O=Example Corp" && subjects[0] == "CN=Example Release 2") {
		t.Errorf("subjects = %v", subjects)
	}
	if s.Signing.Certificates[0].SHA256 >= s.Signing.Certificates[1].SHA256 {
		t.Errorf("certificates are not sorted by fingerprint: %+v", s.Signing.Certificates)
	}
}

func TestSigningUnsignedAndMalformed(t *testing.T) {
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	s, err := ParseAPK(writeAPK(t, plain))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil || s.Signing.Schemes == nil || len(s.Signing.Schemes) != 0 || len(s.Signing.Certificates) != 0 {
		t.Fatalf("unsigned package: signing = %+v", s.Signing)
	}

	// A scheme entry whose content is not the expected nesting, and one that is
	// not a certificate: the scheme is reported, nothing is invented.
	garbage := withSigningBlock(t, plain,
		sigBlockEntry{apkSigSchemeV2, []byte{0xff, 0xff, 0xff, 0x7f, 1, 2, 3}},
		sigBlockEntry{apkSigSchemeV3, testSchemeValue([]byte("not a certificate"))},
	)
	s, err = ParseAPK(writeAPK(t, garbage))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil {
		t.Fatal("no signing object for a package with a signing block")
	}
	if !reflect.DeepEqual(s.Signing.Schemes, []string{"v2", "v3"}) || len(s.Signing.Certificates) != 1 ||
		!s.Signing.Certificates[0].Unparsed || s.Signing.Certificates[0].Subject != "" || s.Signing.DebugCertificate {
		t.Errorf("malformed entries: signing = %+v", s.Signing)
	}

	// A pair length that runs past the block ends the walk without a panic.
	if v2, v3, v31, certs, cut := parseSigningBlock(append(le64(1<<40), make([]byte, 40)...)); v2 || v3 || v31 || certs != nil || cut {
		t.Errorf("an overlong pair was accepted: %v %v %v %v %v", v2, v3, v31, certs, cut)
	}
	if got, cut := pkcs7Certificates([]byte{0x30, 0x03, 0x02, 0x01, 0x01}); got != nil || cut {
		t.Errorf("a structure that is not SignedData gave certificates: %v %v", got, cut)
	}
	if got, cut := signerCertificates([]byte{1, 0, 0}); got != nil || cut {
		t.Errorf("a truncated signer list gave certificates: %v %v", got, cut)
	}
}

func TestReadSigningBlockZip64AndMissing(t *testing.T) {
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	if block, unread := readSigningBlock(writeAPK(t, plain)); block != nil || unread {
		t.Errorf("a zip without a block: block=%v unread=%v", block != nil, unread)
	}
	zip64 := bytes.Clone(plain)
	binary.LittleEndian.PutUint32(zip64[len(zip64)-22+16:], 0xffffffff)
	if block, unread := readSigningBlock(writeAPK(t, zip64)); block != nil || !unread {
		t.Errorf("a zip64 directory offset: block=%v unread=%v, want unread", block != nil, unread)
	}
	if block, unread := readSigningBlock(writeAPK(t, []byte("short"))); block != nil || unread {
		t.Errorf("a file that is not a zip: block=%v unread=%v", block != nil, unread)
	}
	if block, unread := readSigningBlock(filepath.Join(t.TempDir(), "missing.apk")); block != nil || unread {
		t.Errorf("a missing file: block=%v unread=%v", block != nil, unread)
	}
}

func TestFrameworkDetection(t *testing.T) {
	hermes := append(bytes.Clone(hermesMagic), 0, 1, 2, 3)
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":                      []byte(minimalManifest),
		"lib/arm64-v8a/libflutter.so":              []byte("x"),
		"lib/armeabi-v7a/libflutter.so":            []byte("x"),
		"lib/arm64-v8a/libapp.so":                  []byte("x"),
		"assets/flutter_assets/AssetManifest.json": []byte("{}"),
		"assets/flutter_assets/fonts/a.ttf":        []byte("x"),
		"assets/index.android.bundle":              hermes,
		"lib/arm64-v8a/libhermes.so":               []byte("x"),
		"assets/www/cordova.js":                    []byte("// cordova"),
		"assets/libunity.so":                       []byte("x"),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	yes := true
	want := []Framework{
		{Name: "cordova", Evidence: []string{"assets/www/cordova.js"}},
		{Name: "flutter", Evidence: []string{
			"assets/flutter_assets/AssetManifest.json", "lib/arm64-v8a/libflutter.so", "lib/armeabi-v7a/libflutter.so",
		}},
		{Name: "react_native", Evidence: []string{"assets/index.android.bundle", "lib/arm64-v8a/libhermes.so"}, HermesBytecode: &yes},
	}
	if !reflect.DeepEqual(s.Frameworks, want) {
		got, _ := json.Marshal(s.Frameworks)
		t.Errorf("frameworks = %s", got)
	}

	text := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":         []byte(minimalManifest),
		"assets/index.android.bundle": []byte("var __BUNDLE_START_TIME__=this.nativePerformanceNow();"),
	})
	s, err = ParseAPK(text)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if len(s.Frameworks) != 1 || s.Frameworks[0].Name != "react_native" || !isFalse(s.Frameworks[0].HermesBytecode) {
		t.Errorf("a JavaScript text bundle: frameworks = %+v", s.Frameworks)
	}
}

func splitManifest(pkg, split string, feature bool, body string) []byte {
	attrs := ` package="` + pkg + `"`
	if split != "" {
		attrs += ` split="` + split + `"`
	}
	if feature {
		attrs += ` android:isFeatureSplit="true"`
	}
	return []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"` + attrs + `>` + body + `</manifest>`)
}

func TestSplitArchive(t *testing.T) {
	base := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "", false,
			`<uses-permission android:name="android.permission.INTERNET"/><application><activity android:name=".Main" android:exported="true"/></application>`),
		"classes.dex": []byte("https://api.split.example/v1"),
	})
	abi := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml":        splitManifest("com.example.split", "config.arm64_v8a", false, `<application/>`),
		"lib/arm64-v8a/libnative.so": []byte("native"),
	})
	feature := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "feature_pay", true,
			`<uses-permission android:name="android.permission.NFC"/><application><activity android:name="com.example.split.pay.PayActivity" android:exported="true"/><activity android:name=".Main"/></application>`),
		"classes.dex": []byte("https://api.split.example/v1 https://pay.split.example/charge"),
	})
	other := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.other.app", "", false, `<application><activity android:name=".Other" android:exported="true"/></application>`),
	})
	nested := zipBytes(t, map[string][]byte{"base.apk": base})
	archive := writeAPK(t, zipBytes(t, map[string][]byte{
		"toc.pb":                        []byte("ignored"),
		"splits/base-master.apk":        base,
		"splits/base-arm64_v8a.apk":     abi,
		"splits/feature_pay-master.apk": feature,
		"zz/other.apk":                  other,
		"zz/junk.apk":                   []byte("not a zip"),
		"zz/nested.apk":                 nested,
	}))
	s, err := ParseAPK(archive)
	if err != nil {
		t.Fatalf("ParseAPK on a split archive: %v", err)
	}
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if s.APK.SHA256 != hex.EncodeToString(sum[:]) || s.APK.Size != int64(len(raw)) || s.APK.Path != archive {
		t.Errorf("apk = %+v, want the archive itself", s.APK)
	}
	if s.App.Package != "com.example.split" {
		t.Fatalf("package = %q", s.App.Package)
	}
	if s.Splits == nil || s.Splits.MembersSkipped != 3 || len(s.Splits.Members) != 3 {
		t.Fatalf("splits = %+v", s.Splits)
	}
	baseSum, abiSum := sha256.Sum256(base), sha256.Sum256(abi)
	wantMembers := []SplitMember{
		{Path: "splits/base-arm64_v8a.apk", SHA256: hex.EncodeToString(abiSum[:]), Size: int64(len(abi)), Split: "config.arm64_v8a"},
		{Path: "splits/base-master.apk", SHA256: hex.EncodeToString(baseSum[:]), Size: int64(len(base)), Base: true},
	}
	if !reflect.DeepEqual(s.Splits.Members[:2], wantMembers) {
		t.Errorf("members = %+v", s.Splits.Members)
	}
	if m := s.Splits.Members[2]; m.Path != "splits/feature_pay-master.apk" || m.Split != "feature_pay" || !m.Feature || m.Base {
		t.Errorf("feature member = %+v", m)
	}
	if !reflect.DeepEqual(s.Permissions, []string{"android.permission.INTERNET", "android.permission.NFC"}) {
		t.Errorf("permissions = %v", s.Permissions)
	}
	var names []string
	for _, c := range s.Components {
		names = append(names, c.Name)
	}
	if !reflect.DeepEqual(names, []string{"com.example.split.Main", "com.example.split.pay.PayActivity"}) {
		t.Errorf("components = %v", names)
	}
	// The activity declared by both the base and the feature split keeps the
	// declaration of the first member in name order, here the base.
	if main := findComponent(t, s, "activity", "com.example.split.Main"); !isTrue(main.Exported) {
		t.Errorf("Main = %+v", main)
	}
	if len(s.NativeLibs) != 1 || s.NativeLibs[0].Path != "splits/base-arm64_v8a.apk!/lib/arm64-v8a/libnative.so" {
		t.Errorf("native_libs = %+v", s.NativeLibs)
	}
	wantHosts := []HostRef{
		{Host: "api.split.example", Sources: []string{"splits/base-master.apk!/classes.dex", "splits/feature_pay-master.apk!/classes.dex"}},
		{Host: "pay.split.example", Sources: []string{"splits/feature_pay-master.apk!/classes.dex"}},
	}
	if !reflect.DeepEqual(s.Hosts, wantHosts) {
		t.Errorf("hosts = %+v", s.Hosts)
	}
	if !reflect.DeepEqual(s.URLs, []string{"https://api.split.example/v1", "https://pay.split.example/charge"}) {
		t.Errorf("urls = %v", s.URLs)
	}
	for _, c := range s.Components {
		if strings.HasPrefix(c.Name, "com.other.") {
			t.Errorf("a component of another package was merged: %+v", c)
		}
	}
}

func TestSplitArchiveWithoutBase(t *testing.T) {
	abi := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "config.arm64_v8a", false, `<application/>`),
	})
	archive := writeAPK(t, zipBytes(t, map[string][]byte{"split_config.arm64_v8a.apk": abi}))
	if _, err := ParseAPK(archive); err == nil || !strings.Contains(err.Error(), "no base APK") {
		t.Fatalf("an archive without a base APK: err = %v", err)
	}
}

func TestSplitAPKAttributes(t *testing.T) {
	apk := writeAPK(t, zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "feature_pay", true, `<application/>`),
	}))
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK on one split APK: %v", err)
	}
	if s.Splits == nil || s.Splits.Split != "feature_pay" || !isTrue(s.Splits.FeatureSplit) || s.Splits.Members != nil {
		t.Errorf("splits = %+v", s.Splits)
	}
	base := writeAPK(t, zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.split" android:isSplitRequired="true"><application/></manifest>`),
	}))
	s, err = ParseAPK(base)
	if err != nil {
		t.Fatalf("ParseAPK on a base APK: %v", err)
	}
	if s.Splits == nil || s.Splits.Split != "" || !isTrue(s.Splits.SplitRequired) {
		t.Errorf("splits of a base that requires splits = %+v", s.Splits)
	}
}

// The names of a signer certificate come from the package too.
func TestSigningBoundsCertificateNames(t *testing.T) {
	cert := testCertificate(t, pkix.Name{CommonName: strings.Repeat("n", 3000)})
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	s, err := ParseAPK(writeAPK(t, withSigningBlock(t, plain, sigBlockEntry{apkSigSchemeV2, testSchemeValue(cert)})))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil || len(s.Signing.Certificates) != 1 {
		t.Fatalf("signing = %+v", s.Signing)
	}
	c := s.Signing.Certificates[0]
	limit := maxFactStringLen + len("...")
	if c.Unparsed || len(c.Subject) != limit || len(c.Issuer) != limit || !strings.HasSuffix(c.Subject, "...") {
		t.Errorf("certificate names are not cut: unparsed = %v, subject %d bytes, issuer %d bytes", c.Unparsed, len(c.Subject), len(c.Issuer))
	}
}

// More certificates than are listed is said, and duplicates do not count.
func TestSigningCertificateCapIsReported(t *testing.T) {
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	fake := func(n int) [][]byte {
		var out [][]byte
		for i := 0; i < n; i++ {
			out = append(out, []byte(fmt.Sprintf("not a certificate, number %d", i)))
		}
		return out
	}
	signing := func(entries ...sigBlockEntry) *SigningInfo {
		t.Helper()
		s, err := ParseAPK(writeAPK(t, withSigningBlock(t, plain, entries...)))
		if err != nil {
			t.Fatalf("ParseAPK: %v", err)
		}
		if s.Signing == nil {
			t.Fatal("no signing object")
		}
		return s.Signing
	}
	over := signing(sigBlockEntry{apkSigSchemeV2, testSchemeValue(fake(maxSigningCerts + 1)...)})
	if len(over.Certificates) != maxSigningCerts || !over.CertificatesTruncated {
		t.Errorf("one certificate over the cap: %d listed, truncated = %v", len(over.Certificates), over.CertificatesTruncated)
	}
	exact := signing(sigBlockEntry{apkSigSchemeV2, testSchemeValue(fake(maxSigningCerts)...)},
		sigBlockEntry{apkSigSchemeV3, testSchemeValue(fake(maxSigningCerts)...)})
	if len(exact.Certificates) != maxSigningCerts || exact.CertificatesTruncated {
		t.Errorf("the same certificates in two schemes: %d listed, truncated = %v", len(exact.Certificates), exact.CertificatesTruncated)
	}
	spread := signing(sigBlockEntry{apkSigSchemeV2, testSchemeValue(fake(maxSigningCerts)...)},
		sigBlockEntry{apkSigSchemeV3, testSchemeValue([]byte("one more, in another scheme"))})
	if len(spread.Certificates) != maxSigningCerts || !spread.CertificatesTruncated {
		t.Errorf("a ninth certificate in another scheme: %d listed, truncated = %v", len(spread.Certificates), spread.CertificatesTruncated)
	}
	big := signing(sigBlockEntry{apkSigSchemeV2, testSchemeValue(make([]byte, maxSigningCertBytes+1))})
	if len(big.Certificates) != 0 || !big.CertificatesTruncated {
		t.Errorf("a certificate over the size limit: %d listed, truncated = %v", len(big.Certificates), big.CertificatesTruncated)
	}
	var elements [][]byte
	for _, f := range fake(maxSigningCerts + 2) {
		elements = append(elements, derTLV(0x30, f))
	}
	if certs, cut := pkcs7Certificates(testPKCS7(elements...)); len(certs) != maxSigningCerts || !cut {
		t.Errorf("a signature file over the cap: %d certificates, cut = %v", len(certs), cut)
	}
	if certs, cut := pkcs7Certificates(testPKCS7(elements[:maxSigningCerts]...)); len(certs) != maxSigningCerts || cut {
		t.Errorf("a signature file at the cap: %d certificates, cut = %v", len(certs), cut)
	}
}

// Lists that grow past their cap only once the members are merged say so, and
// application meta-data of a feature split is not lost.
func TestSplitArchiveMergedListsAndMetaData(t *testing.T) {
	assets := func(prefix string, n int) map[string][]byte {
		files := map[string][]byte{}
		for i := 0; i < n; i++ {
			files[fmt.Sprintf("assets/%s%03d.txt", prefix, i)] = []byte("x")
		}
		return files
	}
	baseFiles := assets("base", maxAssetsListed-50)
	baseFiles["AndroidManifest.xml"] = splitManifest("com.example.split", "", false,
		`<application><meta-data android:name="com.example.base_endpoint" android:value="https://api.split.example/"/></application>`)
	featureFiles := assets("feature", maxAssetsListed-50)
	featureFiles["AndroidManifest.xml"] = splitManifest("com.example.split", "feature_pay", true,
		`<application><meta-data android:name="com.example.pay_endpoint" android:value="https://pay.split.example/"/><meta-data android:name="com.example.base_endpoint" android:value="https://api.split.example/"/></application>`)
	longName := strings.Repeat("d", maxSplitMemberName) + ".apk"
	archive := writeAPK(t, zipBytes(t, map[string][]byte{
		"base.apk":        zipBytes(t, baseFiles),
		"feature_pay.apk": zipBytes(t, featureFiles),
		longName:          zipBytes(t, baseFiles),
	}))
	s, err := ParseAPK(archive)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if len(s.Assets) != maxAssetsListed || !reflect.DeepEqual(s.Truncated, []string{"assets"}) {
		t.Errorf("%d assets, truncated = %v", len(s.Assets), s.Truncated)
	}
	want := []MetaData{
		{Name: "com.example.base_endpoint", Value: "https://api.split.example/"},
		{Name: "com.example.pay_endpoint", Value: "https://pay.split.example/"},
	}
	if !reflect.DeepEqual(s.MetaData, want) {
		t.Errorf("meta_data = %+v", s.MetaData)
	}
	if s.Splits == nil || len(s.Splits.Members) != 2 || s.Splits.MembersSkipped != 1 {
		t.Errorf("a member whose name is over the prefix bound was not skipped: %+v", s.Splits)
	}

	single, err := ParseAPK(writeAPK(t, zipBytes(t, func() map[string][]byte {
		files := assets("one", maxAssetsListed+1)
		files["AndroidManifest.xml"] = []byte(minimalManifest)
		return files
	}())))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if len(single.Assets) != maxAssetsListed || !reflect.DeepEqual(single.Truncated, []string{"assets"}) {
		t.Errorf("single APK: %d assets, truncated = %v", len(single.Assets), single.Truncated)
	}
}

// Many raw meta-data elements can point at one large shared string; the work
// budget stops classification before every element scans the whole value.
func TestMetaDataWorkBudgetStopsClassification(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	app := &xmlNode{Tag: "application"}
	for i := 0; i < 2000; i++ {
		app.Kids = append(app.Kids, &xmlNode{
			Tag: "meta-data",
			Attrs: map[string]string{
				"name":  fmt.Sprintf("com.example.endpoint_%04d", i),
				"value": big,
			},
		})
	}
	budget := newMetaDataBudget()
	out, cut := collectMetaData(app, maxMetaDataListed, budget)
	if !cut || len(out) != 1 {
		t.Fatalf("budget: %d entries, cut = %v; want 1 entry cut by the budget", len(out), cut)
	}
	if budget.remaining <= 0 || !budget.exhausted {
		t.Errorf("budget remaining = %d, exhausted = %v after the first entry", budget.remaining, budget.exhausted)
	}

	irrelevant := &xmlNode{Tag: "application", Kids: []*xmlNode{{
		Tag:   "meta-data",
		Attrs: map[string]string{"name": "com.example.theme", "value": "dark"},
	}}}
	if out, cut := collectMetaData(irrelevant, 0, newMetaDataBudget()); cut || len(out) != 0 {
		t.Errorf("zero limit with no relevant metadata: %d entries, cut = %v", len(out), cut)
	}
	if _, cut := collectMetaData(app, 0, newMetaDataBudget()); !cut {
		t.Error("zero limit with relevant metadata was not marked truncated")
	}
}

// A huge whitespace-only value or name is charged before trimming, so it
// cannot bypass the metadata budget through attrString.
func TestMetaDataWhitespaceDoesNotBypassBudget(t *testing.T) {
	space := strings.Repeat(" ", 1<<20)
	hugeName := space + "x"
	withValue := &xmlNode{Tag: "application"}
	withName := &xmlNode{Tag: "application"}
	for i := 0; i < 20; i++ {
		withValue.Kids = append(withValue.Kids, &xmlNode{
			Tag: "meta-data",
			Attrs: map[string]string{
				"name":  fmt.Sprintf("com.example.endpoint_%02d", i),
				"value": space,
			},
		})
		withName.Kids = append(withName.Kids, &xmlNode{
			Tag: "meta-data",
			Attrs: map[string]string{
				"name":  hugeName,
				"value": "v",
			},
		})
	}
	if out, cut := collectMetaData(withValue, 20, newMetaDataBudget()); !cut || len(out) != 1 {
		t.Errorf("whitespace value: %d entries, cut = %v; want 1 entry cut by the budget", len(out), cut)
	}
	if out, cut := collectMetaData(withName, 20, newMetaDataBudget()); !cut || len(out) != 0 {
		t.Errorf("whitespace name: %d entries, cut = %v; want 0 entries cut by the budget", len(out), cut)
	}
}

// Lists that grow past their cap only once the members are merged say so, and
// the combined component limits hold across members.
func TestSplitMergeEnforcesDocumentCaps(t *testing.T) {
	member := func(tag string) *Surface {
		s := &Surface{}
		for i := 0; i < 30; i++ {
			c := Component{Type: "provider", Name: fmt.Sprintf("%s.P%02d", tag, i)}
			for j := 0; j < maxComponentPathSpecs; j++ {
				c.URIGrantPaths = append(c.URIGrantPaths, PathSpec{Path: fmt.Sprintf("/p%d", j)})
			}
			for j := 0; j < maxComponentMetaData; j++ {
				c.MetaData = append(c.MetaData, MetaData{
					Name:  fmt.Sprintf("com.example.key_%02d_%02d", i, j),
					Value: "v",
				})
			}
			s.Components = append(s.Components, c)
		}
		for i := 0; i < 400; i++ {
			s.CustomPerms = append(s.CustomPerms, CustomPermission{Name: fmt.Sprintf("%s.PERM%03d", tag, i)})
		}
		for i := 0; i < 40; i++ {
			s.ProviderPaths = append(s.ProviderPaths, ProviderPathsFile{
				File: fmt.Sprintf("res/xml/%s_paths_%02d.xml", tag, i),
			})
			s.BackupRules = append(s.BackupRules, BackupRulesFile{
				File: fmt.Sprintf("res/xml/%s_backup_%02d.xml", tag, i),
				Kind: "full-backup-content",
			})
		}
		return s
	}
	m := newSplitMerge()
	m.add(member("a"), "a.apk!/")
	m.add(member("b"), "b.apk!/")
	var dst Surface
	m.finish(&dst)

	pathSpecs, metaData := 0, 0
	for _, c := range dst.Components {
		pathSpecs += len(c.URIGrantPaths) + len(c.PathPermissions)
		metaData += len(c.MetaData)
	}
	if pathSpecs != maxComponentPathSpecsAll {
		t.Errorf("merged path specs = %d, want %d", pathSpecs, maxComponentPathSpecsAll)
	}
	if metaData != maxComponentMetaDataAll {
		t.Errorf("merged component metadata = %d, want %d", metaData, maxComponentMetaDataAll)
	}
	if len(dst.CustomPerms) != maxCustomPermissions {
		t.Errorf("merged custom_permissions = %d, want %d", len(dst.CustomPerms), maxCustomPermissions)
	}
	if len(dst.ProviderPaths) != maxProviderPathFiles {
		t.Errorf("merged provider_paths = %d, want %d", len(dst.ProviderPaths), maxProviderPathFiles)
	}
	if len(dst.BackupRules) != maxBackupRuleFiles {
		t.Errorf("merged backup_rules = %d, want %d", len(dst.BackupRules), maxBackupRuleFiles)
	}
	want := []string{"backup_rules", "component_facts", "custom_permissions", "provider_paths"}
	if !reflect.DeepEqual(dst.Truncated, want) {
		t.Errorf("truncated = %v, want %v", dst.Truncated, want)
	}
	if dst.Components[0].FactsTruncated {
		t.Error("the first component under every cap is marked truncated")
	}
	if !dst.Components[len(dst.Components)-1].FactsTruncated {
		t.Error("the component cut by the shared cap is not marked truncated")
	}
}

// A package with none of the additional facts gains only the signing object,
// and two runs over the same file give the same bytes.
func TestStaticFactsAdditiveAndDeterministic(t *testing.T) {
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application><activity android:name=".Main"/></application></manifest>`),
		"res/xml/other.xml":   []byte(`<preferences/>`),
	})
	first, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	a, _ := json.Marshal(first)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(a, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"custom_permissions", "provider_paths", "backup_rules", "meta_data", "frameworks", "splits", "truncated"} {
		if _, ok := doc[key]; ok {
			t.Errorf("key %q is present for a package that has no such fact", key)
		}
	}
	if string(doc["signing"]) != `{"schemes":[]}` {
		t.Errorf("signing = %s", doc["signing"])
	}
	for _, key := range []string{"schema", "apk", "app", "permissions", "components", "urls", "hosts", "secrets", "native_libs"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("existing key %q is missing", key)
		}
	}
	if string(doc["components"]) != `[{"type":"activity","name":"com.example.app.Main","exported_effective":false,"has_intent_filter":false}]` {
		t.Errorf("an existing component gained fields: %s", doc["components"])
	}

	rich := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":       []byte(staticFactsManifest),
		"res/xml/file_paths.xml":    []byte(`<paths><files-path name="a" path="a/"/></paths>`),
		"res/xml/backup_rules.xml":  []byte(`<full-backup-content><exclude domain="file" path="x"/></full-backup-content>`),
		"lib/arm64-v8a/libunity.so": []byte("x"),
	})
	one, err := ParseAPK(rich)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	two, err := ParseAPK(rich)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	x, _ := json.Marshal(one)
	y, _ := json.Marshal(two)
	if !bytes.Equal(x, y) {
		t.Error("two runs over the same package gave different documents")
	}
}
