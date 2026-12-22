package android

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildZip(t *testing.T, files map[string][]byte) string {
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
	path := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write apk: %v", err)
	}
	return path
}

func findComponent(t *testing.T, s *Surface, kind, name string) Component {
	t.Helper()
	for _, c := range s.Components {
		if c.Type == kind && c.Name == name {
			return c
		}
	}
	t.Fatalf("component %s %s not found in %+v", kind, name, s.Components)
	return Component{}
}

func TestParseAPKPlainXMLManifest(t *testing.T) {
	manifest := []byte(`<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.app" android:versionCode="42" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <application android:label="Example" android:debuggable="true"
      android:allowBackup="false" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="myapp" android:host="open" android:pathPrefix="/item"/>
      </intent-filter>
    </activity>
    <service android:name="com.example.app.SyncService"/>
    <receiver android:name=".BootReceiver">
      <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED"/></intent-filter>
    </receiver>
    <provider android:name=".DataProvider" android:exported="false"
        android:authorities="com.example.app.data;com.example.provider"
        android:readPermission="com.example.READ"/>
  </application>
</manifest>`)
	nsc := []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false"/>
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="true">api.example.com</domain>
    <domain includeSubdomains="false">legacy.example.org</domain>
  </domain-config>
  <domain-config>
    <domain>secure.example.com</domain>
    <pin-set expiration="2027-01-01">
      <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
    </pin-set>
  </domain-config>
</network-security-config>`)
	dex := []byte("xxxx https://api.example.com/v1/users?a=1 yyyy http://10.0.0.5:8080/admin " +
		"AIzaSyA1234567890abcdefghijklmnopqrstuv zzzz")
	assets := []byte(`{"endpoint":"https://cdn.example.net/static/app.js"}`)
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":                 manifest,
		"classes.dex":                         dex,
		"res/xml/network_security_config.xml": nsc,
		"assets/app-config.json":              assets,
		"lib/arm64-v8a/libfoo.so":             []byte("not really an elf"),
	})

	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Schema != SchemaVersion {
		t.Fatalf("schema = %q", s.Schema)
	}
	if s.APK.SHA256 == "" || len(s.APK.SHA256) != 64 {
		t.Fatalf("apk sha256 = %q", s.APK.SHA256)
	}
	if s.App.Package != "com.example.app" || s.App.VersionCode != "42" ||
		s.App.VersionName != "1.2.3" || s.App.MinSDK != "21" || s.App.TargetSDK != "34" {
		t.Fatalf("app identity = %+v", s.App)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Fatalf("debuggable not true: %+v", s.App.Debuggable)
	}
	if s.App.AllowBackup == nil || *s.App.AllowBackup {
		t.Fatalf("allowBackup not false: %+v", s.App.AllowBackup)
	}
	if s.App.UsesCleartext == nil || !*s.App.UsesCleartext {
		t.Fatalf("usesCleartextTraffic not true: %+v", s.App.UsesCleartext)
	}
	if len(s.Permissions) != 2 || s.Permissions[0] != "android.permission.CAMERA" ||
		s.Permissions[1] != "android.permission.INTERNET" {
		t.Fatalf("permissions = %v", s.Permissions)
	}
	act := findComponent(t, s, "activity", "com.example.app.MainActivity")
	if act.Exported == nil || !*act.Exported || !act.ExportedEffective || !act.HasIntentFilter {
		t.Fatalf("activity = %+v", act)
	}
	if len(act.IntentFilters) != 1 || len(act.IntentFilters[0].Actions) != 1 ||
		len(act.IntentFilters[0].Data) != 1 || act.IntentFilters[0].Data[0].Scheme != "myapp" ||
		act.IntentFilters[0].Data[0].Host != "open" || act.IntentFilters[0].Data[0].PathPrefix != "/item" {
		t.Fatalf("activity filters = %+v", act.IntentFilters)
	}
	svc := findComponent(t, s, "service", "com.example.app.SyncService")
	if svc.Exported != nil || svc.ExportedEffective || svc.HasIntentFilter {
		t.Fatalf("service = %+v", svc)
	}
	rcv := findComponent(t, s, "receiver", "com.example.app.BootReceiver")
	if rcv.Exported != nil || !rcv.ExportedEffective || !rcv.HasIntentFilter {
		t.Fatalf("receiver = %+v", rcv)
	}
	prov := findComponent(t, s, "provider", "com.example.app.DataProvider")
	if prov.Exported == nil || *prov.Exported || prov.ExportedEffective ||
		len(prov.Authorities) != 2 || prov.ReadPermission != "com.example.READ" {
		t.Fatalf("provider = %+v", prov)
	}
	if len(s.URLs) != 3 {
		t.Fatalf("urls = %v", s.URLs)
	}
	hosts := map[string]bool{}
	for _, h := range s.Hosts {
		hosts[h.Host] = true
	}
	for _, want := range []string{"api.example.com", "10.0.0.5", "cdn.example.net", "legacy.example.org", "secure.example.com"} {
		if !hosts[want] {
			t.Fatalf("host %q missing from %+v", want, s.Hosts)
		}
	}
	if hosts["open"] {
		t.Fatalf("deep-link host must not be listed as a network host: %+v", s.Hosts)
	}
	if len(s.Secrets) != 1 || s.Secrets[0].Kind != "google_api_key" ||
		s.Secrets[0].Preview != "AIza...stuv" || len(s.Secrets[0].SHA256) != 64 {
		t.Fatalf("secrets = %+v", s.Secrets)
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(encoded), "AIzaSyA1234567890abcdefghijklmnopqrstuv") {
		t.Fatalf("raw secret value leaked into JSON output: %s", encoded)
	}
	if len(s.NetworkSecurity) != 1 {
		t.Fatalf("network security = %+v", s.NetworkSecurity)
	}
	cfg := s.NetworkSecurity[0]
	if cfg.BaseCleartext == nil || *cfg.BaseCleartext {
		t.Fatalf("nsc base cleartext = %+v", cfg.BaseCleartext)
	}
	if len(cfg.Domains) != 3 || cfg.Domains[0].Domain != "api.example.com" ||
		cfg.Domains[0].Cleartext == nil || !*cfg.Domains[0].Cleartext ||
		cfg.Domains[2].Cleartext != nil {
		t.Fatalf("nsc domains = %+v", cfg.Domains)
	}
	if len(cfg.Pins) != 1 || cfg.Pins[0] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" {
		t.Fatalf("nsc pins = %v", cfg.Pins)
	}
	if len(s.NativeLibs) != 1 || s.NativeLibs[0].Path != "lib/arm64-v8a/libfoo.so" || s.NativeLibs[0].SHA256 == "" {
		t.Fatalf("native libs = %+v", s.NativeLibs)
	}
	if len(s.Assets) != 1 || s.Assets[0] != "assets/app-config.json" {
		t.Fatalf("assets = %v", s.Assets)
	}
}

func TestParseAPKBinaryManifest(t *testing.T) {
	root := &axmlElem{
		tag: "manifest",
		attrs: []axmlAttr{
			{name: "package", kind: axmlString, sval: "com.bin.app"},
			{name: "versionName", kind: axmlString, sval: "2.0"},
			{name: "versionCode", kind: axmlInt, ival: 7},
		},
		kids: []*axmlElem{
			{tag: "uses-sdk", attrs: []axmlAttr{
				{name: "minSdkVersion", kind: axmlInt, ival: 24},
				{name: "targetSdkVersion", kind: axmlInt, ival: 33},
			}},
			{tag: "uses-permission", attrs: []axmlAttr{
				{name: "name", kind: axmlString, sval: "android.permission.INTERNET"},
			}},
			{
				tag: "application",
				attrs: []axmlAttr{
					{name: "debuggable", kind: axmlBool, ival: 1},
				},
				kids: []*axmlElem{
					{
						tag: "activity",
						attrs: []axmlAttr{
							{name: "name", kind: axmlString, sval: ".Main"},
							{name: "exported", kind: axmlBool, ival: 1},
						},
						kids: []*axmlElem{
							{
								tag: "intent-filter",
								kids: []*axmlElem{
									{tag: "action", attrs: []axmlAttr{
										{name: "name", kind: axmlString, sval: "android.intent.action.VIEW"},
									}},
									{tag: "data", attrs: []axmlAttr{
										{name: "scheme", kind: axmlString, sval: "https"},
										{name: "host", kind: axmlString, sval: "binary.example.com"},
										{name: "pathPrefix", kind: axmlString, sval: "/open"},
									}},
								},
							},
						},
					},
				},
			},
		},
	}
	doc := encodeAXML(root)
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": doc,
		"classes.dex":         []byte("https://binary.example.com/api"),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK binary manifest: %v", err)
	}
	if s.App.Package != "com.bin.app" || s.App.VersionName != "2.0" ||
		s.App.VersionCode != "7" || s.App.MinSDK != "24" || s.App.TargetSDK != "33" {
		t.Fatalf("app = %+v", s.App)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Fatalf("debuggable = %+v", s.App.Debuggable)
	}
	act := findComponent(t, s, "activity", "com.bin.app.Main")
	if act.Exported == nil || !*act.Exported || len(act.IntentFilters) != 1 {
		t.Fatalf("activity = %+v", act)
	}
	d := act.IntentFilters[0].Data
	if len(d) != 1 || d[0].Scheme != "https" || d[0].Host != "binary.example.com" || d[0].PathPrefix != "/open" {
		t.Fatalf("data = %+v", d)
	}
	if len(s.Hosts) == 0 || s.Hosts[0].Host != "binary.example.com" {
		t.Fatalf("hosts = %+v", s.Hosts)
	}
}

func TestParseAPKErrors(t *testing.T) {
	missing := buildZip(t, map[string][]byte{"classes.dex": []byte("x")})
	if _, err := ParseAPK(missing); err == nil {
		t.Fatal("expected error for apk without AndroidManifest.xml")
	}
	bad := buildZip(t, map[string][]byte{"AndroidManifest.xml": []byte("<not-manifest/>")})
	if _, err := ParseAPK(bad); err == nil {
		t.Fatal("expected error for non-manifest root")
	}
	if _, err := ParseAPK(filepath.Join(t.TempDir(), "missing.apk")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestNormalizeComponentName(t *testing.T) {
	cases := map[string]string{
		".Main":           "com.example.app.Main",
		"Main":            "com.example.app.Main",
		"com.other.Thing": "com.other.Thing",
		"":                "",
	}
	for in, want := range cases {
		if got := normalizeComponentName(in, "com.example.app"); got != want {
			t.Fatalf("normalizeComponentName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Minimal Android binary XML encoder used only by tests, so the parser is
// exercised against real chunk layout without needing aapt or a vendor APK.
type axmlAttrKind byte

const (
	axmlString axmlAttrKind = iota
	axmlBool
	axmlInt
	axmlHex
	axmlRef
)

type axmlAttr struct {
	name string
	kind axmlAttrKind
	sval string
	ival uint32
}

type axmlElem struct {
	tag   string
	attrs []axmlAttr
	kids  []*axmlElem
}

var testAttrResIDs = map[string]uint32{
	"name": 0x01010003, "permission": 0x01010006, "readPermission": 0x01010007,
	"writePermission": 0x01010008, "debuggable": 0x0101000f, "exported": 0x01010010,
	"authorities": 0x01010018, "mimeType": 0x01010026, "scheme": 0x01010027,
	"host": 0x01010028, "port": 0x01010029, "path": 0x0101002a,
	"pathPrefix": 0x0101002b, "pathPattern": 0x0101002c, "minSdkVersion": 0x0101020c,
	"versionCode": 0x0101021b, "versionName": 0x0101021c, "targetSdkVersion": 0x01010270,
	"testOnly": 0x01010272, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104ec,
	"networkSecurityConfig": 0x01010527,
}

func encodeAXML(root *axmlElem) []byte {
	var order []string
	seen := map[string]int{}
	add := func(s string) int {
		if i, ok := seen[s]; ok {
			return i
		}
		seen[s] = len(order)
		order = append(order, s)
		return len(order) - 1
	}
	var collect func(*axmlElem)
	collect = func(e *axmlElem) {
		add(e.tag)
		for _, a := range e.attrs {
			add(a.name)
			if a.kind == axmlString {
				add(a.sval)
			}
		}
		for _, k := range e.kids {
			collect(k)
		}
	}
	collect(root)

	var body bytes.Buffer
	// string pool
	pool := &bytes.Buffer{}
	offsets := make([]uint32, len(order))
	for i, s := range order {
		offsets[i] = uint32(pool.Len())
		writePoolString(pool, s)
	}
	poolBytes := pool.Bytes()
	for len(poolBytes)%4 != 0 {
		poolBytes = append(poolBytes, 0)
	}
	stringsStart := 28 + 4*len(order)
	writeChunkHeader(&body, resChunkStringPool, 28, uint32(stringsStart+len(poolBytes)))
	writeU32(&body, uint32(len(order)))
	writeU32(&body, 0)                    // styleCount
	writeU32(&body, 0x100)                // UTF-8 flag
	writeU32(&body, uint32(stringsStart)) // stringsStart
	writeU32(&body, 0)                    // stylesStart
	for _, off := range offsets {
		writeU32(&body, off)
	}
	body.Write(poolBytes)

	// resource map: one entry per string index, 0 when not an attribute name
	writeChunkHeader(&body, resChunkResourceMap, 8, uint32(8+4*len(order)))
	for _, s := range order {
		writeU32(&body, testAttrResIDs[s])
	}

	var emit func(*axmlElem)
	emit = func(e *axmlElem) {
		size := 16 + 20 + 20*len(e.attrs)
		writeChunkHeader(&body, resChunkStartElem, 16, uint32(size))
		writeU32(&body, 0)          // lineNumber
		writeU32(&body, 0xffffffff) // comment
		writeU32(&body, 0xffffffff) // ns
		writeU32(&body, uint32(seen[e.tag]))
		writeU16(&body, 20) // attributeStart
		writeU16(&body, 20) // attributeSize
		writeU16(&body, uint16(len(e.attrs)))
		writeU16(&body, 0) // idIndex
		writeU16(&body, 0) // classIndex
		writeU16(&body, 0) // styleIndex
		for _, a := range e.attrs {
			writeU32(&body, 0xffffffff) // ns
			writeU32(&body, uint32(seen[a.name]))
			writeU32(&body, 0xffffffff) // rawValue
			writeU16(&body, 8)          // typedValue.size
			body.WriteByte(0)           // res0
			switch a.kind {
			case axmlString:
				body.WriteByte(0x03)
				writeU32(&body, uint32(seen[a.sval]))
			case axmlBool:
				body.WriteByte(0x12)
				writeU32(&body, a.ival)
			case axmlInt:
				body.WriteByte(0x10)
				writeU32(&body, a.ival)
			case axmlHex:
				body.WriteByte(0x11)
				writeU32(&body, a.ival)
			case axmlRef:
				body.WriteByte(0x01)
				writeU32(&body, a.ival)
			}
		}
		for _, k := range e.kids {
			emit(k)
		}
		writeChunkHeader(&body, resChunkEndElem, 16, 24)
		writeU32(&body, 0)
		writeU32(&body, 0xffffffff)
		writeU32(&body, 0xffffffff)
		writeU32(&body, uint32(seen[e.tag]))
	}
	emit(root)

	bodyBytes := body.Bytes()
	var out bytes.Buffer
	writeChunkHeader(&out, resChunkXML, 8, uint32(8+len(bodyBytes)))
	out.Write(bodyBytes)
	return out.Bytes()
}

func writeChunkHeader(w *bytes.Buffer, typ, headerSize uint16, size uint32) {
	writeU16(w, typ)
	writeU16(w, headerSize)
	writeU32(w, size)
}

func writeU16(w *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.Write(b[:])
}

func writeU32(w *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.Write(b[:])
}

func writePoolString(w *bytes.Buffer, s string) {
	units := 0
	for _, r := range s {
		if r > 0xffff {
			units += 2
		} else {
			units++
		}
	}
	if units > 0x7f {
		w.WriteByte(byte(0x80 | (units >> 8)))
		w.WriteByte(byte(units & 0xff))
	} else {
		w.WriteByte(byte(units))
	}
	n := len(s)
	if n > 0x7f {
		w.WriteByte(byte(0x80 | (n >> 8)))
		w.WriteByte(byte(n & 0xff))
	} else {
		w.WriteByte(byte(n))
	}
	w.WriteString(s)
	w.WriteByte(0)
}

func TestAPKInfoHashMatches(t *testing.T) {
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><application/></manifest>`)
	apk := buildZip(t, map[string][]byte{"AndroidManifest.xml": manifest})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	raw, err := os.ReadFile(apk)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(raw)
	if s.APK.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("sha256 mismatch: %s", s.APK.SHA256)
	}
	if s.APK.Size != int64(len(raw)) {
		t.Fatalf("size = %d want %d", s.APK.Size, len(raw))
	}
}

func TestAXMLUTF16HugeVarLenDoesNotOOM(t *testing.T) {
	// Craft a UTF-16 string pool (flags=0) where the first string declares
	// 0x7fffffff UTF-16 code units inside a tiny chunk. Must not panic/OOM.
	var pool bytes.Buffer
	writeU16(&pool, 0xffff) // high bit set -> 32-bit varLen16
	writeU16(&pool, 0xffff) // units = 0x7fffffff
	pool.Write([]byte{'A', 0, 'B', 0, 0, 0})
	poolBytes := pool.Bytes()
	for len(poolBytes)%4 != 0 {
		poolBytes = append(poolBytes, 0)
	}
	stringsStart := 28 + 4
	var chunk bytes.Buffer
	writeChunkHeader(&chunk, resChunkStringPool, 28, uint32(stringsStart+len(poolBytes)))
	writeU32(&chunk, 1)                    // stringCount
	writeU32(&chunk, 0)                    // styleCount
	writeU32(&chunk, 0)                    // UTF-16 mode
	writeU32(&chunk, uint32(stringsStart)) // stringsStart
	writeU32(&chunk, 0)                    // stylesStart
	writeU32(&chunk, 0)                    // offset[0]
	chunk.Write(poolBytes)

	strs, err := parseStringPool(chunk.Bytes())
	if err != nil {
		t.Fatalf("parseStringPool: %v", err)
	}
	if len(strs) != 1 || !strings.HasPrefix(strs[0], "AB") {
		t.Fatalf("strs = %q, want prefix AB", strs)
	}
}

func TestXMLDeepNestingRejected(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxXMLDepth+5; i++ {
		b.WriteString("<a>")
	}
	for i := 0; i < maxXMLDepth+5; i++ {
		b.WriteString("</a>")
	}
	if _, err := parsePlainXML([]byte(b.String())); err == nil {
		t.Fatal("expected error for excessive XML nesting depth")
	}
}

func TestThirdPartySDKHostsTagged(t *testing.T) {
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application/></manifest>`)
	dex := []byte("https://api.example.com/v1 https://demo.firebaseio.com/db https://settings.crashlytics.com/a http://schemas.android.com/apk/res/android")
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": manifest,
		"classes.dex":         dex,
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	byHost := map[string]bool{}
	for _, h := range s.Hosts {
		byHost[h.Host] = h.ThirdParty
	}
	if byHost["api.example.com"] {
		t.Fatal("first-party host api.example.com must not be marked third_party")
	}
	for _, tp := range []string{"demo.firebaseio.com", "settings.crashlytics.com", "schemas.android.com"} {
		if !byHost[tp] {
			t.Fatalf("expected %s to be marked third_party=true, got %+v", tp, s.Hosts)
		}
	}
}

func TestAssetsDeterministicCapAndBinarySkip(t *testing.T) {
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application/></manifest>`)
	entries := map[string][]byte{
		"AndroidManifest.xml": manifest,
		"assets/logo.png":     []byte("https://png-noise.example.com/should-not-scan"),
	}
	for i := 0; i < maxAssetsListed+25; i++ {
		entries[fmt.Sprintf("assets/item-%03d.txt", i)] = []byte("ok")
	}
	apk := buildZip(t, entries)
	s1, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK 1: %v", err)
	}
	s2, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK 2: %v", err)
	}
	if len(s1.Assets) != maxAssetsListed || s1.Assets[0] != "assets/item-000.txt" {
		t.Fatalf("unexpected assets cap/sort: len=%d first=%q", len(s1.Assets), s1.Assets[0])
	}
	for i := range s1.Assets {
		if s1.Assets[i] != s2.Assets[i] {
			t.Fatalf("non-deterministic asset ordering at %d: %q vs %q", i, s1.Assets[i], s2.Assets[i])
		}
	}
	for _, h := range s1.Hosts {
		if h.Host == "png-noise.example.com" {
			t.Fatal("binary .png asset should not have been scanned for URLs")
		}
	}
}

func TestNativeLibStreamingHashMatches(t *testing.T) {
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application/></manifest>`)
	payload := bytes.Repeat([]byte("ELF-PAYLOAD-"), 4096)
	want := sha256.Sum256(payload)
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":   manifest,
		"lib/arm64-v8a/libx.so": payload,
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if len(s.NativeLibs) != 1 || s.NativeLibs[0].Size != int64(len(payload)) ||
		s.NativeLibs[0].SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("native lib mismatch: %+v", s.NativeLibs)
	}
}

func TestNetworkSecurityConfigTrustUserCerts(t *testing.T) {
	manifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.nsc"><application/></manifest>`)
	userNSC := []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system"/>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
</network-security-config>`)
	systemOnlyNSC := []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system"/>
    </trust-anchors>
  </base-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user"/>
    </trust-anchors>
  </debug-overrides>
</network-security-config>`)
	domainUserNSC := []byte(`<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <domain-config>
    <domain>api.example.com</domain>
    <trust-anchors>
      <certificates src="user"/>
    </trust-anchors>
  </domain-config>
</network-security-config>`)
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml":         manifest,
		"res/xml/nsc_user.xml":        userNSC,
		"res/xml/nsc_system_only.xml": systemOnlyNSC,
		"res/xml/nsc_domain_user.xml": domainUserNSC,
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	byFile := map[string]NetworkSecurityConfig{}
	for _, cfg := range s.NetworkSecurity {
		byFile[cfg.File] = cfg
	}
	if !byFile["res/xml/nsc_user.xml"].TrustUserCerts {
		t.Fatalf("expected TrustUserCerts=true for base-config user trust-anchor: %+v", byFile["res/xml/nsc_user.xml"])
	}
	if !byFile["res/xml/nsc_domain_user.xml"].TrustUserCerts {
		t.Fatalf("expected TrustUserCerts=true for domain-config user trust-anchor: %+v", byFile["res/xml/nsc_domain_user.xml"])
	}
	if byFile["res/xml/nsc_system_only.xml"].TrustUserCerts {
		t.Fatalf("expected TrustUserCerts=false when user CA is only in debug-overrides: %+v", byFile["res/xml/nsc_system_only.xml"])
	}
	if !byFile["res/xml/nsc_system_only.xml"].DebugTrustUserCerts {
		t.Fatalf("expected DebugTrustUserCerts=true for debug-overrides user trust-anchor: %+v", byFile["res/xml/nsc_system_only.xml"])
	}
}
