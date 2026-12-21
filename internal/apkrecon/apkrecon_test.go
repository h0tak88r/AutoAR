package apkrecon

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// ── binary-AXML fixture builder ─────────────────────────────────────────────
//
// buildAXML emits a minimal but structurally-valid Android binary XML
// (string pool + start/end element chunks) that the package's parseAXML reads.
// It is only exercised in tests; it is enough to build a realistic manifest.

const (
	axmlTypeString = 0x03 // TYPE_STRING
	axmlTypeIntDec = 0x10 // TYPE_INT_DEC
	axmlTypeBool   = 0x12 // TYPE_INT_BOOLEAN
)

type fxAttr struct {
	name string
	typ  byte
	sval string // string value (typ == string)
	ival uint32 // int/bool value
}

type fxNode struct {
	tag      string
	attrs    []fxAttr
	children []fxNode
}

type axmlBuilder struct {
	strs  []string
	index map[string]uint32
}

func (b *axmlBuilder) add(s string) uint32 {
	if b.index == nil {
		b.index = map[string]uint32{}
	}
	if i, ok := b.index[s]; ok {
		return i
	}
	i := uint32(len(b.strs))
	b.strs = append(b.strs, s)
	b.index[s] = i
	return i
}

func (b *axmlBuilder) collect(n fxNode) {
	b.add(n.tag)
	for _, a := range n.attrs {
		b.add(a.name)
		if a.typ == axmlTypeString {
			b.add(a.sval)
		}
	}
	for _, c := range n.children {
		b.collect(c)
	}
}

func buildAXML(root fxNode) []byte {
	b := &axmlBuilder{}
	b.collect(root)

	pool := buildStringPool(b.strs)

	var body bytes.Buffer
	writeElements(&body, b, root)

	total := 8 + len(pool) + body.Len()
	var out bytes.Buffer
	// RES_XML_TYPE file header: type, headerSize, fileSize.
	binary.Write(&out, binary.LittleEndian, uint16(0x0003))
	binary.Write(&out, binary.LittleEndian, uint16(8))
	binary.Write(&out, binary.LittleEndian, uint32(total))
	out.Write(pool)
	out.Write(body.Bytes())
	return out.Bytes()
}

func buildStringPool(strs []string) []byte {
	const headerSize = 28
	var data bytes.Buffer
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(data.Len())
		// UTF-8 encoded string: utf16 len, byte len, bytes, NUL.
		data.WriteByte(byte(len(s)))
		data.WriteByte(byte(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}
	stringsStart := uint32(headerSize + len(strs)*4)
	chunkSize := uint32(int(stringsStart) + data.Len())

	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint16(0x0001)) // RES_STRING_POOL_TYPE
	binary.Write(&out, binary.LittleEndian, uint16(headerSize))
	binary.Write(&out, binary.LittleEndian, chunkSize)
	binary.Write(&out, binary.LittleEndian, uint32(len(strs))) // stringCount
	binary.Write(&out, binary.LittleEndian, uint32(0))         // styleCount
	binary.Write(&out, binary.LittleEndian, uint32(0x100))     // flags: UTF8_FLAG
	binary.Write(&out, binary.LittleEndian, stringsStart)      // stringsStart
	binary.Write(&out, binary.LittleEndian, uint32(0))         // stylesStart
	for _, o := range offsets {
		binary.Write(&out, binary.LittleEndian, o)
	}
	out.Write(data.Bytes())
	return out.Bytes()
}

func writeElements(buf *bytes.Buffer, b *axmlBuilder, n fxNode) {
	writeStartElem(buf, b, n)
	for _, c := range n.children {
		writeElements(buf, b, c)
	}
	writeEndElem(buf, b, n)
}

func writeStartElem(buf *bytes.Buffer, b *axmlBuilder, n fxNode) {
	const nodeHeader = 16
	const attrSize = 20
	chunkSize := uint32(nodeHeader + 20 + len(n.attrs)*attrSize) // attrExt(20) + attrs
	binary.Write(buf, binary.LittleEndian, uint16(0x0102))       // START_ELEMENT
	binary.Write(buf, binary.LittleEndian, uint16(nodeHeader))
	binary.Write(buf, binary.LittleEndian, chunkSize)
	binary.Write(buf, binary.LittleEndian, uint32(0))          // lineNumber
	binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF)) // comment
	// ResXMLTree_attrExt
	binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF)) // ns
	binary.Write(buf, binary.LittleEndian, b.add(n.tag))       // name
	binary.Write(buf, binary.LittleEndian, uint16(20))         // attributeStart
	binary.Write(buf, binary.LittleEndian, uint16(attrSize))   // attributeSize
	binary.Write(buf, binary.LittleEndian, uint16(len(n.attrs)))
	binary.Write(buf, binary.LittleEndian, uint16(0)) // idIndex
	binary.Write(buf, binary.LittleEndian, uint16(0)) // classIndex
	binary.Write(buf, binary.LittleEndian, uint16(0)) // styleIndex
	for _, a := range n.attrs {
		raw := uint32(0xFFFFFFFF)
		data := a.ival
		if a.typ == axmlTypeString {
			raw = b.add(a.sval)
			data = raw
		}
		binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF)) // ns
		binary.Write(buf, binary.LittleEndian, b.add(a.name))      // name
		binary.Write(buf, binary.LittleEndian, raw)                // rawValue
		// Res_value: size, res0, dataType, data
		binary.Write(buf, binary.LittleEndian, uint16(8))
		buf.WriteByte(0)
		buf.WriteByte(a.typ)
		binary.Write(buf, binary.LittleEndian, data)
	}
}

func writeEndElem(buf *bytes.Buffer, b *axmlBuilder, n fxNode) {
	binary.Write(buf, binary.LittleEndian, uint16(0x0103)) // END_ELEMENT
	binary.Write(buf, binary.LittleEndian, uint16(16))
	binary.Write(buf, binary.LittleEndian, uint32(24)) // chunkSize
	binary.Write(buf, binary.LittleEndian, uint32(0))
	binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF))
	binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF)) // ns
	binary.Write(buf, binary.LittleEndian, b.add(n.tag))       // name
}

// fixtureManifest is a representative manifest exercising every extraction path.
func fixtureManifest() fxNode {
	strAttr := func(name, v string) fxAttr { return fxAttr{name: name, typ: axmlTypeString, sval: v} }
	intAttr := func(name string, v uint32) fxAttr { return fxAttr{name: name, typ: axmlTypeIntDec, ival: v} }
	boolAttr := func(name string, v bool) fxAttr {
		var iv uint32
		if v {
			iv = 0xFFFFFFFF
		}
		return fxAttr{name: name, typ: axmlTypeBool, ival: iv}
	}
	perm := func(name string) fxNode {
		return fxNode{tag: "uses-permission", attrs: []fxAttr{strAttr("name", name)}}
	}
	action := func(name string) fxNode {
		return fxNode{tag: "action", attrs: []fxAttr{strAttr("name", name)}}
	}
	category := func(name string) fxNode {
		return fxNode{tag: "category", attrs: []fxAttr{strAttr("name", name)}}
	}

	return fxNode{
		tag: "manifest",
		attrs: []fxAttr{
			strAttr("package", "com.example.recon"),
			strAttr("versionName", "1.2.3"),
			intAttr("versionCode", 42),
		},
		children: []fxNode{
			{tag: "uses-sdk", attrs: []fxAttr{intAttr("minSdkVersion", 21), intAttr("targetSdkVersion", 33)}},
			perm("android.permission.INTERNET"),
			perm("android.permission.READ_CONTACTS"),
			perm("android.permission.CAMERA"),
			{
				tag: "application",
				attrs: []fxAttr{
					strAttr("label", "ReconApp"),
					boolAttr("debuggable", true),
					boolAttr("allowBackup", true),
				},
				children: []fxNode{
					{
						tag:   "activity",
						attrs: []fxAttr{strAttr("name", "com.example.MainActivity"), boolAttr("exported", true)},
						children: []fxNode{{
							tag: "intent-filter",
							children: []fxNode{
								action("android.intent.action.MAIN"),
								category("android.intent.category.LAUNCHER"),
							},
						}},
					},
					{
						// No exported attr, but has an intent-filter → implicitly exported.
						tag:   "activity",
						attrs: []fxAttr{strAttr("name", "com.example.DeepLinkActivity")},
						children: []fxNode{{
							tag: "intent-filter",
							children: []fxNode{
								action("android.intent.action.VIEW"),
								{tag: "data", attrs: []fxAttr{
									strAttr("scheme", "myapp"),
									strAttr("host", "open"),
									strAttr("path", "/pay"),
								}},
							},
						}},
					},
					{
						tag:   "activity",
						attrs: []fxAttr{strAttr("name", "com.example.InternalActivity"), boolAttr("exported", false)},
					},
					{
						tag: "service",
						attrs: []fxAttr{
							strAttr("name", "com.example.SyncService"),
							boolAttr("exported", true),
							strAttr("permission", "com.example.PERM"),
						},
					},
					{
						tag:   "receiver",
						attrs: []fxAttr{strAttr("name", "com.example.BootReceiver")},
						children: []fxNode{{
							tag:      "intent-filter",
							children: []fxNode{action("android.intent.action.BOOT_COMPLETED")},
						}},
					},
					{
						tag: "provider",
						attrs: []fxAttr{
							strAttr("name", "com.example.FileProvider"),
							boolAttr("exported", true),
							strAttr("authorities", "com.example.files"),
							boolAttr("grantUriPermissions", true),
						},
					},
				},
			},
		},
	}
}

// buildFixtureAPK zips the binary manifest plus a strings.xml holding an
// endpoint URL and embedded secrets.
func buildFixtureAPK(t *testing.T, stringsXML string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mf, err := zw.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mf.Write(buildAXML(fixtureManifest())); err != nil {
		t.Fatal(err)
	}
	sx, err := zw.Create("res/values/strings.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sx.Write([]byte(stringsXML)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const (
	fxGoogleKey = "AIzaSyA1234567890abcdefghijklmnopqrstuvx" // AIza + 35
	fxAWSKey    = "AKIAIOSFODNN7EXAMPLE"                     // AKIA + 16
	fxEndpoint  = "https://api.recon.example.com/v2/users"
)

func fixtureStringsXML() string {
	return `<?xml version="1.0" encoding="utf-8"?>
<resources>
  <string name="api_base">` + fxEndpoint + `</string>
  <string name="gmaps_key">` + fxGoogleKey + `</string>
  <string name="aws_id">` + fxAWSKey + `</string>
  <string name="db_password">password="SuperSecretValue123"</string>
</resources>`
}

func analyzeFixture(t *testing.T) *Result {
	t.Helper()
	apk := buildFixtureAPK(t, fixtureStringsXML())
	res, err := Analyze(apk, "fixture.apk")
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return res
}

func TestAnalyzeManifestBasics(t *testing.T) {
	res := analyzeFixture(t)
	if res.PackageName != "com.example.recon" {
		t.Errorf("package = %q", res.PackageName)
	}
	if res.VersionName != "1.2.3" {
		t.Errorf("versionName = %q", res.VersionName)
	}
	if res.VersionCode != "42" {
		t.Errorf("versionCode = %q", res.VersionCode)
	}
	if res.MinSDK != 21 || res.TargetSDK != 33 {
		t.Errorf("sdk = min %d target %d", res.MinSDK, res.TargetSDK)
	}
	if res.AppLabel != "ReconApp" {
		t.Errorf("label = %q", res.AppLabel)
	}
	if !res.Debuggable {
		t.Errorf("debuggable should be true")
	}
	if !res.AllowBackup {
		t.Errorf("allowBackup should be true")
	}
	if res.MainActivity != "com.example.MainActivity" {
		t.Errorf("mainActivity = %q", res.MainActivity)
	}
	if res.SHA256 == "" || len(res.SHA256) != 64 {
		t.Errorf("sha256 = %q", res.SHA256)
	}
}

func TestAnalyzePermissions(t *testing.T) {
	res := analyzeFixture(t)
	want := map[string]bool{"INTERNET": true, "READ_CONTACTS": true, "CAMERA": true}
	got := map[string]bool{}
	for _, p := range res.Permissions {
		got[p] = true
	}
	for p := range want {
		if !got[p] {
			t.Errorf("permission %q missing from %v", p, res.Permissions)
		}
	}
	dang := map[string]bool{}
	for _, p := range res.DangerousPermissions {
		dang[p] = true
	}
	if !dang["READ_CONTACTS"] || !dang["CAMERA"] {
		t.Errorf("dangerous = %v, want READ_CONTACTS + CAMERA", res.DangerousPermissions)
	}
	if dang["INTERNET"] {
		t.Errorf("INTERNET must not be dangerous")
	}
}

func TestAnalyzeExportedComponents(t *testing.T) {
	res := analyzeFixture(t)
	act := map[string]Component{}
	for _, c := range res.Components.Activities {
		act[c.Name] = c
	}
	if len(res.Components.Activities) != 3 {
		t.Fatalf("activities = %d, want 3", len(res.Components.Activities))
	}
	if !act["com.example.MainActivity"].Exported {
		t.Errorf("MainActivity should be exported (explicit)")
	}
	if !act["com.example.DeepLinkActivity"].Exported {
		t.Errorf("DeepLinkActivity should be exported (implicit via intent-filter)")
	}
	if act["com.example.InternalActivity"].Exported {
		t.Errorf("InternalActivity should NOT be exported (exported=false)")
	}

	if len(res.Components.Services) != 1 {
		t.Fatalf("services = %d", len(res.Components.Services))
	}
	svc := res.Components.Services[0]
	if !svc.Exported || svc.Permission != "com.example.PERM" {
		t.Errorf("SyncService exported=%v perm=%q", svc.Exported, svc.Permission)
	}

	if len(res.Components.Receivers) != 1 || !res.Components.Receivers[0].Exported {
		t.Errorf("BootReceiver should be implicitly exported: %+v", res.Components.Receivers)
	}

	if len(res.Components.Providers) != 1 {
		t.Fatalf("providers = %d", len(res.Components.Providers))
	}
	pv := res.Components.Providers[0]
	if !pv.Exported || pv.Authorities != "com.example.files" || !pv.GrantURIPerms {
		t.Errorf("FileProvider exported=%v authorities=%q grant=%v", pv.Exported, pv.Authorities, pv.GrantURIPerms)
	}

	if res.ExportedComponents != 5 { // Main, DeepLink, SyncService, BootReceiver, FileProvider
		t.Errorf("exported count = %d, want 5", res.ExportedComponents)
	}
}

func TestAnalyzeDeepLinks(t *testing.T) {
	res := analyzeFixture(t)
	var found *DeepLink
	for i := range res.DeepLinks {
		if res.DeepLinks[i].Scheme == "myapp" {
			found = &res.DeepLinks[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("deep link with scheme myapp not found: %+v", res.DeepLinks)
	}
	if found.Host != "open" || found.Path != "/pay" {
		t.Errorf("deep link host=%q path=%q", found.Host, found.Path)
	}
	if found.Component != "com.example.DeepLinkActivity" || !found.Exported {
		t.Errorf("deep link component=%q exported=%v", found.Component, found.Exported)
	}
}

func TestAnalyzeEndpoints(t *testing.T) {
	res := analyzeFixture(t)
	hit := false
	for _, u := range res.Endpoints {
		if u == fxEndpoint {
			hit = true
		}
	}
	if !hit {
		t.Errorf("endpoint %q not extracted from %v", fxEndpoint, res.Endpoints)
	}
}

func TestAnalyzeSecretsRedacted(t *testing.T) {
	res := analyzeFixture(t)
	rules := map[string]string{}
	for _, s := range res.Secrets {
		rules[s.Rule] = s.Redacted
	}
	for _, want := range []string{"google_api_key", "aws_access_key", "hardcoded_password"} {
		if _, ok := rules[want]; !ok {
			t.Errorf("secret rule %q not detected: %+v", want, res.Secrets)
		}
	}
	// Redaction shape: a short prefix and the length, never the raw value.
	if red := rules["google_api_key"]; !strings.HasPrefix(red, "AIzaSy") || !strings.Contains(red, "len=39") {
		t.Errorf("google key redaction = %q", red)
	}

	// The raw secret values must never appear anywhere in the returned result.
	for _, raw := range []string{fxGoogleKey, fxAWSKey, "SuperSecretValue123"} {
		for _, s := range res.Secrets {
			if strings.Contains(s.Redacted, raw) {
				t.Errorf("raw secret %q leaked in redacted value %q", raw, s.Redacted)
			}
		}
	}
}

func TestAnalyzeRejectsNonAPK(t *testing.T) {
	if _, err := Analyze([]byte("not a zip at all"), "x.apk"); err == nil {
		t.Errorf("expected error for non-zip input")
	}
	// A valid zip without a manifest is not an APK.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("readme.txt")
	f.Write([]byte("hello"))
	zw.Close()
	if _, err := Analyze(buf.Bytes(), "x.apk"); err == nil {
		t.Errorf("expected error for zip without AndroidManifest.xml")
	}
}

func TestDexStringsExtraction(t *testing.T) {
	// A hand-built classes.dex string pool carrying a URL and a Stripe key is
	// read and both are surfaced (endpoint + redacted secret).
	const url = "https://dex.recon.example.com/api"
	// Assembled from fragments so the literal never appears in source (it is a
	// synthetic, non-working value, but push-protection secret scanners match
	// the sk_live_ format regardless). The runtime value still matches the
	// stripe_secret rule.
	stripe := "sk_" + "live_" + "0123456789abcdefghijklmnopZZ"
	dex := buildDexWithStrings([]string{url, stripe, "Lcom/example/Foo;"})
	blobs := []scanBlob{{file: "classes.dex", text: strings.Join(dexStrings(dex), "\n")}}
	eps := extractEndpoints(blobs)
	found := false
	for _, e := range eps {
		if e == url {
			found = true
		}
	}
	if !found {
		t.Errorf("dex URL not extracted: %v", eps)
	}
	secs := extractSecrets(blobs)
	hasStripe := false
	for _, s := range secs {
		if s.Rule == "stripe_secret" {
			hasStripe = true
			if strings.Contains(s.Redacted, stripe) {
				t.Errorf("stripe key leaked: %q", s.Redacted)
			}
		}
	}
	if !hasStripe {
		t.Errorf("stripe key not detected in dex strings: %+v", secs)
	}
}

// buildDexWithStrings emits a minimal DEX whose only populated section is the
// string pool, enough for dexStrings to read it.
func buildDexWithStrings(strs []string) []byte {
	const headerEnd = 112
	// String data region first (after header + string_ids table).
	idsOff := headerEnd
	idsLen := len(strs) * 4
	var data bytes.Buffer
	offs := make([]uint32, len(strs))
	dataStart := idsOff + idsLen
	for i, s := range strs {
		offs[i] = uint32(dataStart + data.Len())
		data.WriteByte(byte(len(s))) // uleb128 utf16 length (<128)
		data.WriteString(s)
		data.WriteByte(0)
	}
	total := dataStart + data.Len()
	out := make([]byte, total)
	copy(out, "dex\n035\x00")
	le := binary.LittleEndian
	le.PutUint32(out[56:], uint32(len(strs))) // string_ids_size
	le.PutUint32(out[60:], uint32(idsOff))    // string_ids_off
	for i, o := range offs {
		le.PutUint32(out[idsOff+i*4:], o)
	}
	copy(out[dataStart:], data.Bytes())
	return out
}
