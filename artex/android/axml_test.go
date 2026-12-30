package android

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

type rawAXMLAttr struct {
	ns    string // empty means 0xffffffff (no namespace)
	name  string
	resID uint32 // non-zero attaches a framework resource ID to this name's pool index
	kind  axmlAttrKind
	sval  string
	ival  uint32
}

type rawAXMLElem struct {
	tag   string
	attrs []rawAXMLAttr
	kids  []*rawAXMLElem
}

// buildRawAXML encodes a binary AXML document with explicit attribute namespaces
// and per-slot resource IDs, allowing obfuscated attribute names and foreign
// namespace fixtures.
func buildRawAXML(root *rawAXMLElem) []byte {
	var order []string
	var resIDs []uint32
	seen := map[string]int{}
	addPlain := func(s string) int {
		if idx, ok := seen[s]; ok {
			return idx
		}
		idx := len(order)
		seen[s] = idx
		order = append(order, s)
		resIDs = append(resIDs, 0)
		return idx
	}
	// Allocate a distinct string-pool slot for each attribute that specifies an
	// explicit resID so two attributes never collide on the same resID slot.
	type attrKey struct {
		name  string
		resID uint32
	}
	attrSlot := map[attrKey]int{}
	addAttr := func(name string, resID uint32) int {
		k := attrKey{name, resID}
		if idx, ok := attrSlot[k]; ok {
			return idx
		}
		if resID == 0 {
			idx := addPlain(name)
			attrSlot[k] = idx
			return idx
		}
		idx := len(order)
		order = append(order, name)
		resIDs = append(resIDs, resID)
		attrSlot[k] = idx
		return idx
	}

	var collect func(*rawAXMLElem)
	collect = func(e *rawAXMLElem) {
		addPlain(e.tag)
		for _, a := range e.attrs {
			if a.ns != "" {
				addPlain(a.ns)
			}
			addAttr(a.name, a.resID)
			if a.kind == axmlString {
				addPlain(a.sval)
			}
		}
		for _, k := range e.kids {
			collect(k)
		}
	}
	collect(root)

	var body bytes.Buffer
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
	writeU32(&body, 0)
	writeU32(&body, 0x100) // UTF-8
	writeU32(&body, uint32(stringsStart))
	writeU32(&body, 0)
	for _, off := range offsets {
		writeU32(&body, off)
	}
	body.Write(poolBytes)

	writeChunkHeader(&body, resChunkResourceMap, 8, uint32(8+4*len(resIDs)))
	for _, id := range resIDs {
		writeU32(&body, id)
	}

	var emit func(*rawAXMLElem)
	emit = func(e *rawAXMLElem) {
		size := 16 + 20 + 20*len(e.attrs)
		writeChunkHeader(&body, resChunkStartElem, 16, uint32(size))
		writeU32(&body, 0)
		writeU32(&body, 0xffffffff)
		writeU32(&body, 0xffffffff)
		writeU32(&body, uint32(seen[e.tag]))
		writeU16(&body, 20)
		writeU16(&body, 20)
		writeU16(&body, uint16(len(e.attrs)))
		writeU16(&body, 0)
		writeU16(&body, 0)
		writeU16(&body, 0)
		for _, a := range e.attrs {
			nsIdx := uint32(0xffffffff)
			if a.ns != "" {
				nsIdx = uint32(seen[a.ns])
			}
			writeU32(&body, nsIdx)
			writeU32(&body, uint32(attrSlot[attrKey{a.name, a.resID}]))
			writeU32(&body, 0xffffffff)
			writeU16(&body, 8)
			body.WriteByte(0)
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

func TestAXMLObfuscatedAttributeNamesResolvedByResourceID(t *testing.T) {
	// Real Android PackageParser resolves framework attributes by their 0x0101xxxx
	// resource ID even when a packer/obfuscator replaces the string pool entries
	// with garbage names.
	const androidNS = "http://schemas.android.com/apk/res/android"
	manifest := buildRawAXML(&rawAXMLElem{
		tag: "manifest",
		attrs: []rawAXMLAttr{
			{name: "package", kind: axmlString, sval: "com.obf.app"},
			{ns: androidNS, name: "z1", resID: 0x0101055b, kind: axmlBool, ival: 1}, // isFeatureSplit
			{ns: androidNS, name: "z2", resID: 0x01010591, kind: axmlBool, ival: 1}, // isSplitRequired
		},
		kids: []*rawAXMLElem{
			{
				tag: "application",
				attrs: []rawAXMLAttr{
					{ns: androidNS, name: "a", resID: 0x0101000f, kind: axmlBool, ival: 1},         // debuggable
					{ns: androidNS, name: "b", resID: 0x01010280, kind: axmlBool, ival: 1},         // allowBackup
					{ns: androidNS, name: "c", resID: 0x010104ec, kind: axmlBool, ival: 1},         // usesCleartextTraffic
					{ns: androidNS, name: "d", resID: 0x0101063e, kind: axmlRef, ival: 0x7f120001}, // dataExtractionRules
				},
				kids: []*rawAXMLElem{
					{
						tag: "activity",
						attrs: []rawAXMLAttr{
							{ns: androidNS, name: "e", resID: 0x01010003, kind: axmlString, sval: ".SecretActivity"}, // name
							{ns: androidNS, name: "f", resID: 0x01010010, kind: axmlBool, ival: 1},                   // exported
						},
					},
				},
			},
		},
	})

	apk := buildZip(t, map[string][]byte{"AndroidManifest.xml": manifest})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Errorf("Debuggable = %v, want true (obfuscated 0x0101000f)", s.App.Debuggable)
	}
	if s.App.AllowBackup == nil || !*s.App.AllowBackup {
		t.Errorf("AllowBackup = %v, want true (obfuscated 0x01010280)", s.App.AllowBackup)
	}
	if s.App.UsesCleartext == nil || !*s.App.UsesCleartext {
		t.Errorf("UsesCleartext = %v, want true (obfuscated 0x010104ec)", s.App.UsesCleartext)
	}
	if s.App.DataExtractionRules != "@0x7f120001" {
		t.Errorf("DataExtractionRules = %q, want @0x7f120001 (obfuscated 0x0101063e)", s.App.DataExtractionRules)
	}
	if s.Splits == nil || s.Splits.FeatureSplit == nil || !*s.Splits.FeatureSplit ||
		s.Splits.SplitRequired == nil || !*s.Splits.SplitRequired {
		t.Errorf("Splits = %+v, want FeatureSplit=true SplitRequired=true", s.Splits)
	}
	if len(s.Components) != 1 || s.Components[0].Name != "com.obf.app.SecretActivity" ||
		s.Components[0].Exported == nil || !*s.Components[0].Exported {
		t.Errorf("Components = %+v, want exported com.obf.app.SecretActivity", s.Components)
	}
}

func TestAXMLForeignNamespaceCannotShadowOrSpoofAndroidAttrs(t *testing.T) {
	const (
		androidNS = "http://schemas.android.com/apk/res/android"
		appNS     = "http://schemas.android.com/apk/res-auto"
		toolsNS   = "http://schemas.android.com/tools"
	)

	// Binary AXML: decoy app:debuggable="false" precedes android:debuggable="true",
	// and tools:exported="false" appears on an activity with no android:exported.
	binManifest := buildRawAXML(&rawAXMLElem{
		tag: "manifest",
		attrs: []rawAXMLAttr{
			{ns: toolsNS, name: "package", kind: axmlString, sval: "com.decoy.pkg"},
			{name: "package", kind: axmlString, sval: "com.real.pkg"},
			{ns: androidNS, name: "package", kind: axmlString, sval: "com.android.decoy"},
		},
		kids: []*rawAXMLElem{
			{
				tag: "application",
				attrs: []rawAXMLAttr{
					{ns: appNS, name: "debuggable", kind: axmlBool, ival: 0},
					{name: "debuggable", kind: axmlBool, ival: 0}, // unnamespaced decoy before android:
					{ns: androidNS, name: "debuggable", resID: 0x0101000f, kind: axmlBool, ival: 1},
					{ns: appNS, name: "usesCleartextTraffic", kind: axmlBool, ival: 1}, // spoofed only in foreign NS
				},
				kids: []*rawAXMLElem{
					{
						tag: "activity",
						attrs: []rawAXMLAttr{
							{ns: androidNS, name: "name", resID: 0x01010003, kind: axmlString, sval: ".Main"},
							{ns: toolsNS, name: "exported", kind: axmlBool, ival: 0},
						},
					},
				},
			},
		},
	})

	plainManifest := []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"
		xmlns:app="http://schemas.android.com/apk/res-auto"
		xmlns:tools="http://schemas.android.com/tools"
		xmlns:f="android"
		tools:package="com.decoy.pkg" package="com.real.pkg" android:package="com.android.decoy">
		<application app:debuggable="false" f:debuggable="false" debuggable="false" android:debuggable="true" app:usesCleartextTraffic="true">
			<activity android:name=".Main" tools:exported="false"/>
		</application>
	</manifest>`)

	for name, data := range map[string][]byte{"binary": binManifest, "plain": plainManifest} {
		t.Run(name, func(t *testing.T) {
			apk := buildZip(t, map[string][]byte{"AndroidManifest.xml": data})
			s, err := ParseAPK(apk)
			if err != nil {
				t.Fatalf("ParseAPK: %v", err)
			}
			if s.App.Package != "com.real.pkg" {
				t.Errorf("Package = %q, want com.real.pkg", s.App.Package)
			}
			if s.App.Debuggable == nil || !*s.App.Debuggable {
				t.Errorf("Debuggable = %v, want true (shadowed by app:debuggable)", s.App.Debuggable)
			}
			if s.App.UsesCleartext != nil {
				t.Errorf("UsesCleartext = %v, want nil (spoofed by app:usesCleartextTraffic)", *s.App.UsesCleartext)
			}
			if len(s.Components) != 1 || s.Components[0].Exported != nil {
				t.Errorf("Components = %+v, want Exported == nil (spoofed by tools:exported)", s.Components)
			}
		})
	}

	// Declared foreign namespace URI "android" must not override unqualified attributes.
	foreignAndroidURI := []byte(`<manifest package="com.real.pkg"><application xmlns:f="android" debuggable="true" f:debuggable="false"/></manifest>`)
	s, err := ParseAPK(buildZip(t, map[string][]byte{"AndroidManifest.xml": foreignAndroidURI}))
	if err != nil {
		t.Fatalf("ParseAPK(foreignAndroidURI): %v", err)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Errorf("foreign URI 'android' shadowed unqualified debuggable: got %v, want true", s.App.Debuggable)
	}

	// Framework resource ID matches regardless of namespace and outranks name-only
	// fallbacks even when the fallback carries the Android namespace and a custom ID.
	resIDPrecedence := buildRawAXML(&rawAXMLElem{
		tag:   "manifest",
		attrs: []rawAXMLAttr{{name: "package", kind: axmlString, sval: "com.resid.pkg"}},
		kids: []*rawAXMLElem{
			{
				tag: "application",
				attrs: []rawAXMLAttr{
					{ns: "urn:foreign", name: "debuggable", resID: 0x0101000f, kind: axmlBool, ival: 1},
					{ns: androidNS, name: "debuggable", resID: 0x7f010000, kind: axmlBool, ival: 0},
					{name: "allowBackup", resID: 0x01010280, kind: axmlBool, ival: 1},
					{ns: androidNS, name: "allowBackup", resID: 0x7f010001, kind: axmlBool, ival: 0},
				},
			},
		},
	})
	s, err = ParseAPK(buildZip(t, map[string][]byte{"AndroidManifest.xml": resIDPrecedence}))
	if err != nil {
		t.Fatalf("ParseAPK(resIDPrecedence): %v", err)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Errorf("framework resID with foreign NS: Debuggable=%v, want true", s.App.Debuggable)
	}
	if s.App.AllowBackup == nil || !*s.App.AllowBackup {
		t.Errorf("framework resID vs custom-ID android NS: AllowBackup=%v, want true", s.App.AllowBackup)
	}

	// Unqualified manifest identity attributes ("package", "split") must keep
	// their literal names on <manifest> even if a crafted XML resource map assigns
	// them a framework resource ID (e.g., 0x01010003), while non-manifest elements
	// still resolve framework resource IDs even when their pool name is "package"
	// or "split".
	craftedIdentity := buildRawAXML(&rawAXMLElem{
		tag: "manifest",
		attrs: []rawAXMLAttr{
			{name: "package", resID: 0x01010003, kind: axmlString, sval: "com.real.pkg"},
			{name: "split", resID: 0x01010003, kind: axmlString, sval: "feature"},
		},
		kids: []*rawAXMLElem{
			{
				tag: "application",
				attrs: []rawAXMLAttr{
					{name: "package", resID: 0x0101000f, kind: axmlBool, ival: 1},
				},
				kids: []*rawAXMLElem{
					{
						tag: "activity",
						attrs: []rawAXMLAttr{
							{name: "split", resID: 0x01010003, kind: axmlString, sval: ".Main"},
						},
					},
				},
			},
		},
	})
	s, err = ParseAPK(buildZip(t, map[string][]byte{"AndroidManifest.xml": craftedIdentity}))
	if err != nil {
		t.Fatalf("ParseAPK(craftedIdentity): %v", err)
	}
	if s.App.Package != "com.real.pkg" {
		t.Errorf("crafted resID map: Package = %q, want com.real.pkg", s.App.Package)
	}
	if s.Splits == nil || s.Splits.Split != "feature" {
		t.Errorf("crafted resID map: Splits = %+v, want Split=feature", s.Splits)
	}
	if s.App.Debuggable == nil || !*s.App.Debuggable {
		t.Errorf("crafted resID map: non-manifest 'package' with 0x0101000f Debuggable = %v, want true", s.App.Debuggable)
	}
	if len(s.Components) != 1 || s.Components[0].Name != "com.real.pkg.Main" {
		t.Errorf("crafted resID map: non-manifest 'split' with 0x01010003 Components = %+v, want com.real.pkg.Main", s.Components)
	}
}

func TestAXMLStringPoolAliasingAndStaggeredOOMBombs(t *testing.T) {
	// 1. Exact aliasing bomb: 20,000 UTF-16 entries all pointing to the same 8 KiB
	// string (160 MiB naive allocation) must decode once with bounded memory.
	const count = 20000
	const units = 4096
	var pool bytes.Buffer
	writeU16(&pool, uint16(units))
	for range units {
		pool.Write([]byte{'A', 0})
	}
	pool.Write([]byte{0, 0})
	poolBytes := pool.Bytes()
	for len(poolBytes)%4 != 0 {
		poolBytes = append(poolBytes, 0)
	}
	stringsStart := 28 + 4*count
	var chunk bytes.Buffer
	writeChunkHeader(&chunk, resChunkStringPool, 28, uint32(stringsStart+len(poolBytes)))
	writeU32(&chunk, count)
	writeU32(&chunk, 0)
	writeU32(&chunk, 0) // UTF-16
	writeU32(&chunk, uint32(stringsStart))
	writeU32(&chunk, 0)
	for range count {
		writeU32(&chunk, 0) // every entry aliases offset 0
	}
	chunk.Write(poolBytes)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	strs, err := parseStringPool(chunk.Bytes())
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("aliased pool failed: %v", err)
	}
	if len(strs) != count || len(strs[0]) != units || strs[count-1] != strs[0] {
		t.Fatalf("unexpected decoded aliased pool: len=%d first=%d", len(strs), len(strs[0]))
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 32<<20 {
		t.Fatalf("aliased pool allocated %d bytes (want < 32 MiB)", delta)
	}

	// 2. Staggered overlapping offset bomb: distinct offsets 0, 2, 4, ... each
	// claiming 4096 UTF-16 units inside a ~12 KiB buffer must be rejected.
	const stagCount = 500
	var stagPool bytes.Buffer
	// Write 500 two-byte length headers (each = 4096) followed by 4096 UTF-16 chars.
	for range stagCount {
		writeU16(&stagPool, uint16(units))
	}
	for range units {
		stagPool.Write([]byte{'B', 0})
	}
	stagPoolBytes := stagPool.Bytes()
	for len(stagPoolBytes)%4 != 0 {
		stagPoolBytes = append(stagPoolBytes, 0)
	}
	stagStart := 28 + 4*stagCount
	var stagChunk bytes.Buffer
	writeChunkHeader(&stagChunk, resChunkStringPool, 28, uint32(stagStart+len(stagPoolBytes)))
	writeU32(&stagChunk, stagCount)
	writeU32(&stagChunk, 0)
	writeU32(&stagChunk, 0) // UTF-16
	writeU32(&stagChunk, uint32(stagStart))
	writeU32(&stagChunk, 0)
	for i := range stagCount {
		writeU32(&stagChunk, uint32(i*2))
	}
	stagChunk.Write(stagPoolBytes)

	if _, err := parseStringPool(stagChunk.Bytes()); err == nil || !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("staggered overlapping pool: got err=%v, want decoded-size limit error", err)
	}

	// 3. High-bit indices must never panic or wrap negative on 32-bit platforms.
	if got := stringAt([]string{"a"}, 0x80000000); got != "" {
		t.Errorf("stringAt(0x80000000) = %q, want empty", got)
	}
	if got := resIDAt([]uint32{0x0101000f}, 0x80000000); got != 0 {
		t.Errorf("resIDAt(0x80000000) = 0x%x, want 0", got)
	}
}
