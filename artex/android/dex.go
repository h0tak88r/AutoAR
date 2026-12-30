package android

import (
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Bounds of the DEX reference pass. The pass reads the tables and the bytecode
// of each classes*.dex once; nothing here grows with hostile input.
const (
	maxAnchorDexFiles    = 32
	maxAnchorCallers     = 25
	maxAnchorStringArgs  = 20
	maxAnchorArgsTracked = 200
	maxAnchorArgLen      = 96
	maxAnchorMethodRefs  = 1 << 20
	maxAnchorWork        = 400 << 20
	maxAnchorSkipListed  = 64
	maxAnchorStringCache = 4096
	maxAnchorProtoCache  = 4096
	anchorStringWindow   = 6
	anchorStringCost     = 16

	dexHeaderSize          = 0x70
	dexContainerHeaderSize = 0x78
	dexEndianConstant      = 0x12345678
	dexNoIndex             = 0xffffffff
	dexMaxStringBytes      = 1024
	dexMaxDescriptorBytes  = 512
	dexMaxParameters       = 255
)

// CodeAnchors reports where the package's bytecode calls the platform APIs
// behind the WebView, crypto, logging and storage risk areas. It is built from
// the DEX tables and method bodies alone, without a decompiler, and it lists
// call sites, not findings: a call is the place to look, not proof of a flaw.
// MethodsScanned counts method definitions, with or without code.
//
// The totals cover what was read. ClassesUnread and MethodsUnread count the
// class data and the method bodies the pass could not walk to their end
// (damaged offsets or sizes, an instruction it cannot size); Truncated says a
// limit stopped the pass; DexSkipped lists the files that were not read.
type CodeAnchors struct {
	DexFiles       int          `json:"dex_files"`
	DexSkipped     []string     `json:"dex_skipped,omitempty"`
	ClassesScanned int          `json:"classes_scanned"`
	MethodsScanned int          `json:"methods_scanned"`
	ClassesUnread  int          `json:"classes_unread,omitempty"`
	MethodsUnread  int          `json:"methods_unread,omitempty"`
	Truncated      bool         `json:"truncated,omitempty"`
	Anchors        []CodeAnchor `json:"anchors"`
}

// CodeAnchor is one API with the methods that call it. CallSites counts invoke
// instructions and CallerMethods the method definitions that hold them; Callers
// lists at most maxAnchorCallers of those methods, application code first.
// StringArgs counts the string constants passed in the argument that is usually
// a literal (an algorithm name, a file name, a URL): a constant is counted when
// it was loaded into the register of that argument a few instructions before
// the call and nothing wrote that register in between. It is not data flow,
// and a value that looks like a credential is never listed.
// StringArgsTruncated says the list is a partial summary.
type CodeAnchor struct {
	RiskArea            string        `json:"risk_area"`
	API                 string        `json:"api"`
	CallSites           int           `json:"call_sites"`
	CallerMethods       int           `json:"caller_methods"`
	Callers             []CodeCaller  `json:"callers"`
	CallersTruncated    bool          `json:"callers_truncated,omitempty"`
	StringArgs          []StringCount `json:"string_args,omitempty"`
	StringArgsTruncated bool          `json:"string_args_truncated,omitempty"`
}

// CodeCaller is one method that calls an anchored API. Descriptor is its
// prototype, "(Ljava/lang/String;)V", which tells overloads apart. Library
// marks a class in a well-known library namespace.
type CodeCaller struct {
	Class      string `json:"class"`
	Method     string `json:"method"`
	Descriptor string `json:"descriptor,omitempty"`
	SourceFile string `json:"source_file,omitempty"`
	Dex        string `json:"dex"`
	Library    bool   `json:"library,omitempty"`
}

// StringCount is one string constant and how many call sites it precedes.
type StringCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// riskyAPI is one platform method worth locating. anyReceiver matches the
// method name on any class, for methods that code normally calls through a
// subclass (an Activity for Context, an application WebView subclass).
// stringArg names the argument whose string constant is reported: zero for
// none, n for the nth register of the call (the receiver is the first register
// of an instance method), -1 for the last register.
type riskyAPI struct {
	area        string
	class       string
	method      string
	anyReceiver bool
	stringArg   int
}

var riskyAPIs = []riskyAPI{
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "d"},
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "e"},
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "i"},
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "v"},
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "w"},
	{area: "insecure_logging", class: "Landroid/util/Log;", method: "wtf"},
	{area: "insecure_logging", class: "Ljava/io/PrintStream;", method: "println"},
	{area: "insecure_logging", class: "Ljava/lang/Throwable;", method: "printStackTrace", anyReceiver: true},

	{area: "insecure_storage", class: "Landroid/content/Context;", method: "getExternalCacheDir", anyReceiver: true},
	{area: "insecure_storage", class: "Landroid/content/Context;", method: "getExternalFilesDir", anyReceiver: true},
	{area: "insecure_storage", class: "Landroid/content/Context;", method: "getSharedPreferences", anyReceiver: true, stringArg: 2},
	{area: "insecure_storage", class: "Landroid/content/Context;", method: "openFileOutput", anyReceiver: true, stringArg: 2},
	{area: "insecure_storage", class: "Landroid/content/Context;", method: "openOrCreateDatabase", anyReceiver: true, stringArg: 2},
	{area: "insecure_storage", class: "Landroid/database/sqlite/SQLiteDatabase;", method: "openDatabase", stringArg: 1},
	{area: "insecure_storage", class: "Landroid/database/sqlite/SQLiteDatabase;", method: "openOrCreateDatabase", stringArg: 1},
	{area: "insecure_storage", class: "Landroid/os/Environment;", method: "getExternalStorageDirectory"},
	{area: "insecure_storage", class: "Landroid/os/Environment;", method: "getExternalStoragePublicDirectory"},
	{area: "insecure_storage", class: "Landroid/preference/PreferenceManager;", method: "getDefaultSharedPreferences"},
	{area: "insecure_storage", class: "Landroidx/preference/PreferenceManager;", method: "getDefaultSharedPreferences"},
	{area: "insecure_storage", class: "Landroidx/security/crypto/EncryptedSharedPreferences;", method: "create"},

	{area: "weak_crypto", class: "Ljava/security/MessageDigest;", method: "getInstance", stringArg: 1},
	{area: "weak_crypto", class: "Ljava/security/SecureRandom;", method: "setSeed"},
	{area: "weak_crypto", class: "Ljava/util/Random;", method: "<init>"},
	{area: "weak_crypto", class: "Ljavax/crypto/Cipher;", method: "getInstance", stringArg: 1},
	{area: "weak_crypto", class: "Ljavax/crypto/KeyGenerator;", method: "getInstance", stringArg: 1},
	{area: "weak_crypto", class: "Ljavax/crypto/Mac;", method: "getInstance", stringArg: 1},
	{area: "weak_crypto", class: "Ljavax/crypto/SecretKeyFactory;", method: "getInstance", stringArg: 1},
	{area: "weak_crypto", class: "Ljavax/crypto/spec/IvParameterSpec;", method: "<init>"},
	{area: "weak_crypto", class: "Ljavax/crypto/spec/SecretKeySpec;", method: "<init>", stringArg: -1},

	{area: "webview", class: "Landroid/webkit/SslErrorHandler;", method: "proceed"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setAllowContentAccess"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setAllowFileAccess"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setAllowFileAccessFromFileURLs"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setAllowUniversalAccessFromFileURLs"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setJavaScriptEnabled"},
	{area: "webview", class: "Landroid/webkit/WebSettings;", method: "setMixedContentMode"},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "addJavascriptInterface", anyReceiver: true},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "evaluateJavascript", anyReceiver: true},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "loadData", anyReceiver: true},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "loadDataWithBaseURL", anyReceiver: true},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "loadUrl", anyReceiver: true, stringArg: 2},
	{area: "webview", class: "Landroid/webkit/WebView;", method: "setWebContentsDebuggingEnabled"},
}

// libraryClassPrefixes are namespaces of the platform and of common libraries.
// A caller under one of them is listed after application code. The list is a
// convenience, not a classifier: a library renamed by an obfuscator is not
// recognized.
var libraryClassPrefixes = []string{
	"android.", "androidx.", "com.android.", "com.facebook.", "com.google.", "com.squareup.",
	"dagger.", "io.flutter.", "io.reactivex.", "java.", "javax.", "kotlin.", "kotlinx.",
	"okhttp3.", "okio.", "org.apache.", "org.chromium.", "org.jetbrains.", "org.json.", "retrofit2.",
}

func isLibraryClass(name string) bool {
	for _, p := range libraryClassPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// dexOpWidth is the size of each Dalvik instruction in 16-bit code units, from
// the instruction formats of the Dalvik bytecode specification. Zero marks an
// opcode that standard DEX files do not use: the walk of a method stops there
// instead of guessing.
var dexOpWidth = func() [256]uint8 {
	var w [256]uint8
	set := func(lo, hi int, width uint8) {
		for op := lo; op <= hi; op++ {
			w[op] = width
		}
	}
	set(0x00, 0x01, 1) // nop, move
	set(0x02, 0x02, 2) // move/from16
	set(0x03, 0x03, 3) // move/16
	set(0x04, 0x04, 1) // move-wide
	set(0x05, 0x05, 2) // move-wide/from16
	set(0x06, 0x06, 3) // move-wide/16
	set(0x07, 0x07, 1) // move-object
	set(0x08, 0x08, 2) // move-object/from16
	set(0x09, 0x09, 3) // move-object/16
	set(0x0a, 0x12, 1) // move-result*, move-exception, return*, const/4
	set(0x13, 0x13, 2) // const/16
	set(0x14, 0x14, 3) // const
	set(0x15, 0x16, 2) // const/high16, const-wide/16
	set(0x17, 0x17, 3) // const-wide/32
	set(0x18, 0x18, 5) // const-wide
	set(0x19, 0x1a, 2) // const-wide/high16, const-string
	set(0x1b, 0x1b, 3) // const-string/jumbo
	set(0x1c, 0x1c, 2) // const-class
	set(0x1d, 0x1e, 1) // monitor-enter, monitor-exit
	set(0x1f, 0x20, 2) // check-cast, instance-of
	set(0x21, 0x21, 1) // array-length
	set(0x22, 0x23, 2) // new-instance, new-array
	set(0x24, 0x26, 3) // filled-new-array, filled-new-array/range, fill-array-data
	set(0x27, 0x28, 1) // throw, goto
	set(0x29, 0x29, 2) // goto/16
	set(0x2a, 0x2c, 3) // goto/32, packed-switch, sparse-switch
	set(0x2d, 0x3d, 2) // cmp*, if-test, if-testz
	set(0x44, 0x6d, 2) // array, instance field and static field operations
	set(0x6e, 0x72, 3) // invoke-virtual, -super, -direct, -static, -interface
	set(0x74, 0x78, 3) // the same five with a register range
	set(0x7b, 0x8f, 1) // unary operations
	set(0x90, 0xaf, 2) // binary operations
	set(0xb0, 0xcf, 1) // binary operations, two-address form
	set(0xd0, 0xe2, 2) // binary operations with a literal
	set(0xfa, 0xfb, 4) // invoke-polymorphic, invoke-polymorphic/range
	set(0xfc, 0xfd, 3) // invoke-custom, invoke-custom/range
	set(0xfe, 0xff, 2) // const-method-handle, const-method-type
	return w
}()

// anchorAcc accumulates the call sites of one API.
type anchorAcc struct {
	callSites     int
	callerMethods int
	callers       []CodeCaller
	truncated     bool
	args          map[string]int
	argsCut       bool
}

// anchorString is one string constant of the file being read, classified once.
type anchorString struct {
	value string
	skip  bool
}

// codeAnchorScan is the state of one pass over the DEX files of a package.
type codeAnchorScan struct {
	res     CodeAnchors
	acc     []anchorAcc
	byName  map[string][]int
	strings map[uint32]anchorString
	work    int
	seen    int
}

func newCodeAnchorScan() *codeAnchorScan {
	st := &codeAnchorScan{
		acc:    make([]anchorAcc, len(riskyAPIs)),
		byName: map[string][]int{},
		work:   maxAnchorWork,
	}
	for i, api := range riskyAPIs {
		st.byName[api.method] = append(st.byName[api.method], i)
	}
	return st
}

// dexFile is a bounds-checked view of one DEX file.
type dexFile struct {
	data                                         []byte
	stringOff, stringN, typeOff, typeN           uint32
	protoOff, protoN                             uint32
	methodOff, methodN, classDefsOff, classDefsN uint32
	protoCache                                   map[uint16]string
}

func (d *dexFile) u16(off uint64) (uint16, bool) {
	if off+2 > uint64(len(d.data)) {
		return 0, false
	}
	return binary.LittleEndian.Uint16(d.data[off:]), true
}

func (d *dexFile) u32(off uint64) (uint32, bool) {
	if off+4 > uint64(len(d.data)) {
		return 0, false
	}
	return binary.LittleEndian.Uint32(d.data[off:]), true
}

// dexULEB128 reads one unsigned LEB128 value of at most five bytes.
func dexULEB128(data []byte, off uint64) (uint32, uint64, bool) {
	var v uint32
	for i := uint(0); i < 5; i++ {
		if off >= uint64(len(data)) {
			return 0, off, false
		}
		b := data[off]
		off++
		if i == 4 && b > 0x0f {
			return 0, off, false
		}
		v |= uint32(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return v, off, true
		}
	}
	return 0, off, false
}

// dexDecodeMUTF8 turns the modified UTF-8 of a DEX string into UTF-8: the
// two-byte form of NUL, and a supplementary character written as a surrogate
// pair of two three-byte sequences. A byte that fits neither encoding becomes
// the replacement character.
func dexDecodeMUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for i := 0; i < len(b); {
		switch {
		case b[i] == 0xc0 && i+1 < len(b) && b[i+1] == 0x80:
			sb.WriteByte(0)
			i += 2
		case b[i] == 0xed && i+5 < len(b) && b[i+1]&0xf0 == 0xa0 && b[i+2]&0xc0 == 0x80 &&
			b[i+3] == 0xed && b[i+4]&0xf0 == 0xb0 && b[i+5]&0xc0 == 0x80:
			hi := 0xd000 | rune(b[i+1]&0x3f)<<6 | rune(b[i+2]&0x3f)
			lo := 0xd000 | rune(b[i+4]&0x3f)<<6 | rune(b[i+5]&0x3f)
			sb.WriteRune(utf16.DecodeRune(hi, lo))
			i += 6
		default:
			r, size := utf8.DecodeRune(b[i:])
			sb.WriteRune(r)
			i += size
		}
	}
	return sb.String()
}

// str returns string idx of the file, cut at dexMaxStringBytes, or "" when the
// index or its data is out of range.
func (d *dexFile) str(idx uint32) string {
	s, _ := d.strWhole(idx)
	return s
}

// strWhole is str, and whether the string was read up to its terminator. A
// string cut at dexMaxStringBytes, or one whose data is out of range, is not
// whole.
func (d *dexFile) strWhole(idx uint32) (string, bool) {
	if idx >= d.stringN {
		return "", false
	}
	off, ok := d.u32(uint64(d.stringOff) + uint64(idx)*4)
	if !ok {
		return "", false
	}
	_, p, ok := dexULEB128(d.data, uint64(off))
	if !ok {
		return "", false
	}
	end := p
	for end < uint64(len(d.data)) && d.data[end] != 0 && end-p < dexMaxStringBytes {
		end++
	}
	whole := end < uint64(len(d.data)) && d.data[end] == 0
	return dexDecodeMUTF8(d.data[p:end]), whole
}

func (d *dexFile) typeDescriptor(idx uint32) string {
	if idx >= d.typeN {
		return ""
	}
	sidx, ok := d.u32(uint64(d.typeOff) + uint64(idx)*4)
	if !ok {
		return ""
	}
	return d.str(sidx)
}

// methodDescriptor returns the prototype of method reference idx in descriptor
// form, "(Ljava/lang/String;I)V", or "" when it cannot be read. Prototypes are
// cached per file by prototype index, and a cache miss is charged to st.work
// for its parameter descriptors before it decodes them.
func (st *codeAnchorScan) methodDescriptor(d *dexFile, idx uint32) string {
	if idx >= d.methodN {
		return ""
	}
	protoIdx, ok := d.u16(uint64(d.methodOff) + uint64(idx)*8 + 2)
	if !ok || uint32(protoIdx) >= d.protoN {
		return ""
	}
	if d.protoCache == nil {
		d.protoCache = map[uint16]string{}
	}
	if desc, ok := d.protoCache[protoIdx]; ok {
		return desc
	}
	if st.work <= 0 {
		return ""
	}
	base := uint64(d.protoOff) + uint64(protoIdx)*12
	ret, _ := d.u32(base + 4)
	paramsOff, _ := d.u32(base + 8)
	var n uint32
	if paramsOff != 0 {
		readN, ok := d.u32(uint64(paramsOff))
		if !ok {
			st.work--
			return ""
		}
		n = readN
	}
	params := n
	if params > dexMaxParameters {
		params = dexMaxParameters
	}
	st.work -= 1 + int(params)*anchorStringCost
	var sb strings.Builder
	sb.WriteByte('(')
	if paramsOff != 0 {
		for i := uint32(0); i < params && sb.Len() <= dexMaxDescriptorBytes; i++ {
			t, ok := d.u16(uint64(paramsOff) + 4 + uint64(i)*2)
			if !ok {
				return ""
			}
			sb.WriteString(d.typeDescriptor(uint32(t)))
		}
	}
	sb.WriteByte(')')
	sb.WriteString(d.typeDescriptor(ret))
	out := sb.String()
	if len(out) > dexMaxDescriptorBytes {
		out = strings.ToValidUTF8(out[:dexMaxDescriptorBytes], "") + "..."
	}
	if len(d.protoCache) < maxAnchorProtoCache {
		d.protoCache[protoIdx] = out
	}
	return out
}

// dexClassName turns a type descriptor ("Lcom/example/Foo;") into a class name
// ("com.example.Foo"). Other descriptors are returned unchanged.
func dexClassName(desc string) string {
	if len(desc) >= 2 && desc[0] == 'L' && desc[len(desc)-1] == ';' {
		return strings.ReplaceAll(desc[1:len(desc)-1], "/", ".")
	}
	return desc
}

// openDex checks the header and the tables the pass reads. The reason is empty
// on success.
func openDex(data []byte) (*dexFile, string) {
	if len(data) < dexHeaderSize || string(data[:4]) != "dex\n" || data[7] != 0 ||
		data[4] < '0' || data[4] > '9' || data[5] < '0' || data[5] > '9' || data[6] < '0' || data[6] > '9' {
		return nil, "not a DEX file"
	}
	d := &dexFile{data: data}
	if tag, _ := d.u32(0x28); tag != dexEndianConstant {
		return nil, "unsupported byte order"
	}
	size, _ := d.u32(0x20)
	if uint64(size) > uint64(len(data)) {
		return nil, "larger than the read limit"
	}
	headerSize, _ := d.u32(0x24)
	if size < dexHeaderSize || headerSize < dexHeaderSize || headerSize > size {
		return nil, "not a DEX file"
	}
	// From version 041 a file can be a container of several DEX files that
	// share one data section. Only a container that holds a single file reads
	// like a plain DEX file; any other is refused rather than read in part.
	if string(data[4:7]) >= "041" {
		containerSize, okSize := d.u32(0x70)
		headerOffset, okOff := d.u32(0x74)
		if headerSize < dexContainerHeaderSize || !okSize || !okOff ||
			headerOffset != 0 || containerSize != size || uint64(containerSize) != uint64(len(data)) {
			return nil, "DEX container with several files is not supported"
		}
	}
	d.data = data[:size]
	d.stringN, _ = d.u32(0x38)
	d.stringOff, _ = d.u32(0x3c)
	d.typeN, _ = d.u32(0x40)
	d.typeOff, _ = d.u32(0x44)
	d.protoN, _ = d.u32(0x48)
	d.protoOff, _ = d.u32(0x4c)
	d.methodN, _ = d.u32(0x58)
	d.methodOff, _ = d.u32(0x5c)
	d.classDefsN, _ = d.u32(0x60)
	d.classDefsOff, _ = d.u32(0x64)
	tables := []struct {
		off, n, item uint32
	}{
		{d.stringOff, d.stringN, 4}, {d.typeOff, d.typeN, 4}, {d.protoOff, d.protoN, 12},
		{d.methodOff, d.methodN, 8}, {d.classDefsOff, d.classDefsN, 32},
	}
	for _, t := range tables {
		if uint64(t.off)+uint64(t.n)*uint64(t.item) > uint64(len(d.data)) {
			return nil, "table outside the file"
		}
	}
	if d.methodN > maxAnchorMethodRefs {
		return nil, "too many method references"
	}
	return d, ""
}

// skip records a classes*.dex that is not read, with the reason. The list is
// capped; past the cap only Truncated says that files were left out.
func (st *codeAnchorScan) skip(name, reason string) {
	if len(st.res.DexSkipped) >= maxAnchorSkipListed {
		st.res.Truncated = true
		return
	}
	st.res.DexSkipped = append(st.res.DexSkipped, name+": "+reason)
}

// unreadable records a classes*.dex whose bytes could not be read from the
// package at all.
func (st *codeAnchorScan) unreadable(name string) {
	st.seen++
	st.skip(name, "could not be read")
}

// overLimit records a classes*.dex whose archive member is larger than the
// read limit. The member is not offered to the DEX parser, so a valid prefix
// cannot be mistaken for a complete scan.
func (st *codeAnchorScan) overLimit(name string) {
	st.seen++
	st.skip(name, "over the 48 MiB read limit")
}

// scan reads one classes*.dex. Files must be offered in a stable order.
func (st *codeAnchorScan) scan(name string, data []byte) {
	st.seen++
	if st.res.DexFiles >= maxAnchorDexFiles {
		st.res.Truncated = true
		st.skip(name, "over the file limit")
		return
	}
	d, reason := openDex(data)
	if d == nil {
		st.skip(name, reason)
		return
	}
	st.res.DexFiles++
	st.strings = map[uint32]anchorString{}

	// Resolve each method reference of this file to an API once.
	targets := make([]int16, d.methodN)
	hasTarget := false
	for i := uint32(0); i < d.methodN; i++ {
		targets[i] = -1
		if st.work <= 0 {
			st.res.Truncated = true
			return
		}
		st.work--
		base := uint64(d.methodOff) + uint64(i)*8
		classIdx, _ := d.u16(base)
		nameIdx, _ := d.u32(base + 4)
		candidates := st.byName[d.str(nameIdx)]
		if len(candidates) == 0 {
			continue
		}
		desc := d.typeDescriptor(uint32(classIdx))
		for _, c := range candidates {
			if riskyAPIs[c].class == desc {
				targets[i] = int16(c)
				break
			}
			if riskyAPIs[c].anyReceiver && targets[i] < 0 {
				targets[i] = int16(c)
			}
		}
		if targets[i] >= 0 {
			hasTarget = true
		}
	}

	seenClassData := map[uint32]struct{}{}
	for i := uint32(0); i < d.classDefsN; i++ {
		if st.work <= 0 {
			st.res.Truncated = true
			return
		}
		st.work--
		st.res.ClassesScanned++
		base := uint64(d.classDefsOff) + uint64(i)*32
		classIdx, _ := d.u32(base)
		sourceIdx, _ := d.u32(base + 16)
		classDataOff, _ := d.u32(base + 24)
		if classDataOff == 0 {
			continue
		}
		if _, dup := seenClassData[classDataOff]; dup {
			st.res.ClassesUnread++
			continue
		}
		seenClassData[classDataOff] = struct{}{}
		if !st.scanClass(d, name, targets, hasTarget, classIdx, sourceIdx, uint64(classDataOff)) && st.work > 0 {
			st.res.ClassesUnread++
		}
	}
}

// scanClass walks the class_data_item at off: it skips the fields and visits
// the code of every direct and virtual method. It reports false when the class
// data could not be read to its end.
func (st *codeAnchorScan) scanClass(d *dexFile, dex string, targets []int16, hasTarget bool, classIdx, sourceIdx uint32, off uint64) bool {
	var sizes [4]uint32
	var ok bool
	for k := range sizes {
		if sizes[k], off, ok = dexULEB128(d.data, off); !ok {
			return false
		}
	}
	for f := uint64(0); f < uint64(sizes[0])+uint64(sizes[1]); f++ {
		if st.work <= 0 {
			return false
		}
		st.work--
		if _, off, ok = dexULEB128(d.data, off); !ok {
			return false
		}
		if _, off, ok = dexULEB128(d.data, off); !ok {
			return false
		}
	}
	var caller *CodeCaller
	for list := 2; list < 4; list++ {
		methodIdx := uint32(0)
		for m := uint32(0); m < sizes[list]; m++ {
			if st.work <= 0 {
				return false
			}
			st.work--
			var diff, codeOff uint32
			if diff, off, ok = dexULEB128(d.data, off); !ok {
				return false
			}
			if _, off, ok = dexULEB128(d.data, off); !ok {
				return false
			}
			if codeOff, off, ok = dexULEB128(d.data, off); !ok {
				return false
			}
			nextIdx := uint64(methodIdx) + uint64(diff)
			if (m > 0 && diff == 0) || nextIdx >= uint64(d.methodN) {
				return false
			}
			methodIdx = uint32(nextIdx)
			st.res.MethodsScanned++
			if codeOff == 0 || !hasTarget {
				continue
			}
			hits, complete := st.scanCode(d, targets, uint64(codeOff))
			if !complete && st.work > 0 {
				st.res.MethodsUnread++
			}
			if len(hits) == 0 {
				continue
			}
			if caller == nil {
				caller = &CodeCaller{Class: dexClassName(d.typeDescriptor(classIdx)), Dex: dex}
				if sourceIdx != dexNoIndex {
					caller.SourceFile = d.str(sourceIdx)
				}
				caller.Library = isLibraryClass(caller.Class)
			}
			c := *caller
			if methodIdx < d.methodN {
				nameIdx, _ := d.u32(uint64(d.methodOff) + uint64(methodIdx)*8 + 4)
				c.Method = d.str(nameIdx)
				c.Descriptor = st.methodDescriptor(d, methodIdx)
			}
			for _, h := range hits {
				st.record(d, h, c)
			}
		}
	}
	return true
}

// anchorHit is the calls of one method to one API.
type anchorHit struct {
	api     int
	count   int
	strings []uint32
}

// scanCode walks the instructions of the code_item at off and returns the
// anchored calls it makes. It stops at the first instruction it cannot size and
// reports false when it did not reach the end of the method.
func (st *codeAnchorScan) scanCode(d *dexFile, targets []int16, off uint64) ([]anchorHit, bool) {
	count, ok := d.u32(off + 12)
	start := off + 16
	if !ok || start+uint64(count)*2 > uint64(len(d.data)) {
		return nil, false
	}
	insns := d.data[start : start+uint64(count)*2]
	n := int(count)
	unit := func(i int) uint16 { return binary.LittleEndian.Uint16(insns[i*2:]) }

	var hits []anchorHit
	var loads []dexConstLoad
	pc := 0
	for step := 0; pc < n; step++ {
		if st.work <= 0 {
			break
		}
		st.work--
		u := unit(pc)
		op := byte(u)
		width := int(dexOpWidth[op])
		if op == 0 && u != 0 {
			// Data tables stored in the instruction stream: skip them whole, so
			// their content is never read as instructions.
			width = 0
			switch u {
			case 0x0100: // packed-switch-payload
				if pc+1 < n {
					width = int(unit(pc+1))*2 + 4
				}
			case 0x0200: // sparse-switch-payload
				if pc+1 < n {
					width = int(unit(pc+1))*4 + 2
				}
			case 0x0300: // fill-array-data-payload
				if pc+3 < n {
					elem := uint64(unit(pc + 1))
					if elem == 1 || elem == 2 || elem == 4 || elem == 8 {
						size := uint64(unit(pc+2)) | uint64(unit(pc+3))<<16
						if w := (size*elem+1)/2 + 4; w <= uint64(n) {
							width = int(w)
						}
					}
				}
			}
			if width > 0 {
				loads = loads[:0]
			}
		}
		if width == 0 || pc+width > n {
			break
		}
		switch {
		case op == 0x1a: // const-string vAA, string@BBBB
			loads = dexNoteLoad(loads, dexConstLoad{step: step, reg: u >> 8, idx: uint32(unit(pc + 1))})
		case op == 0x1b: // const-string/jumbo vAA, string@BBBBBBBB
			loads = dexNoteLoad(loads, dexConstLoad{step: step, reg: u >> 8, idx: uint32(unit(pc+1)) | uint32(unit(pc+2))<<16})
		case (op >= 0x0e && op <= 0x11) || (op >= 0x27 && op <= 0x2a):
			// Unconditional control-flow terminators (return*, throw, goto*) do
			// not fall through, so prior string loads cannot reach subsequent code.
			loads = loads[:0]
		case (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78):
			idx := int(unit(pc + 1))
			if idx >= len(targets) || targets[idx] < 0 {
				break
			}
			api := int(targets[idx])
			h := -1
			for i := range hits {
				if hits[i].api == api {
					h = i
					break
				}
			}
			if h < 0 {
				hits = append(hits, anchorHit{api: api})
				h = len(hits) - 1
			}
			hits[h].count++
			if reg, ok := dexInvokeRegister(op, u, unit(pc+2), riskyAPIs[api].stringArg); ok {
				for i := len(loads) - 1; i >= 0 && step-loads[i].step <= anchorStringWindow; i-- {
					if loads[i].reg == reg {
						hits[h].strings = append(hits[h].strings, loads[i].idx)
						break
					}
				}
			}
		default:
			// Any other instruction that writes a register ends the life of
			// the string constant that register held.
			var u1 uint16
			if width >= 2 {
				u1 = unit(pc + 1)
			}
			if reg, ok := dexDestRegister(op, u, u1); ok {
				loads = dexForgetRegister(loads, reg)
				if dexIsWideDest(op) && reg < 0xffff {
					loads = dexForgetRegister(loads, reg+1)
				}
			}
		}
		pc += width
	}
	return hits, pc >= n
}

// dexConstLoad is one const-string instruction: where it is in the method, the
// register it writes and the string it loads.
type dexConstLoad struct {
	step int
	reg  uint16
	idx  uint32
}

// dexNoteLoad appends a load and keeps only the most recent ones: the window a
// call looks back over is anchorStringWindow instructions.
func dexNoteLoad(loads []dexConstLoad, l dexConstLoad) []dexConstLoad {
	if len(loads) >= 2*anchorStringWindow {
		loads = append(loads[:0], loads[len(loads)-anchorStringWindow:]...)
	}
	return append(loads, l)
}

// dexForgetRegister drops the loads into reg: something else wrote it.
func dexForgetRegister(loads []dexConstLoad, reg uint16) []dexConstLoad {
	kept := loads[:0]
	for _, l := range loads {
		if l.reg != reg {
			kept = append(kept, l)
		}
	}
	return kept
}

// dexDestRegister returns the first destination register an instruction writes,
// for the instructions whose first operand is a destination. u0 and u1 are the
// first two code units. Callers pair this with dexIsWideDest to also clear
// reg+1 for 64-bit wide operations.
func dexDestRegister(op byte, u0, u1 uint16) (uint16, bool) {
	switch {
	case op == 0x03 || op == 0x06 || op == 0x09: // move*/16 vAAAA, vBBBB
		return u1, true
	case op == 0x02 || op == 0x05 || op == 0x08, // move*/from16 vAA, vBBBB
		op >= 0x0a && op <= 0x0d, // move-result*, move-exception vAA
		op >= 0x13 && op <= 0x1c, // const* vAA
		op == 0x22,               // new-instance vAA
		op >= 0x2d && op <= 0x31, // cmp* vAA
		op >= 0x44 && op <= 0x4a, // aget* vAA
		op >= 0x60 && op <= 0x66, // sget* vAA
		op >= 0x90 && op <= 0xaf, // binary operation vAA
		op >= 0xd8 && op <= 0xe2, // binary operation with an 8-bit literal vAA
		op == 0xfe || op == 0xff: // const-method-handle, const-method-type vAA
		return u0 >> 8, true
	case op == 0x01 || op == 0x04 || op == 0x07, // move* vA, vB
		op == 0x12,                             // const/4 vA
		op == 0x20 || op == 0x21 || op == 0x23, // instance-of, array-length, new-array vA
		op >= 0x52 && op <= 0x58,               // iget* vA
		op >= 0x7b && op <= 0x8f,               // unary operation vA
		op >= 0xb0 && op <= 0xcf,               // binary operation, two-address form vA
		op >= 0xd0 && op <= 0xd7:               // binary operation with a 16-bit literal vA
		return (u0 >> 8) & 0xf, true
	}
	return 0, false
}

// dexIsWideDest reports whether op writes a 64-bit register pair (reg, reg+1).
func dexIsWideDest(op byte) bool {
	switch {
	case op >= 0x04 && op <= 0x06, // move-wide*
		op == 0x0b,                             // move-result-wide
		op >= 0x16 && op <= 0x19,               // const-wide*
		op == 0x45 || op == 0x53 || op == 0x61, // aget-wide, iget-wide, sget-wide
		op == 0x7d || op == 0x7e || op == 0x80 || op == 0x81 || op == 0x83 ||
			op == 0x86 || op == 0x88 || op == 0x89 || op == 0x8b, // wide unary/conversion ops
		op >= 0x9b && op <= 0xa5, // binary *-long
		op >= 0xab && op <= 0xaf, // binary *-double
		op >= 0xbb && op <= 0xc5, // binary *-long/2addr
		op >= 0xcb && op <= 0xcf: // binary *-double/2addr
		return true
	}
	return false
}

// dexInvokeRegister returns the register an invoke instruction passes in the
// argument position arg: the nth register for n > 0, the last one for -1.
// u0 and u2 are the first and third code units of the instruction. The
// register-list form (35c) holds up to five registers C, D, E, F and G; the
// range form (3rc) holds a count and the first register.
func dexInvokeRegister(op byte, u0, u2 uint16, arg int) (uint16, bool) {
	if arg == 0 {
		return 0, false
	}
	if op >= 0x74 {
		count := int(u0 >> 8)
		if arg < 0 {
			arg = count
		}
		if arg < 1 || arg > count || int(u2)+count > 0x10000 {
			return 0, false
		}
		return u2 + uint16(arg-1), true
	}
	count := int(u0 >> 12)
	if count > 5 {
		return 0, false
	}
	if arg < 0 {
		arg = count
	}
	if arg < 1 || arg > count {
		return 0, false
	}
	regs := [5]uint16{u2 & 0xf, (u2 >> 4) & 0xf, (u2 >> 8) & 0xf, (u2 >> 12) & 0xf, (u0 >> 8) & 0xf}
	return regs[arg-1], true
}

// looksLikeCredential reports whether a string constant matches one of the
// credential patterns of the string scan. Such a value is never listed.
func looksLikeCredential(v string) bool {
	for _, pat := range secretPatterns {
		if pat.re.MatchString(v) {
			return true
		}
	}
	return false
}

// argument returns string idx of the file as it would be listed, classified
// once per file. Reading and classifying a string is charged to the work
// budget, so repeated calls with many distinct constants stay bounded.
func (st *codeAnchorScan) argument(d *dexFile, idx uint32) anchorString {
	if s, ok := st.strings[idx]; ok {
		return s
	}
	st.work -= anchorStringCost
	// The credential check needs the whole string: a long token that was cut
	// loses the part its pattern looks for. A string that was not read whole
	// is never listed.
	v, whole := d.strWhole(idx)
	s := anchorString{skip: !whole || looksLikeCredential(v)}
	if !s.skip {
		if len(v) > maxAnchorArgLen {
			v = strings.ToValidUTF8(v[:maxAnchorArgLen], "")
		}
		s.value = v
	}
	if len(st.strings) < maxAnchorStringCache {
		st.strings[idx] = s
	}
	return s
}

// record adds the calls of one method to the totals of the API.
func (st *codeAnchorScan) record(d *dexFile, h anchorHit, caller CodeCaller) {
	a := &st.acc[h.api]
	a.callSites += h.count
	a.callerMethods++
	for _, sidx := range h.strings {
		if st.work <= 0 {
			a.argsCut = true
			break
		}
		s := st.argument(d, sidx)
		if s.skip {
			continue
		}
		if a.args == nil {
			a.args = map[string]int{}
		}
		if _, known := a.args[s.value]; !known && len(a.args) >= maxAnchorArgsTracked {
			a.argsCut = true
			continue
		}
		a.args[s.value]++
	}
	// Keep the first maxAnchorCallers callers in listing order, whatever the
	// order the files and classes were read in.
	pos := sort.Search(len(a.callers), func(i int) bool { return !callerLess(a.callers[i], caller) })
	if pos < len(a.callers) && a.callers[pos] == caller {
		return
	}
	if pos >= maxAnchorCallers {
		a.truncated = true
		return
	}
	a.callers = append(a.callers, CodeCaller{})
	copy(a.callers[pos+1:], a.callers[pos:])
	a.callers[pos] = caller
	if len(a.callers) > maxAnchorCallers {
		a.callers = a.callers[:maxAnchorCallers]
		a.truncated = true
	}
}

// callerLess orders callers for listing: application code before library code,
// then by class, method, prototype, file and source.
func callerLess(a, b CodeCaller) bool {
	if a.Library != b.Library {
		return !a.Library
	}
	if a.Class != b.Class {
		return a.Class < b.Class
	}
	if a.Method != b.Method {
		return a.Method < b.Method
	}
	if a.Descriptor != b.Descriptor {
		return a.Descriptor < b.Descriptor
	}
	if a.Dex != b.Dex {
		return a.Dex < b.Dex
	}
	return a.SourceFile < b.SourceFile
}

// result returns the report, or nil when the package had no classes*.dex.
func (st *codeAnchorScan) result() *CodeAnchors {
	if st.seen == 0 {
		return nil
	}
	res := st.res
	if st.work <= 0 {
		res.Truncated = true
	}
	res.Anchors = []CodeAnchor{}
	for i, a := range st.acc {
		if a.callSites == 0 {
			continue
		}
		api := riskyAPIs[i]
		anchor := CodeAnchor{
			RiskArea:            api.area,
			API:                 dexClassName(api.class) + "." + api.method,
			CallSites:           a.callSites,
			CallerMethods:       a.callerMethods,
			Callers:             a.callers,
			CallersTruncated:    a.truncated,
			StringArgsTruncated: a.argsCut,
		}
		for v, n := range a.args {
			anchor.StringArgs = append(anchor.StringArgs, StringCount{Value: v, Count: n})
		}
		sort.Slice(anchor.StringArgs, func(x, y int) bool {
			if anchor.StringArgs[x].Count != anchor.StringArgs[y].Count {
				return anchor.StringArgs[x].Count > anchor.StringArgs[y].Count
			}
			return anchor.StringArgs[x].Value < anchor.StringArgs[y].Value
		})
		if len(anchor.StringArgs) > maxAnchorStringArgs {
			anchor.StringArgs = anchor.StringArgs[:maxAnchorStringArgs]
			anchor.StringArgsTruncated = true
		}
		res.Anchors = append(res.Anchors, anchor)
	}
	sort.Slice(res.Anchors, func(x, y int) bool {
		if res.Anchors[x].RiskArea != res.Anchors[y].RiskArea {
			return res.Anchors[x].RiskArea < res.Anchors[y].RiskArea
		}
		return res.Anchors[x].API < res.Anchors[y].API
	})
	return &res
}
