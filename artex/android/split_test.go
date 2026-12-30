package android

import (
	"fmt"
	"reflect"
	"testing"
)

func TestSplitArchiveMergesCodeAnchors(t *testing.T) {
	// Base APK calls Cipher.getInstance("AES/ECB/PKCS5Padding") and Log.d.
	bBase := newDexT()
	baseCipher := bBase.method("Ljavax/crypto/Cipher;", "getInstance")
	baseLog := bBase.method("Landroid/util/Log;", "d")
	bBase.class("Lcom/example/split/BaseCrypto;", "BaseCrypto.java").add(bBase, "seal",
		dexTConstString(0, bBase.str("AES/ECB/PKCS5Padding")),
		dexTInvoke(0x71, baseCipher, 0),
		dexTInvoke(0x71, baseLog),
		dexTReturnVoid)

	// Feature split calls Cipher.getInstance("AES/ECB/PKCS5Padding"),
	// Cipher.getInstance("DES"), and WebView.addJavascriptInterface.
	bFeat := newDexT()
	featCipher := bFeat.method("Ljavax/crypto/Cipher;", "getInstance")
	featJS := bFeat.method("Landroid/webkit/WebView;", "addJavascriptInterface")
	bFeat.class("Lcom/example/split/pay/PayBridge;", "PayBridge.kt").add(bFeat, "init",
		dexTConstString(0, bFeat.str("AES/ECB/PKCS5Padding")),
		dexTInvoke(0x71, featCipher, 0),
		dexTConstString(1, bFeat.str("DES")),
		dexTInvoke(0x71, featCipher, 1),
		dexTInvoke(0x6e, featJS, 0, 1, 2),
		dexTReturnVoid)

	baseAPK := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "", false, `<application/>`),
		"classes.dex":         bBase.build(),
	})
	featAPK := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "feature_pay", true, `<application/>`),
		"classes.dex":         bFeat.build(),
	})
	badDexAPK := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "feature_bad", true, `<application/>`),
		"classes.dex":         []byte("not a valid dex"),
	})

	archive := writeAPK(t, zipBytes(t, map[string][]byte{
		"splits/base-master.apk":        baseAPK,
		"splits/feature_pay-master.apk": featAPK,
		"splits/feature_bad-master.apk": badDexAPK,
	}))
	s, err := ParseAPK(archive)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	want := &CodeAnchors{
		DexFiles:       2,
		DexSkipped:     []string{"splits/feature_bad-master.apk!/classes.dex: not a DEX file"},
		ClassesScanned: 2,
		MethodsScanned: 2,
		Anchors: []CodeAnchor{
			{
				RiskArea:      "insecure_logging",
				API:           "android.util.Log.d",
				CallSites:     1,
				CallerMethods: 1,
				Callers: []CodeCaller{{
					Class:      "com.example.split.BaseCrypto",
					Method:     "seal",
					SourceFile: "BaseCrypto.java",
					Dex:        "splits/base-master.apk!/classes.dex",
				}},
			},
			{
				RiskArea:      "weak_crypto",
				API:           "javax.crypto.Cipher.getInstance",
				CallSites:     3,
				CallerMethods: 2,
				Callers: []CodeCaller{
					{
						Class:      "com.example.split.BaseCrypto",
						Method:     "seal",
						SourceFile: "BaseCrypto.java",
						Dex:        "splits/base-master.apk!/classes.dex",
					},
					{
						Class:      "com.example.split.pay.PayBridge",
						Method:     "init",
						SourceFile: "PayBridge.kt",
						Dex:        "splits/feature_pay-master.apk!/classes.dex",
					},
				},
				StringArgs: []StringCount{
					{Value: "AES/ECB/PKCS5Padding", Count: 2},
					{Value: "DES", Count: 1},
				},
			},
			{
				RiskArea:      "webview",
				API:           "android.webkit.WebView.addJavascriptInterface",
				CallSites:     1,
				CallerMethods: 1,
				Callers: []CodeCaller{{
					Class:      "com.example.split.pay.PayBridge",
					Method:     "init",
					SourceFile: "PayBridge.kt",
					Dex:        "splits/feature_pay-master.apk!/classes.dex",
				}},
			},
		},
	}
	if !reflect.DeepEqual(s.CodeAnchors, want) {
		t.Fatalf("merged code_anchors =\n%+v\nwant:\n%+v", s.CodeAnchors, want)
	}

	// Even when the base APK has no DEX at all, feature-split DEX code anchors
	// must still be surfaced.
	baseNoDex := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.split", "", false, `<application/>`),
	})
	archiveNoBaseDex := writeAPK(t, zipBytes(t, map[string][]byte{
		"base.apk":        baseNoDex,
		"feature_pay.apk": featAPK,
	}))
	s2, err := ParseAPK(archiveNoBaseDex)
	if err != nil {
		t.Fatalf("ParseAPK(no base dex): %v", err)
	}
	if s2.CodeAnchors == nil || s2.CodeAnchors.DexFiles != 1 || len(s2.CodeAnchors.Anchors) != 2 {
		t.Fatalf("no-base-dex code_anchors = %+v, want 1 dex file and 2 anchors from feature split", s2.CodeAnchors)
	}
}

func TestSplitMergeEnforcesCodeAnchorCaps(t *testing.T) {
	makeMember := func(tag string) *Surface {
		var callers []CodeCaller
		for i := range 20 {
			callers = append(callers, CodeCaller{
				Class:  fmt.Sprintf("com.example.%s.C%02d", tag, i),
				Method: "run",
				Dex:    "classes.dex",
			})
		}
		var args []StringCount
		for i := range 15 {
			args = append(args, StringCount{Value: fmt.Sprintf("%s-ALG-%02d", tag, i), Count: 1})
		}
		var skipped []string
		for i := range 40 {
			skipped = append(skipped, fmt.Sprintf("classes%d.dex: not a DEX file", i+2))
		}
		return &Surface{
			CodeAnchors: &CodeAnchors{
				DexFiles:   1,
				DexSkipped: skipped,
				Anchors: []CodeAnchor{{
					RiskArea:      "weak_crypto",
					API:           "javax.crypto.Cipher.getInstance",
					CallSites:     20,
					CallerMethods: 20,
					Callers:       callers,
					StringArgs:    args,
				}},
			},
		}
	}

	m := newSplitMerge()
	m.add(makeMember("a"), "a.apk!/")
	m.add(makeMember("b"), "b.apk!/")
	var dst Surface
	m.finish(&dst)

	if dst.CodeAnchors == nil {
		t.Fatal("merged CodeAnchors is nil")
	}
	if !dst.CodeAnchors.Truncated || len(dst.CodeAnchors.DexSkipped) != maxAnchorSkipListed {
		t.Errorf("dex_skipped cap: len=%d truncated=%v, want %d and true",
			len(dst.CodeAnchors.DexSkipped), dst.CodeAnchors.Truncated, maxAnchorSkipListed)
	}
	if len(dst.CodeAnchors.Anchors) != 1 {
		t.Fatalf("anchors = %+v", dst.CodeAnchors.Anchors)
	}
	a := dst.CodeAnchors.Anchors[0]
	if len(a.Callers) != maxAnchorCallers || !a.CallersTruncated {
		t.Errorf("callers cap: len=%d truncated=%v, want %d and true", len(a.Callers), a.CallersTruncated, maxAnchorCallers)
	}
	if len(a.StringArgs) != maxAnchorStringArgs || !a.StringArgsTruncated {
		t.Errorf("string_args cap: len=%d truncated=%v, want %d and true", len(a.StringArgs), a.StringArgsTruncated, maxAnchorStringArgs)
	}
}

func TestSplitArchiveMergesHermesBytecodeTrue(t *testing.T) {
	base := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml":         splitManifest("com.example.rn", "", false, `<application/>`),
		"assets/index.android.bundle": []byte("console.log('plain js');"),
	})
	feat := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml":         splitManifest("com.example.rn", "feature_rn", true, `<application/>`),
		"assets/index.android.bundle": append(append([]byte{}, hermesMagic...), 0x00, 0x01),
	})
	archive := writeAPK(t, zipBytes(t, map[string][]byte{
		"base.apk":       base,
		"feature_rn.apk": feat,
	}))
	s, err := ParseAPK(archive)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	var rn *Framework
	for i := range s.Frameworks {
		if s.Frameworks[i].Name == "react_native" {
			rn = &s.Frameworks[i]
			break
		}
	}
	if rn == nil || rn.HermesBytecode == nil || !*rn.HermesBytecode {
		t.Fatalf("react_native framework = %+v, want HermesBytecode=true", rn)
	}
}

func TestSplitArchiveBaseSelectionAndEmptyPackage(t *testing.T) {
	// 1. An alphabetically earlier stray base APK with 0 splits must not hijack
	// base selection from the real app that owns the split members.
	decoy := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.decoy.other", "", false, `<application/>`),
	})
	realBase := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": splitManifest("com.example.real", "", false, `<application><activity android:name=".Main" android:exported="true"/></application>`),
	})
	realSplit := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml":        splitManifest("com.example.real", "config.arm64_v8a", false, `<application/>`),
		"lib/arm64-v8a/libnative.so": []byte("elf"),
	})
	archive := writeAPK(t, zipBytes(t, map[string][]byte{
		"aa/decoy.apk":          decoy,
		"splits/base.apk":       realBase,
		"splits/config_abi.apk": realSplit,
	}))
	s, err := ParseAPK(archive)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.App.Package != "com.example.real" {
		t.Errorf("Package = %q, want com.example.real (hijacked by aa/decoy.apk)", s.App.Package)
	}
	if s.Splits == nil || len(s.Splits.Members) != 2 || s.Splits.MembersSkipped != 1 {
		t.Errorf("Splits = %+v, want 2 merged members and 1 skipped decoy", s.Splits)
	}

	// 2. Two malformed APKs both lacking a package name must not be merged
	// together on empty-string package equality.
	emptyA := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name="com.a.Main" android:exported="true"/></application></manifest>`),
	})
	emptyB := zipBytes(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" split="extra"><application><activity android:name="com.b.Other" android:exported="true"/></application></manifest>`),
	})
	archiveEmpty := writeAPK(t, zipBytes(t, map[string][]byte{
		"a.apk": emptyA,
		"b.apk": emptyB,
	}))
	sEmpty, err := ParseAPK(archiveEmpty)
	if err != nil {
		t.Fatalf("ParseAPK(empty package): %v", err)
	}
	if sEmpty.Splits == nil || len(sEmpty.Splits.Members) != 1 || sEmpty.Splits.MembersSkipped != 1 {
		t.Errorf("empty-package merge: Splits = %+v, want 1 member and 1 skipped", sEmpty.Splits)
	}
	if len(sEmpty.Components) != 1 || sEmpty.Components[0].Name != "com.a.Main" {
		t.Errorf("empty-package merge leaked components: %+v", sEmpty.Components)
	}
}
