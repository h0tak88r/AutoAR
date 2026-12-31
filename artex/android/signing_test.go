package android

import (
	"archive/zip"
	"bytes"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"testing"
)

func TestSigningBlockRejectsMismatchedLeadingSize(t *testing.T) {
	release := testCertificate(t, pkix.Name{CommonName: "Example Release"})
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	signed := withSigningBlock(t, plain, sigBlockEntry{apkSigSchemeV2, testSchemeValue(release)})

	// Locate the APK Signing Block right before the central directory and corrupt
	// its leading uint64 size_of_block (which AOSP ApkSigningBlockUtils requires
	// to match the trailing size_of_block).
	eocd := len(signed) - zipEOCDMinSize
	cdOffset := int(binary.LittleEndian.Uint32(signed[eocd+16:]))
	blockSize := int(binary.LittleEndian.Uint64(signed[cdOffset-24:]))
	leadOff := cdOffset - blockSize - 8
	binary.LittleEndian.PutUint64(signed[leadOff:], uint64(blockSize+1))

	s, err := ParseAPK(writeAPK(t, signed))
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	if s.Signing == nil {
		t.Fatal("missing signing object")
	}
	if len(s.Signing.Schemes) != 0 || len(s.Signing.Certificates) != 0 || s.Signing.SigningBlockUnread {
		t.Errorf("mismatched leading block size must be rejected as unsigned: %+v", s.Signing)
	}

	// A forged huge blockSize in uncompressed trailing ZIP bytes (where leading
	// size does NOT match) must not falsely set SigningBlockUnread=true.
	var stored bytes.Buffer
	zw := zip.NewWriter(&stored)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{"AndroidManifest.xml", []byte(minimalManifest)},
		{"assets/pad.bin", make([]byte, maxSigningBlockBytes+64)},
	} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	plainBig := stored.Bytes()
	eocdBig := len(plainBig) - zipEOCDMinSize
	cdBig := int(binary.LittleEndian.Uint32(plainBig[eocdBig+16:]))
	fakeSize := uint64(maxSigningBlockBytes + 32)
	binary.LittleEndian.PutUint64(plainBig[cdBig-24:cdBig-16], fakeSize)
	copy(plainBig[cdBig-16:cdBig], apkSigBlockMagic)
	if block, unread := readSigningBlock(writeAPK(t, plainBig)); block != nil || unread {
		t.Errorf("forged oversized footer with mismatched leading size: block=%v unread=%v, want nil, false", block != nil, unread)
	}
}

func TestSigningV1RequiresMatchingBaseNameAndFlagsOversizedBlock(t *testing.T) {
	debug := testCertificate(t, pkix.Name{CommonName: "Android Debug"})

	// Mismatched META-INF/FOO.SF + META-INF/BAR.RSA must NOT be treated as a valid v1 pair.
	mismatchAPK := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/FOO.SF":     []byte("Signature-Version: 1.0\n"),
		"META-INF/BAR.RSA":    testPKCS7(debug),
	})
	s, err := ParseAPK(mismatchAPK)
	if err != nil {
		t.Fatalf("ParseAPK(mismatch): %v", err)
	}
	if s.Signing == nil || len(s.Signing.Schemes) != 0 || len(s.Signing.Certificates) != 0 || s.Signing.DebugCertificate {
		t.Errorf("mismatched v1 files treated as signed: %+v", s.Signing)
	}

	// Empty base names META-INF/.SF + META-INF/.RSA must be ignored.
	emptyBaseAPK := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/.SF":        []byte("Signature-Version: 1.0\n"),
		"META-INF/.RSA":       testPKCS7(debug),
	})
	s, err = ParseAPK(emptyBaseAPK)
	if err != nil {
		t.Fatalf("ParseAPK(emptyBase): %v", err)
	}
	if s.Signing == nil || len(s.Signing.Schemes) != 0 || len(s.Signing.Certificates) != 0 {
		t.Errorf("empty-base v1 files treated as signed: %+v", s.Signing)
	}

	// An oversized META-INF/CERT.RSA (> maxSignatureFileBytes) must set CertificatesTruncated=true.
	oversizedRSA := append(testPKCS7(debug), make([]byte, maxSignatureFileBytes+16)...)
	oversizedAPK := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/CERT.SF":    []byte("Signature-Version: 1.0\n"),
		"META-INF/CERT.RSA":   oversizedRSA,
	})
	s, err = ParseAPK(oversizedAPK)
	if err != nil {
		t.Fatalf("ParseAPK(oversizedRSA): %v", err)
	}
	if s.Signing == nil || !s.Signing.CertificatesTruncated {
		t.Errorf("oversized CERT.RSA must report CertificatesTruncated=true: %+v", s.Signing)
	}

	// Unpaired decoy META-INF/*.RSA files sorting alphabetically before CERT.RSA
	// must NOT exhaust maxV1SignatureFiles and hide the real paired signature.
	decoyFiles := map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/CERT.SF":    []byte("Signature-Version: 1.0\n"),
		"META-INF/CERT.RSA":   testPKCS7(debug),
	}
	for i := range maxV1SignatureFiles + 4 {
		decoyFiles[fmt.Sprintf("META-INF/A%02d.RSA", i)] = []byte("decoy")
	}
	s, err = ParseAPK(buildZip(t, decoyFiles))
	if err != nil {
		t.Fatalf("ParseAPK(decoyFiles): %v", err)
	}
	if s.Signing == nil || !s.Signing.DebugCertificate || s.Signing.CertificatesTruncated {
		t.Errorf("unpaired decoy .RSA files hid real CERT.RSA: %+v", s.Signing)
	}
}

func TestSigningDuplicateCertificatesDoNotHideDebugCertificate(t *testing.T) {
	benign := testCertificate(t, pkix.Name{CommonName: "Benign Release"})
	debug := testCertificate(t, pkix.Name{CommonName: "Android Debug"})

	// 8 duplicate copies of benign followed by 1 debug cert: duplicates must not
	// exhaust maxSigningCerts and drop the debug certificate.
	certs := make([][]byte, 0, maxSigningCerts+1)
	for range maxSigningCerts {
		certs = append(certs, benign)
	}
	certs = append(certs, debug)

	// Scheme v2 test.
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})
	v2Signed := withSigningBlock(t, plain, sigBlockEntry{apkSigSchemeV2, testSchemeValue(certs...)})
	s, err := ParseAPK(writeAPK(t, v2Signed))
	if err != nil {
		t.Fatalf("ParseAPK(v2 dup): %v", err)
	}
	if s.Signing == nil || !s.Signing.DebugCertificate || len(s.Signing.Certificates) != 2 || s.Signing.CertificatesTruncated {
		t.Errorf("v2 duplicate certs hid debug cert: %+v", s.Signing)
	}

	// Scheme v1 PKCS#7 test.
	v1APK := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(minimalManifest),
		"META-INF/CERT.SF":    []byte("Signature-Version: 1.0\n"),
		"META-INF/CERT.RSA":   testPKCS7(certs...),
	})
	s, err = ParseAPK(v1APK)
	if err != nil {
		t.Fatalf("ParseAPK(v1 dup): %v", err)
	}
	if s.Signing == nil || !s.Signing.DebugCertificate || len(s.Signing.Certificates) != 2 || s.Signing.CertificatesTruncated {
		t.Errorf("v1 duplicate certs hid debug cert: %+v", s.Signing)
	}
}

func TestSigningMalformedBlockOrSchemeMarksUnread(t *testing.T) {
	release := testCertificate(t, pkix.Name{CommonName: "Example Release"})
	plain := zipBytes(t, map[string][]byte{"AndroidManifest.xml": []byte(minimalManifest)})

	// 1. Corrupt pair length inside a valid-framed APK Signing Block must mark SigningBlockUnread=true.
	badPair := withSigningBlock(t, plain,
		sigBlockEntry{0x42726577, []byte{1, 2, 3, 4}},
		sigBlockEntry{apkSigSchemeV2, testSchemeValue(release)},
	)
	eocd := len(badPair) - zipEOCDMinSize
	cdOffset := int(binary.LittleEndian.Uint32(badPair[eocd+16:]))
	blockSize := int(binary.LittleEndian.Uint64(badPair[cdOffset-24:]))
	pairsStart := cdOffset - blockSize
	// Overwrite the first pair's uint64 length with an impossible length > remaining bytes.
	binary.LittleEndian.PutUint64(badPair[pairsStart:pairsStart+8], uint64(blockSize))
	s, err := ParseAPK(writeAPK(t, badPair))
	if err != nil {
		t.Fatalf("ParseAPK(badPair): %v", err)
	}
	if s.Signing == nil || !s.Signing.SigningBlockUnread {
		t.Errorf("malformed pair in signing block must set SigningBlockUnread=true: %+v", s.Signing)
	}

	// 2. Truncated v2 scheme payload must set SigningBlockUnread=true while still
	// reporting the scheme and any readable sibling scheme's certificates.
	badScheme := withSigningBlock(t, plain,
		sigBlockEntry{apkSigSchemeV2, []byte{0xff, 0xff, 0xff, 0x7f, 1, 2, 3}},
		sigBlockEntry{apkSigSchemeV3, testSchemeValue(release)},
	)
	s, err = ParseAPK(writeAPK(t, badScheme))
	if err != nil {
		t.Fatalf("ParseAPK(badScheme): %v", err)
	}
	if s.Signing == nil || !s.Signing.SigningBlockUnread || len(s.Signing.Certificates) != 1 {
		t.Errorf("truncated v2 scheme payload must set SigningBlockUnread=true: %+v", s.Signing)
	}
}
