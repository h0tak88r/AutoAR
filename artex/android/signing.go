package android

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	maxSignatureFileBytes = 1 << 20
	maxSigningBlockBytes  = 16 << 20
	maxSigningCerts       = 8
	maxSigningCertBytes   = 64 << 10
	maxV1SignatureFiles   = 16

	zipEOCDSignature = 0x06054b50
	zipEOCDMinSize   = 22
	zipMaxComment    = 0xffff

	apkSigBlockMagic = "APK Sig Block 42"
	apkSigSchemeV2   = 0x7109871a
	apkSigSchemeV3   = 0xf05368c0
	apkSigSchemeV31  = 0x1b93ad61
)

// SigningCertificate describes one signer certificate found in the package.
// Unparsed is set when the bytes are not an X.509 certificate this package can
// read; only the fingerprint is then available.
type SigningCertificate struct {
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	SHA256    string `json:"sha256"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	Debug     bool   `json:"debug,omitempty"`
	Unparsed  bool   `json:"unparsed,omitempty"`
}

// SigningInfo reports which APK signature schemes are present and the signer
// certificates they carry. It reports presence only: no signature is verified.
type SigningInfo struct {
	Schemes            []string             `json:"schemes"`
	Certificates       []SigningCertificate `json:"certificates,omitempty"`
	DebugCertificate   bool                 `json:"debug_certificate,omitempty"`
	SigningBlockUnread bool                 `json:"signing_block_unread,omitempty"`
	// CertificatesTruncated is set when a limit left a certificate out: more
	// signature files, signers or certificates than are read, or a certificate
	// over the size limit. DebugCertificate then speaks for the listed ones only.
	CertificatesTruncated bool `json:"certificates_truncated,omitempty"`
}

// inspectSigning looks for a JAR signature (scheme v1) in META-INF and for the
// APK Signing Block (schemes v2, v3 and v3.1) in front of the zip central
// directory. It reads the file only and verifies nothing.
func inspectSigning(apkPath string, files map[string]*zip.File) *SigningInfo {
	info := &SigningInfo{Schemes: []string{}}
	var certs [][]byte

	hasSF := false
	var blockFiles []string
	for name := range files {
		if path.Dir(name) != "META-INF" {
			continue
		}
		switch strings.ToUpper(path.Ext(name)) {
		case ".SF":
			hasSF = true
		case ".RSA", ".DSA", ".EC":
			blockFiles = append(blockFiles, name)
		}
	}
	sort.Strings(blockFiles)
	if hasSF && len(blockFiles) > 0 {
		info.Schemes = append(info.Schemes, "v1")
		for i, name := range blockFiles {
			if i >= maxV1SignatureFiles {
				info.CertificatesTruncated = true
				break
			}
			data, err := readZipFile(files[name], maxSignatureFileBytes)
			if err != nil {
				continue
			}
			found, cut := pkcs7Certificates(data)
			certs = append(certs, found...)
			info.CertificatesTruncated = info.CertificatesTruncated || cut
		}
	}

	block, unread := readSigningBlock(apkPath)
	info.SigningBlockUnread = unread
	if block != nil {
		v2, v3, v31, blockCerts, cut := parseSigningBlock(block)
		info.CertificatesTruncated = info.CertificatesTruncated || cut
		if v2 {
			info.Schemes = append(info.Schemes, "v2")
		}
		if v3 {
			info.Schemes = append(info.Schemes, "v3")
		}
		if v31 {
			info.Schemes = append(info.Schemes, "v3.1")
		}
		certs = append(certs, blockCerts...)
	}

	seen := map[string]struct{}{}
	for _, der := range certs {
		sum := sha256.Sum256(der)
		digest := hex.EncodeToString(sum[:])
		if _, dup := seen[digest]; dup {
			continue
		}
		if len(info.Certificates) >= maxSigningCerts {
			info.CertificatesTruncated = true
			break
		}
		seen[digest] = struct{}{}
		entry := SigningCertificate{SHA256: digest}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			entry.Unparsed = true
		} else {
			entry.Subject = factString(cert.Subject.String())
			entry.Issuer = factString(cert.Issuer.String())
			entry.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
			entry.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
			entry.Debug = strings.EqualFold(strings.TrimSpace(cert.Subject.CommonName), "Android Debug")
		}
		if entry.Debug {
			info.DebugCertificate = true
		}
		info.Certificates = append(info.Certificates, entry)
	}
	sort.Slice(info.Certificates, func(i, j int) bool { return info.Certificates[i].SHA256 < info.Certificates[j].SHA256 })
	return info
}

var oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// pkcs7Certificates returns the DER certificates carried by a PKCS #7
// SignedData structure, the content of a META-INF signature block file. It
// walks the outer structure only; a file in a form it cannot read gives nil.
// cut is true when a limit left a certificate out.
func pkcs7Certificates(der []byte) (out [][]byte, cut bool) {
	var outer asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil || outer.Class != asn1.ClassUniversal || outer.Tag != asn1.TagSequence {
		return nil, false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &oid)
	if err != nil || !oid.Equal(oidPKCS7SignedData) {
		return nil, false
	}
	var wrapped asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &wrapped); err != nil || wrapped.Class != asn1.ClassContextSpecific || wrapped.Tag != 0 {
		return nil, false
	}
	var signed asn1.RawValue
	if _, err := asn1.Unmarshal(wrapped.Bytes, &signed); err != nil || signed.Tag != asn1.TagSequence {
		return nil, false
	}
	fields := signed.Bytes
	for len(fields) > 0 {
		var field asn1.RawValue
		next, err := asn1.Unmarshal(fields, &field)
		if err != nil {
			return out, cut
		}
		fields = next
		if field.Class != asn1.ClassContextSpecific || field.Tag != 0 {
			continue
		}
		list := field.Bytes
		for len(list) > 0 {
			var cert asn1.RawValue
			after, err := asn1.Unmarshal(list, &cert)
			if err != nil {
				break
			}
			list = after
			if len(out) >= maxSigningCerts || len(cert.FullBytes) > maxSigningCertBytes {
				cut = true
				continue
			}
			out = append(out, append([]byte(nil), cert.FullBytes...))
		}
		return out, cut
	}
	return out, cut
}

// readSigningBlock returns the APK Signing Block, without its leading size
// field, or nil when the package has none. unread is true when a block is
// present but too large to read, or the archive uses the zip64 format.
func readSigningBlock(apkPath string) (block []byte, unread bool) {
	f, err := os.Open(apkPath)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, false
	}
	size := stat.Size()
	if size < zipEOCDMinSize {
		return nil, false
	}
	tailLen := int64(zipEOCDMinSize + zipMaxComment)
	if tailLen > size {
		tailLen = size
	}
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, size-tailLen); err != nil && err != io.EOF {
		return nil, false
	}
	cdOffset := int64(-1)
	for i := len(tail) - zipEOCDMinSize; i >= 0; i-- {
		if binary.LittleEndian.Uint32(tail[i:i+4]) != zipEOCDSignature {
			continue
		}
		comment := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
		if i+zipEOCDMinSize+comment != len(tail) {
			continue
		}
		cdOffset = int64(binary.LittleEndian.Uint32(tail[i+16 : i+20]))
		break
	}
	if cdOffset < 0 {
		return nil, false
	}
	if cdOffset == 0xffffffff {
		return nil, true
	}
	if cdOffset < 32 || cdOffset > size {
		return nil, false
	}
	footer := make([]byte, 24)
	if _, err := f.ReadAt(footer, cdOffset-24); err != nil {
		return nil, false
	}
	if string(footer[8:]) != apkSigBlockMagic {
		return nil, false
	}
	blockSize := binary.LittleEndian.Uint64(footer[:8])
	if blockSize < 24 || blockSize > uint64(cdOffset)-8 {
		return nil, false
	}
	if blockSize > maxSigningBlockBytes {
		return nil, true
	}
	block = make([]byte, blockSize)
	if _, err := f.ReadAt(block, cdOffset-int64(blockSize)); err != nil {
		return nil, false
	}
	return block, false
}

// parseSigningBlock walks the id-value pairs of an APK Signing Block (the
// bytes after its leading size field) and returns which signature schemes it
// holds and the signer certificates of those schemes. cut is true when a limit
// left a certificate out.
func parseSigningBlock(block []byte) (v2, v3, v31 bool, certs [][]byte, cut bool) {
	if len(block) < 24 {
		return false, false, false, nil, false
	}
	pairs := block[:len(block)-24]
	for len(pairs) >= 12 {
		length := binary.LittleEndian.Uint64(pairs[:8])
		if length < 4 || length > uint64(len(pairs)-8) {
			break
		}
		id := binary.LittleEndian.Uint32(pairs[8:12])
		value := pairs[12 : 8+length]
		pairs = pairs[8+length:]
		switch id {
		case apkSigSchemeV2:
			v2 = true
		case apkSigSchemeV3:
			v3 = true
		case apkSigSchemeV31:
			v31 = true
		default:
			continue
		}
		found, more := signerCertificates(value)
		certs = append(certs, found...)
		cut = cut || more
	}
	return v2, v3, v31, certs, cut
}

// signerCertificates returns the certificates of every signer of one scheme
// v2, v3 or v3.1 block. The three schemes share the layout this needs: a
// length-prefixed list of signers, each starting with length-prefixed signed
// data that holds the digests and then the certificates. cut is true when a
// limit left a certificate out.
func signerCertificates(value []byte) (out [][]byte, cut bool) {
	signers, ok := takeLengthPrefixed(&value)
	if !ok {
		return nil, false
	}
	for len(signers) > 0 {
		signer, ok := takeLengthPrefixed(&signers)
		if !ok {
			break
		}
		signedData, ok := takeLengthPrefixed(&signer)
		if !ok {
			continue
		}
		if _, ok := takeLengthPrefixed(&signedData); !ok {
			continue
		}
		list, ok := takeLengthPrefixed(&signedData)
		if !ok {
			continue
		}
		for len(list) > 0 {
			cert, ok := takeLengthPrefixed(&list)
			if !ok {
				break
			}
			if len(cert) == 0 {
				continue
			}
			if len(out) >= maxSigningCerts || len(cert) > maxSigningCertBytes {
				cut = true
				continue
			}
			out = append(out, bytes.Clone(cert))
		}
	}
	return out, cut
}

// takeLengthPrefixed removes a uint32 little-endian length and that many bytes
// from the front of *b and returns the bytes.
func takeLengthPrefixed(b *[]byte) ([]byte, bool) {
	if len(*b) < 4 {
		return nil, false
	}
	n := binary.LittleEndian.Uint32((*b)[:4])
	if uint64(n) > uint64(len(*b)-4) {
		return nil, false
	}
	out := (*b)[4 : 4+n]
	*b = (*b)[4+n:]
	return out, true
}
