package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/Autumn-27/artex/evidence/exportverify"
)

const signatureContext = "ARTEX evidence export SHA256 v1\n"

// The signature covers a domain-separated payload containing the SHA-256 of
// the entire ZIP. The public key must be obtained independently of the ZIP.
func verifySignature(digest, keyPath, signaturePath string) error {
	pin, err := exportverify.ParsePin(digest)
	if err != nil || pin == "" {
		return errors.New("archive digest is unavailable")
	}
	keyBytes, err := readSignatureFile(keyPath, 4096)
	if err != nil {
		return fmt.Errorf("read public key: %w", err)
	}
	block, rest := pem.Decode(keyBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(keyBytes), []byte("-----BEGIN PUBLIC KEY-----")) {
		return errors.New("expected a single PEM PUBLIC KEY")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return errors.New("invalid public key")
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return errors.New("expected an Ed25519 public key")
	}
	sig, err := readSignatureFile(signaturePath, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("expected a 64-byte signature")
	}
	if !ed25519.Verify(publicKey, []byte(signatureContext+pin+"\n"), sig) {
		return errors.New("signature does not match the ZIP digest and public key")
	}
	return nil
}

func readSignatureFile(path string, maximum int64) ([]byte, error) {
	f, err := openSignatureFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, errors.New("expected a regular file within the size limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, errors.New("file exceeded the size limit")
	}
	return data, nil
}
