package huntengine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// Secrets AutoAR keeps for the hunts are stored with AES-256-GCM. The key comes from
// the shared secret, which only the environment holds: a copy of the database, also one
// in a backup, does not open them.

const (
	sealInfo = "autoar-hunt/seal/v1"
	sealHead = "enc:v1:" // as the engine marks its own (artex/db/secrets.go)
)

// ErrSealed means a stored secret does not open: the shared secret is another one
// now, or the value was changed.
var ErrSealed = errors.New("a stored secret does not open: " + SecretEnv + " has changed, or the value was altered")

func (c Config) aead() (cipher.AEAD, error) {
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte(sealInfo))
	block, err := aes.NewCipher(m.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal encrypts text for the database. name is where it is kept: it opens under no
// other name.
func (c Config) Seal(name, text string) (string, error) {
	a, err := c.aead()
	if err != nil {
		return "", err
	}
	return sealHead + base64.StdEncoding.EncodeToString(a.Seal(nil, nil, []byte(text), []byte(name))), nil
}

// Open returns what Seal was given.
func (c Config) Open(name, sealed string) (string, error) {
	a, err := c.aead()
	if err != nil {
		return "", err
	}
	raw, ok := strings.CutPrefix(sealed, sealHead)
	b, err := base64.StdEncoding.DecodeString(raw)
	if !ok || err != nil {
		return "", ErrSealed
	}
	text, err := a.Open(nil, nil, b, []byte(name))
	if err != nil {
		return "", ErrSealed
	}
	return string(text), nil
}
