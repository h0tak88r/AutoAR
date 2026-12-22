package huntengine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Keys is the configuration as far as Seal and Open need it, which is the shared secret
// alone: what was sealed still opens while the engine is turned off.
func Keys() (Config, error) {
	secret := strings.TrimSpace(os.Getenv(SecretEnv))
	if len(secret) < minSecretLen {
		return Config{}, fmt.Errorf("%s must be at least %d characters", SecretEnv, minSecretLen)
	}
	return Config{secret: []byte(secret)}, nil
}

// IsSealed reports whether a stored value was made by Seal.
func IsSealed(stored string) bool { return strings.HasPrefix(stored, sealHead) }

// Mark stands for text in the database where only "is it the same" matters: it is always the
// same for the same text, and without the shared secret nobody can find out or guess the text.
func (c Config) Mark(name, text string) string {
	m := hmac.New(sha256.New, c.secret)
	m.Write([]byte("autoar-hunt/mark/v1\x00" + name + "\x00" + text))
	return hex.EncodeToString(m.Sum(nil))
}
