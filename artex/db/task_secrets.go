package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// A test account can hold more than a password: a directory account also has key material
// and files made from it. The kinds are secrets of one account, so they share its row in
// task_credentials: together with their metadata they form one text that is sealed in the
// password column. A row with nothing but a password holds that password as it always did.

const (
	SecretPassword   = "password"
	SecretNTHash     = "nt_hash"
	SecretAES256Key  = "aes256_key"
	SecretCcachePath = "ccache_path"
	SecretPFXPath    = "pfx_path"
)

// TaskSecretKinds are the kinds of secret, in the order an account shows them in.
var TaskSecretKinds = []string{SecretPassword, SecretNTHash, SecretAES256Key, SecretCcachePath, SecretPFXPath}

// TaskSecret is one secret of a test account. For the two path kinds the value is the
// path of a file in the workspace, never its content.
type TaskSecret struct {
	Kind      string     `json:"secret_kind"`
	Value     string     `json:"secret"`        // a name that the masking of free text knows
	SPN       string     `json:"spn,omitempty"` // the service it is for
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source"` // "user" | "agent": who gave this secret
}

// Expired reports whether the secret had an end that is past.
func (s TaskSecret) Expired() bool { return s.ExpiresAt != nil && !s.ExpiresAt.After(time.Now()) }

// ErrTaskSecretInvalid marks an input whose secret or metadata does not fit its kind.
var ErrTaskSecretInvalid = errors.New("invalid secret")

const (
	// taskSecretsPrefix starts the text of an account with typed secrets. No password can
	// start with a line break: normalize trims it, and every version before did the same.
	taskSecretsPrefix = "\nartex-secrets:v1:"

	taskSecretPathMax = 1024
	taskSecretSPNMax  = 512
)

// normalizeSecret checks the secret of an input against its kind. An error never holds
// the value.
func (in *TaskCredentialInput) normalizeSecret() error {
	in.SecretKind = strings.ToLower(strings.TrimSpace(in.SecretKind))
	in.SPN = strings.TrimSpace(in.SPN)
	if in.SecretKind == "" {
		in.SecretKind = SecretPassword
	}
	// First, because the errors below name the kind: a value may stand in its place.
	if !slices.Contains(TaskSecretKinds, in.SecretKind) {
		return fmt.Errorf("secret_kind must be one of %s", strings.Join(TaskSecretKinds, ", "))
	}
	if in.Password == "" {
		if in.SecretKind != SecretPassword || in.SPN != "" || in.ExpiresAt != nil {
			return fmt.Errorf("a %s with its metadata needs a value", in.SecretKind)
		}
		return nil
	}
	switch in.SecretKind {
	case SecretPassword:
	case SecretNTHash:
		// Tools print the pair LM:NT, or :NT without the first half.
		value := strings.ToLower(in.Password)
		if lm, nt, ok := strings.Cut(value, ":"); ok && (lm == "" || isHexKey(lm, 32)) {
			value = nt
		}
		if !isHexKey(value, 32) {
			return errors.New("an nt_hash is 32 hexadecimal digits")
		}
		in.Password = value
	case SecretAES256Key:
		if in.Password = strings.ToLower(in.Password); !isHexKey(in.Password, 64) {
			return errors.New("an aes256_key is 64 hexadecimal digits")
		}
	case SecretCcachePath, SecretPFXPath:
		if len(in.Password) > taskSecretPathMax || strings.ContainsFunc(in.Password, unicode.IsControl) {
			return fmt.Errorf("a %s is the path of a file, not its content", in.SecretKind)
		}
	}
	if len(in.SPN) > taskSecretSPNMax || strings.ContainsFunc(in.SPN, unicode.IsControl) {
		return errors.New("spn is not a service principal name")
	}
	if in.ExpiresAt != nil {
		end := in.ExpiresAt.UTC().Truncate(time.Second)
		if end.Year() < 1970 || end.Year() > 9999 {
			return errors.New("expires_at is not a date")
		}
		in.ExpiresAt = &end
	}
	return nil
}

func isHexKey(s string, digits int) bool {
	return len(s) == digits && strings.Trim(s, "0123456789abcdef") == ""
}

// withSecret returns the secrets of an account after one more was given: it takes the
// place of the one of its kind. An empty password is the operator's request that the agent
// makes one. An agent never replaces what the operator gave.
func withSecret(secrets []TaskSecret, in TaskCredentialInput) ([]TaskSecret, error) {
	at := slices.IndexFunc(secrets, func(s TaskSecret) bool { return s.Kind == in.SecretKind })
	if at >= 0 {
		if in.Source == "agent" && secrets[at].Source != "agent" {
			return nil, ErrTaskCredentialProtected
		}
		secrets = slices.Delete(secrets, at, at+1)
	}
	if in.Password != "" {
		secrets = append(secrets, TaskSecret{Kind: in.SecretKind, Value: in.Password, SPN: in.SPN, ExpiresAt: in.ExpiresAt, Source: in.Source})
	}
	slices.SortFunc(secrets, func(a, b TaskSecret) int {
		return slices.Index(TaskSecretKinds, a.Kind) - slices.Index(TaskSecretKinds, b.Kind)
	})
	return secrets, nil
}

// packTaskSecrets returns the text that is sealed for the secrets of an account.
func packTaskSecrets(secrets []TaskSecret) (string, error) {
	if len(secrets) == 0 {
		return "", nil
	}
	if s := secrets[0]; len(secrets) == 1 && s.plainPassword() {
		return s.Value, nil
	}
	raw, err := json.Marshal(secrets)
	return taskSecretsPrefix + string(raw), err
}

// plainPassword reports whether nothing but the value is known about a password.
func (s TaskSecret) plainPassword() bool {
	return s.Kind == SecretPassword && s.SPN == "" && s.ExpiresAt == nil
}

// unpackTaskSecrets reads what packTaskSecrets wrote. Any other text is a password that
// the source of the row gave.
func unpackTaskSecrets(text, source string) []TaskSecret {
	if text == "" {
		return nil
	}
	if raw, ok := strings.CutPrefix(text, taskSecretsPrefix); ok {
		var secrets []TaskSecret
		if json.Unmarshal([]byte(raw), &secrets) == nil && len(secrets) > 0 {
			return secrets
		}
	}
	return []TaskSecret{{Kind: SecretPassword, Value: text, Source: source}}
}

// setSecrets fills in what the readers of a credential see: the password on its own, and
// the list of all secrets when there is more to say than a password.
func (c *TaskCredential) setSecrets(secrets []TaskSecret) {
	c.Password, c.Secrets = "", nil
	for _, s := range secrets {
		if s.Kind == SecretPassword {
			c.Password = s.Value
		}
	}
	if len(secrets) > 1 || len(secrets) == 1 && !secrets[0].plainPassword() {
		c.Secrets = secrets
	}
}

// SecretValues returns every secret of the account, for the lists of texts to mask.
func (c TaskCredential) SecretValues() []TaskSecret {
	if len(c.Secrets) == 0 && c.Password != "" {
		return []TaskSecret{{Kind: SecretPassword, Value: c.Password, Source: c.Source}}
	}
	return c.Secrets
}

// AnyCase reports whether the value is a key in hexadecimal: it is the same secret in any
// mix of upper and lower case, and LowerHex makes a text comparable with it.
func (s TaskSecret) AnyCase() bool { return s.Kind == SecretNTHash || s.Kind == SecretAES256Key }

// MaskFrom returns where a mask has to begin for the value found at i of a text from LowerHex.
// Tools print an nt_hash as the pair LM:NT, and the half in front is of the same password.
func (s TaskSecret) MaskFrom(text string, i int) int {
	if s.Kind == SecretNTHash && i > 32 && text[i-1] == ':' && isHexKey(text[i-33:i-1], 32) {
		return i - 33
	}
	return i
}

// LowerHex returns text with the letters of hexadecimal digits in lower case. Every byte
// keeps its place, which strings.ToLower does not promise.
func LowerHex(text string) string {
	b := []byte(text)
	for i, c := range b {
		if 'A' <= c && c <= 'F' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
