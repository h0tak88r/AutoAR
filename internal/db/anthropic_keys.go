package db

import "time"

// AnthropicKey is an Anthropic API key that the provider pool can use.
type AnthropicKey struct {
	ID         int64
	Label      string
	Key        string // sealed with AUTOAR_HUNT_SECRET
	Owner      string // username of the person who added it
	Enabled    bool
	LastUsedAt *time.Time
	CreatedAt  time.Time
}

func ListAnthropicKeys() ([]AnthropicKey, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListAnthropicKeys()
}

func ListAnthropicKeysOf(owner string) ([]AnthropicKey, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListAnthropicKeysOf(owner)
}

func InsertAnthropicKey(k AnthropicKey) (int64, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.InsertAnthropicKey(k)
}

func SetAnthropicKeyEnabled(id int64, enabled bool) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetAnthropicKeyEnabled(id, enabled)
}

func TouchAnthropicKey(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.TouchAnthropicKey(id)
}

func DeleteAnthropicKey(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.DeleteAnthropicKey(id)
}

func GetAnthropicKey(id int64) (*AnthropicKey, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetAnthropicKey(id)
}

// AnthropicKeyToken is what the pool needs: an id and the sealed key.
type AnthropicKeyToken struct {
	ID  int64
	Key string
}

func EnabledAnthropicKeyTokens() ([]AnthropicKeyToken, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.EnabledAnthropicKeyTokens()
}
