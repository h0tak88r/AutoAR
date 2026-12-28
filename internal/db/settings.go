package db

import (
	"fmt"
	"os"
	"strings"
)

// GetSetting retrieves a setting value by key.
// Returns ("", nil) if the key doesn't exist.
func GetSetting(key string) (string, error) {
	if w := asNodeWorker.Load(); w != nil {
		return w.get(key), nil
	}
	if err := Init(); err != nil {
		return "", err
	}
	return dbInstance.GetSetting(key)
}

// SetSetting stores a setting key/value, creating or overwriting it.
func SetSetting(key, value string) error {
	if w := asNodeWorker.Load(); w != nil {
		w.set(key, value)
		return nil
	}
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetSetting(key, value)
}

// ReplaceSetting changes a setting only while it still holds old: a save or a delete
// that came in between stays.
func ReplaceSetting(key, old, value string) error {
	c, err := triageDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE settings SET value = ?, updated_at = CURRENT_TIMESTAMP WHERE key = ? AND value = ?`, value, key, old)
}

// GetAllSettings returns all settings as a key→value map.
func GetAllSettings() (map[string]string, error) {
	if w := asNodeWorker.Load(); w != nil {
		return w.all(), nil
	}
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetAllSettings()
}

// Resolve returns the first non-empty value from: env var, DB setting, default.
func Resolve(key, defaultVal string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	if v, err := GetSetting(key); err == nil && v != "" {
		return v
	}
	return defaultVal
}

// ResolveInt is Resolve for integer values.
func ResolveInt(key string, defaultVal int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
			return n
		}
	}
	return GetSettingInt(key, defaultVal)
}

// GetSettingOr returns the setting value or the provided default if not found.
func GetSettingOr(key, defaultVal string) string {
	v, err := GetSetting(key)
	if err != nil || v == "" {
		return defaultVal
	}
	return v
}

// GetSettingInt returns the setting value as an integer or the provided default.
func GetSettingInt(key string, defaultVal int) int {
	v, err := GetSetting(key)
	if err != nil || v == "" {
		return defaultVal
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 0 {
		return defaultVal
	}
	return n
}
