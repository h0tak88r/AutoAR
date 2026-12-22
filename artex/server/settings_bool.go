package server

import (
	"errors"
	"fmt"
	"log"
)

// boolSettingReader is the slice of *db.DB needed to read one boolean setting.
type boolSettingReader interface {
	GetSetting(key string) (value string, ok bool, err error)
}

// readBoolSetting distinguishes an absent setting (return def) from a failed
// read (return false and the error). Callers must not treat a store error as
// the default value: for opt-out switches the default is true, so a read error
// would otherwise enable capture or binding despite an operator's saved false.
func readBoolSetting(r boolSettingReader, key string, def bool) (bool, error) {
	if r == nil {
		return false, errors.New("nil settings store")
	}
	v, ok, err := r.GetSetting(key)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", key, err)
	}
	if !ok {
		return def, nil
	}
	return v == "true" || v == "1", nil
}

// boolSettingOrFailClosed returns the setting value, defaults true only when
// the key is absent, and logs plus returns false on any read failure.
func boolSettingOrFailClosed(r boolSettingReader, key string, def bool) bool {
	v, err := readBoolSetting(r, key, def)
	if err != nil {
		log.Printf("[settings] %v (fail closed: false)", err)
		return false
	}
	return v
}
