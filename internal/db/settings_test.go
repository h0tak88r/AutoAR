package db

import (
	"testing"
)

func TestReplaceSetting(t *testing.T) {
	testDB(t)
	const key = "replace_setting_test"
	set := func(v string) {
		t.Helper()
		if err := SetSetting(key, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ now, old, want string }{
		{"a", "a", "b"},   // still the old value
		{"c", "a", "c"},   // saved meanwhile
		{"", "a", ""},     // deleted meanwhile
		{"A ", "a", "A "}, // not quite the old value
	} {
		set(c.now)
		if err := ReplaceSetting(key, c.old, "b"); err != nil {
			t.Fatal(err)
		}
		if got, err := GetSetting(key); err != nil || got != c.want {
			t.Errorf("%q replaced where it was %q: %q, %v; want %q", c.old, c.now, got, err, c.want)
		}
	}
	if err := ReplaceSetting(key+"_missing", "", "b"); err != nil {
		t.Fatal(err)
	}
	if all, err := GetAllSettings(); err != nil || all[key+"_missing"] != "" {
		t.Errorf("a missing setting was made: %q, %v", all[key+"_missing"], err)
	}
}
