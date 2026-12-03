package config

import "testing"

func TestIsTenant(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"no", false},
		{"off", false},
		{"nonsense", false},
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{" yes ", true},
		{"On", true},
	} {
		t.Setenv("AUTOAR_TENANT", tc.val)
		if got := IsTenant(); got != tc.want {
			t.Errorf("AUTOAR_TENANT=%q: IsTenant() = %v, want %v", tc.val, got, tc.want)
		}
	}
}
