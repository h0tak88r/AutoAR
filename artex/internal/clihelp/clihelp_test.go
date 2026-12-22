package clihelp

import "testing"

func TestLocaleSelection(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want string
	}{
		{"unset defaults to English", "", "en"},
		{"explicit English", "en", "en"},
		{"Indonesian short code", "id", "id"},
		{"Indonesian hyphenated tag", "id-ID", "id"},
		{"Indonesian underscored tag", "id_ID", "id"},
		{"Indonesian uppercase", "ID", "id"},
		{"surrounding spaces tolerated", " id ", "id"},
		{"other locale falls back to English", "fr", "en"},
		{"unknown value falls back to English", "xx-yy", "en"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(LocaleEnvVar, tc.env)
			if got := Locale(); got != tc.want {
				t.Errorf("Locale() with %s=%q = %q, want %q", LocaleEnvVar, tc.env, got, tc.want)
			}
		})
	}
}

func TestTSelectsByLocale(t *testing.T) {
	t.Run("default output is English", func(t *testing.T) {
		t.Setenv(LocaleEnvVar, "")
		if got := T("listening on", "mendengarkan pada"); got != "listening on" {
			t.Errorf("default T() = %q, want English", got)
		}
	})
	t.Run("explicit id selection returns Indonesian", func(t *testing.T) {
		t.Setenv(LocaleEnvVar, "id")
		if got := T("listening on", "mendengarkan pada"); got != "mendengarkan pada" {
			t.Errorf("id T() = %q, want Indonesian", got)
		}
	})
	t.Run("unsupported locale falls back to English", func(t *testing.T) {
		t.Setenv(LocaleEnvVar, "fr-FR")
		if got := T("listening on", "mendengarkan pada"); got != "listening on" {
			t.Errorf("fr T() = %q, want English fallback", got)
		}
	})
}
