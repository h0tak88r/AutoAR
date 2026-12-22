// Package clihelp provides explicit, opt-in localization for
// operator-facing CLI text (banners and flag usage). English is always
// the default: the Indonesian translation is selected only when the
// ARTEX_CLI_LOCALE environment variable names it ("id", "id-ID", or
// "id_ID"). Any other value, including unset or empty, falls back to
// English, so default output is identical for every locale
// (C, en_US.UTF-8, fr_FR.UTF-8, ...).
package clihelp

import (
	"os"
	"strings"
)

// LocaleEnvVar is the environment variable that selects the CLI locale.
const LocaleEnvVar = "ARTEX_CLI_LOCALE"

// Locale reports the selected CLI locale: "id" when ARTEX_CLI_LOCALE
// selects Indonesian, otherwise "en" (the default and fallback).
func Locale() string {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(LocaleEnvVar)))
	if v == "id" || strings.HasPrefix(v, "id-") || strings.HasPrefix(v, "id_") {
		return "id"
	}
	return "en"
}

// T returns the Indonesian text when the "id" locale is selected and
// the English text otherwise. The environment is read on every call so
// tests (and only tests) can change the selection with t.Setenv.
func T(en, indo string) string {
	if Locale() == "id" {
		return indo
	}
	return en
}
