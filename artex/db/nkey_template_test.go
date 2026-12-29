package db

import "testing"

func TestTemplatePath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":          "/",
		"/user/123": "/user/{id}",
		"/doc/0f8fad5b-d9cb-469f-a165-70867728950e": "/doc/{uuid}",
		"/blob/deadbeefcafebabe0123":                "/blob/{hex}",
		"/reset/Ab3dEfGh1jKlMnOpQrStUvWx":           "/reset/{token}",
		// Long route names made only of words stay distinct endpoints.
		"/api/notification_preferences_settings":     "/api/notification_preferences_settings",
		"/oauth/authorization-code-callback-handler": "/oauth/authorization-code-callback-handler",
	} {
		if got := TemplatePath(in); got != want {
			t.Errorf("TemplatePath(%q) = %q, want %q", in, got, want)
		}
	}
}
