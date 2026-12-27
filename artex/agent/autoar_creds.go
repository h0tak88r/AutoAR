package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// signInSaved has an agent open the saved sign-in of an account that has no password, instead
// of registering it. AutoAR writes the words into the note (server/autoar_signin_page.go).
func signInSaved(c db.TaskCredential, register string) string {
	if strings.Contains(c.Note, "Its sign-in is saved") {
		return "no password: open its saved sign-in with saved_sign_in action=use"
	}
	return register
}
