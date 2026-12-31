package server

import (
	"slices"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// taskLogins reads the accounts stored with a task for the login guard of the
// traffic store. Those the operator declared are the predefined ones.
func taskLogins(pg *db.DB) func(taskID int64) ([]traffic.TaskLogin, error) {
	return func(taskID int64) ([]traffic.TaskLogin, error) {
		list, err := pg.TaskCredentials(taskID)
		if err != nil {
			return nil, err
		}
		out := make([]traffic.TaskLogin, 0, len(list))
		for _, c := range list {
			login := traffic.TaskLogin{Username: c.Username, Password: c.Password, Predefined: c.Source == "user"}
			// A password that an agent saved next to the operator's hash or ticket must not
			// end a pause, like any other password of an agent.
			if login.Predefined && slices.ContainsFunc(c.Secrets, func(s db.TaskSecret) bool {
				return s.Kind == db.SecretPassword && s.Source == "agent"
			}) {
				login.Password = ""
			}
			out = append(out, login)
		}
		return out, nil
	}
}
