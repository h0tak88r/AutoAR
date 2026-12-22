// Package perm lists the permissions an API route can require.
//
// Every route is registered with one of them (Server.handle). Public routes
// answer without a session, Authenticated routes need a valid session, and
// Admin routes also need an admin when AutoAR signs the requests. With ARTEX's
// own login there is one user, so Admin equals Authenticated.
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Authenticated routes need a valid session.
	Authenticated
	// Admin routes read or change the engine's configuration and secrets, or
	// run code or reach the network outside a task.
	Admin
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Authenticated:
		return "authenticated"
	case Admin:
		return "admin"
	}
	return "none"
}
