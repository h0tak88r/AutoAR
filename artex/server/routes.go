package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/server/perm"
)

// apiMux is the /api/ mux plus the permission recorded for each pattern.
// Routes are added with Server.handle. requirePerm applies the recorded
// permission and denies a pattern that has none, so a route added with a
// plain HandleFunc call answers 403 instead of being served.
type apiMux struct {
	*http.ServeMux
	perms map[string]perm.Perm
}

func newAPIMux() *apiMux {
	return &apiMux{ServeMux: http.NewServeMux(), perms: map[string]perm.Perm{}}
}

// handle registers h for pattern and records the permission it needs.
func (s *Server) handle(mux *apiMux, pattern string, p perm.Perm, h http.HandlerFunc) {
	if p == 0 {
		panic("server: route " + pattern + " registered without a permission")
	}
	mux.perms[pattern] = p
	if p == perm.Authenticated && strings.HasPrefix(pattern, "GET ") && !masksItself[pattern] {
		h = s.masked(h)
	}
	if next := h; typedRoutes.MatchString(pattern) {
		h = func(w http.ResponseWriter, r *http.Request) {
			defer s.typing()()
			next(w, r)
		}
	}
	mux.HandleFunc(pattern, h)
}

// masksItself are the routes a member can read whose answer cannot be held back
// until it is complete: event streams, and what may be too large. They hide the
// passwords of test accounts on their own; handle does it for all the others.
var masksItself = map[string]bool{
	"GET /api/browser/stream":                    true,
	"GET /api/exploration/activity/stream":       true,
	"GET /api/side-questions/{requestID}/events": true,
	"GET /api/traffic/blob":                      true,
	"GET /api/traffic/export/har":                true,
	"GET /api/traffic/extension":                 true, // our own files, the same for everybody
}

// requirePerm runs after requireAuth and applies the permission recorded for
// the pattern that would serve the request:
//   - no recorded permission: 403, so a route added with a plain HandleFunc
//     call is denied instead of served;
//   - perm.Admin: like perm.Authenticated, and a principal without the admin
//     permission (Principal.isAdmin) gets 403;
//   - perm.Authenticated: needs the principal requireAuth resolved. The
//     session is not checked a second time: a second store read could fail
//     after the first passed. requireAuth exempts paths by prefix
//     (/api/auth/...), and a wildcard pattern such as "GET /api/{kind}/items"
//     also matches /api/auth/items; such a request has no principal yet, so
//     it is resolved here, with the same 401 and 503 answers.
//
// Requests that match no pattern (404, 405) go to the mux unchanged.
func (s *Server) requirePerm(mux *apiMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			switch p := mux.perms[pattern]; p {
			case perm.Public:
			case perm.Authenticated, perm.Admin:
				pr, ok := requestPrincipal(r)
				if !ok {
					var err error
					if pr, err = s.authenticate(r); err != nil {
						writeAuthError(w, err)
						return
					}
					r = withPrincipal(r, pr)
				}
				if p == perm.Admin && !pr.isAdmin() {
					writeErr(w, 403, "Only an admin can do this")
					return
				}
			default:
				writeErr(w, 403, "Forbidden")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}
