package agent

import "testing"

// A fact that says what an answer or a script does not name claims nothing about the
// route space. Refusing it cost a worker four tries and the planner its first lead.
func TestRouteExhaustionClaim(t *testing.T) {
	for text, want := range map[string]bool{
		"GET /v2/ returns the same 404 with and without the key, so /v2/ names no routes, links or API description": false,
		"the scripts were not downloaded, so no routes, API base or flags could be read":                            false,
		"ran no wordlist, so the route space is NOT exhausted":                                                      false,
		"Route space exhausted: all 20 root nouns returned 404":                                                     true,
		"no more API routes exist":     true,
		"there are no other routes":    true,
		"no routes left on the target": true,
	} {
		if got := isRouteExhaustionClaim(text); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}
