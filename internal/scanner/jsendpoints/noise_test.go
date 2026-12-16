package jsendpoints

import "testing"

func TestIsNoise(t *testing.T) {
	keep := []string{"/api/v1/users", "https://api.acme-corp.com/v2/orders", "/config/app.json", "/js/v1/session", "/graphql?op=Me"}
	drop := []string{"/static/app.js", "/a/b.css?v=1", "/img/x.png#a", "https://cdn.acme-corp.com/lib.min.js", "/user/${id}", "http://localhost:3000/api", "https://www.w3.org/2000/svg", "/x/main.js.map"}
	for _, ep := range keep {
		if isNoise(ep) {
			t.Errorf("isNoise(%q) = true, want kept", ep)
		}
	}
	for _, ep := range drop {
		if !isNoise(ep) {
			t.Errorf("isNoise(%q) = false, want dropped", ep)
		}
	}
}
