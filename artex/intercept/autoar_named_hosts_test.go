package intercept

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestHostsThatAreOnlyAValueAreNotChanged(t *testing.T) {
	code := func(s string) json.RawMessage {
		in, _ := json.Marshal(map[string]string{"code": s})
		return in
	}
	for _, c := range []struct {
		tool string
		in   json.RawMessage
		want []string
	}{
		{"Bash", bash(`curl -X POST https://api.example.com/items -H "Origin: https://app.example.com" -H 'Referer: https://www.example.com/a' -d a=1`), []string{"api.example.com"}},
		{"Bash", bash(`curl -X POST https://api.example.com/items -e https://www.example.com/a -d a=1`), []string{"api.example.com"}},
		{"Bash", bash(`curl -X POST https://api.example.com/items -H "X-Forwarded-For: 192.0.2.7, 192.0.2.8" -d a=1`), []string{"api.example.com"}},
		{"Bash", bash(`curl -X POST https://api.example.com/authorize -d "client_id=a&redirect_uri=https://app.example.com/back&state=b"`), []string{"api.example.com"}},
		{"Bash", bash(`curl -X POST https://api.example.com/soap -d '<a:Envelope xmlns:a="http://schemas.example.org/soap/"><a:Body/></a:Envelope>'`), []string{"api.example.com"}},
		{"Bash", bash(`curl -X POST https://api.example.com/items -d '{"url":"https://nobody.invalid/a","to":"https://intranet/b"}'`), []string{"api.example.com"}},
		{"py_exec", code("import requests\nh = {'Origin': 'https://app.example.com', \"Referer\": \"https://app.example.com/a\"}\nrequests.post('https://api.example.com/items', headers=h, json={'a': 1})"), []string{"api.example.com"}},
		// It is changed as well.
		{"Bash", bash(`curl -X POST https://api.example.com/items -H "Origin: https://app.example.com"; curl -X POST https://app.example.com/items`), []string{"api.example.com", "app.example.com"}},
		{"py_exec", code("import requests\nrequests.post('https://api.example.com/items', json={'copy_to': 'https://app.example.com/items'})"), []string{"api.example.com", "app.example.com"}},
		// Nothing else is left: the address may stand in a variable.
		{"Bash", bash(`curl -X POST "$URL" -H "Origin: https://app.example.com" -d a=1`), []string{"app.example.com"}},
		{"Bash", bash(`curl -X POST https://app.example.test/items -d a=1`), []string{"app.example.test"}},
		{"Bash", bash(`curl -X POST http://intranet/items -d a=1`), []string{"intranet"}},
	} {
		action, err := classifyHTTPActionDetailed(c.tool, c.in, "", "")
		got := slices.Sorted(slices.Values(action.mutationHosts))
		if err != nil || !action.mutating || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v %v, want %v", c.in, got, err, c.want)
		}
	}
}

// Two checks that say they come from the same page are not in each other's way.
func TestOriginTakesNoHost(t *testing.T) {
	l := newLineTest(t)
	l.ok(l.call(1, "curl -X POST https://"+lineAPI+"/items -H 'Origin: https://"+lineApp+"' -d a=1", nil))
	l.holder(lineAPI, 1)
	l.holder(lineApp, 0)
	l.ok(l.change(2, lineApp))
}
