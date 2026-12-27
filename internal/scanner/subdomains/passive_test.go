package subdomains

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// A passive search looks no name up: subfinder's check of its names never runs.
func TestEnumerateSubdomainsPassive(t *testing.T) {
	fakeplatform.OpenDB(t)
	t.Setenv("SAVE_TO_DB", "true")
	t.Chdir(t.TempDir())
	client, search, passive := *passiveSourceClient, subfinderSearch, passiveSearch
	t.Cleanup(func() {
		passiveSourceClient.Transport, subfinderSearch, passiveSearch = client.Transport, search, passive
	})
	passiveSourceClient.Transport = offline{}
	subfinderSearch = func(string, int) ([]string, error) { t.Error("the names were looked up"); return nil, nil }
	passiveSearch = func(string, int) ([]string, error) { return []string{"www.acme.example", "gone.acme.example"}, nil }

	subs, err := EnumerateSubdomainsPassive("acme.example")
	if slices.Sort(subs); err != nil || !slices.Equal(subs, []string{"gone.acme.example", "www.acme.example"}) {
		t.Errorf("%q, %v", subs, err)
	}
	stored, err := db.ListSubdomains("acme.example")
	if slices.Sort(stored); err != nil || !slices.Equal(stored, subs) {
		t.Errorf("stored %q, %v", stored, err)
	}
}

// crt.sh that hangs and others that are down leave the names of those that answer.
func TestPassiveSearchWithoutCrtSh(t *testing.T) {
	client := *passiveSourceClient
	t.Cleanup(func() { *passiveSourceClient = client })
	passiveSourceClient.Timeout = time.Second
	passiveSourceClient.Transport = sources(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "crt.sh":
			<-r.Context().Done()
			return nil, r.Context().Err()
		case "api.certspotter.com":
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`[{"dns_names":["mail.acme.example"]}]`)), Request: r}, nil
		}
		return offline{}.RoundTrip(r)
	})
	started := time.Now()
	if got := getSubdomainsFromAPIs("acme.example"); !slices.Equal(got, []string{"mail.acme.example"}) || time.Since(started) > 5*time.Second {
		t.Errorf("%q after %s", got, time.Since(started))
	}
}

type sources func(*http.Request) (*http.Response, error)

func (f sources) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
