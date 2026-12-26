package subdomains

import (
	"slices"
	"testing"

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
