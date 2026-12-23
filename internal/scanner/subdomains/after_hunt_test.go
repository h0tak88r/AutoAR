package subdomains

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }

// The scans take the names and live hosts that are stored instead of looking for them. One
// host of a hunt on a domain that nobody has searched must not make them do that.
func TestOneHostOfAHuntDoesNotStopTheSearch(t *testing.T) {
	fakeplatform.OpenDB(t)
	t.Setenv("SAVE_TO_DB", "true")
	t.Chdir(t.TempDir()) // the results go below it
	client, search := *passiveSourceClient, subfinderSearch
	t.Cleanup(func() { passiveSourceClient.Transport, subfinderSearch = client.Transport, search })
	passiveSourceClient.Transport = offline{}
	searches := 0
	subfinderSearch = func(string, int) ([]string, error) { searches++; return []string{"www.acme.example"}, nil }

	if err := db.SaveHuntHosts([]db.HuntHost{{Host: "app.acme.example", Domain: "acme.example", SeenAt: time.Now().Unix(), HTTPSURL: "https://app.acme.example", HTTPSStatus: 200}}); err != nil {
		t.Fatal(err)
	}
	if path, clean, err := utils.WriteTempHostFile("acme.example"); err == nil {
		clean()
		t.Errorf("a scan takes %s for the live hosts", path)
	}
	for range 2 {
		subs, err := EnumerateSubdomains("acme.example", 1)
		if slices.Sort(subs); err != nil || !slices.Equal(subs, []string{"app.acme.example", "www.acme.example"}) || searches != 1 {
			t.Errorf("%q after %d searches, %v", subs, searches, err)
		}
	}
	// Once AutoAR had an answer itself, the hosts of hunts are among those it scans.
	if err := db.InsertSubdomain("acme.example", "www.acme.example", true, "", "https://www.acme.example", 0, 200); err != nil {
		t.Fatal(err)
	}
	path, clean, err := utils.WriteTempHostFile("acme.example")
	if err != nil {
		t.Fatal(err)
	}
	defer clean()
	if hosts, _ := os.ReadFile(path); string(hosts) != "https://app.acme.example\nhttps://www.acme.example\n" {
		t.Errorf("the hosts of a scan are %q", hosts)
	}
}
