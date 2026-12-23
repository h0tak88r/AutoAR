package livehosts

import (
	"os"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// The scans of a domain take the live hosts that are stored, and look for them when there
// are none. One host of a hunt is no such look.
func TestOneHostOfAHuntIsNotTheLiveHosts(t *testing.T) {
	fakeplatform.OpenDB(t)
	t.Setenv("SAVE_TO_DB", "true")
	t.Chdir(t.TempDir()) // the results go below it
	if err := db.SaveHuntHosts([]db.HuntHost{{Host: "app.acme.example", Domain: "acme.example", SeenAt: time.Now().Unix(), HTTPSURL: "https://app.acme.example", HTTPSStatus: 200}}); err != nil {
		t.Fatal(err)
	}
	if path, err := GetLiveHostsFile("acme.example"); err == nil {
		hosts, _ := os.ReadFile(path)
		t.Errorf("the live hosts are %q", hosts)
	}
	if err := db.InsertSubdomain("acme.example", "www.acme.example", true, "", "https://www.acme.example", 0, 200); err != nil {
		t.Fatal(err)
	}
	path, err := GetLiveHostsFile("acme.example")
	if err != nil {
		t.Fatal(err)
	}
	if hosts, _ := os.ReadFile(path); string(hosts) != "https://app.acme.example\nhttps://www.acme.example\n" {
		t.Errorf("the live hosts are %q", hosts)
	}
}
