package livehosts

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// The probe keeps the address of every live host, for the Assets page.
func TestRunHTTPXKeepsAddresses(t *testing.T) {
	dir := t.TempDir()
	dbtest.Open(t)
	site := httptest.NewServer(http.NotFoundHandler())
	defer site.Close()
	list := filepath.Join(dir, "subs.txt")
	if err := os.WriteFile(list, []byte(strings.TrimPrefix(strings.Replace(site.URL, "127.0.0.1", "localhost", 1), "http://")), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, _, err := runHTTPX("localhost", 5, list, filepath.Join(dir, "live.txt")); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	var kept bool // next to ::1, where localhost has both
	if err := dbtest.SQL(t).QueryRow(`SELECT EXISTS (SELECT 1 FROM asset_addresses WHERE host = 'localhost' AND ip = '127.0.0.1')`).Scan(&kept); err != nil || !kept {
		t.Errorf("the address is not kept, %v", err)
	}
}
