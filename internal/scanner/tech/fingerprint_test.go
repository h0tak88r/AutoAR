package tech

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// The probe keeps the address of every host it met, for the Assets page.
func TestFingerprintHostsKeepsAddresses(t *testing.T) {
	dbtest.Open(t)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<title>Shop</title>")) }))
	defer site.Close()
	fps, err := FingerprintHosts([]string{strings.Replace(site.URL, "127.0.0.1", "localhost", 1)}, FingerprintOptions{})
	if err != nil || len(fps) != 1 || fps[0].Title != "Shop" {
		t.Fatalf("%+v, %v", fps, err)
	}
	var kept bool // next to ::1, where localhost has both
	if err := dbtest.SQL(t).QueryRow(`SELECT EXISTS (SELECT 1 FROM asset_addresses WHERE host = 'localhost' AND ip = '127.0.0.1')`).Scan(&kept); err != nil || !kept {
		t.Errorf("the address is not kept, %v", err)
	}
}
