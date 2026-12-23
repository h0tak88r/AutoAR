package api

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestSearchLeadsToTheProgram(t *testing.T) {
	for _, c := range []struct {
		p    db.CatalogProgram
		want string
	}{
		{db.CatalogProgram{Source: "h1", Handle: "acme", URL: "https://hackerone.com/acme"}, "/assets?handle=acme&platform=h1&tab=programs"},
		{db.CatalogProgram{Source: "manual:bc", Handle: "acme-og", URL: "https://example.com"}, "/assets?handle=acme-og&platform=bc&tab=programs"},
		{db.CatalogProgram{Source: "as93", URL: "https://example.com/security"}, "https://example.com/security"},
		{db.CatalogProgram{Source: "as93", URL: "javascript:alert(1)"}, "/assets?tab=programs"},
	} {
		if got := programLink(c.p); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.p.Source, c.p.Handle, got, c.want)
		}
	}
}
