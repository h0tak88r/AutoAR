package nuclei

import (
	"context"
	"log/slog"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/utils/errkit"
)

// A host whose first connection finds no address and whose second is refused
// must leave nothing in fastdialer's shared "no address" error. errkit before
// v0.11.14 put the second error's attributes into it, and from then on every
// host without an address doubled them: a sweep used up all memory within
// seconds (github.com/projectdiscovery/utils/issues/823).
func TestDialErrorsOfAHostStayWithTheHost(t *testing.T) {
	host := func(errs ...error) int {
		sc := scan.NewScanContext(context.Background(), contextargs.New(context.Background()))
		for _, err := range errs {
			sc.LogError(err)
		}
		return len(sc.GenerateErrorMessage().Error())
	}
	noAddress := error(fastdialer.NoAddressFoundError)
	refused := errkit.WithAttr(errkit.New("port closed or filtered"), slog.String("address", "192.0.2.1:9999"))

	before := host(noAddress, noAddress)
	host(noAddress, refused)
	for i := 0; i < 10; i++ { // few enough to stay small when it does double
		host(noAddress, noAddress)
	}
	if n := len(errkit.GetAttr(noAddress)); n != 0 {
		t.Fatalf("the shared error holds %d attribute(s) of other hosts", n)
	}
	if after := host(noAddress, noAddress); after != before {
		t.Fatalf("a host's error message grew from %d to %d bytes", before, after)
	}
}
