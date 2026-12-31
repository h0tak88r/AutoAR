package chatbridge

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestTelegramClientRejectsHTTPSDowngradeRedirect(t *testing.T) {
	if telegramClient.Timeout != telegramClientWindow {
		t.Fatalf("expected timeout %v, got %v", telegramClientWindow, telegramClient.Timeout)
	}
	if telegramClient.Transport == nil {
		t.Fatal("expected bridge transport to be preserved")
	}
	orig, _ := url.Parse("https://api.telegram.org/bot123456:secret/getUpdates")
	downgraded, _ := url.Parse("http://api.telegram.org/bot123456:secret/getUpdates")
	err := telegramClient.CheckRedirect(&http.Request{URL: downgraded}, []*http.Request{{URL: orig}})
	if err == nil || !strings.Contains(err.Error(), "different origin") {
		t.Fatalf("expected same-host HTTPS->HTTP downgrade to be rejected, got: %v", err)
	}
	same, _ := url.Parse("https://api.telegram.org:443/bot123456:secret/getUpdates")
	if err := telegramClient.CheckRedirect(&http.Request{URL: same}, []*http.Request{{URL: orig}}); err != nil {
		t.Fatalf("expected same-origin redirect to be allowed, got: %v", err)
	}
}
