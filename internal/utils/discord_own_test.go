package utils

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ownWebhooks gives scans webhooks at the pretended Discord and collects what failed.
func ownWebhooks(t *testing.T, hooks map[string]string) (*fakeDiscord, *[]string) {
	t.Helper()
	f := newFakeDiscord(t)
	oldHook, oldFailed, oldClient := ScanWebhook, ScanWebhookFailed, ownWebhookClient
	t.Cleanup(func() {
		ownSendersIdle(t)
		ScanWebhook, ScanWebhookFailed, ownWebhookClient = oldHook, oldFailed, oldClient
	})
	ownWebhookClient = &http.Client{Timeout: 5 * time.Second}
	ScanWebhook = func(id string) string {
		if hooks[id] == "" {
			return ""
		}
		return f.url + "/hook/" + hooks[id]
	}
	failed := &[]string{}
	ScanWebhookFailed = func(id string, _ error, kept bool) {
		*failed = append(*failed, id+map[bool]string{true: " kept", false: " lost"}[kept])
	}
	return f, failed
}

// ownSendersIdle waits until everything is sent.
func ownSendersIdle(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		busy := false
		ownSendersMu.Lock()
		for _, s := range ownSenders {
			busy = busy || s.running
		}
		ownSendersMu.Unlock()
		if !busy {
			return
		}
	}
	t.Fatal("messages are still being sent")
}

func tellScan(t *testing.T, f *fakeDiscord, id, text string) string {
	t.Helper()
	QueueScanDiscordText(id, "scans", text)
	ownSendersIdle(t)
	return f.where()
}

func TestScanWithItsOwnWebhook(t *testing.T) {
	f, failed := ownWebhooks(t, map[string]string{"scan-a": "mine"})
	t.Setenv("WEBHOOK_SCANS", f.url+"/hook/usual")

	QueueScanDiscordText("scan-a", "scans", "hit")
	QueueScanDiscordText("scan-b", "scans", "hit")
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		n := len(f.got)
		f.mu.Unlock()
		if n == 2 {
			break
		}
	}
	if got := f.where(); got != "mine usual" && got != "usual mine" {
		t.Fatalf("one message each: %q", got)
	}

	// The scan's own webhook is a choice of its own: the switches of the channels do not silence it.
	t.Setenv("WEBHOOK_SCANS_MUTED", "1")
	t.Setenv(DiscordMuteAllEnv, "1")
	if got := tellScan(t, f, "scan-a", "hit"); got != "mine" || len(*failed) != 0 {
		t.Fatalf("muted channels: %q %v", got, *failed)
	}
}

func TestScanWebhookThatDoesNotWork(t *testing.T) {
	f, failed := ownWebhooks(t, map[string]string{"scan-a": "gone", "scan-b": "ill", "scan-c": "slow"})
	t.Setenv("WEBHOOK_SCANS", f.url+"/hook/usual")

	f.answer["gone"] = []int{404}
	if got := tellScan(t, f, "scan-a", "1"); got != "usual" {
		t.Fatalf("a deleted webhook: %q", got)
	}
	if got := tellScan(t, f, "scan-a", "2"); got != "usual" || strings.Join(*failed, ",") != "scan-a kept,scan-a kept" {
		t.Fatalf("it is not asked again: %q %v", got, *failed)
	}

	// Another refusal can pass: it is tried three messages long, then left alone for a while.
	f.answer["ill"] = []int{410, 200, 410, 410, 410, 200}
	want := []string{"usual", "ill", "usual", "usual", "usual", "usual"}
	for i, w := range want {
		if got := tellScan(t, f, "scan-b", "x"); got != w {
			t.Fatalf("message %d went to %q, want %q", i+1, got, w)
		}
	}
	ownSendersMu.Lock()
	ownSenders[ScanWebhook("scan-b")].until = time.Now().Add(-time.Second)
	ownSendersMu.Unlock()
	if got := tellScan(t, f, "scan-b", "x"); got != "ill" || ownSenders[ScanWebhook("scan-b")] != nil {
		t.Fatalf("after the rest it is asked again: %q", got)
	}

	*failed = nil
	t.Setenv("WEBHOOK_SCANS", "")
	f.answer["slow"] = []int{410}
	if got := tellScan(t, f, "scan-c", "x"); got != "" || strings.Join(*failed, ",") != "scan-c lost" {
		t.Fatalf("without another channel: %q %v", got, *failed)
	}
}

// A scan whose webhook never answers waits alone.
func TestSlowScanWebhookHoldsUpNobody(t *testing.T) {
	stuck := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stuck }))
	defer slow.Close()
	f, _ := ownWebhooks(t, map[string]string{"scan-b": "mine"})
	defer close(stuck)
	inner := ScanWebhook
	ScanWebhook = func(id string) string {
		if id == "scan-slow" {
			return slow.URL
		}
		return inner(id)
	}
	QueueScanDiscordText("scan-slow", "scans", "hit")
	QueueScanDiscordText("scan-b", "scans", "hit")
	got := ""
	for deadline := time.Now().Add(3 * time.Second); got == "" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		got = f.where()
	}
	if got != "mine" {
		t.Fatalf("the other scan's message: %q", got)
	}
}

// What is told of a failure repeats neither the address nor the answer.
func TestScanWebhookFailureTellsNoAddress(t *testing.T) {
	leaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "cannot POST "+r.URL.String(), http.StatusMethodNotAllowed)
	}))
	defer leaky.Close()
	ownWebhooks(t, nil)
	for _, hook := range []string{leaky.URL + "/hook/1/private-part?k=private-part", "http://127.0.0.1:1/hook/private-part"} {
		_, err := sendDiscordTo(context.Background(), []discordTarget{{webhook: hook, own: true}}, "scans", DiscordCardFrom("hit"))
		if err == nil {
			t.Fatal("it must fail")
		}
		if told := ownWebhookReason(err).Error(); strings.Contains(told, "private-part") || told == "" {
			t.Errorf("told: %s", told)
		}
		if strings.HasPrefix(hook, "http://127.0.0.1:1/") && strings.Contains(err.Error(), "private-part") {
			t.Errorf("logged: %s", err)
		}
	}
	if v := "https://discord.com/api/v10/web" + "hooks/123456/"; RedactWebhookURL(v+"abcDEF") != v+"[redacted]" {
		t.Error("the versioned address is not masked")
	}
}

func TestOwnWebhookReachesPublicAddressesOnly(t *testing.T) {
	f := newFakeDiscord(t)
	_, err := discordCallBy(context.Background(), ownWebhookClient, http.MethodGet, f.url+"/hook/x", "", nil, "")
	if err == nil || f.where() != "" || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("a private address must not be reached: %v", err)
	}
	if err := ownWebhookClient.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatal("it must not follow a redirect")
	}
}

func TestMaskWebhook(t *testing.T) {
	hooks := "https://discord.com/api/web" + "hooks/123456/"
	for in, want := range map[string]string{
		"":                                    "",
		hooks + "abcDEF-123":                  hooks + "[redacted]",
		hooks + "abcDEF-123?thread_id=9":      hooks + "[redacted]?thread_id=9",
		"https://example.com/hook/1/abc?k=v":  "https://example.com/[redacted]",
		"https://user:pw@example.com/hook/ab": "https://example.com/[redacted]",
		"not an address":                      "[redacted]",
	} {
		if got := MaskWebhook(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
	if DiscordWebhookGone(context.Background(), "https://example.com/hook/1/abc") != nil {
		t.Error("another service is not asked")
	}
	for _, in := range []string{"https://discord.com/api/users/1", hooks, "https://discord.com:8443/api/web" + "hooks/1/a"} {
		if err := DiscordWebhookGone(context.Background(), in); err == nil || !strings.Contains(err.Error(), "not a webhook address") {
			t.Errorf("%s: %v", in, err)
		}
	}
}
