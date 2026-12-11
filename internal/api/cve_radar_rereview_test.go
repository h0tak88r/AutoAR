package api

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// stubRereview wires the re-review to fake rows, a fake model and a captured
// webhook. reply maps a CVE id to the model's reply (or an error).
func stubRereview(t *testing.T, rows []*db.CVERecord, reply func(id string) (string, error)) *[]string {
	t.Helper()
	stubReview(t)
	var mu sync.Mutex
	cveRadarGatherSources = func(_ string, links []db.CVEPoCLink) ([]pocdaySource, []string) {
		return []pocdaySource{{URL: links[0].Link, Kind: "repo", Text: "exploit.py sends the payload"}}, nil
	}
	cveRadarComplete = func(_ context.Context, _, user string, _ brain.Options) (string, error) {
		id := strings.TrimPrefix(strings.SplitN(user, "\n", 2)[0], "CVE: ")
		return reply(id)
	}
	sent := &[]string{}
	oldL, oldS := cveRereviewList, cveRereviewSend
	t.Cleanup(func() { cveRereviewList, cveRereviewSend = oldL, oldS })
	cveRereviewList = func() ([]*db.CVERecord, error) { return rows, nil }
	cveRereviewSend = func(msg string) error {
		mu.Lock()
		defer mu.Unlock()
		*sent = append(*sent, msg)
		return nil
	}
	cveRereviewMu.Lock()
	cveRereview = cveRereviewState{}
	cveRereviewMu.Unlock()
	return sent
}

func rereviewRow(id string, cvss float64, pocAgo time.Duration) *db.CVERecord {
	return &db.CVERecord{CVEID: id, CVSSScore: cvss, Description: "Remote issue in Acme " + id,
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", PoCPublished: true,
		FirstPoCAt: time.Now().Add(-pocAgo).Unix(),
		PoCLinks:   `[{"source":"github","link":"https://github.com/a/` + id + `","seen_at":1}]`}
}

func runRereview(t *testing.T, days int) cveRereviewState {
	t.Helper()
	items, err := cveRereviewCandidates(days, 50, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cveRereviewRun(items, days, true)
	cveRereviewMu.Lock()
	defer cveRereviewMu.Unlock()
	return cveRereview
}

// The alerted CVEs in the window are reviewed again and only the AI-reviewed
// web ones with a real PoC are posted, highest CVSS first, in one message.
func TestCVERereviewSendsWebOnly(t *testing.T) {
	rows := []*db.CVERecord{
		rereviewRow("CVE-2026-0001", 7.5, 2*24*time.Hour),
		rereviewRow("CVE-2026-0002", 9.8, 3*24*time.Hour),
		rereviewRow("CVE-2026-0003", 9.1, 1*24*time.Hour),  // local
		rereviewRow("CVE-2026-0004", 9.9, 1*24*time.Hour),  // fake PoC
		rereviewRow("CVE-2026-0005", 9.9, 40*24*time.Hour), // outside the window
	}
	sent := stubRereview(t, rows, func(id string) (string, error) {
		switch id {
		case "CVE-2026-0003":
			return `{"surface":"local","poc":"exploit","note":"needs a shell"}`, nil
		case "CVE-2026-0004":
			return `{"surface":"web","poc":"fake","note":"empty repo"}`, nil
		case "CVE-2026-0005":
			t.Errorf("CVE outside the window was reviewed")
		}
		return `{"surface":"web","poc":"exploit","note":"sends the request"}`, nil
	})
	st := runRereview(t, 14)
	if st.Running || st.Error != "" || st.Total != 4 || st.Done != 4 || st.AIReviewed != 4 || st.Web != 2 || !st.Sent {
		t.Fatalf("state = %+v", st)
	}
	if len(*sent) != 1 {
		t.Fatalf("sent %d messages, want 1", len(*sent))
	}
	msg := (*sent)[0]
	i2, i1 := strings.Index(msg, "CVE-2026-0002"), strings.Index(msg, "CVE-2026-0001")
	if i2 < 0 || i1 < 0 || i2 > i1 {
		t.Fatalf("want 0002 (9.8) before 0001 (7.5):\n%s", msg)
	}
	for _, no := range []string{"CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005"} {
		if strings.Contains(msg, no) {
			t.Errorf("%s must not be posted:\n%s", no, msg)
		}
	}
	if !strings.Contains(msg, "[web][cve-radar][exploit]") || !strings.Contains(msg, "<https://github.com/a/CVE-2026-0002>") {
		t.Errorf("alert line missing tags or PoC link:\n%s", msg)
	}
}

// A provider that fails every call stops the run and sends nothing.
func TestCVERereviewStopsWhenProviderFails(t *testing.T) {
	var rows []*db.CVERecord
	for i := 1; i <= 20; i++ {
		rows = append(rows, rereviewRow(fmt.Sprintf("CVE-2026-%04d", i), 9.8, time.Hour))
	}
	sent := stubRereview(t, rows, func(string) (string, error) { return "", fmt.Errorf("HTTP 401: key invalid") })
	st := runRereview(t, 14)
	if !strings.Contains(st.Error, "AI provider failing") || st.Sent || len(*sent) != 0 {
		t.Fatalf("state = %+v, sent %d", st, len(*sent))
	}
	if st.Done >= 20 {
		t.Errorf("done = %d: the run should stop early", st.Done)
	}
}
