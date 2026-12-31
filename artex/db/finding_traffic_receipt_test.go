package db

import (
	"fmt"
	"strings"
	"testing"
)

func TestCallbackReceiptIsStatusOnCallbackPath(t *testing.T) {
	t.Parallel()
	if !CallbackReceipt("https://target.example/callback", 201) {
		t.Fatal("201 on /callback is a receipt")
	}
	if CallbackReceipt("https://target.example/callback", 200) {
		t.Fatal("200 on /callback is not a receipt status")
	}
	if CallbackReceipt("https://target.example/users", 201) {
		t.Fatal("201 on an ordinary path is not a callback receipt")
	}
	if got := ResponseStatus(0, "HTTP/1.1 202 Accepted\n"); got != 202 {
		t.Fatalf("header status = %d, want 202", got)
	}
}

func TestRetestDoesNotPromoteCallbackReceiptToVerified(t *testing.T) {
	d, fid := retestDB(t)
	snapshotID := fmt.Sprintf("retest-callback-%d", fid)
	if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots
		(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
		VALUES ($1,$1,0,'https://target.example/callback','GET',201,'','','','',0,0)`, snapshotID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,position)
		VALUES ($1,$2,'proof',0)`, fid, snapshotID); err != nil {
		t.Fatal(err)
	}

	runRetest(t, d, fid, "reproduced", "callback said the payload was received", "completed")
	status, _, note := verificationOf(t, d, fid)
	if status != VerificationUnverified || !strings.Contains(note, "verification unchanged") {
		t.Fatalf("callback receipt promoted finding: status=%s note=%q", status, note)
	}
}
