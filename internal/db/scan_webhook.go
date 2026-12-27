package db

import (
	"errors"
	"strings"
	"time"
)

// scan_webhooks: the webhook a scan was started with, kept so that a restart, a
// resume and a rescan still know it. It has its own table so that no list of
// scans ever carries it: whoever has the address can post there.
const scanWebhooksSchema = `CREATE TABLE IF NOT EXISTS scan_webhooks (
	scan_id TEXT PRIMARY KEY,
	url TEXT NOT NULL,
	created_at BIGINT NOT NULL DEFAULT 0
)`

var scanWebhooksReady lazyTables

func scanWebhooksDB() (triageConn, error) {
	return scanWebhooksReady.open("scan webhooks", []string{scanWebhooksSchema})
}

// SetScanWebhook gives a scan its own webhook.
func SetScanWebhook(scanID, url string) error {
	if scanID = strings.TrimSpace(scanID); scanID == "" || url == "" {
		return errors.New("scan webhook: scan id and address are required")
	}
	c, err := scanWebhooksDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO scan_webhooks (scan_id, url, created_at) VALUES (?, ?, ?)
		ON CONFLICT (scan_id) DO UPDATE SET url = excluded.url`, scanID, url, time.Now().UTC().Unix())
}

// ScanWebhook returns the webhook of a scan, "" when it has none.
func ScanWebhook(scanID string) (string, error) {
	c, err := scanWebhooksDB()
	if err != nil {
		return "", err
	}
	out := ""
	err = c.query(`SELECT url FROM scan_webhooks WHERE scan_id = ?`, func(r rowScanner) error { return r.Scan(&out) }, strings.TrimSpace(scanID))
	return out, err
}

// DeleteScanWebhook drops it with its scan.
func DeleteScanWebhook(scanID string) error {
	c, err := scanWebhooksDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM scan_webhooks WHERE scan_id = ?`, strings.TrimSpace(scanID))
}
