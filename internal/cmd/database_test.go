package cmd

import (
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/db/pgtest"
)

func TestMain(m *testing.M) { pgtest.Main(m) }

// The R2 keys of a server set up in the dashboard are only in its database. Without them
// "autoar db restore" cannot reach the backups on the day they are needed.
func TestBackupCommandsUseTheSavedSettings(t *testing.T) {
	dbtest.Open(t)
	for key, value := range map[string]string{
		"USE_R2_STORAGE": "true", "R2_ACCOUNT_ID": "acme", "R2_ACCESS_KEY_ID": "id", "R2_SECRET_KEY": "made-up",
		"R2_BUCKET_NAME": "", "R2_BACKUP_BUCKET_NAME": "acme-backups",
	} {
		t.Setenv(key, "")
		if err := db.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	svc, cfg, err := openBackups()
	if err != nil || svc == nil || cfg.Bucket != "acme-backups" {
		t.Fatalf("bucket %q, %v", cfg.Bucket, err)
	}
}
