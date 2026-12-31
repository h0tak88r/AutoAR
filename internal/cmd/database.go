package cmd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/api"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/dbbackup"
	"github.com/spf13/cobra"
)

// dbCmd — database maintenance: local dumps, scheduled-style off-box backups to
// a PRIVATE R2 bucket, and restore. The server also runs the backups on its own
// schedule (see internal/dbbackup); these commands are the manual handles.
var dbCmd = &cobra.Command{
	Use:   "db",
	Short: "Database maintenance (backup, backups, restore)",
}

var (
	dbBackupUploadR2 bool
	dbRestoreKey     string
	dbRestoreYes     bool
	dbRestoreForce   bool
)

// openBackups opens the backup bucket as the server does: with the R2 keys and the bucket
// saved in the dashboard's settings, which are in the database and not in the environment.
func openBackups() (*dbbackup.Service, dbbackup.Config, error) {
	if err := db.Init(); err != nil {
		return nil, dbbackup.Config{}, fmt.Errorf("failed to initialize database: %w", err)
	}
	api.HydrateEnvFromDB()
	cfg := dbbackup.LoadConfig()
	svc, err := dbbackup.NewService(cfg.Bucket)
	return svc, cfg, err
}

var dbBackupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Dump the database (locally, or with --upload-r2 to the private backup bucket)",
	Long: `Without flags, writes a local pg_dump file under ./backups.

With --upload-r2 the dump is uploaded to the PRIVATE bucket named by
R2_BACKUP_BUCKET_NAME and old backups beyond
AUTOAR_BACKUP_KEEP are pruned. With AUTOAR_HUNT_PG_DSN set, the hunt engine's
database is uploaded too, as its own file.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if !dbBackupUploadR2 {
			if err := db.Init(); err != nil {
				return fmt.Errorf("failed to initialize database: %w", err)
			}
			path, err := db.BackupDatabase()
			if err != nil {
				return err
			}
			fmt.Printf("Backup created: %s\n", path)
			return nil
		}
		svc, cfg, err := openBackups()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Minute)
		defer cancel()
		m, backupErr := svc.BackupNow(ctx)
		if m.Key == "" {
			return backupErr
		}
		fmt.Printf("Uploaded to bucket %q: %s (%s, %d scans, %d findings)\n",
			cfg.Bucket, m.Key, humanBytes(m.SizeBytes), m.Counts.Scans, m.Counts.Findings)
		if m.Hunt != nil {
			fmt.Printf("AutoAi run database: %s (%s)\n", m.Hunt.Key, humanBytes(m.Hunt.SizeBytes))
		}
		if n, err := svc.Retain(ctx, cfg.Keep); err != nil {
			fmt.Printf("warning: retention failed: %v\n", err)
		} else if n > 0 {
			fmt.Printf("Pruned %d old backup(s) (keeping %d)\n", n, cfg.Keep)
		}
		return backupErr // set when only the hunt engine's database failed
	},
}

var dbBackupsCmd = &cobra.Command{
	Use:   "backups",
	Short: "List backups in the private backup bucket, newest first",
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, _, err := openBackups()
		if err != nil {
			return err
		}
		ms, err := svc.List(cmd.Context(), true)
		if err != nil {
			return err
		}
		if len(ms) == 0 {
			fmt.Println("No backups found.")
			return nil
		}
		for _, m := range ms {
			if m.Kind == dbbackup.KindHunt {
				fmt.Printf("%s  %8s  AutoAi run database  v%s  %s\n",
					m.CreatedAt.Format("2006-01-02 15:04Z"), humanBytes(m.SizeBytes), m.Version, m.Key)
				continue
			}
			fmt.Printf("%s  %8s  scans=%-6d findings=%-7d v%s  %s\n",
				m.CreatedAt.Format("2006-01-02 15:04Z"), humanBytes(m.SizeBytes),
				m.Counts.Scans, m.Counts.Findings, m.Version, m.Key)
		}
		return nil
	},
}

var dbRestoreCmd = &cobra.Command{
	Use:   "restore",
	Short: "Restore the database from the private backup bucket",
	Long: `Restores the newest backup (or --key) over the configured database.

This REPLACES the database contents, so it is refused unless the instance holds
no scans and no findings, or --force is given. It is all-or-nothing (a single
transaction). Restart AutoAR afterwards so it reloads settings and keys.

The hunt engine's database (AUTOAR_HUNT_PG_DSN) is restored only by its own key.
Stop the engine first:

  autoar db restore --key autoar-hunt-db/<name>/<time>.dump --yes --force`,
	RunE: func(cmd *cobra.Command, args []string) error {
		svc, _, err := openBackups()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Minute)
		defer cancel()

		key := strings.TrimSpace(dbRestoreKey)
		if key == "" {
			latest, err := svc.Latest(ctx)
			if err != nil {
				return err
			}
			if latest == nil {
				return fmt.Errorf("no backups found in the bucket")
			}
			key = latest.Key
			fmt.Printf("Newest backup: %s  (%s, %d scans, %d findings, written %s)\n",
				latest.Key, humanBytes(latest.SizeBytes), latest.Counts.Scans, latest.Counts.Findings,
				latest.CreatedAt.Format(time.RFC3339))
		}

		counts, err := db.InstanceCounts()
		if err != nil {
			return fmt.Errorf("cannot read current instance state: %w", err)
		}
		if !counts.IsFresh() && !dbRestoreForce {
			return fmt.Errorf("this instance already holds %d scans and %d findings; restoring would replace them — re-run with --force if that is what you want",
				counts.Scans, counts.Findings)
		}
		if !dbRestoreYes {
			return fmt.Errorf("refusing to replace the database without --yes (would restore %s)", key)
		}
		if err := svc.Restore(ctx, key); err != nil {
			return err
		}
		fmt.Println("Restore complete. Restart AutoAR now so it reloads settings, keys and schema.")
		return nil
	},
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func init() {
	dbBackupCmd.Flags().BoolVar(&dbBackupUploadR2, "upload-r2", false, "Upload to the PRIVATE R2 backup bucket (R2_BACKUP_BUCKET_NAME) instead of writing a local file")
	dbRestoreCmd.Flags().StringVar(&dbRestoreKey, "key", "", "Backup object key to restore (default: the newest)")
	dbRestoreCmd.Flags().BoolVar(&dbRestoreYes, "yes", false, "Confirm replacing the database")
	dbRestoreCmd.Flags().BoolVar(&dbRestoreForce, "force", false, "Allow restoring over an instance that already holds scans/findings")
	dbCmd.AddCommand(dbBackupCmd, dbBackupsCmd, dbRestoreCmd)
	rootCmd.AddCommand(dbCmd)
}
