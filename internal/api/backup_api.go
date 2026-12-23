package api

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/dbbackup"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
)

// Database backup / restore API (admin only). The heavy lifting lives in
// internal/dbbackup; this file is the HTTP surface plus the two boot hooks.
//
//	GET  /api/backup/status    configuration, instance freshness, newest backup
//	GET  /api/backup/list      every backup in the private bucket, newest first
//	POST /api/backup/run       back up now
//	POST /api/backup/restore   replace the database from a backup (typed confirmation)
//	POST /api/backup/dismiss   stop offering the current backup on this instance
//	POST /api/backup/config    save bucket / schedule / retention / auto-restore

// backupDismissedKey stores the backup key the operator chose not to restore,
// so the dashboard stops offering that one. A newer backup is offered again.
const backupDismissedKey = "backup_restore_dismissed"

// restoreConfirmPhrase must be typed back by the caller: restoring replaces the
// whole database and a stray click or script must not be able to do it.
const restoreConfirmPhrase = "RESTORE"

// backupBusy serialises backup and restore: two pg_dumps, or a dump racing a
// restore, would only ever make things worse.
var backupBusy sync.Mutex

func backupLogf(format string, args ...any) { log.Printf(format, args...) }

// StartBackupScheduler launches the background backup loop (no-op when no
// private backup bucket is configured).
func StartBackupScheduler() {
	dbbackup.StartScheduler(context.Background(), backupLogf)
}

// AutoRestoreOnBoot restores the newest backup into a fresh instance when the
// operator opted in with AUTOAR_AUTO_RESTORE. After a restore the process must
// reload everything from the new database, so it exits and relies on the
// container restart policy. Any failure is logged and boot continues normally.
func AutoRestoreOnBoot() {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	restored, err := dbbackup.AutoRestore(ctx, backupLogf)
	if err != nil {
		log.Printf("[backup] auto-restore failed, starting with the current database: %v", err)
		return
	}
	if restored {
		log.Printf("[backup] auto-restore complete; exiting so the supervisor restarts AutoAR on the restored database")
		// 75 (EX_TEMPFAIL): non-zero so even restart policies that only react to
		// failures bring the container back up.
		os.Exit(75)
	}
}

// restartSelf asks the process to shut down gracefully; the container restart
// policy (unless-stopped / always) brings it back on the restored database.
func restartSelf() {
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Signal(syscall.SIGTERM)
	}
}

func newBackupService() (*dbbackup.Service, dbbackup.Config, error) {
	cfg := dbbackup.LoadConfig()
	svc, err := dbbackup.NewService(cfg.Bucket)
	return svc, cfg, err
}

func apiBackupStatus(c *gin.Context) {
	cfg := dbbackup.LoadConfig()
	resp := gin.H{
		"bucket":         cfg.Bucket,
		"enabled":        cfg.Enabled,
		"interval_hours": int(cfg.Interval / time.Hour),
		"keep":           cfg.Keep,
		"auto_restore":   cfg.AutoRestore,
		"r2_enabled":     r2storage.IsEnabled(),
	}
	svc, _, err := newBackupService()
	if err != nil {
		// Misconfiguration is a normal state to report (no bucket yet, bucket is
		// the public one, R2 off) — not an HTTP error.
		resp["problem"] = err.Error()
		c.JSON(http.StatusOK, resp)
		return
	}

	counts, cerr := db.InstanceCounts()
	if cerr == nil {
		resp["counts"] = counts
		resp["fresh"] = counts.IsFresh()
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()
	latest, lerr := svc.Latest(ctx)
	if lerr != nil {
		resp["problem"] = "cannot read the backup bucket: " + lerr.Error()
		c.JSON(http.StatusOK, resp)
		return
	}
	resp["latest"] = latest
	if latest != nil && cerr == nil && counts.IsFresh() {
		dismissed, _ := db.GetSetting(backupDismissedKey)
		resp["restore_available"] = dismissed != latest.Key
	} else {
		resp["restore_available"] = false
	}
	c.JSON(http.StatusOK, resp)
}

func apiBackupList(c *gin.Context) {
	svc, _, err := newBackupService()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	ms, err := svc.List(ctx, true)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"backups": ms})
}

func apiBackupRun(c *gin.Context) {
	var body struct {
		Force bool `json:"force"`
	}
	_ = c.ShouldBindJSON(&body)

	svc, cfg, err := newBackupService()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !backupBusy.TryLock() {
		c.JSON(http.StatusConflict, gin.H{"error": "a backup or restore is already running"})
		return
	}
	defer backupBusy.Unlock()

	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Minute)
	defer cancel()

	// A fresh instance must not write an empty "newest" backup on top of the real
	// one waiting in the bucket; that is what the restore prompt would then offer.
	if !body.Force {
		counts, cerr := db.InstanceCounts()
		if cerr == nil && counts.IsFresh() {
			if latest, _ := svc.Latest(ctx); latest != nil {
				c.JSON(http.StatusConflict, gin.H{
					"error": "this instance holds no scans or findings and the bucket already has a backup; restore it or dismiss it first (or pass force=true)",
				})
				return
			}
		}
	}

	m, err := svc.BackupNow(ctx)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	pruned, perr := svc.Retain(ctx, cfg.Keep)
	audit(c, "backup.run", m.Key, fmt.Sprintf("%d bytes, %d scans, %d findings", m.SizeBytes, m.Counts.Scans, m.Counts.Findings))
	resp := gin.H{"backup": m, "pruned": pruned}
	if perr != nil {
		resp["warning"] = "backup ok, retention failed: " + perr.Error()
	}
	c.JSON(http.StatusOK, resp)
}

func apiBackupRestore(c *gin.Context) {
	var body struct {
		Key     string `json:"key"`
		Confirm string `json:"confirm"`
		Force   bool   `json:"force"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if strings.TrimSpace(body.Confirm) != restoreConfirmPhrase {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("restoring replaces the whole database; send confirm=%q to proceed", restoreConfirmPhrase)})
		return
	}
	svc, _, err := newBackupService()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	counts, err := db.InstanceCounts()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "cannot read current instance state: " + err.Error()})
		return
	}
	if !counts.IsFresh() && !body.Force {
		c.JSON(http.StatusConflict, gin.H{
			"error": fmt.Sprintf("this instance already holds %d scans and %d findings; restoring would replace them (pass force=true to do that)", counts.Scans, counts.Findings),
		})
		return
	}
	if !backupBusy.TryLock() {
		c.JSON(http.StatusConflict, gin.H{"error": "a backup or restore is already running"})
		return
	}
	defer backupBusy.Unlock()

	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Minute)
	defer cancel()

	key := strings.TrimSpace(body.Key)
	if key == "" {
		latest, err := svc.Latest(ctx)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		if latest == nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "no backups found in the bucket"})
			return
		}
		key = latest.Key
	}

	// Logged before the restore: the audit table itself is replaced by it.
	audit(c, "backup.restore", key, fmt.Sprintf("replacing %d scans / %d findings (force=%v)", counts.Scans, counts.Findings, body.Force))
	log.Printf("[backup] restore requested for %s", key)

	if err := svc.Restore(ctx, key); err != nil {
		log.Printf("[backup] restore failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error(), "note": "the restore is a single transaction, so the database was left as it was"})
		return
	}
	log.Printf("[backup] restore of %s complete; restarting", key)
	c.JSON(http.StatusOK, gin.H{"ok": true, "key": key, "restarting": true,
		"note": "AutoAR is restarting on the restored database. Reload in about 30 seconds; if it does not come back, restart the container."})
	go func() {
		time.Sleep(2 * time.Second)
		restartSelf()
	}()
}

func apiBackupDismiss(c *gin.Context) {
	var body struct {
		Key string `json:"key"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Key) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "key is required"})
		return
	}
	if err := db.SetSetting(backupDismissedKey, strings.TrimSpace(body.Key)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	audit(c, "backup.dismiss", body.Key, "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// apiBackupConfig saves the backup settings. Each field is optional; only the
// ones present are changed. The bucket is validated server-side so the UI can
// never point backups at the bucket that served result files.
func apiBackupConfig(c *gin.Context) {
	var body struct {
		Bucket        *string `json:"bucket"`
		Enabled       *bool   `json:"enabled"`
		IntervalHours *int    `json:"interval_hours"`
		Keep          *int    `json:"keep"`
		AutoRestore   *bool   `json:"auto_restore"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	// Validate everything before saving anything, so a bad field cannot leave a
	// half-applied configuration behind.
	if body.Bucket != nil {
		if b := strings.TrimSpace(*body.Bucket); b != "" {
			if err := dbbackup.ValidateBucket(b); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
		}
	}
	if body.IntervalHours != nil && (*body.IntervalHours < 1 || *body.IntervalHours > 24*30) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "interval_hours must be between 1 and 720"})
		return
	}
	if body.Keep != nil && (*body.Keep < 1 || *body.Keep > 365) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "keep must be between 1 and 365"})
		return
	}

	boolStr := func(b bool) string {
		if b {
			return "true"
		}
		return "false"
	}
	if body.Bucket != nil {
		saveEnvSetting("R2_BACKUP_BUCKET_NAME", strings.TrimSpace(*body.Bucket))
	}
	if body.Enabled != nil {
		saveEnvSetting("AUTOAR_BACKUP_ENABLED", boolStr(*body.Enabled))
	}
	if body.IntervalHours != nil {
		saveEnvSetting("AUTOAR_BACKUP_INTERVAL_HOURS", strconv.Itoa(*body.IntervalHours))
	}
	if body.Keep != nil {
		saveEnvSetting("AUTOAR_BACKUP_KEEP", strconv.Itoa(*body.Keep))
	}
	if body.AutoRestore != nil {
		saveEnvSetting("AUTOAR_AUTO_RESTORE", boolStr(*body.AutoRestore))
	}
	audit(c, "backup.config", "", "backup settings changed")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
