// Package evidence preserves finding evidence independently of disposable traffic.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type Store struct {
	DB      *db.DB
	Traffic *traffic.Traffic
	Dir     string
}

func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	if pg != nil && tr != nil {
		pg.SetDecoyTrafficChecker(tr.SuspectedDecoys)
	}
	return &Store{DB: pg, Traffic: tr, Dir: dir}
}

func hashPath(dir, hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid evidence hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid evidence hash")
	}
	return filepath.Join(dir, "blobs", hash[:2], hash+".bin"), nil
}

func verifyFile(path, hash string, length int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != length || hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("evidence body verification failed: %s", hash)
	}
	return nil
}

// A new body becomes visible only after a durable write. Failed SQL commits may
// leave unreferenced files; GC reaps those after a full day's grace period.
func (s *Store) writeBody(r io.Reader, expectedLength int64, expectedHash string) (hash string, err error) {
	stage := filepath.Join(s.Dir, ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(stage, "body-")
	if err != nil {
		return "", err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	if n != expectedLength {
		return "", fmt.Errorf("incomplete body: expected %d bytes, read %d bytes", expectedLength, n)
	}
	if expectedHash != "" && expectedHash != hash {
		return "", errors.New("original traffic body hash mismatch")
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(path); err == nil {
		if err = verifyFile(path, hash, n); err != nil {
			return "", err
		}
		// Refresh the grace period for a restored but not-yet-committed body.
		now := time.Now()
		return hash, os.Chtimes(path, now, now)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	return hash, syncDir(filepath.Dir(path))
}

// StageFindingsExport freezes bindings/report versions and makes private body
// copies before the HTTP response is started. The caller owns and removes dest.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, dest string, copyBodies bool) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var snapshots []db.TrafficEvidenceSnapshot
		for _, f := range findings {
			list, err := db.FindingTrafficTx(tx, f.ID)
			if err != nil {
				return err
			}
			f.TrafficBindings = list.Bindings
			f.TrafficCount = len(list.Bindings)
			f.EvidenceVersion = list.Version
			f.ReportEvidenceVersion = list.ReportVersion
			if err = tx.QueryRow(`SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&f.Report); err != nil {
				return err
			}
			for _, b := range list.Bindings {
				snapshots = append(snapshots, b.Snapshot)
			}
		}
		if copyBodies {
			return s.copySnapshots(snapshots, dest)
		}
		return nil
	})
}

func (s *Store) prepare(ctx context.Context, taskID int64, refs []db.TrafficRef, allowUnowned ...bool) ([]db.PreparedTrafficEvidence, error) {
	refs, err := db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	out := make([]db.PreparedTrafficEvidence, 0, len(refs))
	if len(refs) == 0 {
		return out, nil
	}
	allow := len(allowUnowned) > 0 && allowUnowned[0]
	if taskID < 0 || (taskID == 0 && !allow) {
		return nil, errors.New("traffic binding requires a task owner")
	}
	if s.Traffic == nil || s.Traffic.DB() == nil {
		return nil, errors.New("traffic recording store unavailable")
	}
	ids := make([]string, len(refs))
	byID := map[string]db.TrafficRef{}
	for i, ref := range refs {
		ids[i] = ref.TrafficID
		byID[ref.TrafficID] = ref
	}
	for _, id := range ids {
		if taskID > 0 {
			ok, err := s.Traffic.ExchangeExistsForTask(ctx, taskID, id)
			if err != nil {
				return nil, fmt.Errorf("check traffic %s ownership: %w", id, err)
			}
			if ok {
				continue
			}
		}
		if allow {
			var owner sql.NullString
			var incomplete int
			qerr := s.Traffic.DB().QueryRowContext(ctx, `SELECT task_id, incomplete FROM exchanges WHERE id=?`, id).Scan(&owner, &incomplete)
			if qerr == nil && incomplete == 0 && strings.TrimSpace(owner.String) == "" {
				continue // operator-selected pre-attribution/panel capture
			}
			if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
				return nil, fmt.Errorf("check traffic %s ownership: %w", id, qerr)
			}
		}
		return nil, fmt.Errorf("traffic %s does not belong to this task", id)
	}
	err = s.Traffic.ReadEvidence(ctx, ids, func(e traffic.EvidenceExchange) error {
		// A stream has no stored response body and, once it has ended, a recorded
		// length: its messages are the body. Only a WebSocket has messages of the
		// client; the request of an event stream is an ordinary one.
		sent, received, ok, err := s.Traffic.StreamTranscript(ctx, e.ID)
		if err != nil {
			return err
		}
		if ok {
			e.Response, e.RespLen, e.RespHash = bytes.NewReader(received), int64(len(received)), ""
			if e.ContentType == "websocket" {
				e.Request, e.ReqLen, e.ReqHash = bytes.NewReader(sent), int64(len(sent)), ""
			}
		}
		rh, err := s.writeBody(e.Request, e.ReqLen, e.ReqHash)
		if err != nil {
			return err
		}
		ph, err := s.writeBody(e.Response, e.RespLen, e.RespHash)
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{SourceTrafficID: e.ID, CapturedAt: e.TS, URL: e.URL, Method: e.Method, Status: e.Status, ContentType: e.ContentType,
			ReqHead: e.ReqHead, RespHead: e.RespHead, ReqHash: rh, RespHash: ph, ReqLen: e.ReqLen, RespLen: e.RespLen}
		// Raw wire bytes: normalize once here so the ID, the stored row and every
		// downstream consumer (archive, API responses) all see the same text.
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		out = append(out, db.PreparedTrafficEvidence{Ref: byID[e.ID], Snapshot: v})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Enrich after ReadEvidence returns so RewriteInfo is never called while
	// ReadEvidence holds the traffic writer lock.
	for i := range out {
		rewritten, ruleIDs, err := s.Traffic.RewriteInfo(out[i].Snapshot.SourceTrafficID)
		if err != nil {
			return nil, fmt.Errorf("read rewrite provenance for %s: %w", out[i].Snapshot.SourceTrafficID, err)
		}
		if rewritten {
			out[i].Snapshot.Rewritten = true
			if len(ruleIDs) > 0 {
				ids := slices.Clone(ruleIDs)
				slices.Sort(ids)
				out[i].Snapshot.RewriteRuleIDs = slices.Compact(ids)
			}
		}
	}
	return out, nil
}

// TrafficExists reports whether a bound snapshot's source exchange is still in
// the live capture this store binds from. prove_goal uses it through the
// planner's finding recorder; a missing capture store is an error, so the
// proof is refused rather than accepted.
func (s *Store) TrafficExists(ctx context.Context, trafficID string) (bool, error) {
	if s == nil {
		return false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeExists(ctx, trafficID)
}

// TrafficExistsForTask reports whether trafficID exists in the live capture and
// is owned by taskID. Unowned and cross-task exchanges return false.
func (s *Store) TrafficExistsForTask(ctx context.Context, taskID int64, trafficID string) (bool, error) {
	if s == nil {
		return false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeExistsForTask(ctx, taskID, trafficID)
}

// FindingExchange reads a complete exchange of the task from the live capture,
// for the check of a report against the traffic it cites.
func (s *Store) FindingExchange(ctx context.Context, taskID int64, trafficID string) (traffic.AccessExchange, error) {
	if s == nil || s.Traffic == nil {
		return traffic.AccessExchange{}, errors.New("evidence store unavailable")
	}
	return s.Traffic.AccessExchange(ctx, taskID, trafficID)
}

// SuspectedDecoys returns why exchanges of the task are suspected to be decoys
// or answers of a honeypot; the ones left out are not suspected.
func (s *Store) SuspectedDecoys(ctx context.Context, taskID int64, trafficIDs []string) (map[string]string, error) {
	if s == nil || s.Traffic == nil {
		return nil, errors.New("evidence store unavailable")
	}
	return s.Traffic.SuspectedDecoys(ctx, taskID, trafficIDs)
}

func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (out *db.RecordedFinding, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		prepared, err := s.prepare(ctx, in.TaskID, refs)
		if err != nil {
			return err
		}
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	return
}

func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	return s.bind(ctx, findingID, refs, false, 0)
}

var errFindingOfAnotherTask = errors.New("the finding belongs to another task")

// BindForTask is Bind for a caller that acts for one task: a finding that
// another task owns, or that no task owns, is refused before any of its traffic
// is looked at. Binding an exchange the finding already holds changes nothing,
// unless it is a stream that has received messages since.
func (s *Store) BindForTask(ctx context.Context, taskID, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	if taskID <= 0 {
		return nil, errors.New("binding for a task needs the task")
	}
	return s.bind(ctx, findingID, refs, false, taskID)
}

// BindAllowUnowned is the operator/manual binding path: the finding's own task
// traffic is still required, or an unattributed complete exchange (empty
// task_id) selected by an authorized operator; another task's exchange is
// never accepted. Unassigned findings (task_id IS NULL) may bind only unowned
// complete exchanges.
func (s *Store) BindAllowUnowned(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	return s.bind(ctx, findingID, refs, true, 0)
}

// bind adds refs to a finding. callerTaskID, when positive, is the only task
// whose finding is accepted.
func (s *Store) bind(ctx context.Context, findingID int64, refs []db.TrafficRef, allowUnowned bool, callerTaskID int64) (out *db.FindingTraffic, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		out, err = s.bindTx(ctx, tx, findingID, refs, allowUnowned, callerTaskID)
		return err
	})
	return
}

// BindBetterForTask is BindForTask for a duplicate report that may prove the
// finding better than what it holds: in the same transaction the exchanges are
// bound and, when they add something the finding lacked (db.ImproveFindingProofTx),
// the text of the report joins its evidence. better is empty when they did not.
// An exchange suspected to be a decoy ends the call with an error and nothing
// written, and so does any other failure.
func (s *Store) BindBetterForTask(ctx context.Context, taskID, findingID int64, refs []db.TrafficRef, evidence string) (out *db.FindingTraffic, better []string, err error) {
	if taskID <= 0 {
		return nil, nil, errors.New("binding for a task needs the task")
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, ref.TrafficID)
	}
	decoys, err := s.SuspectedDecoys(ctx, taskID, ids)
	if err != nil {
		return nil, nil, err
	}
	if len(decoys) > 0 {
		return nil, nil, errors.New("the traffic is suspected to come from a decoy")
	}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		before, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		after, err := s.bindTx(ctx, tx, findingID, refs, false, taskID)
		if err != nil {
			return err
		}
		better, err = db.ImproveFindingProofTx(ctx, tx, findingID, before, after, evidence)
		if err != nil {
			return err
		}
		out = after
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, better, nil
}

func (s *Store) bindTx(ctx context.Context, tx *sql.Tx, findingID int64, refs []db.TrafficRef, allowUnowned bool, callerTaskID int64) (*db.FindingTraffic, error) {
	if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
		return nil, err
	}
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, db.ErrFindingNotFound
		}
		return nil, err
	}
	ownerTaskID := int64(0)
	if taskID.Valid {
		if taskID.Int64 <= 0 {
			return nil, errors.New("finding has no owning task")
		}
		ownerTaskID = taskID.Int64
	} else if !allowUnowned {
		return nil, errors.New("finding has no owning task")
	}
	if callerTaskID > 0 && ownerTaskID != callerTaskID {
		return nil, errFindingOfAnotherTask
	}
	prepared, err := s.prepare(ctx, ownerTaskID, refs, allowUnowned)
	if err != nil {
		return nil, err
	}
	if err := s.DB.AddFindingTrafficTx(ctx, tx, findingID, prepared); err != nil {
		return nil, err
	}
	return db.FindingTrafficTx(tx, findingID)
}

func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		list, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		for _, b := range list.Bindings {
			if b.ID == bindingID {
				return fn(b)
			}
		}
		return db.ErrEvidenceNotFound
	})
}

// Binding resolves one binding's metadata under the evidence lock and releases
// the lock before returning. Callers that then stream a body to a client must
// use this instead of WithBinding: verifyFile+io.Copy is O(body size), so a
// large download (or a slow client) holding WithEvidenceTx would block every
// evidence write process-wide. Reading the blob afterwards is safe — blobs are
// content-addressed and GC only reaps unreferenced files after a 24h grace
// period, and an already-open fd survives an unlink regardless.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	var out db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		out = b
		return nil
	})
	return out, err
}

// OpenBody may be called without holding the evidence lock; see Binding.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	hash, length := snapshot.ReqHash, snapshot.ReqLen
	if side == "response" {
		hash, length = snapshot.RespHash, snapshot.RespLen
	} else if side != "request" {
		return nil, 0, errors.New("side must be request or response")
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return nil, 0, err
	}
	if err = verifyFile(path, hash, length); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, length, err
}

// CopySnapshots is used by both report downloads and portable task archives.
// The destination owns real copies, never links into either disposable store.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error { return s.copySnapshots(snapshots, dest) })
}

func (s *Store) copySnapshots(snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	for _, v := range snapshots {
		for _, side := range []string{"request", "response"} {
			if err := func() error {
				f, length, err := s.OpenBody(v, side)
				if err != nil {
					return err
				}
				defer f.Close()
				hash := v.ReqHash
				if side == "response" {
					hash = v.RespHash
				}
				target, err := hashPath(dest, hash)
				if err != nil {
					return err
				}
				if _, err = os.Stat(target); err == nil {
					return verifyFile(target, hash, length)
				} else if !os.IsNotExist(err) {
					return err
				}
				return copySnapshotBody(f, target, length)
			}(); err != nil {
				return err
			}
		}
	}
	return nil
}

func copySnapshotBody(r io.Reader, target string, length int64) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(target), ".copy-*")
	if err != nil {
		return err
	}
	defer func() { out.Close(); os.Remove(out.Name()) }()
	n, err := io.Copy(out, r)
	if err != nil {
		return err
	}
	if n != length {
		return fmt.Errorf("incomplete snapshot copy: expected %d bytes, copied %d bytes", length, n)
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), target)
}

func (s *Store) InstallSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string) error {
	return s.WithInstalledSnapshots(ctx, snapshots, source, func() error { return nil })
}

// WithInstalledSnapshots pins installed bodies until the metadata restore finishes.
// The callback must not acquire another evidence advisory lock.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string, restore func() error) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error {
		for _, v := range snapshots {
			if v.ID != db.TrafficSnapshotID(v) {
				return errors.New("archived evidence snapshot metadata hash mismatch")
			}
			for _, body := range []struct {
				hash   string
				length int64
			}{{v.ReqHash, v.ReqLen}, {v.RespHash, v.RespLen}} {
				if err := func() error {
					path, err := hashPath(source, body.hash)
					if err != nil {
						return err
					}
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					_, err = s.writeBody(f, body.length, body.hash)
					return err
				}(); err != nil {
					return err
				}
			}
		}
		return restore()
	})
}

func (s *Store) Collect(ctx context.Context, now time.Time) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now.Add(-24*time.Hour)); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`)
		if err != nil {
			return err
		}
		refs := map[string]bool{}
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			refs[hash] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, root := range []string{filepath.Join(s.Dir, "blobs"), filepath.Join(s.Dir, ".staging")} {
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				if refs[strings.TrimSuffix(entry.Name(), ".bin")] {
					return nil
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if now.Sub(info.ModTime()) < 24*time.Hour {
					return nil
				}
				return os.Remove(path)
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RunGC(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if err := s.Collect(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				slog.Error("[evidence] evidence cleanup failed", "err", err)
			}
		}
	}
}
