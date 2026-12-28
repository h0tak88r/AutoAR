package db

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The result files of the scans, whole. scan_results holds their rows as the
// dashboard shows them; this is the file itself, for reading it in full and
// for downloads. The same content is kept once, whatever number of scans wrote
// it, compressed in parts: a file is never in memory as a whole, neither when
// it is stored nor when it is read. The files of findings (finding_files.go) are
// kept in the same tables.

// scanFilePart is how much of a file one row holds, before compression.
const scanFilePart = 4 << 20

// ErrNoScanFile says that the database has no such file of that scan.
var ErrNoScanFile = errors.New("no such result file")

var (
	scanFilesReady lazyTables
	// Nothing is altered once it is there: every scan process comes through
	// here, and ALTER TABLE waits for a backup that is reading the table.
	scanFilesSchema = []string{
		`DO $$ BEGIN
			IF to_regclass('scan_file_parts') IS NOT NULL AND EXISTS (SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'scan_artifacts' AND column_name = 'file_hash') THEN
				RETURN;
			END IF;
			-- Processes that start together take turns. After the wait only a query sees
			-- what the other one made: to_regclass repeats its answer from before.
			PERFORM pg_advisory_xact_lock(hashtext('scan_files'));
			IF NOT EXISTS (SELECT 1 FROM information_schema.tables
				WHERE table_schema = current_schema() AND table_name = 'scan_file_parts') THEN
				CREATE TABLE scan_files (
					hash TEXT PRIMARY KEY, -- sha256 of the content
					size_bytes BIGINT NOT NULL,
					created_at TIMESTAMPTZ NOT NULL DEFAULT now()
				);
				CREATE TABLE scan_file_parts (
					hash TEXT NOT NULL REFERENCES scan_files(hash) ON DELETE CASCADE,
					n INTEGER NOT NULL,
					data BYTEA NOT NULL, -- gzip
					PRIMARY KEY (hash, n)
				);
				ALTER TABLE scan_file_parts ALTER COLUMN data SET STORAGE EXTERNAL;
			END IF;
			-- By itself: a restored backup from before the column brings its own scan_artifacts.
			IF NOT EXISTS (SELECT 1 FROM information_schema.columns
				WHERE table_schema = current_schema() AND table_name = 'scan_artifacts' AND column_name = 'file_hash') THEN
				-- NULL: what is in the file is not in the database yet.
				ALTER TABLE scan_artifacts ADD COLUMN file_hash TEXT REFERENCES scan_files(hash);
				CREATE INDEX idx_scan_artifacts_file_hash ON scan_artifacts(file_hash);
			END IF;
		END $$`,
	}
)

func scanFilesDB() (*PostgresDB, error) {
	c, err := scanFilesReady.open("scan files", scanFilesSchema)
	if err != nil {
		return nil, err
	}
	return c.(pgTriage).p, nil
}

// FileContent opens the content of a file from its start; it is read twice.
type FileContent func() (io.ReadCloser, error)

// ContentOf is the content held in data.
func ContentOf(data []byte) FileContent {
	return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
}

// ContentAt is the content of the file at path.
func ContentAt(path string) FileContent {
	return func() (io.ReadCloser, error) { return os.Open(path) }
}

// SaveScanFile stores a result file and lists it under its scan; written again
// under the same key it replaces the one before. A file that cannot be stored is
// listed all the same: StoreMissingScanFile takes it later.
func SaveScanFile(art *ScanArtifact, content FileContent) error {
	if asNodeWorker.Load() != nil {
		return nil
	}
	p, err := scanFilesDB()
	if err != nil {
		return err
	}
	before := ""
	err = pgx.BeginFunc(p.ctx, p.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(p.ctx, `SELECT COALESCE(file_hash, '') FROM scan_artifacts WHERE scan_id = $1 AND r2_key = $2 FOR UPDATE`,
			art.ScanID, artifactKey(art)).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		hash, size, err := putScanFile(p.ctx, tx, content)
		if err != nil {
			return err
		}
		if before == hash {
			before = ""
		}
		art.SizeBytes = size
		return listScanFile(p.ctx, tx, art, &hash)
	})
	if err != nil {
		if listed := AppendScanArtifact(art); listed != nil {
			return listed
		}
		return fmt.Errorf("store %s of scan %s: %w", art.FileName, art.ScanID, err)
	}
	if before != "" {
		_ = dropUnusedScanFiles(before)
	}
	return nil
}

// AppendScanArtifact lists a file under its scan without its content.
func AppendScanArtifact(art *ScanArtifact) error {
	if asNodeWorker.Load() != nil {
		return nil
	}
	p, err := scanFilesDB()
	if err != nil {
		return err
	}
	return listScanFile(p.ctx, p.pool, art, nil)
}

func artifactKey(a *ScanArtifact) string {
	if a.Key != "" {
		return a.Key
	}
	return a.FileName
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// listScanFile writes the row of a file. Its key is unique within the scan: a
// file written again replaces its row.
func listScanFile(ctx context.Context, tx execer, a *ScanArtifact, hash *string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO scan_artifacts (
			scan_id, file_name, local_path, r2_key, public_url, size_bytes, line_count, content_type, module, category, file_hash
		) VALUES ($1, $2, $3, $4, '', $5, $6, $7, $8, $9, $10)
		ON CONFLICT (scan_id, r2_key) DO UPDATE SET
			file_name=EXCLUDED.file_name, local_path=EXCLUDED.local_path, public_url='',
			size_bytes=EXCLUDED.size_bytes, line_count=EXCLUDED.line_count, content_type=EXCLUDED.content_type,
			module=EXCLUDED.module, category=EXCLUDED.category, file_hash=EXCLUDED.file_hash, created_at=NOW()`,
		a.ScanID, a.FileName, a.LocalPath, artifactKey(a), a.SizeBytes, a.LineCount, a.ContentType, a.Module, a.Category, hash)
	if err != nil {
		return fmt.Errorf("failed to append scan artifact: %w", err)
	}
	return nil
}

// putScanFile makes sure that the content is stored, and locks it against
// dropUnusedScanFiles until tx ends.
func putScanFile(ctx context.Context, tx pgx.Tx, content FileContent) (hash string, size int64, err error) {
	for try := 0; try < 3; try++ {
		if hash, size, err = hashOf(content); err != nil {
			return "", 0, err
		}
		var one int
		err = tx.QueryRow(ctx, `SELECT 1 FROM scan_files WHERE hash = $1 FOR KEY SHARE`, hash).Scan(&one)
		if err == nil {
			return hash, size, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return "", 0, err
		}
		var same bool
		err = pgx.BeginFunc(ctx, tx, func(sub pgx.Tx) error {
			tag, err := sub.Exec(ctx, `INSERT INTO scan_files (hash, size_bytes) VALUES ($1, $2) ON CONFLICT DO NOTHING`, hash, size)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 { // another scan stored it just now
				same = true
				return sub.QueryRow(ctx, `SELECT 1 FROM scan_files WHERE hash = $1 FOR KEY SHARE`, hash).Scan(&one)
			}
			got, err := putParts(ctx, sub, hash, content)
			if err == nil && got != hash {
				err = errFileChanged
			}
			return err
		})
		switch {
		case err == nil:
			return hash, size, nil
		case errors.Is(err, errFileChanged), same && errors.Is(err, pgx.ErrNoRows):
			continue
		default:
			return "", 0, err
		}
	}
	return "", 0, err
}

var errFileChanged = errors.New("the file changed while it was read")

func hashOf(content FileContent) (string, int64, error) {
	r, err := content()
	if err != nil {
		return "", 0, err
	}
	defer r.Close()
	h := sha256.New()
	n, err := io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// putParts writes the parts of a file and returns the hash of what it wrote.
func putParts(ctx context.Context, tx pgx.Tx, hash string, content FileContent) (string, error) {
	r, err := content()
	if err != nil {
		return "", err
	}
	defer r.Close()
	h := sha256.New()
	var part bytes.Buffer
	zip := gzip.NewWriter(&part)
	for n := 0; ; n++ {
		part.Reset()
		zip.Reset(&part)
		size, err := io.CopyN(io.MultiWriter(h, zip), r, scanFilePart)
		if err != nil && err != io.EOF {
			return "", err
		}
		if size > 0 {
			if err := zip.Close(); err != nil {
				return "", err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO scan_file_parts (hash, n, data) VALUES ($1, $2, $3)`, hash, n, part.Bytes()); err != nil {
				return "", err
			}
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
	}
}

// ScanFile is a stored result file, read from its start.
type ScanFile struct {
	Hash string
	Size int64

	p    *PostgresDB
	next int
	left int64
	part io.Reader
}

// Read reads on. Each part is a query of its own: a slow download holds no
// connection, and a file whose last scan is deleted meanwhile ends in an error,
// not short.
func (f *ScanFile) Read(b []byte) (int, error) {
	for len(b) > 0 {
		if f.part != nil {
			n, err := f.part.Read(b)
			f.left -= int64(n)
			if err == io.EOF {
				f.part, err = nil, nil
			}
			if n > 0 || err != nil {
				return n, err
			}
			continue
		}
		if f.left <= 0 {
			return 0, io.EOF
		}
		var data []byte
		err := f.p.pool.QueryRow(f.p.ctx, `SELECT data FROM scan_file_parts WHERE hash = $1 AND n = $2`, f.Hash, f.next).Scan(&data)
		if err != nil {
			return 0, fmt.Errorf("part %d of a result file: %w", f.next, err)
		}
		if f.part, err = gzip.NewReader(bytes.NewReader(data)); err != nil {
			return 0, err
		}
		f.next++
	}
	return 0, nil
}

// OpenScanFile opens the file that a scan has under this name, the newest if
// it has several. The error is ErrNoScanFile when the database has none.
func OpenScanFile(scanID, name string) (*ScanFile, error) {
	p, err := scanFilesDB()
	if err != nil {
		return nil, err
	}
	f := &ScanFile{p: p}
	err = p.pool.QueryRow(p.ctx, `
		SELECT f.hash, f.size_bytes FROM scan_artifacts a JOIN scan_files f ON f.hash = a.file_hash
		WHERE a.scan_id = $1 AND a.file_name = $2
		ORDER BY a.created_at DESC, a.id DESC LIMIT 1`, scanID, filepath.Base(name)).Scan(&f.Hash, &f.Size)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoScanFile
	}
	f.left = f.Size
	return f, err
}

// MissingScanFile is a listed file whose content is not in the database, or that
// has another size than what is: 7.3 wrote it again after 7.4 had stored it.
type MissingScanFile struct {
	ID        int64
	ScanID    string
	FileName  string
	LocalPath string
	Key       string // its path below the results directory, and its key on R2
	SizeBytes int64
	OnR2      bool   // up to 7.3 it was uploaded
	Hash      string // of the older content that is stored
}

// ListMissingScanFiles returns the listed files that are not stored, by id
// after the given one.
func ListMissingScanFiles(after int64, limit int) ([]MissingScanFile, error) {
	p, err := scanFilesDB()
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(p.ctx, `
		SELECT a.id, a.scan_id, COALESCE(a.file_name, ''), COALESCE(a.local_path, ''), a.r2_key, COALESCE(a.size_bytes, 0),
			COALESCE(a.public_url, '') <> '', COALESCE(a.file_hash, '')
		FROM scan_artifacts a LEFT JOIN scan_files f ON f.hash = a.file_hash
		WHERE (a.file_hash IS NULL OR f.size_bytes <> a.size_bytes) AND a.id > $1 ORDER BY a.id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[MissingScanFile])
}

// StoreMissingScanFile stores the content of a listed file, reads it back and
// only then notes that it is stored.
func StoreMissingScanFile(f MissingScanFile, content FileContent) error {
	p, err := scanFilesDB()
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(p.ctx, p.pool, func(tx pgx.Tx) error {
		hash, size, err := putScanFile(p.ctx, tx, content)
		if err != nil {
			return err
		}
		if err := checkParts(p.ctx, tx, hash); err != nil {
			return err
		}
		// Written anew meanwhile: that is stored already.
		_, err = tx.Exec(p.ctx, `UPDATE scan_artifacts SET file_hash = $2, size_bytes = $3
			WHERE id = $1 AND COALESCE(file_hash, '') = $4`, f.ID, hash, size, f.Hash)
		return err
	})
	if err == nil && f.Hash != "" {
		_ = dropUnusedScanFiles(f.Hash)
	}
	return err
}

// checkParts reads a stored file back and compares it with its hash.
func checkParts(ctx context.Context, tx pgx.Tx, hash string) error {
	h := sha256.New()
	for n := 0; ; n++ {
		var data []byte
		err := tx.QueryRow(ctx, `SELECT data FROM scan_file_parts WHERE hash = $1 AND n = $2`, hash, n).Scan(&data)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		zip, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		if _, err := io.Copy(h, zip); err != nil {
			return err
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hash {
		return fmt.Errorf("the stored file is not the one that was read: %s, not %s", got, hash)
	}
	return nil
}

// dropUnusedScanFiles deletes the files that no scan and no finding has any more:
// these, or all when none is given. A scan that takes one of them at this very moment
// makes the statement fail as a whole; the next one comes back to them. One that a
// finding takes meanwhile stays (keep_finding_files).
func dropUnusedScanFiles(hashes ...string) error {
	p, err := findingFilesDB()
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(p.ctx, `DELETE FROM scan_files f
		WHERE NOT EXISTS (SELECT 1 FROM scan_artifacts a WHERE a.file_hash = f.hash)
			AND NOT EXISTS (SELECT 1 FROM finding_files a WHERE a.file_hash = f.hash)
			AND (cardinality($1::text[]) = 0 OR f.hash = ANY($1))`, append([]string{}, hashes...))
	return err
}
