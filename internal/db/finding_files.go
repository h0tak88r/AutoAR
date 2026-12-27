package db

// The files of a finding: screenshots, a recording, a script, a HAR file. A row says
// which file it is; the content is in the store of the scans' result files
// (scan_files.go), once for everybody who has the same.

import (
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

const (
	MaxFindingFile  = 100 << 20 // bytes of one file
	MaxFindingFiles = 50        // files of one finding

	maxFindingFileName = 150 // characters
)

var (
	ErrNoFindingFile    = errors.New("this finding has no such file")
	ErrFindingFileEmpty = errors.New("the file is empty")
	ErrFindingFileLarge = errors.New("the file is too large: at most 100 MB")
	ErrFindingFilesFull = errors.New("a finding has at most 50 files: delete one first")
)

// FindingFile is one file of a finding.
type FindingFile struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"` // what its content is, whatever its name says
	Size      int64  `json:"size"`
	Author    string `json:"author"`
	CreatedAt int64  `json:"created_at"`
}

const findingFileCols = `id, name, type, size_bytes, author, created_at`

var (
	findingFilesReady lazyTables
	// file_hash has no foreign key. A backup from before this table could not be
	// restored any more: pg_restore replaces scan_files, and a key in a table that the
	// backup does not know forbids that. The trigger does the key's work: whoever
	// deletes from scan_files, the content that a finding uses stays.
	findingFilesSchema = []string{
		`DO $$ BEGIN
			IF to_regclass('finding_files') IS NOT NULL AND EXISTS (SELECT 1 FROM pg_trigger
				WHERE tgrelid = to_regclass('scan_files') AND tgname = 'keep_finding_files') THEN
				RETURN;
			END IF;
			PERFORM pg_advisory_xact_lock(hashtext('finding_files')); -- as in scan_files.go
			IF NOT EXISTS (SELECT 1 FROM information_schema.tables
				WHERE table_schema = current_schema() AND table_name = 'finding_files') THEN
				CREATE TABLE finding_files (
					id BIGSERIAL PRIMARY KEY,
					finding_id BIGINT NOT NULL,
					name TEXT NOT NULL,
					type TEXT NOT NULL,
					size_bytes BIGINT NOT NULL,
					file_hash TEXT NOT NULL, -- scan_files(hash)
					author TEXT NOT NULL DEFAULT '',
					created_at BIGINT NOT NULL DEFAULT 0
				);
				CREATE INDEX idx_finding_files_fid ON finding_files(finding_id);
				CREATE INDEX idx_finding_files_hash ON finding_files(file_hash);
			END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_trigger
				WHERE tgrelid = to_regclass('scan_files') AND tgname = 'keep_finding_files') THEN
				-- An older backup was restored: what was added after it is not in it.
				DELETE FROM finding_files f WHERE NOT EXISTS (SELECT 1 FROM scan_files s WHERE s.hash = f.file_hash);
				CREATE OR REPLACE FUNCTION keep_finding_files() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN
					IF EXISTS (SELECT 1 FROM finding_files WHERE file_hash = OLD.hash) THEN
						RETURN NULL; -- this row stays
					END IF;
					RETURN OLD;
				END $f$;
				CREATE TRIGGER keep_finding_files BEFORE DELETE ON scan_files
					FOR EACH ROW EXECUTE FUNCTION keep_finding_files();
			END IF;
		END $$`,
	}
)

func findingFilesDB() (*PostgresDB, error) {
	if _, err := scanFilesDB(); err != nil {
		return nil, err
	}
	c, err := findingFilesReady.open("finding files", findingFilesSchema)
	if err != nil {
		return nil, err
	}
	return c.(pgTriage).p, nil
}

// AddFindingFile keeps a file with a finding, under the last part of its name.
func AddFindingFile(findingID int64, author, name string, content FileContent) (*FindingFile, error) {
	if _, _, err := findingDB(); err != nil {
		return nil, err
	}
	p, err := findingFilesDB()
	if err != nil {
		return nil, err
	}
	kind, err := typeOf(content)
	if err != nil {
		return nil, err
	}
	f := &FindingFile{Name: FindingFileName(name), Type: kind, Author: truncateRunes(strings.TrimSpace(author), 120), CreatedAt: time.Now().UTC().Unix()}
	err = pgx.BeginFunc(p.ctx, p.pool, func(tx pgx.Tx) error {
		hash, size, err := putScanFile(p.ctx, tx, content)
		if err != nil {
			return err
		}
		if size == 0 {
			return ErrFindingFileEmpty
		}
		if size > MaxFindingFile {
			return ErrFindingFileLarge
		}
		f.Size = size
		// The finding is locked last, so that nobody waits for it while a large file is
		// stored. The lock keeps it from being deleted, and files are counted one by one.
		var n int
		err = tx.QueryRow(p.ctx, `SELECT 1 FROM findings WHERE id = $1 FOR NO KEY UPDATE`, findingID).Scan(&n)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrFindingNotFound
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(p.ctx, `SELECT COUNT(*) FROM finding_files WHERE finding_id = $1`, findingID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxFindingFiles {
			return ErrFindingFilesFull
		}
		return tx.QueryRow(p.ctx, `INSERT INTO finding_files (finding_id, name, type, size_bytes, file_hash, author, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`, findingID, f.Name, f.Type, f.Size, hash, f.Author, f.CreatedAt).Scan(&f.ID)
	})
	if err != nil {
		return nil, err
	}
	return f, nil
}

// typeOf is the media type that the first bytes of a content show.
func typeOf(content FileContent) (string, error) {
	r, err := content()
	if err != nil {
		return "", err
	}
	defer r.Close()
	head, err := io.ReadAll(io.LimitReader(r, 512))
	if err != nil {
		return "", err
	}
	kind, _, _ := strings.Cut(http.DetectContentType(head), ";")
	return kind, nil
}

// FindingFileName is the name a file is kept under: the last part of the one that was
// sent, without quotes, control characters and what turns the direction of the text. It
// is never used as a path.
func FindingFileName(name string) string {
	name = strings.ToValidUTF8(name, "")
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || strings.ContainsRune("\"'`", r) {
			return -1
		}
		return r
	}, name))
	if strings.Trim(name, ".") == "" {
		return "file"
	}
	if ext := path.Ext(name); len(ext) <= 10 { // a long name keeps its ending
		return strings.TrimSpace(truncateRunes(strings.TrimSuffix(name, ext), maxFindingFileName-len(ext))) + ext
	}
	return strings.TrimSpace(truncateRunes(name, maxFindingFileName))
}

// ListFindingFiles returns the files of a finding, oldest first.
func ListFindingFiles(findingID int64) ([]FindingFile, error) {
	p, err := findingFilesDB()
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(p.ctx, `SELECT `+findingFileCols+` FROM finding_files WHERE finding_id = $1 ORDER BY created_at, id`, findingID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[FindingFile])
}

// OpenFindingFile returns a file of a finding and its content, to be read from the
// start. The error is ErrNoFindingFile when the finding has no such file.
func OpenFindingFile(findingID, id int64) (*FindingFile, *ScanFile, error) {
	p, err := findingFilesDB()
	if err != nil {
		return nil, nil, err
	}
	f, content := &FindingFile{}, &ScanFile{p: p}
	err = p.pool.QueryRow(p.ctx, `
		SELECT f.id, f.name, f.type, f.size_bytes, f.author, f.created_at, s.hash, s.size_bytes
		FROM finding_files f JOIN scan_files s ON s.hash = f.file_hash WHERE f.finding_id = $1 AND f.id = $2`, findingID, id).
		Scan(&f.ID, &f.Name, &f.Type, &f.Size, &f.Author, &f.CreatedAt, &content.Hash, &content.Size)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNoFindingFile
	}
	if err != nil {
		return nil, nil, err
	}
	content.left = content.Size
	return f, content, nil
}

// DeleteFindingFile deletes one file of a finding and returns its name.
func DeleteFindingFile(findingID, id int64) (string, error) {
	p, err := findingFilesDB()
	if err != nil {
		return "", err
	}
	var name, hash string
	err = p.pool.QueryRow(p.ctx, `DELETE FROM finding_files WHERE finding_id = $1 AND id = $2 RETURNING name, file_hash`, findingID, id).Scan(&name, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoFindingFile
	}
	if err != nil {
		return "", err
	}
	_ = dropUnusedScanFiles(hash) // best effort: the next deletion of a scan takes what is left
	return name, nil
}

// DropLostFindingFiles deletes the files whose finding is gone without them: an older
// version deleted it, or a backup from before it was restored. That backup gives the
// numbers since then out again, so this comes before the next new finding.
func DropLostFindingFiles() error {
	c, err := storeConn()
	if err != nil {
		return err
	}
	made := false
	if err := c.query(`SELECT to_regclass('findings') IS NOT NULL AND to_regclass('finding_files') IS NOT NULL`,
		func(r rowScanner) error { return r.Scan(&made) }); err != nil || !made {
		return err
	}
	var hashes []string
	if err := c.query(`DELETE FROM finding_files f WHERE NOT EXISTS (SELECT 1 FROM findings x WHERE x.id = f.finding_id) RETURNING file_hash`,
		func(r rowScanner) error {
			var hash string
			err := r.Scan(&hash)
			hashes = append(hashes, hash)
			return err
		}); err != nil {
		return err
	}
	if len(hashes) > 0 { // with none it would look at every file
		_ = dropUnusedScanFiles(hashes...) // best effort: the next deletion of a scan takes what is left
	}
	return nil
}
