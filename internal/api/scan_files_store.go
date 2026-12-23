package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Up to 7.3 the result files of the scans went to an R2 bucket; now they are in
// the database (internal/db/scan_files.go). What is listed but not stored is
// brought in at every start: the files of that time, and one whose storing
// failed. Nothing is deleted, neither on the disk nor on R2.

// StartStoringScanFiles runs storeMissingScanFiles in the background.
func StartStoringScanFiles() {
	utils.SafeGo("store scan files", func() {
		var old objectReader
		if b, err := r2storage.OpenBucket(os.Getenv("R2_BUCKET_NAME")); err == nil {
			old = b
		}
		fromDisk, fromR2, missing, err := storeMissingScanFiles(context.Background(), old)
		if err != nil {
			utils.GetLogger().Errorf("[scan files] %v", err)
		}
		if fromDisk+fromR2+missing > 0 {
			utils.GetLogger().Infof("[scan files] brought into the database: %d from the disk, %d from R2; %d are nowhere to be found", fromDisk, fromR2, missing)
		}
	})
}

type objectReader interface {
	Get(ctx context.Context, key string) (io.ReadCloser, error)
}

func storeMissingScanFiles(ctx context.Context, old objectReader) (fromDisk, fromR2, missing int, firstErr error) {
	for after := int64(0); ; {
		files, err := db.ListMissingScanFiles(after, 200)
		if err != nil {
			return fromDisk, fromR2, missing, err
		}
		if len(files) == 0 {
			return fromDisk, fromR2, missing, firstErr
		}
		for _, f := range files {
			after = f.ID
			path, downloaded, err := findScanFile(ctx, f, old)
			if err == nil {
				err = db.StoreMissingScanFile(f, db.ContentAt(path))
			}
			if downloaded {
				_ = os.Remove(path)
			}
			switch {
			case errors.Is(err, os.ErrNotExist):
				missing++
			case err != nil:
				if firstErr == nil {
					firstErr = fmt.Errorf("%s of scan %s: %w", f.FileName, f.ScanID, err)
				}
			case downloaded:
				fromR2++
			default:
				fromDisk++
			}
		}
	}
}

// findScanFile returns where the content of a listed file is: the scan's own
// copy, if it has the size that the list gives; else the object on R2, which a
// later scan of the same host may have written again; else whatever is on the
// disk under its name. While R2 does not answer, a file that was uploaded stays
// as it is: what is on the disk may be of the later scan.
func findScanFile(ctx context.Context, f db.MissingScanFile, old objectReader) (path string, downloaded bool, err error) {
	copies := []string{filepath.Join(utils.GetScanResultsDir(f.ScanID), filepath.Base(f.FileName)), f.LocalPath}
	any := ""
	for _, p := range copies {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			if info.Size() == f.SizeBytes {
				return p, false, nil
			}
			if any == "" {
				any = p
			}
		}
	}
	if f.OnR2 {
		if old == nil {
			return "", false, errors.New("it was uploaded to R2, and R2_BUCKET_NAME or the keys are not set")
		}
		path, err = download(ctx, old, f.Key)
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			return path, err == nil, err
		}
	}
	if any != "" {
		return any, false, nil
	}
	return "", false, os.ErrNotExist
}

func download(ctx context.Context, from objectReader, key string) (path string, err error) {
	r, err := from.Get(ctx, key)
	if err != nil {
		return "", err
	}
	defer r.Close()
	f, err := os.CreateTemp("", "scan-file-*")
	if err != nil {
		return "", err
	}
	_, err = io.Copy(f, r)
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
