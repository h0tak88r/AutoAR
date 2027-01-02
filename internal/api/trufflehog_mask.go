package api

// Once per database: masks the keys that scans up to 7.37.2 stored whole.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const storedKeysMaskedKey = "stored_keys_masked"

// MaskStoredKeysOnce runs at startup; a failed try runs again at the next one.
func MaskStoredKeysOnce() {
	if db.GetSettingInt(storedKeysMaskedKey, 0) != 0 {
		return
	}
	utils.SafeGo("stored-keys", func() {
		rows, files, err := maskStoredKeys()
		if err == nil {
			err = db.SetSetting(storedKeysMaskedKey, "1")
		}
		log.Printf("[stored-keys] masked the keys in %d row(s) and %d result file(s): %v", rows, files, err)
	})
}

func maskStoredKeys() (rows, files int, err error) {
	// Files first: their rows are read from them again when they change.
	ids, err := db.ScansWithKeyFiles()
	if err != nil {
		return 0, 0, err
	}
	var errs []error
	for _, id := range ids {
		arts, err := db.ListScanArtifacts(id)
		if err != nil {
			return 0, files, err
		}
		for _, a := range arts {
			if !strings.HasSuffix(a.FileName, ".json") {
				continue
			}
			changed, err := maskKeyFile(a)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s of scan %s: %w", a.FileName, id, err))
			} else if changed {
				files++
			}
		}
	}
	rows, err = db.RewriteStoredKeys(maskStoredText)
	return rows, files, errors.Join(append(errs, err)...)
}

// maskKeyFile masks both copies of a result file, the one in the database and that on the disk.
func maskKeyFile(a *db.ScanArtifact) (bool, error) {
	rc, err := openArtifact(a.ScanID, a)
	if errors.Is(err, db.ErrNoScanFile) {
		return false, nil // gone from both
	}
	if err != nil {
		return false, err
	}
	raw, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		return false, err
	}
	text, _ := utils.StripSecretParts(string(raw))
	if text == string(raw) {
		return false, nil
	}
	if err := db.SaveScanFile(a, db.ContentOf([]byte(text))); err != nil {
		return false, err
	}
	if _, err := os.Stat(a.LocalPath); err != nil {
		return true, nil
	}
	return true, os.WriteFile(a.LocalPath, []byte(text), 0o644)
}

// maskStoredText masks the row of a scan, or the evidence of a finding, which has TruffleHog's
// answer as a text in its JSON. Its report may quote the key.
func maskStoredText(text, report string) (string, string) {
	out, keys := utils.StripSecretParts(text)
	var evidence map[string]json.RawMessage
	if json.Unmarshal([]byte(out), &evidence) == nil {
		var answer string
		if json.Unmarshal(evidence["response"], &answer) == nil {
			masked, more := utils.StripSecretParts(answer)
			if masked != answer {
				keys = append(keys, more...)
				evidence["response"], _ = json.Marshal(masked)
				b, _ := json.Marshal(evidence)
				out = string(b)
			}
		}
	}
	for _, k := range keys {
		if len(k) >= 8 {
			report = strings.ReplaceAll(report, k, utils.MaskSecret(k))
		}
	}
	return out, report
}
