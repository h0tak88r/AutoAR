package nuclei

// Nuclei pass checkpoints. A deploy restarts AutoAR, and a scan it cut off is
// started again under the same scan id (api/scan_replay.go). Each nuclei pass
// used to run again from its first template, so a nuclei-full scan lost hours
// of work on every deploy. Now:
//
//   - the host list is pinned when the scan first runs, so the restarted run
//     sees the same hosts in the same order (nuclei counts its progress by
//     host index);
//   - every 30 seconds the running pass saves nuclei's own progress: for each
//     template, done, or which host indexes were still in flight. This is the
//     data `nuclei -resume` uses; the SDK keeps it but never saves it;
//   - a pass that finished keeps a copy of its result file, and the restarted
//     run reuses it instead of running the pass again.
//
// The folder is removed when the scan's nuclei run returns, finished or
// cancelled, so only a run cut off by a restart leaves it behind. Its files
// start with a dot, which keeps them out of the scan's result files.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/types"

	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const resumeDirName = ".nuclei-resume"

// checkpointEvery is how often a running pass saves its progress.
var checkpointEvery = 30 * time.Second

func resumeDir(scanID string) string {
	return filepath.Join(utils.GetScanResultsDir(scanID), resumeDirName)
}

// pinScanTargets returns the host list a scan's passes run on: the one saved
// when the scan first ran, or targetFile, saved now for a later restart.
func pinScanTargets(scanID string, mode ScanMode, targetFile string) string {
	if scanID == "" {
		return targetFile
	}
	pinned := filepath.Join(resumeDir(scanID), ".targets-"+string(mode)+".txt")
	if n, err := countLines(pinned); err == nil && n > 0 {
		logger.GetLogger().Infof("[RESUME] This scan was cut off by a restart: its passes continue on the %d hosts it started with", n)
		return pinned
	}
	data, err := os.ReadFile(targetFile)
	if err != nil || len(data) == 0 {
		return targetFile
	}
	if err := writeFileAtomic(pinned, data); err != nil {
		logger.GetLogger().Infof("[WARN] Could not save the host list for a restart: %v", err)
		return targetFile
	}
	return pinned
}

// clearScanResume removes the scan's checkpoints once its nuclei run returns.
func clearScanResume(scanID string) {
	if scanID != "" {
		_ = os.RemoveAll(resumeDir(scanID))
	}
}

// passResume is one pass's checkpoint files.
type passResume struct {
	key        string
	checkpoint string // nuclei's progress while the pass runs
	done       string // copy of the result file once the pass finished
	targets    string // fingerprint of the host list the progress counts
}

type passCheckpoint struct {
	Pass    string          `json:"pass"`
	Targets string          `json:"targets"`
	SavedAt int64           `json:"saved_at"`
	Resume  json.RawMessage `json:"resume"`
}

func newPassResume(scanID, outputFile string, targets []string) *passResume {
	if scanID == "" {
		return nil
	}
	key := passStepKey(outputFile)
	dir := resumeDir(scanID)
	sum := sha256.Sum256([]byte(strings.Join(targets, "\n")))
	return &passResume{
		key:        key,
		checkpoint: filepath.Join(dir, "."+key+".checkpoint.json"),
		done:       filepath.Join(dir, "."+key+".done.json"),
		targets:    hex.EncodeToString(sum[:]),
	}
}

// restoreFinished puts back the result file of a pass that finished before
// the restart; false if it has not finished.
func (p *passResume) restoreFinished(outputFile string) bool {
	if p == nil {
		return false
	}
	data, err := os.ReadFile(p.done)
	if err != nil {
		return false
	}
	return writeFileAtomic(outputFile, data) == nil
}

// load returns the progress a cut-off run of this pass saved, or nil.
func (p *passResume) load() *types.ResumeCfg {
	if p == nil {
		return nil
	}
	raw, err := os.ReadFile(p.checkpoint)
	if err != nil {
		return nil
	}
	var ck passCheckpoint
	if json.Unmarshal(raw, &ck) != nil || ck.Pass != p.key || ck.Targets != p.targets || len(ck.Resume) == 0 {
		return nil
	}
	cfg := types.NewResumeCfg()
	if json.Unmarshal(ck.Resume, cfg) != nil {
		return nil
	}
	if cfg.ResumeFrom == nil {
		cfg.ResumeFrom = map[string]*types.ResumeInfo{}
	}
	if cfg.Current == nil {
		cfg.Current = map[string]*types.ResumeInfo{}
	}
	if len(cfg.ResumeFrom) == 0 {
		return nil
	}
	cfg.Compile()
	return cfg
}

// resumeSnapshot is the progress worth saving: templates that finished, and
// for one still running the host indexes in flight (every index below the
// lowest of them is done). A running template with nothing in flight is left
// out — nuclei would read that as "skip every host" — so it runs again in
// full. What this run has not reached yet keeps what the last run saved.
func resumeSnapshot(cfg *types.ResumeCfg) *types.ResumeCfg {
	c := cfg.Clone()
	out := types.NewResumeCfg()
	put := func(id string, info *types.ResumeInfo) {
		switch {
		case info == nil:
		case info.Completed:
			out.ResumeFrom[id] = &types.ResumeInfo{Completed: true}
		case len(info.InFlight) > 0:
			inFlight := make(map[uint32]struct{}, len(info.InFlight))
			for i := range info.InFlight {
				inFlight[i] = struct{}{}
			}
			out.ResumeFrom[id] = &types.ResumeInfo{InFlight: inFlight}
		}
	}
	for id, info := range c.ResumeFrom {
		put(id, info)
	}
	for id, info := range c.Current {
		put(id, info)
	}
	return out
}

func (p *passResume) save(cfg *types.ResumeCfg) error {
	resume, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(passCheckpoint{Pass: p.key, Targets: p.targets, SavedAt: time.Now().Unix(), Resume: resume})
	if err != nil {
		return err
	}
	return writeFileAtomic(p.checkpoint, raw)
}

// autosave saves the pass's progress every checkpointEvery until stopped.
// Nothing is saved once ctx is cancelled: nuclei then marks the templates it
// was running as done, which they are not.
func (p *passResume) autosave(ctx context.Context, cfg *types.ResumeCfg) (stop func()) {
	if p == nil || cfg == nil {
		return func() {}
	}
	quit := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(checkpointEvery)
		defer t.Stop()
		warned := false
		for {
			select {
			case <-quit:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
			snap := resumeSnapshot(cfg)
			if ctx.Err() != nil {
				return
			}
			if err := p.save(snap); err != nil && !warned {
				warned = true
				logger.GetLogger().Infof("[WARN] Could not save the %s checkpoint: %v (a restart would run this pass again)", p.key, err)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(quit)
			wg.Wait()
		})
	}
}

// finish keeps a copy of the finished pass's results and drops its progress.
func (p *passResume) finish(outputFile string) {
	if p == nil {
		return
	}
	if data, err := os.ReadFile(outputFile); err == nil {
		_ = writeFileAtomic(p.done, data)
	}
	_ = os.Remove(p.checkpoint)
}

// resumeCounts is how many templates a checkpoint has done and part-way.
func resumeCounts(cfg *types.ResumeCfg) (done, partial int) {
	cfg.RLock()
	defer cfg.RUnlock()
	for _, info := range cfg.ResumeFrom {
		if info.Completed {
			done++
		} else if len(info.InFlight) > 0 {
			partial++
		}
	}
	return done, partial
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
