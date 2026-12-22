package server

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// In AutoAR mode the engine shares a small server and runs for months, so what
// nobody needs any more goes. Findings with their evidence, reports, facts,
// coverage, the main chat, the egress audit and small files of a hunt stay.
const (
	huntTrafficMax  = 10 << 30            // recorded bodies, up to 40 GB on disk, whatever their age
	huntKeepWorking = 30 * 24 * time.Hour // working data of a finished hunt, and logs
	huntKeepFile    = 1 << 20             // larger files of a finished hunt go too
	huntTrimmedKey  = "autoar_trimmed_until"
)

func (s *Server) sweepAutoAR(ctx context.Context, now time.Time, trafficMax int64) {
	if tr := s.m.Traffic(); tr != nil {
		n, err := tr.TrimTo(trafficMax)
		if err != nil {
			log.Printf("[autoar] trim the recorded traffic: %v", err)
		} else if n > 0 {
			log.Printf("[autoar] more than %d GB of recorded traffic: deleted the %d oldest requests", trafficMax>>30, n)
		}
	}
	cutoff := now.Add(-huntKeepWorking)
	if err := s.m.pg.DeleteOldLogs(ctx, cutoff); err != nil {
		log.Printf("[autoar] delete old logs: %v", err)
	}
	saved, _, err := s.m.pg.GetSetting(huntTrimmedKey)
	if err != nil {
		log.Printf("[autoar] trim finished hunts: %v", err)
		return
	}
	from, _ := time.Parse(time.RFC3339Nano, saved)
	hunts, err := s.m.pg.HuntsFinishedBetween(ctx, from, cutoff)
	if err != nil {
		log.Printf("[autoar] trim finished hunts: %v", err)
		return
	}
	for _, h := range hunts {
		if err := s.trimHunt(ctx, h); err != nil {
			log.Printf("[autoar] trim hunt %d: %v", h.TaskID, err)
			return // again in an hour
		}
		if err := s.m.pg.SetSetting(huntTrimmedKey, h.EndedAt.Format(time.RFC3339Nano)); err != nil {
			log.Printf("[autoar] trim finished hunts: %v", err)
			return
		}
	}
}

func (s *Server) trimHunt(ctx context.Context, h db.FinishedHunt) error {
	// The hunts before it can take minutes; a person may have resumed this one.
	if over, err := s.m.pg.HuntIsOver(ctx, h.TaskID); err != nil || !over {
		return err
	}
	if err := s.m.pg.TrimHunt(ctx, h); err != nil {
		return err
	}
	id := strconv.FormatInt(h.TaskID, 10)
	if err := os.RemoveAll(agent.TaskSpillDir(s.m.dir, id)); err != nil {
		return err
	}
	// The tools it installed and their caches; a hunt that goes on gets a new home.
	if !strings.Contains(h.Findings, "~/") && !strings.Contains(h.Findings, runHomesDir+"/"+id+"/") {
		removeRunHome(scopeguard.Owner{TaskID: h.TaskID})
	}
	for _, who := range []string{"worker-", "planner"} {
		files, _ := filepath.Glob(filepath.Join(s.m.dir, "transcripts", fmt.Sprintf("exp%d-%s*.jsonl", h.ExpID, who)))
		for _, f := range files {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	return filepath.WalkDir(filepath.Join(s.m.dir, "tasks", id), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		// A finding can name a file as its proof.
		if !d.Type().IsRegular() || strings.Contains(h.Findings, d.Name()) {
			return nil
		}
		if st, err := d.Info(); err != nil || st.Size() <= huntKeepFile {
			return nil
		}
		return os.Remove(p)
	})
}
