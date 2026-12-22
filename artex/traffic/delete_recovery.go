package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Read the journal relative to the verified stage, never through an alias.
// A missing journal is a legacy stage that must be kept for manual review.
func readDeleteJournal(stage *os.Root) (hostDeleteStageJournal, error) {
	var journal hostDeleteStageJournal
	want, err := stage.Lstat(hostDeleteStageJournalName)
	if err != nil {
		return journal, err
	}
	if !want.Mode().IsRegular() {
		return journal, errors.New("expected a regular traffic staging journal")
	}
	f, err := stage.OpenFile(hostDeleteStageJournalName, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return journal, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil {
		return journal, err
	}
	if !os.SameFile(want, got) {
		return journal, errors.New("traffic staging journal changed while opening")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return journal, err
	}
	err = json.Unmarshal(data, &journal)
	return journal, err
}

// Validate the full plan before consulting the archive, changing rows or
// restoring any tree. Only direct children in the writer's exact layout are
// recoverable. A missing staged tree is normal if the process exited between
// writing the journal and performing its renames, or during rollback.
func (t *Traffic) recoverableMoves(stage *os.Root, stageDir string, journal hostDeleteStageJournal) ([]stagedTrafficPath, error) {
	if journal.Version != 1 {
		return nil, fmt.Errorf("unsupported version %d", journal.Version)
	}
	if journal.ArchiveID < 0 || journal.TaskID < 0 || (journal.ArchiveID == 0) != (journal.TaskID == 0) {
		return nil, errors.New("invalid archive and task IDs")
	}
	if !slices.Equal(journal.Hosts, uniqueArchiveHosts(journal.Hosts)) || (journal.ArchiveID != 0 && len(journal.Hosts) == 0) {
		return nil, errors.New("invalid archive hosts")
	}
	hosts := make(map[string]bool, len(journal.Hosts))
	for _, host := range journal.Hosts {
		hosts[sanitize(host)] = true
	}
	seen := make(map[string]bool, len(journal.Moves))
	moves := make([]stagedTrafficPath, 0, len(journal.Moves))
	for i, m := range journal.Moves {
		name := filepath.Base(m.Source)
		staged := stagedTreeName(i, name)
		if !validHostTreeName(name) || seen[name] || m.Source != filepath.Join(t.dir, name) || m.Staged != filepath.Join(stageDir, staged) {
			return nil, fmt.Errorf("invalid host tree at move %d", i)
		}
		if len(hosts) > 0 && !hosts[strings.ToLower(strings.TrimSpace(name))] {
			return nil, fmt.Errorf("undeclared host tree at move %d", i)
		}
		seen[name] = true
		info, err := stage.Lstat(staged)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("expected a staged directory at move %d", i)
		}
		moves = append(moves, stagedTrafficPath{source: m.Source, staged: m.Staged})
	}
	return moves, nil
}
