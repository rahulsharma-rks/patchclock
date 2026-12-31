// Package deadline gives every finding a date it must be fixed by.
package deadline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

const dateLayout = "2006-01-02"

// keepDays is how long a finding is remembered after it was last seen. An
// image without an SBOM yet, a CronJob between runs or a rollback must not
// restart the clock.
const keepDays = 30

type entry struct {
	First string `json:"first"` // day the finding was first seen
	Seen  string `json:"seen"`  // day it was last seen
}

// Tracker remembers when each finding was first seen. It is not safe for
// concurrent use; the sync loop is its only caller.
type Tracker struct {
	stateFile string
	fixDays   int
	found     map[string]map[string]entry // workload -> CVE -> entry
}

// New loads what was seen before. A missing state file means nothing was.
func New(stateFile string, fixDays int) (*Tracker, error) {
	if fixDays < 1 {
		return nil, errors.New("days to fix must be at least 1")
	}
	t := &Tracker{
		stateFile: filepath.Clean(stateFile),
		fixDays:   fixDays,
		found:     map[string]map[string]entry{},
	}
	data, err := os.ReadFile(t.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read deadline state: %w", err)
	}
	// Starting over would give every finding a fresh deadline, so stop.
	if err := json.Unmarshal(data, &t.found); err != nil {
		return nil, fmt.Errorf("deadline state %s is damaged: %w", t.stateFile, err)
	}
	return t, nil
}

// Apply sets the deadlines on rows. A finding is due fixDays after it was
// first seen, or on CISA's date if it is known-exploited and that is
// earlier. Waived findings keep their clock running.
func (t *Tracker) Apply(rows []inventory.Row, now time.Time) error {
	today := now.UTC().Truncate(24 * time.Hour)
	day := today.Format(dateLayout)
	changed := false

	see := func(key, cve string) entry {
		if t.found[key] == nil {
			t.found[key] = map[string]entry{}
		}
		e, ok := t.found[key][cve]
		if !ok {
			e.First = day
		}
		if e.Seen != day {
			e.Seen = day
			t.found[key][cve] = e
			changed = true
		}
		return e
	}

	for i := range rows {
		row := &rows[i]
		key := row.Namespace + "/" + row.Workload + "/" + row.Container
		for _, w := range row.Waived {
			see(key, w.CVE)
		}
		row.Deadlines = nil
		for _, cve := range row.CVEs {
			first, err := time.Parse(dateLayout, see(key, cve).First)
			if err != nil {
				return fmt.Errorf("deadline state: bad date for %s: %w", cve, err)
			}
			due := first.AddDate(0, 0, t.fixDays).Format(dateLayout)
			if kevDue := row.KEVDue[cve]; kevDue != "" && kevDue < due {
				due = kevDue
			}
			date, err := time.Parse(dateLayout, due)
			if err != nil {
				return fmt.Errorf("bad due date %q for %s: %w", due, cve, err)
			}
			row.Deadlines = append(row.Deadlines, inventory.Deadline{
				CVE:  cve,
				Due:  due,
				Days: int(date.Sub(today).Hours() / 24),
			})
		}
		// Most urgent first.
		sort.SliceStable(row.Deadlines, func(a, b int) bool {
			return row.Deadlines[a].Due < row.Deadlines[b].Due
		})
	}

	oldest := today.AddDate(0, 0, -keepDays).Format(dateLayout)
	for key, cves := range t.found {
		for cve, e := range cves {
			if e.Seen < oldest {
				delete(cves, cve)
				changed = true
			}
		}
		if len(cves) == 0 {
			delete(t.found, key)
		}
	}

	if !changed {
		return nil
	}
	return t.save()
}

// save replaces the state file in one step, so a crash cannot leave half.
func (t *Tracker) save() error {
	data, err := json.Marshal(t.found)
	if err != nil {
		return err
	}
	tmp := t.stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("save deadline state: %w", err)
	}
	if err := os.Rename(tmp, t.stateFile); err != nil {
		return fmt.Errorf("save deadline state: %w", err)
	}
	return nil
}
