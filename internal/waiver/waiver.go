// Package waiver reads the time-limited exceptions kept in Git.
package waiver

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// MaxDays is the longest a finding can be waived before it must be
// reviewed again.
const MaxDays = 90

const dateLayout = "2006-01-02"

// Waiver silences one CVE on one workload until a date.
type Waiver struct {
	CVE       string `json:"cve"`
	Namespace string `json:"namespace"`
	Workload  string `json:"workload"` // as shown on the dashboard, e.g. deployment/web
	Reason    string `json:"reason"`
	Expires   string `json:"expires"` // YYYY-MM-DD, the last day it applies (UTC)
}

// List is the set of waivers in force.
type List []Waiver

// Load reads and checks the file. A missing file means no waivers. One bad
// entry rejects the whole file, so a typo cannot silence anything.
func Load(path string, now time.Time) (List, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Waivers List `json:"waivers"`
	}
	// Strict: a misspelled field is an error, not silently ignored.
	if err := yaml.UnmarshalStrict(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	latest := now.UTC().AddDate(0, 0, MaxDays).Format(dateLayout)
	for i, w := range file.Waivers {
		for _, field := range []string{w.CVE, w.Namespace, w.Workload, w.Reason, w.Expires} {
			if strings.TrimSpace(field) == "" {
				return nil, fmt.Errorf("%s: waiver %d needs cve, namespace, workload, reason and expires", path, i+1)
			}
		}
		if _, err := time.Parse(dateLayout, w.Expires); err != nil {
			return nil, fmt.Errorf("%s: waiver %d: expires must be YYYY-MM-DD", path, i+1)
		}
		if w.Expires > latest {
			return nil, fmt.Errorf("%s: waiver %d: expires is more than %d days away", path, i+1, MaxDays)
		}
	}
	return file.Waivers, nil
}

// Find returns the waiver in force for this CVE on this workload.
func (l List) Find(namespace, workload, cve string, now time.Time) (Waiver, bool) {
	today := now.UTC().Format(dateLayout)
	for _, w := range l {
		if w.Namespace == namespace && w.Workload == workload && w.CVE == cve && w.Expires >= today {
			return w, true
		}
	}
	return Waiver{}, false
}
