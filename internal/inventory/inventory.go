// Package inventory joins running images with their findings.
package inventory

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
	"github.com/rahulsharma-rks/patchclock/internal/waiver"
)

// Status says how much we know about an image. "No data" is never "safe".
type Status string

const (
	Exposed    Status = "Exposed"           // critical or known-exploited findings
	NoCritical Status = "No critical found" // analysed, nothing critical or KEV
	Waived     Status = "Waived"            // every such finding has a waiver in force
	Unknown    Status = "Unknown"           // no SBOM, or no digest to match on
)

// Row is one line of the dashboard.
type Row struct {
	kube.Image
	Status   Status
	Critical int
	KEV      int
	CVEs     []string        // the critical or known-exploited IDs
	KEVIDs   []string        // those of CVEs that are known-exploited
	Waived   []waiver.Waiver // findings left out of the above until they expire

	KEVDue    map[string]string // CISA's fix-by date for each of KEVIDs
	Deadlines []Deadline        // one per CVE, most urgent first
}

// Deadline is the date one finding has to be fixed by.
type Deadline struct {
	CVE  string
	Due  string // YYYY-MM-DD (UTC)
	Days int    // days left; negative once it is overdue
}

// Overdue reports whether the date has passed.
func (d Deadline) Overdue() bool { return d.Days < 0 }

// Late is how many days overdue it is.
func (d Deadline) Late() int { return -d.Days }

// Next is the most urgent deadline, or nil if there is none.
func (r Row) Next() *Deadline {
	if len(r.Deadlines) == 0 {
		return nil
	}
	return &r.Deadlines[0]
}

// Overdue counts the findings whose date has passed.
func (r Row) Overdue() int {
	n := 0
	for _, d := range r.Deadlines {
		if d.Overdue() {
			n++
		}
	}
	return n
}

// Source supplies project and finding data.
type Source interface {
	Lookup(ctx context.Context, name, version string) (dtrack.Project, error)
	Findings(ctx context.Context, projectUUID string) ([]dtrack.Finding, error)
}

// Build matches each image to its project by repository and digest.
// Any error other than "not found" is returned, so that an outage can
// never look like a clean result.
func Build(ctx context.Context, src Source, images []kube.Image, waivers waiver.List) ([]Row, error) {
	rows := make([]Row, 0, len(images))
	for _, img := range images {
		row := Row{Image: img, Status: Unknown}
		if img.Digest == "" {
			rows = append(rows, row)
			continue
		}

		project, err := src.Lookup(ctx, img.Repository, img.Digest)
		if errors.Is(err, dtrack.ErrNotFound) || (err == nil && project.LastBomImport == 0) {
			rows = append(rows, row)
			continue
		}
		if err != nil {
			return nil, err
		}

		findings, err := src.Findings(ctx, project.UUID)
		if err != nil {
			return nil, err
		}
		summarise(&row, findings, waivers, time.Now())
		rows = append(rows, row)
	}
	sortRows(rows)
	return rows, nil
}

func summarise(row *Row, findings []dtrack.Finding, waivers waiver.List, now time.Time) {
	seen := map[string]bool{}
	for _, f := range findings {
		v := f.Vulnerability
		critical := v.Severity == "CRITICAL"
		if seen[v.ID] || (!critical && !v.IsKEV) {
			continue
		}
		seen[v.ID] = true
		// Known-exploited findings are never waived.
		if w, ok := waivers.Find(row.Namespace, row.Workload, v.ID, now); ok && !v.IsKEV {
			row.Waived = append(row.Waived, w)
			continue
		}
		if critical {
			row.Critical++
		}
		if v.IsKEV {
			row.KEV++
			row.KEVIDs = append(row.KEVIDs, v.ID)
			if row.KEVDue == nil {
				row.KEVDue = map[string]string{}
			}
			row.KEVDue[v.ID] = v.KEVDue
		}
		row.CVEs = append(row.CVEs, v.ID)
	}
	sort.Strings(row.CVEs)
	sort.Strings(row.KEVIDs)

	switch {
	case len(row.CVEs) > 0:
		row.Status = Exposed
	case len(row.Waived) > 0:
		row.Status = Waived
	default:
		row.Status = NoCritical
	}
}

// sortRows puts the most urgent first: known-exploited, then critical,
// then unknown, then the rest.
func sortRows(rows []Row) {
	rank := map[Status]int{Exposed: 0, Unknown: 1, Waived: 2, NoCritical: 3}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		return a.Namespace+a.Workload+a.Container < b.Namespace+b.Workload+b.Container
	})
}
