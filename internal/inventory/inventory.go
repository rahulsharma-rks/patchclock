// Package inventory joins running images with their findings.
package inventory

import (
	"context"
	"errors"
	"sort"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

// Status says how much we know about an image. "No data" is never "safe".
type Status string

const (
	Exposed    Status = "Exposed"           // critical or known-exploited findings
	NoCritical Status = "No critical found" // analysed, nothing critical or KEV
	Unknown    Status = "Unknown"           // no SBOM, or no digest to match on
)

// Row is one line of the dashboard.
type Row struct {
	kube.Image
	Status   Status
	Critical int
	KEV      int
	CVEs     []string // the critical or known-exploited IDs
}

// Source supplies project and finding data.
type Source interface {
	Lookup(ctx context.Context, name, version string) (dtrack.Project, error)
	Findings(ctx context.Context, projectUUID string) ([]dtrack.Finding, error)
}

// Build matches each image to its project by repository and digest.
// Any error other than "not found" is returned, so that an outage can
// never look like a clean result.
func Build(ctx context.Context, src Source, images []kube.Image) ([]Row, error) {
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
		summarise(&row, findings)
		rows = append(rows, row)
	}
	sortRows(rows)
	return rows, nil
}

func summarise(row *Row, findings []dtrack.Finding) {
	seen := map[string]bool{}
	for _, f := range findings {
		v := f.Vulnerability
		critical := v.Severity == "CRITICAL"
		if seen[v.ID] || (!critical && !v.IsKEV) {
			continue
		}
		seen[v.ID] = true
		if critical {
			row.Critical++
		}
		if v.IsKEV {
			row.KEV++
		}
		row.CVEs = append(row.CVEs, v.ID)
	}
	sort.Strings(row.CVEs)

	row.Status = NoCritical
	if len(row.CVEs) > 0 {
		row.Status = Exposed
	}
}

// sortRows puts the most urgent first: known-exploited, then critical,
// then unknown, then the rest.
func sortRows(rows []Row) {
	rank := map[Status]int{Exposed: 0, Unknown: 1, NoCritical: 2}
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
