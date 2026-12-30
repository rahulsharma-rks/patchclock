package inventory

import (
	"context"
	"errors"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

type fakeSource struct {
	err      error
	findings []dtrack.Finding
}

func (f fakeSource) Lookup(_ context.Context, name, _ string) (dtrack.Project, error) {
	if name == "missing" {
		return dtrack.Project{}, dtrack.ErrNotFound
	}
	return dtrack.Project{UUID: "1", LastBomImport: 1}, f.err
}

func (f fakeSource) Findings(context.Context, string) ([]dtrack.Finding, error) {
	return f.findings, nil
}

func finding(id, severity string, kev bool) dtrack.Finding {
	var f dtrack.Finding
	f.Vulnerability.ID = id
	f.Vulnerability.Severity = severity
	f.Vulnerability.IsKEV = kev
	return f
}

func TestBuild(t *testing.T) {
	src := fakeSource{findings: []dtrack.Finding{
		finding("CVE-1", "CRITICAL", false),
		finding("CVE-1", "CRITICAL", false), // same CVE, second component
		finding("CVE-2", "HIGH", true),
		finding("CVE-3", "LOW", false),
	}}
	images := []kube.Image{
		{Workload: "no-sbom", Repository: "missing", Digest: "sha256:a"},
		{Workload: "no-digest"},
		{Workload: "bad", Repository: "nginx", Digest: "sha256:b"},
	}

	rows, err := Build(context.Background(), src, images)
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].Status != Exposed || rows[0].Critical != 1 || rows[0].KEV != 1 {
		t.Errorf("unexpected first row: %+v", rows[0])
	}
	for _, row := range rows[1:] {
		if row.Status != Unknown {
			t.Errorf("%s: status = %s, want Unknown", row.Workload, row.Status)
		}
	}
}

func TestBuildFailsWhenSourceIsDown(t *testing.T) {
	src := fakeSource{err: errors.New("connection refused")}
	images := []kube.Image{{Repository: "nginx", Digest: "sha256:b"}}

	if _, err := Build(context.Background(), src, images); err == nil {
		t.Fatal("want an error, got a result that could look clean")
	}
}
