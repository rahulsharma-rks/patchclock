package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
	"github.com/rahulsharma-rks/patchclock/internal/waiver"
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

	rows, err := Build(context.Background(), src, images, nil)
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

	if _, err := Build(context.Background(), src, images, nil); err == nil {
		t.Fatal("want an error, got a result that could look clean")
	}
}

func TestWaiversNeverCoverKnownExploited(t *testing.T) {
	src := fakeSource{findings: []dtrack.Finding{
		finding("CVE-1", "CRITICAL", false),
		finding("CVE-2", "CRITICAL", true),
	}}
	images := []kube.Image{{Namespace: "demo", Workload: "deployment/web", Repository: "nginx", Digest: "sha256:b"}}
	expires := time.Now().UTC().AddDate(0, 0, 7).Format("2006-01-02")
	var waivers waiver.List
	for _, cve := range []string{"CVE-1", "CVE-2"} {
		waivers = append(waivers, waiver.Waiver{CVE: cve, Namespace: "demo", Workload: "deployment/web", Reason: "test", Expires: expires})
	}

	rows, err := Build(context.Background(), src, images, waivers)
	if err != nil {
		t.Fatal(err)
	}
	row := rows[0]
	if row.Status != Exposed || row.Critical != 1 || len(row.Waived) != 1 || row.CVEs[0] != "CVE-2" {
		t.Errorf("unexpected row: %+v", row)
	}
}
