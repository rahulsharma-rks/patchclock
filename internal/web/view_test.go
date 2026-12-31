package web

import (
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

func TestImageParts(t *testing.T) {
	for ref, want := range map[string][2]string{
		"nginx:alpine":                            {"", "nginx:alpine"},
		"docker.io/library/nginx:1.25.3":          {"docker.io/library/", "nginx:1.25.3"},
		"ghcr.io/a/b@sha256:0123456789abcdef0123": {"ghcr.io/a/", "b@sha256:0123456789ab"},
	} {
		if got := [2]string{imageRegistry(ref), imageName(ref)}; got != want {
			t.Errorf("%s: got %q, want %q", ref, got, want)
		}
	}
}

func TestFirst(t *testing.T) {
	row := func(name string, days ...int) inventory.Row {
		r := inventory.Row{Image: kube.Image{Workload: name}}
		for _, d := range days {
			r.Deadlines = append(r.Deadlines, inventory.Deadline{Days: d})
		}
		return r
	}
	if (Snapshot{Rows: []inventory.Row{row("unscanned")}}).First() != nil {
		t.Error("a row with no deadline must not be picked")
	}
	s := Snapshot{Rows: []inventory.Row{row("soon", 5), row("late", -37), row("later", -37), row("none")}}
	if got := s.First(); got == nil || got.Row.Workload != "late" {
		t.Errorf("got %+v, want the first of the most overdue", got)
	}
}

func TestCVEURL(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2026-1":        "https://nvd.nist.gov/vuln/detail/CVE-2026-1",
		"ALPINE-CVE-2026-1": "https://osv.dev/vulnerability/ALPINE-CVE-2026-1",
	} {
		if got := cveURL(id); got != want {
			t.Errorf("%s: got %s", id, got)
		}
	}
}
