package kev

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/dtrack"
	"github.com/rahulsharma-rks/patchclock/internal/inventory"
)

type fakeSource struct{ inventory.Source }

func (fakeSource) Findings(context.Context, string) ([]dtrack.Finding, error) {
	out := make([]dtrack.Finding, 2)
	out[0].Vulnerability.ID = "DEBIAN-CVE-2024-1"
	out[1].Vulnerability.ID = "ALPINE-CVE-2024-2"
	return out, nil
}

func TestMarksDistroAdvisories(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2024-1"}]}`)
	}))
	defer srv.Close()

	got, err := New(fakeSource{}, srv.URL).Findings(context.Background(), "1")
	if err != nil {
		t.Fatal(err)
	}
	if !got[0].Vulnerability.IsKEV || got[1].Vulnerability.IsKEV {
		t.Errorf("wrong KEV flags: %+v", got)
	}
}

func TestFailsWithoutCatalogue(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	if _, err := New(fakeSource{}, srv.URL).Findings(context.Background(), "1"); err == nil {
		t.Fatal("want an error, not findings that look unexploited")
	}
}
