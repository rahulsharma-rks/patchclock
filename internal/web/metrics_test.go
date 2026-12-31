package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rahulsharma-rks/patchclock/internal/inventory"
	"github.com/rahulsharma-rks/patchclock/internal/kube"
)

func scrape(server *Server) string {
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func TestMetrics(t *testing.T) {
	fail := true
	server, err := New(func(context.Context) ([]inventory.Row, error) {
		if fail {
			return nil, errors.New("down")
		}
		return []inventory.Row{
			{Image: kube.Image{Namespace: "demo", Workload: "deployment/web", Owner: `a"b`}, Status: inventory.Exposed, Critical: 3},
			{Image: kube.Image{Workload: "deployment/mystery"}, Status: inventory.Unknown},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	server.Sync(context.Background())
	server.AlertFailed()
	before := scrape(server)
	for _, want := range []string{"patchclock_sync_failures_total 1\n", "patchclock_alert_failures_total 1\n", "timestamp_seconds 0\n"} {
		if !strings.Contains(before, want) {
			t.Errorf("missing %q in:\n%s", want, before)
		}
	}
	if strings.Contains(before, "patchclock_workload") {
		t.Error("must not report workloads before the first sync")
	}

	fail = false
	server.Sync(context.Background())
	after := scrape(server)
	for _, want := range []string{`owner="a\"b"} 3`, `patchclock_workloads{status="Exposed"} 1`} {
		if !strings.Contains(after, want) {
			t.Errorf("missing %q in:\n%s", want, after)
		}
	}
	if strings.Contains(after, "deployment/mystery") {
		t.Error("an unknown workload must not be reported as zero")
	}
}
