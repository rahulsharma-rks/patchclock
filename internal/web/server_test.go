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

func TestPageKeepsRowsAndWarnsWhenSyncFails(t *testing.T) {
	var fail bool
	server, err := New(func(context.Context) ([]inventory.Row, error) {
		if fail {
			return nil, errors.New("dependency-track is down")
		}
		return []inventory.Row{{
			Image:  kube.Image{Workload: "deployment/shop"},
			Status: inventory.Unknown,
		}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	server.Sync(context.Background())
	fail = true
	server.Sync(context.Background())

	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	for _, want := range []string{"deployment/shop", "dependency-track is down"} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page does not contain %q", want)
		}
	}
}
